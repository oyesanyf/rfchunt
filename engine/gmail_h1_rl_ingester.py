"""
Dynamic Gmail -> HackerOne Triage Outcome -> OpenPipe ART & Dream-RSI RL Feedback Ingester
(`engine/gmail_h1_rl_ingester.py`)
==========================================================================================

Closes the real-world RL feedback loop using the user's connected `gmail` plugin CLI
(`gmail readonly read ... --json`, strictly READ-ONLY — never sends, modifies, archives,
marks read, or deletes any message):

  1. Fetches HackerOne notification emails (`from:hackerone.com`) via `gmail readonly read`.
  2. Parses exact HackerOne report IDs, programs, bounty dollar awards, triage state transitions
     (`bounty_awarded`, `resolved`, `triaged`, `needs_more_info`, `duplicate`, `informative`,
     `not_applicable`, `spam`), and triager failure-taxonomy signals (`parser_lenience_or_no_sink`,
     `hardware_evidence_missing`, `deprecated_or_out_of_scope`, `trusted_client_or_as_designed`,
     `missing_repro_or_unverified`, `duplicate_congestion`, `maintainer_invited_github_pr`).
  3. Deterministically scrubs all secrets, tokens, cookies, personal email addresses, and
     sensitive headers before persisting ANY artifact.
  4. Emits three dynamic RL outputs simultaneously:
     - **OpenPipe ART v0.5.24 GRPO `TrajectoryGroup` JSONL** (`reports/art_trajectories/gmail_h1_feedback_*.art.jsonl`)
       scored directly from ground-truth HackerOne outcomes (zero LLM-as-a-judge!).
     - **Incremental Bayesian Calibration & Program Prior State** (`reports/rl_calibration/gmail_h1_rl_state.json`)
       tracking deduplicated `seen_message_ids`, per-program triage/informative/duplicate posteriors,
       and failure-taxonomy frequencies.
     - **Dynamic Dream-RSI Policy Weight Delta** adjusting exploration weights away from observed
       Informative/N/A failure families and toward Triaged/Resolved/Bounty archetypes.
"""

from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
import email
from email import policy as email_policy
import email.utils
import hashlib
import html
import http.server
import imaplib
import inspect
import json
import mailbox
import math
import os
from pathlib import Path
import re
import secrets
import shutil
import ssl
import subprocess
import threading
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union
import urllib.error
import urllib.parse
import urllib.request
import webbrowser

from engine.openpipe_art_bridge import (
    ART_SCHEMA_VERSION,
    ArtTrajectoryGroup,
    ArtTrajectoryRecord,
    scrub_text_secrets,
)
from engine.standalone_runtime import is_standalone_mode, load_env_file_defaults


CREATE_NO_WINDOW: int = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
REPO_ROOT: Path = Path(__file__).resolve().parent.parent

# Ground-truth real-world HackerOne RL outcome rewards (bounded, deterministic, zero LLM-as-judge)
OUTCOME_REWARDS: Dict[str, float] = {
    "bounty_awarded": 12.0,
    "resolved": 10.0,
    "triaged": 6.0,
    "comment_update": 0.0,
    "needs_more_info": -1.0,
    "duplicate": -2.0,
    "informative": -3.5,
    "not_applicable": -6.5,
    "spam": -10.0,
}

_EMAIL_ADDR_RX = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_HTML_TAG_RX = re.compile(r"<[^>]+>")
_REPORT_ID_RX = re.compile(r"(?:#|report_id=|/reports/)(\d{5,9})\b", re.IGNORECASE)
_BOUNTY_USD_RX = re.compile(
    r"(?:awarded|bounty\s+of|rewarded|bonus\s+of|received)\s+(?:a\s+)?(?:USD\s*)?\$([0-9][0-9,]*(?:\.[0-9]{1,2})?)",
    re.IGNORECASE,
)
_PROGRAM_SUBJECT_RX = re.compile(r"^\[([^\]]{2,64})\]\s*", re.IGNORECASE)
_H1_INVITE_SUBJECT_RX = re.compile(
    r"^(?P<program>.{2,100}?)\s+has\s+invited\s+you\s+to\s+their\s+HackerOne\s+program\b",
    re.IGNORECASE,
)
_H1_INVITE_BODY_PROG_RX = re.compile(
    r"invited\s+to\s+a\s+private\s+program\s+by\s+(?P<program>[^\n(]{2,100}?)(?:\s*\(/(?P<handle>[a-zA-Z0-9._-]{2,64})\)|\s*\((?P<prog_url>https://hackerone\.com/(?P<url_handle>[a-zA-Z0-9._-]{2,64}))\))",
    re.IGNORECASE,
)
_H1_INVITE_URL_RX = re.compile(
    r"https://hackerone\.com/invitations/[A-Za-z0-9_-]{8,128}",
    re.IGNORECASE,
)
_H1_INVITE_EXPIRES_RX = re.compile(
    r"(?:exclusive\s+invite\s+expires\s+on|invitation\s+expires\s+(?:in|on))\s+(?P<exp>[^\n.]{4,80})",
    re.IGNORECASE,
)
_GH_REPO_INVITE_URL_RX = re.compile(
    r"https://github\.com/(?P<slug>[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/invitations\b",
    re.IGNORECASE,
)
_GH_REPO_URL_RX = re.compile(
    r"https://github\.com/(?P<slug>[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)(?:[/?#\s)]|$)",
    re.IGNORECASE,
)

_FAILURE_TAXONOMY_RULES: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    (
        "parser_lenience_or_no_sink",
        re.compile(
            r"(?:not\s+designed\s+to\s+validate|permissive\s+parser|public\s+real[- ]world\s+application\s+affected|"
            r"RFC\s+\d+\s+.*(?:validation\s+bypass|opaque|control\s+char)|to_mailtext)",
            re.IGNORECASE,
        ),
    ),
    (
        "hardware_evidence_missing",
        re.compile(
            r"(?:on[- ]device\s+reproduction|actual\s+hardware|physical\s+device|dmesg|kmsg|tombstone|kasan|"
            r"source\s+code\s+analysis\s+only)",
            re.IGNORECASE,
        ),
    ),
    (
        "deprecated_or_out_of_scope",
        re.compile(
            r"(?:no\s+longer\s+part\s+of|out\s+of\s+scope|deprecated|unmaintained|end\s+of\s+life|retired\s+component)",
            re.IGNORECASE,
        ),
    ),
    (
        "trusted_client_or_as_designed",
        re.compile(
            r"(?:working\s+as\s+designed|intended\s+behavior|by\s+design|trusted\s+(?:network|client|environment)|"
            r"not\s+(?:a\s+)?security\s+(?:boundary|vulnerability))",
            re.IGNORECASE,
        ),
    ),
    (
        "local_env_cli_config_same_trust_class",
        re.compile(
            r"(?:local\s+user\s+setting|same\s+trust\s+class|cli\s+flags?\s+and\s+config\s+files?|"
            r"ANTHROPIC_BASE_URL|controls?\s+(?:local\s+)?environment\s+variables?|"
            r"already\s+(?:has|controls?)\s+local\s+(?:config|environment|execution))",
            re.IGNORECASE,
        ),
    ),
    (
        "missing_repro_or_unverified",
        re.compile(
            r"(?:unable\s+to\s+reproduce|could\s+not\s+reproduce|did\s+not\s+reproduce|cannot\s+reproduce|"
            r"needs\s+more\s+info|provide\s+(?:a\s+)?(?:working\s+)?(?:poc|proof\s+of\s+concept|reproduction))",
            re.IGNORECASE,
        ),
    ),
    (
        "duplicate_congestion",
        re.compile(
            r"(?:closed\s+(?:your\s+)?report.*as\s+duplicate|marked\s+as\s+duplicate|"
            r"duplicate\s+of\s+(?:a\s+report|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|#?\d+)|"
            r"already\s+reported|previously\s+submitted)",
            re.IGNORECASE,
        ),
    ),
    (
        "maintainer_invited_github_pr",
        re.compile(
            r"(?:open\s+(?:an\s+)?issue\s+or\s+(?:a\s+)?pull\s+request|pull\s+request\s+at\s+https://github\.com|"
            r"submit\s+a\s+(?:pr|pull\s+request)|welcome\s+a\s+pull\s+request|"
            r"share\s+this\s+with\s+the\s+[^\n.]{1,40}maintainers\s+directly\s+via\s+the\s+project['’]s\s+github)",
            re.IGNORECASE,
        ),
    ),
    (
        "proxy_rejects_malformed_response",
        re.compile(
            r"(?:(?:nginx|haproxy|envoy|cloudflare|akamai|varnish|proxy|proxies|cdn)[^.\n]{0,48}"
            r"(?:already\s+)?(?:reject|drop|block|strip|refuse|disallow)s?[^.\n]{0,32}"
            r"(?:malformed|invalid|bad|illegal|non[- ]standard|them)\s*(?:response|bytes|header|chunk|framing|http)?|"
            r"client[- ]side\s+HTTP\s+response\s+framing)",
            re.IGNORECASE,
        ),
    ),
    (
        "public_upstream_github_issue_duplicate",
        re.compile(
            r"(?:github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/issues/\d+|"
            r"\b[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+#\d+\b|"
            r"\bGHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}\b|"
            r"duplicate\s+of\s+(?:public\s+)?upstream\s+issue)",
            re.IGNORECASE,
        ),
    ),
    (
        "bundled_gem_out_of_scope",
        re.compile(
            r"(?:bundled\s+gem|default\s+gem|outside\s+the\s+scope\s+of\s+this\s+program.*bundled\s+gems|"
            r"submit\s+it\s+to\s+https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/security/advisories/new)",
            re.IGNORECASE,
        ),
    ),
    (
        "open_source_repo_not_prod_infra",
        re.compile(
            r"(?:open[- ]source\s+(?:developer\s+framework|[^\n.]{0,50}research\s+project)|"
            r"do\s+not\s+affect\s+any\s+.*production\s+infrastructure|"
            r"does\s+not\s+run\s+on\s+any\s+in[- ]scope|"
            r"runs\s+on\s+a\s+researcher['’]s\s+own\s+computer|"
            r"by\s+default\s+only\s+on\s+[`']?localhost[`']?|"
            r"requires?\s+local\s+user\s+access\s+on\s+the\s+same\s+host|self[- ]hosted\s+deployment|"
            r"no\s+evidence\s+of\s+unauthorized\s+access\s+to\s+production\s+data)",
            re.IGNORECASE,
        ),
    ),
    (
        "trusted_backend_datastore_not_boundary",
        re.compile(
            r"(?:treats?\s+as\s+a\s+trusted\s+data\s*store|"
            r"trusted\s+data\s*store|trusted\s+queue\s+backend|"
            r"requires?\s+the\s+ability\s+to\s+write\s+crafted\s+payloads\s+to\s+(?:your|the)\s+queue|"
            r"not\s+a\s+remote\s+or\s+default\s+attack\s+surface)",
            re.IGNORECASE,
        ),
    ),
    (
        "kernel_mitigation_or_bounded_primitive",
        re.compile(
            r"(?:vsnprintf\(\)[^.\n]{0,80}INT_MAX|neutralizing\s+the\s+[`']?size_t[`']?\s+underflow|"
            r"within\s+the\s+same\s+skb\s+allocation|within\s+the\s+skb\s+head\s+allocation|"
            r"no\s+cross[- ]object\s+out[- ]of[- ]bounds|"
            r"returns?\s+[`']?NF_ACCEPT[`']?\s+on\s+every\s+code\s+path|"
            r"returns?\s+[`']?-EEXIST[`']?|"
            r"non[- ]attacker[- ]controlled\s+memory\s+pressure|"
            r"app_neverallows\.te|netlink_generic_socket|dmesg_restrict)",
            re.IGNORECASE,
        ),
    ),
    (
        "spec_hardening_not_vulnerability",
        re.compile(
            r"(?:does\s+not\s+guarantee\s+validation|accept\s+it\s+as\s+hardening,\s+but\s+not\s+as\s+a\s+vulnerability|"
            r"handle\s+them\s+as\s+regular\s+bugs)",
            re.IGNORECASE,
        ),
    ),
    (
        "helper_returns_string_no_sink",
        re.compile(
            r"(?:only\s+constructs?\s+a\s+(?:url\s+)?string|"
            r"does\s+not\s+issue\s+a\s+redirect|"
            r"control\s+over\s+the\s+returned\s+value|"
            r"does\s+not\s+show\s+a\s+deployed|"
            r"reaching\s+an\s+http\s+response\s+header|"
            r"offline\s+(?:php|python|node|js|ruby|unit)\s+tests?|"
            r"helper\s+(?:only\s+)?returns?\s+(?:a\s+)?(?:url\s+)?string)",
            re.IGNORECASE,
        ),
    ),
    (
        "unchained_open_redirect_ineligible",
        re.compile(
            r"(?:unchained\s+open\s+redirects?|"
            r"redirected\s+to\s+an\s+arbitrary\s+url[^.\n]{0,80}ineligible|"
            r"unless\s+it\s+is\s+chained\s+with\s+another\s+vulnerability|"
            r"open\s+redirects?\s+(?:are|is)\s+(?:not\s+eligible|ineligible|out\s+of\s+scope))",
            re.IGNORECASE,
        ),
    ),
    (
        "stale_checkout_already_fixed_upstream",
        re.compile(
            r"(?:already\s+fixed\s+and\s+the\s+fix\s+should\s+be\s+present\s+in\s+(?:the\s+)?public\s+code|"
            r"testing\s+against\s+the\s+latest\s+(?:code|version)|"
            r"ensure\s+you\s+(?:are\s+using\s+and\s+)?test(?:ing)?\s+against\s+the\s+latest|"
            r"already\s+(?:fixed|patched)\s+in\s+(?:the\s+)?(?:public\s+code|trunk|main|master|upstream))",
            re.IGNORECASE,
        ),
    ),
    (
        "hardcoded_constant_no_untrusted_taint",
        re.compile(
            r"(?:not\s+derived\s+from\s+caller[- ]supplied\s+data|"
            r"(?:fixed|hardcoded)\s+constant(?:\s+version)?\s+(?:string|shipped\s+with)|"
            r"no\s+path\s+by\s+which\s+untrusted\s+input\s+reaches|"
            r"no\s+untrusted\s+input\s+at\s+this\s+location|"
            r"rather\s+than\s+untrusted\s+input|"
            r"theoretical\s+scanner\s+findings?\s+without\s+a\s+working\s+proof\s+of\s+concept)",
            re.IGNORECASE,
        ),
    ),
    (
        "program_testing_freeze_active",
        re.compile(
            r"(?:observing\s+a\s+testing\s+freeze|"
            r"all\s+testing\s+against\s+in[- ]scope\s+assets\s+must\s+be\s+paused|"
            r"activity\s+performed\s+during\s+the\s+freeze\s+will\s+be\s+closed\s+as\s+not\s+applicable|"
            r"year[- ]end\s+testing\s+freeze)",
            re.IGNORECASE,
        ),
    ),
    (
        "offline_outbound_url_rewrite_no_live_authz_impact",
        re.compile(
            r"(?:change\s+the\s+outbound\s+api\s+path|"
            r"show\s+where\s+the\s+request\s+would\s+go,?\s+but\s+not\s+what\s+the\s+[^\n.]{0,40}api\s+would\s+allow|"
            r"request\s+still\s+uses\s+the\s+connected\s+credential|"
            r"does\s+not\s+show\s+that\s+the\s+api\s+accepted\s+an\s+unauthorized\s+read\s+or\s+write|"
            r"outside\s+attacker\s+could\s+trigger\s+one\s+through\s+another\s+user['’]s\s+session|"
            r"does\s+not\s+demonstrate\s+the\s+claimed\s+authorization\s+bypass\s+or\s+an\s+unauthorized\s+outcome)",
            re.IGNORECASE,
        ),
    ),
    (
        "substitute_runtime_redirect_mode_mismatch",
        re.compile(
            r"(?:request\s+that\s+arrives\s+uses\s+[`']?manual[`']?\s+redirects?|"
            r"fetch\s*\(\s*request\s*\)\s+preserves\s+the\s+request\s+mode|"
            r"original\s+[`']?request\.redirect[`']?\s+value|"
            r"use\s+the\s+reported\s+released\s+package\s+without\s+changes|"
            r"documented\s+containers\s+interception\s+flow)",
            re.IGNORECASE,
        ),
    ),
)

_TZ_OFFSETS_MINUTES: Dict[str, int] = {
    "UTC": 0,
    "GMT": 0,
    "WET": 0,
    "WEST": 60,
    "BST": 60,
    "CET": 60,
    "CEST": 120,
    "EET": 120,
    "EEST": 180,
    "IST": 330,
    "SGT": 480,
    "HKT": 480,
    "CST_CN": 480,
    "JST": 540,
    "KST": 540,
    "ACST": 570,
    "AEST": 600,
    "ACDT": 630,
    "AEDT": 660,
    "NZST": 720,
    "NZDT": 780,
    "AST": -240,
    "ADT": -180,
    "EST": -300,
    "EDT": -240,
    "CST": -360,
    "CDT": -300,
    "MST": -420,
    "MDT": -360,
    "PST": -480,
    "PDT": -420,
    "AKST": -540,
    "AKDT": -480,
    "HST": -600,
}

_FREEZE_DATE_ATOM = (
    r"(?:"
    r"\d{4}-\d{2}-\d{2}(?:[T\s]\d{1,2}:\d{2}(?::\d{2})?(?:\s*(?:AM|PM))?(?:\s*(?:Z|[+-]\d{2}:?\d{2}|(?:UTC|GMT)[+-]\d{1,2}(?::\d{2})?|[A-Z]{2,4}))?)?"
    r"|\d{1,2}\s+[A-Za-z]{3,9},?(?:\s+\d{4})?(?:\s+(?:at\s+)?\d{1,2}:\d{2}\s*(?:AM|PM)?(?:\s+(?:(?:UTC|GMT)[+-]\d{1,2}(?::\d{2})?|[A-Z]{2,4}))?)?"
    r"|[A-Za-z]{3,9}\s+\d{1,2}(?:st|nd|rd|th)?(?:,?\s+\d{4})?(?:\s+(?:at\s+)?\d{1,2}:\d{2}\s*(?:AM|PM)?(?:\s+(?:(?:UTC|GMT)[+-]\d{1,2}(?::\d{2})?|[A-Z]{2,4}))?)?"
    r")"
)
_FREEZE_WINDOW_RX = re.compile(
    rf"testing\s+freeze\s+(?:from|beginning|starting|effective|between)\s+(?P<start>{_FREEZE_DATE_ATOM})"
    rf"\s+(?:through|to|until|and|-|–|—)\s+"
    rf"(?P<end>{_FREEZE_DATE_ATOM})",
    re.IGNORECASE,
)
_H1_PROGRAM_PROFILE_URL_RX = re.compile(
    r"https://hackerone\.com/(?P<handle>[a-zA-Z0-9][a-zA-Z0-9._-]{1,63})(?:[)\s/?#]|$)",
    re.IGNORECASE,
)
_NON_PROGRAM_PROFILE_SEGMENTS = frozenset(
    {
        "bugs",
        "reports",
        "invitations",
        "settings",
        "opportunities",
        "policies",
        "privacy",
        "terms",
        "hacktivity",
        "directory",
        "users",
        "wearehackerone",
    }
)
_ROE_HEADER_NOTICE_RX = re.compile(
    r"\b(X-(?:HackerOne(?:-[A-Za-z0-9-]+)?|Bug-?Bounty(?:-[A-Za-z0-9-]+)?|Researcher(?:-[A-Za-z0-9-]+)?))\s*:\s*([^\s.,;)`\"']+)",
    re.IGNORECASE,
)
_DEPRECATED_SDK_COMPONENT_RX = re.compile(
    r"(?:`(?P<code_sym>[A-Za-z0-9_\\/:.-]{4,80}(?:\(\))?)`|"
    r"(?:deprecated|archived|abandoned|retired|unmaintained)\s+(?P<sdk_name>[A-Za-z0-9._ -]{3,60}?\b(?:SDK|library|package|gem|plugin|client|module)\b))",
    re.IGNORECASE,
)
_DEPRECATION_NEARBY_RX = re.compile(
    r"\b(?:deprecated|archived|unmaintained|abandoned|end[- ]of[- ]life|retired|no\s+longer\s+part\s+of)\b",
    re.IGNORECASE,
)
_GENERIC_BACKTICK_STOPWORDS = frozenset(
    {
        "informative",
        "duplicate",
        "not applicable",
        "resolved",
        "triaged",
        "location",
        "host",
        "cookie",
        "set-cookie",
        "referer",
        "origin",
        "http",
        "https",
        "json",
        "html",
        "true",
        "false",
        "null",
        "none",
        "main",
        "trunk",
        "master",
    }
)


def _scrub_with_redactx_presidio_gliner(text: str, *, enable_ml: bool = False) -> Tuple[str, Dict[str, Any]]:
    """
    Applies QuorumRAG/RFCHunt Module 22 Three-Engine Airlock (`PresidioGlinerPiiZeroGuard`:
    RedactX-v3 18 HIPAA Safe Harbor validators + depth-8 Base64/URL/Hex unwrapping +
    GLiNER `urchade/gliner_multi_pii-v1` + Presidio AnalyzerEngine + `<ZK_PII:TYPE:HASH8>`)
    plus secret & personal email redaction.
    """
    def _repl(m: re.Match[str]) -> str:
        addr = m.group(0)
        low = addr.lower()
        if low.endswith("@hackerone.com") or low.endswith("@example.com") or low.endswith("@example.org"):
            return addr
        digest = hashlib.sha256(low.encode("utf-8", errors="replace")).hexdigest()[:8]
        return f"[EMAIL_REDACTED:{digest}]"

    stage1 = _EMAIL_ADDR_RX.sub(_repl, scrub_text_secrets(text, use_phi_guard=False))
    proof_dict: Dict[str, Any] = {"zero_leakage_verified": True, "redacted_entity_count": 0, "backends": ["secret_regex"]}
    try:
        from engine.phi_scanner import PresidioGlinerPiiZeroGuard

        guard = PresidioGlinerPiiZeroGuard(enable_ml=enable_ml, enable_presidio=enable_ml)
        scrubbed, proof = guard.scrub_and_prove(stage1)
        proof_dict = {
            "zero_leakage_verified": bool(proof.zero_leakage_verified),
            "redacted_entity_count": int(proof.redacted_entity_count),
            "commitment_hash": str(proof.commitment_hash)[:16],
            "backends": list(guard.active_backends),
        }
        return scrubbed, proof_dict
    except Exception:
        return stage1, proof_dict


def _scrub_personal_emails(text: str) -> str:
    scrubbed, _ = _scrub_with_redactx_presidio_gliner(text, enable_ml=False)
    return scrubbed


def _decode_b64url(data: str) -> str:
    if not data:
        return ""
    raw = str(data).strip()
    pad = "=" * ((4 - len(raw) % 4) % 4)
    try:
        return base64.urlsafe_b64decode(raw + pad).decode("utf-8", errors="replace")
    except Exception:
        return ""


def _extract_body_from_payload(payload: Dict[str, Any]) -> str:
    if not isinstance(payload, dict):
        return ""
    plain_chunks: List[str] = []
    html_chunks: List[str] = []

    def _walk(part: Dict[str, Any]) -> None:
        if not isinstance(part, dict):
            return
        mime = str(part.get("mimeType") or "").lower()
        body_obj = part.get("body") if isinstance(part.get("body"), dict) else {}
        data = str(body_obj.get("data") or "")
        if data:
            decoded = _decode_b64url(data)
            if mime == "text/plain" or not mime:
                plain_chunks.append(decoded)
            elif mime == "text/html":
                cleaned = html.unescape(_HTML_TAG_RX.sub(" ", decoded))
                cleaned = re.sub(r"\s+", " ", cleaned).strip()
                html_chunks.append(cleaned)
        for sub in part.get("parts") or []:
            if isinstance(sub, dict):
                _walk(sub)

    _walk(payload)
    if plain_chunks:
        return "\n".join(plain_chunks).strip()
    return "\n".join(html_chunks).strip()


def _extract_headers_map(payload: Dict[str, Any]) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for hdr in (payload.get("headers") or []) if isinstance(payload, dict) else []:
        if isinstance(hdr, dict) and hdr.get("name"):
            out[str(hdr["name"]).strip().lower()] = str(hdr.get("value") or "").strip()
    return out


@dataclass
class HackerOnePrivateInvite:
    """Normalized, strictly local-only private program or repository invitation alert."""

    message_id: str
    thread_id: str
    source_platform: str
    program_name: str
    program_handle: str
    invitation_url: str
    expires_at: str
    received_at: str
    internal_date_ms: int
    github_repos: List[str] = field(default_factory=list)
    status: str = "pending_review"
    nda_local_only: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def parse_h1_private_invitation(msg: Dict[str, Any]) -> Optional[HackerOnePrivateInvite]:
    """
    Deterministically extracts a HackerOne private-program invitation or GitHub
    private-repository collaborator invitation from a read-only Gmail message.
    Strictly authenticates the sender domain (`@hackerone.com` or `@github.com`),
    pins invitation URLs to official domains, and NEVER auto-accepts invitations.
    """
    if not isinstance(msg, dict):
        return None
    msg_id = str(msg.get("id") or "").strip()
    thread_id = str(msg.get("threadId") or msg_id).strip()
    snippet = str(msg.get("snippet") or "").strip()
    payload = msg.get("payload") if isinstance(msg.get("payload"), dict) else {}
    headers = _extract_headers_map(payload)

    sender = headers.get("from") or str(msg.get("from") or "")
    subject = headers.get("subject") or str(msg.get("subject") or "")
    date_hdr = headers.get("date") or str(msg.get("date") or "")
    body = _extract_body_from_payload(payload) or str(msg.get("body") or "") or snippet

    sender_low = sender.lower()
    is_h1 = bool(re.search(r"@(?:[a-z0-9-]+\.)*hackerone\.com\b", sender_low))
    is_gh = bool(re.search(r"@(?:[a-z0-9-]+\.)*github\.com\b", sender_low))
    if not (is_h1 or is_gh):
        return None

    try:
        internal_ms = int(msg.get("internalDate") or 0)
    except (TypeError, ValueError):
        internal_ms = 0

    combined = f"{subject}\n{snippet}\n{body}"

    if is_h1:
        m_subj = _H1_INVITE_SUBJECT_RX.search(subject)
        m_body = _H1_INVITE_BODY_PROG_RX.search(combined)
        m_url = _H1_INVITE_URL_RX.search(combined)
        if not (m_subj or m_body or m_url):
            return None

        program_name = ""
        program_handle = ""
        if m_body:
            program_name = (m_body.group("program") or "").strip()
            program_handle = (m_body.group("handle") or m_body.group("url_handle") or "").strip().lower()
        if not program_name and m_subj:
            program_name = (m_subj.group("program") or "").strip()
        if not program_handle and program_name:
            program_handle = re.sub(r"[^a-z0-9._-]+", "_", program_name.lower()).strip("_")[:64]
        if not program_name:
            program_name = program_handle or "HackerOne Private Program"

        m_exp = _H1_INVITE_EXPIRES_RX.search(combined)
        expires_at = (m_exp.group("exp") or "").strip(" .") if m_exp else ""
        invite_url = m_url.group(0).strip() if m_url else ""

        gh_repos: List[str] = []
        seen_gh: set[str] = set()
        for m_gh in _GH_REPO_URL_RX.finditer(combined):
            slug = (m_gh.group("slug") or "").strip().rstrip(".,;:")
            low_slug = slug.lower()
            if slug and low_slug not in seen_gh and not low_slug.startswith(("features/", "orgs/", "settings/")):
                seen_gh.add(low_slug)
                gh_repos.append(slug)

        return HackerOnePrivateInvite(
            message_id=msg_id or hashlib.sha256(f"h1inv:{program_handle}:{invite_url}".encode("utf-8")).hexdigest()[:12],
            thread_id=thread_id,
            source_platform="hackerone",
            program_name=program_name[:120],
            program_handle=program_handle[:64],
            invitation_url=invite_url,
            expires_at=expires_at[:96],
            received_at=date_hdr[:96],
            internal_date_ms=internal_ms,
            github_repos=gh_repos,
            status="pending_review",
            nda_local_only=True,
        )

    # GitHub private repository collaborator invitation
    if is_gh:
        m_gh_inv = _GH_REPO_INVITE_URL_RX.search(combined)
        if not m_gh_inv and "invited you to collaborate" not in combined.lower():
            return None
        slug = m_gh_inv.group("slug").strip() if m_gh_inv else ""
        if not slug:
            m_any = _GH_REPO_URL_RX.search(combined)
            slug = m_any.group("slug").strip() if m_any else ""
        if not slug:
            return None
        invite_url = m_gh_inv.group(0).strip() if m_gh_inv else f"https://github.com/{slug}/invitations"
        handle = slug.split("/")[-1].strip().lower()[:64]
        return HackerOnePrivateInvite(
            message_id=msg_id or hashlib.sha256(f"ghinv:{slug}".encode("utf-8")).hexdigest()[:12],
            thread_id=thread_id,
            source_platform="github",
            program_name=slug[:120],
            program_handle=handle,
            invitation_url=invite_url,
            expires_at="",
            received_at=date_hdr[:96],
            internal_date_ms=internal_ms,
            github_repos=[slug],
            status="pending_review",
            nda_local_only=True,
        )

    return None


@dataclass
class HackerOneTestingFreezeNotice:
    """Normalized read-only HackerOne program testing-freeze window."""

    message_id: str
    program_handle: str
    program_name: str
    freeze_start_utc: str
    freeze_end_utc: str
    received_at: str
    internal_date_ms: int
    summary: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class HackerOneRoeEmailOverride:
    """Normalized read-only program Rules of Engagement reminder parsed from HackerOne mail."""

    message_id: str
    program_handle: str
    required_headers: List[str] = field(default_factory=list)
    requires_wearehackerone_email: bool = False
    no_third_party_vendors: bool = False
    stop_at_security_boundary: bool = False
    received_at: str = ""
    internal_date_ms: int = 0
    summary: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _parse_h1_datetime_utc(raw_str: str, *, default_year: Optional[int] = None) -> Optional[datetime]:
    """Parses HackerOne email date/time strings (including US/EU/APAC/half-hour TZs & ISO) into UTC `datetime`."""
    s = re.sub(r"\s+", " ", str(raw_str or "").strip()).rstrip(".")
    if not s:
        return None
    norm_iso = s[:-1] + "+00:00" if s.endswith("Z") else s
    try:
        dt_iso = datetime.fromisoformat(norm_iso)
        return dt_iso.replace(tzinfo=timezone.utc) if dt_iso.tzinfo is None else dt_iso.astimezone(timezone.utc)
    except ValueError:
        pass
    try:
        dt_rfc = email.utils.parsedate_to_datetime(s)
        if dt_rfc is not None:
            return dt_rfc.replace(tzinfo=timezone.utc) if dt_rfc.tzinfo is None else dt_rfc.astimezone(timezone.utc)
    except Exception:
        pass

    tz_offset_mins = 0
    m_num_tz = re.search(r"\b(?:UTC|GMT)\s*([+-])\s*(\d{1,2})(?::?(\d{2}))?$", s, re.IGNORECASE)
    if m_num_tz:
        sign = 1 if m_num_tz.group(1) == "+" else -1
        hrs = int(m_num_tz.group(2))
        mins = int(m_num_tz.group(3) or "0")
        tz_offset_mins = sign * (hrs * 60 + mins)
        s = s[: m_num_tz.start()].strip()
    else:
        m_tz = re.search(r"\b([A-Z]{2,4})$", s)
        if m_tz and m_tz.group(1).upper() in _TZ_OFFSETS_MINUTES:
            tz_offset_mins = _TZ_OFFSETS_MINUTES[m_tz.group(1).upper()]
            s = s[: m_tz.start()].strip()

    s = re.sub(r"\bat\s+", "", s, flags=re.IGNORECASE)
    s = re.sub(r"\b(\d{1,2})(?:st|nd|rd|th)\b", r"\1", s, flags=re.IGNORECASE)
    s = re.sub(r"(\d)(AM|PM)\b", r"\1 \2", s, flags=re.IGNORECASE)
    s = re.sub(r"\s+", " ", s).strip()

    tz = timezone(timedelta(minutes=tz_offset_mins))
    for fmt in (
        "%b %d, %Y %I:%M %p",
        "%B %d, %Y %I:%M %p",
        "%b %d %Y %I:%M %p",
        "%B %d %Y %I:%M %p",
        "%b %d, %Y %H:%M",
        "%B %d, %Y %H:%M",
        "%b %d %Y %H:%M",
        "%B %d %Y %H:%M",
        "%d %b %Y %I:%M %p",
        "%d %B %Y %I:%M %p",
        "%d %b, %Y %I:%M %p",
        "%d %B, %Y %I:%M %p",
        "%d %b %Y %H:%M",
        "%d %B %Y %H:%M",
        "%d %b, %Y %H:%M",
        "%d %B, %Y %H:%M",
        "%b %d, %Y",
        "%B %d, %Y",
        "%b %d %Y",
        "%B %d %Y",
        "%d %b %Y",
        "%d %B %Y",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M",
        "%Y-%m-%d %I:%M %p",
        "%Y-%m-%d",
    ):
        try:
            naive = datetime.strptime(s, fmt)
            return naive.replace(tzinfo=tz).astimezone(timezone.utc)
        except ValueError:
            continue

    if default_year is not None:
        # Yearless date (e.g., "Dec 22 7:00 PM" or "22 Dec"): inject `default_year` safely
        for fmt in (
            "%b %d %I:%M %p",
            "%B %d %I:%M %p",
            "%b %d %H:%M",
            "%B %d %H:%M",
            "%d %b %I:%M %p",
            "%d %B %I:%M %p",
            "%d %b %H:%M",
            "%d %B %H:%M",
            "%b %d",
            "%B %d",
            "%d %b",
            "%d %B",
        ):
            try:
                naive = datetime.strptime(f"{default_year} {s}", f"%Y {fmt}")
                return naive.replace(tzinfo=tz).astimezone(timezone.utc)
            except ValueError:
                continue
    return None


def _extract_program_handle_from_h1_message(subject: str, body: str) -> Tuple[str, str]:
    """Extracts `(program_handle, program_name)` from a verified `@hackerone.com` message."""
    m_subj = _PROGRAM_SUBJECT_RX.search(subject)
    if m_subj:
        lbl = m_subj.group(1).strip()
        if lbl.lower() not in ("hackerone", "hacker journey"):
            return re.sub(r"[^a-z0-9._-]+", "_", lbl.lower()).strip("_"), lbl
    for m_url in _H1_PROGRAM_PROFILE_URL_RX.finditer(body):
        cand = (m_url.group("handle") or "").strip().lower()
        if cand and cand not in _NON_PROGRAM_PROFILE_SEGMENTS:
            return cand, cand
    m_lead = re.match(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]{1,48})\s+(?:Year-End|Holiday|Testing\s+Freeze|has\s+a\s+message)", subject, re.IGNORECASE)
    if m_lead:
        name = m_lead.group(1).strip()
        return re.sub(r"[^a-z0-9._-]+", "_", name.lower()).strip("_"), name
    return "", ""


def _extract_deprecated_component_tokens(text: str) -> List[str]:
    """Extracts normalized deprecated SDK/component identifiers from a triage email without poisoning on generic backticks."""
    out: List[str] = []
    seen: set[str] = set()
    src = str(text or "")
    if not _DEPRECATION_NEARBY_RX.search(src):
        return out
    for m in _DEPRECATED_SDK_COMPONENT_RX.finditer(src):
        code_sym = (m.group("code_sym") or "").strip().rstrip(".,;:")
        sdk_name = (m.group("sdk_name") or "").strip().rstrip(".,;:")
        if code_sym:
            sym_low = code_sym.lower()
            if (
                len(code_sym) < 6
                or sym_low in _GENERIC_BACKTICK_STOPWORDS
                or re.fullmatch(r"cwe-\d+", sym_low)
                or re.fullmatch(r"cve-\d{4}-\d+", sym_low)
            ):
                continue
            # Require either a concrete code/package delimiter (::, \, /, (), -sdk/-api/-php/-client/-lib)
            # AND proximity (<= 160 chars) to a deprecation/archival keyword so unrelated backticks never poison.
            is_concrete_sym = bool(
                any(sep in code_sym for sep in ("::", "\\", "/", "()"))
                or re.search(r"[-_](?:sdk|api|php|gem|pkg|lib|client|plugin)\b", sym_low)
            )
            if not is_concrete_sym:
                continue
            win_start = max(0, m.start() - 160)
            win_end = min(len(src), m.end() + 160)
            if not _DEPRECATION_NEARBY_RX.search(src[win_start:win_end]):
                continue
            raw = code_sym
        else:
            raw = sdk_name
        if not raw or len(raw) < 4:
            continue
        if raw.lower() in _GENERIC_BACKTICK_STOPWORDS:
            continue
        key = raw.lower()
        if key not in seen:
            seen.add(key)
            out.append(raw[:96])
    return out[:8]


def parse_h1_testing_freeze_notice(msg: Dict[str, Any]) -> Optional[HackerOneTestingFreezeNotice]:
    """
    Deterministically parses a HackerOne program testing-freeze announcement
    (e.g., Manulife Year-End Testing Freeze) from a read-only `@hackerone.com` message.
    """
    if not isinstance(msg, dict):
        return None
    msg_id = str(msg.get("id") or "").strip()
    snippet = str(msg.get("snippet") or "").strip()
    payload = msg.get("payload") if isinstance(msg.get("payload"), dict) else {}
    headers = _extract_headers_map(payload)
    sender = headers.get("from") or str(msg.get("from") or "")
    subject = headers.get("subject") or str(msg.get("subject") or "")
    date_hdr = headers.get("date") or str(msg.get("date") or "")
    body = _extract_body_from_payload(payload) or str(msg.get("body") or "") or snippet

    if not re.search(r"@(?:[a-z0-9-]+\.)*hackerone\.com\b", sender.lower()):
        return None

    combined = f"{subject}\n{snippet}\n{body}"
    low = combined.lower()
    if "testing freeze" not in low and "all testing against in-scope assets must be paused" not in low:
        return None

    handle, prog_name = _extract_program_handle_from_h1_message(subject, combined)
    if not handle:
        return None

    try:
        internal_ms = int(msg.get("internalDate") or 0)
    except (TypeError, ValueError):
        internal_ms = 0

    anchor_dt: Optional[datetime] = None
    if internal_ms > 0:
        anchor_dt = datetime.fromtimestamp(internal_ms / 1000.0, tz=timezone.utc)
    elif date_hdr:
        anchor_dt = _parse_h1_datetime_utc(date_hdr)
    anchor_year = anchor_dt.year if anchor_dt is not None else datetime.now(timezone.utc).year

    start_iso = ""
    end_iso = ""
    m_win = _FREEZE_WINDOW_RX.search(combined)
    if m_win:
        raw_start = m_win.group("start")
        raw_end = m_win.group("end")
        dt_end = _parse_h1_datetime_utc(raw_end)
        dt_start = _parse_h1_datetime_utc(raw_start)
        if dt_end is None:
            dt_end = _parse_h1_datetime_utc(raw_end, default_year=anchor_year)
        if dt_start is None:
            start_yr = dt_end.year if dt_end is not None else anchor_year
            dt_start = _parse_h1_datetime_utc(raw_start, default_year=start_yr)
            # Handle year-boundary spans like "Dec 22 to Jan 7, 2027"
            if dt_start is not None and dt_end is not None and dt_start > dt_end:
                dt_start = _parse_h1_datetime_utc(raw_start, default_year=dt_end.year - 1)
        elif dt_end is not None and dt_end < dt_start and not re.search(r"\b\d{4}\b", raw_end):
            dt_end = _parse_h1_datetime_utc(raw_end, default_year=dt_start.year + 1)
        if dt_start is not None:
            start_iso = dt_start.isoformat()
        if dt_end is not None:
            end_iso = dt_end.isoformat()

    clean_summary, _ = _scrub_with_redactx_presidio_gliner(subject[:180], enable_ml=False)
    return HackerOneTestingFreezeNotice(
        message_id=msg_id or hashlib.sha256(f"freeze:{handle}:{start_iso}:{end_iso}".encode("utf-8")).hexdigest()[:12],
        program_handle=handle,
        program_name=prog_name or handle,
        freeze_start_utc=start_iso,
        freeze_end_utc=end_iso,
        received_at=date_hdr[:96],
        internal_date_ms=internal_ms,
        summary=clean_summary[:180],
    )


def parse_h1_roe_email_notice(msg: Dict[str, Any]) -> Optional[HackerOneRoeEmailOverride]:
    """
    Deterministically extracts program RoE/attribution reminders from verified `@hackerone.com`
    broadcast messages (e.g. Anthropic Holiday Reminder requiring `X-HackerOne-Handle`).
    """
    if not isinstance(msg, dict):
        return None
    msg_id = str(msg.get("id") or "").strip()
    snippet = str(msg.get("snippet") or "").strip()
    payload = msg.get("payload") if isinstance(msg.get("payload"), dict) else {}
    headers = _extract_headers_map(payload)
    sender = headers.get("from") or str(msg.get("from") or "")
    subject = headers.get("subject") or str(msg.get("subject") or "")
    date_hdr = headers.get("date") or str(msg.get("date") or "")
    body = _extract_body_from_payload(payload) or str(msg.get("body") or "") or snippet

    if not re.search(r"@(?:[a-z0-9-]+\.)*hackerone\.com\b", sender.lower()):
        return None

    combined = f"{subject}\n{snippet}\n{body}"
    low = combined.lower()
    req_hdrs: List[str] = []
    seen_hdrs: set[str] = set()
    for m_h in _ROE_HEADER_NOTICE_RX.finditer(combined):
        h_name = m_h.group(1).strip()
        if h_name.lower() not in seen_hdrs:
            seen_hdrs.add(h_name.lower())
            req_hdrs.append(h_name)

    req_weare = "@wearehackerone" in low
    no_3p = bool(re.search(r"do\s+not\s+test\s+our\s+vendors|3rd\s+parties|third[- ]party", low))
    stop_boundary = bool(re.search(r"once\s+you\s+get\s+past\s+a\s+security\s+boundary,\s+stop", low))
    if not (req_hdrs or req_weare or (no_3p and stop_boundary)):
        return None

    handle, _ = _extract_program_handle_from_h1_message(subject, combined)
    if not handle:
        return None

    try:
        internal_ms = int(msg.get("internalDate") or 0)
    except (TypeError, ValueError):
        internal_ms = 0

    clean_summary, _ = _scrub_with_redactx_presidio_gliner(subject[:180], enable_ml=False)
    return HackerOneRoeEmailOverride(
        message_id=msg_id or hashlib.sha256(f"roe:{handle}:{','.join(req_hdrs)}".encode("utf-8")).hexdigest()[:12],
        program_handle=handle,
        required_headers=req_hdrs,
        requires_wearehackerone_email=req_weare,
        no_third_party_vendors=no_3p,
        stop_at_security_boundary=stop_boundary,
        received_at=date_hdr[:96],
        internal_date_ms=internal_ms,
        summary=clean_summary[:180],
    )


@dataclass
class HackerOneEmailFeedbackEvent:
    """Normalized, secret-scrubbed HackerOne email feedback event for dynamic RL."""

    message_id: str
    thread_id: str
    report_id: str
    program_label: str
    subject: str
    date_header: str
    internal_date_ms: int
    outcome_state: str
    bounty_usd: float
    rl_reward: float
    quarantined: bool
    failure_tags: List[str] = field(default_factory=list)
    scrubbed_excerpt: str = ""
    recommended_action: str = "calibrate"
    deprecated_components: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def classify_h1_email_outcome(subject: str, body: str, snippet: str = "") -> Tuple[str, float, float, bool, List[str]]:
    """
    Deterministically classifies a HackerOne email into `(outcome_state, bounty_usd, rl_reward,
    quarantined, failure_tags)` with zero LLM calls.
    """
    combined = f"{subject}\n{snippet}\n{body}"
    low = combined.lower()

    bounty_usd = 0.0
    m_b = _BOUNTY_USD_RX.search(combined)
    if m_b:
        try:
            bounty_usd = float(m_b.group(1).replace(",", ""))
        except ValueError:
            bounty_usd = 0.0

    # Strict outcome precedence (strongest concrete resolution on THIS report first)
    if bounty_usd > 0.0 or re.search(r"\b(?:awarded\s+(?:you\s+)?a\s+bounty|bounty\s+awarded)\b", low):
        outcome = "bounty_awarded"
    elif re.search(r"\b(?:closed\s+your\s+report[^\n]*?\bas\s+spam|marked\s+as\s+spam|state[^\n]*?to\s+spam)\b", low):
        outcome = "spam"
    elif re.search(r"\b(?:closed\s+your\s+report[^\n]*?\bas\s+duplicate|changed\s+the\s+state[^\n]*?to\s+duplicate|marked[^\n]*?as\s+a?\s*duplicate)\b", low):
        outcome = "duplicate"
    elif re.search(r"\b(?:closed\s+your\s+report[^\n]*?\bas\s+(?:not\s+applicable|n/a)|changed\s+the\s+state[^\n]*?to\s+(?:not\s+applicable|n/a)|not\s+applicable\s*\(n/a\)|closed\s+(?:(?:your\s+)?report[^\n]*?)?as\s+n/a)\b", low):
        outcome = "not_applicable"
    elif re.search(r"\b(?:closed\s+(?:(?:your\s+)?report[^\n]*?)?as\s+informative|changed\s+the\s+state[^\n]*?to\s+informative)\b", low):
        outcome = "informative"
    elif re.search(r"\b(?:closed\s+(?:(?:your\s+)?report[^\n]*?)?as\s+resolved|changed\s+the\s+state[^\n]*?to\s+resolved)\b", low):
        outcome = "resolved"
    elif re.search(r"\b(?:changed\s+the\s+state[^\n]*?to\s+triaged|triaged\s+your\s+report|has\s+been\s+triaged|status\s+changed\s+to\s+triaged)\b", low):
        outcome = "triaged"
    elif re.search(r"\b(?:changed\s+the\s+state[^\n]*?to\s+needs\s+more\s+info|needs\s+more\s+info|requested\s+more\s+information\s+about\s+your\s+report)\b", low):
        outcome = "needs_more_info"
    else:
        outcome = "comment_update"

    failure_tags = [tag for tag, rx in _FAILURE_TAXONOMY_RULES if rx.search(combined)]
    quarantined = outcome == "spam"

    base_r = OUTCOME_REWARDS.get(outcome, 0.0)
    if outcome == "bounty_awarded" and bounty_usd > 0.0:
        # Bounded log10 scaling prevents reward explosion on outlier payouts
        reward = round(base_r + min(4.0, math.log10(1.0 + bounty_usd)), 3)
    else:
        reward = float(base_r)

    return outcome, round(bounty_usd, 2), reward, quarantined, failure_tags


def parse_gmail_h1_message(msg: Dict[str, Any]) -> Optional[HackerOneEmailFeedbackEvent]:
    """
    Parses a Gmail API / `gmail readonly read --json` message object into a redacted
    `HackerOneEmailFeedbackEvent`. Returns None for non-HackerOne messages so personal mail
    is never ingested.
    """
    if not isinstance(msg, dict):
        return None
    msg_id = str(msg.get("id") or "").strip()
    thread_id = str(msg.get("threadId") or msg_id).strip()
    snippet = str(msg.get("snippet") or "").strip()
    payload = msg.get("payload") if isinstance(msg.get("payload"), dict) else {}
    headers = _extract_headers_map(payload)

    sender = headers.get("from") or str(msg.get("from") or "")
    subject = headers.get("subject") or str(msg.get("subject") or "")
    date_hdr = headers.get("date") or str(msg.get("date") or "")
    body = _extract_body_from_payload(payload) or str(msg.get("body") or "") or snippet

    # Strict HackerOne origin verification (sender MUST be @hackerone.com to block untrusted
    # third-party spoofed/prompt-injected emails; never ingest unrelated personal mail!)
    sender_low = sender.lower()
    is_h1 = bool(re.search(r"@(?:[a-z0-9-]+\.)*hackerone\.com\b", sender_low))
    if not is_h1:
        return None

    try:
        internal_ms = int(msg.get("internalDate") or 0)
    except (TypeError, ValueError):
        internal_ms = 0

    m_rep = _REPORT_ID_RX.search(f"{subject}\n{snippet}\n{body}")
    report_id = m_rep.group(1) if m_rep else f"thread_{thread_id[:10]}"

    m_prog = _PROGRAM_SUBJECT_RX.search(subject)
    program_label = m_prog.group(1).strip() if m_prog else "HackerOne"

    outcome, bounty_usd, rl_reward, quarantined, failure_tags = classify_h1_email_outcome(subject, body, snippet)

    if outcome in ("bounty_awarded", "resolved", "triaged"):
        rec_action = "reinforce_positive_archetype"
    elif "substitute_runtime_redirect_mode_mismatch" in failure_tags:
        rec_action = "enforce_target_runtime_fidelity_gate"
    elif "program_testing_freeze_active" in failure_tags:
        rec_action = "enforce_program_testing_freeze_gate"
    elif "offline_outbound_url_rewrite_no_live_authz_impact" in failure_tags:
        rec_action = "enforce_live_api_authz_impact_proof"
    elif "unchained_open_redirect_ineligible" in failure_tags:
        rec_action = "enforce_unchained_open_redirect_gate"
    elif "helper_returns_string_no_sink" in failure_tags:
        rec_action = "enforce_helper_string_deployed_sink_gate"
    elif "stale_checkout_already_fixed_upstream" in failure_tags:
        rec_action = "enforce_latest_upstream_git_pull_gate"
    elif "hardcoded_constant_no_untrusted_taint" in failure_tags:
        rec_action = "enforce_untrusted_taint_and_poc_gate"
    elif "bundled_gem_out_of_scope" in failure_tags:
        rec_action = "enforce_bundled_gem_scope_gate"
    elif "open_source_repo_not_prod_infra" in failure_tags:
        rec_action = "enforce_prod_infra_asset_gate"
    elif "trusted_backend_datastore_not_boundary" in failure_tags:
        rec_action = "enforce_trusted_datastore_boundary_gate"
    elif "kernel_mitigation_or_bounded_primitive" in failure_tags:
        rec_action = "enforce_kernel_mitigation_and_hardware_gate"
    elif "spec_hardening_not_vulnerability" in failure_tags:
        rec_action = "enforce_exploit_sink_gate"
    elif "proxy_rejects_malformed_response" in failure_tags:
        rec_action = "require_differential_proxy_forwarding_proof"
    elif "public_upstream_github_issue_duplicate" in failure_tags:
        rec_action = "enforce_upstream_github_issue_dedup_precheck"
    elif "maintainer_invited_github_pr" in failure_tags or "parser_lenience_or_no_sink" in failure_tags:
        rec_action = "route_to_github_hardening_pr"
    elif "hardware_evidence_missing" in failure_tags:
        rec_action = "enforce_level4_hardware_gate"
    elif "deprecated_or_out_of_scope" in failure_tags:
        rec_action = "enforce_asset_maintenance_gate"
    elif outcome in ("not_applicable", "spam"):
        rec_action = "hard_penalize_and_tighten_boundary_gate"
    elif outcome == "duplicate":
        rec_action = "tighten_dedup_freshness_gate"
    else:
        rec_action = "log_context"

    deprecated_components = (
        _extract_deprecated_component_tokens(f"{subject}\n{body}")
        if "deprecated_or_out_of_scope" in failure_tags
        else []
    )
    clean_subject, _subj_proof = _scrub_with_redactx_presidio_gliner(subject, enable_ml=False)
    clean_subject = clean_subject[:240]
    # NDA Hard Guardrail: never persist full raw email body; keep only ZK-scrubbed 160-char local status note
    clean_excerpt, _body_proof = _scrub_with_redactx_presidio_gliner(snippet or "", enable_ml=False)
    clean_excerpt = clean_excerpt[:160]

    return HackerOneEmailFeedbackEvent(
        message_id=msg_id or hashlib.sha256(clean_subject.encode("utf-8")).hexdigest()[:12],
        thread_id=thread_id,
        report_id=report_id,
        program_label=program_label,
        subject=clean_subject,
        date_header=date_hdr,
        internal_date_ms=internal_ms,
        outcome_state=outcome,
        bounty_usd=bounty_usd,
        rl_reward=rl_reward,
        quarantined=quarantined,
        failure_tags=failure_tags,
        scrubbed_excerpt=clean_excerpt,
        recommended_action=rec_action,
        deprecated_components=deprecated_components,
    )


def find_gmail_cli_executable() -> str:
    """
    Finds the connected Antigravity `gmail` plugin CLI binary without mutating PATH.
    Always prefers the authenticated `gmail` shim on `PATH` (e.g. `plugin_cli_shims`)
    over direct binary paths so Antigravity's OAuth credentials & policy checks work.
    """
    for cand in ("gmail", "gmail.cmd", "gmail.exe", "gmail_go.exe", "gmail_go"):
        found = shutil.which(cand)
        if found:
            return found

    user_home = Path.home()
    # Fallback to standard Antigravity plugin paths when no PATH shim is present
    standard_paths = [
        user_home / ".gemini" / "antigravity" / "bin" / "gmail.cmd",
        user_home / ".gemini" / "config" / "plugins" / "gmail" / "skills" / "gmail" / "scripts" / "gmail.cmd",
    ]
    for p in standard_paths:
        if p.is_file():
            return str(p)

    plugin_bin_dir = user_home / ".gemini" / "antigravity" / "plugin_data" / "gmail" / "bin"
    if plugin_bin_dir.is_dir():
        native_exes = sorted(plugin_bin_dir.glob("gmail*.exe"), reverse=True)
        for p in native_exes:
            if p.is_file():
                return str(p)

    return ""


def fetch_hackerone_emails_via_gmail_cli(
    *,
    query: str = "from:hackerone.com",
    max_messages: int = 30,
    timeout_sec: Optional[float] = None,
    skip_message_ids: Optional[Sequence[str]] = None,
) -> Tuple[List[Dict[str, Any]], Optional[str]]:
    """
    Strictly READ-ONLY fetch of HackerOne notification emails via the connected `gmail` plugin CLI:
      `gmail readonly search <query> --max <N> --json` + `gmail readonly get <id> --json`
      (skipping any already-seen `skip_message_ids` so hourly sync stays fast).
    Falls back to `gmail readonly read <query> --max <N> --json`.
    Never invokes any mutating subcommand (`send`, `trash`, `archive`, `mark-read`, etc.).
    """
    gmail_bin = find_gmail_cli_executable()
    if not gmail_bin:
        return [], "Gmail plugin CLI (`gmail`) not found on PATH. Ensure the Gmail plugin is installed and connected."

    safe_max = max(1, min(100, int(max_messages or 30)))
    safe_query = str(query or "from:hackerone.com").strip()
    if "hackerone" not in safe_query.lower() and not safe_query.lower().startswith("from:github.com"):
        safe_query = f"from:hackerone.com ({safe_query})"

    from engine.host_containment import silent_subprocess_run

    sub_env = dict(os.environ)
    if not sub_env.get("AGY_ACCOUNT"):
        configured_acct = (
            os.environ.get("RFCHUNT_GMAIL_ACCOUNT")
            or os.environ.get("GMAIL_ACCOUNT")
            or ""
        ).strip()
        if configured_acct:
            sub_env["AGY_ACCOUNT"] = configured_acct

    skip_set = {str(mid).strip() for mid in (skip_message_ids or ()) if str(mid or "").strip()}
    total_budget: Optional[float] = max(5.0, float(timeout_sec)) if timeout_sec is not None else None
    deadline: Optional[float] = (time.monotonic() + total_budget) if total_budget is not None else None

    # Fast path: search for message IDs first to minimize latency
    search_argv = [gmail_bin, "readonly", "search", safe_query, "--max", str(safe_max), "--json"]
    try:
        s_proc = silent_subprocess_run(
            search_argv,
            capture_output=True,
            text=True,
            timeout=total_budget,
            env=sub_env,
            check=False,
        )
        if s_proc.returncode != 0:
            err_s = (s_proc.stderr or s_proc.stdout or "").strip()[:300]
            low_s = err_s.lower()
            if any(tok in low_s for tok in ("no credentials", "auth login", "not authenticated", "unauthorized", "invalid_grant")):
                return [], f"Gmail plugin CLI exited {s_proc.returncode}: {err_s}"
        s_raw = (s_proc.stdout or "").strip()
        if s_proc.returncode == 0 and (s_raw.startswith("[") or s_raw.startswith("{")):
            parsed_search = json.loads(s_raw)
            if isinstance(parsed_search, dict) and isinstance(parsed_search.get("messages"), list):
                search_items = parsed_search["messages"]
            elif isinstance(parsed_search, list):
                search_items = parsed_search
            else:
                search_items = []
            if not search_items:
                return [], None
            unseen_ids: List[str] = []
            for item in search_items[:safe_max]:
                msg_id = item.get("id") if isinstance(item, dict) else None
                if not msg_id:
                    continue
                msg_id_str = str(msg_id).strip()
                if not msg_id_str or msg_id_str in skip_set or msg_id_str in unseen_ids:
                    continue
                unseen_ids.append(msg_id_str)
            if not unseen_ids:
                return [], None

            def _fetch_one(mid: str) -> Optional[Dict[str, Any]]:
                rem_t: Optional[float] = 25.0
                if deadline is not None:
                    rem_t = deadline - time.monotonic()
                    if rem_t <= 1.0:
                        return None
                    rem_t = min(25.0, rem_t)
                get_argv = [gmail_bin, "readonly", "get", mid, "--json"]
                try:
                    g_proc = silent_subprocess_run(
                        get_argv,
                        capture_output=True,
                        text=True,
                        timeout=rem_t,
                        env=sub_env,
                        check=False,
                    )
                except Exception:
                    return None
                if g_proc.returncode == 0 and g_proc.stdout.strip().startswith("{"):
                    try:
                        msg_data = json.loads(g_proc.stdout)
                        if isinstance(msg_data, dict):
                            return msg_data
                    except Exception:
                        return None
                return None

            messages_by_id: Dict[str, Dict[str, Any]] = {}
            max_workers = max(1, min(6, len(unseen_ids)))
            if max_workers == 1:
                one_data = _fetch_one(unseen_ids[0])
                if one_data is not None:
                    messages_by_id[unseen_ids[0]] = one_data
            else:
                with ThreadPoolExecutor(max_workers=max_workers) as pool:
                    fut_map = {pool.submit(_fetch_one, mid): mid for mid in unseen_ids}
                    for fut in as_completed(fut_map):
                        mid = fut_map[fut]
                        try:
                            data = fut.result()
                            if data is not None:
                                messages_by_id[mid] = data
                        except Exception:
                            continue
            messages = [messages_by_id[mid] for mid in unseen_ids if mid in messages_by_id]
            if messages:
                return messages, None
    except subprocess.TimeoutExpired:
        return [], "Timed out querying Gmail plugin CLI (search phase)."
    except Exception:
        pass

    rem_fallback: Optional[float] = None
    if deadline is not None:
        rem_fallback = deadline - time.monotonic()
        if rem_fallback <= 1.5:
            return [], "Timed out querying Gmail plugin CLI."

    # Standard batch read fallback
    argv = [gmail_bin, "readonly", "read", safe_query, "--max", str(safe_max), "--json"]
    try:
        proc = silent_subprocess_run(
            argv,
            capture_output=True,
            text=True,
            timeout=rem_fallback,
            env=sub_env,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return [], "Timed out querying Gmail plugin CLI."
    except Exception as exc:
        return [], f"Failed invoking Gmail plugin CLI: {exc}"

    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip()[:300]
        return [], f"Gmail plugin CLI exited {proc.returncode}: {err}"

    raw_out = (proc.stdout or "").strip()
    if not raw_out:
        return [], None
    try:
        parsed = json.loads(raw_out)
    except json.JSONDecodeError as exc:
        return [], f"Invalid JSON from Gmail CLI: {exc}"

    if isinstance(parsed, list):
        return [m for m in parsed if isinstance(m, dict)], None
    if isinstance(parsed, dict):
        if isinstance(parsed.get("messages"), list):
            return [m for m in parsed["messages"] if isinstance(m, dict)], None
        return [parsed], None
    return [], None


GMAIL_READONLY_SCOPE = "https://www.googleapis.com/auth/gmail.readonly"
DEFAULT_STANDALONE_GMAIL_TOKEN_PATH = REPO_ROOT / ".rfchunt" / "gmail_readonly_token.json"


def _encode_b64url(text: str) -> str:
    return base64.urlsafe_b64encode(str(text or "").encode("utf-8", errors="replace")).decode("ascii").rstrip("=")


def _mime_message_to_gmail_dict(msg: email.message.Message, fallback_id: str) -> Dict[str, Any]:
    """
    Converts a standard RFC 5322 `email.message.Message` (from IMAP, `.mbox`, or `.eml`)
    into the exact normalized dict shape expected by `parse_gmail_h1_message()`.
    """
    hdrs: List[Dict[str, str]] = []
    for hname in ("From", "To", "Subject", "Date", "Message-ID", "In-Reply-To"):
        val = msg.get(hname)
        if val is not None:
            hdrs.append({"name": hname, "value": str(val).strip()})

    raw_mid = str(msg.get("Message-ID") or "").strip()
    msg_id = (
        hashlib.sha256(raw_mid.encode("utf-8", errors="replace")).hexdigest()[:24]
        if raw_mid
        else str(fallback_id)
    )
    raw_ref = str(msg.get("In-Reply-To") or raw_mid or fallback_id).strip()
    thread_id = hashlib.sha256(raw_ref.encode("utf-8", errors="replace")).hexdigest()[:24]

    internal_ms = 0
    date_val = str(msg.get("Date") or "").strip()
    if date_val:
        try:
            dt = email.utils.parsedate_to_datetime(date_val)
            if dt is not None:
                internal_ms = int(dt.timestamp() * 1000)
        except Exception:
            internal_ms = 0

    parts: List[Dict[str, Any]] = []
    if msg.is_multipart():
        for part in msg.walk():
            if part.is_multipart():
                continue
            disp = str(part.get_content_disposition() or "").lower()
            if disp == "attachment":
                continue
            ctype = str(part.get_content_type() or "text/plain").lower()
            if ctype not in ("text/plain", "text/html"):
                continue
            payload_bytes = part.get_payload(decode=True)
            if not isinstance(payload_bytes, (bytes, bytearray)):
                continue
            charset = part.get_content_charset() or "utf-8"
            decoded = payload_bytes.decode(charset, errors="replace")
            parts.append({"mimeType": ctype, "body": {"data": _encode_b64url(decoded)}})
    else:
        ctype = str(msg.get_content_type() or "text/plain").lower()
        payload_bytes = msg.get_payload(decode=True)
        if isinstance(payload_bytes, (bytes, bytearray)):
            charset = msg.get_content_charset() or "utf-8"
            decoded = payload_bytes.decode(charset, errors="replace")
        else:
            decoded = str(msg.get_payload() or "")
        parts.append({"mimeType": ctype, "body": {"data": _encode_b64url(decoded)}})

    snippet = ""
    if parts:
        snippet = _decode_b64url(parts[0]["body"]["data"])[:200]

    return {
        "id": msg_id,
        "threadId": thread_id,
        "internalDate": str(internal_ms),
        "snippet": snippet,
        "payload": {
            "headers": hdrs,
            "parts": parts,
        },
    }


def fetch_hackerone_emails_via_imap(
    *,
    host: Optional[str] = None,
    port: Optional[int] = None,
    username: Optional[str] = None,
    password: Optional[str] = None,
    mailbox_name: Optional[str] = None,
    sender_filter: str = "hackerone.com",
    max_messages: int = 30,
    timeout_sec: Optional[float] = None,
) -> Tuple[List[Dict[str, Any]], Optional[str]]:
    """
    Strictly READ-ONLY standalone IMAP4_SSL fetcher (zero Antigravity / zero extra deps).
    Uses IMAP `select(mailbox, readonly=True)` (`EXAMINE`) and `BODY.PEEK[]` so messages
    are NEVER marked as read, modified, moved, or deleted.

    Works with Gmail App Passwords (`imap.gmail.com:993`), Fastmail, Proton Bridge,
    Outlook/Office365, or any RFC 3501 IMAP4_SSL server.
    """
    load_env_file_defaults()
    imap_host = (host or os.environ.get("RFCHUNT_IMAP_HOST") or "imap.gmail.com").strip()
    imap_port = int(port or os.environ.get("RFCHUNT_IMAP_PORT") or 993)
    imap_user = (username or os.environ.get("RFCHUNT_IMAP_USER") or "").strip()
    imap_pass = (password or os.environ.get("RFCHUNT_IMAP_PASSWORD") or "").strip()
    imap_box = (mailbox_name or os.environ.get("RFCHUNT_IMAP_MAILBOX") or "INBOX").strip()

    if not imap_user or not imap_pass:
        return [], (
            "Standalone IMAP credentials missing. Set RFCHUNT_IMAP_USER and RFCHUNT_IMAP_PASSWORD "
            "(e.g. a Gmail App Password in .env.local or shell env)."
        )

    safe_max = max(1, min(100, int(max_messages or 30)))
    safe_sender = re.sub(r'["\\\r\n]', "", str(sender_filter or "hackerone.com")).strip() or "hackerone.com"
    if "hackerone" not in safe_sender.lower():
        safe_sender = "hackerone.com"

    conn: Optional[imaplib.IMAP4_SSL] = None
    try:
        ctx = ssl.create_default_context()
        conn = imaplib.IMAP4_SSL(imap_host, imap_port, ssl_context=ctx, timeout=timeout_sec)
        conn.login(imap_user, imap_pass)
        # Protocol-enforced read-only EXAMINE mode — server rejects any write/delete/flag change
        status_sel, _ = conn.select(imap_box, readonly=True)
        if status_sel != "OK":
            return [], f"IMAP read-only select({imap_box!r}) failed: {status_sel}"

        status_s, data = conn.search(None, "FROM", f'"{safe_sender}"')
        if status_s != "OK" or not data:
            return [], None

        uid_list = [tok for tok in (data[0] or b"").split() if tok]
        selected_ids = list(reversed(uid_list[-safe_max:]))
        messages: List[Dict[str, Any]] = []
        for raw_id in selected_ids:
            # BODY.PEEK[] explicitly avoids setting \Seen flag
            st_f, msg_data = conn.fetch(raw_id, "(BODY.PEEK[])")
            if st_f != "OK" or not msg_data:
                continue
            raw_bytes: Optional[bytes] = None
            for part in msg_data:
                if isinstance(part, tuple) and len(part) >= 2 and isinstance(part[1], (bytes, bytearray)):
                    raw_bytes = bytes(part[1])
                    break
            if not raw_bytes:
                continue
            parsed_msg = email.message_from_bytes(raw_bytes, policy=email_policy.default)
            messages.append(_mime_message_to_gmail_dict(parsed_msg, f"imap_{raw_id.decode('ascii', 'ignore')}"))
        return messages, None
    except Exception as exc:
        return [], f"Standalone IMAP read-only sync failed ({imap_host}:{imap_port}): {exc}"
    finally:
        if conn is not None:
            try:
                conn.logout()
            except Exception:
                pass


ALLOWED_GMAIL_READONLY_SCOPES = frozenset({GMAIL_READONLY_SCOPE, "gmail.readonly"})
_FORBIDDEN_GMAIL_WRITE_MARKERS = (
    "gmail.send",
    "gmail.modify",
    "gmail.compose",
    "gmail.insert",
    "gmail.labels",
    "gmail.settings",
    "mail.google.com",
)


def validate_gmail_readonly_scopes(raw_scope: Any) -> List[str]:
    """
    Fails closed unless `raw_scope` proves strictly `gmail.readonly` with zero
    send/modify/compose/insert/full-mail permissions.
    """
    if isinstance(raw_scope, (list, tuple, set)):
        tokens = [str(s).strip() for s in raw_scope if str(s).strip()]
    elif isinstance(raw_scope, str):
        tokens = [s.strip() for s in re.split(r"[\s,]+", raw_scope) if s.strip()]
    else:
        tokens = []

    if not tokens:
        raise PermissionError(
            "Gmail OAuth token is missing required scope; strictly requires "
            f"'{GMAIL_READONLY_SCOPE}'."
        )

    for tok in tokens:
        low = tok.lower()
        if any(bad in low for bad in _FORBIDDEN_GMAIL_WRITE_MARKERS) or tok not in ALLOWED_GMAIL_READONLY_SCOPES:
            raise PermissionError(
                f"Refusing non-readonly Gmail OAuth scope {tok!r} (all={tokens!r}); "
                f"strictly requires only '{GMAIL_READONLY_SCOPE}'."
            )
    return tokens


def _verify_gmail_access_token_scope(
    access_token: str,
    *,
    timeout_sec: Optional[float] = None,
) -> Tuple[bool, Optional[str]]:
    """Verifies an env-var Gmail access token via GET-only Google OAuth2 `tokeninfo`."""
    tok = str(access_token or "").strip()
    if not tok:
        return False, "Missing Gmail access token for tokeninfo scope verification."
    qs = urllib.parse.urlencode({"access_token": tok})
    req = urllib.request.Request(
        f"https://oauth2.googleapis.com/tokeninfo?{qs}",
        headers={"Accept": "application/json"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
            info = json.loads(resp.read().decode("utf-8", errors="replace"))
        if not isinstance(info, dict):
            return False, "Invalid Google tokeninfo response payload."
        raw_scope = info.get("scope") if "scope" in info else info.get("scopes")
        validate_gmail_readonly_scopes(raw_scope)
        return True, None
    except PermissionError as exc:
        return False, str(exc)
    except Exception as exc:
        return False, f"Failed to verify gmail.readonly scope via Google tokeninfo (fail-closed): {exc}"


def _load_gmail_api_token_bundle(token_file: Optional[Union[str, Path]] = None) -> Dict[str, str]:
    load_env_file_defaults()
    bundle: Dict[str, str] = {}
    tf = Path(token_file) if token_file else Path(
        os.environ.get("RFCHUNT_GMAIL_TOKEN_FILE") or str(DEFAULT_STANDALONE_GMAIL_TOKEN_PATH)
    )
    if tf.is_file():
        raw = json.loads(tf.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            if raw.get("access_token") or raw.get("refresh_token"):
                raw_scope = raw.get("scope") if "scope" in raw else raw.get("scopes")
                validated_scopes = validate_gmail_readonly_scopes(raw_scope)
                bundle["scope"] = " ".join(validated_scopes)
            for k in ("access_token", "refresh_token", "client_id", "client_secret", "token_uri"):
                if raw.get(k):
                    bundle[k] = str(raw[k]).strip()
    env_override = False
    for env_k, key in (
        ("RFCHUNT_GMAIL_ACCESS_TOKEN", "access_token"),
        ("RFCHUNT_GMAIL_REFRESH_TOKEN", "refresh_token"),
        ("RFCHUNT_GMAIL_CLIENT_ID", "client_id"),
        ("RFCHUNT_GMAIL_CLIENT_SECRET", "client_secret"),
    ):
        val = os.environ.get(env_k, "").strip()
        if val:
            bundle[key] = val
            if env_k in ("RFCHUNT_GMAIL_ACCESS_TOKEN", "RFCHUNT_GMAIL_REFRESH_TOKEN"):
                env_override = True
    if env_override:
        bundle["_env_token_override"] = "1"
        bundle.pop("scope", None)
    bundle.setdefault("token_uri", "https://oauth2.googleapis.com/token")
    bundle["_token_file"] = str(tf)
    return bundle


def _refresh_gmail_api_access_token(bundle: Dict[str, str], *, timeout_sec: Optional[float] = None) -> Tuple[str, Optional[str]]:
    token_uri = bundle.get("token_uri") or "https://oauth2.googleapis.com/token"
    parsed = urllib.parse.urlparse(token_uri)
    if parsed.scheme != "https" or parsed.hostname not in ("oauth2.googleapis.com", "accounts.google.com"):
        return "", f"Blocked non-Google OAuth token URI: {token_uri!r}"

    form = urllib.parse.urlencode(
        {
            "client_id": bundle["client_id"],
            "client_secret": bundle["client_secret"],
            "refresh_token": bundle["refresh_token"],
            "grant_type": "refresh_token",
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        token_uri,
        data=form,
        headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
        raw_scope = data.get("scope") if isinstance(data, dict) and "scope" in data else (
            data.get("scopes") if isinstance(data, dict) else None
        )
        validate_gmail_readonly_scopes(raw_scope)
        tok = str(data.get("access_token") or "").strip()
        if not tok:
            return "", "Google OAuth token refresh response did not contain access_token."
        return tok, None
    except PermissionError as exc:
        return "", str(exc)
    except Exception as exc:
        return "", f"Google OAuth2 token refresh failed: {exc}"


def fetch_hackerone_emails_via_gmail_api(
    *,
    query: str = "from:hackerone.com",
    max_messages: int = 30,
    token_file: Optional[Union[str, Path]] = None,
    timeout_sec: Optional[float] = None,
) -> Tuple[List[Dict[str, Any]], Optional[str]]:
    """
    Strictly READ-ONLY standalone Google Gmail REST API v1 client (pure Python stdlib
    `urllib.request` — zero Antigravity, zero external pip packages).
    Performs ONLY `GET /gmail/v1/users/me/messages` and `GET /gmail/v1/users/me/messages/{id}`
    under `https://www.googleapis.com/auth/gmail.readonly`.
    """
    bundle = _load_gmail_api_token_bundle(token_file=token_file)
    access_token = bundle.get("access_token", "")
    has_refresh = bool(bundle.get("refresh_token") and bundle.get("client_id") and bundle.get("client_secret"))
    refreshed_now = False
    if not access_token and has_refresh:
        access_token, ref_err = _refresh_gmail_api_access_token(bundle, timeout_sec=timeout_sec)
        if ref_err:
            return [], ref_err
        refreshed_now = True
    if not access_token:
        return [], (
            "Standalone Gmail REST API credentials missing. Set RFCHUNT_GMAIL_ACCESS_TOKEN, "
            "or RFCHUNT_GMAIL_CLIENT_ID/SECRET/REFRESH_TOKEN, or run `rfchunt --art-gmail-auth`."
        )
    if bundle.get("_env_token_override") == "1" and not refreshed_now:
        ok_scope, scope_err = _verify_gmail_access_token_scope(access_token, timeout_sec=timeout_sec)
        if not ok_scope:
            return [], scope_err

    safe_max = max(1, min(100, int(max_messages or 30)))
    safe_query = str(query or "from:hackerone.com").strip()
    if "hackerone" not in safe_query.lower() and not safe_query.lower().startswith("from:github.com"):
        safe_query = f"from:hackerone.com ({safe_query})"

    def _api_get(path_and_query: str, tok: str) -> Dict[str, Any]:
        url = f"https://gmail.googleapis.com/gmail/v1/users/me/{path_and_query}"
        req = urllib.request.Request(
            url,
            headers={"Authorization": f"Bearer {tok}", "Accept": "application/json"},
            method="GET",
        )
        with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
            return json.loads(resp.read().decode("utf-8", errors="replace"))

    try:
        list_qs = urllib.parse.urlencode({"q": safe_query, "maxResults": str(safe_max)})
        try:
            listing = _api_get(f"messages?{list_qs}", access_token)
        except urllib.error.HTTPError as he:
            if he.code == 401 and has_refresh:
                access_token, ref_err = _refresh_gmail_api_access_token(bundle, timeout_sec=timeout_sec)
                if ref_err:
                    return [], ref_err
                listing = _api_get(f"messages?{list_qs}", access_token)
            else:
                raise

        msg_stubs = listing.get("messages") or []
        out: List[Dict[str, Any]] = []
        for stub in msg_stubs[:safe_max]:
            mid = str((stub or {}).get("id") or "").strip()
            if not mid or not re.fullmatch(r"[A-Za-z0-9_-]{4,128}", mid):
                continue
            detail = _api_get(f"messages/{urllib.parse.quote(mid, safe='')}?format=full", access_token)
            if isinstance(detail, dict):
                out.append(detail)
        return out, None
    except Exception as exc:
        return [], f"Standalone Gmail REST API read-only fetch failed: {exc}"


def run_standalone_gmail_oauth_setup(
    client_secrets_path: Union[str, Path],
    *,
    token_file: Optional[Union[str, Path]] = None,
    timeout_sec: float = 180.0,
    open_browser: bool = True,
) -> Dict[str, Any]:
    """
    Standalone CLI interactive OAuth2 loopback authorization helper (zero Antigravity).
    Requests ONLY `https://www.googleapis.com/auth/gmail.readonly` and saves the local
    refreshable token JSON to `.rfchunt/gmail_readonly_token.json` (or `--art-gmail-token-file`).
    """
    cs_path = Path(client_secrets_path)
    if not cs_path.is_file():
        return {"status": "error", "error": f"OAuth client secrets JSON not found: {cs_path}"}
    try:
        raw = json.loads(cs_path.read_text(encoding="utf-8"))
        cfg = raw.get("installed") or raw.get("web") or raw
        client_id = str(cfg.get("client_id") or "").strip()
        client_secret = str(cfg.get("client_secret") or "").strip()
        auth_uri = str(cfg.get("auth_uri") or "https://accounts.google.com/o/oauth2/v2/auth").strip()
        token_uri = str(cfg.get("token_uri") or "https://oauth2.googleapis.com/token").strip()
        if not client_id or not client_secret:
            return {"status": "error", "error": "client_secrets JSON must contain client_id and client_secret."}
    except Exception as exc:
        return {"status": "error", "error": f"Failed parsing client secrets JSON: {exc}"}

    state_token = secrets.token_urlsafe(24)
    result_box: Dict[str, str] = {}
    done_ev = threading.Event()

    class _CallbackHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed.query)
            if (qs.get("state") or [""])[0] != state_token:
                self.send_response(400)
                self.end_headers()
                self.wfile.write(b"State mismatch. Please retry rfchunt --art-gmail-auth.")
                return
            if qs.get("error"):
                result_box["error"] = str(qs["error"][0])
            elif qs.get("code"):
                result_box["code"] = str(qs["code"][0])
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.end_headers()
            self.wfile.write(b"RFCHunt standalone Gmail read-only authorization received. You may close this tab.")
            done_ev.set()

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    server = http.server.HTTPServer(("127.0.0.1", 0), _CallbackHandler)
    port = server.server_address[1]
    redirect_uri = f"http://127.0.0.1:{port}/callback"
    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()

    auth_qs = urllib.parse.urlencode(
        {
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "scope": GMAIL_READONLY_SCOPE,
            "access_type": "offline",
            "prompt": "consent",
            "state": state_token,
        }
    )
    auth_url = f"{auth_uri}?{auth_qs}"
    try:
        if open_browser:
            webbrowser.open(auth_url)
        else:
            print(f"[*] Open this URL in your browser to authorize gmail.readonly:\n    {auth_url}")
        if not done_ev.wait(timeout=timeout_sec):
            return {"status": "timeout", "auth_url": auth_url, "error": "Timed out waiting for OAuth callback."}
    finally:
        server.shutdown()
        server.server_close()

    if result_box.get("error") or not result_box.get("code"):
        return {"status": "error", "error": result_box.get("error") or "Missing OAuth authorization code."}

    form = urllib.parse.urlencode(
        {
            "code": result_box["code"],
            "client_id": client_id,
            "client_secret": client_secret,
            "redirect_uri": redirect_uri,
            "grant_type": "authorization_code",
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        token_uri,
        data=form,
        headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=None) as resp:
            tok_data = json.loads(resp.read().decode("utf-8", errors="replace"))
    except Exception as exc:
        return {"status": "error", "error": f"Token exchange failed: {exc}"}

    out_path = Path(token_file) if token_file else DEFAULT_STANDALONE_GMAIL_TOKEN_PATH
    out_path.parent.mkdir(parents=True, exist_ok=True)
    saved_obj = {
        "client_id": client_id,
        "client_secret": client_secret,
        "token_uri": token_uri,
        "scope": GMAIL_READONLY_SCOPE,
        "access_token": str(tok_data.get("access_token") or ""),
        "refresh_token": str(tok_data.get("refresh_token") or ""),
    }
    out_path.write_text(json.dumps(saved_obj, indent=2) + "\n", encoding="utf-8")
    if os.name != "nt":
        try:
            os.chmod(out_path, 0o600)
        except OSError:
            pass
    return {
        "status": "completed",
        "scope": GMAIL_READONLY_SCOPE,
        "token_file": str(out_path),
        "has_refresh_token": bool(saved_obj["refresh_token"]),
        "antigravity_required": False,
    }


def fetch_hackerone_emails_from_local_path(
    mail_path: Union[str, Path],
    *,
    max_messages: int = 100,
) -> Tuple[List[Dict[str, Any]], Optional[str]]:
    """
    100% OFFLINE standalone HackerOne email loader supporting:
      - `.mbox` archive files (Google Takeout, Thunderbird, Apple Mail)
      - Single `.eml` file or directory containing `.eml` files
      - Local `.json` / `.jsonl` message exports
    Requires ZERO Antigravity, ZERO network access, and ZERO credentials.
    """
    p = Path(mail_path)
    if not p.exists():
        return [], f"Local mail archive/path does not exist: {p}"

    safe_max = max(1, min(500, int(max_messages or 100)))
    messages: List[Dict[str, Any]] = []

    try:
        if p.is_file():
            suf = p.suffix.lower()
            if suf == ".mbox":
                mbox = mailbox.mbox(str(p))
                try:
                    for idx, raw_msg in enumerate(mbox):
                        if len(messages) >= safe_max:
                            break
                        parsed_msg = email.message_from_bytes(bytes(raw_msg), policy=email_policy.default)
                        messages.append(_mime_message_to_gmail_dict(parsed_msg, f"mbox_{idx}"))
                finally:
                    mbox.close()
                return messages, None
            if suf == ".eml":
                parsed_msg = email.message_from_bytes(p.read_bytes(), policy=email_policy.default)
                return [_mime_message_to_gmail_dict(parsed_msg, f"eml_{p.stem}")], None
            if suf in (".json", ".jsonl"):
                raw_txt = p.read_text(encoding="utf-8", errors="replace").strip()
                if not raw_txt:
                    return [], None
                if suf == ".jsonl":
                    for line in raw_txt.splitlines():
                        if line.strip() and len(messages) < safe_max:
                            obj = json.loads(line)
                            if isinstance(obj, dict):
                                messages.append(obj)
                    return messages, None
                parsed = json.loads(raw_txt)
                if isinstance(parsed, list):
                    return [m for m in parsed[:safe_max] if isinstance(m, dict)], None
                if isinstance(parsed, dict):
                    if isinstance(parsed.get("messages"), list):
                        return [m for m in parsed["messages"][:safe_max] if isinstance(m, dict)], None
                    return [parsed], None
                return [], None
            return [], f"Unsupported local mail file extension: {p.suffix} (use .mbox, .eml, .json, or .jsonl)"

        if p.is_dir():
            files = sorted(
                [f for f in p.rglob("*") if f.is_file() and f.suffix.lower() in (".eml", ".mbox", ".json", ".jsonl")]
            )
            for f in files:
                if len(messages) >= safe_max:
                    break
                sub_msgs, err = fetch_hackerone_emails_from_local_path(f, max_messages=safe_max - len(messages))
                if not err and sub_msgs:
                    messages.extend(sub_msgs)
            return messages[:safe_max], None
    except Exception as exc:
        return [], f"Failed loading local mail archive {p}: {exc}"

    return [], f"Unable to read mail path: {p}"


def fetch_hackerone_outcomes_via_api(
    *,
    max_messages: int = 50,
    timeout_sec: Optional[float] = None,
    workspace_root: Optional[Union[str, Path]] = None,
) -> Tuple[List[Dict[str, Any]], Optional[str]]:
    """
    Zero-plugin, strictly READ-ONLY fallback using the official HackerOne Hacker API v1
    (`GET https://api.hackerone.com/v1/hackers/me/reports`).

    When the Antigravity `gmail` plugin is unavailable (e.g., standalone CLI, headless CI,
    or unauthenticated subprocess), pulls the researcher's own submitted report states
    (`triaged`, `resolved`, `duplicate`, `informative`, `not-applicable`, `spam`, bounty awards)
    directly from HackerOne using `HACKERONE_API_USERNAME` + `HACKERONE_API_TOKEN` and
    normalizes them into `parse_gmail_h1_message()`-compatible dicts.
    """
    load_env_file_defaults()
    try:
        from engine.hackerone_porter import HackerOneApiClient
    except Exception as exc:
        return [], f"HackerOneApiClient unavailable: {exc}"

    client_kwargs: Dict[str, Any] = {
        "workspace_root": Path(workspace_root) if workspace_root else REPO_ROOT,
    }
    if timeout_sec is not None:
        client_kwargs["timeout_sec"] = max(5.0, float(timeout_sec))
    client = HackerOneApiClient(**client_kwargs)
    if not client.has_credentials:
        return [], "HackerOne API credentials not configured (HACKERONE_API_USERNAME / HACKERONE_API_TOKEN)."

    safe_max = max(1, min(100, int(max_messages or 50)))
    page_size = min(100, max(25, safe_max))
    collected: List[Dict[str, Any]] = []
    page_num = 1

    state_phrase_map: Dict[str, str] = {
        "triaged": "changed the state to triaged (triaged your report)",
        "resolved": "closed your report as resolved",
        "duplicate": "closed your report as duplicate",
        "informative": "closed your report as informative",
        "not-applicable": "closed your report as not applicable",
        "not_applicable": "closed your report as not applicable",
        "spam": "closed your report as spam",
        "needs-more-info": "needs more info",
        "new": "report submitted",
    }

    try:
        while len(collected) < safe_max and page_num <= 4:
            data = client._request_json(
                f"hackers/me/reports?page[size]={page_size}&page[number]={page_num}",
                method="GET",
            )
            items = data.get("data") if isinstance(data, dict) else None
            if not isinstance(items, list) or not items:
                break
            for item in items:
                if len(collected) >= safe_max:
                    break
                if not isinstance(item, dict):
                    continue
                rep_id = str(item.get("id") or "").strip()
                attrs = item.get("attributes") if isinstance(item.get("attributes"), dict) else {}
                rels = item.get("relationships") if isinstance(item.get("relationships"), dict) else {}
                prog_rel = (rels.get("program") or {}).get("data") if isinstance(rels.get("program"), dict) else {}
                prog_attrs = prog_rel.get("attributes") if isinstance(prog_rel, dict) and isinstance(prog_rel.get("attributes"), dict) else {}
                prog_handle = str(
                    prog_attrs.get("handle")
                    or attrs.get("program_handle")
                    or "HackerOne"
                ).strip() or "HackerOne"

                title = str(attrs.get("title") or f"Report #{rep_id}").strip()
                raw_state = str(attrs.get("state") or "new").strip().lower()
                bounty_awarded_at = str(attrs.get("bounty_awarded_at") or "").strip()
                bounty_total = 0.0
                bounties_rel = (rels.get("bounties") or {}).get("data") if isinstance(rels.get("bounties"), dict) else None
                if isinstance(bounties_rel, list):
                    for b in bounties_rel:
                        if isinstance(b, dict):
                            b_attrs = b.get("attributes") if isinstance(b.get("attributes"), dict) else {}
                            try:
                                bounty_total += float(b_attrs.get("amount") or 0.0)
                            except (TypeError, ValueError):
                                pass

                phrase = state_phrase_map.get(raw_state, f"status update: {raw_state}")
                if bounty_total > 0.0:
                    phrase = f"awarded a bounty of ${bounty_total:.2f}; {phrase}"
                elif bounty_awarded_at:
                    phrase = f"bounty awarded; {phrase}"

                ts_str = str(
                    attrs.get("closed_at")
                    or attrs.get("bounty_awarded_at")
                    or attrs.get("triaged_at")
                    or attrs.get("created_at")
                    or ""
                ).strip()
                internal_ms = 0
                if ts_str:
                    try:
                        dt = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
                        internal_ms = int(dt.timestamp() * 1000)
                    except Exception:
                        internal_ms = 0

                msg_id = f"h1api_{rep_id}_{raw_state}_{int(round(bounty_total))}" if rep_id else f"h1api_{len(collected)}"
                subj = f"[{prog_handle}] #{rep_id}: {title}" if rep_id else f"[{prog_handle}] {title}"
                collected.append(
                    {
                        "id": msg_id,
                        "threadId": f"h1api_thread_{rep_id or len(collected)}",
                        "internalDate": str(internal_ms),
                        "snippet": f"HackerOne API state={raw_state}: {phrase}",
                        "payload": {
                            "headers": [
                                {"name": "From", "value": "no-reply@hackerone.com"},
                                {"name": "Subject", "value": subj},
                                {"name": "Date", "value": ts_str},
                            ],
                            "body": {"data": _encode_b64url(f"{subj}\n{phrase}")},
                        },
                    }
                )
            if len(items) < page_size:
                break
            page_num += 1
        return collected, None
    except Exception as exc:
        return [], f"HackerOne Hacker API v1 read-only outcome fallback failed: {exc}"


def fetch_hackerone_outcomes_from_local_ticket_db(
    ticket_store_db_path: Optional[Union[str, Path]] = None,
    *,
    reports_dir: Union[str, Path] = "reports",
    max_messages: int = 50,
) -> Tuple[List[Dict[str, Any]], Optional[str]]:
    """
    Zero-network, zero-plugin fallback reading terminal HackerOne outcomes already recorded
    in local SQLite `hackerone_tickets.db` (`triaged`, `resolved`, `duplicate`, `informative`,
    `not_applicable`, `spam`).
    """
    db_p = (
        Path(ticket_store_db_path)
        if ticket_store_db_path
        else (Path(reports_dir) / "hackerone" / "hackerone_tickets.db")
    )
    if not db_p.is_file():
        return [], f"Local ticket store not found: {db_p}"

    terminal_map: Dict[str, str] = {
        "triaged": "changed the state to triaged (triaged your report)",
        "resolved": "closed your report as resolved",
        "duplicate": "closed your report as duplicate",
        "informative": "closed your report as informative",
        "not_applicable": "closed your report as not applicable",
        "spam": "closed your report as spam",
    }
    safe_max = max(1, min(100, int(max_messages or 50)))
    try:
        from engine.hackerone_porter import HackerOneTicketStore

        store = HackerOneTicketStore(db_path=db_p)
        tickets = store.list_tickets(limit=500)
        out: List[Dict[str, Any]] = []
        for t in tickets:
            if len(out) >= safe_max:
                break
            st = str(t.get("state") or "").strip().lower()
            if st not in terminal_map:
                continue
            prog = str(t.get("program_handle") or "HackerOne").strip() or "HackerOne"
            rid = str(t.get("remote_report_id") or "").lstrip("#").strip()
            did = str(t.get("draft_id") or "").strip()
            title = str(t.get("title") or did or "Local Ticket").strip()
            bounty_usd = float(t.get("bounty_amount_usd") or 0.0)
            phrase = terminal_map[st]
            if bounty_usd > 0.0:
                phrase = f"awarded a bounty of ${bounty_usd:.2f}; {phrase}"
            notes = str(t.get("notes") or "").strip()
            body = f"{phrase}. {notes}".strip()
            ref = f"#{rid}" if rid else did
            out.append(
                {
                    "id": f"h1db_{did or rid}_{st}",
                    "threadId": f"h1db_thread_{rid or did}",
                    "internalDate": "0",
                    "snippet": body[:200],
                    "payload": {
                        "headers": [
                            {"name": "From", "value": "no-reply@hackerone.com"},
                            {"name": "Subject", "value": f"[{prog}] {ref}: {title}"},
                            {"name": "Date", "value": str(t.get("updated_at") or "")},
                        ],
                        "body": {"data": _encode_b64url(body)},
                    },
                }
            )
        if not out:
            return [], "No terminal HackerOne outcomes recorded in local ticket store yet."
        return out, None
    except Exception as exc:
        return [], f"Local ticket store outcome fallback failed: {exc}"


def get_available_email_rl_backends(
    *,
    standalone: Optional[bool] = None,
    mail_path: Optional[Union[str, Path]] = None,
    token_file: Optional[Union[str, Path]] = None,
    reports_dir: Union[str, Path] = "reports",
) -> Dict[str, Any]:
    """Reports all available read-only HackerOne outcome/email RL transports (zero Antigravity required)."""
    load_env_file_defaults()
    strict_standalone = is_standalone_mode(standalone)

    rep_dir = Path(reports_dir) if reports_dir else Path("reports")
    env_mail_path = os.environ.get("RFCHUNT_MAIL_ARCHIVE_PATH", "").strip()
    drop_dir = rep_dir / "rl_calibration" / "mail_drop"
    drop_has_files = bool(
        drop_dir.is_dir()
        and any(f.is_file() and f.suffix.lower() in (".eml", ".mbox", ".json", ".jsonl") for f in drop_dir.iterdir())
    )
    resolved_local_path = (
        Path(mail_path)
        if mail_path and Path(mail_path).exists()
        else (
            Path(env_mail_path)
            if env_mail_path and Path(env_mail_path).exists()
            else (drop_dir if drop_has_files else None)
        )
    )
    local_path_ready = resolved_local_path is not None

    imap_ready = bool(os.environ.get("RFCHUNT_IMAP_USER") and os.environ.get("RFCHUNT_IMAP_PASSWORD"))
    try:
        bundle = _load_gmail_api_token_bundle(token_file=token_file)
        gmail_api_ready = bool(
            bundle.get("access_token")
            or (bundle.get("refresh_token") and bundle.get("client_id") and bundle.get("client_secret"))
        )
    except Exception:
        bundle = {"_token_file": str(token_file or DEFAULT_STANDALONE_GMAIL_TOKEN_PATH)}
        gmail_api_ready = False
    gmail_cli_bin = "" if strict_standalone else find_gmail_cli_executable()
    gmail_cli_ready = bool(gmail_cli_bin)

    h1_api_ready = False
    try:
        from engine.hackerone_porter import HackerOneApiClient

        h1_api_ready = HackerOneApiClient(workspace_root=REPO_ROOT).has_credentials
    except Exception:
        h1_api_ready = bool(os.environ.get("HACKERONE_API_USERNAME") and os.environ.get("HACKERONE_API_TOKEN"))

    cached_priors = load_live_gmail_rl_priors(rep_dir)
    cached_state_ready = bool(
        cached_priors.get("available") and int(cached_priors.get("total_events_ingested", 0) or 0) > 0
    )

    recommended = (
        "local_archive"
        if local_path_ready
        else (
            "imap"
            if imap_ready
            else (
                "gmail_api"
                if gmail_api_ready
                else (
                    "gmail_cli"
                    if gmail_cli_ready
                    else (
                        "hackerone_api"
                        if h1_api_ready
                        else ("cached_rl_state" if cached_state_ready else "local_archive_or_imap_setup_needed")
                    )
                )
            )
        )
    )
    return {
        "antigravity_required": False,
        "standalone_mode": strict_standalone,
        "recommended_source": recommended,
        "backends": {
            "local_mbox_eml": {
                "ready": True,
                "path_provided": local_path_ready,
                "resolved_path": str(resolved_local_path) if resolved_local_path else "",
                "mail_drop_dir": str(drop_dir),
                "offline_capable": True,
                "supported_formats": [".mbox", ".eml", ".json", ".jsonl"],
                "usage": "rfchunt --art-sync-gmail --art-mail-path <archive.mbox|dir>",
            },
            "imap": {
                "ready": imap_ready,
                "readonly_enforced": "IMAP EXAMINE (select readonly=True) + BODY.PEEK[]",
                "host": os.environ.get("RFCHUNT_IMAP_HOST", "imap.gmail.com"),
                "port": int(os.environ.get("RFCHUNT_IMAP_PORT", "993")),
                "env_vars": ["RFCHUNT_IMAP_USER", "RFCHUNT_IMAP_PASSWORD", "RFCHUNT_IMAP_HOST"],
            },
            "gmail_api": {
                "ready": gmail_api_ready,
                "readonly_enforced": GMAIL_READONLY_SCOPE,
                "token_file": bundle.get("_token_file", str(DEFAULT_STANDALONE_GMAIL_TOKEN_PATH)),
                "setup_command": "rfchunt --art-gmail-auth --art-gmail-client-secrets <client_secret.json>",
            },
            "gmail_cli_plugin": {
                "ready": gmail_cli_ready,
                "disabled_by_standalone_mode": strict_standalone,
                "optional_only": True,
            },
            "hackerone_api_fallback": {
                "ready": h1_api_ready,
                "readonly_enforced": "GET https://api.hackerone.com/v1/hackers/me/reports",
                "requires_gmail_plugin": False,
                "env_vars": ["HACKERONE_API_USERNAME", "HACKERONE_API_TOKEN"],
            },
            "cached_rl_state": {
                "ready": cached_state_ready,
                "state_path": str(rep_dir / "rl_calibration" / "gmail_h1_rl_state.json"),
                "total_events_ingested": int(cached_priors.get("total_events_ingested", 0) or 0),
                "offline_capable": True,
            },
        },
    }


class GmailHackerOneRLFeedbackEngine:
    """
    Dynamically ingests real HackerOne triage emails from Gmail into:
      1. OpenPipe ART v0.5.24 GRPO `TrajectoryGroup` JSONL (`reports/art_trajectories/`)
      2. Incremental Bayesian RL calibration state (`reports/rl_calibration/gmail_h1_rl_state.json`)
      3. Dynamic Dream-RSI policy weight adjustments (penalizing observed Informative/N/A failure modes)
    """

    def __init__(
        self,
        *,
        reports_dir: Union[str, Path] = "reports",
        base_model: str = "hf.co/OBLITERATUS/Gemma-4-12B-OBLITERATED:Q4_K_M",
    ) -> None:
        self.reports_dir = Path(reports_dir)
        self.base_model = base_model
        self.art_dir = self.reports_dir / "art_trajectories"
        self.cal_dir = self.reports_dir / "rl_calibration"
        self.state_path = self.cal_dir / "gmail_h1_rl_state.json"
        self.email_rules_path = self.cal_dir / "hackerone_email_rules.json"

    def _load_state(self) -> Dict[str, Any]:
        if self.state_path.is_file():
            try:
                data = json.loads(self.state_path.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    data.setdefault("testing_freezes", [])
                    data.setdefault("program_roe_overrides", {})
                    data.setdefault("deprecated_components", [])
                    data.setdefault("discovered_rules", {})
                    return data
            except Exception:
                pass
        return {
            "schema": "rfchunt_gmail_h1_rl_v1",
            "updated_at_utc": "",
            "seen_message_ids": [],
            "outcome_counts": {},
            "failure_tag_counts": {},
            "program_stats": {},
            "total_bounty_usd": 0.0,
            "total_events_ingested": 0,
            "dream_rsi_weight_adjustments": {},
            "recent_events": [],
            "private_invitations": [],
            "testing_freezes": [],
            "program_roe_overrides": {},
            "deprecated_components": [],
            "discovered_rules": {},
        }

    def _compute_dynamic_weight_adjustments(self, state: Dict[str, Any]) -> Dict[str, float]:
        """
        Computes bounded multiplicative RL calibration weights in `[0.25, 1.75]` driven
        by real observed HackerOne outcomes & failure tags.
        """
        ft = state.get("failure_tag_counts") or {}
        oc = state.get("outcome_counts") or {}
        pos_n = int(oc.get("bounty_awarded", 0)) + int(oc.get("resolved", 0)) + int(oc.get("triaged", 0))
        neg_n = int(oc.get("informative", 0)) + int(oc.get("not_applicable", 0)) + int(oc.get("spam", 0))

        # Balanced Beta(2, 2) posterior + >=0.35 floor prevents class-imbalance over-refusal
        beta_valid_prior = round((2.0 + pos_n) / (4.0 + pos_n + neg_n), 4)
        adj: Dict[str, float] = {
            "empirical_valid_posterior": beta_valid_prior,
            "parser_lenience_weight": round(max(0.35, 1.0 - 0.20 * int(ft.get("parser_lenience_or_no_sink", 0))), 3),
            "helper_string_no_sink_weight": round(max(0.25, 1.0 - 0.35 * int(ft.get("helper_returns_string_no_sink", 0))), 3),
            "unchained_open_redirect_weight": round(max(0.25, 1.0 - 0.50 * int(ft.get("unchained_open_redirect_ineligible", 0))), 3),
            "offline_outbound_path_rewrite_weight": round(max(0.25, 1.0 - 0.50 * int(ft.get("offline_outbound_url_rewrite_no_live_authz_impact", 0))), 3),
            "stale_checkout_weight": round(max(0.25, 1.0 - 0.40 * int(ft.get("stale_checkout_already_fixed_upstream", 0))), 3),
            "hardcoded_constant_weight": round(max(0.25, 1.0 - 0.35 * int(ft.get("hardcoded_constant_no_untrusted_taint", 0))), 3),
            "testing_freeze_weight": round(max(0.25, 1.0 - 0.50 * int(ft.get("program_testing_freeze_active", 0))), 3),
            "proxy_framing_unverified_weight": round(max(0.35, 1.0 - 0.25 * int(ft.get("proxy_rejects_malformed_response", 0))), 3),
            "upstream_github_dup_weight": round(max(0.35, 1.0 - 0.25 * int(ft.get("public_upstream_github_issue_duplicate", 0))), 3),
            "static_kernel_weight": round(max(0.35, 1.0 - 0.25 * int(ft.get("hardware_evidence_missing", 0))), 3),
            "deprecated_asset_weight": round(max(0.35, 1.0 - 0.30 * int(ft.get("deprecated_or_out_of_scope", 0))), 3),
            "bundled_gem_weight": round(max(0.25, 1.0 - 0.50 * int(ft.get("bundled_gem_out_of_scope", 0))), 3),
            "oss_non_prod_weight": round(max(0.25, 1.0 - 0.35 * int(ft.get("open_source_repo_not_prod_infra", 0))), 3),
            "trusted_datastore_weight": round(max(0.25, 1.0 - 0.40 * int(ft.get("trusted_backend_datastore_not_boundary", 0))), 3),
            "kernel_mitigation_weight": round(max(0.25, 1.0 - 0.25 * int(ft.get("kernel_mitigation_or_bounded_primitive", 0))), 3),
            "spec_hardening_weight": round(max(0.35, 1.0 - 0.25 * int(ft.get("spec_hardening_not_vulnerability", 0))), 3),
            "trusted_client_weight": round(max(0.35, 1.0 - 0.25 * int(ft.get("trusted_client_or_as_designed", 0))), 3),
            "duplicate_surface_weight": round(max(0.35, 1.0 - 0.15 * int(ft.get("duplicate_congestion", 0))), 3),
            "verified_runtime_boost": round(min(1.75, 1.0 + 0.15 * pos_n), 3),
        }
        return adj

    def _backfill_ticket_store(
        self,
        events: Sequence[HackerOneEmailFeedbackEvent],
        ticket_store_db_path: Optional[Union[str, Path]] = None,
    ) -> int:
        """
        Backfills structured `{report_id, status, reason_class}` into local SQLite
        `HackerOneTicketStore` without storing any raw email bodies.
        """
        db_p = Path(ticket_store_db_path) if ticket_store_db_path else (self.reports_dir / "hackerone" / "hackerone_tickets.db")
        if not db_p.is_file():
            return 0
        state_map = {
            "bounty_awarded": "resolved",
            "resolved": "resolved",
            "triaged": "triaged",
            "informative": "informative",
            "duplicate": "duplicate",
            "not_applicable": "not_applicable",
        }
        updated = 0
        try:
            from engine.hackerone_porter import HackerOneTicketStore

            store = HackerOneTicketStore(db_path=db_p)
            tickets = store.list_tickets(limit=500)
            by_remote: Dict[str, Dict[str, Any]] = {}
            for t in tickets:
                rid = str(t.get("remote_report_id") or t.get("remote_id") or "").lstrip("#").strip()
                if rid:
                    by_remote[rid] = t
            for ev in events:
                target_state = state_map.get(ev.outcome_state)
                if not target_state:
                    continue
                t_row = by_remote.get(str(ev.report_id).lstrip("#").strip())
                if not t_row:
                    continue
                if str(t_row.get("state") or "").lower() == target_state:
                    continue
                store.transition_state(
                    str(t_row["draft_id"]),
                    target_state,
                    reason=f"Synced from Gmail H1 outcome={ev.outcome_state} tags={','.join(ev.failure_tags)}",
                    remote_report_id=f"#{ev.report_id}",
                )
                updated += 1
        except Exception:
            pass
        return updated

    def sync_and_export(
        self,
        *,
        query: str = "from:hackerone.com",
        max_messages: int = 30,
        messages_override: Optional[Sequence[Dict[str, Any]]] = None,
        offline: Optional[bool] = None,
        write_artifacts: bool = True,
        ticket_store_db_path: Optional[Union[str, Path]] = None,
        mail_source: str = "auto",
        mail_path: Optional[Union[str, Path]] = None,
        token_file: Optional[Union[str, Path]] = None,
        standalone: Optional[bool] = None,
        include_private_invites: bool = True,
    ) -> Dict[str, Any]:
        """
        Ingests HackerOne emails from ANY standalone read-only source (`imap`, `gmail_api`,
        local `.mbox`/`.eml`/`.json` archive, optional `gmail_cli` plugin, or injected
        `messages_override`), updates Bayesian RL calibration state, backfills local SQLite
        `HackerOneTicketStore`, and writes strictly local NDA-airlocked OpenPipe ART
        `TrajectoryGroup` JSONL datasets.
        """
        is_offline = bool(offline if offline is not None else (os.environ.get("RFCHUNT_OFFLINE") == "1"))
        strict_standalone = is_standalone_mode(standalone)
        chosen_source = str(mail_source or "auto").strip().lower()

        if messages_override is not None:
            raw_msgs = list(messages_override)
            fetch_err = None
            source_mode = "injected_messages"
        elif mail_path is not None or chosen_source in ("mbox", "eml", "json", "local"):
            # Local .mbox/.eml/.json ingestion works 100% offline with zero network/credentials
            if not mail_path:
                return {
                    "status": "error",
                    "source_mode": "local_archive",
                    "error": "mail_path is required when mail_source is mbox/eml/json/local.",
                    "events_parsed": 0,
                    "new_events_ingested": 0,
                    "groups_exported": 0,
                    "trajectories_exported": 0,
                }
            raw_msgs, fetch_err = fetch_hackerone_emails_from_local_path(mail_path, max_messages=max_messages)
            source_mode = "local_archive_readonly"
            if fetch_err and not raw_msgs:
                return {
                    "status": "error",
                    "source_mode": source_mode,
                    "error": fetch_err,
                    "events_parsed": 0,
                    "new_events_ingested": 0,
                    "groups_exported": 0,
                    "trajectories_exported": 0,
                }
        elif is_offline:
            return {
                "status": "skipped_offline",
                "source_mode": "offline",
                "events_parsed": 0,
                "new_events_ingested": 0,
                "groups_exported": 0,
                "trajectories_exported": 0,
                "calibration_state": self._load_state(),
            }
        else:
            load_env_file_defaults()
            if chosen_source == "imap":
                raw_msgs, fetch_err = fetch_hackerone_emails_via_imap(max_messages=max_messages)
                source_mode = "imap_readonly"
            elif chosen_source == "gmail_api":
                raw_msgs, fetch_err = fetch_hackerone_emails_via_gmail_api(
                    query=query,
                    max_messages=max_messages,
                    token_file=token_file,
                )
                source_mode = "gmail_rest_api_readonly"
            elif chosen_source == "hackerone_api":
                raw_msgs, fetch_err = fetch_hackerone_outcomes_via_api(max_messages=max_messages)
                source_mode = "hackerone_api_readonly_fallback"
            elif chosen_source == "local_db":
                raw_msgs, fetch_err = fetch_hackerone_outcomes_from_local_ticket_db(
                    ticket_store_db_path=ticket_store_db_path,
                    reports_dir=self.reports_dir,
                    max_messages=max_messages,
                )
                source_mode = "local_ticket_db_fallback"
            elif chosen_source == "gmail_cli":
                if strict_standalone:
                    return {
                        "status": "error",
                        "source_mode": "gmail_cli_blocked_standalone",
                        "error": (
                            "gmail_cli plugin transport is disabled in --standalone / RFCHUNT_STANDALONE=1 mode. "
                            "Use --art-mail-source imap, --art-mail-source gmail_api, --art-mail-source hackerone_api, "
                            "or --art-mail-path <archive.mbox>."
                        ),
                        "events_parsed": 0,
                        "new_events_ingested": 0,
                        "groups_exported": 0,
                        "trajectories_exported": 0,
                    }
                pre_seen = set(str(x) for x in (self._load_state().get("seen_message_ids") or []))
                _cli_kwargs: Dict[str, Any] = {"query": query, "max_messages": max_messages}
                try:
                    if "skip_message_ids" in inspect.signature(fetch_hackerone_emails_via_gmail_cli).parameters:
                        _cli_kwargs["skip_message_ids"] = pre_seen
                except (TypeError, ValueError):
                    pass
                raw_msgs, fetch_err = fetch_hackerone_emails_via_gmail_cli(**_cli_kwargs)
                source_mode = "gmail_cli_readonly"
            else:
                # Auto cascading multi-transport fallback (zero plugin required!):
                #   1. Local archive / mail_drop dir (`RFCHUNT_MAIL_ARCHIVE_PATH` or `reports/rl_calibration/mail_drop/`)
                #   2. Standalone IMAP4_SSL (EXAMINE + BODY.PEEK[])
                #   3. Standalone Gmail REST API v1 (`gmail.readonly`)
                #   4. Optional Antigravity `gmail` plugin CLI (cascades cleanly if unavailable or unauthenticated!)
                #   5. Official HackerOne Hacker API v1 (`GET /v1/hackers/me/reports`) — zero email plugin needed!
                #   6. Local SQLite `hackerone_tickets.db` terminal outcomes (offline zero-credential fallback)
                avail = get_available_email_rl_backends(
                    standalone=strict_standalone,
                    mail_path=mail_path,
                    token_file=token_file,
                    reports_dir=self.reports_dir,
                )
                backends = avail.get("backends") or {}
                attempted_transports: List[Dict[str, str]] = []
                raw_msgs = []
                fetch_err = None
                source_mode = "standalone_unconfigured"

                def _try_transport(mode_name: str, fn: Any) -> bool:
                    nonlocal raw_msgs, fetch_err, source_mode
                    msgs, err = fn()
                    if msgs or not err:
                        raw_msgs = list(msgs or [])
                        fetch_err = None
                        source_mode = mode_name
                        attempted_transports.append({"transport": mode_name, "status": "ok", "count": str(len(raw_msgs))})
                        return True
                    attempted_transports.append({"transport": mode_name, "status": "fallback", "reason": str(err)[:180]})
                    fetch_err = err
                    source_mode = mode_name
                    return False

                resolved_local = str((backends.get("local_mbox_eml") or {}).get("resolved_path") or "").strip()
                succeeded = False
                if resolved_local:
                    succeeded = _try_transport(
                        "local_archive_readonly",
                        lambda: fetch_hackerone_emails_from_local_path(resolved_local, max_messages=max_messages),
                    )
                if not succeeded and (backends.get("imap") or {}).get("ready"):
                    succeeded = _try_transport(
                        "imap_readonly",
                        lambda: fetch_hackerone_emails_via_imap(max_messages=max_messages),
                    )
                if not succeeded and (backends.get("gmail_api") or {}).get("ready"):
                    succeeded = _try_transport(
                        "gmail_rest_api_readonly",
                        lambda: fetch_hackerone_emails_via_gmail_api(
                            query=query,
                            max_messages=max_messages,
                            token_file=token_file,
                        ),
                    )
                if not succeeded and not strict_standalone and (backends.get("gmail_cli_plugin") or {}).get("ready"):
                    pre_seen_auto = set(str(x) for x in (self._load_state().get("seen_message_ids") or []))

                    def _call_gmail_cli_auto() -> Tuple[List[Dict[str, Any]], Optional[str]]:
                        kw: Dict[str, Any] = {"query": query, "max_messages": max_messages}
                        try:
                            if "skip_message_ids" in inspect.signature(fetch_hackerone_emails_via_gmail_cli).parameters:
                                kw["skip_message_ids"] = pre_seen_auto
                        except (TypeError, ValueError):
                            pass
                        return fetch_hackerone_emails_via_gmail_cli(**kw)

                    succeeded = _try_transport("gmail_cli_readonly", _call_gmail_cli_auto)
                if not succeeded and (backends.get("hackerone_api_fallback") or {}).get("ready"):
                    succeeded = _try_transport(
                        "hackerone_api_readonly_fallback",
                        lambda: fetch_hackerone_outcomes_via_api(max_messages=max_messages),
                    )
                if not succeeded:
                    db_msgs, db_err = fetch_hackerone_outcomes_from_local_ticket_db(
                        ticket_store_db_path=ticket_store_db_path,
                        reports_dir=self.reports_dir,
                        max_messages=max_messages,
                    )
                    if db_msgs:
                        raw_msgs = db_msgs
                        fetch_err = None
                        source_mode = "local_ticket_db_fallback"
                        attempted_transports.append({"transport": "local_ticket_db_fallback", "status": "ok", "count": str(len(db_msgs))})
                        succeeded = True
                    else:
                        attempted_transports.append({"transport": "local_ticket_db_fallback", "status": "skipped", "reason": str(db_err or "")[:140]})

                if not succeeded and not fetch_err:
                    fetch_err = (
                        "No standalone HackerOne email/outcome RL transport configured. Choose any plugin-free option: "
                        "(1) Configure HACKERONE_API_USERNAME + HACKERONE_API_TOKEN in .env.local for direct HackerOne API v1 sync; "
                        "(2) Set RFCHUNT_IMAP_USER + RFCHUNT_IMAP_PASSWORD (Gmail App Password) in .env.local; "
                        "(3) Run `rfchunt --art-gmail-auth --art-gmail-client-secrets <client_secret.json>` for Gmail REST API; "
                        "or (4) Drop `.mbox`/`.eml`/`.json` exports in `reports/rl_calibration/mail_drop/` or pass `--art-mail-path`."
                    )

            if fetch_err and not raw_msgs:
                err_payload: Dict[str, Any] = {
                    "status": "error",
                    "source_mode": source_mode,
                    "error": fetch_err,
                    "events_parsed": 0,
                    "new_events_ingested": 0,
                    "groups_exported": 0,
                    "trajectories_exported": 0,
                    "private_invitations": list(self._load_state().get("private_invitations") or []),
                    "new_private_invitations": [],
                }
                if chosen_source == "auto":
                    err_payload["attempted_transports"] = attempted_transports
                return err_payload

        # Supplement with a targeted read-only private-invitation query when live Gmail transport
        # succeeded so recent private HackerOne/GitHub invites are never pushed off page 1 by triage mail.
        if (
            include_private_invites
            and messages_override is None
            and not is_offline
            and source_mode in ("gmail_cli_readonly", "gmail_rest_api_readonly")
        ):
            seen_raw_ids = {str(m.get("id") or "") for m in raw_msgs if isinstance(m, dict) and m.get("id")}
            prev_inv_state = self._load_state()
            seen_inv_ids = set(seen_raw_ids)
            for existing_inv in prev_inv_state.get("private_invitations") or ():
                if isinstance(existing_inv, dict) and existing_inv.get("message_id"):
                    seen_inv_ids.add(str(existing_inv["message_id"]))
            for inv_query in ("from:hackerone.com invited", "from:github.com invited"):
                try:
                    if source_mode == "gmail_cli_readonly":
                        inv_kw: Dict[str, Any] = {
                            "query": inv_query,
                            "max_messages": 10,
                            "timeout_sec": None,
                        }
                        try:
                            if "skip_message_ids" in inspect.signature(fetch_hackerone_emails_via_gmail_cli).parameters:
                                inv_kw["skip_message_ids"] = seen_inv_ids
                        except (TypeError, ValueError):
                            pass
                        inv_msgs, _inv_err = fetch_hackerone_emails_via_gmail_cli(**inv_kw)
                    else:
                        inv_msgs, _inv_err = fetch_hackerone_emails_via_gmail_api(
                            query=inv_query,
                            max_messages=10,
                            token_file=token_file,
                        )
                    for im in inv_msgs or []:
                        if not isinstance(im, dict):
                            continue
                        imid = str(im.get("id") or "")
                        if imid and imid in seen_raw_ids:
                            continue
                        if imid:
                            seen_raw_ids.add(imid)
                            seen_inv_ids.add(imid)
                        raw_msgs.append(im)
                except Exception:
                    continue

        events: List[HackerOneEmailFeedbackEvent] = []
        parsed_invites: List[HackerOnePrivateInvite] = []
        parsed_freezes: List[HackerOneTestingFreezeNotice] = []
        parsed_roe_overrides: List[HackerOneRoeEmailOverride] = []
        for m in raw_msgs:
            inv = parse_h1_private_invitation(m) if include_private_invites else None
            if inv is not None:
                parsed_invites.append(inv)
                # Keep private-program invitations strictly local-only outside RL triage trajectories
                continue
            frz = parse_h1_testing_freeze_notice(m)
            if frz is not None:
                parsed_freezes.append(frz)
            roe = parse_h1_roe_email_notice(m)
            if roe is not None:
                parsed_roe_overrides.append(roe)
            ev = parse_gmail_h1_message(m)
            if ev is not None:
                events.append(ev)

        state = self._load_state()
        seen = set(str(x) for x in (state.get("seen_message_ids") or []))
        new_events: List[HackerOneEmailFeedbackEvent] = []

        # Merge testing-freeze windows deterministically by `(program_handle, freeze_start_utc, freeze_end_utc)`
        merged_freezes_by_key: Dict[str, Dict[str, Any]] = {}
        for item in list(state.get("testing_freezes") or []):
            if not isinstance(item, dict):
                continue
            fk = f"{str(item.get('program_handle') or '').lower()}|{item.get('freeze_start_utc', '')}|{item.get('freeze_end_utc', '')}"
            if fk.strip("|"):
                merged_freezes_by_key[fk] = dict(item)
        new_testing_freezes: List[Dict[str, Any]] = []
        for frz in parsed_freezes:
            frz_dict = frz.to_dict()
            fk = f"{frz.program_handle.lower()}|{frz.freeze_start_utc}|{frz.freeze_end_utc}"
            if fk not in merged_freezes_by_key:
                new_testing_freezes.append(frz_dict)
            merged_freezes_by_key[fk] = frz_dict
        state["testing_freezes"] = sorted(
            merged_freezes_by_key.values(),
            key=lambda d: int(d.get("internal_date_ms") or 0),
            reverse=True,
        )[:50]

        # Merge program RoE email overrides keyed by program_handle
        roe_map: Dict[str, Dict[str, Any]] = {}
        raw_roe_existing = state.get("program_roe_overrides")
        if isinstance(raw_roe_existing, dict):
            for k_prog, v_roe in raw_roe_existing.items():
                if isinstance(v_roe, dict) and str(k_prog).strip():
                    roe_map[str(k_prog).strip().lower()] = dict(v_roe)
        new_roe_overrides: List[Dict[str, Any]] = []
        for roe in parsed_roe_overrides:
            r_handle = roe.program_handle.lower()
            prev_roe = roe_map.get(r_handle)
            merged_hdrs = list(dict.fromkeys([*(prev_roe.get("required_headers") or [] if isinstance(prev_roe, dict) else []), *roe.required_headers]))
            roe_entry = roe.to_dict()
            roe_entry["required_headers"] = merged_hdrs
            if prev_roe != roe_entry:
                new_roe_overrides.append(roe_entry)
            roe_map[r_handle] = roe_entry
        state["program_roe_overrides"] = roe_map

        # Merge dynamically discovered deprecated SDK/component identifiers
        dep_comps: List[str] = list(state.get("deprecated_components") or [])
        dep_seen = {str(x).strip().lower() for x in dep_comps if str(x).strip()}
        for ev in events:
            for comp in ev.deprecated_components:
                c_low = comp.strip().lower()
                if c_low and c_low not in dep_seen:
                    dep_seen.add(c_low)
                    dep_comps.append(comp.strip())
        state["deprecated_components"] = dep_comps[-100:]

        existing_invites_raw = list(state.get("private_invitations") or [])
        existing_invite_keys: set[str] = set()
        merged_invites: List[Dict[str, Any]] = []
        for item in existing_invites_raw:
            if not isinstance(item, dict):
                continue
            k = (
                f"{str(item.get('source_platform') or 'hackerone').lower()}:"
                f"{str(item.get('program_handle') or '').lower()}:"
                f"{str(item.get('invitation_url') or item.get('message_id') or '')}"
            )
            if k not in existing_invite_keys:
                existing_invite_keys.add(k)
                merged_invites.append(item)

        new_private_invitations: List[Dict[str, Any]] = []
        for inv in parsed_invites:
            inv_dict = inv.to_dict()
            k = (
                f"{inv.source_platform.lower()}:"
                f"{inv.program_handle.lower()}:"
                f"{inv.invitation_url or inv.message_id}"
            )
            if k not in existing_invite_keys:
                existing_invite_keys.add(k)
                merged_invites.append(inv_dict)
                new_private_invitations.append(inv_dict)

        merged_invites.sort(key=lambda d: int(d.get("internal_date_ms") or 0), reverse=True)
        state["private_invitations"] = merged_invites[:100]

        for ev in events:
            if ev.message_id in seen:
                continue
            seen.add(ev.message_id)
            new_events.append(ev)
            oc = state.setdefault("outcome_counts", {})
            oc[ev.outcome_state] = int(oc.get(ev.outcome_state, 0)) + 1

            ft = state.setdefault("failure_tag_counts", {})
            for tag in ev.failure_tags:
                ft[tag] = int(ft.get(tag, 0)) + 1

            pstats = state.setdefault("program_stats", {}).setdefault(
                ev.program_label,
                {"total": 0, "positive": 0, "informative": 0, "duplicate": 0, "not_applicable": 0, "bounty_usd": 0.0},
            )
            pstats["total"] = int(pstats.get("total", 0)) + 1
            if ev.outcome_state in ("bounty_awarded", "resolved", "triaged"):
                pstats["positive"] = int(pstats.get("positive", 0)) + 1
            elif ev.outcome_state in ("informative", "duplicate", "not_applicable"):
                pstats[ev.outcome_state] = int(pstats.get(ev.outcome_state, 0)) + 1
            if ev.bounty_usd > 0:
                pstats["bounty_usd"] = round(float(pstats.get("bounty_usd", 0.0)) + ev.bounty_usd, 2)
                state["total_bounty_usd"] = round(float(state.get("total_bounty_usd", 0.0)) + ev.bounty_usd, 2)

        state["seen_message_ids"] = sorted(seen)[-5000:]
        state["total_events_ingested"] = int(state.get("total_events_ingested", 0)) + len(new_events)
        state["updated_at_utc"] = datetime.now(timezone.utc).isoformat()
        state["dream_rsi_weight_adjustments"] = self._compute_dynamic_weight_adjustments(state)
        state["discovered_rules"] = build_discovered_email_rules(state)
        recent = list(state.get("recent_events") or [])
        for ev in new_events:
            recent.append(ev.to_dict())
        state["recent_events"] = recent[-100:]

        tickets_backfilled = (
            self._backfill_ticket_store(events, ticket_store_db_path=ticket_store_db_path)
            if write_artifacts
            else 0
        )

        # Build strictly NDA-safe, local-only OpenPipe ART TrajectoryGroups:
        # NEVER emit raw email body text, private program names, or raw report IDs into RL trajectories!
        # Emit ONLY anonymized structured outcome labels + cryptographic hashes + `nda_local_only=True`.
        by_report: Dict[str, List[HackerOneEmailFeedbackEvent]] = {}
        for ev in events:
            by_report.setdefault(ev.report_id, []).append(ev)

        art_groups: List[Dict[str, Any]] = []
        trajectories_exported = 0
        quarantined_excluded = 0

        for rep_id, rep_events in sorted(by_report.items()):
            rep_hash = hashlib.sha256(f"h1_rep:{rep_id}".encode("utf-8")).hexdigest()[:12]
            prog_hash = hashlib.sha256(f"h1_prog:{rep_events[0].program_label.lower()}".encode("utf-8")).hexdigest()[:10]
            trajs: List[ArtTrajectoryRecord] = []
            for ev in rep_events:
                bounty_tier = (
                    "none"
                    if ev.bounty_usd <= 0
                    else ("high_1k_plus" if ev.bounty_usd >= 1000.0 else "standard_under_1k")
                )
                msgs = [
                    {
                        "role": "system",
                        "content": (
                            "RFCHunt anonymized triage-calibration supervisor (local-only NDA airlock). "
                            "Reinforce verified runtime boundary findings and route parser quirks, unverified "
                            "proxy-rejected framing, missing hardware proof, and upstream GitHub duplicates away "
                            "from paid bounty queues."
                        ),
                    },
                    {
                        "role": "user",
                        "content": (
                            f"Evaluate anonymized triage case program_hash={prog_hash} report_hash={rep_hash} "
                            f"failure_tags={ev.failure_tags or ['none']}."
                        ),
                    },
                    {
                        "role": "assistant",
                        "content": json.dumps(
                            {
                                "outcome_state": ev.outcome_state,
                                "bounty_tier": bounty_tier,
                                "failure_tags": ev.failure_tags,
                                "recommended_action": ev.recommended_action,
                                "nda_raw_email_omitted": True,
                            },
                            sort_keys=True,
                        ),
                    },
                ]
                trajs.append(
                    ArtTrajectoryRecord(
                        messages_and_choices=msgs,
                        reward=ev.rl_reward,
                        metrics={
                            "ground_truth_h1_email": 1.0,
                            "bounty_awarded_flag": 1.0 if ev.bounty_usd > 0 else 0.0,
                            "is_positive_triage": 1.0 if ev.outcome_state in ("bounty_awarded", "resolved", "triaged") else 0.0,
                            "is_informative": 1.0 if ev.outcome_state == "informative" else 0.0,
                            "is_not_applicable": 1.0 if ev.outcome_state == "not_applicable" else 0.0,
                            "is_duplicate": 1.0 if ev.outcome_state == "duplicate" else 0.0,
                            "quarantined": 1.0 if ev.quarantined else 0.0,
                        },
                        metadata={
                            "report_hash": rep_hash,
                            "program_hash": prog_hash,
                            "outcome_state": ev.outcome_state,
                            "bounty_tier": bounty_tier,
                            "failure_tags": ev.failure_tags,
                            "recommended_action": ev.recommended_action,
                            "nda_local_only": True,
                            "redactx_presidio_gliner_scrubbed": True,
                        },
                        logs=[f"gmail_h1_structured_label:{ev.outcome_state} (reward={ev.rl_reward})"],
                        quarantined=ev.quarantined,
                    )
                )
            grp = ArtTrajectoryGroup(
                group_id=f"h1_anon_{rep_hash}",
                scenario_id=f"hackerone_anon:{prog_hash}:{rep_hash}",
                base_model=self.base_model,
                trajectories=trajs,
            )
            exp = grp.to_export_dict(include_quarantined=False)
            exp["nda_local_only"] = True
            exp["contains_raw_email_text"] = False
            art_groups.append(exp)
            trajectories_exported += int(exp["trajectory_count"])
            quarantined_excluded += int(exp["quarantined_count"])

        art_jsonl_path = ""
        if write_artifacts:
            self.cal_dir.mkdir(parents=True, exist_ok=True)
            self.state_path.write_text(json.dumps(state, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            self.email_rules_path.write_text(
                json.dumps(state["discovered_rules"], indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
            if art_groups:
                self.art_dir.mkdir(parents=True, exist_ok=True)
                stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
                out_jsonl = self.art_dir / f"gmail_h1_feedback_{stamp}.art.jsonl"
                with open(out_jsonl, "w", encoding="utf-8") as fh:
                    for g in art_groups:
                        fh.write(json.dumps(g, ensure_ascii=False) + "\n")
                art_jsonl_path = str(out_jsonl)

        return {
            "status": "completed",
            "schema": ART_SCHEMA_VERSION,
            "source_mode": source_mode,
            "nda_local_only": True,
            "raw_email_bodies_omitted_from_rl": True,
            "tickets_backfilled": tickets_backfilled,
            "raw_messages_scanned": len(raw_msgs),
            "events_parsed": len(events),
            "new_events_ingested": len(new_events),
            "groups_exported": len(art_groups),
            "trajectories_exported": trajectories_exported,
            "quarantined_excluded": quarantined_excluded,
            "art_jsonl_path": art_jsonl_path,
            "calibration_state_path": str(self.state_path),
            "email_rules_path": str(self.email_rules_path),
            "outcome_counts": state["outcome_counts"],
            "failure_tag_counts": state["failure_tag_counts"],
            "dream_rsi_weight_adjustments": state["dream_rsi_weight_adjustments"],
            "discovered_rules": state["discovered_rules"],
            "testing_freezes": list(state.get("testing_freezes") or []),
            "new_testing_freezes": new_testing_freezes,
            "program_roe_overrides": dict(state.get("program_roe_overrides") or {}),
            "new_roe_overrides": new_roe_overrides,
            "deprecated_components": list(state.get("deprecated_components") or []),
            "total_bounty_usd": state["total_bounty_usd"],
            "private_invitations": list(state.get("private_invitations") or []),
            "private_invitations_count": len(state.get("private_invitations") or []),
            "new_private_invitations": new_private_invitations,
            "new_private_invitations_count": len(new_private_invitations),
        }


def build_discovered_email_rules(state: Dict[str, Any]) -> Dict[str, Any]:
    """
    Compiles a deterministic, NDA-safe ruleset snapshot from parsed HackerOne
    triage emails, testing-freeze announcements, and RoE reminders for live
    enforcement across `ScanAccuracyGate`, `AssetScopeGate`, `ParserSpecVsSinkGate`,
    `HackerOnePorter`, `DraftQualityGate.lean`, and `Autonomous24x7Hunter`.
    """
    ft = state.get("failure_tag_counts") if isinstance(state.get("failure_tag_counts"), dict) else {}
    freezes = [f for f in (state.get("testing_freezes") or []) if isinstance(f, dict)]
    roe_overrides = state.get("program_roe_overrides") if isinstance(state.get("program_roe_overrides"), dict) else {}
    dep_comps = [str(c).strip() for c in (state.get("deprecated_components") or []) if str(c or "").strip()]

    active_rule_flags: Dict[str, bool] = {
        "enforce_helper_string_no_sink_block": int(ft.get("helper_returns_string_no_sink", 0)) > 0,
        "enforce_unchained_open_redirect_block": int(ft.get("unchained_open_redirect_ineligible", 0)) > 0,
        "enforce_live_api_authz_impact_proof": int(ft.get("offline_outbound_url_rewrite_no_live_authz_impact", 0)) > 0,
        "enforce_deprecated_sdk_block": int(ft.get("deprecated_or_out_of_scope", 0)) > 0 or bool(dep_comps),
        "enforce_latest_upstream_freshness": int(ft.get("stale_checkout_already_fixed_upstream", 0)) > 0,
        "enforce_untrusted_taint_and_poc": int(ft.get("hardcoded_constant_no_untrusted_taint", 0)) > 0,
        "enforce_program_testing_freeze": int(ft.get("program_testing_freeze_active", 0)) > 0 or bool(freezes),
        "enforce_bundled_gem_scope_block": int(ft.get("bundled_gem_out_of_scope", 0)) > 0,
        "enforce_oss_prod_infra_gate": int(ft.get("open_source_repo_not_prod_infra", 0)) > 0,
        "enforce_trusted_datastore_gate": int(ft.get("trusted_backend_datastore_not_boundary", 0)) > 0,
        "enforce_level4_hardware_gate": int(ft.get("hardware_evidence_missing", 0)) > 0,
    }
    return {
        "schema": "rfchunt_hackerone_email_rules_v1",
        "updated_at_utc": str(state.get("updated_at_utc") or datetime.now(timezone.utc).isoformat()),
        "nda_local_only": True,
        "active_rule_flags": active_rule_flags,
        "failure_tag_counts": dict(ft),
        "testing_freezes": freezes,
        "program_roe_overrides": dict(roe_overrides),
        "deprecated_components": dep_comps,
    }


def load_discovered_h1_email_rules(reports_dir: Union[str, Path] = "reports") -> Dict[str, Any]:
    """Reads persisted dynamic HackerOne email rules (falls back to gmail_h1_rl_state.json)."""
    rep_dir = Path(reports_dir)
    rules_path = rep_dir / "rl_calibration" / "hackerone_email_rules.json"
    if rules_path.is_file():
        try:
            data = json.loads(rules_path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
        except Exception:
            pass
    state_path = rep_dir / "rl_calibration" / "gmail_h1_rl_state.json"
    if state_path.is_file():
        try:
            st = json.loads(state_path.read_text(encoding="utf-8"))
            if isinstance(st, dict):
                if isinstance(st.get("discovered_rules"), dict) and st["discovered_rules"]:
                    return dict(st["discovered_rules"])
                return build_discovered_email_rules(st)
        except Exception:
            pass
    return {
        "schema": "rfchunt_hackerone_email_rules_v1",
        "updated_at_utc": "",
        "nda_local_only": True,
        "active_rule_flags": {},
        "failure_tag_counts": {},
        "testing_freezes": [],
        "program_roe_overrides": {},
        "deprecated_components": [],
    }


def is_program_in_testing_freeze(
    program_handle: str,
    *,
    reports_dir: Union[str, Path] = "reports",
    now: Optional[datetime] = None,
    discovered_rules: Optional[Dict[str, Any]] = None,
) -> Optional[Dict[str, Any]]:
    """
    Returns the active testing-freeze record if `program_handle` is currently inside a
    HackerOne program testing freeze window, or `None` when clear.
    """
    handle = str(program_handle or "").strip().lower()
    if not handle:
        return None
    rules = discovered_rules if isinstance(discovered_rules, dict) else load_discovered_h1_email_rules(reports_dir)
    freezes = rules.get("testing_freezes") if isinstance(rules, dict) else None
    if not isinstance(freezes, list) or not freezes:
        return None
    ref_now = now if now is not None else datetime.now(timezone.utc)
    if ref_now.tzinfo is None:
        ref_now = ref_now.replace(tzinfo=timezone.utc)

    for frz in freezes:
        if not isinstance(frz, dict):
            continue
        f_handle = str(frz.get("program_handle") or "").strip().lower()
        if not f_handle:
            continue
        if f_handle != handle and not handle.startswith(f_handle + "_") and not handle.startswith(f_handle + "-"):
            continue
        dt_start = _parse_h1_datetime_utc(str(frz.get("freeze_start_utc") or ""))
        dt_end = _parse_h1_datetime_utc(str(frz.get("freeze_end_utc") or ""))
        if dt_start is not None and dt_end is not None:
            if dt_start <= ref_now <= dt_end:
                return dict(frz)
        elif dt_end is not None:
            if ref_now <= dt_end:
                return dict(frz)
        elif dt_start is not None:
            if dt_start <= ref_now:
                return dict(frz)
        else:
            # Fail-closed on dateless testing-freeze announcements: enforce a bounded
            # 14-day window anchored to message receipt timestamp (or fail closed if no date).
            recv_dt: Optional[datetime] = None
            try:
                ms_val = int(frz.get("internal_date_ms") or 0)
                if ms_val > 0:
                    recv_dt = datetime.fromtimestamp(ms_val / 1000.0, tz=timezone.utc)
            except (TypeError, ValueError):
                recv_dt = None
            if recv_dt is None and frz.get("received_at"):
                recv_dt = _parse_h1_datetime_utc(str(frz.get("received_at") or ""))
            if recv_dt is None:
                return dict(frz)
            if (recv_dt - timedelta(days=1)) <= ref_now <= (recv_dt + timedelta(days=14)):
                return dict(frz)
    return None


def load_live_gmail_rl_priors(reports_dir: Union[str, Path] = "reports") -> Dict[str, Any]:
    """Reads persisted dynamic Gmail HackerOne RL calibration weights and per-program outcomes if present."""
    p = Path(reports_dir) / "rl_calibration" / "gmail_h1_rl_state.json"
    if not p.is_file():
        return {
            "available": False,
            "dream_rsi_weight_adjustments": {},
            "program_stats": {},
            "private_invitations": [],
            "testing_freezes": [],
            "program_roe_overrides": {},
            "deprecated_components": [],
            "discovered_rules": {},
        }
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        discovered = data.get("discovered_rules") if isinstance(data.get("discovered_rules"), dict) else build_discovered_email_rules(data)
        return {
            "available": True,
            "updated_at_utc": data.get("updated_at_utc", ""),
            "total_events_ingested": int(data.get("total_events_ingested", 0)),
            "outcome_counts": data.get("outcome_counts") or {},
            "failure_tag_counts": data.get("failure_tag_counts") or {},
            "program_stats": data.get("program_stats") or {},
            "dream_rsi_weight_adjustments": data.get("dream_rsi_weight_adjustments") or {},
            "private_invitations": list(data.get("private_invitations") or []),
            "testing_freezes": list(data.get("testing_freezes") or []),
            "program_roe_overrides": dict(data.get("program_roe_overrides") or {}),
            "deprecated_components": list(data.get("deprecated_components") or []),
            "discovered_rules": discovered,
        }
    except Exception:
        return {
            "available": False,
            "dream_rsi_weight_adjustments": {},
            "program_stats": {},
            "private_invitations": [],
            "testing_freezes": [],
            "program_roe_overrides": {},
            "deprecated_components": [],
            "discovered_rules": {},
        }


def run_pre_hunt_h1_email_rl_sync(
    *,
    reports_dir: Union[str, Path] = "reports",
    dry_run: bool = False,
    query: str = "from:hackerone.com",
    max_messages: int = 30,
    mail_source: str = "auto",
    mail_path: Optional[Union[str, Path]] = None,
    token_file: Optional[Union[str, Path]] = None,
    standalone: Optional[bool] = None,
    offline: Optional[bool] = None,
) -> Dict[str, Any]:
    """
    Mandatory read-only pre-hunt HackerOne email rule & RL ingestion hook.

    - Invoked BEFORE scanning/hunting in all HackerOne hunt entrypoints (and NEVER
      in regular `general` scans).
    - When `dry_run=True`, performs zero network calls and zero disk writes.
    - Degrades gracefully when `RFCHUNT_OFFLINE=1`, credentials are absent, or
      any transport error occurs so hunting never crashes.
    """
    rep_dir = Path(reports_dir) if reports_dir else Path("reports")
    state_path = rep_dir / "rl_calibration" / "gmail_h1_rl_state.json"
    if dry_run:
        priors = load_live_gmail_rl_priors(rep_dir)
        return {
            "status": "dry_run_skipped",
            "source_mode": "dry_run",
            "read_only": True,
            "events_parsed": 0,
            "new_events_ingested": 0,
            "tickets_backfilled": 0,
            "calibration_state_path": str(state_path),
            "priors": priors,
            "dream_rsi_weight_adjustments": dict(priors.get("dream_rsi_weight_adjustments") or {}),
            "private_invitations": list(priors.get("private_invitations") or []),
            "private_invitations_count": len(priors.get("private_invitations") or []),
            "new_private_invitations": [],
            "new_private_invitations_count": 0,
            "side_effects": {"network_packets_sent": 0, "filesystem_mutations": 0},
        }

    try:
        engine = GmailHackerOneRLFeedbackEngine(reports_dir=rep_dir)
        sync_res = engine.sync_and_export(
            query=query,
            max_messages=max_messages,
            mail_source=mail_source,
            mail_path=mail_path,
            token_file=token_file,
            standalone=standalone,
            offline=offline,
            write_artifacts=True,
        )
        priors = load_live_gmail_rl_priors(rep_dir)
        cal_state = sync_res.get("calibration_state") if isinstance(sync_res.get("calibration_state"), dict) else {}
        weights = dict(
            sync_res.get("dream_rsi_weight_adjustments")
            or cal_state.get("dream_rsi_weight_adjustments")
            or priors.get("dream_rsi_weight_adjustments")
            or {}
        )
        if not priors.get("available") and weights:
            priors = {
                "available": True,
                "updated_at_utc": str(cal_state.get("updated_at_utc") or ""),
                "total_events_ingested": int(cal_state.get("total_events_ingested", 0) or 0),
                "outcome_counts": cal_state.get("outcome_counts") or {},
                "failure_tag_counts": cal_state.get("failure_tag_counts") or {},
                "dream_rsi_weight_adjustments": weights,
            }
        raw_status = str(sync_res.get("status") or "completed")
        if (
            raw_status == "error"
            and priors.get("available")
            and int(priors.get("total_events_ingested", 0) or 0) > 0
        ):
            raw_status = "cached_state_loaded"
        return {
            "status": raw_status,
            "source_mode": str(sync_res.get("source_mode") or mail_source),
            "read_only": True,
            "events_parsed": int(sync_res.get("events_parsed", 0) or 0),
            "new_events_ingested": int(sync_res.get("new_events_ingested", 0) or 0),
            "tickets_backfilled": int(sync_res.get("tickets_backfilled", 0) or 0),
            "calibration_state_path": str(sync_res.get("calibration_state_path") or engine.state_path),
            "email_rules_path": str(sync_res.get("email_rules_path") or engine.email_rules_path),
            "priors": priors,
            "dream_rsi_weight_adjustments": weights,
            "discovered_rules": dict(sync_res.get("discovered_rules") or priors.get("discovered_rules") or {}),
            "testing_freezes": list(sync_res.get("testing_freezes") or priors.get("testing_freezes") or []),
            "program_roe_overrides": dict(sync_res.get("program_roe_overrides") or priors.get("program_roe_overrides") or {}),
            "deprecated_components": list(sync_res.get("deprecated_components") or priors.get("deprecated_components") or []),
            "private_invitations": list(sync_res.get("private_invitations") or priors.get("private_invitations") or []),
            "private_invitations_count": len(sync_res.get("private_invitations") or priors.get("private_invitations") or []),
            "new_private_invitations": list(sync_res.get("new_private_invitations") or []),
            "new_private_invitations_count": len(sync_res.get("new_private_invitations") or []),
            "error": sync_res.get("error"),
        }
    except Exception as exc:
        priors = load_live_gmail_rl_priors(rep_dir)
        return {
            "status": "error_non_fatal",
            "source_mode": str(mail_source or "auto"),
            "read_only": True,
            "events_parsed": 0,
            "new_events_ingested": 0,
            "tickets_backfilled": 0,
            "calibration_state_path": str(state_path),
            "email_rules_path": str(rep_dir / "rl_calibration" / "hackerone_email_rules.json"),
            "priors": priors,
            "dream_rsi_weight_adjustments": dict(priors.get("dream_rsi_weight_adjustments") or {}),
            "discovered_rules": dict(priors.get("discovered_rules") or {}),
            "testing_freezes": list(priors.get("testing_freezes") or []),
            "program_roe_overrides": dict(priors.get("program_roe_overrides") or {}),
            "deprecated_components": list(priors.get("deprecated_components") or []),
            "private_invitations": list(priors.get("private_invitations") or []),
            "private_invitations_count": len(priors.get("private_invitations") or []),
            "new_private_invitations": [],
            "new_private_invitations_count": 0,
            "error": str(exc),
        }


def run_hourly_h1_email_rule_sync_loop(
    *,
    reports_dir: Union[str, Path] = "reports",
    interval_sec: float = 3600.0,
    query: str = "from:hackerone.com",
    max_iterations: int = 0,
    dry_run: bool = False,
    max_messages: int = 40,
    mail_source: str = "auto",
    mail_path: Optional[Union[str, Path]] = None,
    token_file: Optional[Union[str, Path]] = None,
    standalone: Optional[bool] = None,
    offline: Optional[bool] = None,
    stop_event: Optional[threading.Event] = None,
    sleep_fn: Any = None,
) -> Dict[str, Any]:
    """
    Runs a strictly read-only periodic (default hourly = 3600s) HackerOne email
    ingestion & discovered-rule refresh loop until `max_iterations` (0 = forever)
    or `stop_event` / `KeyboardInterrupt`.
    """
    safe_interval = max(1.0, float(interval_sec or 3600.0))
    safe_max_iter = max(0, int(max_iterations or 0))
    sleeper = sleep_fn or time.sleep
    iterations_completed = 0
    last_sync: Dict[str, Any] = {}

    if dry_run:
        last_sync = run_pre_hunt_h1_email_rl_sync(
            reports_dir=reports_dir,
            dry_run=True,
            query=query,
            max_messages=max_messages,
            mail_source=mail_source,
            mail_path=mail_path,
            token_file=token_file,
            standalone=standalone,
            offline=offline,
        )
        return {
            "status": "dry_run_hourly_plan_ready",
            "read_only": True,
            "interval_sec": safe_interval,
            "max_iterations": safe_max_iter,
            "iterations_completed": 0,
            "last_sync": last_sync,
        }

    while True:
        if stop_event is not None and stop_event.is_set():
            break
        last_sync = run_pre_hunt_h1_email_rl_sync(
            reports_dir=reports_dir,
            dry_run=False,
            query=query,
            max_messages=max_messages,
            mail_source=mail_source,
            mail_path=mail_path,
            token_file=token_file,
            standalone=standalone,
            offline=offline,
        )
        iterations_completed += 1
        if safe_max_iter > 0 and iterations_completed >= safe_max_iter:
            break
        if stop_event is not None:
            if stop_event.wait(safe_interval):
                break
        else:
            try:
                sleeper(safe_interval)
            except KeyboardInterrupt:
                break

    return {
        "status": "completed",
        "read_only": True,
        "interval_sec": safe_interval,
        "max_iterations": safe_max_iter,
        "iterations_completed": iterations_completed,
        "last_sync": last_sync,
    }


__all__ = [
    "DEFAULT_STANDALONE_GMAIL_TOKEN_PATH",
    "GMAIL_READONLY_SCOPE",
    "GmailHackerOneRLFeedbackEngine",
    "HackerOneEmailFeedbackEvent",
    "HackerOnePrivateInvite",
    "HackerOneRoeEmailOverride",
    "HackerOneTestingFreezeNotice",
    "OUTCOME_REWARDS",
    "build_discovered_email_rules",
    "classify_h1_email_outcome",
    "fetch_hackerone_emails_from_local_path",
    "fetch_hackerone_emails_via_gmail_api",
    "fetch_hackerone_emails_via_gmail_cli",
    "fetch_hackerone_emails_via_imap",
    "fetch_hackerone_outcomes_from_local_ticket_db",
    "fetch_hackerone_outcomes_via_api",
    "find_gmail_cli_executable",
    "get_available_email_rl_backends",
    "is_program_in_testing_freeze",
    "load_discovered_h1_email_rules",
    "load_live_gmail_rl_priors",
    "parse_gmail_h1_message",
    "parse_h1_private_invitation",
    "parse_h1_roe_email_notice",
    "parse_h1_testing_freeze_notice",
    "run_hourly_h1_email_rule_sync_loop",
    "run_pre_hunt_h1_email_rl_sync",
    "run_standalone_gmail_oauth_setup",
]
