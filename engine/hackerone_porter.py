"""
HackerOne Campaign Finder, RoE Policy Engine & Autonomous HITL Computer-Use Porter (`--hackerone`)
==================================================================================================

Adapts RFCHunt for responsible, Safe-Harbor-compliant vulnerability research and disclosure on
HackerOne (`https://hackerone.com/`) strictly obeying HackerOne's global Code of Conduct and
each individual program's Rules of Engagement (RoE):

  1. Three-Tier Program Rules of Engagement (RoE) Compliance Parser (`parse_hackerone_program_policy`):
     - Tier 1 (`explicitly_prohibited`): Detects programs that forbid automated vulnerability
       scanning or high-volume traffic (e.g., Agoda). Fails closed and BLOCKS all automated live
       scanning to preserve Safe Harbor protections.
     - Tier 2 (`permitted_with_limits_and_attribution`): Extracts program-mandated requests-per-second
       caps (`2..100 rps`, conservative fallback `2.0 rps`) and required researcher attribution
       headers / User-Agent (e.g., `X-HackerOne: <username>`, `X-Bug-Bounty: <username>`).
       Refuses live scanning if a required attribution header lacks the researcher's username.
     - Tier 3 (`in_scope_only_no_redirect_escape`): Enforces strict in-scope/out-of-scope asset
       boundaries and disables cross-scope redirects (`no_out_of_scope_redirects=True`) so scanners
       never follow redirects onto third-party OAuth providers, cloud vendors, or out-of-scope hosts.
  2. Strict Anti-Slop PoC Quality Gate & Zero-PHI Redaction:
     - Enforces HackerOne's Code of Conduct ban on raw scanner logs and unverified AI output:
       refuses Lane 3 `SPECULATIVE_HYPOTHESIS` (`poe_level <= 1` ARTEX/PromptSmuggler guesses),
       requires concrete file/line or wire PoC evidence, tracks SHA-256 fingerprints in a local
       deduplication ledger, and scrubs both secrets AND HIPAA PHI (`<ZK_PII:TYPE:HASH8>`) before export.
  3. Official HackerOne Hacker API v1 Client (`https://api.hackerone.com/v1/hackers/...`):
     - Discovers programs, reads full policy text + structured scopes, and verifies scope compliance
       using `HACKERONE_API_USERNAME` and `HACKERONE_API_TOKEN` (process env or workspace `.env` only).
  4. Interactive HITL Computer-Use Browser & Policy-Aware Autonomous Runner (`--hackerone-auto`):
     - Opens `https://hackerone.com/users/sign_in` in a visible (`headless=False`) Chromium window
       and PAUSES for the human researcher to complete login, 2FA/MFA, and any anti-bot/CAPTCHA
       directly (NEVER solves or bypasses CAPTCHAs or access controls).
     - Autonomously discovers open campaigns, reads & enforces each program's RoE policy, audits
       in-scope open-source `SOURCE_CODE` repos locally (read-only `--all` + `--phi` inside an
       isolated temp directory), requires explicit human approval before any compliant non-destructive
       live check, pre-fills redacted drafts in the browser, and HARD-STOPS before clicking Submit.
  5. Universal `--dry-run` Support:
     - Computes the full RoE compliance plan, rate-limit/header config, eligible/rejected drafts,
       and planned browser/audit steps with zero network requests, zero browser launch, zero git
       clones, and zero ledger/API mutations.
"""

from __future__ import annotations

import base64
from collections import deque
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import hashlib
import json
import mimetypes
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import tempfile
import threading
import time
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Tuple, Union
import urllib.error
import urllib.parse
import urllib.request
import uuid
import webbrowser

from engine.advisory_exporter import _redact_inline_tokens
from engine.epistemic_state import (
    EpistemicStatus,
    _extract_oracles_from_finding,
    attach_epistemic_metadata,
    has_flaky_reproduction,
)
from engine.taint_and_poc_gate import evaluate_taint_and_runtime_poc_gate

HACKERONE_BASE_URL = "https://hackerone.com"
HACKERONE_API_BASE_URL = "https://api.hackerone.com/v1"
HACKERONE_ALLOWED_HOSTS = frozenset({"hackerone.com", "www.hackerone.com", "api.hackerone.com"})
DEFAULT_BUG_HUNT_URL = "https://hackerone.com/opportunities/all"
BUG_BOUNTY_ALLOWED_HOSTS = frozenset(
    {
        "hackerone.com",
        "www.hackerone.com",
        "api.hackerone.com",
        "bugcrowd.com",
        "www.bugcrowd.com",
        "immunefi.com",
        "www.immunefi.com",
        "intigriti.com",
        "app.intigriti.com",
    }
)
ALLOWED_SOURCE_REPO_HOSTS = frozenset({"github.com", "gitlab.com", "bitbucket.org"})

HACKERONE_TICKET_STATES: Tuple[str, ...] = (
    "draft_local",
    "held_cool_off",
    "queued_cooldown",
    "needs_live_poc",
    "hardening_pr_only",
    "do_not_submit",
    "duplicate_risk_hold",
    "informative_prevented",
    "draft_saved_on_site",
    "ready_to_submit",
    "submitted",
    "triaged",
    "needs_more_info",
    "retesting",
    "resolved",
    "bounty_awarded",
    "duplicate",
    "informative",
    "not_applicable",
    "closed",
)
HACKERONE_SUBMITTED_TICKET_STATES = frozenset(
    {
        "submitted",
        "triaged",
        "needs_more_info",
        "retesting",
        "resolved",
        "bounty_awarded",
        "duplicate",
    }
)

_COOL_OFF_ENV_VARS: Tuple[str, ...] = ("RFCHUNT_HACKERONE_COOL_OFF", "HACKERONE_COOL_OFF")

# Strict button label guards: on-site draft save may ONLY click explicit draft-save buttons, NEVER Submit
HACKERONE_SAVE_DRAFT_BUTTON_RX = re.compile(
    r"\b(?:save(?:\s+as)?|create|update)\s+draft\b",
    re.IGNORECASE,
)
HACKERONE_SUBMIT_BUTTON_FORBIDDEN_RX = re.compile(
    r"\b(?:submit|publish|send\s+report|create\s+report|finalize\s+submission)\b",
    re.IGNORECASE,
)
# Strict button label guard for zero-violation gated submission: ONLY explicit Submit Report buttons
HACKERONE_SUBMIT_REPORT_BUTTON_RX = re.compile(
    r"^\s*(?:submit(?:\s+report)?|send\s+report)\s*$",
    re.IGNORECASE,
)
HACKERONE_NON_SUBMIT_ACTION_RX = re.compile(
    r"\b(?:(?:save(?:\s+as)?|create|update)\s+draft|delete|discard|cancel|close|remove|withdraw|back)\b",
    re.IGNORECASE,
)

# Read-only detection of HackerOne cool-off / cooldown / submission restriction notices
HACKERONE_COOL_OFF_BANNER_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"cool[- ]?off(?:\s+period)?", re.IGNORECASE),
    re.compile(r"cooldown(?:\s+period)?", re.IGNORECASE),
    re.compile(r"submission\s+limit(?:\s+reached)?", re.IGNORECASE),
    re.compile(r"(?:temporarily\s+)?(?:restricted|paused|blocked)\s+from\s+submitting", re.IGNORECASE),
    re.compile(r"cannot\s+submit\s+(?:new\s+)?reports?\s+(?:right\s+now|until|at\s+this\s+time)", re.IGNORECASE),
    re.compile(r"maximum\s+number\s+of\s+(?:open\s+)?reports", re.IGNORECASE),
    re.compile(r"signal\s+requirement\s+(?:not\s+met|is\s+not\s+met)", re.IGNORECASE),
)

# Read-only detection of anti-bot / CAPTCHA verification gates (NEVER automate or bypass; pause for human)
HACKERONE_ANTIBOT_CHALLENGE_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"verify\s+you\s+are\s+(?:a\s+)?human", re.IGNORECASE),
    re.compile(r"\b(?:recaptcha|hcaptcha|turnstile|captcha\s+challenge)\b", re.IGNORECASE),
    re.compile(r"complete\s+the\s+(?:security|captcha)\s+check", re.IGNORECASE),
)

# Read-only detection of HackerOne Signal Requirement & trial-report exhaustion modals
HACKERONE_SIGNAL_MODAL_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"has\s+a\s+signal\s+requirement\s+that\s+you\s+currently\s+do\s+not\s+meet", re.IGNORECASE),
    re.compile(r"do\s+not\s+meet\s+(?:the\s+|this\s+program'?s\s+)?signal\s+requirement", re.IGNORECASE),
    re.compile(r"your\s+signal\s+(?:is\s+too\s+low|does\s+not\s+meet)", re.IGNORECASE),
    re.compile(r"requires\s+a\s+minimum\s+signal", re.IGNORECASE),
    re.compile(r"\bsignal\s+required\s*:\s*[-+]?\d+(?:\.\d+)?", re.IGNORECASE),
    re.compile(r"\bno\s+trial\s+reports\s+left\b", re.IGNORECASE),
)
_SIGNAL_REQUIRED_VALUE_RX = re.compile(
    r"(?:signal\s+required\s*:|minimum\s+signal(?:\s+of|\s+requirement)?\s*:?|signal\s+requirement(?:\s+of)?\s*:?)\s*([-+]?\d+(?:\.\d+)?)",
    re.IGNORECASE,
)
_RESEARCHER_SIGNAL_VALUE_RX = re.compile(
    r"your\s+(?:past[- ]year\s+)?signal\s*:\s*([-+]?\d+(?:\.\d+)?)",
    re.IGNORECASE,
)
_NO_TRIAL_REPORTS_RX = re.compile(
    r"\bno\s+trial\s+reports\s+left\b|\b0\s+trial\s+reports?\s+(?:left|remaining)\b|\btrial\s+reports?\s+(?:exhausted|used\s+up)\b",
    re.IGNORECASE,
)


def detect_signal_requirement_modal(page_text: str) -> Optional[Dict[str, Any]]:
    """
    Read-only detector for HackerOne Signal Requirement and trial-report exhaustion modals
    on `/reports/new` (e.g., '<Program> has a Signal Requirement that you currently do not meet.',
    'Signal Required: 1.0', 'Your past-year Signal: -3.00', 'No trial reports left').
    Returns structured metadata when detected, or None. Never attempts to bypass platform gates.
    """
    text = str(page_text or "")
    if not text:
        return None
    matched_span: Optional[re.Match[str]] = None
    for rx in HACKERONE_SIGNAL_MODAL_PATTERNS:
        m = rx.search(text)
        if m:
            matched_span = m
            break
    if matched_span is None:
        return None
    sig_req: Optional[float] = None
    m_req = _SIGNAL_REQUIRED_VALUE_RX.search(text)
    if m_req:
        try:
            sig_req = float(m_req.group(1))
        except (TypeError, ValueError):
            sig_req = None
    res_sig: Optional[float] = None
    m_res = _RESEARCHER_SIGNAL_VALUE_RX.search(text)
    if m_res:
        try:
            res_sig = float(m_res.group(1))
        except (TypeError, ValueError):
            res_sig = None
    start = max(0, matched_span.start() - 30)
    end = min(len(text), matched_span.end() + 90)
    return {
        "blocked": True,
        "reason": "signal_requirement_not_met",
        "signal_required": sig_req,
        "researcher_signal": res_sig,
        "no_trial_reports_left": bool(_NO_TRIAL_REPORTS_RX.search(text)),
        "snippet": " ".join(text[start:end].split()),
    }

_OEM_HARDWARE_PROGRAM_HINTS: Tuple[str, ...] = (
    "oppo",
    "qualcomm",
    "mediatek",
    "samsung_mobile",
    "xiaomi",
    "oneplus",
    "vivo",
    "realme",
)
_OEM_HARDWARE_LOG_EVIDENCE_RX = re.compile(
    r"\b(?:dmesg|kmsg|tombstone|kasan|adb\s+shell|adb\s+logcat|kernel\s+panic|physical\s+device|"
    r"on[- ]device\s+reproduction|android\s+1[2-9]|play\s+integrity)\b",
    re.IGNORECASE,
)
_OEM_KERNEL_PATH_RX = re.compile(
    r"(?:drivers/|kernel/|arch/arm64|mediatek|qcom|oplus|sec_bsp|vendor/qcom|\.ko\b)",
    re.IGNORECASE,
)
_RL_BLOCKER_BUNDLED_GEM_RX = re.compile(
    r"\b(?:bundled\s+gem|default\s+gem|net-imap|net-smtp|net-pop|rexml|rdoc|rss)\b",
    re.IGNORECASE,
)
_RL_BLOCKER_TRUSTED_DATASTORE_RX = re.compile(
    r"\b(?:trusted\s+data\s*store|trusted\s+queue\s+backend|trusted\s+redis|trusted\s+database\s+payload)\b",
    re.IGNORECASE,
)
_RL_BLOCKER_LOCALHOST_OSS_RX = re.compile(
    r"\b(?:localhost[- ]only|127\.0\.0\.1[- ]only|dev[- ]server\s+only|requires\s+local\s+user\s+access)\b",
    re.IGNORECASE,
)

# Safe Harbor hard exclusions: ALWAYS rejected even with runtime PoE (never draft DoS/phishing)
_H1_ALWAYS_EXCLUDED_SAFE_HARBOR_CLASSES: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    (
        "dos_ddos_resource_exhaustion",
        re.compile(
            r"\b(?:ddos|denial[- ]of[- ]service|redos|regular\s+expression\s+dos|volumetric\s+flood|"
            r"slowloris|cpu\s+exhaustion|memory\s+exhaustion|application[- ]layer\s+dos)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "social_engineering_or_physical",
        re.compile(
            r"\b(?:social\s+engineering|phishing|vishing|smishing|physical\s+(?:access|security)\s+attack|"
            r"spamming|mail\s+bombing)\b",
            re.IGNORECASE,
        ),
    ),
)

# Standard HackerOne non-qualifying / low-signal classes (rejected unless PROVEN_RUNTIME PoE=3 exploit chain)
_H1_STANDARD_NON_QUALIFYING_CLASSES: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    (
        "missing_security_headers",
        re.compile(
            r"\b(?:missing|absent|lack\s+of)\s+(?:http\s+)?(?:security\s+headers?|csp|content[- ]security[- ]policy|"
            r"hsts|strict[- ]transport[- ]security|x[- ]frame[- ]options|x[- ]content[- ]type[- ]options|"
            r"referrer[- ]policy|permissions[- ]policy)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "clickjacking_non_sensitive",
        re.compile(r"\b(?:clickjacking|ui\s+redressing)\b", re.IGNORECASE),
    ),
    (
        "self_xss_or_login_logout_csrf",
        re.compile(r"\b(?:self[- ]xss|login\s+csrf|logout\s+csrf|self[- ]csrf)\b", re.IGNORECASE),
    ),
    (
        "missing_cookie_flags",
        re.compile(
            r"\b(?:missing|without)\s+(?:httponly|secure|samesite)\s+(?:cookie\s+)?(?:flag|attribute)s?\b|"
            r"\bcookie\s+(?:missing|without)\s+(?:httponly|secure|samesite)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "missing_rate_limiting_or_enumeration",
        re.compile(
            r"\b(?:missing|no|lack\s+of)\s+rate[- ]?limit(?:ing)?\b|"
            r"\b(?:username|user|email|account)\s+enumeration\b|"
            r"\bweak\s+password\s+policy\b",
            re.IGNORECASE,
        ),
    ),
    (
        "dns_email_records",
        re.compile(
            r"\b(?:missing|weak|invalid)\s+(?:spf|dkim|dmarc|dnssec|caa)\s*(?:record|policy)?\b|"
            r"\bemail\s+spoofing\s+via\s+(?:missing\s+)?(?:spf|dmarc)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "ssl_tls_best_practice_or_banner",
        re.compile(
            r"\b(?:server\s+version|software\s+version|banner)\s+disclosure\b|"
            r"\bx[- ]powered[- ]by\s+(?:header\s+)?disclosure\b|"
            r"\bweak\s+(?:ssl|tls)\s+cipher\s+suite\b|"
            r"\btls\s*1\.[01]\s+(?:enabled|supported)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "reverse_tabnabbing",
        re.compile(r"\b(?:reverse\s+)?tabnabbing\b|missing\s+rel=[\"']?noopener", re.IGNORECASE),
    ),
    (
        "open_redirect_unchained",
        re.compile(r"\bopen\s+redirect(?:ion)?\b", re.IGNORECASE),
    ),
    (
        "unverified_sca_dependency_only",
        re.compile(
            r"\b(?:outdated|vulnerable)\s+(?:software|library|package|dependency)\s+version\s+(?:without|only)\b|"
            r"\bdependency\s+bump\s+only\b",
            re.IGNORECASE,
        ),
    ),
    (
        "best_practice_or_informational",
        re.compile(
            r"\b(?:best[- ]practice\s+(?:only|recommendation|note)|hardening\s+(?:note|recommendation)|"
            r"defense[- ]in[- ]depth\s+only|informational\s+finding|code[- ]style\s+warning)\b",
            re.IGNORECASE,
        ),
    ),
)

# Exact path segments / filenames that represent non-production tests, fixtures, mocks, simulators, docs, or examples
_H1_TEST_OR_FIXTURE_SEGMENTS = frozenset(
    {
        "tests",
        "test",
        "__tests__",
        "unit_tests",
        "integration_tests",
        "e2e",
        "fixtures",
        "fixture",
        "__fixtures__",
        "mocks",
        "mock",
        "__mocks__",
        "examples",
        "example",
        "docs",
        "benchmarks",
        "benchmark",
        "testdata",
        "simulator",
        "simulators",
        "testnet",
        "devnet",
        "regtest",
        "emulator",
        "emulators",
        "demo",
        "demos",
        "sample",
        "samples",
    }
)
_H1_TEST_FILENAME_RX = re.compile(
    r"^(?:test_.+\.py|.+_test\.(?:py|go|rs|ts|js|php)|.+\.(?:spec|test)\.(?:ts|tsx|js|jsx)|"
    r"ssl_certs_.*|(?:dummy|test|mock|sample|snakeoil|dev|simulator)_certs?\.[A-Za-z0-9]+|"
    r".+_(?:fixture|mock)\.[A-Za-z0-9]+)$",
    re.IGNORECASE,
)

# Program-level out-of-scope / non-qualifying vulnerability extraction
_POLICY_OOS_SECTION_RX = re.compile(
    r"(?:out\s+of\s+scope|non[- ]qualifying\s+vulnerabilities?|excluded\s+vulnerabilities?|"
    r"we\s+do\s+not\s+accept|ineligible\s+findings?)[:\s-]*([^\n]{6,240})",
    re.IGNORECASE,
)

_REFUTED_VERIFICATION_STATUSES = frozenset(
    {
        "FALSE_POSITIVE",
        "DOWNGRADED_FALSE_POSITIVE",
        "REFUTED",
        "REJECTED",
        "REJECTED_COMMENT_LINE",
        "REJECTED_REGEX_PATTERN",
        "REJECTED_PLACEHOLDER",
        "REJECTED_CONSTANT_COMMAND",
        "REJECTED_CONSTANT_BINDING",
        "REJECTED_TEST_FIXTURE",
        "DOWNGRADED_PASSIVE_CHAIN",
        "TEST_FIXTURE",
        "HARDENING_NOTE",
        "UNSAT",
    }
)
_UNRESOLVED_VERIFICATION_STATUSES = frozenset(
    {
        "UNRESOLVED",
        "UNVERIFIED",
        "UNVERIFIED_CANDIDATE",
        "SKIPPED_DOCKER_UNAVAILABLE",
        "SKIPPED_BELOW_THRESHOLD",
        "REJECTED_UNSAFE_TARGET",
        "LLM_HEURISTIC",
        "SPECULATIVE_HYPOTHESIS",
    }
)

_SEVERITY_RANK: Dict[str, int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "none": 0,
    "info": 0,
}

_HANDLE_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")

# Tier 1: Explicit automated scanning prohibition patterns in HackerOne program policies
_AUTO_SCAN_BAN_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"(?:strictly\s+)?(?:prohibit|forbid|ban|disallow)[a-z]*\s+(?:performing\s+|using\s+|running\s+)?automated\s+(?:security\s+testing|vulnerability\s+scanning|scanning|scanners|tools)", re.IGNORECASE),
    re.compile(r"(?:do\s+not|must\s+not|never)\s+(?:use|run|perform|execute)\s+automated\s+(?:scanners?|scanning|vulnerability\s+scanners?|security\s+testing)", re.IGNORECASE),
    re.compile(r"no\s+automated\s+(?:scanners?|scanning|vulnerability\s+scanning|security\s+testing)", re.IGNORECASE),
    re.compile(r"automated\s+(?:scanning|scanners?|vulnerability\s+scanning)\s+(?:is|are)\s+(?:strictly\s+)?(?:prohibited|forbidden|not\s+allowed|not\s+permitted)", re.IGNORECASE),
    re.compile(r"high[- ]volume\s+automated\s+(?:traffic|scanning)\s+(?:is\s+)?(?:prohibited|forbidden|not\s+allowed)", re.IGNORECASE),
)

# Tier 2: Rate-limit (RPS) and attribution header extraction patterns
_RPS_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"(?:max(?:imum)?|limit(?:ed)?\s+to|cap(?:ped)?\s+at|up\s+to|no\s+more\s+than|at\s+most|<=?)\s*(\d+(?:\.\d+)?)\s*(?:requests?\s*(?:per|/)\s*sec(?:ond)?|req(?:uests)?/s(?:ec)?|rps)\b", re.IGNORECASE),
    re.compile(r"\b(\d+(?:\.\d+)?)\s*(?:requests?\s*(?:per|/)\s*sec(?:ond)?|req/s|rps)\b", re.IGNORECASE),
)

_ATTRIBUTION_HEADER_RX = re.compile(
    r"\b(X-(?:HackerOne(?:-[A-Za-z0-9-]+)?|Bug-?Bounty(?:-[A-Za-z0-9-]+)?|Researcher(?:-[A-Za-z0-9-]+)?|Security-Research(?:-[A-Za-z0-9-]+)?))\s*:\s*([^\s,;)`\"']+)",
    re.IGNORECASE,
)

_USER_AGENT_REQ_RX = re.compile(
    r"User-Agent\s*(?:header\s*)?(?:containing|with|set\s+to|:)\s*[`\"']?([A-Za-z0-9._/<>{}@ -]{3,64})[`\"']?",
    re.IGNORECASE,
)

_AI_DISCLOSURE_RX = re.compile(
    r"(?:disclos(?:e|ure)|declar(?:e|ation)|mention|indicate)\s+(?:of\s+)?(?:any\s+)?(?:use\s+of\s+)?(?:ai|llm|automated\s+tools?)\b|"
    r"\b(?:ai|llm|ai[- ]assisted)\s+(?:use\s+)?disclos(?:e|ure)\s+(?:is\s+)?(?:required|mandatory|expected)\b",
    re.IGNORECASE,
)

_GIT_REPO_URL_RX = re.compile(
    r"https://(?:github\.com|gitlab\.com|bitbucket\.org)/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:\.git)?",
    re.IGNORECASE,
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


_EXTRA_PROVIDER_SECRET_RX = re.compile(
    r"\b(?:sk-(?:ant-|proj-|svcacct-)?[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9_]{24,}|AKIA[0-9A-Z]{16}|AIzaSy[A-Za-z0-9_-]{33}|xox[baprs]-[0-9A-Za-z-]{10,48})\b"
)
_EXTRA_PEM_KEY_RX = re.compile(
    r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----(?:[\s\S]*?-----END [^-]+-----)?"
)


def _scrub_secrets_and_phi(text: str) -> str:
    """Scrubs inline tokens/secrets, provider API keys, PEM keys, AND HIPAA PHI (`<ZK_PII:TYPE:HASH8>`) prior to HackerOne export."""
    redacted = _redact_inline_tokens(str(text or ""))
    redacted = _EXTRA_PEM_KEY_RX.sub("<REDACTED_PRIVATE_KEY>", redacted)
    redacted = _EXTRA_PROVIDER_SECRET_RX.sub("<REDACTED_API_KEY>", redacted)
    try:
        from engine.phi_scanner import PresidioGlinerPiiZeroGuard

        guard = PresidioGlinerPiiZeroGuard(enable_ml=False, enable_presidio=False)
        redacted, _ = guard.scrub_and_prove(redacted)
    except Exception:
        pass
    return redacted


def validate_hackerone_handle(handle: str) -> str:
    """Validates and normalizes a HackerOne program handle (rejecting path traversal / URL injection)."""
    cleaned = str(handle or "").strip().strip("/")
    if not cleaned:
        raise ValueError("HackerOne program handle cannot be empty.")
    if not _HANDLE_RE.match(cleaned) or ".." in cleaned:
        raise ValueError(f"Invalid HackerOne program handle: {handle!r}")
    return cleaned.lower()


def validate_hackerone_url(url: str) -> str:
    """Enforces strict HTTPS host pinning to official HackerOne origins."""
    parsed = urllib.parse.urlparse(str(url or "").strip())
    if parsed.scheme != "https" or (parsed.hostname or "").lower() not in HACKERONE_ALLOWED_HOSTS:
        raise PermissionError(f"Refusing non-HackerOne URL: {url!r}")
    return str(url).strip()


def validate_bug_hunt_url(url: str) -> str:
    """
    Enforces strict HTTPS origin pinning for interactive `--hunt --hunt-url` browser sessions.
    Only official bug bounty platforms (`hackerone.com`, `bugcrowd.com`, `immunefi.com`,
    `intigriti.com`) are permitted; fails closed with `PermissionError` on any other URL.
    """
    raw = str(url or "").strip()
    if not raw or any(ch in raw for ch in ("\r", "\n", "\x00")):
        raise PermissionError(f"Refusing empty or control-character bug hunt URL: {url!r}")
    parsed = urllib.parse.urlparse(raw)
    host = (parsed.hostname or "").lower()
    if parsed.username or parsed.password:
        raise PermissionError(f"Refusing URL with embedded credentials: {url!r}")
    if parsed.scheme != "https" or host not in BUG_BOUNTY_ALLOWED_HOSTS:
        raise PermissionError(
            f"Refusing untrusted bug hunt URL {url!r}; allowed hosts: {sorted(BUG_BOUNTY_ALLOWED_HOSTS)}"
        )
    return raw


_NON_REPO_GITHUB_OWNERS = frozenset(
    {
        "about",
        "account",
        "apps",
        "blog",
        "collections",
        "contact",
        "customer-stories",
        "enterprise",
        "events",
        "explore",
        "features",
        "issues",
        "join",
        "login",
        "logout",
        "marketplace",
        "new",
        "notifications",
        "orgs",
        "organizations",
        "pricing",
        "pulls",
        "readme",
        "search",
        "security",
        "sessions",
        "settings",
        "signup",
        "site",
        "solutions",
        "sponsors",
        "team",
        "topics",
        "trending",
        "users",
    }
)

_NON_PROGRAM_H1_PATHS = frozenset(
    {
        "about",
        "account",
        "activity",
        "analytics",
        "api",
        "apps",
        "assets",
        "auth",
        "billing",
        "blog",
        "bounty",
        "bugs",
        "campaigns",
        "careers",
        "challenges",
        "contact",
        "customers",
        "dashboard",
        "directory",
        "disclosure-guidelines",
        "docs",
        "engagements",
        "events",
        "explore",
        "graphql",
        "hacker_dashboard",
        "hacktivity",
        "help",
        "home",
        "inbox",
        "integrations",
        "invitations",
        "leaderboard",
        "login",
        "logout",
        "notifications",
        "opportunities",
        "organizations",
        "payments",
        "payouts",
        "platform",
        "press",
        "pricing",
        "privacy",
        "product",
        "profile",
        "programs",
        "reports",
        "research",
        "resources",
        "search",
        "security",
        "settings",
        "sign_in",
        "sign_out",
        "sign_up",
        "solutions",
        "status",
        "submit",
        "support",
        "terms",
        "triage",
        "users",
    }
)


def _extract_repo_slug_from_url(url: str) -> Optional[Tuple[str, str]]:
    """Extracts `(canonical_https_url, 'owner/repo')` from a trusted source repo URL, or None."""
    try:
        clean_url = validate_source_repo_url(url)
    except (PermissionError, ValueError):
        return None
    parsed = urllib.parse.urlparse(clean_url)
    parts = [p for p in parsed.path.split("/") if p]
    if len(parts) < 2:
        return None
    owner, repo = parts[0], parts[1].removesuffix(".git")
    if owner.lower() in _NON_REPO_GITHUB_OWNERS:
        return None
    if not re.match(r"^[A-Za-z0-9_.-]+$", owner) or not re.match(r"^[A-Za-z0-9_.-]+$", repo):
        return None
    return clean_url, f"{owner}/{repo}"


def _detect_bounty_platform(hunt_url: str) -> str:
    host = (urllib.parse.urlparse(hunt_url).hostname or "").lower()
    if "hackerone.com" in host:
        return "hackerone"
    if "bugcrowd.com" in host:
        return "bugcrowd"
    if "immunefi.com" in host:
        return "immunefi"
    if "intigriti.com" in host:
        return "intigriti"
    return "hackerone"


def parse_private_invitation_expiry_utc(raw_expires: str) -> Optional[datetime]:
    """
    Parses HackerOne private-invitation expiry strings (e.g.
    `Mon, Dec 28, 2026 @ 09:35AM`, `Dec 28, 2026 09:35 AM`, or ISO-8601)
    into a timezone-aware UTC `datetime`, or returns `None` when unparseable.
    """
    s = str(raw_expires or "").strip()
    if not s:
        return None
    norm_iso = s[:-1] + "+00:00" if s.endswith("Z") else s
    try:
        dt = datetime.fromisoformat(norm_iso)
        return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
    except ValueError:
        pass

    cleaned = re.sub(r"\s*@\s*", " ", s)
    cleaned = re.sub(r"\s+(?:UTC|GMT)$", "", cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    for fmt in (
        "%a, %b %d, %Y %I:%M%p",
        "%a, %b %d, %Y %I:%M %p",
        "%b %d, %Y %I:%M%p",
        "%b %d, %Y %I:%M %p",
        "%a, %d %b %Y %H:%M:%S %z",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d",
    ):
        try:
            dt = datetime.strptime(cleaned, fmt)
            return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
        except ValueError:
            continue
    return None


def _extract_invitation_token(url_or_token: str) -> str:
    raw = str(url_or_token or "").strip()
    if not raw:
        return ""
    m = re.search(r"/invitations/([A-Za-z0-9_-]{8,})", raw)
    if m:
        return m.group(1).lower()
    if re.fullmatch(r"[A-Za-z0-9_-]{8,}", raw):
        return raw.lower()
    return ""


def reconcile_private_invitations(
    cached_invites: Sequence[Dict[str, Any]],
    *,
    live_pending_invites: Optional[Sequence[Dict[str, Any]]] = None,
    live_verified: bool = False,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """
    Reconciles cached private-program invitations against expiry timestamps and, when
    `live_verified=True`, against an authoritative live HackerOne pending-invitations list
    (including `[]` when live HackerOne confirms 0 pending invitations).

    Safety invariants:
      - Always read-only / local-only (`nda_local_only=True`, `auto_accept_forbidden=True`).
      - When `live_verified=False`, unexpired cached invites are preserved (fail-closed)
        while provably expired invites (`expires_at < now`) are pruned.
    """
    ref_now = now if now is not None else datetime.now(timezone.utc)
    if ref_now.tzinfo is None:
        ref_now = ref_now.replace(tzinfo=timezone.utc)

    unexpired: List[Dict[str, Any]] = []
    expired_pruned: List[Dict[str, Any]] = []
    for item in cached_invites or ():
        if not isinstance(item, dict):
            continue
        exp_dt = parse_private_invitation_expiry_utc(str(item.get("expires_at") or ""))
        if exp_dt is not None and exp_dt < ref_now:
            expired_pruned.append(dict(item))
            continue
        unexpired.append(dict(item))

    if not live_verified:
        return {
            "private_invitations": unexpired,
            "expired_pruned": expired_pruned,
            "expired_pruned_count": len(expired_pruned),
            "reconciled_absent": [],
            "reconciled_absent_count": 0,
            "live_reconciled": False,
            "nda_local_only": True,
            "auto_accept_forbidden": True,
        }

    live_tokens: set[str] = set()
    live_handles: set[str] = set()
    live_urls: set[str] = set()
    normalized_live: List[Dict[str, Any]] = []
    for lv in live_pending_invites or ():
        if not isinstance(lv, dict):
            continue
        inv_url = str(lv.get("invitation_url") or lv.get("url") or "").strip()
        tok = _extract_invitation_token(str(lv.get("token") or inv_url))
        handle = str(lv.get("program_handle") or lv.get("handle") or "").strip().lower()
        if tok:
            live_tokens.add(tok)
        if inv_url:
            live_urls.add(inv_url.rstrip("/").lower())
        if handle:
            live_handles.add(handle)
        norm_lv = dict(lv)
        norm_lv.setdefault("source_platform", "hackerone")
        norm_lv.setdefault("status", "pending_review")
        norm_lv["nda_local_only"] = True
        norm_lv["auto_accept_forbidden"] = True
        normalized_live.append(norm_lv)

    active: List[Dict[str, Any]] = []
    reconciled_absent: List[Dict[str, Any]] = []
    seen_keys: set[str] = set()

    for inv in unexpired:
        plat = str(inv.get("source_platform") or "hackerone").strip().lower()
        inv_url = str(inv.get("invitation_url") or "").strip().rstrip("/").lower()
        tok = _extract_invitation_token(str(inv.get("token") or inv_url))
        handle = str(inv.get("program_handle") or "").strip().lower()
        if plat == "hackerone":
            matched = bool(
                (tok and tok in live_tokens)
                or (inv_url and inv_url in live_urls)
                or (handle and handle in live_handles and not live_tokens and not live_urls)
            )
            if not matched:
                reconciled_absent.append(inv)
                continue
        dedup_k = tok or inv_url or f"{plat}:{handle}"
        if dedup_k and dedup_k in seen_keys:
            continue
        if dedup_k:
            seen_keys.add(dedup_k)
        active.append(inv)

    for lv in normalized_live:
        inv_url = str(lv.get("invitation_url") or lv.get("url") or "").strip().rstrip("/").lower()
        tok = _extract_invitation_token(str(lv.get("token") or inv_url))
        handle = str(lv.get("program_handle") or lv.get("handle") or "").strip().lower()
        dedup_k = tok or inv_url or f"hackerone:{handle}"
        if dedup_k and dedup_k in seen_keys:
            continue
        if dedup_k:
            seen_keys.add(dedup_k)
        active.append(lv)

    return {
        "private_invitations": active,
        "expired_pruned": expired_pruned,
        "expired_pruned_count": len(expired_pruned),
        "reconciled_absent": reconciled_absent,
        "reconciled_absent_count": len(reconciled_absent),
        "live_reconciled": True,
        "nda_local_only": True,
        "auto_accept_forbidden": True,
    }


_PYTEST_FUNC_DIR_RX = re.compile(r"^test_[a-z0-9_]+\d+$", re.IGNORECASE)
_TEMP_SEGMENT_PREFIXES: Tuple[str, ...] = (
    "pytest-of-",
    "pytest-current",
    "pytest-",
    "rfchunt_gate",
    "rfchunt_swarm_",
    "rfchunt_verify_",
    "rfchunt_test_",
)


def is_temp_or_pytest_artifact_path(path: Union[str, Path]) -> bool:
    """
    Returns True if `path` lives inside an OS temp directory (`tempfile.gettempdir()`,
    `AppData/Local/Temp`, `/tmp`, `/var/tmp`) or a pytest temporary artifact directory.
    """
    raw = str(path or "").strip()
    if not raw:
        return False
    norm = raw.replace("\\", "/")
    low = norm.lower()
    if (
        "/appdata/local/temp/" in low
        or low.endswith("/appdata/local/temp")
        or low.startswith(("/tmp/", "/var/tmp/", "/private/tmp/", "/private/var/folders/"))
        or "/tmp/pytest-" in low
    ):
        return True

    parts = [seg.lower() for seg in norm.split("/") if seg]
    for seg in parts:
        if any(seg.startswith(pref) for pref in _TEMP_SEGMENT_PREFIXES):
            return True
        if _PYTEST_FUNC_DIR_RX.match(seg):
            return True

    try:
        sys_tmp = Path(tempfile.gettempdir()).resolve()
        cand_res = Path(raw).resolve(strict=False)
        if cand_res == sys_tmp or cand_res.is_relative_to(sys_tmp):
            return True
    except (OSError, ValueError):
        pass
    return False


def _share_isolated_temp_workspace(artifact_path: Path, ready_md_path: Path) -> bool:
    """
    Allows temp-dir staged artifacts ONLY when `ready_md_path` itself lives inside the
    same isolated temp/pytest workspace (never when `ready_md_path` is in production).
    """
    if not is_temp_or_pytest_artifact_path(ready_md_path):
        return False
    try:
        art_res = artifact_path.resolve(strict=False)
        ready_res = ready_md_path.resolve(strict=False)
        if art_res.is_relative_to(ready_res.parent):
            return True
        common = Path(os.path.commonpath([str(art_res), str(ready_res)]))
        sys_tmp = Path(tempfile.gettempdir()).resolve()
        if common == sys_tmp or not common.is_relative_to(sys_tmp):
            return False
        rel_parts = [p.lower() for p in common.relative_to(sys_tmp).parts if p]
        # Require at least 2 nested levels under OS temp (e.g. basetemp/<test_case>) so
        # sibling/leaked pytest temp runs never cross-pollinate each other.
        if len(rel_parts) < 2:
            return False
        if rel_parts[-1].startswith(("pytest-of-", "pytest-current")):
            return False
        return True
    except (OSError, ValueError):
        return False


def is_valid_ready_submit_entry(
    entry: Dict[str, Any],
    *,
    ready_md_path: Optional[Union[str, Path]] = None,
    allow_same_temp_workspace: bool = True,
) -> Tuple[bool, str]:
    """
    Validates that a `READY_TO_CLICK_SUBMIT.md` candidate entry points to real, existing
    `.md` (and optional `.zip`) artifacts on disk that do not live inside a temp/pytest dir.
    """
    if not isinstance(entry, dict):
        return False, "invalid_entry_type"
    md_raw = str(entry.get("markdown_path") or entry.get("staged_markdown") or "").strip()
    if not md_raw or md_raw.startswith("[dry-run]"):
        return False, "missing_markdown_path"
    md_p = Path(md_raw)
    if not md_p.is_file():
        return False, "missing_markdown_file_on_disk"

    if is_temp_or_pytest_artifact_path(md_p):
        if not (
            allow_same_temp_workspace
            and ready_md_path is not None
            and _share_isolated_temp_workspace(md_p, Path(ready_md_path))
        ):
            return False, "temp_or_pytest_artifact_path"

    zip_raw = str(
        entry.get("attachment_zip_path")
        or entry.get("verification_archive")
        or entry.get("zip_path")
        or ""
    ).strip()
    if zip_raw:
        zip_p = Path(zip_raw)
        if not zip_p.is_file():
            return False, "missing_verification_archive_on_disk"
        if is_temp_or_pytest_artifact_path(zip_p):
            if not (
                allow_same_temp_workspace
                and ready_md_path is not None
                and _share_isolated_temp_workspace(zip_p, Path(ready_md_path))
            ):
                return False, "temp_or_pytest_archive_path"

    return True, "ok"


_READY_MD_STAGED_RX = re.compile(r"(?:Staged\s+Markdown:\s*|draft:\s*)`([^`]+)`", re.IGNORECASE)
_READY_MD_ZIP_RX = re.compile(r"Verification\s+Archive\s*\(\.zip\):\s*`([^`]+)`", re.IGNORECASE)


def prune_stale_ready_to_click_submit_md(
    ready_md_path: Union[str, Path],
    *,
    write: bool = True,
    allow_same_temp_workspace: bool = True,
) -> Dict[str, Any]:
    """
    Audits an existing `READY_TO_CLICK_SUBMIT.md` and prunes any bullet entry whose staged
    `.md` or `.zip` artifact lives in a temp/pytest directory or no longer exists on disk.
    """
    p = Path(ready_md_path)
    if not p.is_file():
        return {
            "path": str(p),
            "exists": False,
            "kept_count": 0,
            "pruned_count": 0,
            "pruned_reasons": [],
            "rewritten": False,
        }

    raw_text = p.read_text(encoding="utf-8", errors="replace")
    lines = raw_text.splitlines()
    header_lines: List[str] = []
    blocks: List[List[str]] = []
    cur_block: Optional[List[str]] = None

    for ln in lines:
        if ln.startswith("- "):
            if cur_block is not None:
                blocks.append(cur_block)
            cur_block = [ln]
        elif cur_block is not None and (ln.startswith("  ") or ln.startswith("\t")):
            cur_block.append(ln)
        else:
            if cur_block is not None:
                blocks.append(cur_block)
                cur_block = None
            header_lines.append(ln)
    if cur_block is not None:
        blocks.append(cur_block)

    placeholder = "- *(No new QA-verified findings ready to submit in this cycle.)*"
    kept_blocks: List[List[str]] = []
    pruned_reasons: List[str] = []

    for blk in blocks:
        blk_text = "\n".join(blk)
        if blk[0].strip() == placeholder:
            continue
        m_md = _READY_MD_STAGED_RX.search(blk_text)
        m_zip = _READY_MD_ZIP_RX.search(blk_text)
        entry_dict: Dict[str, Any] = {
            "markdown_path": m_md.group(1).strip() if m_md else "",
            "attachment_zip_path": m_zip.group(1).strip() if m_zip else "",
        }
        ok, reason = is_valid_ready_submit_entry(
            entry_dict,
            ready_md_path=p,
            allow_same_temp_workspace=allow_same_temp_workspace,
        )
        if ok:
            kept_blocks.append(blk)
        else:
            pruned_reasons.append(reason)

    while header_lines and not header_lines[-1].strip():
        header_lines.pop()
    if not header_lines:
        header_lines = [
            "# Ready To Review & Click Submit",
            "",
            "> Every item below passed PoC/corroboration gating, secret/PHI redaction, and strict QA checks.",
            "> Final submission is **always manual** — open each link, review, and click **Submit report**.",
        ]

    out_lines = list(header_lines) + [""]
    if kept_blocks:
        for blk in kept_blocks:
            out_lines.extend(blk)
    else:
        out_lines.append(placeholder)
    new_text = "\n".join(out_lines) + "\n"
    rewritten = new_text != raw_text
    if write and rewritten:
        p.write_text(new_text, encoding="utf-8")

    return {
        "path": str(p),
        "exists": True,
        "kept_count": len(kept_blocks),
        "pruned_count": len(pruned_reasons),
        "pruned_reasons": pruned_reasons,
        "rewritten": rewritten,
    }


def extract_unlocked_programs_and_repos_from_page_data(
    *,
    hunt_url: str,
    current_user: Optional[Dict[str, Any]] = None,
    probe_report: Optional[Dict[str, Any]] = None,
    probe_report_id: int = 4243972,
    inbox_counts: Optional[Dict[str, Any]] = None,
    program_cards: Optional[Sequence[Dict[str, Any]]] = None,
    page_links: Optional[Sequence[str]] = None,
    eligibility_db_path: Optional[Union[str, Path]] = None,
    draft_tracker_db_path: Optional[Union[str, Path]] = None,
    live_reports: Optional[Sequence[Dict[str, Any]]] = None,
    live_drafts_verified: bool = False,
    live_pending_invitations: Optional[Sequence[Dict[str, Any]]] = None,
    live_pending_invitations_verified: bool = False,
) -> Dict[str, Any]:
    """
    Deterministic parser & SQLite WAL persister for authenticated `/browser` hunt captures.

    Processes live or snapshot browser captures of:
      1. Authenticated researcher identity + Signal/Impact/Reputation (`/current_user.json`)
      2. Account cooldown probe (`/reports/<id>.json` -> `can_submit_draft?`)
      3. Inbox open/triaged/draft counts (plus safe live-draft reconciliation)
      4. Discovered bug bounty programs, Signal eligibility gates, RoE policies, and
         in-scope `github.com/<owner>/<repo>` targets.

    Persists unlocked/blocked programs into `ProgramEligibilityDB` v2 and cooldown state
    into `DraftSubmitTrackerDB`, returning ONLY repos belonging to `UNLOCKED` programs.
    """
    validated_url = validate_bug_hunt_url(hunt_url)
    platform = _detect_bounty_platform(validated_url)

    # 1. Extract researcher identity, live Signal score & Reputation (never confuse percentile for Signal)
    user_dict = current_user if isinstance(current_user, dict) else {}
    auth_user = str(user_dict.get("username") or user_dict.get("handle") or user_dict.get("name") or "").strip()
    signal_score: Optional[float] = None
    for sig_key in ("signal", "signal_score"):
        raw_sig = user_dict.get(sig_key)
        if raw_sig is not None and not isinstance(raw_sig, bool):
            try:
                signal_score = float(raw_sig)
                break
            except (TypeError, ValueError):
                pass
    reputation_score: Optional[float] = None
    for rep_key in ("reputation", "reputation_score"):
        raw_rep = user_dict.get(rep_key)
        if raw_rep is not None and not isinstance(raw_rep, bool):
            try:
                reputation_score = float(raw_rep)
                break
            except (TypeError, ValueError):
                pass

    # 2. Parse cooldown probe (`/reports/<id>.json`) & persist/reconcile into DraftSubmitTrackerDB
    cooldown_outcome: Dict[str, Any] = {}
    cooldown_cleared = False
    cooldown_status = "UNKNOWN"
    draft_reconciliation: Dict[str, Any] = {"reconciled": False, "reason": "not_run"}
    tracker_obj = None
    if draft_tracker_db_path is not None:
        from engine.draft_submit_checker import DraftSubmitTrackerDB

        tracker_obj = DraftSubmitTrackerDB(draft_tracker_db_path)

    if isinstance(probe_report, dict) and probe_report:
        from engine.draft_submit_checker import parse_hackerone_report_json

        outcome = parse_hackerone_report_json(int(probe_report_id), probe_report, http_status=200)
        cooldown_outcome = outcome.to_dict()
        cooldown_cleared = outcome.readiness == "READY_TO_SUBMIT"
        if outcome.readiness == "READY_TO_SUBMIT":
            cooldown_status = "CLEARED"
        elif outcome.readiness == "COOLDOWN_LOCKED":
            cooldown_status = "COOLDOWN_ACTIVE"
        elif outcome.readiness == "ALREADY_SUBMITTED":
            cooldown_status = "ALREADY_SUBMITTED"
        else:
            cooldown_status = outcome.readiness

        if tracker_obj is not None:
            tracker_obj.seed_default_queue()
            tracker_obj.apply_probe_outcome(outcome)
            tracker_obj.record_check_run(
                probe_report_id=int(probe_report_id),
                account_status=cooldown_status,
                ready_count=1 if cooldown_cleared else 0,
                locked_count=1 if cooldown_status == "COOLDOWN_ACTIVE" else 0,
                http_status=200,
                source="browser_hunt",
            )

    eff_live_drafts_verified = bool(live_drafts_verified) or (
        isinstance(inbox_counts, dict)
        and "draft_reports" in inbox_counts
        and isinstance(inbox_counts.get("draft_reports"), int)
        and not isinstance(inbox_counts.get("draft_reports"), bool)
    )
    if tracker_obj is not None and eff_live_drafts_verified:
        live_draft_ids = [
            int(r["id"])
            for r in (live_reports or ())
            if isinstance(r, dict)
            and r.get("id") is not None
            and (
                str(r.get("state") or "").strip().lower() == "draft"
                or str(r.get("substate") or "").strip().lower() == "editing"
            )
        ]
        draft_reconciliation = tracker_obj.reconcile_live_drafts(
            live_draft_ids,
            live_reports=list(live_reports) if live_reports is not None else None,
            live_verified=True,
            source="hackerone_browser_live",
        )

    # 3. Parse discovered programs, Signal eligibility, RoE, and in-scope repos
    elig_db = None
    if eligibility_db_path is not None:
        from engine.program_eligibility_db import ProgramEligibilityDB

        elig_db = ProgramEligibilityDB(db_path=eligibility_db_path)
        cur_acct = elig_db.get_account_state()
        if signal_score is not None or reputation_score is not None:
            # Never allow a missing/0.0 fallback to overwrite an established non-zero live Signal.
            sig_est_arg: Optional[bool] = None
            if signal_score is not None and abs(signal_score) > 1e-9:
                sig_est_arg = signal_score >= 0.0
            elif signal_score is not None and not cur_acct.signal_established:
                sig_est_arg = signal_score >= 0.0
            updated_acct = elig_db.update_account_state(
                signal_established=sig_est_arg,
                signal_score=signal_score,
                reputation_score=reputation_score,
                source="hackerone_browser_live",
                allow_zero_overwrite=False,
                reevaluate_programs=True,
            )
            if updated_acct.signal_score is not None:
                signal_score = updated_acct.signal_score
            if updated_acct.reputation_score is not None and reputation_score is None:
                reputation_score = updated_acct.reputation_score
        elif cur_acct.signal_established and cur_acct.signal_score is not None:
            signal_score = cur_acct.signal_score
            if reputation_score is None:
                reputation_score = cur_acct.reputation_score

    unlocked_programs: List[Dict[str, Any]] = []
    blocked_programs: List[Dict[str, Any]] = []
    discovered_repos: List[Dict[str, str]] = []
    seen_repo_keys: set[str] = set()
    seen_handles: set[str] = set()

    for card in program_cards or []:
        if not isinstance(card, dict):
            continue
        raw_handle = str(card.get("handle") or "").strip().strip("/")
        if not raw_handle or raw_handle.lower() in _NON_PROGRAM_H1_PATHS:
            continue
        try:
            handle = validate_hackerone_handle(raw_handle)
        except ValueError:
            continue
        if handle in seen_handles:
            continue
        seen_handles.add(handle)

        sub_state = str(card.get("submission_state") or "open").strip().lower()
        policy_text = str(card.get("policy_text") or "")
        structured_scopes = card.get("structured_scopes")
        if not isinstance(structured_scopes, list):
            structured_scopes = None

        rules = parse_hackerone_program_policy(
            handle,
            policy_text,
            structured_scopes=structured_scopes,
            researcher_username=auth_user,
        )

        # Collect in-scope source repo URLs & slugs from policy rules + card links/repos
        card_repo_urls: List[str] = []
        card_repo_slugs: List[str] = []
        seen_card_slugs: set[str] = set()

        def _add_card_repo(raw_candidate: str) -> None:
            cand = str(raw_candidate or "").strip()
            if not cand:
                return
            if "/" in cand and not cand.lower().startswith("http"):
                cand = f"https://github.com/{cand.strip('/')}"
            parsed_pair = _extract_repo_slug_from_url(cand)
            if parsed_pair is None:
                return
            r_url, r_slug = parsed_pair
            if r_slug.lower() not in seen_card_slugs:
                seen_card_slugs.add(r_slug.lower())
                card_repo_urls.append(r_url)
                card_repo_slugs.append(r_slug)

        for r_u in rules.in_scope_repos:
            _add_card_repo(r_u)
        for r_u in card.get("in_scope_repos") or []:
            _add_card_repo(str(r_u))
        for raw_link in card.get("links") or []:
            for m in _GIT_REPO_URL_RX.findall(str(raw_link)):
                _add_card_repo(m)

        raw_sig_req = card.get("signal_required")
        sig_req: Optional[float] = None
        if raw_sig_req is not None and not isinstance(raw_sig_req, bool):
            try:
                sig_req = float(raw_sig_req)
            except (TypeError, ValueError):
                sig_req = None

        sig_modal = detect_signal_requirement_modal(policy_text)
        if sig_req is None and sig_modal is not None and sig_modal.get("signal_required") is not None:
            sig_req = float(sig_modal["signal_required"])
        if signal_score is None and sig_modal is not None and sig_modal.get("researcher_signal") is not None:
            signal_score = float(sig_modal["researcher_signal"])
            if elig_db is not None:
                updated_modal_acct = elig_db.update_account_state(
                    signal_established=(signal_score >= 0.0 if abs(signal_score) > 1e-9 else None),
                    signal_score=signal_score,
                    trial_reports_remaining=(0 if sig_modal.get("no_trial_reports_left") else None),
                    source="hackerone_signal_modal",
                    allow_zero_overwrite=False,
                )
                if updated_modal_acct.signal_score is not None:
                    signal_score = updated_modal_acct.signal_score

        low_policy = policy_text.lower()
        explicit_signal_blocked = bool(card.get("signal_blocked", False)) or (sig_modal is not None) or (
            "your signal is too low" in low_policy
            or "requires a minimum signal" in low_policy
            or "do not meet the signal requirement" in low_policy
        )
        if sub_state in ("paused", "disabled", "closed", "soft_launched"):
            prog_status = "PAUSED"
        elif explicit_signal_blocked or (
            sig_req is not None and signal_score is not None and float(signal_score) < sig_req
        ):
            prog_status = "BLOCKED_SIGNAL"
        else:
            prog_status = "UNLOCKED"

        resp_eff = card.get("response_efficiency_pct")
        eff_pct = float(resp_eff) if resp_eff is not None and not isinstance(resp_eff, bool) else None
        b_min = int(card["bounty_min_usd"]) if card.get("bounty_min_usd") is not None else None
        b_max = int(card["bounty_max_usd"]) if card.get("bounty_max_usd") is not None else None
        offers_b = card.get("offers_bounties")
        offers_b_bool = bool(offers_b) if offers_b is not None else (bool(b_max and b_max > 0))
        submit_url = str(card.get("submit_url") or "")
        if not submit_url and platform == "hackerone":
            submit_url = f"{HACKERONE_BASE_URL}/{handle}/reports/new"

        if elig_db is not None:
            elig_db.upsert(
                handle,
                prog_status,
                platform=platform,
                signal_required=sig_req,
                bounty_min_usd=b_min,
                bounty_max_usd=b_max,
                submit_url=submit_url,
                scope_summary=str(card.get("scope_summary") or "")[:500],
                notes=f"Discovered via interactive browser hunt ({validated_url})",
                response_efficiency_pct=eff_pct,
                offers_bounties=offers_b_bool,
                is_vdp=(not offers_b_bool),
                submission_state=sub_state,
                source_repo_count=len(card_repo_slugs),
                in_scope_assets=list(rules.in_scope_hosts),
                in_scope_repos=card_repo_slugs,
                out_of_scope_assets=list(rules.out_of_scope_assets),
                roe_automation_tier=rules.automation_tier,
                roe_automated_prohibited=rules.automated_scanning_prohibited,
                roe_max_rps=rules.max_rps,
                roe_required_headers=list(rules.required_headers),
                roe_user_agent=rules.required_user_agent,
                roe_ai_disclosure_required=rules.ai_disclosure_required,
                roe_no_oos_redirects=rules.no_out_of_scope_redirects,
            )

        prog_summary = {
            "handle": handle,
            "name": str(card.get("name") or handle),
            "platform": platform,
            "status": prog_status,
            "submission_state": sub_state,
            "offers_bounties": offers_b_bool,
            "response_efficiency_pct": eff_pct,
            "bounty_min_usd": b_min,
            "bounty_max_usd": b_max,
            "signal_required": sig_req,
            "submit_url": submit_url,
            "in_scope_repos": card_repo_slugs,
            "in_scope_hosts": list(rules.in_scope_hosts),
            "roe_automation_tier": rules.automation_tier,
        }
        if prog_status == "UNLOCKED":
            unlocked_programs.append(prog_summary)
            for r_url, r_slug in zip(card_repo_urls, card_repo_slugs):
                key = f"{handle}:{r_slug.lower()}"
                if key not in seen_repo_keys:
                    seen_repo_keys.add(key)
                    discovered_repos.append({"program": handle, "repo": r_slug, "url": r_url})
        else:
            blocked_programs.append(prog_summary)

    # Also harvest standalone repo links from top-level page_links when a single program URL is targeted
    url_parts = [p for p in urllib.parse.urlparse(validated_url).path.split("/") if p]
    default_handle = "generic"
    if len(url_parts) >= 1 and url_parts[0].lower() not in _NON_PROGRAM_H1_PATHS:
        try:
            default_handle = validate_hackerone_handle(url_parts[0])
        except ValueError:
            default_handle = "generic"
    default_is_blocked = any(bp["handle"] == default_handle for bp in blocked_programs)
    if not default_is_blocked:
        for raw_link in page_links or []:
            for m in _GIT_REPO_URL_RX.findall(str(raw_link)):
                pair = _extract_repo_slug_from_url(m)
                if pair is None:
                    continue
                r_url, r_slug = pair
                key = f"{default_handle}:{r_slug.lower()}"
                if key not in seen_repo_keys:
                    seen_repo_keys.add(key)
                    discovered_repos.append({"program": default_handle, "repo": r_slug, "url": r_url})

    return {
        "hunt_url": validated_url,
        "platform": platform,
        "authenticated_user": auth_user,
        "signal_score": signal_score,
        "reputation_score": reputation_score,
        "cooldown_status": cooldown_status,
        "cooldown_cleared": cooldown_cleared,
        "cooldown_probe": cooldown_outcome,
        "inbox_counts": dict(inbox_counts or {}),
        "draft_reconciliation": draft_reconciliation,
        "live_pending_invitations": list(live_pending_invitations or []),
        "live_pending_invitations_verified": bool(live_pending_invitations_verified),
        "unlocked_programs": unlocked_programs,
        "unlocked_programs_count": len(unlocked_programs),
        "blocked_programs": blocked_programs,
        "blocked_programs_count": len(blocked_programs),
        "discovered_repos": discovered_repos,
        "discovered_repos_count": len(discovered_repos),
        "eligibility_db_updated": elig_db is not None,
    }


def validate_source_repo_url(url: str) -> str:
    """Enforces strict HTTPS pinning to trusted source-code hosts (`github.com`, `gitlab.com`, `bitbucket.org`)."""
    parsed = urllib.parse.urlparse(str(url or "").strip())
    host = (parsed.hostname or "").lower()
    if parsed.scheme != "https" or host not in ALLOWED_SOURCE_REPO_HOSTS:
        raise PermissionError(f"Refusing untrusted source repo URL: {url!r}")
    parts = [p for p in parsed.path.split("/") if p]
    if len(parts) < 2 or any(".." in p or p.startswith("-") for p in parts):
        raise ValueError(f"Invalid source repo path: {url!r}")
    return f"https://{host}/{parts[0]}/{parts[1].removesuffix('.git')}"


def _load_dotenv_credentials(workspace_root: Optional[Path] = None) -> Tuple[str, str]:
    """
    Reads `HACKERONE_API_USERNAME` and `HACKERONE_API_TOKEN` from process environment
    or workspace `.env.local` / `.env` files (read-only; never mutates system/user registry).
    `.env.local` takes precedence over `.env` so local workspace tokens work automatically.
    """
    user = (os.environ.get("HACKERONE_API_USERNAME") or os.environ.get("HACKERONE_USERNAME") or "").strip()
    token = (os.environ.get("HACKERONE_API_TOKEN") or os.environ.get("HACKERONE_API_KEY") or "").strip()
    if user and token:
        return user, token

    repo_root = Path(__file__).resolve().parent.parent
    search_roots: List[Path] = []
    if workspace_root is not None:
        search_roots.append(Path(workspace_root))
    search_roots.append(Path.cwd())
    search_roots.append(repo_root)
    if not os.environ.get("PYTEST_CURRENT_TEST"):
        local_appdata = (os.environ.get("LOCALAPPDATA") or "").strip()
        if local_appdata:
            search_roots.append(Path(local_appdata) / "HugOS IDE" / "rfchunt")
        search_roots.append(Path.home() / ".rfchunt")

    seen_paths: set[Path] = set()
    candidates: List[Path] = []
    for base in search_roots:
        for fname in (".env.local", ".env"):
            cand = (base / fname).resolve(strict=False)
            if cand not in seen_paths:
                seen_paths.add(cand)
                candidates.append(cand)

    for env_path in candidates:
        if not env_path.is_file():
            continue
        user_alt = ""
        token_alt = ""
        try:
            for raw_line in env_path.read_text(encoding="utf-8", errors="replace").splitlines():
                line = raw_line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                k = k.strip()
                v = v.strip().strip('"').strip("'")
                if k == "HACKERONE_API_USERNAME" and not user:
                    user = v
                elif k == "HACKERONE_USERNAME" and not user_alt:
                    user_alt = v
                elif k == "HACKERONE_API_TOKEN" and not token:
                    token = v
                elif k == "HACKERONE_API_KEY" and not token_alt:
                    token_alt = v
        except OSError:
            continue
        if not user and user_alt:
            user = user_alt
        if not token and token_alt:
            token = token_alt
        if user and token:
            break
    return user, token


def is_cool_off_env_enabled() -> bool:
    """Returns True when cool-off / draft-only lock is active via environment variable."""
    for var in _COOL_OFF_ENV_VARS:
        val = (os.environ.get(var) or "").strip().lower()
        if val in ("1", "true", "yes", "on"):
            return True
    return False


def is_safe_save_draft_button_label(label: str) -> bool:
    """
    Fail-closed UI button label validator for on-site draft saving.
    Returns True ONLY for explicit 'Save draft' / 'Save as draft' labels and
    STRICTLY False if any submission verb ('submit', 'publish', 'send report', etc.) appears.
    """
    text = str(label or "").strip()
    if not text:
        return False
    if HACKERONE_SUBMIT_BUTTON_FORBIDDEN_RX.search(text):
        return False
    return bool(HACKERONE_SAVE_DRAFT_BUTTON_RX.search(text))


def is_safe_submit_report_button_label(label: str) -> bool:
    """
    Fail-closed UI button label validator for zero-violation gated submission.
    Returns True ONLY for explicit 'Submit report' / 'Submit' / 'Send report' labels
    and STRICTLY False for draft/destructive/cancel labels or empty strings.
    """
    text = " ".join(str(label or "").split()).strip()
    if not text:
        return False
    if HACKERONE_NON_SUBMIT_ACTION_RX.search(text):
        return False
    return bool(HACKERONE_SUBMIT_REPORT_BUTTON_RX.match(text))


def detect_cool_off_notice(page_text: str) -> Optional[str]:
    """Detects read-only HackerOne cool-off / cooldown / submission-limit notices in page text."""
    text = str(page_text or "")
    if not text:
        return None
    for rx in HACKERONE_COOL_OFF_BANNER_PATTERNS:
        m = rx.search(text)
        if m:
            start = max(0, m.start() - 40)
            end = min(len(text), m.end() + 80)
            return " ".join(text[start:end].split())
    return None


def detect_antibot_challenge(page_text: str) -> Optional[str]:
    """Detects read-only CAPTCHA / Turnstile / anti-bot gates so automation pauses for the human."""
    text = str(page_text or "")
    if not text:
        return None
    for rx in HACKERONE_ANTIBOT_CHALLENGE_PATTERNS:
        m = rx.search(text)
        if m:
            start = max(0, m.start() - 30)
            end = min(len(text), m.end() + 70)
            return " ".join(text[start:end].split())
    return None


def _is_test_or_fixture_path(file_path: str) -> bool:
    """Detects non-production test, fixture, mock, example, or documentation paths."""
    norm = str(file_path or "").replace("\\", "/").strip()
    if not norm:
        return False
    parts = [p.lower() for p in norm.split("/") if p]
    if not parts:
        return False
    filename = parts[-1]
    if _H1_TEST_FILENAME_RX.match(filename):
        return True
    # Check directory segments while ignoring temporary pytest runner ancestor folders
    for seg in parts[:-1]:
        if seg.startswith("pytest-"):
            continue
        if seg in _H1_TEST_OR_FIXTURE_SEGMENTS:
            return True
    return False


def check_hackerone_signal_exclusions(
    finding: Dict[str, Any],
    *,
    policy_rules: Optional["HackerOnePolicyRules"] = None,
    epistemic_status: str = "",
    reports_dir: Union[str, Path] = "reports",
    program_schema: Optional[Any] = None,
) -> Optional[str]:
    """
    HackerOne Signal & Safe Harbor Quality Filter:
      1. ALWAYS rejects Safe Harbor prohibited classes (DoS/DDoS/ReDoS, social engineering/phishing),
         even with runtime PoE.
      2. Rejects test/fixture/mock/example/docs file paths.
      3. Rejects standard HackerOne non-qualifying / low-signal categories (missing security headers,
         clickjacking, self-XSS, login/logout CSRF, missing cookie flags, missing rate limiting,
         SPF/DMARC, banner disclosure, tabnabbing, unchained open redirect, unverified SCA-only,
         best-practice notes) UNLESS proven as a PoE>=3 `PROVEN_RUNTIME` exploit chain.
      4. Rejects findings matching program-specific excluded vulnerability classes parsed from RoE.
    """
    file_path = str(finding.get("file_path") or finding.get("file") or "").strip()
    if _is_test_or_fixture_path(file_path):
        return "rejected_h1_non_qualifying_test_or_fixture_path"

    blob = " ".join(
        [
            str(finding.get("rule_id") or ""),
            str(finding.get("title") or ""),
            str(finding.get("description") or ""),
            str(finding.get("cwe") or finding.get("cwe_id") or ""),
        ]
    )

    # 1. Safe Harbor absolute exclusions (never bypassable, even at PoE=3)
    for cls_name, rx in _H1_ALWAYS_EXCLUDED_SAFE_HARBOR_CLASSES:
        if rx.search(blob):
            return f"rejected_h1_safe_harbor_excluded_{cls_name}"

    poe_level = int(finding.get("poe_level", 1) or 1)
    eff_ep = str(epistemic_status or finding.get("epistemic_status") or "").strip().upper()
    is_proven_runtime_chain = eff_ep == EpistemicStatus.PROVEN_RUNTIME.value and poe_level >= 3

    # 2. Standard HackerOne non-qualifying / low-signal vulnerability classes
    if not is_proven_runtime_chain:
        for cls_name, rx in _H1_STANDARD_NON_QUALIFYING_CLASSES:
            if rx.search(blob):
                return f"rejected_h1_non_qualifying_{cls_name}"

    # 3. Program-specific excluded vulnerability classes extracted from RoE policy text
    if policy_rules and policy_rules.excluded_vuln_classes:
        blob_low = blob.lower()
        for excl in policy_rules.excluded_vuln_classes:
            tok = str(excl or "").strip().lower()
            if len(tok) >= 4 and tok in blob_low:
                safe_tok = re.sub(r"[^a-z0-9]+", "_", tok).strip("_")[:40]
                return f"rejected_h1_program_policy_excluded_{safe_tok}"

    # 4. Program-specific asset scope & email-calibrated exclusions learned from HackerOne triage outcomes:
    #    - Active testing freezes (Manulife Year-End Testing Freeze)
    #    - Deprecated / abandoned SDKs (Shopify #4337770 deprecated Shopify PHP SDK)
    #    - Unchained open redirects (Shopify #4337770 Ineligible Issues policy)
    #    - Pure URL/string-constructor helpers without deployed HTTP sink (Shopify #4337770)
    #    - Ruby bundled gems (HackerOne #4243840 net-smtp -> upstream GitHub security advisory)
    #    - Open-source dev frameworks without prod infra impact (ServiceNow #4244478)
    from engine.asset_scope_gate import AssetScopeGate
    from engine.parser_sink_gate import (
        ParserSpecVsSinkGate,
        VERDICT_HELPER_STRING_NO_SINK,
        VERDICT_OFFLINE_OUTBOUND_PATH_NO_AUTHZ_IMPACT,
    )

    prog_meta = {
        "handle": (policy_rules.program_handle if policy_rules else "") or str(finding.get("program_handle") or ""),
    }
    freeze_hit = AssetScopeGate.check_testing_freeze_exclusion(
        finding,
        prog_meta,
        reports_dir=reports_dir,
    )
    if freeze_hit is not None:
        return "rejected_h1_program_testing_freeze_active"

    discovered_rules = None
    try:
        from engine.gmail_h1_rl_ingester import load_discovered_h1_email_rules

        discovered_rules = load_discovered_h1_email_rules(reports_dir=reports_dir)
    except Exception:
        discovered_rules = None

    dep_sdk_hit = AssetScopeGate.check_deprecated_sdk_exclusion(
        finding,
        prog_meta,
        discovered_rules=discovered_rules,
    )
    if dep_sdk_hit is not None:
        return "rejected_h1_deprecated_sdk_or_asset"

    redir_hit = AssetScopeGate.check_unchained_open_redirect_exclusion(finding, prog_meta)
    if redir_hit is not None:
        return "rejected_h1_non_qualifying_open_redirect_unchained"

    ps_helper = ParserSpecVsSinkGate.evaluate(finding, prog_meta)
    if ps_helper.verdict == VERDICT_HELPER_STRING_NO_SINK:
        return "rejected_h1_helper_returns_string_no_deployed_sink"
    if ps_helper.verdict == VERDICT_OFFLINE_OUTBOUND_PATH_NO_AUTHZ_IMPACT:
        return "rejected_h1_offline_outbound_path_rewrite_no_live_authz_impact"

    bundled_hit = AssetScopeGate.check_bundled_gem_exclusion(finding, prog_meta)
    if bundled_hit is not None:
        gem_slug = re.sub(r"[^a-z0-9]+", "_", str(bundled_hit.get("matched_gem") or "gem")).strip("_")
        return f"rejected_h1_bundled_gem_out_of_scope_{gem_slug}"

    oss_hit = AssetScopeGate.check_oss_dev_framework_exclusion(finding, prog_meta)
    if oss_hit is not None:
        return "rejected_h1_oss_dev_framework_not_prod_infra"

    ds_hit = AssetScopeGate.check_trusted_datastore_exclusion(finding, prog_meta)
    if ds_hit is not None:
        return "rejected_h1_trusted_datastore_not_boundary"

    kmit_hit = AssetScopeGate.check_kernel_mitigated_primitive_exclusion(finding, prog_meta)
    if kmit_hit is not None:
        return "rejected_h1_kernel_mitigated_without_hw_trace"

    # 5. Canonical ProgramScopeSchema acceptable/excluded rules enforcement
    if program_schema is not None:
        try:
            from engine.program_scope_schema import evaluate_finding_against_program_schema

            ps_verdict = evaluate_finding_against_program_schema(program_schema, finding)
            if not ps_verdict.allowed:
                v_slug = re.sub(r"[^a-z0-9]+", "_", str(ps_verdict.verdict or "rule_violation").lower()).strip("_")
                if v_slug == "stale_checkout_per_program_schema":
                    return "rejected_h1_program_schema_stale_checkout_not_synced_to_latest"
                return f"rejected_h1_program_schema_{v_slug}"
        except Exception:  # noqa: BLE001
            pass

    return None


@dataclass
class HackerOnePolicyRules:
    """Structured Rules of Engagement (RoE) extracted from a HackerOne program policy & scope."""

    program_handle: str
    automation_tier: str  # explicitly_prohibited | permitted_with_limits_and_attribution | in_scope_only_manual_verify
    automated_scanning_prohibited: bool
    prohibition_evidence: List[str] = field(default_factory=list)
    max_rps: float = 2.0
    required_headers: List[str] = field(default_factory=list)
    missing_attribution_username: bool = False
    required_user_agent: Optional[str] = None
    ai_disclosure_required: bool = False
    no_out_of_scope_redirects: bool = True
    poc_required: bool = True
    in_scope_repos: List[str] = field(default_factory=list)
    in_scope_hosts: List[str] = field(default_factory=list)
    out_of_scope_assets: List[str] = field(default_factory=list)
    excluded_vuln_classes: List[str] = field(default_factory=list)
    cool_off_enforced: bool = False
    bounty_eligible_assets: List[str] = field(default_factory=list)
    max_severity_by_asset: Dict[str, str] = field(default_factory=dict)
    safe_harbor_status: str = "protected_compliant"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def parse_hackerone_program_policy(
    program_handle: str,
    policy_text: str = "",
    *,
    structured_scopes: Optional[Sequence[Dict[str, Any]]] = None,
    researcher_username: str = "",
) -> HackerOnePolicyRules:
    """
    Parses a HackerOne program's Policy / Rules of Engagement (RoE) and Structured Scope
    into executable, fail-closed compliance rules covering all three HackerOne RoE tiers:
      1. Explicitly Prohibited -> blocks live automated scanning to preserve Safe Harbor.
      2. Permitted with Rate Limits & Attribution -> enforces `max_rps` (2..100 rps) +
         custom `X-HackerOne` / `X-Bug-Bounty` header with researcher handle.
      3. In-Scope Only -> enforces strict asset boundary & disables cross-scope redirects.
    """
    handle = validate_hackerone_handle(program_handle)
    policy = str(policy_text or "")
    username = str(researcher_username or "").strip()

    # 1. Detect explicit automated scanning prohibitions (Tier 1)
    prohibitions: List[str] = []
    for rx in _AUTO_SCAN_BAN_PATTERNS:
        for m in rx.finditer(policy):
            snippet = m.group(0).strip()
            if snippet not in prohibitions:
                prohibitions.append(snippet)
    prohibited = len(prohibitions) > 0

    # 2. Extract rate-limit cap (`max_rps`, clamped safely to 0.5..100.0; 0.0 when prohibited)
    extracted_rps: Optional[float] = None
    for rx in _RPS_PATTERNS:
        vals = [float(m.group(1)) for m in rx.finditer(policy) if float(m.group(1)) > 0.0]
        if vals:
            extracted_rps = min(vals)  # fail-safe: honor the strictest mentioned cap
            break
    if prohibited:
        max_rps = 0.0
    elif extracted_rps is not None:
        max_rps = max(0.5, min(100.0, extracted_rps))
    else:
        max_rps = 2.0  # Safe conservative default matching strictest HackerOne programs

    # 3. Extract required researcher attribution headers & User-Agent
    required_headers: List[str] = []
    missing_username = False
    seen_hdr_names: set[str] = set()
    for m in _ATTRIBUTION_HEADER_RX.finditer(policy):
        h_name = m.group(1).strip()
        h_val_raw = m.group(2).strip().rstrip(".,;:")
        if h_name.lower() in seen_hdr_names:
            continue
        seen_hdr_names.add(h_name.lower())
        has_placeholder = bool(re.search(r"<[^>]+>|\{[^}]+\}|\[[^\]]+\]|your[-_\s]?(?:h1|hackerone)?[-_\s]?(?:user|handle|name)", h_val_raw, re.IGNORECASE))
        if has_placeholder:
            if username:
                h_val = re.sub(
                    r"<[^>]+>|\{[^}]+\}|\[[^\]]+\]|your[-_\s]?(?:h1|hackerone)?[-_\s]?(?:user|handle|name)",
                    username,
                    h_val_raw,
                    flags=re.IGNORECASE,
                ).strip()
                required_headers.append(f"{h_name}: {h_val}")
            else:
                missing_username = True
                required_headers.append(f"{h_name}: <MISSING_HACKERONE_USERNAME>")
        else:
            required_headers.append(f"{h_name}: {h_val_raw}")

    # If researcher provided a username and policy didn't name a specific custom header, attach X-HackerOne attribution proactively
    if not required_headers and username and not prohibited:
        required_headers.append(f"X-HackerOne: {username}")

    required_ua: Optional[str] = None
    ua_m = _USER_AGENT_REQ_RX.search(policy)
    if ua_m:
        raw_ua = ua_m.group(1).strip()
        if username:
            required_ua = re.sub(r"<[^>]+>|\{[^}]+\}", username, raw_ua)
        else:
            required_ua = raw_ua

    ai_disclosure = bool(_AI_DISCLOSURE_RX.search(policy))

    # 4. Extract in-scope repos, in-scope hosts, out-of-scope assets, and bounty/severity scope metadata
    in_scope_repos: List[str] = []
    in_scope_hosts: List[str] = []
    out_of_scope_assets: List[str] = []
    bounty_eligible_assets: List[str] = []
    max_severity_by_asset: Dict[str, str] = {}

    def _add_unique(lst: List[str], val: str) -> None:
        v = str(val or "").strip()
        if v and v not in lst:
            lst.append(v)

    for sc in structured_scopes or ():
        if not isinstance(sc, dict):
            continue
        attrs = sc.get("attributes") if isinstance(sc.get("attributes"), dict) else sc
        ident = str(attrs.get("asset_identifier") or "").strip()
        atype = str(attrs.get("asset_type") or "").strip().upper()
        eligible = bool(attrs.get("eligible_for_submission", True))
        if not ident:
            continue
        if not eligible:
            _add_unique(out_of_scope_assets, ident)
            continue
        if attrs.get("eligible_for_bounty") is True:
            _add_unique(bounty_eligible_assets, ident)
        max_sev = str(attrs.get("max_severity") or "").strip().lower()
        if max_sev:
            max_severity_by_asset[ident] = max_sev
        if atype == "SOURCE_CODE" or _GIT_REPO_URL_RX.match(ident):
            try:
                _add_unique(in_scope_repos, validate_source_repo_url(ident))
            except (PermissionError, ValueError):
                _add_unique(in_scope_hosts, ident)
        else:
            _add_unique(in_scope_hosts, ident)

    # Also harvest explicitly listed GitHub/GitLab repo URLs from policy text (when not marked out-of-scope)
    for m_repo in _GIT_REPO_URL_RX.finditer(policy):
        try:
            norm_repo = validate_source_repo_url(m_repo.group(0))
            if not any(norm_repo.lower() in oos.lower() for oos in out_of_scope_assets):
                _add_unique(in_scope_repos, norm_repo)
        except (PermissionError, ValueError):
            continue

    # 5. Extract program-specific excluded / non-qualifying vulnerability classes from policy text
    excluded_vuln_classes: List[str] = []
    for m_oos in _POLICY_OOS_SECTION_RX.finditer(policy):
        clause = m_oos.group(1).strip()
        for piece in re.split(r"[,;/|]|\band\b", clause, flags=re.IGNORECASE):
            cleaned_piece = piece.strip(" .:-*•\t\r\n")
            if 4 <= len(cleaned_piece) <= 64 and not cleaned_piece.lower().startswith(("http://", "https://")):
                _add_unique(excluded_vuln_classes, cleaned_piece.lower())

    # Determine RoE tier & Safe Harbor status
    if prohibited:
        tier = "explicitly_prohibited"
        sh_status = "blocked_to_preserve_safe_harbor"
    elif extracted_rps is not None or seen_hdr_names or required_ua:
        tier = "permitted_with_limits_and_attribution"
        sh_status = "missing_researcher_attribution_username" if missing_username else "protected_compliant"
    else:
        tier = "in_scope_only_manual_verify"
        sh_status = "protected_compliant"

    return HackerOnePolicyRules(
        program_handle=handle,
        automation_tier=tier,
        automated_scanning_prohibited=prohibited,
        prohibition_evidence=prohibitions,
        max_rps=max_rps,
        required_headers=required_headers,
        missing_attribution_username=missing_username,
        required_user_agent=required_ua,
        ai_disclosure_required=ai_disclosure,
        no_out_of_scope_redirects=True,
        poc_required=True,
        in_scope_repos=in_scope_repos,
        in_scope_hosts=in_scope_hosts,
        out_of_scope_assets=out_of_scope_assets,
        excluded_vuln_classes=excluded_vuln_classes,
        cool_off_enforced=is_cool_off_env_enabled(),
        bounty_eligible_assets=bounty_eligible_assets,
        max_severity_by_asset=max_severity_by_asset,
        safe_harbor_status=sh_status,
    )


@dataclass
class HackerOneCampaign:
    handle: str
    name: str
    url: str
    submit_url: str
    offers_bounties: bool = False
    state: str = "public_mode"
    submission_state: str = "open"
    in_scope_assets: List[str] = field(default_factory=list)
    out_of_scope_assets: List[str] = field(default_factory=list)
    policy_text: str = ""
    policy_rules: Optional[Dict[str, Any]] = None
    source: str = "directory"
    minimum_signal: Optional[float] = None
    offers_thanks: bool = True
    program_scope_schema: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class HackerOneReportDraft:
    draft_id: str
    fingerprint: str
    program_handle: str
    submit_url: str
    title: str
    weakness_cwe: str
    severity_rating: str  # critical | high | medium | low
    asset_identifier: str
    evidence_lane: str  # VERIFIED_EXPLOIT | DETERMINISTIC_STATIC
    poe_level: int
    vulnerability_information: str
    impact: str
    source_rule_id: str
    source_scanner: str = "RFCHunt"
    epistemic_status: str = EpistemicStatus.PROVEN_STATIC_INVARIANT.value
    draft_only_cool_off: bool = False
    site_draft_saved: bool = False
    cash_ev_usd: float = 0.0
    expected_payout_usd: float = 0.0
    p_valid: float = 0.0
    p_duplicate: float = 0.0
    stride_category: str = ""
    stride_boundary_verdict: str = ""
    required_runtime: str = ""
    poc_verified_runtime: bool = False
    recommended_route: str = ""
    scope_match_status: str = "manual_verify_required"  # in_scope | out_of_scope | manual_verify_required
    duplicate_check_status: str = ""
    ai_disclosure_included: bool = False
    markdown_path: str = ""
    verification_backend: str = ""
    poc_transcript: str = ""
    taint_slice: Optional[Any] = None
    taint_path: str = ""
    attacker_entry_point: str = ""
    trust_boundary: str = ""
    sink_expression: str = ""
    repo_path: str = ""
    file_path: str = ""
    line_number: int = 0
    created_at: str = field(default_factory=_utc_now_iso)
    submission_eligible: bool = False
    submission_violation_count: int = 0
    submission_violations: List[Dict[str, str]] = field(default_factory=list)
    submission_gate: Dict[str, Any] = field(default_factory=dict)
    target_synced_to_latest_upstream: bool = True
    lean4_draft_gate: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class HackerOneSubmissionGateResult:
    """Deterministic zero-violation pre-submission compliance decision for a HackerOne draft."""

    draft_id: str
    program_handle: str
    can_submit: bool
    violation_count: int
    violations: List[Dict[str, str]] = field(default_factory=list)
    passed_checks: List[str] = field(default_factory=list)
    summary: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def evaluate_hackerone_submission_violations(
    draft: HackerOneReportDraft,
    *,
    cool_off_mode: bool = False,
    draft_only: bool = False,
    cool_off_notice: Optional[str] = None,
    antibot_notice: Optional[str] = None,
    policy_rules: Optional[HackerOnePolicyRules] = None,
    submitted_fingerprints: Sequence[str] = (),
    duplicate_check_status: str = "",
    parser_sink_verdict: str = "",
    rl_priors: Optional[Dict[str, Any]] = None,
    require_runtime_poc: bool = True,
    evidence_tier: Optional[int] = None,
    reports_dir: Union[str, Path] = "reports",
    program_schema: Optional[Any] = None,
) -> HackerOneSubmissionGateResult:
    """
    Fail-closed, zero-violation pre-submission compliance gate for HackerOne reports.

    A draft may be submitted (via Mission Control Submit button, browser Submit button,
    or HackerOne API v1) ONLY when `violation_count == 0` (`can_submit is True`).
    """
    violations: List[Dict[str, str]] = []
    passed: List[str] = []

    def _add_v(code: str, category: str, message: str) -> None:
        violations.append({"code": code, "category": category, "message": message})

    # 1. Cool-off / Draft-Only Lock & Live Site Cool-Off Banner
    eff_cool_off = bool(
        cool_off_mode
        or draft_only
        or draft.draft_only_cool_off
        or is_cool_off_env_enabled()
        or bool(cool_off_notice)
    )
    if eff_cool_off:
        msg = (
            f"HackerOne site cool-off/limit banner detected: {cool_off_notice}"
            if cool_off_notice
            else "Cool-off / draft-only lock is active; submission is blocked."
        )
        _add_v("cool_off_active", "cool_off", msg)
    else:
        passed.append("cool_off_clear")

    # 2. Anti-bot / CAPTCHA Gate (never bypass; human must resolve directly)
    if antibot_notice:
        _add_v(
            "antibot_challenge_detected",
            "hitl_boundary",
            f"Anti-bot / CAPTCHA challenge present ({antibot_notice}); human completion required.",
        )
    else:
        passed.append("no_antibot_challenge")

    # 3. Handle & Official HackerOne URL Pinning
    try:
        validate_hackerone_handle(draft.program_handle)
        validate_hackerone_url(draft.submit_url)
        passed.append("hackerone_origin_pinned")
    except (ValueError, PermissionError) as exc:
        _add_v("invalid_hackerone_target", "origin_pinning", str(exc))

    # 4. Required Report Content
    missing_fields = [
        name
        for name, val in (
            ("title", draft.title),
            ("vulnerability_information", draft.vulnerability_information),
            ("impact", draft.impact),
        )
        if not str(val or "").strip()
    ]
    if missing_fields:
        _add_v(
            "missing_required_fields",
            "completeness",
            f"Draft is missing required field(s): {', '.join(missing_fields)}.",
        )
    else:
        passed.append("required_fields_present")

    # 5. Strict HIGH / CRITICAL HackerOne Severity Floor
    sev_norm = str(draft.severity_rating or "").strip().lower()
    if sev_norm not in ("high", "critical"):
        _add_v(
            "below_high_critical_floor",
            "severity_floor",
            f"Severity {draft.severity_rating!r} is below the HackerOne HIGH/CRITICAL floor.",
        )
    else:
        passed.append("high_critical_severity_floor")

    # 6. Evidence Lane & 4-State Epistemic Gate
    lane_norm = str(draft.evidence_lane or "").strip().upper()
    ep_norm = str(draft.epistemic_status or "").strip().upper()
    if lane_norm in ("SPECULATIVE_HYPOTHESIS", "LLM_HEURISTIC"):
        _add_v(
            "speculative_or_llm_only_lane",
            "epistemic_rigor",
            f"Evidence lane {lane_norm!r} is ineligible for HackerOne submission.",
        )
    else:
        passed.append("non_speculative_evidence_lane")

    if ep_norm not in (
        EpistemicStatus.PROVEN_RUNTIME.value,
        EpistemicStatus.PROVEN_STATIC_INVARIANT.value,
    ):
        _add_v(
            "epistemic_not_proven",
            "epistemic_rigor",
            f"Epistemic status {draft.epistemic_status!r} must be PROVEN_RUNTIME or PROVEN_STATIC_INVARIANT.",
        )
    else:
        passed.append("epistemic_proven")

    # 7. Program-Specific 4-Tier Evidence Standard (Level 3 runtime PoE; Level 4 OEM hardware logs)
    has_runtime_proof = bool(
        draft.poc_verified_runtime
        or ep_norm == EpistemicStatus.PROVEN_RUNTIME.value
        or lane_norm == "VERIFIED_EXPLOIT"
        or int(draft.poe_level or 0) >= 3
        or (evidence_tier is not None and int(evidence_tier) >= 3)
    )
    if require_runtime_poc and not has_runtime_proof:
        _add_v(
            "missing_live_runtime_poc",
            "evidence_standard",
            "Static Level 1 evidence alone is not eligible for HackerOne submission; Level 3 live runtime PoC is required.",
        )
    else:
        passed.append("runtime_evidence_standard_met")

    handle_low = str(draft.program_handle or "").strip().lower()
    combined_text = f"{draft.title}\n{draft.asset_identifier}\n{draft.vulnerability_information}\n{draft.impact}"
    is_oem_hw_target = any(h in handle_low for h in _OEM_HARDWARE_PROGRAM_HINTS) or bool(
        _OEM_KERNEL_PATH_RX.search(f"{draft.asset_identifier} {draft.title}")
    )
    if is_oem_hw_target:
        has_level4_hw = bool(
            (evidence_tier is not None and int(evidence_tier) >= 4)
            or _OEM_HARDWARE_LOG_EVIDENCE_RX.search(combined_text)
        )
        if not has_level4_hw:
            _add_v(
                "oem_hardware_level4_missing",
                "evidence_standard",
                f"Program/asset ({draft.program_handle} / {draft.asset_identifier}) requires Level 4 physical on-device hardware logs (dmesg/kmsg/tombstone/KASAN).",
            )
        else:
            passed.append("oem_level4_hardware_evidence_present")

    # 8. Scope Boundary
    if str(draft.scope_match_status or "").strip().lower() == "out_of_scope":
        _add_v(
            "out_of_scope_asset",
            "scope",
            f"Asset {draft.asset_identifier!r} is explicitly out of scope for {draft.program_handle}.",
        )
    else:
        passed.append("asset_not_out_of_scope")

    # 9. STRIDE Trust-Boundary & Recommended Route Gate
    stride_v = str(draft.stride_boundary_verdict or "").strip().upper()
    if stride_v in (
        "DOCUMENTED_AS_DESIGNED",
        "BOUNDARY_NOT_CROSSED",
        "HARDENING_CANDIDATE_NOT_BOUNTY",
    ):
        _add_v(
            "stride_boundary_not_crossed",
            "stride_trust_boundary",
            f"STRIDE verdict {stride_v!r} indicates a non-boundary, trusted-client, or as-designed issue.",
        )
    else:
        passed.append("stride_trust_boundary_ok")

    route_low = str(draft.recommended_route or "").strip().lower()
    if route_low in (
        "github_pr",
        "hardening_pr_only",
        "do_not_submit",
        "hold_local",
        "duplicate_risk_hold",
        "informative_prevented",
    ):
        _add_v(
            "recommended_route_non_hackerone",
            "routing_policy",
            f"Draft recommended_route={route_low!r} prohibits HackerOne submission.",
        )
    else:
        passed.append("hackerone_route_allowed")

    # 10. Duplicate / Already Submitted Guard
    dup_norm = str(duplicate_check_status or getattr(draft, "duplicate_check_status", "") or "").strip().upper()
    fp_set = {str(x).strip() for x in (submitted_fingerprints or ()) if str(x).strip()}
    if dup_norm in (
        "UPSTREAM_MATCH_FOUND",
        "HOLD_CROSS_REPORT_DUPLICATE",
        "HOLD_LIKELY_PATCHED_UPSTREAM",
    ):
        _add_v(
            "duplicate_or_patched_upstream",
            "dedup",
            f"Dedup gate flagged duplicate/upstream match ({dup_norm}).",
        )
    elif draft.fingerprint and draft.fingerprint in fp_set:
        _add_v(
            "already_submitted_fingerprint",
            "dedup",
            f"Fingerprint {draft.fingerprint} was already submitted to {draft.program_handle}.",
        )
    else:
        passed.append("dedup_clear")

    # 11. Safe Harbor & Low-Signal Exclusion Filter
    asset_str = str(draft.asset_identifier or "").strip()
    inferred_file_path = ""
    if asset_str and not asset_str.lower().startswith(("http://", "https://")):
        inferred_file_path = asset_str
    else:
        m_fp = re.search(r"\*\*Asset / File\*\*:\s*`([^`:]+)", str(draft.vulnerability_information or ""))
        if m_fp:
            inferred_file_path = m_fp.group(1).strip()
    synthetic_finding = {
        "rule_id": draft.source_rule_id,
        "title": draft.title,
        "description": draft.vulnerability_information[:1000],
        "cwe": draft.weakness_cwe,
        "file_path": inferred_file_path,
        "program_handle": draft.program_handle,
        "evidence_lane": draft.evidence_lane,
        "epistemic_status": draft.epistemic_status,
        "poe_level": draft.poe_level,
    }
    excl_reason = check_hackerone_signal_exclusions(
        synthetic_finding,
        policy_rules=policy_rules,
        epistemic_status=ep_norm,
        reports_dir=reports_dir,
    )
    if excl_reason == "rejected_h1_program_testing_freeze_active":
        _add_v(
            "program_testing_freeze_active",
            "testing_freeze",
            f"Program {draft.program_handle!r} is currently observing an active email-announced testing freeze.",
        )
    elif excl_reason:
        _add_v(
            "safe_harbor_or_signal_exclusion",
            "signal_protection",
            f"Blocked by HackerOne Safe Harbor / signal filter ({excl_reason}).",
        )
    else:
        passed.append("safe_harbor_signal_clear")

    # 12. RFC Parser-vs-Sink, Helper-String-Only & Offline Outbound Path Rewrite Gate
    ps_norm = str(parser_sink_verdict or "").strip().upper()
    if not ps_norm:
        try:
            from engine.parser_sink_gate import (
                ParserSpecVsSinkGate,
                VERDICT_HELPER_STRING_NO_SINK,
                VERDICT_OFFLINE_OUTBOUND_PATH_NO_AUTHZ_IMPACT,
            )

            ps_auto = ParserSpecVsSinkGate.evaluate(synthetic_finding, {"handle": handle_low})
            if ps_auto.verdict in (
                VERDICT_HELPER_STRING_NO_SINK,
                VERDICT_OFFLINE_OUTBOUND_PATH_NO_AUTHZ_IMPACT,
            ):
                ps_norm = ps_auto.verdict
        except Exception:
            pass
    if ps_norm in (
        "SPEC_DEVIATION_NO_DOWNSTREAM_SINK",
        "DOWNSTREAM_MITIGATED",
        "DOWNSTREAM_SINK_MITIGATED_BY_LAYER",
        "NO_CAPABILITY_DELTA",
        "NO_CAPABILITY_DELTA_BY_DESIGN",
        "HELPER_RETURNS_STRING_NO_DEPLOYED_SINK",
        "OFFLINE_OUTBOUND_PATH_REWRITE_NO_LIVE_AUTHZ_IMPACT",
    ):
        _add_v(
            "parser_spec_no_sink",
            "parser_vs_sink",
            f"Parser-vs-sink gate blocked submission ({ps_norm}).",
        )
    else:
        passed.append("parser_sink_ok")

    # 12b. Latest-Upstream Freshness & Lean 4 DraftQualityGate Check
    if getattr(draft, "target_synced_to_latest_upstream", True) is False:
        _add_v(
            "stale_checkout_not_synced_to_latest",
            "freshness",
            "Target checkout was not synced to latest upstream commit; refusing stale-checkout submission (precedent: Automattic #4340692).",
        )
    else:
        passed.append("target_synced_to_latest_upstream")

    l4_gate = getattr(draft, "lean4_draft_gate", None)
    if isinstance(l4_gate, dict) and l4_gate:
        l4_reasons = [
            str(r)
            for r in (l4_gate.get("reasons") or [])
            if str(r) and str(r) != "lean4_lake_unavailable"
        ]
        if l4_gate.get("passed") is False and l4_reasons:
            _add_v(
                "lean4_draft_quality_gate_rejected",
                "lean4_formal_gate",
                f"Lean 4 DraftQualityGate rejected draft: {', '.join(l4_reasons[:5])}.",
            )
        else:
            passed.append("lean4_draft_quality_gate_ok")

    # 13. Program RoE AI Disclosure & Gmail H1 RL Calibrated Rules
    if policy_rules is not None and policy_rules.ai_disclosure_required and not draft.ai_disclosure_included:
        _add_v(
            "roe_ai_disclosure_missing",
            "roe_policy",
            f"Program {draft.program_handle} requires AI tooling disclosure, which is missing from this draft.",
        )
    else:
        passed.append("roe_disclosure_ok")

    rl_violation_hit = ""
    if isinstance(rl_priors, dict):
        try:
            from engine.gmail_h1_rl_ingester import is_program_in_testing_freeze

            disc_rules = rl_priors.get("discovered_rules") if isinstance(rl_priors.get("discovered_rules"), dict) else None
            if disc_rules is None and isinstance(rl_priors.get("testing_freezes"), list):
                disc_rules = {"testing_freezes": rl_priors.get("testing_freezes")}
            active_frz = is_program_in_testing_freeze(handle_low, discovered_rules=disc_rules) if disc_rules else None
            if active_frz is not None:
                rl_violation_hit = (
                    f"program_testing_freeze_active ({handle_low}: "
                    f"{active_frz.get('freeze_start_utc') or '?'}..{active_frz.get('freeze_end_utc') or '?'})"
                )
        except Exception:
            pass
    if not rl_violation_hit and handle_low == "ruby" and _RL_BLOCKER_BUNDLED_GEM_RX.search(combined_text):
        rl_violation_hit = "bundled_gem_out_of_scope (Ruby program excludes bundled/default gems)"
    elif not rl_violation_hit and _RL_BLOCKER_TRUSTED_DATASTORE_RX.search(combined_text):
        rl_violation_hit = "trusted_backend_datastore_not_boundary"
    elif not rl_violation_hit and _RL_BLOCKER_LOCALHOST_OSS_RX.search(combined_text) and not has_runtime_proof:
        rl_violation_hit = "open_source_repo_not_prod_infra (localhost/local-only without remote boundary)"
    elif not rl_violation_hit and isinstance(rl_priors, dict):
        blocked_progs = {
            str(p).strip().lower()
            for p in (rl_priors.get("blocked_programs") or rl_priors.get("high_rejection_programs") or ())
            if str(p).strip()
        }
        if handle_low in blocked_progs and not has_runtime_proof:
            rl_violation_hit = f"high_rejection_program_without_runtime_poc ({handle_low})"
    if rl_violation_hit:
        _add_v("gmail_h1_rl_violation_rule", "gmail_h1_rl", f"Blocked by calibrated HackerOne RL rule: {rl_violation_hit}.")
    else:
        passed.append("gmail_h1_rl_clear")

    # 13b. Canonical ProgramScopeSchema Rule Compliance Check
    eff_schema = program_schema
    if eff_schema is None and handle_low and handle_low != "generic":
        try:
            from engine.program_scope_schema import load_program_scope_schema

            eff_schema = load_program_scope_schema(handle_low, reports_dir=reports_dir)
        except Exception:  # noqa: BLE001
            eff_schema = None
    if eff_schema is not None:
        try:
            from engine.program_scope_schema import ProgramScopeSchema, evaluate_finding_against_program_schema

            if isinstance(eff_schema, dict):
                eff_schema = ProgramScopeSchema.from_dict(eff_schema)
            if isinstance(eff_schema, ProgramScopeSchema):
                draft_probe = {
                    "program_handle": draft.program_handle,
                    "title": draft.title,
                    "description": f"{draft.vulnerability_information}\n{draft.impact}",
                    "cwe": draft.weakness_cwe,
                    "severity": draft.severity_rating,
                    "asset_identifier": draft.asset_identifier,
                    "file_path": draft.file_path,
                    "poe_level": draft.poe_level,
                    "epistemic_status": draft.epistemic_status,
                    "poc_verified_runtime": draft.poc_verified_runtime,
                    "target_synced_to_latest_upstream": draft.target_synced_to_latest_upstream,
                }
                ps_verdict = evaluate_finding_against_program_schema(eff_schema, draft_probe)
                if not ps_verdict.allowed:
                    _add_v(
                        "program_schema_rule_violation",
                        "program_scope_schema",
                        f"Blocked by ProgramScopeSchema ({ps_verdict.verdict}): {ps_verdict.rationale}",
                    )
                else:
                    passed.append("program_schema_clear")
        except Exception:  # noqa: BLE001
            pass

    # 14. Secrets & HIPAA PHI Zero-Leakage Check
    unredacted_fields: List[str] = []
    for fname, raw_val in (
        ("title", draft.title),
        ("vulnerability_information", draft.vulnerability_information),
        ("impact", draft.impact),
    ):
        txt = str(raw_val or "")
        if txt and _scrub_secrets_and_phi(txt) != txt:
            unredacted_fields.append(fname)
    if unredacted_fields:
        _add_v(
            "unredacted_secret_or_phi",
            "zero_leakage",
            f"Unredacted secret/token or HIPAA PHI detected in field(s): {', '.join(unredacted_fields)}.",
        )
    else:
        passed.append("secrets_and_phi_zero_leakage")

    can_submit = len(violations) == 0
    summary = (
        f"ZERO VIOLATIONS ({len(passed)} checks passed) — eligible for gated submission."
        if can_submit
        else f"BLOCKED ({len(violations)} violation(s)): " + "; ".join(v["code"] for v in violations[:5])
    )
    return HackerOneSubmissionGateResult(
        draft_id=draft.draft_id,
        program_handle=draft.program_handle,
        can_submit=can_submit,
        violation_count=len(violations),
        violations=violations,
        passed_checks=passed,
        summary=summary,
    )


def compute_finding_fingerprint(finding: Dict[str, Any], program_handle: str) -> str:
    """Stable SHA-256 deduplication key preventing duplicate submissions for the same finding."""
    canonical = "|".join(
        [
            str(program_handle or "").strip().lower(),
            str(finding.get("rule_id") or "").strip().upper(),
            str(finding.get("file_path") or finding.get("file") or "").replace("\\", "/").strip().lower(),
            str(finding.get("line_number") or finding.get("line") or 1),
            str(finding.get("cwe") or finding.get("cwe_id") or "").strip().upper(),
        ]
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:24]


def filter_eligible_findings(
    findings: Sequence[Dict[str, Any]],
    *,
    min_severity: str = "high",
    max_reports: int = 5,
    submitted_fingerprints: Optional[Sequence[str]] = None,
    program_handle: str = "",
    policy_rules: Optional[HackerOnePolicyRules] = None,
    strict_epistemic: bool = True,
    enforce_signal_filter: bool = True,
    allow_unresolved_local_drafts: bool = False,
    repo_path: Optional[Union[str, Path]] = None,
    require_taint_and_runtime_poc: bool = True,
    reports_dir: Union[str, Path] = "reports",
    program_schema: Optional[Any] = None,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """
    Strict HackerOne Code-of-Conduct Anti-Slop, 4-State Epistemic & Signal Protection Gate:
      - Enforces the 4-state Epistemic Lattice (`engine/epistemic_state.py`): rejects `REFUTED`,
        `LLM_HEURISTIC`, multi-LLM correlated-only claims lacking an independent oracle, and
        spoofed `PROVEN_*` labels without independent oracles.
      - Rejects `UNRESOLVED` findings by default (`allow_unresolved_local_drafts=False`).
        When `allow_unresolved_local_drafts=True`, `HIGH`/`CRITICAL` `DETERMINISTIC_STATIC`
        findings backed by `>= 1` non-LLM independent oracle may be staged as local
        `needs_live_poc` review drafts while preserving honest `epistemic_status="UNRESOLVED"`
        (and remaining strictly blocked from submission by `evaluate_hackerone_submission_violations`).
      - Rejects Lane 3 `SPECULATIVE_HYPOTHESIS` findings (unverified ARTEX/PromptSmuggler leads).
      - Rejects HackerOne Safe Harbor exclusions (DoS/DDoS/ReDoS, social engineering) and
        standard non-qualifying low-signal categories (missing headers, self-XSS, SPF/DMARC,
        test/fixture paths, and program-specific excluded classes).
      - Enforces the HackerOne HIGH/CRITICAL-only severity floor (rejects INFO/LOW/MEDIUM).
      - Rejects findings lacking concrete file/line/endpoint location OR concrete evidence/PoC.
      - Rejects already-submitted fingerprints in the local deduplication ledger.
    Returns `(eligible_findings, rejected_with_reasons)`.
    """
    requested_rank = _SEVERITY_RANK.get(str(min_severity or "high").strip().lower(), _SEVERITY_RANK["high"])
    min_rank = max(_SEVERITY_RANK["high"], requested_rank)
    effective_min_sev = "critical" if min_rank >= _SEVERITY_RANK["critical"] else "high"
    seen_fps = set(submitted_fingerprints or ())
    eligible: List[Dict[str, Any]] = []
    rejected: List[Dict[str, Any]] = []

    for raw in findings or ():
        if not isinstance(raw, dict):
            continue
        existing_j = raw.get("status_justification") if isinstance(raw.get("status_justification"), dict) else {}
        raw_ep = str(raw.get("epistemic_status") or existing_j.get("epistemic_status") or "").strip().upper()
        shield_refuted = bool(raw.get("formal_signal_shield_refuted"))
        if shield_refuted or raw_ep == EpistemicStatus.REFUTED.value:
            shield_meta = raw.get("formal_signal_shield") if isinstance(raw.get("formal_signal_shield"), dict) else {}
            rej_item: Dict[str, Any] = {
                "rule_id": raw.get("rule_id"),
                "reason": "informative_prevented_formal_signal_shield" if shield_refuted else "rejected_epistemic_refuted",
                "ticket_state": "informative_prevented",
                "epistemic_status": EpistemicStatus.REFUTED.value,
                "formal_signal_shield_refuted": shield_refuted,
            }
            if shield_meta:
                rej_item["formal_signal_shield"] = {
                    "prover": shield_meta.get("prover"),
                    "proof_digest": shield_meta.get("proof_digest"),
                    "reason": shield_meta.get("reason"),
                    "slice_sha256": shield_meta.get("slice_sha256"),
                }
            rejected.append(rej_item)
            continue

        scanner = str(raw.get("scanner") or "")
        poe = int(raw.get("poe_level", 1) or 1)
        lane = str(raw.get("evidence_lane") or "").upper()
        if not lane:
            if poe >= 3:
                lane = "VERIFIED_EXPLOIT"
            elif scanner in ("Module-17-ARTEX", "Module-17-ARTEX-DualGraph", "Module-19-PromptSmuggler"):
                lane = "SPECULATIVE_HYPOTHESIS"
            else:
                lane = "DETERMINISTIC_STATIC"

        if lane == "SPECULATIVE_HYPOTHESIS":
            rejected.append({"rule_id": raw.get("rule_id"), "reason": "rejected_speculative_hypothesis_lane3"})
            continue

        # 1. Strict 4-State Epistemic Lattice Gate (blocks REFUTED, flaky <100% repro, LLM-only consensus,
        #    and UNRESOLVED unless explicitly staging local `needs_live_poc` review drafts with >=1 independent oracle)
        resolved_epistemic = ""
        if strict_epistemic:
            existing_j = raw.get("status_justification") if isinstance(raw.get("status_justification"), dict) else {}
            raw_ep = str(raw.get("epistemic_status") or existing_j.get("epistemic_status") or "").strip().upper()
            ver_status = str(raw.get("verification_status") or raw.get("verdict") or "").strip().upper()
            z3_status = str(raw.get("z3_status") or "").strip().lower()
            poe_ver_status = str(raw.get("poe_verification_status") or "").strip().lower()
            indep_oracles, corr_oracles = _extract_oracles_from_finding({**raw, "evidence_lane": lane})

            if (
                raw_ep == EpistemicStatus.REFUTED.value
                or raw.get("false_positive") is True
                or z3_status == "unsat"
                or poe_ver_status in ("downgraded_false_positive", "refuted")
                or ver_status in _REFUTED_VERIFICATION_STATUSES
            ):
                rejected.append({"rule_id": raw.get("rule_id"), "reason": "rejected_epistemic_refuted"})
                continue

            if has_flaky_reproduction(raw):
                rejected.append({"rule_id": raw.get("rule_id"), "reason": "rejected_epistemic_flaky_reproduction"})
                continue

            if lane == "LLM_HEURISTIC" or raw.get("llm_only") is True or (corr_oracles and not indep_oracles):
                rejected.append(
                    {"rule_id": raw.get("rule_id"), "reason": "rejected_epistemic_llm_only_no_independent_oracle"}
                )
                continue

            if raw_ep == EpistemicStatus.UNRESOLVED.value or ver_status in _UNRESOLVED_VERIFICATION_STATUSES:
                if allow_unresolved_local_drafts and lane == "DETERMINISTIC_STATIC" and bool(indep_oracles):
                    # Preserve honest UNRESOLVED epistemic label for local `needs_live_poc` review drafts;
                    # submission gate still strictly blocks submission until Level 3 runtime PoC is proven.
                    resolved_epistemic = EpistemicStatus.UNRESOLVED.value
                else:
                    rejected.append({"rule_id": raw.get("rule_id"), "reason": "rejected_epistemic_unresolved"})
                    continue
            elif raw_ep in (EpistemicStatus.PROVEN_RUNTIME.value, EpistemicStatus.PROVEN_STATIC_INVARIANT.value):
                # Enforce the Lean 4 hard cap + strict 100% reproducibility: PROVEN_* MUST have >=1 non-LLM independent oracle
                checked = attach_epistemic_metadata(
                    dict(raw),
                    justification={
                        **existing_j,
                        "epistemic_status": raw_ep,
                        "independent_oracles": indep_oracles,
                        "correlated_oracles": corr_oracles,
                    },
                )
                if checked.get("epistemic_status") not in (
                    EpistemicStatus.PROVEN_RUNTIME.value,
                    EpistemicStatus.PROVEN_STATIC_INVARIANT.value,
                ):
                    rejected.append(
                        {"rule_id": raw.get("rule_id"), "reason": "rejected_epistemic_llm_only_no_independent_oracle"}
                    )
                    continue
                resolved_epistemic = str(checked["epistemic_status"])
            else:
                # Deterministic legacy finding without explicit epistemic_status tag:
                # verify through attach_epistemic_metadata for runtime claims so partial repro cannot spoof PROVEN_RUNTIME
                checked = attach_epistemic_metadata(dict(raw))
                if lane == "VERIFIED_EXPLOIT" and poe >= 3:
                    if checked.get("epistemic_status") != EpistemicStatus.PROVEN_RUNTIME.value:
                        rejected.append({"rule_id": raw.get("rule_id"), "reason": "rejected_epistemic_unresolved"})
                        continue
                    resolved_epistemic = EpistemicStatus.PROVEN_RUNTIME.value
                else:
                    resolved_epistemic = EpistemicStatus.PROVEN_STATIC_INVARIANT.value
        else:
            if has_flaky_reproduction(raw):
                rejected.append({"rule_id": raw.get("rule_id"), "reason": "rejected_epistemic_flaky_reproduction"})
                continue
            resolved_epistemic = str(
                raw.get("epistemic_status")
                or (
                    EpistemicStatus.PROVEN_RUNTIME.value
                    if (lane == "VERIFIED_EXPLOIT" and poe >= 3)
                    else EpistemicStatus.PROVEN_STATIC_INVARIANT.value
                )
            ).upper()

        # 2. Minimum severity check (strict HackerOne HIGH/CRITICAL-only floor)
        sev_low = str(raw.get("severity") or "low").strip().lower()
        if _SEVERITY_RANK.get(sev_low, 0) < min_rank:
            rejected.append({"rule_id": raw.get("rule_id"), "reason": f"below_min_severity({sev_low}<{effective_min_sev})"})
            continue

        # 3. Concrete location + concrete PoC/evidence requirement
        file_loc = str(raw.get("file_path") or raw.get("file") or "").strip()
        evidence = str(
            raw.get("evidence")
            or raw.get("raw_probe")
            or raw.get("counterexample_witness")
            or raw.get("description")
            or ""
        ).strip()
        if not file_loc or not evidence:
            rejected.append({"rule_id": raw.get("rule_id"), "reason": "missing_concrete_location_or_evidence"})
            continue

        # 4. HackerOne Safe Harbor & Signal Protection Exclusion Filter
        if enforce_signal_filter:
            excl_reason = check_hackerone_signal_exclusions(
                {**raw, "program_handle": raw.get("program_handle") or program_handle},
                policy_rules=policy_rules,
                epistemic_status=resolved_epistemic,
                reports_dir=reports_dir,
                program_schema=program_schema,
            )
            if excl_reason:
                rejected.append({"rule_id": raw.get("rule_id"), "reason": excl_reason})
                continue

        # 4b. R3 End-to-End Untrusted-Input Taint & Reproduced Runtime PoC Gate
        #     (applies unconditionally, even when allow_unresolved_local_drafts=True)
        if require_taint_and_runtime_poc:
            r3_probe = {
                **raw,
                "evidence_lane": lane,
                "epistemic_status": resolved_epistemic,
            }
            r3_res = evaluate_taint_and_runtime_poc_gate(
                r3_probe,
                repo_path=repo_path if repo_path is not None else raw.get("repo_path"),
                file_path=file_loc,
                line_number=int(raw.get("line_number") or raw.get("line") or 0),
                verification_meta=(
                    raw.get("verification_meta")
                    if isinstance(raw.get("verification_meta"), dict)
                    else None
                ),
                poc_transcript=str(
                    raw.get("poc_transcript")
                    or raw.get("runtime_transcript")
                    or raw.get("verification_transcript")
                    or raw.get("poc_output")
                    or ""
                ),
            )
            if not r3_res["passed"]:
                rejected.append(
                    {
                        "rule_id": raw.get("rule_id"),
                        "reason": r3_res["rejection_code"],
                        "r3_reason": r3_res["reason"],
                        "r3_gate": r3_res,
                    }
                )
                continue

        # 5. Local SHA-256 deduplication ledger
        fp = compute_finding_fingerprint(raw, program_handle)
        if fp in seen_fps:
            rejected.append({"rule_id": raw.get("rule_id"), "reason": "duplicate_in_submission_ledger"})
            continue
        seen_fps.add(fp)
        eligible.append(
            {
                **raw,
                "evidence_lane": lane,
                "epistemic_status": resolved_epistemic,
                "_h1_fingerprint": fp,
            }
        )

    _ep_sort_rank = {
        EpistemicStatus.PROVEN_RUNTIME.value: 0,
        EpistemicStatus.PROVEN_STATIC_INVARIANT.value: 1,
        EpistemicStatus.UNRESOLVED.value: 2,
    }
    _high_signal_code_scanners = (
        "verificationinversion",
        "deeprepoaudit",
        "semgrep",
        "mantis",
        "aiscan",
        "arxiv",
        "last30days",
        "codeql",
    )
    eligible.sort(
        key=lambda f: (
            _ep_sort_rank.get(str(f.get("epistemic_status") or "").upper(), 3),
            0 if f.get("evidence_lane") == "VERIFIED_EXPLOIT" else 1,
            -_SEVERITY_RANK.get(str(f.get("severity") or "low").lower(), 0),
            0
            if (
                bool(f.get("z3_witness"))
                or any(tok in str(f.get("scanner") or "").lower() for tok in _high_signal_code_scanners)
            )
            else 1,
            str(f.get("rule_id") or ""),
        )
    )
    cap = max(1, int(max_reports or 5))
    return eligible[:cap], rejected


def validate_finding_against_scope(
    finding: Dict[str, Any],
    campaign: HackerOneCampaign,
) -> str:
    """
    Checks whether a finding's asset/file matches a campaign's in-scope or out-of-scope assets
    using strict DNS label-boundary matching for hostnames/URLs (preventing `*.amazon.com`
    from matching `notamazon.com` or `amazon.com.evil.tld`).
    """
    from engine.program_eligibility_db import _normalize_hostname, host_matches_scope_pattern

    raw_asset = str(finding.get("asset_identifier") or "").strip()
    raw_file = str(finding.get("file_path") or "").strip()
    raw_title = str(finding.get("title") or "").strip()

    candidate_hosts: List[str] = []
    for cand in (raw_asset, raw_file):
        h = _normalize_hostname(cand)
        if h and "." in h and not h.endswith((".py", ".ts", ".js", ".go", ".rs", ".java", ".rb", ".c", ".cpp", ".h", ".yml", ".yaml", ".json", ".md", ".sh", ".ps1")):
            candidate_hosts.append(h)

    target_blob = " ".join([raw_file, raw_asset, raw_title]).lower()

    def _asset_matches(scope_entry: str) -> bool:
        entry = str(scope_entry or "").strip().lower()
        if not entry:
            return False
        # Strict DNS label-boundary matching for domain/wildcard/URL scope entries
        is_domain_or_url = (
            "://" in entry
            or entry.startswith("*.")
            or (bool(re.match(r"^[a-z0-9*.-]+\.[a-z*]{2,}$", entry.split("/", 1)[0])) and "github.com/" not in entry)
        )
        if is_domain_or_url and not entry.startswith("https://github.com/"):
            if candidate_hosts:
                return any(host_matches_scope_pattern(ch, entry) for ch in candidate_hosts)
            # Extract hostname tokens from target_blob and verify exact DNS label match
            for tok in re.findall(r"\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b", target_blob):
                if host_matches_scope_pattern(tok, entry):
                    return True
            return False
        # Source repository URL or package identifier match
        norm_entry = entry.rstrip("/").removesuffix(".git")
        return bool(norm_entry) and (norm_entry in target_blob or norm_entry == campaign.handle.lower())

    for oos in campaign.out_of_scope_assets:
        if _asset_matches(oos):
            return "out_of_scope"
    if not campaign.in_scope_assets:
        return "manual_verify_required"
    for ins in campaign.in_scope_assets:
        if _asset_matches(ins):
            return "in_scope"
    return "manual_verify_required"


_RAW_AST_DUMP_LINE_RX = re.compile(
    r"^(?:\s*(?:Module|FunctionDef|AsyncFunctionDef|ClassDef|Assign|Expr|Call|Attribute|Name|Constant)\s*\(.*|.*ast\.dump\(.*)$",
    re.IGNORECASE,
)
_RAW_AST_DUMP_INLINE_RX = re.compile(
    r"\b(?:Module|FunctionDef|AsyncFunctionDef|ClassDef|Assign|Expr|Call|Attribute)\s*\([^`\n]*(?:body|targets|func|args|value)\s*=[^`\n]*\)",
    re.IGNORECASE,
)
_INTERNAL_SCANNER_LEAK_RX = re.compile(
    r"(?:,?\s*draft_intel\s*=\s*`?[^`\s,)]+`?|VERIFIED_EXPLOIT\s*\(\s*poe_level\s*=\s*3\s*\)|\bRFCHUNT-SEC-001\b)",
    re.IGNORECASE,
)


def _strip_internal_scanner_artifacts(text: str, *, allow_runtime_label: bool = False) -> str:
    """Strips internal scanner debug artifacts (`draft_intel=...`, `RFCHUNT-SEC-001`, raw AST dumps)."""
    raw = str(text or "")
    if not raw:
        return ""
    cleaned_lines: List[str] = []
    for ln in raw.splitlines():
        if _RAW_AST_DUMP_LINE_RX.match(ln):
            continue
        ln_clean = _RAW_AST_DUMP_INLINE_RX.sub("", ln)
        ln_clean = re.sub(r",?\s*draft_intel\s*=\s*`?[^`\s,)]+`?", "", ln_clean, flags=re.IGNORECASE)
        ln_clean = re.sub(r"\s*\(?\s*`?RFCHUNT-SEC-001`?\s*\)?", "", ln_clean, flags=re.IGNORECASE)
        if not allow_runtime_label:
            ln_clean = re.sub(
                r"VERIFIED_EXPLOIT\s*\(\s*poe_level\s*=\s*3\s*\)",
                "Static source & AST verification",
                ln_clean,
                flags=re.IGNORECASE,
            )
        ln_clean = re.sub(r"\(\s*`\s*`\s*\)", "", ln_clean).rstrip()
        if ln_clean or not ln.strip():
            cleaned_lines.append(ln_clean)
    return "\n".join(cleaned_lines).strip()


def _render_formal_handoff_evidence_lines(finding: Dict[str, Any]) -> List[str]:
    """Renders concise Formal Verification & Runtime Reproduction Evidence for PROVEN_RUNTIME drafts."""
    handoff = finding.get("formal_handoff_proof") if isinstance(finding.get("formal_handoff_proof"), dict) else {}
    patch_certified = bool(finding.get("patch_delta_certified"))
    if not handoff and not patch_certified:
        return []

    source_prover = str(
        handoff.get("source_prover")
        or handoff.get("prover")
        or finding.get("formal_prover")
        or finding.get("scanner")
        or ""
    ).strip()
    spec_origin = str(
        handoff.get("spec_origin")
        or handoff.get("suite")
        or finding.get("spec_origin")
        or finding.get("formal_spec_suite")
        or ""
    ).strip()
    witness_hash = str(
        handoff.get("witness_hash")
        or handoff.get("seed_hash")
        or finding.get("witness_hash")
        or ""
    ).strip()
    replay_exec = str(
        handoff.get("runtime_executor")
        or handoff.get("executor")
        or finding.get("verification_backend")
        or "runtime_poe_replay"
    ).strip()
    witness_confirmed = handoff.get("runtime_confirmed")
    if witness_confirmed is None:
        witness_confirmed = bool(
            finding.get("poc_verified_runtime")
            or finding.get("runtime_poe_verified")
            or str(finding.get("epistemic_status") or "").strip().upper() == EpistemicStatus.PROVEN_RUNTIME.value
        )

    lines: List[str] = ["", "## Formal Verification & Runtime Reproduction Evidence"]
    if source_prover and spec_origin:
        lines.append(f"- **Source Prover / Spec Origin**: `{source_prover}` (`{spec_origin}`)")
    elif source_prover:
        lines.append(f"- **Source Prover**: `{source_prover}`")
    elif spec_origin:
        lines.append(f"- **Spec Origin**: `{spec_origin}`")
    if witness_hash:
        lines.append(f"- **Witness Hash**: `{witness_hash}`")
    lines.append(
        f"- **Runtime Replay Executor**: `{replay_exec}` (concrete witness confirmed=`{bool(witness_confirmed)}`)"
    )
    if patch_certified:
        lines.append("- **Patch-Delta Certification**: `Fail-Before-Fix / Pass-After-Fix: CERTIFIED`")
    return lines


def build_hackerone_report_draft(
    finding: Dict[str, Any],
    campaign: HackerOneCampaign,
    *,
    asset_override: str = "",
    include_ai_disclosure: bool = False,
    cool_off_mode: bool = False,
    repo_path: Optional[Union[str, Path]] = None,
    ev_dict: Optional[Dict[str, Any]] = None,
    policy_rules: Optional[HackerOnePolicyRules] = None,
    enable_intelligent_llm: bool = True,
    llm_synthesizer_fn: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None,
    dry_run: bool = False,
) -> HackerOneReportDraft:
    """Formats a verified or deterministic RFCHunt finding into a context-grounded, secret- & PHI-redacted HackerOne draft."""
    from engine.hackerone_draft_intel import build_intelligent_draft_sections

    raw_rule_id = str(finding.get("rule_id") or "").strip()
    rule_id = "" if raw_rule_id == "RFCHUNT-SEC-001" else raw_rule_id
    scanner = str(finding.get("scanner") or "RFCHunt")
    cwe = str(finding.get("cwe") or finding.get("cwe_id") or "CWE-20").upper()
    raw_sev = str(finding.get("severity") or "medium").strip().lower()
    h1_sev = raw_sev if raw_sev in ("critical", "high", "medium", "low") else "low"
    lane = str(finding.get("evidence_lane") or "DETERMINISTIC_STATIC")
    poe_level = int(finding.get("poe_level", 1) or 1)
    epistemic_status = str(
        finding.get("epistemic_status")
        or (
            EpistemicStatus.PROVEN_RUNTIME.value
            if (lane == "VERIFIED_EXPLOIT" and poe_level >= 3)
            else EpistemicStatus.PROVEN_STATIC_INVARIANT.value
        )
    ).upper()
    is_runtime_proven = epistemic_status == EpistemicStatus.PROVEN_RUNTIME.value and poe_level >= 3
    if not is_runtime_proven and poe_level >= 3:
        poe_level = 2 if (finding.get("z3_witness") or finding.get("proof_oracle_result")) else 1

    file_path = str(finding.get("file_path") or finding.get("file") or "repository")
    line_num = int(finding.get("line_number") or finding.get("line") or 1)

    default_title_prefix = rule_id if rule_id else cwe
    title = _scrub_secrets_and_phi(str(finding.get("title") or f"{default_title_prefix} security defect in {Path(file_path).name}"))[:140]
    evidence = _strip_internal_scanner_artifacts(
        _scrub_secrets_and_phi(str(finding.get("evidence") or finding.get("raw_probe") or "")),
        allow_runtime_label=is_runtime_proven,
    )
    witness = _scrub_secrets_and_phi(str(finding.get("counterexample_witness") or ""))
    formula = str(finding.get("violated_invariant_formula") or "").strip()

    rules_dict = (
        policy_rules.to_dict()
        if policy_rules is not None
        else (campaign.policy_rules if isinstance(campaign.policy_rules, dict) else {})
    )
    policy_ai_req = bool((rules_dict or {}).get("ai_disclosure_required", False))
    eff_ai_disclosure = bool(include_ai_disclosure or policy_ai_req)

    intel = build_intelligent_draft_sections(
        finding={**finding, "rule_id": rule_id, "evidence": evidence},
        program_handle=campaign.handle,
        policy_text=campaign.policy_text,
        policy_rules=rules_dict,
        ev_dict=ev_dict,
        repo_root=repo_path,
        epistemic_status=epistemic_status,
        poe_level=poe_level,
        scrub_fn=_scrub_secrets_and_phi,
        enable_llm=enable_intelligent_llm,
        dry_run=dry_run,
        llm_synthesizer_fn=llm_synthesizer_fn,
    )

    fp = str(finding.get("_h1_fingerprint") or compute_finding_fingerprint(finding, campaign.handle))
    draft_id = f"H1-{campaign.handle.upper()}-{fp[:8].upper()}"
    asset_id = asset_override.strip() or (campaign.in_scope_assets[0] if campaign.in_scope_assets else f"{Path(file_path).name}:{line_num}")
    scope_status = validate_finding_against_scope({**finding, "asset_identifier": asset_id}, campaign)

    if is_runtime_proven:
        verification_basis = f"Non-destructive runtime reproduction (`poe_level={poe_level}`)"
    elif poe_level == 2 or bool(finding.get("z3_witness")) or bool(finding.get("proof_oracle_result")) or any(
        tok in scanner.lower() for tok in ("z3", "lean", "prooforacle")
    ):
        verification_basis = "Formal Z3/Lean4 static witness"
    else:
        verification_basis = "Static source & AST verification"

    detector_label = f"`{scanner}` / `{rule_id}`" if rule_id else f"`{scanner}`"
    weakness_id_val = finding.get("weakness_id")
    weakness_line = (
        f"- **Weakness**: `{cwe}` (HackerOne `weakness_id={weakness_id_val}`)"
        if weakness_id_val is not None
        else f"- **Weakness**: `{cwe}`"
    )
    sv = (ev_dict or {}).get("stride_verdict") or {}
    entry_pt = str(finding.get("attacker_entry_point") or finding.get("entry_point") or "").strip()
    trust_bnd = str(finding.get("trust_boundary") or sv.get("target_boundary") or "").strip()
    if entry_pt and trust_bnd:
        boundary_line = f"- **Entry Point & Trust Boundary**: `{entry_pt}` crossing `{trust_bnd}`"
    elif entry_pt:
        boundary_line = f"- **Entry Point & Trust Boundary**: `{entry_pt}`"
    elif trust_bnd:
        boundary_line = f"- **Entry Point & Trust Boundary**: `{trust_bnd}`"
    else:
        sym_hint = str(finding.get("function_name") or finding.get("symbol") or "").strip()
        loc_hint = f"{intel.display_path or file_path}:{line_num}" + (f" (`{sym_hint}`)" if sym_hint else "")
        boundary_line = f"- **Entry Point & Trust Boundary**: Untrusted caller input reaching `{loc_hint}` (`{cwe}`)"

    vuln_info_parts: List[str] = [
        "## Executive Summary",
        _strip_internal_scanner_artifacts(intel.executive_summary, allow_runtime_label=is_runtime_proven),
    ]
    if intel.policy_excerpts or intel.policy_alignment_summary:
        vuln_info_parts.extend(["", "## Policy Alignment", f"- {intel.policy_alignment_summary}"])
        for ex in intel.policy_excerpts:
            vuln_info_parts.append(f'- *"{ex}"*')

    vuln_info_parts.extend(
        [
            "",
            "## Affected Component & Location",
            f"- **Structured Scope Asset**: `{asset_id}`",
            f"- **Asset / File**: `{intel.display_path or file_path}:{line_num}`",
            weakness_line,
            boundary_line,
            f"- **Verification Basis**: {verification_basis} (detected by {detector_label})",
        ]
    )
    if intel.code_snippet:
        vuln_info_parts.extend(["", "## Source Context", f"```{intel.code_fence}\n{intel.code_snippet}\n```"])
    if intel.sibling_contrasts:
        vuln_info_parts.extend(["", f"## Sibling-Module Invariant Contrast ({intel.guard_description or 'defensive guards'})"])
        for sib in intel.sibling_contrasts:
            vuln_info_parts.append(f"- `{sib['file']}:{sib['line']}`: `{sib['snippet']}`")

    vuln_info_parts.extend(
        [
            "",
            "## Steps to Reproduce (PoC)",
            _strip_internal_scanner_artifacts("\n".join(intel.root_cause_steps), allow_runtime_label=is_runtime_proven),
        ]
    )
    if formula:
        vuln_info_parts.extend(["", "## Violated Security Invariant", f"```text\n{formula}\n```"])
    if evidence:
        vuln_info_parts.extend(["", "## Supporting Evidence (Secrets & PHI Redacted)", f"```text\n{evidence[:1500]}\n```"])
    if witness:
        vuln_info_parts.extend(["", "## Counterexample Witness", f"```json\n{witness[:1000]}\n```"])
    vuln_info_parts.extend(
        [
            "",
            "## Recommended Fix",
            _strip_internal_scanner_artifacts(intel.remediation_guidance, allow_runtime_label=is_runtime_proven),
        ]
    )
    if intel.verification_items:
        vuln_info_parts.extend(["", f"## {intel.verification_heading}"])
        for item in intel.verification_items:
            vuln_info_parts.append(f"- {_strip_internal_scanner_artifacts(item, allow_runtime_label=is_runtime_proven)}")
    if is_runtime_proven or epistemic_status == EpistemicStatus.PROVEN_RUNTIME.value:
        formal_ev_lines = _render_formal_handoff_evidence_lines(finding)
        if formal_ev_lines:
            vuln_info_parts.extend(formal_ev_lines)
    vuln_info_parts.extend(
        [
            "",
            "## Verification Archive Contents",
            "The attached `<slug>_verification.zip` archive contains the following redacted verification artifacts:",
            "- `README.md` — Archive manifest, revision/file metadata, and offline inspection steps",
            "- `report.md` — Full vulnerability narrative and impact summary",
            "- `source_evidence.txt` — Redacted source snippet, pinned revision SHA, and file SHA-256",
            "- `verification_transcript.txt` — Non-destructive verification transcript and assertion output",
            "- `remediation.md` — Concrete defensive remediation guidance",
            "- `metadata.json` — Structured draft metadata and Draft-Only HITL guard flags",
        ]
    )
    if eff_ai_disclosure:
        vuln_info_parts.extend(
            [
                "",
                "## Research Methodology & Tooling Disclosure",
                (
                    "Static/invariant analysis was assisted by RFCHunt (local deterministic analyzers and/or local ModelFusion) "
                    "and manually validated by the submitting researcher with a concrete PoC prior to disclosure."
                ),
            ]
        )

    impact_text = _strip_internal_scanner_artifacts(
        _scrub_secrets_and_phi(intel.security_impact),
        allow_runtime_label=is_runtime_proven,
    )

    raw_body = _strip_internal_scanner_artifacts("\n".join(vuln_info_parts), allow_runtime_label=is_runtime_proven)
    try:
        from engine.draft_qa_checker import auto_repair_markdown

        title, raw_body, _ = auto_repair_markdown(title, raw_body)
        _, impact_text, _ = auto_repair_markdown("", impact_text)
        title = title[:140]
    except Exception:
        pass

    verif_meta_f = finding.get("verification_meta") if isinstance(finding.get("verification_meta"), dict) else {}
    ev_rp = (ev_dict or {}).get("runtime_poc") if isinstance((ev_dict or {}).get("runtime_poc"), dict) else {}
    eff_verif_backend = str(
        finding.get("verification_backend")
        or verif_meta_f.get("backend")
        or (ev_dict or {}).get("verification_backend")
        or ""
    ).strip()
    eff_poc_tx = _scrub_secrets_and_phi(
        str(
            finding.get("poc_transcript")
            or finding.get("runtime_transcript")
            or finding.get("verification_transcript")
            or finding.get("poc_output")
            or verif_meta_f.get("poc_transcript")
            or verif_meta_f.get("transcript")
            or ""
        )
    )
    eff_poc_rt = bool(
        finding.get("poc_verified_runtime")
        or ev_rp.get("poc_verified_runtime")
        or (is_runtime_proven and bool(eff_poc_tx.strip()))
    )
    eff_taint_slice = finding.get("taint_slice")
    eff_taint_path = str(finding.get("taint_path") or "").strip()
    eff_sink_expr = str(finding.get("sink_expression") or finding.get("sink") or "").strip()
    eff_repo_path = str(repo_path) if repo_path else str(finding.get("repo_path") or "").strip()

    return HackerOneReportDraft(
        draft_id=draft_id,
        fingerprint=fp,
        program_handle=campaign.handle,
        submit_url=campaign.submit_url,
        title=title,
        weakness_cwe=cwe,
        severity_rating=h1_sev,
        asset_identifier=asset_id,
        evidence_lane=lane,
        poe_level=poe_level,
        vulnerability_information=raw_body,
        impact=impact_text,
        source_rule_id=rule_id,
        source_scanner=scanner,
        epistemic_status=epistemic_status,
        draft_only_cool_off=bool(cool_off_mode or is_cool_off_env_enabled()),
        poc_verified_runtime=eff_poc_rt,
        scope_match_status=scope_status,
        ai_disclosure_included=eff_ai_disclosure,
        verification_backend=eff_verif_backend,
        poc_transcript=eff_poc_tx,
        taint_slice=eff_taint_slice,
        taint_path=eff_taint_path,
        attacker_entry_point=entry_pt,
        trust_boundary=trust_bnd,
        sink_expression=eff_sink_expr,
        repo_path=eff_repo_path,
        file_path=file_path,
        line_number=line_num,
    )


class _HackerOneApiRateLimiter:
    """
    Thread-safe sliding-window rate limiter enforcing official HackerOne API v1 quotas:
      - read:              600 requests / 60s
      - write:             25 requests / 20s
      - structured_scopes: 50 requests / 60s
      - notifications:     30 requests / 60s
    """

    BUCKET_LIMITS: Dict[str, Tuple[int, float]] = {
        "read": (600, 60.0),
        "write": (25, 20.0),
        "structured_scopes": (50, 60.0),
        "notifications": (30, 60.0),
    }

    def __init__(
        self,
        *,
        limits: Optional[Dict[str, Tuple[int, float]]] = None,
        time_fn: Callable[[], float] = time.monotonic,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        self._limits = dict(limits or self.BUCKET_LIMITS)
        self._time_fn = time_fn
        self._sleep_fn = sleep_fn
        self._lock = threading.Lock()
        self._windows: Dict[str, deque[float]] = {k: deque() for k in self._limits}

    @staticmethod
    def classify_bucket(method: str, path: str) -> str:
        m = str(method or "GET").strip().upper()
        p = str(path or "").strip().lower()
        if m in ("POST", "PATCH", "PUT", "DELETE"):
            return "write"
        if "structured_scopes" in p:
            return "structured_scopes"
        if "/notifications" in p or p.startswith("hackers/me/notifications"):
            return "notifications"
        return "read"

    def acquire(self, bucket: str = "read", *, wait: bool = True) -> float:
        b = bucket if bucket in self._limits else "read"
        max_calls, window_sec = self._limits[b]
        total_slept = 0.0
        while True:
            sleep_needed = 0.0
            with self._lock:
                dq = self._windows.setdefault(b, deque())
                now = float(self._time_fn())
                cutoff = now - window_sec
                while dq and dq[0] <= cutoff:
                    dq.popleft()
                if len(dq) < max_calls:
                    dq.append(now)
                    return total_slept
                if not wait:
                    raise RuntimeError(
                        f"HackerOne API rate limit exceeded for bucket {b!r} ({max_calls}/{window_sec:.0f}s)"
                    )
                sleep_needed = max(0.001, (dq[0] + window_sec) - now)
            self._sleep_fn(sleep_needed)
            total_slept += sleep_needed

    def remaining(self, bucket: str = "read") -> int:
        b = bucket if bucket in self._limits else "read"
        max_calls, window_sec = self._limits[b]
        with self._lock:
            dq = self._windows.setdefault(b, deque())
            now = float(self._time_fn())
            cutoff = now - window_sec
            while dq and dq[0] <= cutoff:
                dq.popleft()
            return max(0, max_calls - len(dq))


def match_scope_exclusion(
    *,
    title: str,
    weakness_cwe: str = "",
    summary: str = "",
    exclusions: Sequence[Dict[str, Any]] = (),
) -> Optional[Dict[str, Any]]:
    """
    Checks whether a candidate finding clearly matches one of a program's
    explicitly excluded vulnerability categories from `/scope_exclusions`.
    """
    if not exclusions:
        return None
    blob = re.sub(r"\s+", " ", f"{title} {weakness_cwe} {summary[:800]}".lower()).strip()
    if not blob:
        return None

    # Strong canonical exclusion synonym phrases mapped to normalized pattern markers
    _EXCLUSION_PATTERNS: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
        ("self-xss", ("self-xss", "self xss")),
        ("clickjacking", ("clickjacking", "ui redressing", "x-frame-options")),
        ("rate limiting", ("missing rate limit", "rate limiting", "brute force without rate")),
        ("spf/dkim/dmarc", ("spf", "dkim", "dmarc", "email spoofing")),
        ("missing security headers", ("missing security header", "missing csp", "strict-transport-security")),
        ("csrf on logout", ("logout csrf", "csrf on logout")),
        ("open redirect", ("open redirect", "unvalidated redirect")),
        ("dos / denial of service", ("denial of service", "resource exhaustion", "slowloris")),
        ("best practices", ("missing best practice", "banner grabbing", "software version disclosure")),
    )

    for excl in exclusions:
        if not isinstance(excl, dict):
            continue
        cat = str(excl.get("category") or excl.get("title") or "").strip()
        desc = str(excl.get("description") or excl.get("details") or "").strip()
        excl_text = f"{cat} {desc}".lower()
        if not excl_text.strip():
            continue

        # 1. Exact category/title phrase containment (for >= 5 char meaningful labels)
        cat_clean = re.sub(r"[^a-z0-9\s/_-]+", " ", cat.lower()).strip()
        cat_clean = re.sub(r"\s+", " ", cat_clean)
        if len(cat_clean) >= 5 and cat_clean in blob:
            return excl

        # 2. Canonical exclusion family match when both exclusion and finding reference it
        for _family, markers in _EXCLUSION_PATTERNS:
            if any(m in excl_text for m in markers) and any(m in blob for m in markers):
                return excl
    return None


_CWE_WEAKNESS_FALLBACKS: Dict[str, Tuple[Tuple[str, ...], Tuple[str, ...]]] = {
    "cwe-78": (
        ("os command injection", "command injection", "command injection - generic"),
        ("cwe-77", "cwe-88", "cwe-94"),
    ),
    "cwe-77": (
        ("command injection - generic", "command injection", "os command injection"),
        ("cwe-78", "cwe-94"),
    ),
    "cwe-639": (
        (
            "insecure direct object reference (idor)",
            "insecure direct object reference",
            "idor",
            "authorization bypass through user-controlled key",
            "improper access control - generic",
            "improper access control",
        ),
        ("cwe-284", "cwe-285", "cwe-862", "cwe-863"),
    ),
    "cwe-287": (
        ("improper authentication - generic", "improper authentication", "authentication bypass"),
        ("cwe-288", "cwe-306", "cwe-290", "cwe-347", "cwe-284"),
    ),
    "cwe-347": (
        ("improper verification of cryptographic signature", "signature verification", "improper authentication"),
        ("cwe-287", "cwe-345"),
    ),
    "cwe-89": (
        ("sql injection", "sqli"),
        ("cwe-943", "cwe-564"),
    ),
    "cwe-79": (
        (
            "cross-site scripting (xss) - generic",
            "cross-site scripting (xss) - stored",
            "cross-site scripting (xss) - reflected",
            "cross-site scripting (xss) - dom",
            "cross-site scripting",
            "xss",
        ),
        ("cwe-80",),
    ),
    "cwe-22": (
        ("path traversal", "directory traversal", "improper limitation of a pathname to a restricted directory"),
        ("cwe-23", "cwe-36", "cwe-73"),
    ),
    "cwe-918": (
        ("server-side request forgery (ssrf)", "server-side request forgery", "ssrf"),
        ("cwe-601",),
    ),
    "cwe-94": (
        ("code injection", "remote code execution", "improper control of generation of code"),
        ("cwe-95", "cwe-78", "cwe-77"),
    ),
    "cwe-502": (
        ("deserialization of untrusted data", "insecure deserialization"),
        ("cwe-915",),
    ),
    "cwe-798": (
        ("use of hard-coded credentials", "hard-coded credentials", "hardcoded credentials", "information disclosure"),
        ("cwe-259", "cwe-321", "cwe-200"),
    ),
    "cwe-200": (
        ("information disclosure", "exposure of sensitive information to an unauthorized actor"),
        ("cwe-209", "cwe-532", "cwe-312", "cwe-798"),
    ),
    "cwe-352": (
        ("cross-site request forgery (csrf)", "cross-site request forgery", "csrf"),
        (),
    ),
    "cwe-434": (
        ("unrestricted upload of file with dangerous type", "arbitrary file upload"),
        ("cwe-22",),
    ),
    "cwe-611": (
        ("improper restriction of xml external entity reference", "xml external entities (xxe)", "xxe"),
        (),
    ),
    "cwe-284": (
        ("improper access control - generic", "improper access control", "access control"),
        ("cwe-862", "cwe-863", "cwe-639", "cwe-285"),
    ),
    "cwe-862": (
        ("missing authorization", "improper access control - generic", "improper access control"),
        ("cwe-284", "cwe-863", "cwe-639"),
    ),
    "cwe-863": (
        ("incorrect authorization", "authorization bypass", "improper access control - generic", "improper access control"),
        ("cwe-284", "cwe-862", "cwe-639"),
    ),
    "cwe-20": (
        ("improper input validation", "violation of secure design principles"),
        (),
    ),
    "cwe-400": (
        ("uncontrolled resource consumption", "resource exhaustion", "denial of service"),
        ("cwe-770",),
    ),
    "cwe-601": (
        ("open redirect", "url redirection to untrusted site"),
        (),
    ),
    "cwe-532": (
        ("insertion of sensitive information into log file", "information disclosure"),
        ("cwe-200",),
    ),
    "cwe-190": (
        ("integer overflow or wraparound", "integer overflow"),
        (),
    ),
    "cwe-125": (
        ("out-of-bounds read",),
        ("cwe-119", "cwe-787"),
    ),
    "cwe-787": (
        ("out-of-bounds write", "heap overflow", "buffer overflow"),
        ("cwe-119", "cwe-120", "cwe-121", "cwe-122"),
    ),
    "cwe-362": (
        ("race condition", "time-of-check time-of-use (toctou)", "toctou"),
        ("cwe-367",),
    ),
    "cwe-1321": (
        ("improperly controlled modification of object prototype attributes ('prototype pollution')", "prototype pollution"),
        ("cwe-915",),
    ),
    "cwe-436": (
        ("interpretation conflict", "http request smuggling"),
        ("cwe-444",),
    ),
    "cwe-444": (
        ("inconsistent interpretation of http requests ('http request/response smuggling')", "http request smuggling"),
        ("cwe-436",),
    ),
    "cwe-732": (
        ("incorrect permission assignment for critical resource", "improper access control - generic"),
        ("cwe-284",),
    ),
}

_SCOPE_GIT_URL_RX = re.compile(
    r"(?:https?://)?(github\.com|gitlab\.com|bitbucket\.org)/([A-Za-z0-9_.-]+)(?:/([A-Za-z0-9_.*-]+?))?(?:\.git)?(?=[/\s),;\]\"'#?]|$)",
    re.IGNORECASE,
)
_LOCAL_FILE_EXT_RX = re.compile(
    r"\.(?:py|pyi|js|jsx|mjs|cjs|ts|tsx|mts|cts|go|rs|c|h|cpp|cc|hpp|java|kt|cs|rb|php|sh|ps1|md|json|yml|yaml|txt)(?::\d+)?$",
    re.IGNORECASE,
)
_CORE_TAG_RX = re.compile(r"\[\s*core\s*\]|(?<!non[- ])\bcore\b", re.IGNORECASE)
_NON_CORE_TAG_RX = re.compile(r"\[\s*non[- ]?core\s*\]|\bnon[- ]?core\b", re.IGNORECASE)
_GENERIC_REPO_NAME_BLACKLIST = frozenset({"src", "app", "api", "sdk", "cli", "docs", "test", "tests", "lib", "pkg", "repo"})


def _normalize_structured_scope_item(sc: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if not isinstance(sc, dict):
        return None
    attrs = sc.get("attributes") if isinstance(sc.get("attributes"), dict) else sc
    ident = str(attrs.get("asset_identifier") or "").strip()
    if not ident:
        return None
    raw_id = sc.get("id")
    try:
        sc_id: Optional[int] = int(str(raw_id).strip()) if raw_id is not None and str(raw_id).strip() != "" else None
    except (TypeError, ValueError):
        sc_id = None
    return {
        "id": sc_id,
        "asset_identifier": ident,
        "asset_type": str(attrs.get("asset_type") or "OTHER").strip().upper(),
        "eligible_for_submission": bool(attrs.get("eligible_for_submission", True)),
        "eligible_for_bounty": bool(attrs.get("eligible_for_bounty", False)),
        "instruction": str(attrs.get("instruction") or "").strip(),
        "max_severity": str(attrs.get("max_severity") or "").strip(),
    }


def _extract_git_origin_url_from_repo(repo_path: str) -> str:
    rp = str(repo_path or "").strip()
    if not rp:
        return ""
    try:
        cfg_p = Path(rp) / ".git" / "config"
        if not cfg_p.is_file() or cfg_p.is_symlink():
            return ""
        cfg_txt = cfg_p.read_text(encoding="utf-8", errors="replace")[:8192]
        m = re.search(
            r"url\s*=\s*(?:https?://|git@)((?:github\.com|gitlab\.com|bitbucket\.org)[:/][A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?\s*$",
            cfg_txt,
            re.MULTILINE | re.IGNORECASE,
        )
        if m:
            return "https://" + m.group(1).replace(":", "/", 1)
    except OSError:
        pass
    return ""


def match_repo_or_url_to_structured_scope(
    scopes: Sequence[Dict[str, Any]],
    *,
    repo_path: str = "",
    github_url: str = "",
    asset_identifier: str = "",
    target_url: str = "",
    program_handle: str = "",
) -> Optional[Dict[str, Any]]:
    """
    Deterministically matches a repository path, GitHub URL, asset identifier, or
    target URL against HackerOne `structured_scopes` (`asset_identifier` + `instruction`).

    Fail-closed rules:
      1. Explicitly ineligible scopes (`eligible_for_submission is False`) are checked FIRST.
         If the target explicitly matches an ineligible scope (e.g. `github.com/modelcontextprotocol`),
         returns `None` immediately without falling through to a broader wildcard scope.
      2. Only `eligible_for_submission is True` scopes can be returned.
      3. Deterministic ranking: exact repo URL / exact asset in `asset_identifier` > exact repo URL
         in `instruction` > repo slug/name token match > domain wildcard > org wildcard, preferring
         `[Core]` scopes over `[Non-Core]` scopes.
    """
    from engine.program_eligibility_db import _normalize_hostname, host_matches_scope_pattern

    norm_scopes = [item for item in (_normalize_structured_scope_item(s) for s in (scopes or ())) if item is not None]
    if not norm_scopes:
        return None

    git_origin = _extract_git_origin_url_from_repo(repo_path)
    raw_inputs = [x for x in (github_url, target_url, asset_identifier, git_origin) if str(x or "").strip()]

    target_repo_urls: set[str] = set()
    target_org_urls: set[str] = set()
    target_repo_slugs: set[str] = set()
    target_owners: set[str] = set()
    target_repo_names: set[str] = set()
    target_hosts: set[str] = set()
    target_urls_norm: set[str] = set()

    for raw in raw_inputs:
        s = str(raw).strip()
        s_low = s.lower()
        for m in _SCOPE_GIT_URL_RX.finditer(s_low):
            host = m.group(1).lower()
            owner = m.group(2).lower().rstrip(".,;:")
            repo = (m.group(3) or "").lower().rstrip(".,;:")
            if repo.endswith(".git"):
                repo = repo[:-4]
            if owner:
                target_owners.add(owner)
                target_org_urls.add(f"{host}/{owner}")
            if repo and repo != "*":
                target_repo_urls.add(f"{host}/{owner}/{repo}")
                target_repo_slugs.add(f"{owner}/{repo}")
                if repo not in _GENERIC_REPO_NAME_BLACKLIST and len(repo) >= 3:
                    target_repo_names.add(repo)

        is_local_file = bool(_LOCAL_FILE_EXT_RX.search(s_low)) or ("\\" in s)
        if not is_local_file:
            url_norm = re.sub(r"^https?://", "", s_low).rstrip("/").removesuffix(".git")
            if url_norm:
                target_urls_norm.add(url_norm)
            h = _normalize_hostname(s)
            if h and "." in h and h not in ALLOWED_SOURCE_REPO_HOSTS and not _LOCAL_FILE_EXT_RX.search(h):
                target_hosts.add(h)

    if repo_path and str(repo_path).strip():
        rname = Path(str(repo_path).strip()).name.strip().lower()
        if rname and rname not in (".", "..") and rname not in _GENERIC_REPO_NAME_BLACKLIST and len(rname) >= 3:
            target_repo_names.add(rname)

    asset_raw = str(asset_identifier or "").strip()
    asset_is_local_file = bool(_LOCAL_FILE_EXT_RX.search(asset_raw)) or ("\\" in asset_raw)
    asset_clean = "" if asset_is_local_file else asset_raw.lower()

    if not any(
        (target_repo_urls, target_org_urls, target_repo_slugs, target_repo_names, target_hosts, target_urls_norm, asset_clean)
    ):
        return None

    def _token_in_text(tok: str, text_low: str) -> bool:
        if not tok or not text_low:
            return False
        return bool(re.search(rf"(?<![a-z0-9_.-]){re.escape(tok)}(?![a-z0-9_.-])", text_low))

    def _evaluate_match(sc: Dict[str, Any], *, is_ineligible_check: bool = False) -> Optional[Tuple[int, int, int]]:
        ident = sc["asset_identifier"]
        ident_low = ident.lower()
        instr = sc["instruction"]
        instr_low = instr.lower()
        ident_url_norm = re.sub(r"^https?://", "", ident_low).rstrip("/").removesuffix(".git")
        if ident_url_norm.endswith("/*"):
            ident_org_base = ident_url_norm[:-2]
        else:
            ident_org_base = ident_url_norm

        ident_repo_urls: set[str] = set()
        ident_org_urls: set[str] = set()
        for m in _SCOPE_GIT_URL_RX.finditer(ident_low):
            host = m.group(1).lower()
            owner = m.group(2).lower().rstrip(".,;:")
            repo = (m.group(3) or "").lower().rstrip(".,;:")
            if repo.endswith(".git"):
                repo = repo[:-4]
            if repo and repo != "*":
                ident_repo_urls.add(f"{host}/{owner}/{repo}")
            elif owner:
                ident_org_urls.add(f"{host}/{owner}")

        instr_repo_urls: set[str] = set()
        instr_org_urls: set[str] = set()
        for m in _SCOPE_GIT_URL_RX.finditer(instr_low):
            host = m.group(1).lower()
            owner = m.group(2).lower().rstrip(".,;:")
            repo = (m.group(3) or "").lower().rstrip(".,;:")
            if repo.endswith(".git"):
                repo = repo[:-4]
            if repo and repo != "*":
                instr_repo_urls.add(f"{host}/{owner}/{repo}")
            elif owner:
                instr_org_urls.add(f"{host}/{owner}")

        combined_meta = f"{ident_low} {instr_low}"
        if _NON_CORE_TAG_RX.search(combined_meta):
            core_rank = 2
        elif _CORE_TAG_RX.search(combined_meta):
            core_rank = 0
        else:
            core_rank = 1
        bounty_rank = 0 if sc.get("eligible_for_bounty") else 1

        # Tier 10: Exact repo URL or exact asset match in `asset_identifier`
        if (
            (ident_url_norm in target_repo_urls)
            or (ident_repo_urls & target_repo_urls)
            or (ident_url_norm in target_urls_norm)
            or (asset_clean and ident_low == asset_clean)
            or (ident_url_norm in target_hosts)
        ):
            return (10, core_rank, bounty_rank)

        # Tier 20: Exact repo URL match inside `instruction`
        if instr_repo_urls & target_repo_urls:
            return (20, core_rank, bounty_rank)

        # Tier 30: Exact repo slug (`owner/repo`) or distinct repo name token in `asset_identifier` or `instruction`
        if any(_token_in_text(slug, ident_low) or _token_in_text(slug, instr_low) for slug in target_repo_slugs):
            return (30, core_rank, bounty_rank)
        if any(
            (not ident_repo_urls or not target_repo_urls)
            and _token_in_text(rname, ident_low)
            or (not instr_repo_urls or not target_repo_urls)
            and _token_in_text(rname, instr_low)
            for rname in target_repo_names
        ):
            return (30, core_rank, bounty_rank)
        if (
            is_ineligible_check
            and not ident_repo_urls
            and "/" not in ident_url_norm
            and (sc.get("asset_type") == "SOURCE_CODE" or ident_url_norm in target_owners)
            and any(_token_in_text(owner, ident_low) for owner in target_owners)
        ):
            return (30, core_rank, bounty_rank)

        # Tier 40: Wildcard / domain pattern match (e.g. `*.chia.net` matching `api.chia.net`)
        if target_hosts and any(host_matches_scope_pattern(h, ident_low) for h in target_hosts):
            return (40, core_rank, bounty_rank)

        # Tier 50: Org-level GitHub/GitLab/Bitbucket prefix match (`github.com/<owner>`)
        if (ident_org_base in target_org_urls) or (ident_org_urls & target_org_urls) or (instr_org_urls & target_org_urls):
            return (50, core_rank, bounty_rank)

        return None

    # 1. Fail-closed: explicitly ineligible scopes take absolute precedence
    for sc in norm_scopes:
        if sc["eligible_for_submission"] is False:
            if _evaluate_match(sc, is_ineligible_check=True) is not None:
                return None

    # 2. Rank eligible scopes deterministically
    best_rank: Optional[Tuple[int, int, int, int]] = None
    best_scope: Optional[Dict[str, Any]] = None
    for idx, sc in enumerate(norm_scopes):
        if sc["eligible_for_submission"] is not True:
            continue
        score = _evaluate_match(sc, is_ineligible_check=False)
        if score is None:
            continue
        rank_tuple = (score[0], score[1], score[2], idx)
        if best_rank is None or rank_tuple < best_rank:
            best_rank = rank_tuple
            best_scope = dict(sc)

    if best_scope is not None:
        return best_scope

    # 3. Umbrella `OTHER` scope fallback (e.g. IBM's `[10735] IBM Products`) ONLY when:
    #    - `program_handle` is supplied,
    #    - NO ineligible scope matched (checked fail-closed in Step 1 above),
    #    - NO `SOURCE_CODE` or explicit git-hosting (`github.com/*`, etc.) scope exists on the program,
    #    - The target repo org/product clearly belongs to `program_handle`.
    clean_prog = str(program_handle or "").strip().lower()
    prog_norm = re.sub(r"[^a-z0-9]", "", clean_prog)
    if prog_norm:
        has_source_code_or_git_scope = any(
            sc.get("asset_type") == "SOURCE_CODE"
            or bool(_SCOPE_GIT_URL_RX.search(sc.get("asset_identifier", "").lower()))
            for sc in norm_scopes
        )
        if not has_source_code_or_git_scope:
            owner_matches_prog = False
            if target_owners:
                for owner in target_owners:
                    owner_norm = re.sub(r"[^a-z0-9]", "", owner)
                    if not owner_norm:
                        continue
                    if (
                        owner_norm == prog_norm
                        or (len(prog_norm) >= 4 and owner_norm == f"{prog_norm}s")
                        or (len(owner_norm) >= 4 and prog_norm == f"{owner_norm}s")
                    ):
                        owner_matches_prog = True
                        break
            else:
                # Non-repo asset/host target clearly naming the program
                if (asset_clean and _token_in_text(clean_prog, asset_clean)) or any(
                    _token_in_text(clean_prog, h) for h in target_hosts
                ):
                    owner_matches_prog = True

            if owner_matches_prog:
                best_umbrella_rank: Optional[Tuple[int, int, int, int]] = None
                best_umbrella: Optional[Dict[str, Any]] = None
                for idx, sc in enumerate(norm_scopes):
                    if sc["eligible_for_submission"] is not True or sc.get("asset_type") != "OTHER":
                        continue
                    ident_low = sc["asset_identifier"].lower()
                    instr_low = sc["instruction"].lower()
                    ident_norm = re.sub(r"[^a-z0-9]", "", ident_low)
                    if not (
                        _token_in_text(clean_prog, ident_low)
                        or _token_in_text(clean_prog, instr_low)
                        or (len(prog_norm) >= 3 and prog_norm in ident_norm)
                    ):
                        continue
                    combined_meta = f"{ident_low} {instr_low}"
                    if _NON_CORE_TAG_RX.search(combined_meta):
                        core_rank = 2
                    elif _CORE_TAG_RX.search(combined_meta):
                        core_rank = 0
                    else:
                        core_rank = 1
                    bounty_rank = 0 if sc.get("eligible_for_bounty") else 1
                    prod_rank = 0 if "product" in ident_low else 1
                    rank_tuple = (prod_rank, core_rank, bounty_rank, idx)
                    if best_umbrella_rank is None or rank_tuple < best_umbrella_rank:
                        best_umbrella_rank = rank_tuple
                        best_umbrella = dict(sc)
                if best_umbrella is not None:
                    return best_umbrella

    return None


class HackerOneApiClient:
    """
    Official HackerOne Hacker API v1 client (`https://api.hackerone.com/v1/hackers/...`).
    Strictly pinned to `https://api.hackerone.com`.
    """

    def __init__(
        self,
        *,
        username: Optional[str] = None,
        api_token: Optional[str] = None,
        workspace_root: Optional[Path] = None,
        timeout_sec: Optional[float] = None,
        rate_limiter: Optional[_HackerOneApiRateLimiter] = None,
        bypass_rate_limit: bool = False,
    ) -> None:
        env_u, env_t = _load_dotenv_credentials(workspace_root)
        self.username = (username or env_u or "").strip()
        self.api_token = (api_token or env_t or "").strip()
        self.timeout_sec: Optional[float] = max(2.0, float(timeout_sec)) if timeout_sec is not None else None
        self._structured_scope_cache: Dict[str, List[Dict[str, Any]]] = {}
        self._weakness_cache: Dict[str, Dict[str, int]] = {}
        self._weakness_details_cache: Dict[str, List[Dict[str, Any]]] = {}
        self._program_info_cache: Dict[str, Dict[str, Any]] = {}
        self._program_id_handle_cache: Dict[str, str] = {}
        self._program_id_handle_cache_loaded: bool = False
        self._scope_exclusions_cache: Dict[str, List[Dict[str, Any]]] = {}
        self._rate_limiter = rate_limiter or _HackerOneApiRateLimiter()
        self._bypass_rate_limit = bool(bypass_rate_limit)

    @property
    def has_credentials(self) -> bool:
        return bool(self.username and self.api_token)

    def _auth_headers(self) -> Dict[str, str]:
        if not self.has_credentials:
            raise PermissionError(
                "HackerOne API credentials not configured. Set HACKERONE_API_USERNAME and HACKERONE_API_TOKEN in workspace .env or process environment."
            )
        raw = f"{self.username}:{self.api_token}".encode("utf-8")
        b64 = base64.b64encode(raw).decode("ascii")
        return {
            "Authorization": f"Basic {b64}",
            "Accept": "application/json",
            "Content-Type": "application/json",
            "User-Agent": "RFCHunt-HackerOne-Porter/2.0",
        }

    def _request_json(
        self,
        path: str,
        *,
        method: str = "GET",
        payload: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        if not self._bypass_rate_limit:
            self._rate_limiter.acquire(self._rate_limiter.classify_bucket(method, path))
        url = validate_hackerone_url(f"{HACKERONE_API_BASE_URL}/{path.lstrip('/')}")
        body_bytes = json.dumps(payload).encode("utf-8") if payload is not None else None
        req = urllib.request.Request(
            url,
            data=body_bytes,
            headers=self._auth_headers(),
            method=method,
        )
        with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
            raw_body = resp.read().decode("utf-8", errors="replace").strip()
            return json.loads(raw_body) if raw_body else {}

    def _request_multipart(
        self,
        path: str,
        *,
        field_name: str,
        file_path: Path,
        max_bytes: int = 10 * 1024 * 1024,
    ) -> Dict[str, Any]:
        """Uploads a bounded file via multipart/form-data to an official api.hackerone.com endpoint."""
        if not self._bypass_rate_limit:
            self._rate_limiter.acquire(self._rate_limiter.classify_bucket("POST", path))
        fp = Path(file_path)
        if not fp.is_file():
            raise FileNotFoundError(f"Attachment file not found: {fp}")
        file_bytes = fp.read_bytes()
        if len(file_bytes) > max_bytes:
            raise ValueError(f"Attachment {fp.name!r} exceeds {max_bytes} byte safety cap.")

        url = validate_hackerone_url(f"{HACKERONE_API_BASE_URL}/{path.lstrip('/')}")
        boundary = f"----RFCHuntBoundary{uuid.uuid4().hex}"
        safe_filename = re.sub(r"[^A-Za-z0-9._-]+", "_", fp.name) or "attachment.bin"
        ext_map = {
            ".zip": "application/zip",
            ".gz": "application/gzip",
            ".tgz": "application/gzip",
            ".tar": "application/x-tar",
            ".json": "application/json",
            ".md": "text/markdown",
            ".txt": "text/plain",
            ".log": "text/plain",
            ".png": "image/png",
            ".jpg": "image/jpeg",
            ".jpeg": "image/jpeg",
            ".pdf": "application/pdf",
        }
        ext = Path(safe_filename).suffix.lower()
        content_type = ext_map.get(ext) or mimetypes.guess_type(safe_filename)[0] or "application/octet-stream"

        body = bytearray()
        body.extend(f"--{boundary}\r\n".encode("ascii"))
        body.extend(
            f'Content-Disposition: form-data; name="{field_name}"; filename="{safe_filename}"\r\n'.encode("utf-8")
        )
        body.extend(f"Content-Type: {content_type}\r\n\r\n".encode("ascii"))
        body.extend(file_bytes)
        body.extend(f"\r\n--{boundary}--\r\n".encode("ascii"))

        headers = self._auth_headers()
        headers["Accept"] = "application/json"
        headers["Content-Type"] = f"multipart/form-data; boundary={boundary}"
        req = urllib.request.Request(url, data=bytes(body), headers=headers, method="POST")
        with urllib.request.urlopen(
            req,
            timeout=(max(self.timeout_sec, 30.0) if self.timeout_sec is not None else None),
        ) as resp:
            raw_body = resp.read().decode("utf-8", errors="replace").strip()
            return json.loads(raw_body) if raw_body else {}

    def list_campaigns(
        self,
        *,
        query: str = "",
        bounties_only: bool = False,
        limit: int = 25,
        max_pages: int = 5,
    ) -> List[HackerOneCampaign]:
        """Paginated HackerOne Hacker API v1 program listing capturing launch/efficiency metadata."""
        q_low = str(query or "").strip().lower()
        out: List[HackerOneCampaign] = []
        target_cap = max(1, int(limit))
        page_size = min(100, max(25, target_cap))

        for page_num in range(1, max(1, int(max_pages)) + 1):
            data = self._request_json(f"hackers/programs?page[size]={page_size}&page[number]={page_num}")
            items = data.get("data") or []
            if not items:
                break
            for item in items:
                attrs = item.get("attributes") or {}
                handle = str(attrs.get("handle") or "").strip()
                if not handle or not _HANDLE_RE.match(handle):
                    continue
                name = str(attrs.get("name") or handle)
                offers = bool(attrs.get("offers_bounties", False))
                if bounties_only and not offers:
                    continue
                if q_low and q_low not in handle.lower() and q_low not in name.lower():
                    continue
                raw_min_sig = (
                    attrs.get("minimum_signal")
                    if attrs.get("minimum_signal") is not None
                    else attrs.get("signal_requirement")
                )
                min_sig_val: Optional[float] = None
                if raw_min_sig is not None and not isinstance(raw_min_sig, bool):
                    try:
                        min_sig_val = float(raw_min_sig)
                    except (TypeError, ValueError):
                        min_sig_val = None
                out.append(
                    HackerOneCampaign(
                        handle=handle.lower(),
                        name=name,
                        url=f"{HACKERONE_BASE_URL}/{handle.lower()}",
                        submit_url=f"{HACKERONE_BASE_URL}/{handle.lower()}/reports/new",
                        offers_bounties=offers,
                        state=str(attrs.get("state") or "public_mode"),
                        submission_state=str(attrs.get("submission_state") or "open"),
                        source="hackerone_api_v1",
                        minimum_signal=min_sig_val,
                        offers_thanks=bool(attrs.get("offers_thanks", True)),
                    )
                )
                if len(out) >= target_cap:
                    return out[:target_cap]
            next_link = (data.get("links") or {}).get("next") if isinstance(data.get("links"), dict) else None
            if not next_link:
                break
        return out[:target_cap]

    def fetch_campaign_scope(
        self,
        handle: str,
        *,
        researcher_username: str = "",
        eligibility_db: Optional[Any] = None,
    ) -> HackerOneCampaign:
        clean_handle = validate_hackerone_handle(handle)
        prog = self._request_json(f"hackers/programs/{clean_handle}")
        # Live HackerOne Hacker API v1 returns `{"id", "type", "attributes", "relationships"}` at the
        # top level for `/hackers/programs/{handle}`, while some test fixtures wrap it inside `{"data": ...}`.
        prog_obj = prog.get("data") if isinstance(prog.get("data"), dict) else prog
        attrs = (prog_obj.get("attributes") or {}) if isinstance(prog_obj, dict) else {}
        policy_text = str(attrs.get("policy") or "")
        scopes_resp = self._request_json(f"hackers/programs/{clean_handle}/structured_scopes?page[size]=100")
        scope_items = list(scopes_resp.get("data") or [])
        in_scope: List[str] = []
        out_scope: List[str] = []
        asset_type_counts: Dict[str, int] = {}
        bounty_eligible_cnt = 0
        cached_scopes: List[Dict[str, Any]] = []
        for sc in scope_items:
            s_attrs = sc.get("attributes") or {}
            ident = str(s_attrs.get("asset_identifier") or "").strip()
            atype = str(s_attrs.get("asset_type") or "OTHER").strip().upper()
            if not ident:
                continue
            elig_sub = bool(s_attrs.get("eligible_for_submission", True))
            elig_bounty = bool(s_attrs.get("eligible_for_bounty", False))
            try:
                sc_id = int(str(sc.get("id") or "").strip())
            except (TypeError, ValueError):
                sc_id = None
            cached_scopes.append(
                {
                    "id": sc_id,
                    "asset_identifier": ident,
                    "asset_type": atype,
                    "eligible_for_submission": elig_sub,
                    "eligible_for_bounty": elig_bounty,
                    "instruction": str(s_attrs.get("instruction") or "").strip(),
                    "max_severity": str(s_attrs.get("max_severity") or "").strip(),
                }
            )
            if elig_sub:
                in_scope.append(ident)
                asset_type_counts[atype] = asset_type_counts.get(atype, 0) + 1
                if elig_bounty:
                    bounty_eligible_cnt += 1
            else:
                out_scope.append(ident)
        self._structured_scope_cache[clean_handle] = cached_scopes

        eff_user = (researcher_username or self.username or "").strip()
        rules = parse_hackerone_program_policy(
            clean_handle,
            policy_text,
            structured_scopes=scope_items,
            researcher_username=eff_user,
        )
        raw_min_sig = (
            attrs.get("minimum_signal")
            if attrs.get("minimum_signal") is not None
            else attrs.get("signal_requirement")
        )
        min_sig_val: Optional[float] = None
        if raw_min_sig is not None and not isinstance(raw_min_sig, bool):
            try:
                min_sig_val = float(raw_min_sig)
            except (TypeError, ValueError):
                min_sig_val = None

        parsed_schema_dict: Optional[Dict[str, Any]] = None
        try:
            from engine.program_scope_schema import build_program_scope_schema

            parsed_schema = build_program_scope_schema(
                clean_handle,
                program_name=str(attrs.get("name") or clean_handle),
                policy_text=policy_text,
                structured_scopes=scope_items,
                researcher_username=eff_user,
                allow_network=False,
                dry_run=True,
            )
            parsed_schema_dict = parsed_schema.to_dict()
        except Exception:  # noqa: BLE001
            parsed_schema_dict = None

        camp = HackerOneCampaign(
            handle=clean_handle,
            name=str(attrs.get("name") or clean_handle),
            url=f"{HACKERONE_BASE_URL}/{clean_handle}",
            submit_url=f"{HACKERONE_BASE_URL}/{clean_handle}/reports/new",
            offers_bounties=bool(attrs.get("offers_bounties", False)),
            state=str(attrs.get("state") or "public_mode"),
            submission_state=str(attrs.get("submission_state") or "open"),
            in_scope_assets=in_scope,
            out_of_scope_assets=out_scope,
            policy_text=policy_text[:12_000],
            policy_rules=rules.to_dict(),
            source="hackerone_api_v1",
            minimum_signal=min_sig_val,
            offers_thanks=bool(attrs.get("offers_thanks", True)),
            program_scope_schema=parsed_schema_dict,
        )
        if eligibility_db is not None:
            sub_state = camp.submission_state.lower()
            acct_sig: Optional[float] = None
            try:
                acct_st = eligibility_db.get_account_state()
                acct_sig = getattr(acct_st, "signal_score", None)
            except Exception:
                acct_sig = None
            if sub_state != "open":
                status = "PAUSED"
            elif min_sig_val is not None and acct_sig is not None and float(acct_sig) < min_sig_val:
                status = "BLOCKED_SIGNAL"
            else:
                status = "UNLOCKED"
            resp_eff = attrs.get("response_efficiency_percentage")
            eligibility_db.upsert(
                clean_handle,
                status,
                signal_required=min_sig_val,
                submit_url=camp.submit_url,
                scope_summary=", ".join(in_scope[:10]),
                notes=f"Synced from HackerOne API v1 (state={camp.state}, submission_state={camp.submission_state}).",
                launched_at_utc=str(attrs.get("started_accepting_at") or ""),
                response_efficiency_pct=float(resp_eff) if resp_eff is not None else None,
                resolved_count=int(attrs.get("resolved_report_count") or 0),
                offers_bounties=camp.offers_bounties,
                is_vdp=not camp.offers_bounties,
                gold_standard=bool(attrs.get("gold_standard_safe_harbor", False)),
                fast_payments=bool(attrs.get("fast_payments", False)),
                submission_state=sub_state,
                wildcard_count=int(asset_type_counts.get("WILDCARD", 0)),
                domain_count=int(asset_type_counts.get("URL", 0) + asset_type_counts.get("DOMAIN", 0)),
                api_asset_count=int(asset_type_counts.get("API", 0)),
                mobile_asset_count=int(
                    asset_type_counts.get("GOOGLE_PLAY_APP_ID", 0)
                    + asset_type_counts.get("APPLE_STORE_APP_ID", 0)
                    + asset_type_counts.get("OTHER_APK", 0)
                    + asset_type_counts.get("OTHER_IPA", 0)
                    + asset_type_counts.get("MOBILE", 0)
                ),
                source_repo_count=len(rules.in_scope_repos) or int(asset_type_counts.get("SOURCE_CODE", 0)),
                ai_asset_count=int(asset_type_counts.get("AI_MODEL", 0)),
                bounty_eligible_asset_count=bounty_eligible_cnt,
                in_scope_assets=in_scope,
                in_scope_repos=rules.in_scope_repos,
                out_of_scope_assets=out_scope,
                scope_asset_types=asset_type_counts,
                roe_automation_tier=rules.automation_tier,
                roe_automated_prohibited=rules.automated_scanning_prohibited,
                roe_max_rps=rules.max_rps,
                roe_required_headers=rules.required_headers,
                roe_user_agent=rules.required_user_agent or "",
                roe_ai_disclosure_required=rules.ai_disclosure_required,
                roe_no_oos_redirects=rules.no_out_of_scope_redirects,
            )
        return camp

    def _request_json_with_backoff(
        self,
        path: str,
        *,
        max_retries: int = 2,
    ) -> Dict[str, Any]:
        """Executes a read-only GET request with polite HTTP 429 Retry-After backoff."""
        attempt = 0
        while True:
            try:
                return self._request_json(path, method="GET")
            except urllib.error.HTTPError as exc:
                if int(getattr(exc, "code", 0) or 0) != 429 or attempt >= max_retries:
                    raise
                retry_after_raw = ""
                if getattr(exc, "headers", None) is not None:
                    retry_after_raw = str(exc.headers.get("Retry-After") or "").strip()
                delay = 1.5 * (2 ** attempt)
                if retry_after_raw:
                    try:
                        delay = float(retry_after_raw)
                    except ValueError:
                        pass
                time.sleep(max(0.5, min(30.0, delay)))
                attempt += 1

    def sync_api_programs_to_eligibility_db(
        self,
        eligibility_db: Any,
        *,
        limit: int = 100,
        min_efficiency_pct: float = 0.0,
        scope_ttl_hours: float = 24.0,
        max_scope_fetches: int = 40,
        now: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        """
        Read-only sync of HackerOne Hacker API v1 programs (`GET /v1/hackers/programs`)
        and eligible structured source-code scopes into `ProgramEligibilityDB`.
        """
        if not self.has_credentials:
            return {
                "status": "unconfigured",
                "programs_fetched": 0,
                "unlocked_paid_count": 0,
                "scopes_fetched": 0,
                "repos_discovered": 0,
                "handles_with_repos": [],
                "errors": ["HackerOne API credentials not configured."],
            }

        eff_db = eligibility_db
        if eff_db is None:
            from engine.program_eligibility_db import ProgramEligibilityDB, resolve_eligibility_db_path

            eff_db = ProgramEligibilityDB(db_path=resolve_eligibility_db_path())

        ref_now = now if now is not None else datetime.now(timezone.utc)
        if ref_now.tzinfo is None:
            ref_now = ref_now.replace(tzinfo=timezone.utc)

        try:
            acct_state = eff_db.get_account_state()
            raw_acct_sig = getattr(acct_state, "signal_score", None)
            signal_score = float(raw_acct_sig) if raw_acct_sig is not None else 0.0
        except Exception:
            signal_score = 0.0

        cap = max(1, int(limit))
        page_size = min(100, max(25, cap))
        max_pages = max(1, (cap + page_size - 1) // page_size + 1)
        min_eff = float(min_efficiency_pct or 0.0)
        ttl_hours = max(0.0, float(scope_ttl_hours))
        scope_cap = max(0, int(max_scope_fetches))

        raw_programs: List[Dict[str, Any]] = []
        errors: List[str] = []

        for page_num in range(1, max_pages + 1):
            try:
                data = self._request_json_with_backoff(
                    f"hackers/programs?page[size]={page_size}&page[number]={page_num}"
                )
            except Exception as exc:
                if page_num == 1 and not raw_programs:
                    return {
                        "status": "error",
                        "programs_fetched": 0,
                        "unlocked_paid_count": 0,
                        "scopes_fetched": 0,
                        "repos_discovered": 0,
                        "handles_with_repos": [],
                        "errors": [str(exc)],
                    }
                errors.append(f"programs_page_{page_num}:{exc}")
                break
            items = data.get("data") or []
            if not items:
                break
            for item in items:
                if isinstance(item, dict):
                    raw_programs.append(item)
                    if len(raw_programs) >= cap:
                        break
            if len(raw_programs) >= cap:
                break
            next_link = (data.get("links") or {}).get("next") if isinstance(data.get("links"), dict) else None
            if not next_link:
                break

        programs_fetched = 0
        unlocked_paid_count = 0
        scopes_fetched = 0
        repos_discovered = 0
        handles_with_repos: List[str] = []

        for item in raw_programs:
            attrs = item.get("attributes") if isinstance(item.get("attributes"), dict) else item
            if not isinstance(attrs, dict):
                continue
            handle = str(attrs.get("handle") or "").strip().lower()
            if not handle or not _HANDLE_RE.match(handle) or handle in _NON_PROGRAM_H1_PATHS:
                continue

            sub_state = str(attrs.get("submission_state") or "open").strip().lower()
            offers_bounties = bool(attrs.get("offers_bounties", False))
            raw_eff = (
                attrs.get("response_efficiency_percentage")
                if attrs.get("response_efficiency_percentage") is not None
                else attrs.get("response_efficiency_pct")
            )
            resp_eff_pct: Optional[float] = None
            if raw_eff is not None and not isinstance(raw_eff, bool):
                try:
                    resp_eff_pct = float(raw_eff)
                except (TypeError, ValueError):
                    resp_eff_pct = None
            if min_eff > 0.0 and resp_eff_pct is not None and resp_eff_pct < min_eff:
                continue

            raw_bmax = (
                attrs.get("bounty_max_usd")
                if attrs.get("bounty_max_usd") is not None
                else attrs.get("maximum_bounty")
            )
            bounty_max_usd: Optional[int] = None
            if raw_bmax is not None and not isinstance(raw_bmax, bool):
                try:
                    bmax_val = int(float(raw_bmax))
                    if bmax_val > 0:
                        bounty_max_usd = bmax_val
                except (TypeError, ValueError):
                    bounty_max_usd = None

            raw_min_sig = (
                attrs.get("minimum_signal")
                if attrs.get("minimum_signal") is not None
                else attrs.get("signal_requirement")
            )
            signal_required: Optional[float] = None
            if raw_min_sig is not None and not isinstance(raw_min_sig, bool):
                try:
                    signal_required = float(raw_min_sig)
                except (TypeError, ValueError):
                    signal_required = None

            prog_state = str(
                attrs.get("state") or ("private_mode" if attrs.get("private") else "public_mode")
            ).strip()

            if sub_state in ("paused", "disabled", "closed", "soft_launched_paused") or (
                sub_state != "open" and any(k in sub_state for k in ("pause", "disabl", "close"))
            ):
                status = "PAUSED"
            elif signal_required is not None and signal_required > signal_score:
                status = "BLOCKED_SIGNAL"
            else:
                status = "UNLOCKED"

            programs_fetched += 1
            if status == "UNLOCKED" and offers_bounties:
                unlocked_paid_count += 1

            existing = None
            try:
                existing = eff_db.get(handle)
            except Exception:
                existing = None

            needs_scope_fetch = False
            if status == "UNLOCKED" and offers_bounties and scopes_fetched < scope_cap:
                if (
                    existing is None
                    or not getattr(existing, "last_checked_utc", "")
                    or (
                        "Synced from HackerOne API v1" not in str(getattr(existing, "notes", "") or "")
                        and not getattr(existing, "in_scope_repos", ())
                    )
                ):
                    needs_scope_fetch = True
                else:
                    try:
                        last_dt = datetime.fromisoformat(
                            str(existing.last_checked_utc).replace("Z", "+00:00")
                        )
                        if last_dt.tzinfo is None:
                            last_dt = last_dt.replace(tzinfo=timezone.utc)
                        if (ref_now - last_dt).total_seconds() / 3600.0 >= ttl_hours:
                            needs_scope_fetch = True
                    except ValueError:
                        needs_scope_fetch = True

            discovered_repos: List[str] = []
            in_scope_assets: Optional[List[str]] = None
            out_of_scope_assets: Optional[List[str]] = None
            asset_type_counts: Optional[Dict[str, int]] = None
            bounty_eligible_cnt: Optional[int] = None

            if needs_scope_fetch:
                try:
                    clean_handle = validate_hackerone_handle(handle)
                    scope_items: List[Dict[str, Any]] = []
                    for sc_page in range(1, 6):
                        sc_resp = self._request_json_with_backoff(
                            f"hackers/programs/{clean_handle}/structured_scopes?page[size]=100&page[number]={sc_page}"
                        )
                        page_items = list(sc_resp.get("data") or [])
                        if not page_items:
                            break
                        scope_items.extend(x for x in page_items if isinstance(x, dict))
                        sc_next = (sc_resp.get("links") or {}).get("next") if isinstance(sc_resp.get("links"), dict) else None
                        if not sc_next:
                            break
                    scopes_fetched += 1

                    in_scope_assets = []
                    out_of_scope_assets = []
                    asset_type_counts = {}
                    bounty_eligible_cnt = 0

                    for sc in scope_items:
                        s_attrs = sc.get("attributes") if isinstance(sc.get("attributes"), dict) else sc
                        if not isinstance(s_attrs, dict):
                            continue
                        ident = str(s_attrs.get("asset_identifier") or "").strip()
                        atype = str(s_attrs.get("asset_type") or "OTHER").strip().upper()
                        if not ident:
                            continue
                        elig_sub = s_attrs.get("eligible_for_submission") is not False
                        elig_bounty = s_attrs.get("eligible_for_bounty") is not False
                        if not elig_sub:
                            out_of_scope_assets.append(ident)
                            continue
                        in_scope_assets.append(ident)
                        asset_type_counts[atype] = asset_type_counts.get(atype, 0) + 1
                        if elig_bounty:
                            bounty_eligible_cnt += 1

                        if elig_bounty and (
                            atype == "SOURCE_CODE"
                            or _GIT_REPO_URL_RX.search(ident)
                            or any(h in ident.lower() for h in ("github.com/", "gitlab.com/", "bitbucket.org/"))
                        ):
                            cand_url = ident
                            m_repo = _GIT_REPO_URL_RX.search(ident)
                            if m_repo:
                                cand_url = m_repo.group(0)
                            elif not cand_url.lower().startswith("https://") and any(
                                cand_url.lower().startswith(h) for h in ("github.com/", "gitlab.com/", "bitbucket.org/")
                            ):
                                cand_url = f"https://{cand_url}"
                            try:
                                norm_repo = validate_source_repo_url(cand_url)
                                if norm_repo not in discovered_repos:
                                    discovered_repos.append(norm_repo)
                            except (PermissionError, ValueError):
                                pass

                    repos_discovered += len(discovered_repos)
                except Exception as exc:
                    errors.append(f"scope:{handle}:{exc}")

            eff_repos_arg: Optional[Sequence[str]]
            if needs_scope_fetch and in_scope_assets is not None:
                eff_repos_arg = discovered_repos
            elif existing is not None and getattr(existing, "in_scope_repos", ()):
                eff_repos_arg = existing.in_scope_repos
            else:
                eff_repos_arg = None

            upsert_kwargs: Dict[str, Any] = {
                "signal_required": signal_required,
                "bounty_max_usd": bounty_max_usd,
                "submit_url": f"{HACKERONE_BASE_URL}/{handle}/reports/new",
                "notes": f"Synced from HackerOne API v1 (state={prog_state}, submission_state={sub_state}).",
                "now": ref_now,
                "launched_at_utc": str(attrs.get("started_accepting_at") or ""),
                "response_efficiency_pct": resp_eff_pct,
                "resolved_count": int(attrs.get("resolved_report_count") or 0),
                "offers_bounties": offers_bounties,
                "is_vdp": not offers_bounties,
                "gold_standard": bool(attrs.get("gold_standard_safe_harbor", False)),
                "fast_payments": bool(attrs.get("fast_payments", False)),
                "submission_state": sub_state,
                "in_scope_repos": eff_repos_arg,
            }
            if asset_type_counts is not None and in_scope_assets is not None:
                upsert_kwargs.update(
                    {
                        "scope_summary": ", ".join(in_scope_assets[:10]),
                        "wildcard_count": int(asset_type_counts.get("WILDCARD", 0)),
                        "domain_count": int(asset_type_counts.get("URL", 0) + asset_type_counts.get("DOMAIN", 0)),
                        "api_asset_count": int(asset_type_counts.get("API", 0)),
                        "mobile_asset_count": int(
                            asset_type_counts.get("GOOGLE_PLAY_APP_ID", 0)
                            + asset_type_counts.get("APPLE_STORE_APP_ID", 0)
                            + asset_type_counts.get("OTHER_APK", 0)
                            + asset_type_counts.get("OTHER_IPA", 0)
                            + asset_type_counts.get("MOBILE", 0)
                        ),
                        "source_repo_count": len(discovered_repos) or int(asset_type_counts.get("SOURCE_CODE", 0)),
                        "ai_asset_count": int(asset_type_counts.get("AI_MODEL", 0)),
                        "bounty_eligible_asset_count": bounty_eligible_cnt,
                        "in_scope_assets": in_scope_assets,
                        "out_of_scope_assets": out_of_scope_assets,
                        "scope_asset_types": asset_type_counts,
                    }
                )

            try:
                rec = eff_db.upsert(handle, status, **upsert_kwargs)
                if getattr(rec, "in_scope_repos", ()) and handle not in handles_with_repos:
                    handles_with_repos.append(handle)
            except Exception as exc:
                errors.append(f"upsert:{handle}:{exc}")

        return {
            "status": "ok",
            "programs_fetched": programs_fetched,
            "unlocked_paid_count": unlocked_paid_count,
            "scopes_fetched": scopes_fetched,
            "repos_discovered": repos_discovered,
            "handles_with_repos": handles_with_repos,
            "errors": errors,
        }

    def list_my_reports(self, *, limit: int = 50, max_pages: int = 3) -> List[Dict[str, Any]]:
        """Fetches the authenticated researcher's existing HackerOne reports for exact API-backed dedup."""
        out: List[Dict[str, Any]] = []
        cap = max(1, int(limit))
        page_size = min(100, max(10, cap))
        needs_id_map = False
        pending_prog_ids: List[Tuple[int, str]] = []
        for page_num in range(1, max(1, int(max_pages)) + 1):
            resp = self._request_json(f"hackers/me/reports?page[size]={page_size}&page[number]={page_num}")
            items = list(resp.get("data") or [])
            if not items:
                break
            included_prog_map: Dict[str, str] = {}
            for inc in resp.get("included") or []:
                if isinstance(inc, dict) and str(inc.get("type") or "").strip().lower() == "program":
                    inc_id = str(inc.get("id") or "").strip()
                    inc_handle = str((inc.get("attributes") or {}).get("handle") or "").strip().lower()
                    if inc_id and inc_handle:
                        included_prog_map[inc_id] = inc_handle
            for item in items:
                if not isinstance(item, dict):
                    continue
                attrs = item.get("attributes") or {}
                rel_prog = ((item.get("relationships") or {}).get("program") or {}).get("data") or {}
                rel_prog_id = str(rel_prog.get("id") or "").strip()
                prog_handle = str(
                    (rel_prog.get("attributes") or {}).get("handle")
                    or included_prog_map.get(rel_prog_id)
                    or ""
                ).strip().lower()
                if not prog_handle and rel_prog_id:
                    needs_id_map = True
                    pending_prog_ids.append((len(out), rel_prog_id))
                out.append(
                    {
                        "id": str(item.get("id") or "").strip(),
                        "title": str(attrs.get("title") or "").strip(),
                        "state": str(attrs.get("state") or "").strip().lower(),
                        "program_handle": prog_handle,
                        "created_at": str(attrs.get("created_at") or ""),
                        "submitted_at": str(attrs.get("submitted_at") or ""),
                    }
                )
                if len(out) >= cap:
                    break
            if len(out) >= cap:
                break
            links = resp.get("links") if isinstance(resp.get("links"), dict) else {}
            if not links.get("next"):
                break
        if needs_id_map and self.has_credentials:
            id_map = self.resolve_program_id_map()
            for idx_item, pid in pending_prog_ids:
                if idx_item < len(out) and not out[idx_item]["program_handle"] and pid in id_map:
                    out[idx_item]["program_handle"] = id_map[pid]
        return out[:cap]

    @staticmethod
    def _unwrap_resource(resp: Dict[str, Any]) -> Dict[str, Any]:
        if isinstance(resp, dict) and isinstance(resp.get("data"), dict):
            return dict(resp["data"])
        return dict(resp) if isinstance(resp, dict) else {}

    def get_my_profile(self) -> Dict[str, Any]:
        """Fetches the authenticated researcher's profile (`GET /v1/hackers/me`)."""
        resp = self._request_json("hackers/me")
        obj = self._unwrap_resource(resp)
        attrs = obj.get("attributes") or {}
        return {
            "id": str(obj.get("id") or "").strip(),
            "type": str(obj.get("type") or "user"),
            "username": str(attrs.get("username") or self.username or "").strip(),
            "name": str(attrs.get("name") or "").strip(),
            "signal": attrs.get("signal"),
            "impact": attrs.get("impact"),
            "reputation": attrs.get("reputation"),
            "attributes": attrs,
        }

    def list_open_invitations(
        self,
        *,
        state: str = "open",
        invite_type: Optional[str] = None,
        limit: int = 25,
        max_pages: int = 3,
    ) -> List[Dict[str, Any]]:
        """Lists private program / pentest invitations (`GET /v1/hackers/me/invitations`)."""
        out: List[Dict[str, Any]] = []
        cap = max(1, int(limit))
        page_size = min(100, max(1, cap))
        for page_num in range(1, max(1, int(max_pages)) + 1):
            params: List[Tuple[str, str]] = [
                ("page[size]", str(page_size)),
                ("page[number]", str(page_num)),
            ]
            if state and str(state).strip():
                params.append(("filter[state]", str(state).strip().lower()))
            if invite_type and str(invite_type).strip():
                params.append(("filter[type]", str(invite_type).strip().lower()))
            qs = urllib.parse.urlencode(params)
            resp = self._request_json(f"hackers/me/invitations?{qs}")
            items = list(resp.get("data") or [])
            if not items:
                break
            for item in items:
                if not isinstance(item, dict):
                    continue
                attrs = item.get("attributes") or {}
                rel_prog = ((item.get("relationships") or {}).get("program") or {}).get("data") or {}
                p_attrs = rel_prog.get("attributes") or {}
                out.append(
                    {
                        "id": str(item.get("id") or "").strip(),
                        "type": str(item.get("type") or ""),
                        "state": str(attrs.get("state") or "").strip().lower(),
                        "created_at": str(attrs.get("created_at") or ""),
                        "expires_at": str(attrs.get("expires_at") or ""),
                        "program_handle": str(p_attrs.get("handle") or "").strip().lower(),
                        "program_name": str(p_attrs.get("name") or "").strip(),
                        "offers_bounties": bool(p_attrs.get("offers_bounties", False)),
                        "attributes": attrs,
                    }
                )
                if len(out) >= cap:
                    return out[:cap]
            links = resp.get("links") if isinstance(resp.get("links"), dict) else {}
            if not links.get("next"):
                break
        return out[:cap]

    def list_notifications(
        self,
        *,
        unread_only: bool = True,
        created_after: Optional[str] = None,
        limit: int = 25,
        max_pages: int = 3,
    ) -> List[Dict[str, Any]]:
        """Lists researcher notifications (`GET /v1/hackers/me/notifications`, 30 req/60s bucket)."""
        out: List[Dict[str, Any]] = []
        cap = max(1, int(limit))
        page_size = min(100, max(1, cap))
        for page_num in range(1, max(1, int(max_pages)) + 1):
            params: List[Tuple[str, str]] = [
                ("page[size]", str(page_size)),
                ("page[number]", str(page_num)),
            ]
            if unread_only:
                params.append(("filter[unread]", "true"))
            if created_after and str(created_after).strip():
                params.append(("filter[created_at__gt]", str(created_after).strip()))
            qs = urllib.parse.urlencode(params)
            resp = self._request_json(f"hackers/me/notifications?{qs}")
            items = list(resp.get("data") or [])
            if not items:
                break
            for item in items:
                if not isinstance(item, dict):
                    continue
                attrs = item.get("attributes") or {}
                out.append(
                    {
                        "id": str(item.get("id") or "").strip(),
                        "type": str(item.get("type") or "notification"),
                        "message": str(attrs.get("message") or attrs.get("title") or "").strip(),
                        "read": bool(attrs.get("read", False)),
                        "created_at": str(attrs.get("created_at") or ""),
                        "attributes": attrs,
                    }
                )
                if len(out) >= cap:
                    return out[:cap]
            links = resp.get("links") if isinstance(resp.get("links"), dict) else {}
            if not links.get("next"):
                break
        return out[:cap]

    def list_needs_action_reports(self, *, limit: int = 25, max_pages: int = 3) -> List[Dict[str, Any]]:
        """Lists reports requiring researcher action (`GET /v1/hackers/me/reports?filter[needs_action]=true`)."""
        out: List[Dict[str, Any]] = []
        cap = max(1, int(limit))
        page_size = min(100, max(1, cap))
        for page_num in range(1, max(1, int(max_pages)) + 1):
            params = urllib.parse.urlencode(
                [
                    ("filter[needs_action]", "true"),
                    ("sort", "-last_public_activity_at"),
                    ("page[size]", str(page_size)),
                    ("page[number]", str(page_num)),
                ]
            )
            resp = self._request_json(f"hackers/me/reports?{params}")
            items = list(resp.get("data") or [])
            if not items:
                break
            for item in items:
                if not isinstance(item, dict):
                    continue
                attrs = item.get("attributes") or {}
                rel_prog = ((item.get("relationships") or {}).get("program") or {}).get("data") or {}
                prog_handle = str((rel_prog.get("attributes") or {}).get("handle") or "").strip().lower()
                out.append(
                    {
                        "id": str(item.get("id") or "").strip(),
                        "title": str(attrs.get("title") or "").strip(),
                        "state": str(attrs.get("state") or "").strip().lower(),
                        "substate": str(attrs.get("substate") or "").strip().lower(),
                        "program_handle": prog_handle,
                        "last_public_activity_at": str(attrs.get("last_public_activity_at") or ""),
                        "created_at": str(attrs.get("created_at") or ""),
                        "severity_rating": str(attrs.get("severity_rating") or "").strip().lower(),
                    }
                )
                if len(out) >= cap:
                    return out[:cap]
            links = resp.get("links") if isinstance(resp.get("links"), dict) else {}
            if not links.get("next"):
                break
        return out[:cap]

    def get_report_details(self, report_id: Union[str, int]) -> Dict[str, Any]:
        """Fetches full details for a single report (`GET /v1/hackers/reports/{report_id}`)."""
        clean_id = str(report_id or "").strip()
        if not clean_id.isdigit():
            raise ValueError(f"Invalid HackerOne report ID: {report_id!r}")
        resp = self._request_json(f"hackers/reports/{clean_id}")
        obj = self._unwrap_resource(resp)
        attrs = obj.get("attributes") or {}
        rels = obj.get("relationships") or {}
        rel_prog = (rels.get("program") or {}).get("data") or {}
        prog_handle = str((rel_prog.get("attributes") or {}).get("handle") or "").strip().lower()
        dup_rel = rels.get("duplicate_of") or rels.get("original_report") or {}
        dup_data = dup_rel.get("data") if isinstance(dup_rel, dict) else None
        orig_id = str(
            attrs.get("original_report_id")
            or (dup_data.get("id") if isinstance(dup_data, dict) else "")
            or ""
        ).strip()
        return {
            "id": str(obj.get("id") or clean_id).strip(),
            "type": str(obj.get("type") or "report"),
            "title": str(attrs.get("title") or "").strip(),
            "state": str(attrs.get("state") or "").strip().lower(),
            "substate": str(attrs.get("substate") or "").strip().lower(),
            "severity_rating": str(attrs.get("severity_rating") or "").strip().lower(),
            "program_handle": prog_handle,
            "original_report_id": orig_id or None,
            "duplicate_of": dup_data if isinstance(dup_data, dict) else None,
            "created_at": str(attrs.get("created_at") or ""),
            "triaged_at": str(attrs.get("triaged_at") or ""),
            "closed_at": str(attrs.get("closed_at") or ""),
            "attributes": attrs,
            "relationships": rels,
        }

    def get_program_info(self, handle: str, *, use_cache: bool = True) -> Dict[str, Any]:
        """Fetches & caches program metadata (`GET /v1/hackers/programs/{handle}`)."""
        clean_handle = validate_hackerone_handle(handle)
        if use_cache and clean_handle in self._program_info_cache:
            return dict(self._program_info_cache[clean_handle])
        resp = self._request_json(f"hackers/programs/{clean_handle}")
        obj = self._unwrap_resource(resp)
        attrs = obj.get("attributes") or {}
        rels = obj.get("relationships") or {}
        custom_fields_rel = ((rels.get("custom_fields") or {}).get("data") or [])
        has_req_cf = bool(attrs.get("has_required_custom_fields", False)) or any(
            isinstance(cf, dict) and bool((cf.get("attributes") or {}).get("required", False))
            for cf in custom_fields_rel
        )
        info = {
            "id": str(obj.get("id") or "").strip(),
            "handle": str(attrs.get("handle") or clean_handle).strip().lower(),
            "name": str(attrs.get("name") or clean_handle).strip(),
            "policy": str(attrs.get("policy") or ""),
            "offers_bounties": bool(attrs.get("offers_bounties", False)),
            "state": str(attrs.get("state") or "").strip(),
            "gateway": attrs.get("gateway"),
            "has_required_custom_fields": has_req_cf,
            "submission_state": str(attrs.get("submission_state") or "").strip(),
            "minimum_signal": attrs.get("minimum_signal"),
            "attributes": attrs,
        }
        self._program_info_cache[clean_handle] = dict(info)
        return dict(info)

    def list_program_scope_exclusions(
        self,
        handle: str,
        *,
        use_cache: bool = True,
        max_pages: int = 3,
    ) -> List[Dict[str, Any]]:
        """Fetches & caches program scope exclusions (`GET /v1/hackers/programs/{handle}/scope_exclusions`)."""
        clean_handle = validate_hackerone_handle(handle)
        if use_cache and clean_handle in self._scope_exclusions_cache:
            return [dict(x) for x in self._scope_exclusions_cache[clean_handle]]
        out: List[Dict[str, Any]] = []
        for page_num in range(1, max(1, int(max_pages)) + 1):
            resp = self._request_json(
                f"hackers/programs/{clean_handle}/scope_exclusions?page[size]=100&page[number]={page_num}"
            )
            items = list(resp.get("data") or [])
            if not items:
                break
            for item in items:
                if not isinstance(item, dict):
                    continue
                attrs = item.get("attributes") or {}
                out.append(
                    {
                        "id": str(item.get("id") or "").strip(),
                        "category": str(attrs.get("category") or "").strip(),
                        "title": str(attrs.get("title") or attrs.get("category") or "").strip(),
                        "description": str(attrs.get("description") or "").strip(),
                        "details": str(attrs.get("details") or "").strip(),
                        "created_at": str(attrs.get("created_at") or ""),
                        "attributes": attrs,
                    }
                )
            links = resp.get("links") if isinstance(resp.get("links"), dict) else {}
            if not links.get("next"):
                break
        self._scope_exclusions_cache[clean_handle] = [dict(x) for x in out]
        return [dict(x) for x in out]

    def list_program_policy_versions(self, handle: str, *, limit: int = 5) -> List[Dict[str, Any]]:
        """Lists historical policy versions (`GET /v1/hackers/programs/{handle}/policy_versions`)."""
        clean_handle = validate_hackerone_handle(handle)
        cap = max(1, int(limit))
        resp = self._request_json(
            f"hackers/programs/{clean_handle}/policy_versions?page[size]={min(100, cap)}"
        )
        out: List[Dict[str, Any]] = []
        for item in (resp.get("data") or [])[:cap]:
            if not isinstance(item, dict):
                continue
            attrs = item.get("attributes") or {}
            out.append(
                {
                    "id": str(item.get("id") or "").strip(),
                    "version": attrs.get("version"),
                    "policy": str(attrs.get("policy") or ""),
                    "diff": str(attrs.get("diff") or ""),
                    "created_at": str(attrs.get("created_at") or ""),
                    "updated_at": str(attrs.get("updated_at") or ""),
                    "attributes": attrs,
                }
            )
        return out

    def list_program_updates(self, handle: str, *, limit: int = 5) -> List[Dict[str, Any]]:
        """Lists program updates/announcements (`GET /v1/hackers/programs/{handle}/updates`)."""
        clean_handle = validate_hackerone_handle(handle)
        cap = max(1, int(limit))
        resp = self._request_json(
            f"hackers/programs/{clean_handle}/updates?page[size]={min(100, cap)}"
        )
        out: List[Dict[str, Any]] = []
        for item in (resp.get("data") or [])[:cap]:
            if not isinstance(item, dict):
                continue
            attrs = item.get("attributes") or {}
            out.append(
                {
                    "id": str(item.get("id") or "").strip(),
                    "title": str(attrs.get("title") or "").strip(),
                    "message": str(attrs.get("message") or "").strip(),
                    "created_at": str(attrs.get("created_at") or ""),
                    "attributes": attrs,
                }
            )
        return out

    def list_program_custom_fields(self, handle: str) -> List[Dict[str, Any]]:
        """Lists custom submission fields for `handle` (`GET /v1/hackers/programs/{handle}/custom_fields`)."""
        clean_handle = validate_hackerone_handle(handle)
        resp = self._request_json(f"hackers/programs/{clean_handle}/custom_fields")
        out: List[Dict[str, Any]] = []
        for item in (resp.get("data") or []):
            if not isinstance(item, dict):
                continue
            attrs = item.get("attributes") or {}
            out.append(
                {
                    "id": str(item.get("id") or "").strip(),
                    "label": str(attrs.get("label") or attrs.get("name") or "").strip(),
                    "field_type": str(attrs.get("field_type") or attrs.get("type") or "").strip(),
                    "required": bool(attrs.get("required", False)),
                    "options": attrs.get("options"),
                    "attributes": attrs,
                }
            )
        return out

    def search_hacktivity(
        self,
        *,
        query: str = "",
        sort: str = "-disclosed_at",
        page: int = 1,
        limit: int = 25,
    ) -> List[Dict[str, Any]]:
        """Searches public Hacktivity disclosures (`GET /v1/hackers/hacktivity`)."""
        cap = max(1, int(limit))
        params: List[Tuple[str, str]] = [
            ("page[number]", str(max(1, int(page)))),
            ("page[size]", str(min(100, cap))),
        ]
        if query and str(query).strip():
            params.append(("queryString", str(query).strip()))
        if sort and str(sort).strip():
            params.append(("sort", str(sort).strip()))
        qs = urllib.parse.urlencode(params)
        resp = self._request_json(f"hackers/hacktivity?{qs}")
        out: List[Dict[str, Any]] = []
        for item in (resp.get("data") or [])[:cap]:
            if not isinstance(item, dict):
                continue
            attrs = item.get("attributes") or {}
            rel_prog = ((item.get("relationships") or {}).get("program") or {}).get("data") or {}
            prog_handle = str((rel_prog.get("attributes") or {}).get("handle") or "").strip().lower()
            out.append(
                {
                    "id": str(item.get("id") or "").strip(),
                    "title": str(attrs.get("title") or "").strip(),
                    "substate": str(attrs.get("substate") or "").strip().lower(),
                    "severity_rating": str(attrs.get("severity_rating") or "").strip().lower(),
                    "total_awarded_amount": attrs.get("total_awarded_amount"),
                    "disclosed_at": str(attrs.get("disclosed_at") or ""),
                    "url": str(attrs.get("url") or ""),
                    "program_handle": prog_handle,
                    "attributes": attrs,
                }
            )
        return out

    def get_balance(self) -> Dict[str, Any]:
        """Fetches researcher payout balance (`GET /v1/hackers/payments/balance`)."""
        resp = self._request_json("hackers/payments/balance")
        obj = self._unwrap_resource(resp)
        attrs = obj.get("attributes") or obj
        return {
            "balance": attrs.get("balance"),
            "currency": str(attrs.get("currency") or "USD"),
            "attributes": attrs,
        }

    def list_earnings(self, *, page: int = 1, limit: int = 25) -> List[Dict[str, Any]]:
        """Lists researcher earnings (`GET /v1/hackers/payments/earnings`)."""
        cap = max(1, int(limit))
        qs = urllib.parse.urlencode(
            [("page[number]", str(max(1, int(page)))), ("page[size]", str(min(100, cap)))]
        )
        resp = self._request_json(f"hackers/payments/earnings?{qs}")
        out: List[Dict[str, Any]] = []
        for item in (resp.get("data") or [])[:cap]:
            if not isinstance(item, dict):
                continue
            attrs = item.get("attributes") or {}
            out.append(
                {
                    "id": str(item.get("id") or "").strip(),
                    "type": str(item.get("type") or "earning"),
                    "amount": attrs.get("amount"),
                    "created_at": str(attrs.get("created_at") or ""),
                    "attributes": attrs,
                }
            )
        return out

    def list_payouts(self, *, page: int = 1, limit: int = 25) -> List[Dict[str, Any]]:
        """Lists researcher payouts (`GET /v1/hackers/payments/payouts`)."""
        cap = max(1, int(limit))
        qs = urllib.parse.urlencode(
            [("page[number]", str(max(1, int(page)))), ("page[size]", str(min(100, cap)))]
        )
        resp = self._request_json(f"hackers/payments/payouts?{qs}")
        out: List[Dict[str, Any]] = []
        for item in (resp.get("data") or [])[:cap]:
            if not isinstance(item, dict):
                continue
            attrs = item.get("attributes") or {}
            out.append(
                {
                    "id": str(item.get("id") or "").strip(),
                    "type": str(item.get("type") or "payout"),
                    "amount": attrs.get("amount"),
                    "status": str(attrs.get("status") or "").strip().lower(),
                    "paid_out_at": str(attrs.get("paid_out_at") or ""),
                    "attributes": attrs,
                }
            )
        return out

    @staticmethod
    def match_repo_or_url_to_structured_scope(
        scopes: Sequence[Dict[str, Any]],
        *,
        repo_path: str = "",
        github_url: str = "",
        asset_identifier: str = "",
        target_url: str = "",
        program_handle: str = "",
    ) -> Optional[Dict[str, Any]]:
        """Delegates to `match_repo_or_url_to_structured_scope(...)`."""
        return match_repo_or_url_to_structured_scope(
            scopes,
            repo_path=repo_path,
            github_url=github_url,
            asset_identifier=asset_identifier,
            target_url=target_url,
            program_handle=program_handle,
        )

    def get_program_scope(
        self,
        program_handle: str,
        *,
        eligible_only: bool = True,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """Fetches & returns cached structured scopes for `program_handle`."""
        clean_handle = validate_hackerone_handle(program_handle)
        if clean_handle not in self._structured_scope_cache:
            self.fetch_campaign_scope(clean_handle)
        scopes = list(self._structured_scope_cache.get(clean_handle) or [])
        if eligible_only:
            scopes = [s for s in scopes if s.get("eligible_for_submission") is True]
        return [dict(s) for s in scopes[: max(1, int(limit))]]

    def get_program_weaknesses(
        self,
        program_handle: str,
        *,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """Fetches & returns weakness records (`id`, `external_id`, `name`) for `program_handle`."""
        clean_handle = validate_hackerone_handle(program_handle)
        mapping = self.list_program_weaknesses(clean_handle)
        cap = max(1, int(limit))
        details = self._weakness_details_cache.get(clean_handle)
        if details:
            return [dict(item) for item in details[:cap]]
        return [
            {"id": int(wid), "external_id": ext_id, "name": ""}
            for ext_id, wid in list(mapping.items())[:cap]
        ]

    def list_program_weaknesses(self, handle: str, *, max_pages: int = 5) -> Dict[str, int]:
        """Fetches & caches `{cwe_lower: integer_weakness_id}` for `handle` from HackerOne API v1."""
        clean_handle = validate_hackerone_handle(handle)
        if clean_handle in self._weakness_cache:
            return dict(self._weakness_cache[clean_handle])

        mapping: Dict[str, int] = {}
        details: List[Dict[str, Any]] = []
        for page_num in range(1, max(1, int(max_pages)) + 1):
            resp = self._request_json(
                f"hackers/programs/{clean_handle}/weaknesses?page[size]=100&page[number]={page_num}"
            )
            items = list(resp.get("data") or [])
            if not items:
                break
            for item in items:
                if not isinstance(item, dict):
                    continue
                attrs = item.get("attributes") or {}
                ext_id = str(attrs.get("external_id") or "").strip().lower()
                w_name = str(attrs.get("name") or "").strip()
                raw_id = str(item.get("id") or "").strip()
                if raw_id.isdigit():
                    wid = int(raw_id)
                    if ext_id:
                        mapping[ext_id] = wid
                    details.append(
                        {
                            "id": wid,
                            "external_id": ext_id,
                            "name": w_name,
                            "description": str(attrs.get("description") or "").strip(),
                        }
                    )
            links = resp.get("links") if isinstance(resp.get("links"), dict) else {}
            if not links.get("next"):
                break
        self._weakness_cache[clean_handle] = mapping
        self._weakness_details_cache[clean_handle] = details
        return dict(mapping)

    def resolve_weakness_id(self, handle: str, weakness_cwe: str) -> Optional[int]:
        """
        Resolves a CWE string such as `'CWE-78'` (or weakness name) to the program's
        exact HackerOne integer `weakness_id`, checking `external_id` first and
        falling back to curated CWE-to-weakness-name & related-CWE matching.
        """
        raw_weak = str(weakness_cwe or "").strip()
        if not raw_weak:
            return None
        clean_handle = validate_hackerone_handle(handle)
        m = re.search(r"cwe[-_\s]?(\d+)", raw_weak, re.IGNORECASE)
        key = f"cwe-{int(m.group(1))}" if m else ""
        try:
            mapping = self.list_program_weaknesses(clean_handle)
        except Exception:  # noqa: BLE001
            return None

        if key and key in mapping:
            return int(mapping[key])

        details = self._weakness_details_cache.get(clean_handle) or []
        if key and key in _CWE_WEAKNESS_FALLBACKS:
            aliases, related_cwes = _CWE_WEAKNESS_FALLBACKS[key]
            # 1. Exact or substring match against live weakness names
            for alias in aliases:
                for entry in details:
                    w_name = str(entry.get("name") or "").strip().lower()
                    if w_name and w_name == alias and entry.get("id") is not None:
                        return int(entry["id"])
            for alias in aliases:
                for entry in details:
                    w_name = str(entry.get("name") or "").strip().lower()
                    if w_name and alias in w_name and entry.get("id") is not None:
                        return int(entry["id"])
            # 2. Related CWE external_id fallback
            for rel_cwe in related_cwes:
                if rel_cwe in mapping:
                    return int(mapping[rel_cwe])

        # 3. Direct name match if caller passed a descriptive weakness string
        low_weak = raw_weak.lower()
        for entry in details:
            w_name = str(entry.get("name") or "").strip().lower()
            if w_name and (w_name == low_weak or low_weak in w_name) and entry.get("id") is not None:
                return int(entry["id"])

        return None

    def resolve_structured_scope(
        self,
        handle: str,
        asset_identifier: str = "",
        *,
        repo_path: str = "",
        github_url: str = "",
        target_url: str = "",
    ) -> Optional[Dict[str, Any]]:
        """Resolves a finding's repo/URL/asset to an eligible HackerOne structured scope dict."""
        clean_handle = validate_hackerone_handle(handle)
        if not any(str(x or "").strip() for x in (asset_identifier, repo_path, github_url, target_url)):
            return None
        scopes = self._structured_scope_cache.get(clean_handle)
        if scopes is None:
            try:
                self.fetch_campaign_scope(clean_handle)
                scopes = self._structured_scope_cache.get(clean_handle, [])
            except Exception:  # noqa: BLE001
                return None

        matched = match_repo_or_url_to_structured_scope(
            scopes or [],
            repo_path=repo_path,
            github_url=github_url,
            asset_identifier=asset_identifier,
            target_url=target_url,
            program_handle=clean_handle,
        )
        if matched is None or matched.get("eligible_for_submission") is not True or matched.get("id") is None:
            return None
        return matched

    def resolve_structured_scope_id(
        self,
        handle: str,
        asset_identifier: str = "",
        *,
        repo_path: str = "",
        github_url: str = "",
        target_url: str = "",
    ) -> Optional[int]:
        """Resolves a finding's asset/repo identifier to an eligible HackerOne integer `structured_scope_id`."""
        matched = self.resolve_structured_scope(
            handle,
            asset_identifier,
            repo_path=repo_path,
            github_url=github_url,
            target_url=target_url,
        )
        if matched is None or matched.get("id") is None:
            return None
        return int(matched["id"])

    def resolve_program_id_map(self, *, max_pages: int = 10) -> Dict[str, str]:
        """
        Fetches & caches `{program_id: program_handle.lower()}` by paginating
        `GET /v1/hackers/programs?page[size]=100&page[number]={page}`.
        Fails safely returning `{}` on offline, unauthenticated, or mocked clients.
        """
        if not self.has_credentials:
            return {}
        if self._program_id_handle_cache_loaded:
            return dict(self._program_id_handle_cache)
        if str(os.environ.get("RFCHUNT_OFFLINE") or "").strip().lower() in ("1", "true", "yes"):
            return {}
        if os.environ.get("PYTEST_CURRENT_TEST"):
            urlopen_mod = getattr(urllib.request.urlopen, "__module__", "")
            req_fn = getattr(getattr(self, "_request_json", None), "__func__", None)
            req_mod = getattr(req_fn, "__module__", "") if req_fn is not None else ""
            if urlopen_mod == "urllib.request" and req_mod == "engine.hackerone_porter":
                return {}

        try:
            for page_num in range(1, max(1, int(max_pages)) + 1):
                resp = self._request_json(f"hackers/programs?page[size]=100&page[number]={page_num}")
                items = list(resp.get("data") or [])
                if not items:
                    break
                for item in items:
                    if not isinstance(item, dict):
                        continue
                    pid = str(item.get("id") or "").strip()
                    attrs = item.get("attributes") or {}
                    handle = str(attrs.get("handle") or "").strip().lower()
                    if pid and handle:
                        self._program_id_handle_cache[pid] = handle
                links = resp.get("links") if isinstance(resp.get("links"), dict) else {}
                if not links.get("next"):
                    break
            self._program_id_handle_cache_loaded = True
        except Exception:  # noqa: BLE001
            return dict(self._program_id_handle_cache)
        return dict(self._program_id_handle_cache)

    def list_report_intents(self, *, limit: int = 50, max_pages: int = 3) -> List[Dict[str, Any]]:
        """Lists the researcher's existing HackerOne Report Intents (server-side API drafts)."""
        out: List[Dict[str, Any]] = []
        cap = max(1, int(limit))
        page_size = min(100, max(10, cap))
        for page_num in range(1, max(1, int(max_pages)) + 1):
            resp = self._request_json(f"hackers/report_intents?page[size]={page_size}&page[number]={page_num}")
            items = list(resp.get("data") or [])
            if not items:
                break
            included_prog_map: Dict[str, str] = {}
            for inc in resp.get("included") or []:
                if isinstance(inc, dict) and str(inc.get("type") or "").strip().lower() == "program":
                    inc_id = str(inc.get("id") or "").strip()
                    inc_handle = str((inc.get("attributes") or {}).get("handle") or "").strip().lower()
                    if inc_id and inc_handle:
                        included_prog_map[inc_id] = inc_handle
            for item in items:
                if not isinstance(item, dict):
                    continue
                attrs = item.get("attributes") or {}
                rel_prog = ((item.get("relationships") or {}).get("program") or {}).get("data") or {}
                rel_prog_id = str(rel_prog.get("id") or "").strip()
                prog_handle = str(
                    (rel_prog.get("attributes") or {}).get("handle")
                    or included_prog_map.get(rel_prog_id)
                    or ""
                ).strip().lower()
                out.append(
                    {
                        "id": str(item.get("id") or "").strip(),
                        "type": str(item.get("type") or "report-intent"),
                        "title": str(attrs.get("title") or "").strip(),
                        "state": str(attrs.get("state") or "").strip().lower(),
                        "program_handle": prog_handle,
                        "program_id": rel_prog_id,
                    }
                )
                if len(out) >= cap:
                    break
            if len(out) >= cap:
                break
            links = resp.get("links") if isinstance(resp.get("links"), dict) else {}
            if not links.get("next"):
                break
        if any((not it["program_handle"]) and it["program_id"] for it in out) and self.has_credentials:
            id_map = self.resolve_program_id_map()
            for it in out:
                if not it["program_handle"] and it["program_id"] in id_map:
                    it["program_handle"] = id_map[it["program_id"]]
        return out[:cap]

    def get_report_intent(self, intent_id: Union[str, int]) -> Dict[str, Any]:
        """Fetches a single HackerOne Report Intent (`GET /v1/hackers/report_intents/{id}`)."""
        clean_id = str(intent_id or "").strip()
        if not clean_id.isdigit():
            raise ValueError(f"Invalid HackerOne report intent ID: {intent_id!r}")
        return self._request_json(f"hackers/report_intents/{clean_id}")

    @staticmethod
    def _is_valid_r3_gate_result(r3_gate_result: Optional[Dict[str, Any]]) -> bool:
        if not isinstance(r3_gate_result, dict):
            return False
        return (
            r3_gate_result.get("passed") is True
            and r3_gate_result.get("has_untrusted_taint_reachability") is True
            and r3_gate_result.get("has_reproduced_runtime_poc") is True
            and not bool(r3_gate_result.get("uses_hardcoded_constant_only"))
            and not bool(r3_gate_result.get("is_raw_escalation_narrative"))
        )

    def create_report_intent(
        self,
        team_handle: str,
        *,
        title: Optional[str] = None,
        description: Optional[str] = None,
        severity_rating: Optional[str] = None,
        weakness_id: Optional[int] = None,
        structured_scope_id: Optional[int] = None,
        require_eligible_scope: bool = True,
        r3_gate_result: Optional[Dict[str, Any]] = None,
        dry_run: bool = False,
    ) -> Dict[str, Any]:
        """
        Creates a new server-side HackerOne Draft (`POST /v1/hackers/report_intents`).
        Includes required `description` (and optional `title`/`severity_rating`/IDs) per
        HackerOne Hacker API v1 schema. Fails closed when `require_eligible_scope` is True
        and `structured_scope_id` is missing, and fails closed in live mode (`dry_run=False`)
        without passing R3 verification metadata. Never submits a live report to triage.
        """
        clean_handle = validate_hackerone_handle(team_handle)
        if require_eligible_scope and not structured_scope_id:
            raise ValueError("fail_closed_missing_structured_scope_id")
        if not dry_run and not self._is_valid_r3_gate_result(r3_gate_result):
            raise ValueError("fail_closed_r3_taint_and_poc_required")
        attrs: Dict[str, Any] = {
            "team_handle": clean_handle,
            "description": (
                str(description).strip()
                if description and str(description).strip()
                else "Draft vulnerability report staged by RFCHunt (pending review)."
            ),
        }
        if title and str(title).strip():
            attrs["title"] = str(title).strip()
        if severity_rating and str(severity_rating).strip():
            attrs["severity_rating"] = str(severity_rating).strip().lower()
        if weakness_id is not None:
            attrs["weakness_id"] = int(weakness_id)
        if structured_scope_id is not None:
            attrs["structured_scope_id"] = int(structured_scope_id)

        payload: Dict[str, Any] = {
            "data": {
                "type": "report-intent",
                "attributes": attrs,
            }
        }
        if dry_run:
            return {
                "dry_run": True,
                "status": "dry_run_would_create_report_intent",
                "endpoint": f"{HACKERONE_API_BASE_URL}/hackers/report_intents",
                "payload": payload,
                "auto_submitted": False,
            }
        return self._request_json("hackers/report_intents", method="POST", payload=payload)

    def update_report_intent(
        self,
        intent_id: Union[str, int],
        *,
        title: Optional[str] = None,
        description: Optional[str] = None,
        severity_rating: Optional[str] = None,
        weakness_id: Optional[int] = None,
        structured_scope_id: Optional[int] = None,
        metadata: Optional[Dict[str, Any]] = None,
        r3_gate_result: Optional[Dict[str, Any]] = None,
        dry_run: bool = False,
    ) -> Dict[str, Any]:
        """
        Updates an existing server-side HackerOne Draft (`PATCH /v1/hackers/report_intents/{id}`).
        Fails closed in live mode (`dry_run=False`) without passing R3 verification metadata.
        Never submits a live report to triage.
        """
        clean_id = str(intent_id or "").strip()
        if not clean_id.isdigit():
            raise ValueError(f"Invalid HackerOne report intent ID: {intent_id!r}")
        if not dry_run and not self._is_valid_r3_gate_result(r3_gate_result):
            raise ValueError("fail_closed_r3_taint_and_poc_required")
        attrs: Dict[str, Any] = {}
        if title is not None:
            attrs["title"] = str(title)
        if description is not None:
            attrs["description"] = str(description)
        if severity_rating is not None:
            attrs["severity_rating"] = str(severity_rating).strip().lower()
        if weakness_id is not None:
            attrs["weakness_id"] = int(weakness_id)
        if structured_scope_id is not None:
            attrs["structured_scope_id"] = int(structured_scope_id)
        if metadata is not None:
            attrs["metadata"] = dict(metadata)

        payload: Dict[str, Any] = {
            "data": {
                "type": "report-intent",
                "attributes": attrs,
            }
        }
        if dry_run:
            return {
                "dry_run": True,
                "status": "dry_run_would_update_report_intent",
                "endpoint": f"{HACKERONE_API_BASE_URL}/hackers/report_intents/{clean_id}",
                "payload": payload,
                "auto_submitted": False,
            }
        return self._request_json(f"hackers/report_intents/{clean_id}", method="PATCH", payload=payload)

    def upload_report_intent_attachment(
        self,
        intent_id: Union[str, int],
        file_path: Union[str, Path],
        *,
        dry_run: bool = False,
    ) -> Dict[str, Any]:
        """Uploads a PoC log/archive attachment to a server-side Report Intent via multipart POST."""
        clean_id = str(intent_id or "").strip()
        if not clean_id.isdigit():
            raise ValueError(f"Invalid HackerOne report intent ID: {intent_id!r}")
        fp = Path(file_path)
        if dry_run:
            return {
                "dry_run": True,
                "status": "dry_run_would_upload_attachment",
                "endpoint": f"{HACKERONE_API_BASE_URL}/hackers/report_intents/{clean_id}/attachments",
                "filename": fp.name,
                "exists": fp.is_file(),
                "auto_submitted": False,
            }
        return self._request_multipart(
            f"hackers/report_intents/{clean_id}/attachments",
            field_name="files[]",
            file_path=fp,
        )

    def stage_draft_via_api(
        self,
        draft: HackerOneReportDraft,
        *,
        attachments: Sequence[Union[str, Path]] = (),
        check_duplicates: bool = True,
        resolve_ids: bool = True,
        dry_run: bool = False,
    ) -> Dict[str, Any]:
        """
        Browser-free, Turnstile-free server-side Draft staging via HackerOne Report Intents API
        (`POST /v1/hackers/report_intents` + `PATCH /v1/hackers/report_intents/{id}`).

        Strictly DRAFT-ONLY (`auto_submitted=False`): NEVER calls `/submit` or `POST /v1/hackers/reports`.
        Enforces HIGH/CRITICAL HackerOne floor, non-speculative/non-REFUTED guard, in-scope guard,
        critical QA defect gate, and live duplicate detection against existing intents & reports.
        """
        clean_handle = validate_hackerone_handle(draft.program_handle)
        sev_norm = str(draft.severity_rating or "").strip().lower()
        if sev_norm not in ("high", "critical"):
            return {
                "status": "blocked_below_hackerone_high_critical_floor",
                "staged": False,
                "auto_submitted": False,
                "program_handle": clean_handle,
                "draft_id": draft.draft_id,
                "severity_rating": draft.severity_rating,
            }
        if draft.evidence_lane == "SPECULATIVE_HYPOTHESIS":
            return {
                "status": "blocked_speculative_hypothesis",
                "staged": False,
                "auto_submitted": False,
                "program_handle": clean_handle,
                "draft_id": draft.draft_id,
            }
        if str(draft.epistemic_status or "").upper() == EpistemicStatus.REFUTED.value:
            return {
                "status": "blocked_refuted_finding",
                "staged": False,
                "auto_submitted": False,
                "program_handle": clean_handle,
                "draft_id": draft.draft_id,
            }
        if draft.scope_match_status == "out_of_scope":
            return {
                "status": "blocked_out_of_scope",
                "staged": False,
                "auto_submitted": False,
                "program_handle": clean_handle,
                "draft_id": draft.draft_id,
            }

        r3_res = evaluate_taint_and_runtime_poc_gate(
            draft,
            repo_path=draft.repo_path or None,
            file_path=draft.file_path,
            line_number=draft.line_number,
            poc_transcript=draft.poc_transcript,
        )
        if not r3_res["passed"]:
            return {
                "status": r3_res["rejection_code"],
                "staged": False,
                "auto_submitted": False,
                "program_handle": clean_handle,
                "draft_id": draft.draft_id,
                "reason": r3_res["reason"],
                "r3_gate": r3_res,
            }

        from engine.draft_qa_checker import audit_draft_text

        full_description = draft.vulnerability_information
        if draft.impact and draft.impact.strip() and "## Impact" not in full_description:
            full_description = f"{full_description.rstrip()}\n\n## Impact\n\n{draft.impact.strip()}\n"

        qa_check = audit_draft_text(
            report_id=0,
            title=draft.title,
            body=full_description,
            program=clean_handle,
            attachments=attachments,
            has_runtime_trace=bool(draft.poc_verified_runtime),
        )
        critical_qa = [d for d in qa_check.defects if d.severity == "CRITICAL"]
        if critical_qa:
            codes = sorted({d.code for d in critical_qa})
            return {
                "status": "blocked_by_critical_qa_defects",
                "staged": False,
                "auto_submitted": False,
                "program_handle": clean_handle,
                "draft_id": draft.draft_id,
                "critical_qa_codes": codes,
            }

        if dry_run:
            return {
                "dry_run": True,
                "status": "dry_run_would_stage_api_draft",
                "staged": False,
                "auto_submitted": False,
                "endpoint": f"{HACKERONE_API_BASE_URL}/hackers/report_intents",
                "program_handle": clean_handle,
                "draft_id": draft.draft_id,
                "title": draft.title,
                "severity_rating": sev_norm,
                "attachments_planned": [Path(a).name for a in attachments],
                "side_effects": {"network_packets_sent": 0, "live_submissions": 0},
            }

        if check_duplicates:
            norm_title = re.sub(r"\s+", " ", draft.title.strip().lower())
            try:
                for existing in self.list_report_intents(limit=50):
                    ex_title = re.sub(r"\s+", " ", str(existing.get("title") or "").strip().lower())
                    if ex_title and ex_title == norm_title:
                        return {
                            "status": "skipped_duplicate_report_intent",
                            "staged": True,
                            "auto_submitted": False,
                            "program_handle": clean_handle,
                            "draft_id": draft.draft_id,
                            "report_intent_id": existing["id"],
                            "draft_url": f"{HACKERONE_BASE_URL}/{clean_handle}/reports/new",
                        }
            except Exception:  # noqa: BLE001
                pass
            try:
                for rep in self.list_my_reports(limit=50):
                    rep_title = re.sub(r"\s+", " ", str(rep.get("title") or "").strip().lower())
                    if rep_title and rep_title == norm_title:
                        return {
                            "status": "skipped_duplicate_submitted_report",
                            "staged": False,
                            "auto_submitted": False,
                            "program_handle": clean_handle,
                            "draft_id": draft.draft_id,
                            "matched_report_id": rep["id"],
                            "report_url": f"{HACKERONE_BASE_URL}/reports/{rep['id']}",
                        }
            except Exception:  # noqa: BLE001
                pass

        if not dry_run and resolve_ids:
            try:
                exclusions = self.list_program_scope_exclusions(clean_handle)
                matched_excl = match_scope_exclusion(
                    title=draft.title,
                    weakness_cwe=draft.weakness_cwe,
                    summary=full_description,
                    exclusions=exclusions,
                )
                if matched_excl is not None:
                    return {
                        "status": "blocked_by_program_scope_exclusion",
                        "staged": False,
                        "auto_submitted": False,
                        "program_handle": clean_handle,
                        "draft_id": draft.draft_id,
                        "matched_exclusion": matched_excl.get("title") or matched_excl.get("category") or "",
                    }
            except Exception:  # noqa: BLE001
                pass

        weakness_id = self.resolve_weakness_id(clean_handle, draft.weakness_cwe) if resolve_ids else None
        scope_id = self.resolve_structured_scope_id(clean_handle, draft.asset_identifier) if resolve_ids else None
        if scope_id is None and resolve_ids:
            cached_scopes = self._structured_scope_cache.get(clean_handle) or []
            matched_scope = match_repo_or_url_to_structured_scope(
                cached_scopes,
                asset_identifier=draft.asset_identifier,
            )
            if matched_scope is not None and matched_scope.get("id") is not None:
                scope_id = int(matched_scope["id"])

        if scope_id is None:
            return {
                "status": "blocked_ineligible_structured_scope",
                "staged": False,
                "auto_submitted": False,
                "program_handle": clean_handle,
                "draft_id": draft.draft_id,
                "error": "fail_closed_ineligible_structured_scope",
            }

        has_required_custom_fields = False
        gateway_vpn_required = False
        if resolve_ids:
            try:
                prog_info = self.get_program_info(clean_handle)
                has_required_custom_fields = bool(prog_info.get("has_required_custom_fields", False))
                gateway_vpn_required = bool(prog_info.get("gateway"))
            except Exception:  # noqa: BLE001
                pass

        created = self.create_report_intent(
            clean_handle,
            title=draft.title,
            description=full_description,
            severity_rating=sev_norm,
            weakness_id=weakness_id,
            structured_scope_id=scope_id,
            r3_gate_result=r3_res,
            dry_run=False,
        )
        created_data = created.get("data") if isinstance(created.get("data"), dict) else created
        intent_id = str((created_data or {}).get("id") or "").strip()
        if not intent_id or not intent_id.isdigit():
            raise RuntimeError(f"HackerOne API create_report_intent returned no numeric id: {created}")

        try:
            self.update_report_intent(
                intent_id,
                title=draft.title,
                description=full_description,
                severity_rating=sev_norm,
                weakness_id=weakness_id,
                structured_scope_id=scope_id,
                r3_gate_result=r3_res,
                dry_run=False,
            )
        except urllib.error.HTTPError:
            # POST already persisted title/description/severity/IDs on HackerOne v1; ignore non-fatal PATCH mismatch
            pass

        uploaded_attachments: List[str] = []
        attachment_upload_errors: List[Dict[str, str]] = []
        for att in attachments:
            att_p = Path(att)
            if att_p.is_file():
                try:
                    self.upload_report_intent_attachment(intent_id, att_p, dry_run=False)
                    uploaded_attachments.append(att_p.name)
                except Exception as att_exc:  # noqa: BLE001
                    err_msg = str(att_exc)
                    if isinstance(att_exc, urllib.error.HTTPError):
                        try:
                            raw_err = att_exc.read().decode("utf-8", errors="replace")[:300]
                            scrubbed_err = _scrub_secrets_and_phi(raw_err).strip()
                            if scrubbed_err:
                                err_msg = f"{err_msg} | body: {scrubbed_err}"
                        except Exception:
                            pass
                    attachment_upload_errors.append({"file": att_p.name, "error": err_msg})

        return {
            "status": "api_draft_staged",
            "staged": True,
            "auto_submitted": False,
            "delivery_mode": "hackerone_api_report_intent",
            "program_handle": clean_handle,
            "draft_id": draft.draft_id,
            "report_intent_id": intent_id,
            "weakness_id": weakness_id,
            "structured_scope_id": scope_id,
            "has_required_custom_fields": has_required_custom_fields,
            "gateway_vpn_required": gateway_vpn_required,
            "uploaded_attachments": uploaded_attachments,
            "attachment_upload_errors": attachment_upload_errors,
            "draft_url": f"{HACKERONE_BASE_URL}/{clean_handle}/reports/new",
        }

    def submit_report_intent(
        self,
        intent_id: Union[str, int],
        draft: HackerOneReportDraft,
        *,
        hitl_approved: bool = False,
        cool_off_mode: bool = False,
        draft_only: bool = False,
        policy_rules: Optional[HackerOnePolicyRules] = None,
        submitted_fingerprints: Sequence[str] = (),
        duplicate_check_status: str = "",
        parser_sink_verdict: str = "",
        rl_priors: Optional[Dict[str, Any]] = None,
        require_runtime_poc: bool = True,
        evidence_tier: Optional[int] = None,
        dry_run: bool = False,
    ) -> Dict[str, Any]:
        """Unconditionally forbidden under Draft-Only HITL Law."""
        raise PermissionError(
            "Draft-Only HITL Law: automated HackerOne report submission is strictly forbidden. "
            "Stage draft and click Submit Report manually in the browser."
        )

    def submit_report_api(
        self,
        draft: HackerOneReportDraft,
        *,
        hitl_approved: bool = False,
        cool_off_mode: bool = False,
        draft_only: bool = False,
        policy_rules: Optional[HackerOnePolicyRules] = None,
        submitted_fingerprints: Sequence[str] = (),
        duplicate_check_status: str = "",
        parser_sink_verdict: str = "",
        rl_priors: Optional[Dict[str, Any]] = None,
        require_runtime_poc: bool = True,
        evidence_tier: Optional[int] = None,
        weakness_id: Optional[int] = None,
        structured_scope_id: Optional[int] = None,
        resolve_ids: bool = True,
        dry_run: bool = False,
    ) -> Dict[str, Any]:
        """Unconditionally forbids automated submission under Draft-Only HITL Law."""
        eff_cool_off = bool(cool_off_mode or draft_only or draft.draft_only_cool_off or is_cool_off_env_enabled())
        sev_norm = str(draft.severity_rating or "").strip().lower()
        gate = evaluate_hackerone_submission_violations(
            draft,
            cool_off_mode=cool_off_mode,
            draft_only=draft_only,
            policy_rules=policy_rules,
            submitted_fingerprints=submitted_fingerprints,
            duplicate_check_status=duplicate_check_status,
            parser_sink_verdict=parser_sink_verdict,
            rl_priors=rl_priors,
            require_runtime_poc=require_runtime_poc,
            evidence_tier=evidence_tier,
        )
        if dry_run:
            if eff_cool_off:
                return {
                    "dry_run": True,
                    "status": "blocked_by_cool_off_draft_only_mode",
                    "submitted": False,
                    "draft_only_hitl_enforced": True,
                    "endpoint": f"{HACKERONE_API_BASE_URL}/hackers/reports",
                    "draft_id": draft.draft_id,
                    "program_handle": draft.program_handle,
                    "submission_gate": gate.to_dict(),
                }
            if sev_norm not in ("high", "critical"):
                return {
                    "dry_run": True,
                    "status": "blocked_below_hackerone_high_critical_floor",
                    "submitted": False,
                    "draft_only_hitl_enforced": True,
                    "endpoint": f"{HACKERONE_API_BASE_URL}/hackers/reports",
                    "draft_id": draft.draft_id,
                    "program_handle": draft.program_handle,
                    "severity_rating": draft.severity_rating,
                    "submission_gate": gate.to_dict(),
                }
            if not gate.can_submit:
                return {
                    "dry_run": True,
                    "status": "blocked_by_submission_violations",
                    "submitted": False,
                    "draft_only_hitl_enforced": True,
                    "endpoint": f"{HACKERONE_API_BASE_URL}/hackers/reports",
                    "draft_id": draft.draft_id,
                    "program_handle": draft.program_handle,
                    "submission_gate": gate.to_dict(),
                }
            return {
                "dry_run": True,
                "status": "blocked_by_draft_only_hitl_law",
                "submitted": False,
                "draft_only_hitl_enforced": True,
                "endpoint": f"{HACKERONE_API_BASE_URL}/hackers/reports",
                "draft_id": draft.draft_id,
                "program_handle": draft.program_handle,
                "submission_gate": gate.to_dict(),
            }
        if eff_cool_off:
            raise PermissionError(
                "Draft-Only HITL Law (cool-off / draft-only mode is active): automated HackerOne report "
                "submission is strictly forbidden. Stage draft and click Submit Report manually in the browser."
            )
        if sev_norm not in ("high", "critical"):
            raise PermissionError(
                f"Draft-Only HITL Law (severity_rating={draft.severity_rating!r} is below HIGH or CRITICAL floor): "
                "automated HackerOne report submission is strictly forbidden."
            )
        raise PermissionError(
            "Draft-Only HITL Law: automated HackerOne report submission is strictly forbidden. "
            "Stage draft and click Submit Report manually in the browser."
        )
        if eff_cool_off:
            raise PermissionError(
                "Refusing HackerOne API submission while cool-off / draft-only mode is active. "
                "Drafts are preserved locally (and may be saved via browser Save Draft only)."
            )
        if sev_norm not in ("high", "critical"):
            raise PermissionError(
                f"Refusing HackerOne API submission for severity_rating={draft.severity_rating!r}; "
                "only HIGH or CRITICAL findings are eligible for HackerOne."
            )
        if not hitl_approved:
            raise PermissionError("Refusing HackerOne API submission without explicit human-in-the-loop approval.")
        if draft.evidence_lane == "SPECULATIVE_HYPOTHESIS":
            raise PermissionError("Refusing to submit speculative Lane-3 hypothesis to HackerOne.")
        if str(draft.epistemic_status or "").upper() in (
            EpistemicStatus.UNRESOLVED.value,
            EpistemicStatus.REFUTED.value,
        ):
            raise PermissionError(
                f"Refusing to submit finding with epistemic_status={draft.epistemic_status!r} to HackerOne."
            )
        if draft.scope_match_status == "out_of_scope":
            raise PermissionError(f"Refusing to submit out-of-scope asset {draft.asset_identifier!r} to {draft.program_handle}.")
        if not gate.can_submit:
            raise PermissionError(
                f"Refusing HackerOne API submission for {draft.draft_id}: {gate.summary}"
            )

        from engine.draft_qa_checker import audit_draft_text

        qa_check = audit_draft_text(
            report_id=0,
            title=draft.title,
            body=draft.vulnerability_information,
            program=draft.program_handle,
        )
        critical_qa = [d for d in qa_check.defects if d.severity == "CRITICAL"]
        if critical_qa:
            codes = ", ".join(sorted({d.code for d in critical_qa}))
            raise ValueError(
                f"QA Phase gate blocked HackerOne submission for {draft.draft_id}: critical defect(s) [{codes}]"
            )

        eff_weakness_id = (
            int(weakness_id)
            if weakness_id is not None
            else (self.resolve_weakness_id(draft.program_handle, draft.weakness_cwe) if resolve_ids else None)
        )
        eff_scope_id = (
            int(structured_scope_id)
            if structured_scope_id is not None
            else (self.resolve_structured_scope_id(draft.program_handle, draft.asset_identifier) if resolve_ids else None)
        )
        attrs_payload: Dict[str, Any] = {
            "team_handle": draft.program_handle,
            "title": draft.title,
            "vulnerability_information": draft.vulnerability_information,
            "impact": draft.impact,
            "severity_rating": draft.severity_rating,
        }
        if eff_weakness_id is not None:
            attrs_payload["weakness_id"] = eff_weakness_id
        if eff_scope_id is not None:
            attrs_payload["structured_scope_id"] = eff_scope_id

        payload = {
            "data": {
                "type": "report",
                "attributes": attrs_payload,
            }
        }
        resp = self._request_json("hackers/reports", method="POST", payload=payload)
        if isinstance(resp, dict):
            remote_id = str((resp.get("data") or {}).get("id") or "").strip()
            if remote_id:
                resp.setdefault("report_id", remote_id)
                resp.setdefault("report_url", f"{HACKERONE_BASE_URL}/reports/{remote_id}")
            if eff_weakness_id is not None:
                resp.setdefault("weakness_id", eff_weakness_id)
            if eff_scope_id is not None:
                resp.setdefault("structured_scope_id", eff_scope_id)
        return resp


class HackerOnePublicDirectoryClient:
    """
    Zero-credential public HackerOne Program Directory client (`https://hackerone.com/graphql`).
    Queries publicly accessible VDPs and paid bug bounty programs sorted by newest launch date,
    filters for actively accepting submissions (`open`) and response efficiency (`>= min_efficiency_pct`),
    extracts structured scope breadth counts, and persists them into `ProgramEligibilityDB` v2.
    Enforces strict host pinning (or explicit loopback test server) and `TokenBucketRateLimiter` pacing.
    """

    PUBLIC_GRAPHQL_URL = "https://hackerone.com/graphql"

    _DIRECTORY_QUERY = """
    query DirectoryQuery($cursor: String, $where: FiltersOpportunitiesFilterInput, $order_by: OpportunityOrderInput) {
      opportunities_search(first: 25, after: $cursor, where: $where, order_by: $order_by) {
        pageInfo { endCursor hasNextPage }
        nodes {
          ... on Team {
            handle
            name
            state
            submission_state
            started_accepting_at
            offers_bounties
            response_efficiency_percentage
            resolved_report_count
            gold_standard_safe_harbor
            fast_payments
            first_program_response_time
            structured_scopes(first: 50) {
              nodes {
                asset_identifier
                asset_type
                eligible_for_submission
                eligible_for_bounty
                max_severity
              }
            }
          }
        }
      }
    }
    """

    def __init__(
        self,
        *,
        endpoint_url: Optional[str] = None,
        timeout_sec: Optional[float] = None,
        max_rps: float = 1.0,
    ) -> None:
        raw_url = str(endpoint_url or self.PUBLIC_GRAPHQL_URL).strip()
        parsed = urllib.parse.urlparse(raw_url)
        host = (parsed.hostname or "").lower()
        if host not in ("127.0.0.1", "localhost", "::1"):
            raw_url = validate_hackerone_url(raw_url)
        self.endpoint_url = raw_url
        self.timeout_sec: Optional[float] = max(2.0, float(timeout_sec)) if timeout_sec is not None else None
        from engine.request_hygiene import TokenBucketRateLimiter

        self._limiter = TokenBucketRateLimiter(max(0.1, min(float(max_rps), 2.0)))

    @staticmethod
    def parse_directory_payload(
        payload: Dict[str, Any],
        *,
        min_efficiency_pct: float = 0.0,
        only_open: bool = True,
        bounties_only: bool = False,
        vdp_only: bool = False,
    ) -> Tuple[List[Dict[str, Any]], Optional[str], bool]:
        """
        Parses a HackerOne public directory GraphQL (or REST/JSON) response into
        normalized `ProgramEligibilityDB` v2 upsert dicts sorted by newest `launched_at_utc`.
        Returns `(records, next_cursor, has_next_page)`.
        """
        search = (
            ((payload.get("data") or {}).get("opportunities_search"))
            if isinstance(payload.get("data"), dict)
            else None
        )
        if isinstance(search, dict):
            nodes = list(search.get("nodes") or [])
            page_info = search.get("pageInfo") if isinstance(search.get("pageInfo"), dict) else {}
            next_cursor = page_info.get("endCursor")
            has_next = bool(page_info.get("hasNextPage", False))
        else:
            nodes = list(payload.get("programs") or payload.get("nodes") or [])
            next_cursor = None
            has_next = False

        parsed_rows: List[Dict[str, Any]] = []
        for node in nodes:
            if not isinstance(node, dict):
                continue
            handle = str(node.get("handle") or "").strip().lower()
            if not handle or not _HANDLE_RE.match(handle):
                continue
            sub_state = str(node.get("submission_state") or "open").strip().lower()
            if only_open and sub_state != "open":
                continue
            offers_bounties = bool(node.get("offers_bounties", False))
            if bounties_only and not offers_bounties:
                continue
            if vdp_only and offers_bounties:
                continue
            raw_eff = node.get("response_efficiency_percentage")
            if raw_eff is None:
                raw_eff = node.get("response_efficiency_pct")
            eff_pct = float(raw_eff) if raw_eff is not None else None
            if eff_pct is not None and eff_pct < float(min_efficiency_pct):
                continue

            raw_scopes = node.get("structured_scopes")
            if isinstance(raw_scopes, dict):
                scope_nodes = list(raw_scopes.get("nodes") or [])
            elif isinstance(raw_scopes, list):
                scope_nodes = list(raw_scopes)
            else:
                scope_nodes = []

            in_scope: List[str] = []
            out_scope: List[str] = []
            in_repos: List[str] = []
            asset_counts: Dict[str, int] = {}
            bounty_eligible_cnt = 0
            for sc in scope_nodes:
                if not isinstance(sc, dict):
                    continue
                ident = str(sc.get("asset_identifier") or "").strip()
                atype = str(sc.get("asset_type") or "OTHER").strip().upper()
                if not ident:
                    continue
                if bool(sc.get("eligible_for_submission", True)):
                    in_scope.append(ident)
                    asset_counts[atype] = asset_counts.get(atype, 0) + 1
                    if bool(sc.get("eligible_for_bounty", False)):
                        bounty_eligible_cnt += 1
                    if atype == "SOURCE_CODE" or _GIT_REPO_URL_RX.match(ident):
                        try:
                            norm_u = validate_source_repo_url(ident)
                            if norm_u not in in_repos:
                                in_repos.append(norm_u)
                        except (PermissionError, ValueError):
                            pass
                else:
                    out_scope.append(ident)

            launched = str(node.get("started_accepting_at") or node.get("launched_at_utc") or "").strip()
            first_resp = node.get("first_program_response_time")
            if first_resp is None:
                first_resp = node.get("first_response_hours")

            parsed_rows.append(
                {
                    "handle": handle,
                    "name": str(node.get("name") or handle),
                    "status": "UNLOCKED" if sub_state == "open" else "PAUSED",
                    "submit_url": f"{HACKERONE_BASE_URL}/{handle}/reports/new",
                    "launched_at_utc": launched,
                    "response_efficiency_pct": eff_pct,
                    "first_response_hours": float(first_resp) if first_resp is not None else None,
                    "resolved_count": int(node.get("resolved_report_count") or node.get("resolved_count") or 0),
                    "offers_bounties": offers_bounties,
                    "is_vdp": not offers_bounties,
                    "gold_standard": bool(node.get("gold_standard_safe_harbor", node.get("gold_standard", False))),
                    "fast_payments": bool(node.get("fast_payments", False)),
                    "submission_state": sub_state,
                    "wildcard_count": int(asset_counts.get("WILDCARD", 0)),
                    "domain_count": int(asset_counts.get("URL", 0) + asset_counts.get("DOMAIN", 0)),
                    "api_asset_count": int(asset_counts.get("API", 0)),
                    "mobile_asset_count": int(
                        asset_counts.get("GOOGLE_PLAY_APP_ID", 0)
                        + asset_counts.get("APPLE_STORE_APP_ID", 0)
                        + asset_counts.get("OTHER_APK", 0)
                        + asset_counts.get("OTHER_IPA", 0)
                        + asset_counts.get("MOBILE", 0)
                    ),
                    "source_repo_count": len(in_repos) or int(asset_counts.get("SOURCE_CODE", 0)),
                    "ai_asset_count": int(asset_counts.get("AI_MODEL", 0)),
                    "bounty_eligible_asset_count": bounty_eligible_cnt,
                    "in_scope_assets": in_scope,
                    "in_scope_repos": in_repos,
                    "out_of_scope_assets": out_scope,
                    "scope_asset_types": asset_counts,
                    "scope_summary": ", ".join(in_scope[:10]),
                }
            )

        parsed_rows.sort(key=lambda r: (r["launched_at_utc"], r["handle"]), reverse=True)
        return parsed_rows, (str(next_cursor) if next_cursor else None), has_next

    def fetch_and_sync_directory(
        self,
        *,
        eligibility_db: Optional[Any] = None,
        query: str = "",
        limit: int = 25,
        min_efficiency_pct: float = 80.0,
        bounties_only: bool = False,
        vdp_only: bool = False,
        max_pages: int = 3,
    ) -> Dict[str, Any]:
        """
        Fetches public HackerOne directory entries sorted by newest launch date (`launched_at: DESC`)
        without requiring API credentials, and optionally upserts them into `ProgramEligibilityDB`.
        """
        collected: List[Dict[str, Any]] = []
        cursor: Optional[str] = None
        cap = max(1, int(limit))
        q_low = str(query or "").strip().lower()

        where_filter: Dict[str, Any] = {"submission_state": {"_eq": "open"}}
        if bounties_only:
            where_filter["offers_bounties"] = {"_eq": True}
        elif vdp_only:
            where_filter["offers_bounties"] = {"_eq": False}

        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        for _ in range(max(1, int(max_pages))):
            self._limiter.acquire()
            body = json.dumps(
                {
                    "query": self._DIRECTORY_QUERY,
                    "variables": {
                        "cursor": cursor,
                        "where": where_filter,
                        "order_by": {"field": "launched_at", "direction": "DESC"},
                    },
                }
            ).encode("utf-8")
            req = urllib.request.Request(
                self.endpoint_url,
                data=body,
                headers={
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                    "User-Agent": "RFCHunt-PublicDirectorySync/1.0",
                },
                method="POST",
            )
            with opener.open(req, timeout=self.timeout_sec) as resp:
                raw_json = json.loads(resp.read().decode("utf-8", errors="replace"))
            rows, next_cursor, has_next = self.parse_directory_payload(
                raw_json,
                min_efficiency_pct=min_efficiency_pct,
                only_open=True,
                bounties_only=bounties_only,
                vdp_only=vdp_only,
            )
            for row in rows:
                if q_low and q_low not in row["handle"] and q_low not in row["name"].lower():
                    continue
                collected.append(row)
                if len(collected) >= cap:
                    break
            if len(collected) >= cap or not has_next or not next_cursor:
                break
            cursor = next_cursor

        collected.sort(key=lambda r: (r["launched_at_utc"], r["handle"]), reverse=True)
        collected = collected[:cap]

        upserted: List[str] = []
        if eligibility_db is not None:
            for row in collected:
                eligibility_db.upsert(
                    row["handle"],
                    row["status"],
                    submit_url=row["submit_url"],
                    scope_summary=row["scope_summary"],
                    notes="Synced from HackerOne Public Program Directory (sorted newest launch first).",
                    launched_at_utc=row["launched_at_utc"],
                    response_efficiency_pct=row["response_efficiency_pct"],
                    first_response_hours=row["first_response_hours"],
                    resolved_count=row["resolved_count"],
                    offers_bounties=row["offers_bounties"],
                    is_vdp=row["is_vdp"],
                    gold_standard=row["gold_standard"],
                    fast_payments=row["fast_payments"],
                    submission_state=row["submission_state"],
                    wildcard_count=row["wildcard_count"],
                    domain_count=row["domain_count"],
                    api_asset_count=row["api_asset_count"],
                    mobile_asset_count=row["mobile_asset_count"],
                    source_repo_count=row["source_repo_count"],
                    ai_asset_count=row["ai_asset_count"],
                    bounty_eligible_asset_count=row["bounty_eligible_asset_count"],
                    in_scope_assets=row["in_scope_assets"],
                    in_scope_repos=row["in_scope_repos"],
                    out_of_scope_assets=row["out_of_scope_assets"],
                    scope_asset_types=row["scope_asset_types"],
                )
                upserted.append(row["handle"])

        return {
            "source": "hackerone_public_directory",
            "sorted_by": "launched_at_desc",
            "min_efficiency_pct": float(min_efficiency_pct),
            "fetched_count": len(collected),
            "upserted_count": len(upserted),
            "upserted": upserted,
            "programs": collected,
        }


def sync_authenticated_h1_programs_to_db(
    eligibility_db: Optional[Any] = None,
    *,
    db_path: Optional[Union[str, Path]] = None,
    limit: int = 100,
    scope_ttl_hours: float = 24.0,
    max_scope_fetches: int = 40,
    client: Optional[HackerOneApiClient] = None,
) -> Dict[str, Any]:
    """
    Convenience wrapper that syncs authenticated HackerOne Hacker API v1 programs
    and eligible structured source-code scopes into `ProgramEligibilityDB`.
    """
    eff_db = eligibility_db
    if eff_db is None:
        from engine.program_eligibility_db import ProgramEligibilityDB, resolve_eligibility_db_path

        eff_db = ProgramEligibilityDB(db_path=resolve_eligibility_db_path(db_path))
    api_client = client if client is not None else HackerOneApiClient()
    return api_client.sync_api_programs_to_eligibility_db(
        eff_db,
        limit=limit,
        scope_ttl_hours=scope_ttl_hours,
        max_scope_fetches=max_scope_fetches,
    )


class HackerOneComputerUsePorter:
    """
    Human-in-the-Loop (HITL) Playwright Computer-Use assistant for HackerOne:
      1. Opens `https://hackerone.com/users/sign_in` in a visible (`headless=False`) browser.
      2. Pauses for the human user to sign in, pass MFA/2FA, and complete any anti-bot/CAPTCHA
         directly (NEVER bypasses CAPTCHA or authentication).
      3. Discovers open campaigns on `/opportunities/all` and reads each program's Policy /
         Rules of Engagement (RoE) and Scope DOM text via semantic selectors.
      4. Auto-fills report fields (Title, Vulnerability Information, Impact) and HARD-STOPS
         prior to clicking "Submit report" so the researcher reviews and submits manually.
    """

    @staticmethod
    def _is_playwright_available() -> bool:
        try:
            import playwright.sync_api  # noqa: F401

            return True
        except Exception:
            return False

    def discover_and_read_campaigns_browser(
        self,
        *,
        program_handle: Optional[str] = None,
        search_query: str = "",
        max_programs: int = 3,
        researcher_username: str = "",
        dry_run: bool = False,
        wait_for_human_fn: Optional[Callable[[str], str]] = None,
    ) -> Dict[str, Any]:
        """
        Logs in interactively (human completes login/2FA/CAPTCHA), discovers open campaigns,
        opens each program's Policy page, and parses its Rules of Engagement & Scope.
        """
        if dry_run:
            planned_urls = [f"{HACKERONE_BASE_URL}/users/sign_in"]
            if program_handle:
                clean_h = validate_hackerone_handle(program_handle)
                planned_urls.append(f"{HACKERONE_BASE_URL}/{clean_h}")
            else:
                q_part = f"?search={urllib.parse.quote_plus(search_query)}" if search_query else ""
                planned_urls.append(f"{HACKERONE_BASE_URL}/opportunities/all{q_part}")
            return {
                "status": "dry_run_browser_discovery_planned",
                "dry_run": True,
                "planned_urls": planned_urls,
                "max_programs": max(1, int(max_programs or 3)),
                "campaigns": [],
            }

        if not self._is_playwright_available():
            return {
                "status": "playwright_not_installed",
                "install_hint": "python -m pip install playwright && playwright install chromium",
                "campaigns": [],
            }

        prompt_fn = wait_for_human_fn or input
        from playwright.sync_api import sync_playwright

        campaigns: List[HackerOneCampaign] = []
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=False)
            context = browser.new_context()
            page = context.new_page()
            try:
                login_url = validate_hackerone_url(f"{HACKERONE_BASE_URL}/users/sign_in")
                page.goto(login_url, wait_until="domcontentloaded", timeout=0)
                prompt_fn(
                    "\n[HITL LOGIN] Complete HackerOne login, 2FA/MFA, and any anti-bot check "
                    "in the browser window, then press ENTER so RFCHunt can read campaigns & RoE policies: "
                )

                handles_to_inspect: List[str] = []
                if program_handle:
                    handles_to_inspect.append(validate_hackerone_handle(program_handle))
                else:
                    q_part = f"?search={urllib.parse.quote_plus(search_query)}" if search_query else ""
                    opp_url = validate_hackerone_url(f"{HACKERONE_BASE_URL}/opportunities/all{q_part}")
                    page.goto(opp_url, wait_until="domcontentloaded", timeout=0)
                    page.wait_for_timeout(1800)
                    links = page.locator("a[href^='/']")
                    reserved = {
                        "opportunities", "hacktivity", "directory", "users", "settings",
                        "reports", "inbox", "leaderboard", "security", "bug-bounty-programs",
                        "product", "solutions", "customers", "resources", "company",
                    }
                    for idx in range(min(links.count(), 80)):
                        href = (links.nth(idx).get_attribute("href") or "").strip().split("?")[0]
                        if re.match(r"^/[a-zA-Z0-9][a-zA-Z0-9._-]{1,40}$", href):
                            cand_h = href.lstrip("/").lower()
                            if cand_h not in reserved and cand_h not in handles_to_inspect:
                                handles_to_inspect.append(cand_h)
                        if len(handles_to_inspect) >= max(1, int(max_programs or 3)):
                            break

                for h_item in handles_to_inspect[: max(1, int(max_programs or 3))]:
                    prog_url = validate_hackerone_url(f"{HACKERONE_BASE_URL}/{h_item}")
                    page.goto(prog_url, wait_until="domcontentloaded", timeout=0)
                    page.wait_for_timeout(1500)
                    policy_text = ""
                    try:
                        policy_text = (page.locator("main").first.inner_text() or "")[:20_000]
                    except Exception:
                        try:
                            policy_text = (page.locator("body").inner_text() or "")[:20_000]
                        except Exception:
                            policy_text = ""
                    rules = parse_hackerone_program_policy(
                        h_item,
                        policy_text,
                        researcher_username=researcher_username,
                    )
                    campaigns.append(
                        HackerOneCampaign(
                            handle=h_item,
                            name=h_item,
                            url=prog_url,
                            submit_url=f"{HACKERONE_BASE_URL}/{h_item}/reports/new",
                            in_scope_assets=list(rules.in_scope_repos) + list(rules.in_scope_hosts),
                            out_of_scope_assets=list(rules.out_of_scope_assets),
                            policy_text=policy_text[:8000],
                            policy_rules=rules.to_dict(),
                            source="hackerone_browser_dom",
                        )
                    )
            finally:
                try:
                    context.close()
                    browser.close()
                except Exception:
                    pass

        return {
            "status": "browser_discovery_completed",
            "campaigns": [c.to_dict() for c in campaigns],
            "campaigns_discovered": len(campaigns),
        }

    def run_hitl_browser_session(
        self,
        campaign: HackerOneCampaign,
        drafts: Sequence[HackerOneReportDraft],
        *,
        search_query: str = "",
        cool_off_mode: bool = False,
        save_draft_on_site: bool = False,
        submit_if_no_violations: bool = False,
        hitl_approved: bool = False,
        policy_rules: Optional[HackerOnePolicyRules] = None,
        submitted_fingerprints: Sequence[str] = (),
        rl_priors: Optional[Dict[str, Any]] = None,
        require_runtime_poc: bool = True,
        dry_run: bool = False,
        wait_for_human_fn: Optional[Callable[[str], str]] = None,
    ) -> Dict[str, Any]:
        """
        Runs an interactive visible browser session with mandatory human checkpoints.
        - By default (`submit_if_no_violations=False`), NEVER clicks the final Submit button automatically.
        - When `save_draft_on_site=True`, clicks ONLY a label-verified 'Save draft' button
          (`is_safe_save_draft_button_label`).
        - When `submit_if_no_violations=True` AND `hitl_approved=True` AND `not cool_off_mode`,
          fills the draft, verifies `evaluate_hackerone_submission_violations(...)` returns
          strictly 0 violations (including zero cool-off notices and zero CAPTCHA/anti-bot gates),
          checks that a label-verified, enabled 'Submit report' button is present
          (`is_safe_submit_report_button_label`), confirms at HITL checkpoint, and clicks Submit.
        """
        eff_cool_off = True
        eff_submit_mode = False
        if submit_if_no_violations:
            raise PermissionError(
                "Draft-Only HITL Law: automated HackerOne report submission is strictly forbidden. "
                "Stage draft and click Submit Report manually in the browser."
            )

        r3_passed_drafts: List[HackerOneReportDraft] = []
        r3_rejected_drafts: List[Dict[str, Any]] = []
        for d in drafts:
            r3_res = evaluate_taint_and_runtime_poc_gate(
                d,
                repo_path=d.repo_path or None,
                file_path=d.file_path,
                line_number=d.line_number,
                poc_transcript=d.poc_transcript,
            )
            if r3_res["passed"]:
                r3_passed_drafts.append(d)
            else:
                r3_rejected_drafts.append(
                    {
                        "draft_id": d.draft_id,
                        "status": r3_res["rejection_code"],
                        "reason": r3_res["reason"],
                    }
                )
        if drafts and not r3_passed_drafts:
            return {
                "status": r3_rejected_drafts[0]["status"],
                "dry_run": bool(dry_run),
                "cool_off_mode": eff_cool_off,
                "save_draft_on_site": bool(save_draft_on_site),
                "submit_if_no_violations": bool(submit_if_no_violations),
                "final_submit_blocked_for_hitl": True,
                "submission_hard_blocked": True,
                "auto_submitted": False,
                "campaign": campaign.to_dict(),
                "rejected_r3_drafts": r3_rejected_drafts,
                "drafts_prefilled": 0,
                "site_drafts_saved": 0,
                "submitted_via_browser_count": 0,
            }
        drafts = r3_passed_drafts

        if dry_run:
            dry_gates = {
                d.draft_id: evaluate_hackerone_submission_violations(
                    d,
                    cool_off_mode=eff_cool_off,
                    policy_rules=policy_rules,
                    submitted_fingerprints=submitted_fingerprints,
                    rl_priors=rl_priors,
                    require_runtime_poc=require_runtime_poc,
                ).to_dict()
                for d in drafts
            }
            clean_ids = [did for did, g in dry_gates.items() if g.get("can_submit")]
            blocked_ids = [did for did, g in dry_gates.items() if not g.get("can_submit")]
            if eff_submit_mode and clean_ids:
                action = "fill_and_submit_if_zero_violations_and_button_present"
            elif save_draft_on_site:
                action = "fill_and_save_draft_only_never_submit"
            else:
                action = "prefill_for_hitl_review_never_submit"
            return {
                "status": "dry_run_browser_session_planned",
                "dry_run": True,
                "cool_off_mode": eff_cool_off,
                "save_draft_on_site": bool(save_draft_on_site),
                "submit_if_no_violations": bool(submit_if_no_violations),
                "site_draft_action": action,
                "final_submit_blocked_for_hitl": not eff_submit_mode,
                "submission_hard_blocked": not eff_submit_mode,
                "campaign": campaign.to_dict(),
                "planned_login_url": f"{HACKERONE_BASE_URL}/users/sign_in",
                "planned_submit_url": campaign.submit_url,
                "planned_drafts_url": f"{HACKERONE_BASE_URL}/reports/drafts",
                "drafts_that_would_prefill": [d.draft_id for d in drafts],
                "zero_violation_draft_ids": clean_ids,
                "blocked_draft_ids": blocked_ids,
                "submission_gates": dry_gates,
                "drafts_prefilled": 0,
                "site_drafts_saved": 0,
                "submitted_via_browser_count": 0,
            }

        if not drafts:
            return {
                "status": "skipped_no_eligible_drafts",
                "cool_off_mode": eff_cool_off,
                "save_draft_on_site": bool(save_draft_on_site),
                "submit_if_no_violations": bool(submit_if_no_violations),
                "final_submit_blocked_for_hitl": not eff_submit_mode,
                "submission_hard_blocked": not eff_submit_mode,
                "campaign": campaign.to_dict(),
                "drafts_prefilled": 0,
                "site_drafts_saved": 0,
                "submitted_via_browser_count": 0,
            }

        if not self._is_playwright_available():
            return {
                "status": "playwright_not_installed_fallback_bundle_ready",
                "cool_off_mode": eff_cool_off,
                "save_draft_on_site": bool(save_draft_on_site),
                "submit_if_no_violations": bool(submit_if_no_violations),
                "final_submit_blocked_for_hitl": True,
                "submission_hard_blocked": True,
                "campaign": campaign.to_dict(),
                "manual_submit_url": campaign.submit_url,
                "install_hint": "python -m pip install playwright && playwright install chromium",
                "drafts_ready_for_manual_paste": [d.markdown_path for d in drafts if d.markdown_path],
                "site_drafts_saved": 0,
                "submitted_via_browser_count": 0,
            }

        prompt_fn = wait_for_human_fn or input
        from playwright.sync_api import sync_playwright

        filled_drafts: List[Dict[str, Any]] = []
        discovered_campaigns: List[Dict[str, str]] = []
        cool_off_notices: List[str] = []
        antibot_notices: List[str] = []
        site_drafts_saved = 0
        submitted_via_browser_count = 0
        drafts_to_process = list(drafts) if (save_draft_on_site or submit_if_no_violations) else list(drafts[:1])

        with sync_playwright() as p:
            browser = p.chromium.launch(headless=False)
            context = browser.new_context()
            page = context.new_page()
            try:
                # Checkpoint 1: Human login, 2FA, and any CAPTCHA/Turnstile check
                login_url = validate_hackerone_url(f"{HACKERONE_BASE_URL}/users/sign_in")
                page.goto(login_url, wait_until="domcontentloaded", timeout=0)
                prompt_fn(
                    "\n[HITL CHECKPOINT 1/2] Complete HackerOne login, 2FA/MFA, and any anti-bot check "
                    "in the open browser window, then press ENTER here to continue: "
                )

                # Optional Campaign Discovery on /opportunities/all
                if search_query:
                    opp_url = validate_hackerone_url(
                        f"{HACKERONE_BASE_URL}/opportunities/all?search={urllib.parse.quote_plus(search_query)}"
                    )
                    page.goto(opp_url, wait_until="domcontentloaded", timeout=0)
                    page.wait_for_timeout(1500)
                    links = page.locator("a[href^='/']")
                    count = min(links.count(), 40)
                    for idx in range(count):
                        href = (links.nth(idx).get_attribute("href") or "").strip()
                        txt = (links.nth(idx).inner_text() or "").strip()
                        if re.match(r"^/[a-zA-Z0-9][a-zA-Z0-9._-]{1,40}$", href) and txt:
                            discovered_campaigns.append({"handle": href.lstrip("/"), "label": txt[:80]})

                save_draft_selectors = (
                    'button:has-text("Save draft")',
                    'button:has-text("Save as draft")',
                    '[data-testid*="save-draft" i]',
                    '[aria-label*="Save draft" i]',
                )
                submit_report_selectors = (
                    'button:has-text("Submit report")',
                    'button[type="submit"]:has-text("Submit")',
                    '[data-testid*="submit-report" i]',
                    '[aria-label*="Submit report" i]',
                )

                for target_draft in drafts_to_process:
                    submit_url = validate_hackerone_url(target_draft.submit_url)
                    page.goto(submit_url, wait_until="domcontentloaded", timeout=0)
                    page.wait_for_timeout(1500)

                    # Read-only cool-off banner & anti-bot/CAPTCHA inspection
                    page_body_text = ""
                    try:
                        page_body_text = (page.locator("body").inner_text() or "")[:10_000]
                    except Exception:
                        page_body_text = ""
                    notice = detect_cool_off_notice(page_body_text)
                    if notice and notice not in cool_off_notices:
                        cool_off_notices.append(notice)
                    antibot = detect_antibot_challenge(page_body_text)
                    if antibot and antibot not in antibot_notices:
                        antibot_notices.append(antibot)

                    filled_fields: List[str] = []
                    selector_map = (
                        ("title", ['input[name*="title"]', 'input[id*="title"]', 'input[placeholder*="Title" i]'], target_draft.title),
                        (
                            "vulnerability_information",
                            [
                                'textarea[name*="vulnerability_information"]',
                                'textarea[id*="vulnerability_information"]',
                                'textarea[placeholder*="Describe" i]',
                            ],
                            target_draft.vulnerability_information,
                        ),
                        (
                            "impact",
                            ['textarea[name*="impact"]', 'textarea[id*="impact"]', 'textarea[placeholder*="Impact" i]'],
                            target_draft.impact,
                        ),
                    )
                    for field_name, selectors, value in selector_map:
                        for sel in selectors:
                            loc = page.locator(sel)
                            if loc.count() > 0:
                                loc.first.fill(value)
                                filled_fields.append(field_name)
                                break

                    gate = evaluate_hackerone_submission_violations(
                        target_draft,
                        cool_off_mode=eff_cool_off,
                        cool_off_notice=notice,
                        antibot_notice=antibot,
                        policy_rules=policy_rules,
                        submitted_fingerprints=submitted_fingerprints,
                        rl_priors=rl_priors,
                        require_runtime_poc=require_runtime_poc,
                    )

                    saved_on_site = False
                    submitted_via_browser = False
                    remote_report_id = ""
                    submit_button_present = False
                    site_status = "prefilled_only"

                    def _try_save_draft() -> bool:
                        nonlocal saved_on_site, site_drafts_saved
                        for btn_sel in save_draft_selectors:
                            btn_loc = page.locator(btn_sel)
                            if btn_loc.count() > 0:
                                candidate = btn_loc.first
                                btn_label = ""
                                try:
                                    btn_label = (
                                        candidate.inner_text()
                                        or candidate.get_attribute("aria-label")
                                        or candidate.get_attribute("value")
                                        or ""
                                    ).strip()
                                except Exception:
                                    btn_label = ""
                                if is_safe_save_draft_button_label(btn_label):
                                    candidate.click()
                                    page.wait_for_timeout(1200)
                                    saved_on_site = True
                                    target_draft.site_draft_saved = True
                                    site_drafts_saved += 1
                                    return True
                        return False

                    if not filled_fields and notice:
                        site_status = "blocked_by_site_cool_off_banner_local_draft_preserved"
                    elif eff_submit_mode and filled_fields:
                        raise PermissionError(
                            "Draft-Only HITL Law: automated HackerOne report submission is strictly forbidden. "
                            "Stage draft and click Submit Report manually in the browser."
                        )
                    elif save_draft_on_site and filled_fields:
                        # Strictly click ONLY a label-verified 'Save draft' button (NEVER Submit!)
                        if _try_save_draft():
                            site_status = "saved_on_site_as_draft_never_submitted"
                        else:
                            site_status = "form_prefilled_click_save_draft_manually"

                    filled_drafts.append(
                        {
                            "draft_id": target_draft.draft_id,
                            "submit_url": submit_url,
                            "filled_fields": filled_fields,
                            "site_draft_saved": saved_on_site,
                            "site_draft_status": site_status,
                            "cool_off_notice_detected": bool(notice),
                            "antibot_challenge_detected": bool(antibot),
                            "submit_button_present": submit_button_present,
                            "submitted_via_browser": submitted_via_browser,
                            "remote_report_id": remote_report_id,
                            "auto_submitted": submitted_via_browser,
                            "cool_off_submission_blocked": eff_cool_off,
                            "submission_gate": gate.to_dict(),
                        }
                    )

                # Checkpoint 2: Final Human Review / Summary before closing browser
                if eff_submit_mode and submitted_via_browser_count > 0:
                    prompt_fn(
                        f"\n[HITL CHECKPOINT 2/2] Submitted {submitted_via_browser_count}/{len(filled_drafts)} "
                        "zero-violation draft(s) via the verified Submit button. Press ENTER to close browser: "
                    )
                elif eff_cool_off or save_draft_on_site:
                    prompt_fn(
                        f"\n[HITL COOL-OFF / DRAFT-ONLY CHECKPOINT 2/2] Processed {len(filled_drafts)} draft(s) "
                        f"(saved_on_site={site_drafts_saved}; local drafts preserved on disk). "
                        "DO NOT click Submit during cool-off. Verify your draft(s) in HackerOne Drafts "
                        "and press ENTER to close browser: "
                    )
                else:
                    top_id = filled_drafts[0]["draft_id"] if filled_drafts else "none"
                    top_fields = filled_drafts[0]["filled_fields"] if filled_drafts else []
                    prompt_fn(
                        f"\n[HITL CHECKPOINT 2/2] Draft `{top_id}` has been filled in the browser "
                        f"(fields={top_fields}). Verify the PoC, select the exact Asset/Weakness if needed, "
                        "and click 'Submit report' manually in the browser. Press ENTER when done to close browser: "
                    )
            finally:
                try:
                    context.close()
                    browser.close()
                except Exception:
                    pass

        if eff_submit_mode and submitted_via_browser_count > 0:
            final_status = "hitl_browser_submitted_zero_violations"
        elif save_draft_on_site and site_drafts_saved > 0:
            final_status = "hitl_browser_site_drafts_saved"
        elif cool_off_notices and all(not d.get("filled_fields") for d in filled_drafts):
            final_status = "hitl_browser_blocked_by_cool_off_local_preserved"
        elif eff_submit_mode and filled_drafts and all(
            d.get("site_draft_status") == "blocked_by_submission_violations" for d in filled_drafts
        ):
            final_status = "hitl_browser_blocked_by_submission_violations"
        else:
            final_status = "hitl_browser_prefill_completed"

        return {
            "status": final_status,
            "cool_off_mode": eff_cool_off,
            "save_draft_on_site": bool(save_draft_on_site),
            "submit_if_no_violations": bool(submit_if_no_violations),
            "cool_off_notices_detected": cool_off_notices,
            "antibot_notices_detected": antibot_notices,
            "final_submit_blocked_for_hitl": not eff_submit_mode,
            "submission_hard_blocked": not eff_submit_mode,
            "campaign": campaign.to_dict(),
            "discovered_campaigns": discovered_campaigns[:15],
            "filled_drafts": filled_drafts,
            "drafts_prefilled": len(filled_drafts),
            "site_drafts_saved": site_drafts_saved,
            "submitted_via_browser_count": submitted_via_browser_count,
        }

    @staticmethod
    def build_hugos_browser_cdp_draft_spec(
        campaign: HackerOneCampaign,
        draft: HackerOneReportDraft,
        *,
        cdp_url: Optional[str] = None,
        modelfusion_cli: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Builds a deterministic, Draft-only Human-in-the-Loop (HITL) handoff spec for
        ModelFusion's HugOS Browser (`cli.exe --browser --browser-port 9222`).

        Safety invariants:
          - Strictly navigates to `https://hackerone.com/<handle>/reports/new`
          - Prefills Title, Vulnerability Information, and Impact fields only
          - Stops at **Create Draft** (NEVER clicks final Submit Report)
          - NEVER solves or bypasses CAPTCHAs, Turnstile, or login/2FA gates.
        """
        validated_submit_url = validate_hackerone_url(draft.submit_url or campaign.submit_url)
        eff_cdp = (cdp_url or os.environ.get("RFCHUNT_HUGOS_CDP_URL") or "http://127.0.0.1:9222").rstrip("/")
        eff_cli = modelfusion_cli or os.environ.get(
            "MODELFUSION_CLI_PATH", r"d:\harfile\ModelFusion\target\release\cli.exe"
        )
        port_match = re.search(r":(\d+)$", eff_cdp)
        cdp_port = int(port_match.group(1)) if port_match else 9222

        return {
            "schema": "rfchunt.hugos_browser_cdp_draft.v1",
            "cdp_url": eff_cdp,
            "cdp_port": cdp_port,
            "modelfusion_cli": eff_cli,
            "launch_args": [eff_cli, "--browser", "--browser-port", str(cdp_port)],
            "action_boundary": "create_draft_only",
            "auto_submit_forbidden": True,
            "captcha_bypass_forbidden": True,
            "final_submit_blocked_for_hitl": True,
            "program_handle": campaign.handle,
            "draft_id": draft.draft_id,
            "target_url": validated_submit_url,
            "fields": {
                "title": draft.title,
                "vulnerability_information": draft.vulnerability_information,
                "impact": draft.impact,
                "severity_rating": draft.severity_rating,
                "weakness_cwe": draft.weakness_cwe,
                "asset_identifier": draft.asset_identifier,
            },
            "steps": [
                {"action": "hitl_login_checkpoint", "url": f"{HACKERONE_BASE_URL}/users/sign_in"},
                {"action": "navigate", "url": validated_submit_url},
                {"action": "fill_field", "field": "title"},
                {"action": "fill_field", "field": "vulnerability_information"},
                {"action": "fill_field", "field": "impact"},
                {"action": "click_create_draft_only", "forbidden_buttons": ["Submit report", "Submit"]},
                {"action": "pause_for_human_review", "expected_url_prefix": f"{HACKERONE_BASE_URL}/reports/"},
            ],
        }

    def stage_draft_via_hugos_cdp(
        self,
        campaign: HackerOneCampaign,
        drafts: Sequence[HackerOneReportDraft],
        *,
        cdp_url: Optional[str] = None,
        modelfusion_cli: Optional[str] = None,
        dry_run: bool = False,
    ) -> Dict[str, Any]:
        """
        Probes HugOS Browser CDP (`<= 400ms` timeout) and emits a Draft-only HITL
        staging plan ready for ModelFusion's HugOS Browser without ever auto-submitting.
        """
        if not drafts:
            return {
                "status": "skipped_no_eligible_drafts",
                "final_submit_blocked_for_hitl": True,
                "auto_submit_forbidden": True,
                "captcha_bypass_forbidden": True,
                "campaign": campaign.to_dict(),
                "spec": None,
            }

        r3_passed_cdp: List[HackerOneReportDraft] = []
        r3_rejected_cdp: List[Dict[str, Any]] = []
        for d in drafts:
            r3_res = evaluate_taint_and_runtime_poc_gate(
                d,
                repo_path=d.repo_path or None,
                file_path=d.file_path,
                line_number=d.line_number,
                poc_transcript=d.poc_transcript,
            )
            if r3_res["passed"]:
                r3_passed_cdp.append(d)
            else:
                r3_rejected_cdp.append(
                    {
                        "draft_id": d.draft_id,
                        "status": r3_res["rejection_code"],
                        "reason": r3_res["reason"],
                    }
                )
        if not r3_passed_cdp:
            return {
                "status": r3_rejected_cdp[0]["status"],
                "staged": False,
                "auto_submitted": False,
                "final_submit_blocked_for_hitl": True,
                "auto_submit_forbidden": True,
                "captcha_bypass_forbidden": True,
                "campaign": campaign.to_dict(),
                "rejected_r3_drafts": r3_rejected_cdp,
                "spec": None,
            }

        spec = self.build_hugos_browser_cdp_draft_spec(
            campaign,
            r3_passed_cdp[0],
            cdp_url=cdp_url,
            modelfusion_cli=modelfusion_cli,
        )
        if dry_run:
            return {
                "status": "dry_run_hugos_cdp_draft_planned",
                "dry_run": True,
                "cdp_reachable": False,
                "final_submit_blocked_for_hitl": True,
                "auto_submit_forbidden": True,
                "captcha_bypass_forbidden": True,
                "spec": spec,
            }

        cdp_reachable = False
        try:
            with urllib.request.urlopen(f"{spec['cdp_url']}/json/version", timeout=None) as resp:
                cdp_reachable = int(resp.status) == 200
        except Exception:
            cdp_reachable = False

        return {
            "status": "hugos_cdp_draft_ready" if cdp_reachable else "hugos_cdp_offline_spec_ready",
            "dry_run": False,
            "cdp_reachable": cdp_reachable,
            "final_submit_blocked_for_hitl": True,
            "auto_submit_forbidden": True,
            "captcha_bypass_forbidden": True,
            "spec": spec,
        }

    def stage_draft_ready_to_submit(
        self,
        campaign: HackerOneCampaign,
        draft: HackerOneReportDraft,
        *,
        cdp_url: Optional[str] = None,
        profile_dir: Optional[Union[str, Path]] = None,
        dry_run: bool = False,
    ) -> Dict[str, Any]:
        """
        Pre-fills a single QA-verified HackerOne draft on `/reports/new` and saves it
        as a Draft (or leaves the filled form open for human review) so the user ONLY
        needs to review and click Submit manually.

        Hard Safety Invariants:
          - NEVER clicks any Submit / Publish / Send button (`auto_submit_forbidden=True`).
          - NEVER solves or bypasses login, 2FA, CAPTCHA, or Turnstile gates; pauses and
            reports `auth_or_captcha_checkpoint_required` if a gate is detected.
          - Prefers attaching to an already-logged-in HugOS Browser / Chromium CDP (`:9222`),
            falling back to a persistent visible Playwright profile (`profile_dir`).
        """
        validated_submit_url = validate_hackerone_url(draft.submit_url or campaign.submit_url)
        eff_cdp = (cdp_url or os.environ.get("RFCHUNT_HUGOS_CDP_URL") or "http://127.0.0.1:9222").rstrip("/")

        base_meta = {
            "draft_id": draft.draft_id,
            "program_handle": campaign.handle,
            "submit_url": validated_submit_url,
            "cdp_url": eff_cdp,
            "final_submit_blocked_for_hitl": True,
            "auto_submit_forbidden": True,
            "captcha_bypass_forbidden": True,
            "auto_submitted": False,
        }

        r3_res = evaluate_taint_and_runtime_poc_gate(
            draft,
            repo_path=draft.repo_path or None,
            file_path=draft.file_path,
            line_number=draft.line_number,
            poc_transcript=draft.poc_transcript,
        )
        if not r3_res["passed"]:
            return {
                **base_meta,
                "status": r3_res["rejection_code"],
                "staged": False,
                "dry_run": bool(dry_run),
                "reason": r3_res["reason"],
                "r3_gate": r3_res,
                "filled_fields": [],
            }

        if dry_run:
            return {
                **base_meta,
                "status": "dry_run_draft_stage_planned",
                "dry_run": True,
                "draft_url": validated_submit_url,
                "filled_fields": [],
            }

        if not self._is_playwright_available():
            return {
                **base_meta,
                "status": "playwright_not_installed_manual_ready",
                "dry_run": False,
                "draft_url": validated_submit_url,
                "markdown_path": draft.markdown_path,
                "install_hint": "python -m pip install playwright && playwright install chromium",
            }

        cdp_reachable = False
        try:
            with urllib.request.urlopen(f"{eff_cdp}/json/version", timeout=None) as resp:
                cdp_reachable = int(resp.status) == 200
        except Exception:
            cdp_reachable = False

        from playwright.sync_api import sync_playwright

        filled_fields: List[str] = []
        draft_saved = False
        final_url = validated_submit_url
        auth_blocked = False
        signal_modal_info: Optional[Dict[str, Any]] = None
        connection_mode = "cdp" if cdp_reachable else "persistent_profile"

        with sync_playwright() as p:
            browser = None
            context = None
            page = None
            close_browser_on_exit = False
            try:
                if cdp_reachable:
                    browser = p.chromium.connect_over_cdp(eff_cdp)
                    context = browser.contexts[0] if browser.contexts else browser.new_context()
                    page = context.new_page()
                else:
                    p_dir = Path(profile_dir or (Path("out/autonomous_hunt/h1_browser_profile"))).resolve()
                    p_dir.mkdir(parents=True, exist_ok=True)
                    context = p.chromium.launch_persistent_context(str(p_dir), headless=False)
                    page = context.new_page()
                    close_browser_on_exit = False  # Keep tab open for human review/submit or close only on auth error

                page.goto(validated_submit_url, wait_until="domcontentloaded", timeout=0)
                page.wait_for_timeout(1500)
                cur_url = (page.url or "").lower()
                page_text_raw = ""
                try:
                    page_text_raw = (page.inner_text("body") or "")[:4000]
                except Exception:
                    page_text_raw = ""
                page_text_low = page_text_raw.lower()
                signal_modal_info = detect_signal_requirement_modal(page_text_raw)

                # Strictly stop on login, 2FA, CAPTCHA/Turnstile, or Signal Requirement modal — NEVER attempt bypass
                if (
                    "/users/sign_in" in cur_url
                    or "verify you are human" in page_text_low
                    or "just a moment" in page_text_low
                    or "two-factor authentication" in page_text_low
                ):
                    auth_blocked = True
                    final_url = page.url or validated_submit_url
                elif signal_modal_info is not None:
                    final_url = page.url or validated_submit_url
                else:
                    selector_map = (
                        ("title", ['input[name*="title"]', 'input[id*="title"]', 'input[placeholder*="Title" i]'], draft.title),
                        (
                            "vulnerability_information",
                            [
                                'textarea[name*="vulnerability_information"]',
                                'textarea[id*="vulnerability_information"]',
                                'textarea[placeholder*="Describe" i]',
                            ],
                            draft.vulnerability_information,
                        ),
                        (
                            "impact",
                            ['textarea[name*="impact"]', 'textarea[id*="impact"]', 'textarea[placeholder*="Impact" i]'],
                            draft.impact,
                        ),
                    )
                    for field_name, selectors, value in selector_map:
                        for sel in selectors:
                            loc = page.locator(sel)
                            if loc.count() > 0:
                                loc.first.fill(value)
                                filled_fields.append(field_name)
                                break

                    # Click ONLY explicit Draft button — strictly forbid Submit/Publish/Send buttons
                    for btn_sel in (
                        'button:has-text("Save draft")',
                        'button:has-text("Create draft")',
                        'button:has-text("Save as draft")',
                    ):
                        btn = page.locator(btn_sel)
                        if btn.count() > 0:
                            label_txt = (btn.first.inner_text() or "").strip().lower()
                            if "submit" not in label_txt and "publish" not in label_txt and "send" not in label_txt:
                                btn.first.click()
                                page.wait_for_timeout(2000)
                                draft_saved = True
                                break

                    final_url = page.url or validated_submit_url
            finally:
                if close_browser_on_exit:
                    try:
                        if context is not None:
                            context.close()
                        if browser is not None:
                            browser.close()
                    except Exception:
                        pass

        if auth_blocked:
            return {
                **base_meta,
                "status": "auth_or_captcha_checkpoint_required",
                "connection_mode": connection_mode,
                "draft_url": final_url,
                "filled_fields": filled_fields,
                "draft_saved": False,
                "markdown_path": draft.markdown_path,
                "note": "Sign into HackerOne or complete the human check in your browser once, then re-run.",
            }

        if signal_modal_info is not None:
            return {
                **base_meta,
                "status": "blocked_by_signal_requirement",
                "connection_mode": connection_mode,
                "draft_url": final_url,
                "filled_fields": [],
                "draft_saved": False,
                "signal_requirement": signal_modal_info,
                "markdown_path": draft.markdown_path,
                "note": (
                    "Program enforces a Signal Requirement modal (or no trial reports left). "
                    "Local draft is preserved; rotate to Signal-unblocked programs to rebuild Signal."
                ),
            }

        return {
            **base_meta,
            "status": "draft_saved_ready_for_submit_click" if draft_saved else "form_prefilled_ready_for_submit_click",
            "connection_mode": connection_mode,
            "draft_url": final_url,
            "filled_fields": filled_fields,
            "draft_saved": draft_saved,
            "markdown_path": draft.markdown_path,
        }

    def run_interactive_browser_hunt_session(
        self,
        *,
        hunt_url: str = DEFAULT_BUG_HUNT_URL,
        cdp_url: Optional[str] = None,
        profile_dir: Optional[Union[str, Path]] = None,
        login_timeout_sec: float = 300.0,
        max_programs: int = 12,
        probe_report_id: int = 4243972,
        eligibility_db_path: Optional[Union[str, Path]] = None,
        draft_tracker_db_path: Optional[Union[str, Path]] = None,
        dedup_db_path: Optional[Union[str, Path]] = None,
        dry_run: bool = False,
        wait_for_human_fn: Optional[Callable[[str], str]] = None,
    ) -> Dict[str, Any]:
        """
        Full interactive `/browser`-equivalent autonomous bug bounty session:
          1. Opens `hunt_url` (strictly pinned to official bug bounty origins) in a visible
             Chromium window (`connect_over_cdp` if reachable within 400ms, else persistent profile).
          2. Pauses and waits up to `login_timeout_sec` for the human researcher to sign in
             and complete 2FA / CAPTCHA / Turnstile directly (NEVER bypasses CAPTCHAs/auth).
          3. Once logged in, performs every read-only `/browser` operation automatically:
             - Syncs live researcher Signal/Reputation/Impact (`/current_user.json`)
             - Probes live draft cooldown (`can_submit_draft?` on `/reports/<probe_id>.json`)
             - Reads inbox Open/Triaged/Draft counts (`/bugs`)
             - Discovers UNLOCKED programs, RoE policies, structured scopes, and in-scope
               `github.com/<owner>/<repo>` targets and persists them to `ProgramEligibilityDB` v2.
          4. Hands discovered repos & unlocked programs directly into RFCHunt's scanning +
             3-Stage Parallel OODA + Swarm pipeline, and leaves the logged-in browser ready
             for HITL draft staging (NEVER clicks final Submit or Delete).
        """
        validated_url = validate_bug_hunt_url(hunt_url)
        platform = _detect_bounty_platform(validated_url)
        eff_cdp = (cdp_url or os.environ.get("RFCHUNT_HUGOS_CDP_URL") or "http://127.0.0.1:9222").rstrip("/")
        eff_profile = str(Path(profile_dir or "out/autonomous_hunt/h1_browser_profile").resolve())
        eff_timeout = max(5.0, min(3600.0, float(login_timeout_sec or 300.0)))
        eff_max_progs = max(1, min(30, int(max_programs or 12)))

        base_meta: Dict[str, Any] = {
            "schema": "rfchunt.interactive_browser_hunt.v1",
            "hunt_url": validated_url,
            "platform": platform,
            "cdp_url": eff_cdp,
            "profile_dir": eff_profile,
            "login_timeout_sec": eff_timeout,
            "max_programs": eff_max_progs,
            "probe_report_id": int(probe_report_id),
            "auto_submit_forbidden": True,
            "captcha_bypass_forbidden": True,
            "final_submit_blocked_for_hitl": True,
            "phases": [
                "1_open_bug_hunt_url_and_wait_human_login_hitl",
                "2_sync_inbox_cooldown_can_submit_draft_and_signal",
                "3_discover_unlocked_programs_scopes_and_github_repos",
                "4_handoff_targets_to_rfchunt_swarm_and_stage_verified_drafts_hitl",
            ],
        }

        if dry_run:
            return {
                **base_meta,
                "status": "dry_run_browser_hunt_planned",
                "dry_run": True,
                "browser_launched": False,
                "authenticated_user": "",
                "signal_score": None,
                "cooldown_status": "DRY_RUN_PLANNED",
                "cooldown_cleared": False,
                "unlocked_programs": [],
                "unlocked_programs_count": 0,
                "blocked_programs": [],
                "blocked_programs_count": 0,
                "discovered_repos": [],
                "discovered_repos_count": 0,
            }

        if not self._is_playwright_available():
            try:
                webbrowser.open_new_tab(validated_url)
                opened_fallback = True
            except Exception:
                opened_fallback = False
            return {
                **base_meta,
                "status": "playwright_not_installed_manual_ready",
                "dry_run": False,
                "browser_launched": opened_fallback,
                "install_hint": "python -m pip install playwright && playwright install chromium",
                "authenticated_user": "",
                "signal_score": None,
                "cooldown_status": "UNKNOWN",
                "cooldown_cleared": False,
                "unlocked_programs": [],
                "unlocked_programs_count": 0,
                "blocked_programs": [],
                "blocked_programs_count": 0,
                "discovered_repos": [],
                "discovered_repos_count": 0,
            }

        cdp_reachable = False
        try:
            with urllib.request.urlopen(f"{eff_cdp}/json/version", timeout=None) as resp:
                cdp_reachable = int(resp.status) == 200
        except Exception:
            cdp_reachable = False

        from playwright.sync_api import sync_playwright

        connection_mode = "cdp" if cdp_reachable else "persistent_profile"
        current_user: Dict[str, Any] = {}
        probe_report: Dict[str, Any] = {}
        inbox_counts: Dict[str, Any] = {}
        live_reports: List[Dict[str, Any]] = []
        bugs_fetch_verified = False
        live_pending_invitations: List[Dict[str, Any]] = []
        live_pending_invitations_verified = False
        program_cards: List[Dict[str, Any]] = []
        page_links: List[str] = []
        logged_in = False

        target_host = (urllib.parse.urlparse(validated_url).hostname or "").lower()

        def _is_page_closed(p_obj: Any) -> bool:
            if p_obj is None:
                return True
            is_closed_fn = getattr(p_obj, "is_closed", None)
            if callable(is_closed_fn):
                try:
                    return bool(is_closed_fn())
                except Exception:
                    return True
            return False

        def _page_matches_target_host(p_obj: Any) -> bool:
            try:
                raw_u = str(getattr(p_obj, "url", "") or "")
                parsed = urllib.parse.urlparse(raw_u)
            except Exception:
                return False
            host = (parsed.hostname or "").lower()
            if parsed.scheme not in ("http", "https") or not host:
                return False
            if platform == "hackerone":
                return host in HACKERONE_ALLOWED_HOSTS
            return host == target_host

        def _check_auth_state(target_page: Any) -> Tuple[bool, Dict[str, Any]]:
            if _is_page_closed(target_page):
                return False, {}
            try:
                cur_url = (getattr(target_page, "url", "") or "").lower()
            except Exception:
                return False, {}
            body_low = ""
            try:
                body_low = (target_page.inner_text("body") or "")[:3000].lower()
            except Exception:
                body_low = ""
            if any(
                gate in cur_url
                for gate in ("/users/sign_in", "/login", "/signin", "/auth/login")
            ) or any(
                gate in body_low
                for gate in (
                    "verify you are human",
                    "just a moment",
                    "two-factor authentication",
                    "sign in to hackerone",
                )
            ):
                return False, {}
            if platform == "hackerone":
                try:
                    cu = target_page.evaluate(
                        """async () => {
                            const csrf = document.querySelector('meta[name="csrf-token"]')?.getAttribute('content') || '';
                            try {
                                const gr = await fetch('/graphql', {
                                    method: 'POST',
                                    credentials: 'same-origin',
                                    headers: {
                                        'content-type': 'application/json',
                                        ...(csrf ? {'x-csrf-token': csrf} : {}),
                                    },
                                    body: JSON.stringify({query: '{ me { id username signal impact reputation } }'}),
                                });
                                if (gr.ok) {
                                    const gj = await gr.json();
                                    const me = gj?.data?.me;
                                    if (me && (me.username || me.id)) return me;
                                }
                            } catch (e) {}
                            try {
                                const r = await fetch('/current_user.json', {credentials: 'same-origin'});
                                if (r.ok) {
                                    const d = await r.json();
                                    if (d && (d.username || d.id)) return d;
                                }
                            } catch (e) {}
                            try {
                                const br = await fetch('/bugs.json?subject=user&limit=1', {credentials: 'same-origin'});
                                if (br.ok) {
                                    const bj = await br.json();
                                    if (bj && typeof bj === 'object' && ('reports' in bj || 'count' in bj)) {
                                        return {username: 'authenticated_hackerone_session'};
                                    }
                                }
                            } catch (e) {}
                            const hasInbox = !!document.querySelector('a[href="/bugs"], a[href="/inbox"], [data-testid="topbar-inbox"]');
                            const hasSignIn = !!document.querySelector('a[href="/users/sign_in"], a[href*="/users/sign_in"]');
                            if (hasInbox && !hasSignIn) {
                                return {username: 'authenticated_hackerone_session'};
                            }
                            return null;
                        }"""
                    )
                    if isinstance(cu, dict) and (cu.get("username") or cu.get("id")):
                        return True, cu
                except Exception:
                    pass
                return False, {}
            # Non-HackerOne official bounty portals (Bugcrowd / Immunefi / Intigriti)
            return True, {"username": "authenticated_session"}

        reused_existing_session = False
        created_page = False
        auth_page = None

        with sync_playwright() as p:
            browser = None
            context = None
            page = None
            try:
                if cdp_reachable:
                    browser = p.chromium.connect_over_cdp(eff_cdp)
                    context = browser.contexts[0] if browser.contexts else browser.new_context()
                else:
                    p_dir = Path(eff_profile)
                    p_dir.mkdir(parents=True, exist_ok=True)
                    try:
                        context = p.chromium.launch_persistent_context(str(p_dir), headless=False)
                    except Exception:
                        _sys_chrome = next(
                            (
                                cand
                                for cand in (
                                    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                                    r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
                                    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
                                    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
                                )
                                if Path(cand).is_file()
                            ),
                            None,
                        )
                        if _sys_chrome:
                            context = p.chromium.launch_persistent_context(
                                str(p_dir), headless=False, executable_path=_sys_chrome
                            )
                        else:
                            raise

                # Step A: Check existing CDP tabs for an authenticated session before opening a tab or prompting
                if cdp_reachable and context is not None:
                    existing_pages = list(getattr(context, "pages", None) or [])
                    matching_pages = [cp for cp in existing_pages if _page_matches_target_host(cp)]
                    ordered_pages = [
                        cp
                        for cp in matching_pages
                        if (getattr(cp, "url", "") or "").rstrip("/") == validated_url.rstrip("/")
                    ] + [
                        cp
                        for cp in matching_pages
                        if (getattr(cp, "url", "") or "").rstrip("/") != validated_url.rstrip("/")
                    ]
                    for cand_page in ordered_pages:
                        if _is_page_closed(cand_page):
                            continue
                        ok, cu = _check_auth_state(cand_page)
                        if ok:
                            logged_in = True
                            current_user = cu
                            reused_existing_session = True
                            auth_page = cand_page
                            print(
                                f"\n[RFCHunt --hunt] Reusing existing authenticated {platform} session "
                                f"(user={cu.get('username') or cu.get('id') or 'authenticated'}) "
                                f"via {connection_mode} — skipping login prompt.\n",
                                flush=True,
                            )
                            break

                # Step B: If not yet logged in, open a tab & check session BEFORE printing login prompt
                if not logged_in:
                    page = context.new_page()
                    created_page = True
                    page.goto(validated_url, wait_until="domcontentloaded", timeout=0)
                    page.wait_for_timeout(1200)

                    logged_in, current_user = _check_auth_state(page)
                    if logged_in:
                        reused_existing_session = True
                        auth_page = page
                        print(
                            f"\n[RFCHunt --hunt] Reusing existing authenticated {platform} session "
                            f"(user={current_user.get('username') or current_user.get('id') or 'authenticated'}) "
                            f"at {validated_url} ({connection_mode}) — skipping login prompt.\n",
                            flush=True,
                        )
                    else:
                        print(
                            f"\n[RFCHunt --hunt] Browser opened at: {validated_url}\n"
                            f"  -> Please complete sign-in, 2FA, and any human verification directly in the browser.\n"
                            f"  -> Auto-Submit: FORBIDDEN | CAPTCHA Bypass: FORBIDDEN | Timeout: {int(eff_timeout)}s\n",
                            flush=True,
                        )

                        if wait_for_human_fn is not None:
                            wait_for_human_fn(
                                f"Complete login on {validated_url} in the browser window, then press ENTER to begin hunting: "
                            )

                        deadline = time.monotonic() + eff_timeout
                        while time.monotonic() < deadline:
                            logged_in, current_user = _check_auth_state(page)
                            if logged_in:
                                break
                            if wait_for_human_fn is not None:
                                break
                            time.sleep(2.0)

                        if logged_in:
                            auth_page = page

                if not logged_in:
                    return {
                        **base_meta,
                        "status": "login_timeout_hitl_required",
                        "dry_run": False,
                        "browser_launched": True,
                        "connection_mode": connection_mode,
                        "session_reused": False,
                        "authenticated_user": "",
                        "signal_score": None,
                        "cooldown_status": "AUTH_REQUIRED",
                        "cooldown_cleared": False,
                        "unlocked_programs": [],
                        "unlocked_programs_count": 0,
                        "blocked_programs": [],
                        "blocked_programs_count": 0,
                        "discovered_repos": [],
                        "discovered_repos_count": 0,
                        "note": (
                            f"Login not completed within {int(eff_timeout)}s on {validated_url}. "
                            "Re-run with a larger --login-timeout or attach to an already-signed-in browser via --cdp-url."
                        ),
                    }

                # Phase 2: Read-only authenticated inbox, cooldown (`can_submit_draft?`) & Signal sync
                api_page = auth_page if (auth_page is not None and not _is_page_closed(auth_page)) else page
                if platform == "hackerone":
                    try:
                        pr_data = api_page.evaluate(
                            f"""async () => {{
                                try {{
                                    const r = await fetch('/reports/{int(probe_report_id)}.json', {{credentials: 'same-origin'}});
                                    if (!r.ok) return null;
                                    return await r.json();
                                }} catch (e) {{ return null; }}
                            }}"""
                        )
                        if isinstance(pr_data, dict):
                            probe_report = pr_data
                    except Exception:
                        probe_report = {}

                    bugs_fetch_verified = False
                    live_pending_invitations: List[Dict[str, Any]] = []
                    live_pending_invitations_verified = False
                    try:
                        bugs_payload = api_page.evaluate(
                            """async () => {
                                const all = [];
                                const seen = new Set();
                                let okAny = false;
                                for (const pg of [1, 2]) {
                                    try {
                                        const url = `/bugs.json?subject=user&report_id=0&view=all&substates[]=new&substates[]=triaged&substates[]=needs-more-info&substates[]=editing&substates[]=resolved&substates[]=informative&substates[]=duplicate&substates[]=not-applicable&text_query=&program_states[]=2&program_states[]=3&program_states[]=4&program_states[]=5&sort_type=latest_activity&sort_direction=descending&limit=100&page=${pg}`;
                                        const r = await fetch(url, {credentials: 'same-origin'});
                                        if (!r.ok) break;
                                        const d = await r.json();
                                        if (!d || typeof d !== 'object' || !Array.isArray(d.reports)) break;
                                        okAny = true;
                                        const arr = d.reports;
                                        for (const item of arr) {
                                            if (item && item.id && !seen.has(item.id)) {
                                                seen.add(item.id);
                                                all.push({
                                                    id: item.id,
                                                    title: item.title || '',
                                                    state: item.state || '',
                                                    substate: item.substate || '',
                                                    severity_rating: item.severity_rating || '',
                                                    url: item.url || `/reports/${item.id}`,
                                                    team: item.team ? {handle: item.team.handle || ''} : {},
                                                });
                                            }
                                        }
                                        if (arr.length < 100) break;
                                    } catch (e) { break; }
                                }
                                return {ok: okAny, reports: all};
                            }"""
                        )
                        if isinstance(bugs_payload, dict) and bugs_payload.get("ok") is True and isinstance(bugs_payload.get("reports"), list):
                            bugs_fetch_verified = True
                            live_reports = [x for x in bugs_payload["reports"] if isinstance(x, dict)]
                            inbox_counts = {
                                "total_visible": len(live_reports),
                                "draft_reports": sum(
                                    1 for x in live_reports if str(x.get("state", "")).lower() == "draft"
                                ),
                                "triaged_reports": sum(
                                    1 for x in live_reports if str(x.get("substate", "")).lower() == "triaged"
                                ),
                                "open_reports": sum(
                                    1
                                    for x in live_reports
                                    if str(x.get("state", "")).lower() not in ("draft", "closed")
                                ),
                                "closed_reports": sum(
                                    1 for x in live_reports if str(x.get("state", "")).lower() == "closed"
                                ),
                            }
                    except Exception:
                        inbox_counts = {}
                        live_reports = []
                        bugs_fetch_verified = False

                    # Read-only authenticated check for live HackerOne pending invitations (`auto_accept_forbidden=True`)
                    try:
                        inv_payload = api_page.evaluate(
                            """async () => {
                                const csrf = document.querySelector('meta[name="csrf-token"]')?.getAttribute('content') || '';
                                try {
                                    const gr = await fetch('/graphql', {
                                        method: 'POST',
                                        credentials: 'same-origin',
                                        headers: {
                                            'content-type': 'application/json',
                                            ...(csrf ? {'x-csrf-token': csrf} : {}),
                                        },
                                        body: JSON.stringify({
                                            query: '{ me { pending_program_invitations { total_count edges { node { id token expires_at team { handle name } } } } } }'
                                        }),
                                    });
                                    if (gr.ok) {
                                        const gj = await gr.json();
                                        const invConn = gj?.data?.me?.pending_program_invitations;
                                        if (invConn && typeof invConn === 'object') {
                                            const edges = Array.isArray(invConn.edges) ? invConn.edges : [];
                                            const items = edges.map(e => {
                                                const n = e?.node || {};
                                                const tok = n.token || '';
                                                return {
                                                    source_platform: 'hackerone',
                                                    program_handle: n.team?.handle || '',
                                                    program_name: n.team?.name || n.team?.handle || '',
                                                    token: tok,
                                                    invitation_url: tok ? `https://hackerone.com/invitations/${tok}` : '',
                                                    expires_at: n.expires_at || '',
                                                    status: 'pending_review',
                                                    nda_local_only: true,
                                                    auto_accept_forbidden: true,
                                                };
                                            });
                                            return {ok: true, invitations: items};
                                        }
                                    }
                                } catch (e) {}
                                return {ok: false, invitations: []};
                            }"""
                        )
                        if isinstance(inv_payload, dict) and inv_payload.get("ok") is True and isinstance(inv_payload.get("invitations"), list):
                            live_pending_invitations_verified = True
                            live_pending_invitations = [
                                x for x in inv_payload["invitations"] if isinstance(x, dict)
                            ]
                    except Exception:
                        live_pending_invitations = []
                        live_pending_invitations_verified = False

                # Phase 3: Discover unlocked programs, scopes, and in-scope GitHub repositories
                if page is None:
                    if (
                        auth_page is not None
                        and not _is_page_closed(auth_page)
                        and (getattr(auth_page, "url", "") or "").rstrip("/") == validated_url.rstrip("/")
                    ):
                        page = auth_page
                        created_page = False
                    else:
                        page = context.new_page()
                        created_page = True
                if (page.url or "").rstrip("/") != validated_url.rstrip("/"):
                    try:
                        page.goto(validated_url, wait_until="domcontentloaded", timeout=0)
                        try:
                            page.wait_for_selector(
                                "a[href*='/reports/new'], a[data-testid*='opportunity'], a[href*='/opportunities/']",
                                timeout=0,
                            )
                        except Exception:
                            page.wait_for_timeout(1500)
                    except Exception:
                        pass

                try:
                    raw_hrefs = page.evaluate(
                        """() => Array.from(document.querySelectorAll('a[href]')).map(a => a.href).slice(0, 600)"""
                    )
                    if isinstance(raw_hrefs, list):
                        page_links = [str(u) for u in raw_hrefs if isinstance(u, str)]
                except Exception:
                    page_links = []

                candidate_handles: List[str] = []
                parsed_root = urllib.parse.urlparse(validated_url)
                root_parts = [pt for pt in parsed_root.path.split("/") if pt]
                if platform == "hackerone":
                    if len(root_parts) >= 1 and root_parts[0].lower() not in _NON_PROGRAM_H1_PATHS:
                        candidate_handles.append(root_parts[0].lower())
                    else:
                        for href in page_links:
                            hp = urllib.parse.urlparse(href)
                            if (hp.hostname or "").lower() not in HACKERONE_ALLOWED_HOSTS:
                                continue
                            segs = [s for s in hp.path.split("/") if s]
                            if len(segs) == 1:
                                cand = segs[0].lower()
                                if (
                                    cand not in _NON_PROGRAM_H1_PATHS
                                    and _HANDLE_RE.match(cand)
                                    and cand not in candidate_handles
                                ):
                                    candidate_handles.append(cand)

                    for handle in candidate_handles[:eff_max_progs]:
                        prog_url = validate_hackerone_url(f"{HACKERONE_BASE_URL}/{handle}")
                        try:
                            page.goto(prog_url, wait_until="domcontentloaded", timeout=0)
                            page.wait_for_timeout(900)
                            p_body = (page.inner_text("body") or "")[:15000]
                            p_links = page.evaluate(
                                """() => Array.from(document.querySelectorAll('a[href]')).map(a => a.href).slice(0, 300)"""
                            )
                            eff_match = re.search(r"(\d{1,3})\s*%\s*(?:response\s+efficiency|met\s+response)", p_body, re.IGNORECASE)
                            bounty_vals = [
                                int(v.replace(",", ""))
                                for v in re.findall(r"\$\s*([0-9][0-9,]{1,6})", p_body)
                                if v.replace(",", "").isdigit()
                            ]
                            sig_modal = detect_signal_requirement_modal(p_body)
                            sig_match = re.search(r"signal\s*(?:of|>=|requirement|required\s*:)?\s*(-?\d+(?:\.\d+)?)", p_body, re.IGNORECASE)
                            parsed_sig_req = (
                                sig_modal.get("signal_required")
                                if (sig_modal is not None and sig_modal.get("signal_required") is not None)
                                else (float(sig_match.group(1)) if sig_match else None)
                            )
                            program_cards.append(
                                {
                                    "handle": handle,
                                    "name": handle,
                                    "submission_state": "paused" if "submissions are paused" in p_body.lower() else "open",
                                    "offers_bounties": bool(bounty_vals) or ("offers bounties" in p_body.lower()),
                                    "response_efficiency_pct": float(eff_match.group(1)) if eff_match else None,
                                    "bounty_min_usd": min(bounty_vals) if bounty_vals else None,
                                    "bounty_max_usd": max(bounty_vals) if bounty_vals else None,
                                    "signal_required": parsed_sig_req,
                                    "signal_blocked": (
                                        sig_modal is not None
                                        or "your signal is too low" in p_body.lower()
                                        or "do not meet the signal requirement" in p_body.lower()
                                    ),
                                    "submit_url": f"{HACKERONE_BASE_URL}/{handle}/reports/new",
                                    "policy_text": p_body,
                                    "links": p_links if isinstance(p_links, list) else [],
                                }
                            )
                        except Exception:
                            continue
                else:
                    # Generic official bounty portal capture (Bugcrowd / Immunefi / Intigriti)
                    p_body = ""
                    try:
                        p_body = (page.inner_text("body") or "")[:15000]
                    except Exception:
                        p_body = ""
                    slug = root_parts[-1] if root_parts else platform
                    if not _HANDLE_RE.match(slug):
                        slug = platform
                    program_cards.append(
                        {
                            "handle": slug,
                            "name": slug,
                            "submission_state": "open",
                            "offers_bounties": True,
                            "submit_url": validated_url,
                            "policy_text": p_body,
                            "links": page_links,
                        }
                    )
            finally:
                # Close temporary scrape tab if we created one over CDP without replacing the user's auth tab
                if cdp_reachable and created_page and logged_in and page is not None and page is not auth_page:
                    try:
                        page.close()
                    except Exception:
                        pass
                # Close temporary context cleanly when done? Keep persistent profile flushed on disk.
                if not cdp_reachable and context is not None:
                    try:
                        context.close()
                    except Exception:
                        pass

        synced_live_count = 0
        if dedup_db_path is not None and live_reports:
            from engine.hunt_dedup_db import HuntDedupDB

            synced_live_count = HuntDedupDB(dedup_db_path).sync_from_live_hackerone_reports(live_reports)

        extracted = extract_unlocked_programs_and_repos_from_page_data(
            hunt_url=validated_url,
            current_user=current_user,
            probe_report=probe_report,
            probe_report_id=int(probe_report_id),
            inbox_counts=inbox_counts,
            program_cards=program_cards,
            page_links=page_links,
            eligibility_db_path=eligibility_db_path,
            draft_tracker_db_path=draft_tracker_db_path,
            live_reports=live_reports,
            live_drafts_verified=(bugs_fetch_verified if platform == "hackerone" else False),
            live_pending_invitations=(live_pending_invitations if platform == "hackerone" else []),
            live_pending_invitations_verified=(
                live_pending_invitations_verified if platform == "hackerone" else False
            ),
        )
        return {
            **base_meta,
            **extracted,
            "synced_existing_reports_count": synced_live_count,
            "status": "browser_hunt_session_completed",
            "dry_run": False,
            "browser_launched": True,
            "connection_mode": connection_mode,
            "session_reused": reused_existing_session,
        }


def compute_bounty_opportunity_score(
    *,
    offers_bounties: bool,
    min_bounty_usd: float = 0.0,
    avg_bounty_low_usd: float = 0.0,
    avg_bounty_high_usd: float = 0.0,
    resolved_count: int = 0,
    has_source_code_scope: bool = False,
    automated_scanning_prohibited: bool = False,
) -> float:
    """
    Computes a transparent payout/ROI score for HackerOne programs:
      - Unpaid VDP programs (`offers_bounties=False`) score 0.0.
      - Weights average bounty payout heavily, adds freshness bonus for low resolved counts
        (lower competition), and rewards `SOURCE_CODE` scope (safe 100% offline local audits
        with zero network risk during cool-off).
    """
    if not offers_bounties:
        return 0.0
    avg_mid = (
        (float(avg_bounty_low_usd) + float(avg_bounty_high_usd)) / 2.0
        if (avg_bounty_low_usd > 0 or avg_bounty_high_usd > 0)
        else float(min_bounty_usd)
    )
    payout_pts = min(60.0, avg_mid / 40.0) + min(10.0, float(min_bounty_usd) / 25.0)
    # Fresh / low-competition bonus (0..20 pts)
    freshness_pts = 20.0 if resolved_count <= 10 else (14.0 if resolved_count <= 50 else (8.0 if resolved_count <= 250 else 3.0))
    # Local white-box source-code auditability bonus (100% Safe Harbor & cool-off friendly)
    source_pts = 15.0 if has_source_code_scope else 0.0
    # Slight penalty only if automated live scanning is banned AND no source code is in scope
    roe_penalty = -10.0 if (automated_scanning_prohibited and not has_source_code_scope) else 0.0
    return round(max(0.0, payout_pts + freshness_pts + source_pts + roe_penalty), 2)


class HackerOneTicketStore:
    """
    Persistent SQLite ticket, draft, state-transition history, and bounty program tracker.
    Uses parameterized queries and WAL mode; creates the DB file lazily so `--dry-run`
    never mutates disk.
    """

    def __init__(self, db_path: Path | str = "reports/hackerone/hackerone_tickets.db") -> None:
        self.db_path = Path(db_path).resolve(strict=False)

    def _connect(self) -> sqlite3.Connection:
        from engine.sqlite_utils import open_sqlite_wal

        conn = open_sqlite_wal(self.db_path, timeout=30.0, busy_timeout_ms=30000)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON;")
        self._init_schema(conn)
        return conn

    @contextmanager
    def _open_db(self) -> Iterator[sqlite3.Connection]:
        """Commits/rolls back AND deterministically closes the SQLite connection."""
        conn = self._connect()
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    @staticmethod
    def _init_schema(conn: sqlite3.Connection) -> None:
        states_sql = ", ".join(f"'{s}'" for s in HACKERONE_TICKET_STATES)
        conn.executescript(
            f"""
            CREATE TABLE IF NOT EXISTS tickets (
                draft_id TEXT PRIMARY KEY,
                fingerprint TEXT NOT NULL UNIQUE,
                program_handle TEXT NOT NULL,
                program_name TEXT NOT NULL DEFAULT '',
                offers_bounties INTEGER NOT NULL DEFAULT 0,
                title TEXT NOT NULL,
                weakness_cwe TEXT NOT NULL,
                severity_rating TEXT NOT NULL,
                epistemic_status TEXT NOT NULL,
                evidence_lane TEXT NOT NULL,
                poe_level INTEGER NOT NULL DEFAULT 1,
                asset_identifier TEXT NOT NULL,
                scope_match_status TEXT NOT NULL,
                source_rule_id TEXT NOT NULL,
                source_scanner TEXT NOT NULL,
                state TEXT NOT NULL CHECK (state IN ({states_sql})),
                cool_off_held INTEGER NOT NULL DEFAULT 0,
                local_markdown_path TEXT NOT NULL DEFAULT '',
                bundle_path TEXT NOT NULL DEFAULT '',
                submit_url TEXT NOT NULL DEFAULT '',
                site_draft_saved INTEGER NOT NULL DEFAULT 0,
                remote_report_id TEXT NOT NULL DEFAULT '',
                bounty_amount_usd REAL NOT NULL DEFAULT 0.0,
                cash_ev_usd REAL NOT NULL DEFAULT 0.0,
                expected_payout_usd REAL NOT NULL DEFAULT 0.0,
                p_valid REAL NOT NULL DEFAULT 0.0,
                p_duplicate REAL NOT NULL DEFAULT 0.0,
                stride_category TEXT NOT NULL DEFAULT '',
                stride_boundary_verdict TEXT NOT NULL DEFAULT '',
                target_boundary TEXT NOT NULL DEFAULT '',
                required_runtime TEXT NOT NULL DEFAULT '',
                poc_verified_runtime INTEGER NOT NULL DEFAULT 0,
                duplicate_check_status TEXT NOT NULL DEFAULT '',
                cooldown_unlock_at TEXT NOT NULL DEFAULT '',
                github_pr_url TEXT NOT NULL DEFAULT '',
                notes TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_tickets_program_state ON tickets(program_handle, state);
            CREATE INDEX IF NOT EXISTS idx_tickets_state ON tickets(state);
            CREATE INDEX IF NOT EXISTS idx_tickets_cash_ev ON tickets(cash_ev_usd DESC);

            CREATE TABLE IF NOT EXISTS ticket_state_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                draft_id TEXT NOT NULL,
                old_state TEXT NOT NULL,
                new_state TEXT NOT NULL,
                reason TEXT NOT NULL DEFAULT '',
                actor TEXT NOT NULL DEFAULT 'rfchunt',
                changed_at TEXT NOT NULL,
                FOREIGN KEY (draft_id) REFERENCES tickets(draft_id) ON DELETE CASCADE
            );
            CREATE INDEX IF NOT EXISTS idx_history_draft_id ON ticket_state_history(draft_id);

            CREATE TABLE IF NOT EXISTS bounty_programs (
                handle TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                url TEXT NOT NULL,
                offers_bounties INTEGER NOT NULL DEFAULT 1,
                min_bounty_usd REAL NOT NULL DEFAULT 0.0,
                avg_bounty_low_usd REAL NOT NULL DEFAULT 0.0,
                avg_bounty_high_usd REAL NOT NULL DEFAULT 0.0,
                resolved_count INTEGER NOT NULL DEFAULT 0,
                launched_at TEXT NOT NULL DEFAULT '',
                has_source_code_scope INTEGER NOT NULL DEFAULT 0,
                in_scope_repos_json TEXT NOT NULL DEFAULT '[]',
                roe_tier TEXT NOT NULL DEFAULT '',
                max_rps REAL NOT NULL DEFAULT 2.0,
                payout_score REAL NOT NULL DEFAULT 0.0,
                signal_required REAL NOT NULL DEFAULT 0.0,
                discovered_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS report_signatures (
                draft_id TEXT PRIMARY KEY,
                program_handle TEXT NOT NULL,
                file_path TEXT NOT NULL DEFAULT '',
                file_basename TEXT NOT NULL DEFAULT '',
                function_name TEXT NOT NULL DEFAULT '',
                cwe TEXT NOT NULL DEFAULT '',
                sink_type TEXT NOT NULL DEFAULT '',
                tokens_json TEXT NOT NULL DEFAULT '[]',
                shingles_json TEXT NOT NULL DEFAULT '[]',
                verdict_outcome TEXT NOT NULL DEFAULT '',
                remote_report_id TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_sig_program ON report_signatures(program_handle);
            CREATE INDEX IF NOT EXISTS idx_sig_file ON report_signatures(file_basename);
            """
        )
        HackerOneTicketStore._ensure_columns(conn)

    @staticmethod
    def _ensure_columns(conn: sqlite3.Connection) -> None:
        """Idempotently migrates older SQLite ticket tables to include cash-tuning, STRIDE & dedup columns."""
        existing = {str(r["name"]) for r in conn.execute("PRAGMA table_info(tickets)").fetchall()}
        additions = (
            ("cash_ev_usd", "REAL NOT NULL DEFAULT 0.0"),
            ("expected_payout_usd", "REAL NOT NULL DEFAULT 0.0"),
            ("p_valid", "REAL NOT NULL DEFAULT 0.0"),
            ("p_duplicate", "REAL NOT NULL DEFAULT 0.0"),
            ("stride_category", "TEXT NOT NULL DEFAULT ''"),
            ("stride_boundary_verdict", "TEXT NOT NULL DEFAULT ''"),
            ("target_boundary", "TEXT NOT NULL DEFAULT ''"),
            ("required_runtime", "TEXT NOT NULL DEFAULT ''"),
            ("poc_verified_runtime", "INTEGER NOT NULL DEFAULT 0"),
            ("duplicate_check_status", "TEXT NOT NULL DEFAULT ''"),
            ("cooldown_unlock_at", "TEXT NOT NULL DEFAULT ''"),
            ("github_pr_url", "TEXT NOT NULL DEFAULT ''"),
            ("code_age_hours", "REAL"),
            ("congestion_score", "REAL NOT NULL DEFAULT 0.45"),
            ("dedup_gate_verdict", "TEXT NOT NULL DEFAULT ''"),
            ("closest_prior_report", "TEXT NOT NULL DEFAULT ''"),
        )
        for col_name, col_def in additions:
            if col_name not in existing:
                conn.execute(f"ALTER TABLE tickets ADD COLUMN {col_name} {col_def}")

        existing_prog = {str(r["name"]) for r in conn.execute("PRAGMA table_info(bounty_programs)").fetchall()}
        if existing_prog and "signal_required" not in existing_prog:
            conn.execute("ALTER TABLE bounty_programs ADD COLUMN signal_required REAL NOT NULL DEFAULT 0.0")

    def _index_signature_conn(
        self,
        conn: sqlite3.Connection,
        *,
        draft_id: str,
        program_handle: str,
        file_path: str,
        title: str,
        cwe: str,
        evidence: str,
        verdict_outcome: str,
        remote_report_id: str = "",
    ) -> None:
        from engine.dedup_gate import build_structural_signature

        sig = build_structural_signature(
            {
                "file_path": file_path,
                "title": title,
                "cwe": cwe,
                "evidence": evidence,
                "program_handle": program_handle,
            },
            program_handle=program_handle,
        )
        now = _utc_now_iso()
        conn.execute(
            """
            INSERT INTO report_signatures (
                draft_id, program_handle, file_path, file_basename, function_name,
                cwe, sink_type, tokens_json, shingles_json, verdict_outcome,
                remote_report_id, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(draft_id) DO UPDATE SET
                file_path = excluded.file_path,
                file_basename = excluded.file_basename,
                function_name = excluded.function_name,
                cwe = excluded.cwe,
                sink_type = excluded.sink_type,
                tokens_json = excluded.tokens_json,
                shingles_json = excluded.shingles_json,
                verdict_outcome = excluded.verdict_outcome,
                remote_report_id = CASE WHEN excluded.remote_report_id != '' THEN excluded.remote_report_id ELSE report_signatures.remote_report_id END,
                updated_at = excluded.updated_at
            """,
            (
                draft_id,
                sig.program_handle,
                sig.file_path,
                sig.file_basename,
                sig.function_name,
                sig.cwe,
                sig.sink_type,
                json.dumps(sig.tokens),
                json.dumps(sig.shingles),
                str(verdict_outcome or ""),
                str(remote_report_id or ""),
                now,
            ),
        )

    def list_report_signatures(self, *, program_handle: Optional[str] = None) -> List[Dict[str, Any]]:
        if not self.db_path.is_file():
            return []
        with self._open_db() as conn:
            if program_handle:
                rows = conn.execute(
                    "SELECT * FROM report_signatures WHERE program_handle = ? ORDER BY updated_at DESC",
                    (validate_hackerone_handle(program_handle),),
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM report_signatures ORDER BY updated_at DESC").fetchall()
            out: List[Dict[str, Any]] = []
            for r in rows:
                d = dict(r)
                d["tokens"] = json.loads(d.get("tokens_json") or "[]")
                d["shingles"] = json.loads(d.get("shingles_json") or "[]")
                out.append(d)
            return out

    @staticmethod
    def validate_state(state: str) -> str:
        norm = str(state or "").strip().lower()
        if norm not in HACKERONE_TICKET_STATES:
            raise ValueError(f"Invalid HackerOne ticket state {state!r}; expected one of {HACKERONE_TICKET_STATES}")
        return norm

    def upsert_draft(
        self,
        draft: HackerOneReportDraft,
        *,
        state: str,
        bundle_path: str = "",
        program_name: str = "",
        offers_bounties: bool = False,
        reason: str = "draft_created",
        actor: str = "rfchunt",
        cash_ev_usd: Optional[float] = None,
        expected_payout_usd: Optional[float] = None,
        p_valid: Optional[float] = None,
        p_duplicate: Optional[float] = None,
        stride_category: Optional[str] = None,
        stride_boundary_verdict: Optional[str] = None,
        target_boundary: str = "",
        required_runtime: Optional[str] = None,
        poc_verified_runtime: Optional[bool] = None,
        duplicate_check_status: str = "",
        cooldown_unlock_at: str = "",
        remote_report_id: str = "",
    ) -> Dict[str, Any]:
        clean_state = self.validate_state(state)
        now = _utc_now_iso()
        eff_ev = float(draft.cash_ev_usd if cash_ev_usd is None else cash_ev_usd)
        eff_payout = float(draft.expected_payout_usd if expected_payout_usd is None else expected_payout_usd)
        eff_pvalid = float(draft.p_valid if p_valid is None else p_valid)
        eff_pdup = float(draft.p_duplicate if p_duplicate is None else p_duplicate)
        eff_stride = str(draft.stride_category if stride_category is None else stride_category)
        eff_verdict = str(draft.stride_boundary_verdict if stride_boundary_verdict is None else stride_boundary_verdict)
        eff_rt = str(draft.required_runtime if required_runtime is None else required_runtime)
        eff_poc_ok = 1 if (draft.poc_verified_runtime if poc_verified_runtime is None else poc_verified_runtime) else 0

        with self._open_db() as conn:
            existing = conn.execute(
                "SELECT draft_id, state FROM tickets WHERE draft_id = ? OR fingerprint = ?",
                (draft.draft_id, draft.fingerprint),
            ).fetchone()
            if existing is None:
                conn.execute(
                    """
                    INSERT INTO tickets (
                        draft_id, fingerprint, program_handle, program_name, offers_bounties,
                        title, weakness_cwe, severity_rating, epistemic_status, evidence_lane,
                        poe_level, asset_identifier, scope_match_status, source_rule_id,
                        source_scanner, state, cool_off_held, local_markdown_path, bundle_path,
                        submit_url, site_draft_saved, remote_report_id, bounty_amount_usd,
                        cash_ev_usd, expected_payout_usd, p_valid, p_duplicate,
                        stride_category, stride_boundary_verdict, target_boundary,
                        required_runtime, poc_verified_runtime, duplicate_check_status,
                        cooldown_unlock_at, github_pr_url, notes, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0.0, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', '', ?, ?)
                    """,
                    (
                        draft.draft_id,
                        draft.fingerprint,
                        draft.program_handle,
                        str(program_name or draft.program_handle),
                        1 if offers_bounties else 0,
                        draft.title,
                        draft.weakness_cwe,
                        draft.severity_rating,
                        draft.epistemic_status,
                        draft.evidence_lane,
                        int(draft.poe_level),
                        draft.asset_identifier,
                        draft.scope_match_status,
                        draft.source_rule_id,
                        draft.source_scanner,
                        clean_state,
                        1 if (draft.draft_only_cool_off or clean_state in ("held_cool_off", "queued_cooldown")) else 0,
                        draft.markdown_path,
                        str(bundle_path or ""),
                        draft.submit_url,
                        1 if draft.site_draft_saved else 0,
                        str(remote_report_id or ""),
                        eff_ev,
                        eff_payout,
                        eff_pvalid,
                        eff_pdup,
                        eff_stride,
                        eff_verdict,
                        str(target_boundary or ""),
                        eff_rt,
                        eff_poc_ok,
                        str(duplicate_check_status or ""),
                        str(cooldown_unlock_at or ""),
                        now,
                        now,
                    ),
                )
                conn.execute(
                    """
                    INSERT INTO ticket_state_history (draft_id, old_state, new_state, reason, actor, changed_at)
                    VALUES (?, '', ?, ?, ?, ?)
                    """,
                    (draft.draft_id, clean_state, str(reason or "draft_created"), str(actor or "rfchunt"), now),
                )
            else:
                target_id = str(existing["draft_id"])
                old_state = str(existing["state"])
                # Never silently regress a submitted/triaged/paid ticket back to a draft state
                effective_state = (
                    old_state
                    if old_state in HACKERONE_SUBMITTED_TICKET_STATES and clean_state not in HACKERONE_SUBMITTED_TICKET_STATES
                    else clean_state
                )
                conn.execute(
                    """
                    UPDATE tickets
                    SET title = ?, severity_rating = ?, epistemic_status = ?, local_markdown_path = ?,
                        bundle_path = ?, state = ?, cool_off_held = ?,
                        site_draft_saved = CASE WHEN ? = 1 THEN 1 ELSE site_draft_saved END,
                        remote_report_id = CASE WHEN ? != '' THEN ? ELSE remote_report_id END,
                        cash_ev_usd = ?, expected_payout_usd = ?, p_valid = ?, p_duplicate = ?,
                        stride_category = CASE WHEN ? != '' THEN ? ELSE stride_category END,
                        stride_boundary_verdict = CASE WHEN ? != '' THEN ? ELSE stride_boundary_verdict END,
                        target_boundary = CASE WHEN ? != '' THEN ? ELSE target_boundary END,
                        required_runtime = CASE WHEN ? != '' THEN ? ELSE required_runtime END,
                        poc_verified_runtime = CASE WHEN ? = 1 THEN 1 ELSE poc_verified_runtime END,
                        duplicate_check_status = CASE WHEN ? != '' THEN ? ELSE duplicate_check_status END,
                        cooldown_unlock_at = CASE WHEN ? != '' THEN ? ELSE cooldown_unlock_at END,
                        updated_at = ?
                    WHERE draft_id = ?
                    """,
                    (
                        draft.title,
                        draft.severity_rating,
                        draft.epistemic_status,
                        draft.markdown_path,
                        str(bundle_path or ""),
                        effective_state,
                        1 if (draft.draft_only_cool_off or effective_state in ("held_cool_off", "queued_cooldown")) else 0,
                        1 if draft.site_draft_saved else 0,
                        str(remote_report_id or ""),
                        str(remote_report_id or ""),
                        eff_ev,
                        eff_payout,
                        eff_pvalid,
                        eff_pdup,
                        eff_stride,
                        eff_stride,
                        eff_verdict,
                        eff_verdict,
                        str(target_boundary or ""),
                        str(target_boundary or ""),
                        eff_rt,
                        eff_rt,
                        eff_poc_ok,
                        str(duplicate_check_status or ""),
                        str(duplicate_check_status or ""),
                        str(cooldown_unlock_at or ""),
                        str(cooldown_unlock_at or ""),
                        now,
                        target_id,
                    ),
                )
                if effective_state != old_state:
                    conn.execute(
                        """
                        INSERT INTO ticket_state_history (draft_id, old_state, new_state, reason, actor, changed_at)
                        VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        (target_id, old_state, effective_state, str(reason or "draft_updated"), str(actor or "rfchunt"), now),
                    )
            row = conn.execute("SELECT * FROM tickets WHERE draft_id = ? OR fingerprint = ?", (draft.draft_id, draft.fingerprint)).fetchone()
            if row is not None:
                self._index_signature_conn(
                    conn,
                    draft_id=str(row["draft_id"]),
                    program_handle=str(row["program_handle"]),
                    file_path=str(row["asset_identifier"]),
                    title=str(row["title"]),
                    cwe=str(row["weakness_cwe"]),
                    evidence=str(draft.vulnerability_information[:600]),
                    verdict_outcome=str(row["state"]),
                    remote_report_id=str(row["remote_report_id"]),
                )
            return dict(row) if row is not None else {}

    def transition_state(
        self,
        draft_id: str,
        new_state: str,
        *,
        reason: str = "",
        remote_report_id: str = "",
        site_draft_saved: Optional[bool] = None,
        bounty_amount_usd: Optional[float] = None,
        notes: Optional[str] = None,
        actor: str = "rfchunt",
    ) -> Dict[str, Any]:
        clean_state = self.validate_state(new_state)
        now = _utc_now_iso()
        with self._open_db() as conn:
            row = conn.execute("SELECT * FROM tickets WHERE draft_id = ?", (draft_id,)).fetchone()
            if row is None:
                raise KeyError(f"Unknown HackerOne ticket draft_id: {draft_id!r}")
            old_state = str(row["state"])
            eff_remote_id = str(remote_report_id or row["remote_report_id"] or "")
            eff_site_saved = int(row["site_draft_saved"]) if site_draft_saved is None else (1 if site_draft_saved else 0)
            eff_bounty = float(row["bounty_amount_usd"]) if bounty_amount_usd is None else max(0.0, float(bounty_amount_usd))
            eff_notes = str(row["notes"] or "") if notes is None else str(notes)
            eff_cool_off_held = 1 if clean_state == "held_cool_off" else (0 if clean_state in HACKERONE_SUBMITTED_TICKET_STATES else int(row["cool_off_held"]))
            conn.execute(
                """
                UPDATE tickets
                SET state = ?, cool_off_held = ?, site_draft_saved = ?, remote_report_id = ?,
                    bounty_amount_usd = ?, notes = ?, updated_at = ?
                WHERE draft_id = ?
                """,
                (clean_state, eff_cool_off_held, eff_site_saved, eff_remote_id, eff_bounty, eff_notes, now, draft_id),
            )
            if old_state != clean_state or reason:
                conn.execute(
                    """
                    INSERT INTO ticket_state_history (draft_id, old_state, new_state, reason, actor, changed_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (draft_id, old_state, clean_state, str(reason or "state_transition"), str(actor or "rfchunt"), now),
                )
            updated = conn.execute("SELECT * FROM tickets WHERE draft_id = ?", (draft_id,)).fetchone()
            if updated is not None:
                self._index_signature_conn(
                    conn,
                    draft_id=str(updated["draft_id"]),
                    program_handle=str(updated["program_handle"]),
                    file_path=str(updated["asset_identifier"]),
                    title=str(updated["title"]),
                    cwe=str(updated["weakness_cwe"]),
                    evidence=str(updated["notes"]),
                    verdict_outcome=str(updated["state"]),
                    remote_report_id=str(updated["remote_report_id"]),
                )
            return dict(updated) if updated is not None else {}

    def get_ticket(self, draft_id: str) -> Optional[Dict[str, Any]]:
        if not self.db_path.is_file():
            return None
        with self._open_db() as conn:
            row = conn.execute("SELECT * FROM tickets WHERE draft_id = ?", (draft_id,)).fetchone()
            if row is None:
                return None
            hist = [
                dict(h)
                for h in conn.execute(
                    "SELECT old_state, new_state, reason, actor, changed_at FROM ticket_state_history WHERE draft_id = ? ORDER BY id ASC",
                    (draft_id,),
                ).fetchall()
            ]
            out = dict(row)
            out["history"] = hist
            return out

    def list_tickets(
        self,
        *,
        program_handle: Optional[str] = None,
        state: Optional[str] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        if not self.db_path.is_file():
            return []
        clauses: List[str] = []
        params: List[Any] = []
        if program_handle:
            clauses.append("program_handle = ?")
            params.append(validate_hackerone_handle(program_handle))
        if state:
            clauses.append("state = ?")
            params.append(self.validate_state(state))
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(max(1, min(1000, int(limit or 100))))
        with self._open_db() as conn:
            rows = conn.execute(
                f"SELECT * FROM tickets {where_sql} ORDER BY updated_at DESC LIMIT ?",
                params,
            ).fetchall()
            return [dict(r) for r in rows]

    def get_tracked_fingerprints(self, *, states: Optional[Sequence[str]] = None) -> List[str]:
        if not self.db_path.is_file():
            return []
        target_states = tuple(
            self.validate_state(s) for s in (states if states is not None else HACKERONE_SUBMITTED_TICKET_STATES)
        )
        if not target_states:
            return []
        placeholders = ", ".join("?" for _ in target_states)
        with self._open_db() as conn:
            rows = conn.execute(
                f"SELECT fingerprint FROM tickets WHERE state IN ({placeholders})",
                target_states,
            ).fetchall()
            return [str(r["fingerprint"]) for r in rows]

    def upsert_bounty_program(
        self,
        *,
        handle: str,
        name: str,
        url: str = "",
        offers_bounties: bool = True,
        min_bounty_usd: float = 0.0,
        avg_bounty_low_usd: float = 0.0,
        avg_bounty_high_usd: float = 0.0,
        resolved_count: int = 0,
        launched_at: str = "",
        has_source_code_scope: bool = False,
        in_scope_repos: Optional[Sequence[str]] = None,
        roe_tier: str = "",
        max_rps: float = 2.0,
        automated_scanning_prohibited: bool = False,
        signal_required: float = 0.0,
        **kwargs: Any,
    ) -> Dict[str, Any]:
        clean_h = validate_hackerone_handle(handle)
        safe_url = validate_hackerone_url(url or f"{HACKERONE_BASE_URL}/{clean_h}")
        repos_clean = [validate_source_repo_url(r) for r in (in_scope_repos or ())]
        score = compute_bounty_opportunity_score(
            offers_bounties=offers_bounties,
            min_bounty_usd=min_bounty_usd,
            avg_bounty_low_usd=avg_bounty_low_usd,
            avg_bounty_high_usd=avg_bounty_high_usd,
            resolved_count=resolved_count,
            has_source_code_scope=bool(has_source_code_scope or repos_clean),
            automated_scanning_prohibited=automated_scanning_prohibited,
        )
        now = _utc_now_iso()
        with self._open_db() as conn:
            conn.execute(
                """
                INSERT INTO bounty_programs (
                    handle, name, url, offers_bounties, min_bounty_usd,
                    avg_bounty_low_usd, avg_bounty_high_usd, resolved_count,
                    launched_at, has_source_code_scope, in_scope_repos_json,
                    roe_tier, max_rps, payout_score, signal_required, discovered_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(handle) DO UPDATE SET
                    name = excluded.name,
                    url = excluded.url,
                    offers_bounties = excluded.offers_bounties,
                    min_bounty_usd = excluded.min_bounty_usd,
                    avg_bounty_low_usd = excluded.avg_bounty_low_usd,
                    avg_bounty_high_usd = excluded.avg_bounty_high_usd,
                    resolved_count = excluded.resolved_count,
                    launched_at = excluded.launched_at,
                    has_source_code_scope = excluded.has_source_code_scope,
                    in_scope_repos_json = CASE
                        WHEN excluded.in_scope_repos_json != '[]' THEN excluded.in_scope_repos_json
                        ELSE bounty_programs.in_scope_repos_json
                    END,
                    roe_tier = CASE WHEN excluded.roe_tier != '' THEN excluded.roe_tier ELSE bounty_programs.roe_tier END,
                    max_rps = excluded.max_rps,
                    payout_score = excluded.payout_score,
                    signal_required = excluded.signal_required,
                    updated_at = excluded.updated_at
                """,
                (
                    clean_h,
                    str(name or clean_h),
                    safe_url,
                    1 if offers_bounties else 0,
                    float(min_bounty_usd or 0.0),
                    float(avg_bounty_low_usd or 0.0),
                    float(avg_bounty_high_usd or 0.0),
                    int(resolved_count or 0),
                    str(launched_at or ""),
                    1 if (has_source_code_scope or repos_clean) else 0,
                    json.dumps(repos_clean),
                    str(roe_tier or ""),
                    float(max_rps if max_rps is not None else 2.0),
                    score,
                    float(signal_required if signal_required is not None else 0.0),
                    now,
                    now,
                ),
            )
            row = conn.execute("SELECT * FROM bounty_programs WHERE handle = ?", (clean_h,)).fetchone()
            out = dict(row) if row is not None else {}
            if out:
                out["in_scope_repos"] = json.loads(out.get("in_scope_repos_json") or "[]")
            return out

    def list_bounty_programs(
        self,
        *,
        bounties_only: bool = True,
        source_code_only: bool = False,
        limit: int = 25,
    ) -> List[Dict[str, Any]]:
        if not self.db_path.is_file():
            return []
        clauses: List[str] = []
        params: List[Any] = []
        if bounties_only:
            clauses.append("offers_bounties = 1")
        if source_code_only:
            clauses.append("has_source_code_scope = 1")
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(max(1, min(200, int(limit or 25))))
        with self._open_db() as conn:
            rows = conn.execute(
                f"SELECT * FROM bounty_programs {where_sql} ORDER BY payout_score DESC, avg_bounty_high_usd DESC LIMIT ?",
                params,
            ).fetchall()
            out: List[Dict[str, Any]] = []
            for r in rows:
                d = dict(r)
                d["in_scope_repos"] = json.loads(d.get("in_scope_repos_json") or "[]")
                out.append(d)
            return out

    def get_state_summary(self) -> Dict[str, Any]:
        if not self.db_path.is_file():
            return {
                "db_path": str(self.db_path),
                "exists": False,
                "total_tickets": 0,
                "by_state": {},
                "cool_off_held_count": 0,
                "site_drafts_saved_count": 0,
                "total_bounty_usd": 0.0,
                "tracked_bounty_programs": 0,
            }
        with self._open_db() as conn:
            state_rows = conn.execute("SELECT state, COUNT(*) AS cnt FROM tickets GROUP BY state").fetchall()
            by_state = {str(r["state"]): int(r["cnt"]) for r in state_rows}
            agg = conn.execute(
                """
                SELECT COUNT(*) AS total,
                       COALESCE(SUM(cool_off_held), 0) AS cool_off_held,
                       COALESCE(SUM(site_draft_saved), 0) AS site_saved,
                       COALESCE(SUM(bounty_amount_usd), 0.0) AS total_bounty
                FROM tickets
                """
            ).fetchone()
            prog_cnt = conn.execute("SELECT COUNT(*) AS cnt FROM bounty_programs").fetchone()
            return {
                "db_path": str(self.db_path),
                "exists": True,
                "total_tickets": int(agg["total"] or 0),
                "by_state": by_state,
                "cool_off_held_count": int(agg["cool_off_held"] or 0),
                "site_drafts_saved_count": int(agg["site_saved"] or 0),
                "total_bounty_usd": round(float(agg["total_bounty"] or 0.0), 2),
                "tracked_bounty_programs": int(prog_cnt["cnt"] or 0),
            }


class HackerOnePorter:
    """
    Top-level orchestrator for `--hackerone` / `--hackone`:
      - Discovers/resolves HackerOne campaign & parses program Rules of Engagement (RoE)
      - Filters RFCHunt findings through the Strict Anti-Slop PoC Gate (Lane 1 + Lane 2 only)
      - Redacts secrets AND HIPAA PHI (`<ZK_PII:TYPE:HASH8>`) before writing drafts
      - Supports universal `dry_run=True` (zero disk writes, zero network, zero browser)
      - Optionally launches visible HITL Playwright browser (`use_browser=True`) or
        submits via HackerOne API v1 (`submit_api=True` + explicit `hitl_approved=True`).
    """

    def __init__(
        self,
        *,
        output_dir: str = "reports/hackerone",
        workspace_root: Optional[Path] = None,
        api_client: Optional[HackerOneApiClient] = None,
        browser_porter: Optional[HackerOneComputerUsePorter] = None,
        ticket_store: Optional[HackerOneTicketStore] = None,
        ledger_path: Optional[Union[str, Path]] = None,
        dedup_db: Optional[Any] = None,
    ) -> None:
        self.output_dir = Path(output_dir).resolve(strict=False)
        self.ledger_path = (
            Path(ledger_path).resolve(strict=False)
            if ledger_path is not None
            else (self.output_dir / "submission_ledger.json")
        )
        self.ticket_store = ticket_store or HackerOneTicketStore(self.output_dir / "hackerone_tickets.db")
        self.dedup_db = dedup_db
        self.api_client = api_client or HackerOneApiClient(workspace_root=workspace_root)
        self.browser_porter = browser_porter or HackerOneComputerUsePorter()

    def _load_ledger(self) -> Dict[str, Any]:
        if not self.ledger_path.is_file():
            return {"submitted_fingerprints": [], "records": []}
        try:
            return json.loads(self.ledger_path.read_text(encoding="utf-8"))
        except Exception:
            return {"submitted_fingerprints": [], "records": []}

    def _save_ledger_record(self, draft: HackerOneReportDraft, *, delivery_mode: str, remote_id: str = "") -> None:
        self.ledger_path.parent.mkdir(parents=True, exist_ok=True)
        ledger = self._load_ledger()
        fps = list(ledger.get("submitted_fingerprints") or [])
        if draft.fingerprint not in fps:
            fps.append(draft.fingerprint)
        records = list(ledger.get("records") or [])
        records.append(
            {
                "draft_id": draft.draft_id,
                "fingerprint": draft.fingerprint,
                "program_handle": draft.program_handle,
                "rule_id": draft.source_rule_id,
                "delivery_mode": delivery_mode,
                "remote_id": remote_id,
                "timestamp": _utc_now_iso(),
            }
        )
        ledger["submitted_fingerprints"] = fps
        ledger["records"] = records[-500:]
        self.ledger_path.write_text(json.dumps(ledger, indent=2), encoding="utf-8")

    def resolve_campaign(
        self,
        *,
        program_handle: Optional[str] = None,
        query: str = "",
        use_api: bool = False,
        bounties_only: bool = False,
        researcher_username: str = "",
        policy_text_override: str = "",
        dry_run: bool = False,
        eligibility_db: Optional[Any] = None,
    ) -> Tuple[HackerOneCampaign, List[HackerOneCampaign]]:
        """
        Resolves a target HackerOne campaign and returns `(selected_campaign, matching_campaigns)`.
        When multiple campaigns match and `eligibility_db` is available (or API returns multiple),
        ranks candidates via `ml_program_selector.rank_hackerone_programs()` rather than blindly
        picking `matches[0]`.
        """
        matches: List[HackerOneCampaign] = []
        if use_api and not dry_run and self.api_client.has_credentials:
            if program_handle:
                camp = self.api_client.fetch_campaign_scope(
                    program_handle,
                    researcher_username=researcher_username,
                    eligibility_db=eligibility_db,
                )
                return camp, [camp]
            matches = self.api_client.list_campaigns(query=query, bounties_only=bounties_only, limit=25)
            if matches:
                # Filter out known BLOCKED_SIGNAL / PAUSED programs before picking via ML ranker
                chosen_handle = matches[0].handle
                if eligibility_db is not None:
                    unlocked_matches = [m for m in matches if eligibility_db.is_eligible(m.handle)]
                    if unlocked_matches:
                        try:
                            from engine.ml_program_selector import rank_hackerone_programs

                            ranked = rank_hackerone_programs(eligibility_db=eligibility_db)
                            rank_idx = {
                                str(r["handle"]).lower(): int(r["rank"])
                                for r in (ranked.get("ranked_programs") or [])
                            }
                            unlocked_matches.sort(key=lambda m: (rank_idx.get(m.handle.lower(), 9999), m.handle))
                        except Exception:
                            pass
                        chosen_handle = unlocked_matches[0].handle
                selected = self.api_client.fetch_campaign_scope(
                    chosen_handle,
                    researcher_username=researcher_username,
                    eligibility_db=eligibility_db,
                )
                return selected, matches

        if program_handle:
            clean_h = validate_hackerone_handle(program_handle)
            rules = parse_hackerone_program_policy(
                clean_h,
                policy_text_override,
                researcher_username=researcher_username or self.api_client.username,
            )
            camp = HackerOneCampaign(
                handle=clean_h,
                name=clean_h,
                url=f"{HACKERONE_BASE_URL}/{clean_h}",
                submit_url=f"{HACKERONE_BASE_URL}/{clean_h}/reports/new",
                in_scope_assets=list(rules.in_scope_repos) + list(rules.in_scope_hosts),
                out_of_scope_assets=list(rules.out_of_scope_assets),
                policy_text=policy_text_override[:8000],
                policy_rules=rules.to_dict(),
                source="direct_handle_dry_run" if dry_run else "direct_handle",
            )
            return camp, [camp]

        slug_hint = re.sub(r"[^a-z0-9-]+", "-", str(query or "opportunities").strip().lower()).strip("-") or "opportunities"
        rules = parse_hackerone_program_policy(
            slug_hint,
            policy_text_override,
            researcher_username=researcher_username or self.api_client.username,
        )
        fallback_camp = HackerOneCampaign(
            handle=slug_hint,
            name=f"HackerOne Directory Search ({query or 'All Programs'})",
            url=(
                f"{HACKERONE_BASE_URL}/opportunities/all?search={urllib.parse.quote_plus(query)}"
                if query
                else f"{HACKERONE_BASE_URL}/opportunities/all"
            ),
            submit_url=f"{HACKERONE_BASE_URL}/opportunities/all",
            policy_text=policy_text_override[:8000],
            policy_rules=rules.to_dict(),
            source="directory_search_fallback",
        )
        return fallback_camp, [fallback_camp]

    def port_findings(
        self,
        findings: Sequence[Dict[str, Any]],
        *,
        program_handle: Optional[str] = None,
        query: str = "",
        min_severity: str = "high",
        max_reports: int = 5,
        use_api: bool = False,
        use_browser: bool = False,
        submit_api: bool = False,
        submit_if_no_violations: bool = False,
        hitl_approved: bool = False,
        bounties_only: bool = False,
        researcher_username: str = "",
        include_ai_disclosure: bool = False,
        policy_text_override: str = "",
        cool_off_mode: bool = False,
        draft_only: bool = False,
        save_draft_on_site: bool = False,
        strict_epistemic: bool = True,
        enforce_signal_filter: bool = True,
        allow_unresolved_local_drafts: bool = False,
        cash_tune: bool = True,
        stride_model: Optional[Dict[str, Any]] = None,
        allow_network_dup_check: bool = False,
        dry_run: bool = False,
        wait_for_human_fn: Optional[Callable[[str], str]] = None,
        rl_priors: Optional[Dict[str, Any]] = None,
        repo_path: Optional[Union[str, Path]] = None,
        enable_intelligent_llm: bool = True,
        llm_synthesizer_fn: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None,
        _skip_pre_hunt_rl_sync: bool = False,
        eligibility_db: Optional[Any] = None,
        enforce_eligibility: bool = False,
        github_repo: str = "",
        public_issue_cache_db: Optional[Union[str, Path]] = None,
        enforce_lean4_draft_gate: bool = True,
        require_lean4_kernel: bool = False,
        structured_scopes_override: Optional[Sequence[Dict[str, Any]]] = None,
        external_policy_urls: Sequence[str] = (),
        external_policy_docs: Optional[Dict[str, str]] = None,
        policy_scopes_html: str = "",
        program_schema: Optional[Any] = None,
    ) -> Dict[str, Any]:
        """
        Full `--hackerone` porting pipeline with:
          - Mandatory Read-Only Pre-Hunt Email Rule & RL Ingestion,
          - Strict 4-State Epistemic Gate (blocks REFUTED, UNRESOLVED, LLM-only consensus),
          - Strict HIGH / CRITICAL-only HackerOne Severity Floor,
          - Precision STRIDE Trust-Boundary & Non-Goal Verification + Cash EV Scorer,
          - HackerOne Safe Harbor & Signal Protection Exclusion Filter,
          - Unified Zero-Violation Pre-Submit Gate (`evaluate_hackerone_submission_violations`),
          - Cool-Off / Draft-Only Mode Lock (hard-blocks API submission & Submit button),
          - Persistent SQLite ticket/program state store (`hackerone_tickets.db`),
          - Local Markdown/JSON drafts + optional safe on-site 'Save draft' or zero-violation Submit button,
          - Universal `--dry-run` safety.
        """
        eff_cool_off = bool(cool_off_mode or draft_only or is_cool_off_env_enabled())
        if eff_cool_off and (submit_api or submit_if_no_violations) and not dry_run:
            raise PermissionError(
                "Refusing HackerOne submission while cool-off / draft-only mode is active. "
                "Use local drafts and/or --hackerone-save-site-draft instead."
            )

        effective_min_sev = "critical" if str(min_severity or "high").strip().lower() == "critical" else "high"
        from engine.gmail_h1_rl_ingester import (
            is_program_in_testing_freeze,
            load_discovered_h1_email_rules,
            load_live_gmail_rl_priors,
            run_pre_hunt_h1_email_rl_sync,
        )

        reports_root = self.output_dir.parent if self.output_dir.name.lower() == "hackerone" else self.output_dir
        if not _skip_pre_hunt_rl_sync:
            pre_hunt_rl = run_pre_hunt_h1_email_rl_sync(reports_dir=reports_root, dry_run=dry_run)
        else:
            pre_hunt_rl = {"status": "already_synced_by_caller", "read_only": True}
        eff_rl_priors = rl_priors if rl_priors is not None else (pre_hunt_rl.get("priors") or load_live_gmail_rl_priors(reports_root))
        discovered_email_rules = load_discovered_h1_email_rules(reports_dir=reports_root)

        campaign, matches = self.resolve_campaign(
            program_handle=program_handle,
            query=query,
            use_api=use_api,
            bounties_only=bounties_only,
            researcher_username=researcher_username,
            policy_text_override=policy_text_override,
            dry_run=dry_run,
        )
        rules_obj: Optional[HackerOnePolicyRules] = None
        if isinstance(campaign.policy_rules, dict):
            try:
                rules_obj = HackerOnePolicyRules(**campaign.policy_rules)
            except Exception:
                rules_obj = None

        active_freeze = is_program_in_testing_freeze(
            campaign.handle,
            reports_dir=reports_root,
            discovered_rules=discovered_email_rules,
        )
        if active_freeze is not None:
            return {
                "status": "blocked_testing_freeze",
                "eligible": False,
                "dry_run": bool(dry_run),
                "anti_slop_gate_enforced": True,
                "program_scope_schema_enforced": True,
                "final_submit_requires_hitl": True,
                "program_handle": campaign.handle,
                "testing_freeze": active_freeze,
                "campaign": campaign.to_dict(),
                "policy_rules": campaign.policy_rules,
                "matching_campaigns": [c.to_dict() for c in matches],
                "eligible_drafts_count": 0,
                "rejected_findings_count": len(findings or ()),
                "signal_shield_suppressed_count": 0,
                "drafts": [],
                "rejected": [{"reason": f"program_testing_freeze_active:{campaign.handle}", "testing_freeze": active_freeze}],
                "browser_session": None,
                "api_submissions": [],
                "report_url": None,
                "report_urls": [],
                "bundle_path": "",
                "generated_at": _utc_now_iso(),
            }

        # Mandatory canonical ProgramScopeSchema build/load before filtering or drafting findings
        active_program_schema = program_schema
        if active_program_schema is None:
            from engine.program_scope_schema import build_or_load_program_scope_schema

            eff_scopes = structured_scopes_override
            if eff_scopes is None:
                camp_schema_dict = (
                    campaign.program_scope_schema
                    if isinstance(campaign.program_scope_schema, dict)
                    else {}
                )
                rich_in = [
                    dict(x)
                    for x in (camp_schema_dict.get("in_scope_assets") or [])
                    if isinstance(x, dict) and x.get("asset_identifier")
                ]
                rich_out = [
                    dict(x)
                    for x in (camp_schema_dict.get("out_of_scope_assets") or [])
                    if isinstance(x, dict) and x.get("asset_identifier")
                ]
                if rich_in or rich_out:
                    eff_scopes = rich_in + rich_out
                else:
                    eff_scopes = [
                        {"asset_identifier": a, "eligible_for_submission": True}
                        for a in (campaign.in_scope_assets or [])
                    ] + [
                        {"asset_identifier": o, "eligible_for_submission": False}
                        for o in (campaign.out_of_scope_assets or [])
                    ]
            active_program_schema = build_or_load_program_scope_schema(
                campaign.handle,
                program_name=campaign.name,
                policy_text=campaign.policy_text or policy_text_override,
                structured_scopes=eff_scopes or None,
                policy_scopes_html=policy_scopes_html,
                external_policy_urls=external_policy_urls,
                external_policy_docs=external_policy_docs,
                eligibility_db=eligibility_db,
                researcher_username=researcher_username,
                reports_dir=reports_root,
                discovered_email_rules=discovered_email_rules,
                allow_network=False,
                dry_run=dry_run,
                persist=not dry_run,
            )
            campaign.program_scope_schema = active_program_schema.to_dict()

        if eligibility_db is not None or enforce_eligibility:
            eff_elig_db = eligibility_db
            if eff_elig_db is None:
                from engine.program_eligibility_db import ProgramEligibilityDB

                eff_elig_db = ProgramEligibilityDB()
            if not eff_elig_db.is_eligible(campaign.handle):
                return {
                    "status": "blocked_ineligible",
                    "eligible": False,
                    "dry_run": bool(dry_run),
                    "anti_slop_gate_enforced": True,
                    "final_submit_requires_hitl": True,
                    "program_handle": campaign.handle,
                    "campaign": campaign.to_dict(),
                    "policy_rules": campaign.policy_rules,
                    "matching_campaigns": [c.to_dict() for c in matches],
                    "eligible_drafts_count": 0,
                    "rejected_findings_count": len(findings or ()),
                    "signal_shield_suppressed_count": 0,
                    "drafts": [],
                    "rejected": [{"reason": f"program_ineligible:{campaign.handle}"}],
                    "browser_session": None,
                    "api_submissions": [],
                    "report_url": None,
                    "report_urls": [],
                    "bundle_path": "",
                    "generated_at": _utc_now_iso(),
                }

        ledger = self._load_ledger()
        submitted_fps = set(ledger.get("submitted_fingerprints") or [])
        submitted_fps.update(self.ticket_store.get_tracked_fingerprints())
        if self.dedup_db is not None:
            submitted_fps.update(self.dedup_db.list_fingerprints(program=campaign.handle))
        final_report_cap = max(1, int(max_reports or 5))
        filter_pool_cap = max(final_report_cap * 6, 25) if cash_tune else final_report_cap
        eligible, rejected = filter_eligible_findings(
            findings,
            min_severity=effective_min_sev,
            max_reports=filter_pool_cap,
            submitted_fingerprints=sorted(submitted_fps),
            program_handle=campaign.handle,
            policy_rules=rules_obj,
            strict_epistemic=strict_epistemic,
            enforce_signal_filter=enforce_signal_filter,
            allow_unresolved_local_drafts=allow_unresolved_local_drafts,
            repo_path=repo_path,
            require_taint_and_runtime_poc=True,
            reports_dir=reports_root,
            program_schema=active_program_schema,
        )

        # 4-layer SQLite duplicate-draft guard (exact fp, file+rule, file+CWE, title/code-anchor vs existing H1 drafts)
        if self.dedup_db is not None and eligible:
            deduped_eligible: List[Dict[str, Any]] = []
            for f_item in eligible:
                cand_fp = str(f_item.get("_h1_fingerprint") or compute_finding_fingerprint(f_item, campaign.handle))
                cand_file = str(f_item.get("file_path") or f_item.get("file") or "")
                cand_rule = str(f_item.get("rule_id") or "")
                cand_cwe = str(f_item.get("cwe") or f_item.get("cwe_id") or "")
                cand_title = str(f_item.get("title") or "")
                cand_asset = str(f_item.get("asset_identifier") or "")
                dup = self.dedup_db.find_duplicate(
                    campaign.handle,
                    fingerprint=cand_fp,
                    title=cand_title,
                    file_path=cand_file,
                    rule_id=cand_rule,
                    cwe=cand_cwe,
                    asset_identifier=cand_asset,
                )
                if dup is not None:
                    matched_ref = str(
                        dup.get("matched_remote_report_id")
                        or dup.get("matched_draft_id")
                        or dup.get("matched_fingerprint")
                        or ""
                    )
                    reason = f"duplicate_in_sqlite:{dup['reason']}:{matched_ref}"
                    rejected.append({"finding": f_item, "reason": reason, "duplicate_match": dup})
                    if not dry_run:
                        self.dedup_db.record_dedup_event(
                            "finding_skipped",
                            campaign.handle,
                            cand_title or cand_file or cand_fp,
                            matched_id=matched_ref,
                            reason=str(dup.get("reason") or ""),
                        )
                    continue
                deduped_eligible.append(f_item)
            eligible = deduped_eligible

        # Pre-draft public GitHub issue / PR / GHSA / local git log duplicate check
        if eligible:
            from engine.freshness_watcher import check_public_issue_duplicates

            default_gh_repo = str(github_repo or "").strip()
            if not default_gh_repo:
                for cand_repo in list((campaign.policy_rules or {}).get("in_scope_repos") or []) + list(
                    campaign.in_scope_assets or []
                ):
                    pair = _extract_repo_slug_from_url(str(cand_repo))
                    if pair is not None:
                        default_gh_repo = pair[1]
                        break

            default_cache_p = Path(public_issue_cache_db) if public_issue_cache_db is not None else (
                self.output_dir / "public_issue_dedup_cache.db"
            )
            eff_cache_arg: Optional[Path] = (
                default_cache_p if (not dry_run or default_cache_p.is_file()) else None
            )

            non_pub_dup_eligible: List[Dict[str, Any]] = []
            for f_item in eligible:
                item_repo = str(f_item.get("github_repo") or f_item.get("repo") or "").strip()
                if not item_repo:
                    pair = _extract_repo_slug_from_url(str(f_item.get("asset_identifier") or ""))
                    item_repo = pair[1] if pair is not None else default_gh_repo
                pub_dup = check_public_issue_duplicates(
                    item_repo,
                    f_item,
                    allow_network=bool(allow_network_dup_check and not dry_run),
                    cache_db_path=eff_cache_arg,
                    local_repo_path=repo_path,
                )
                dup_st_pub = str(pub_dup.get("duplicate_check_status") or "CLEAR")
                if pub_dup.get("is_duplicate") or dup_st_pub != "CLEAR":
                    reason_tag = f"public_issue_duplicate:{dup_st_pub}"
                    rejected.append(
                        {
                            "rule_id": f_item.get("rule_id"),
                            "reason": reason_tag,
                            "public_issue_dedup": pub_dup,
                        }
                    )
                    if not dry_run:
                        held_draft = build_hackerone_report_draft(
                            f_item,
                            campaign,
                            include_ai_disclosure=include_ai_disclosure,
                            cool_off_mode=eff_cool_off,
                            repo_path=repo_path,
                            policy_rules=rules_obj,
                            enable_intelligent_llm=False,
                            dry_run=dry_run,
                        )
                        held_draft.recommended_route = "duplicate_risk_hold"
                        held_draft.duplicate_check_status = dup_st_pub
                        self.ticket_store.upsert_draft(
                            held_draft,
                            state="duplicate_risk_hold",
                            program_name=campaign.name,
                            offers_bounties=campaign.offers_bounties,
                            reason=f"{reason_tag}: {'; '.join(pub_dup.get('matched_refs') or [])[:180]}",
                            duplicate_check_status=dup_st_pub,
                        )
                    continue
                non_pub_dup_eligible.append(
                    {**f_item, "_public_issue_dedup": pub_dup}
                )
            eligible = non_pub_dup_eligible

        # Precision STRIDE + Cash EV calibration pass
        program_meta: Dict[str, Any] = {
            "offers_bounties": True if campaign.offers_bounties else True,
            "in_scope_repos": list((campaign.policy_rules or {}).get("in_scope_repos") or []),
        }
        tracked_progs = {p["handle"]: p for p in self.ticket_store.list_bounty_programs(bounties_only=False, limit=200)}
        if campaign.handle in tracked_progs:
            program_meta.update(tracked_progs[campaign.handle])

        cash_filtered: List[Tuple[Dict[str, Any], Optional[Dict[str, Any]]]] = []
        cash_held: List[Dict[str, Any]] = []
        if cash_tune:
            from engine.cash_bounty_tuner import score_finding_cash_ev

            prior_sigs = self.ticket_store.list_report_signatures(program_handle=campaign.handle)
            for f_item in eligible:
                cand_fp = str(f_item.get("_h1_fingerprint") or compute_finding_fingerprint(f_item, campaign.handle))
                cand_draft_id = f"H1-{campaign.handle.upper()}-{cand_fp[:8].upper()}"
                filtered_sigs = [s for s in prior_sigs if str(s.get("draft_id") or "") != cand_draft_id]
                ev_res = score_finding_cash_ev(
                    f_item,
                    program_meta={**program_meta, "handle": campaign.handle},
                    stride_model=stride_model,
                    policy_text=campaign.policy_text,
                    cool_off_active=eff_cool_off,
                    allow_network_dup_check=allow_network_dup_check,
                    prior_signatures=filtered_sigs,
                    local_repo_path=str(repo_path) if repo_path else None,
                    dry_run=dry_run,
                    rl_priors=eff_rl_priors,
                )
                ev_dict = ev_res.to_dict()
                verdict = str((ev_dict.get("stride_verdict") or {}).get("verdict") or "")
                dup_st = str((ev_dict.get("duplicate_risk") or {}).get("status") or "")
                if verdict in ("DOCUMENTED_AS_DESIGNED", "BOUNDARY_NOT_CROSSED", "HARDENING_CANDIDATE_NOT_BOUNTY") or dup_st in (
                    "UPSTREAM_MATCH_FOUND",
                    "HOLD_CROSS_REPORT_DUPLICATE",
                    "HOLD_LIKELY_PATCHED_UPSTREAM",
                ):
                    reason_tag = f"cash_tuner_{ev_res.target_ticket_state}"
                    rejected.append({"rule_id": f_item.get("rule_id"), "reason": reason_tag, "cash_ev": ev_dict})
                    cash_held.append({"rule_id": f_item.get("rule_id"), "state": ev_res.target_ticket_state, "cash_ev": ev_dict})
                    if not dry_run:
                        held_draft = build_hackerone_report_draft(
                            f_item,
                            campaign,
                            include_ai_disclosure=include_ai_disclosure,
                            cool_off_mode=eff_cool_off,
                            repo_path=repo_path,
                            ev_dict=ev_dict,
                            policy_rules=rules_obj,
                            enable_intelligent_llm=False,
                            dry_run=dry_run,
                        )
                        held_draft.cash_ev_usd = ev_res.cash_ev_usd
                        held_draft.expected_payout_usd = ev_res.expected_payout_usd
                        held_draft.p_valid = ev_res.p_valid
                        held_draft.p_duplicate = ev_res.p_duplicate
                        held_draft.stride_category = str((ev_dict.get("stride_verdict") or {}).get("stride_category") or "")
                        held_draft.stride_boundary_verdict = verdict
                        held_draft.required_runtime = str((ev_dict.get("runtime_poc") or {}).get("required_runtime") or "")
                        held_draft.poc_verified_runtime = bool((ev_dict.get("runtime_poc") or {}).get("poc_verified_runtime"))
                        held_draft.recommended_route = ev_res.recommended_route
                        self.ticket_store.upsert_draft(
                            held_draft,
                            state=ev_res.target_ticket_state,
                            program_name=campaign.name,
                            offers_bounties=campaign.offers_bounties,
                            reason=reason_tag,
                            target_boundary=str((ev_dict.get("stride_verdict") or {}).get("target_boundary") or ""),
                            duplicate_check_status=dup_st,
                        )
                    continue
                cash_filtered.append((f_item, ev_dict))
            # Rank remaining drafts strictly by Cash EV descending and enforce requested max_reports cap
            cash_filtered.sort(
                key=lambda pair: (
                    0 if bool(((pair[1] or {}).get("runtime_poc") or {}).get("poc_verified_runtime")) else 1,
                    -float((pair[1] or {}).get("cash_ev_usd") or 0.0),
                )
            )
            cash_filtered = cash_filtered[:final_report_cap]
        else:
            cash_filtered = [(f_item, None) for f_item in eligible]

        if not dry_run:
            self.output_dir.mkdir(parents=True, exist_ok=True)

        bundle_path = self.output_dir / f"hackerone_port_bundle_{campaign.handle}.json"
        drafts: List[HackerOneReportDraft] = []
        for f_item, ev_dict in cash_filtered:
            draft = build_hackerone_report_draft(
                f_item,
                campaign,
                include_ai_disclosure=include_ai_disclosure,
                cool_off_mode=eff_cool_off,
                repo_path=repo_path,
                ev_dict=ev_dict,
                policy_rules=rules_obj,
                enable_intelligent_llm=enable_intelligent_llm,
                llm_synthesizer_fn=llm_synthesizer_fn,
                dry_run=dry_run,
            )
            ticket_state = "held_cool_off" if eff_cool_off else "draft_local"
            target_boundary = ""
            dup_status = ""
            poc_cmd = ""
            if ev_dict:
                sv = ev_dict.get("stride_verdict") or {}
                rp = ev_dict.get("runtime_poc") or {}
                dr = ev_dict.get("duplicate_risk") or {}
                draft.cash_ev_usd = float(ev_dict.get("cash_ev_usd") or 0.0)
                draft.expected_payout_usd = float(ev_dict.get("expected_payout_usd") or 0.0)
                draft.p_valid = float(ev_dict.get("p_valid") or 0.0)
                draft.p_duplicate = float(ev_dict.get("p_duplicate") or 0.0)
                draft.stride_category = str(sv.get("stride_category") or "")
                draft.stride_boundary_verdict = str(sv.get("verdict") or "")
                draft.required_runtime = str(rp.get("required_runtime") or "")
                draft.poc_verified_runtime = bool(rp.get("poc_verified_runtime")) or bool(draft.poc_verified_runtime)
                draft.recommended_route = str(ev_dict.get("recommended_route") or "")
                target_boundary = str(sv.get("target_boundary") or "")
                dup_status = str(dr.get("status") or "")
                draft.duplicate_check_status = dup_status
                poc_cmd = str(rp.get("recommended_command") or "")
                if draft.epistemic_status == EpistemicStatus.UNRESOLVED.value or not draft.poc_verified_runtime:
                    ticket_state = "needs_live_poc"
                elif eff_cool_off:
                    ticket_state = "held_cool_off"
                else:
                    ticket_state = "ready_to_submit"
            elif draft.epistemic_status == EpistemicStatus.UNRESOLVED.value:
                ticket_state = "needs_live_poc"

            # Defense-in-depth R3 check before creating any local .md, bundle JSON, or ticket
            r3_draft_res = evaluate_taint_and_runtime_poc_gate(
                draft,
                repo_path=repo_path or draft.repo_path or None,
                file_path=draft.file_path or str(f_item.get("file_path") or f_item.get("file") or ""),
                line_number=draft.line_number or int(f_item.get("line_number") or f_item.get("line") or 0),
                verification_meta=(
                    f_item.get("verification_meta")
                    if isinstance(f_item.get("verification_meta"), dict)
                    else None
                ),
                poc_transcript=draft.poc_transcript,
            )
            if not r3_draft_res["passed"]:
                rejected.append(
                    {
                        "rule_id": f_item.get("rule_id"),
                        "reason": r3_draft_res["rejection_code"],
                        "r3_reason": r3_draft_res["reason"],
                        "r3_gate": r3_draft_res,
                    }
                )
                continue

            # Propagate real upstream git freshness flag onto draft & run Lean 4 DraftQualityGate
            raw_synced_flag = f_item.get("target_synced_to_latest_upstream")
            if raw_synced_flag is None:
                raw_synced_flag = f_item.get("_autohunt_synced_to_latest")
            if f_item.get("is_stale_checkout") is True or f_item.get("stale_checkout") is True:
                synced_latest = False
            elif raw_synced_flag is not None:
                synced_latest = bool(raw_synced_flag)
            else:
                synced_latest = True
            draft.target_synced_to_latest_upstream = synced_latest

            if enforce_lean4_draft_gate:
                try:
                    from engine.lean_formal_verifier import (
                        _default_lean4_dir,
                        _python_draft_gate_reasons,
                        _resolve_lake_binary,
                        build_draft_gate_facts,
                        verify_draft_quality_with_lean4,
                    )

                    ps_violates_schema = False
                    if active_program_schema is not None:
                        try:
                            from engine.program_scope_schema import evaluate_finding_against_program_schema

                            ps_l4_v = evaluate_finding_against_program_schema(
                                active_program_schema,
                                {
                                    **f_item,
                                    "program_handle": draft.program_handle,
                                    "title": draft.title,
                                    "description": f"{f_item.get('description', '')}\n{draft.vulnerability_information[:1200]}",
                                    "cwe": draft.weakness_cwe,
                                    "severity": draft.severity_rating,
                                    "asset_identifier": draft.asset_identifier,
                                    "file_path": draft.file_path or str(f_item.get("file_path") or f_item.get("file") or ""),
                                    "poe_level": draft.poe_level,
                                    "epistemic_status": draft.epistemic_status,
                                    "poc_verified_runtime": bool(draft.poc_verified_runtime),
                                    "target_synced_to_latest_upstream": synced_latest,
                                },
                            )
                            ps_violates_schema = not ps_l4_v.allowed
                        except Exception:  # noqa: BLE001
                            ps_violates_schema = True

                    lean_cand = {
                        "matched_structured_scope": draft.scope_match_status != "out_of_scope",
                        "eligible_for_submission": True,
                        "explicitly_out_of_scope": draft.scope_match_status == "out_of_scope",
                        "program_schema_parsed": active_program_schema is not None,
                        "violates_program_schema_rule": ps_violates_schema,
                        "epistemic_status": draft.epistemic_status,
                        "evidence_lane": draft.evidence_lane,
                        "poe_level": draft.poe_level,
                        "claimed_poe_level": draft.poe_level,
                        "poc_verified_runtime": bool(draft.poc_verified_runtime),
                        "has_runtime_boundary_test": bool(
                            draft.poc_verified_runtime
                            or str(draft.epistemic_status or "").upper() == EpistemicStatus.PROVEN_RUNTIME.value
                        ),
                        "verification_backend": draft.verification_backend or str(f_item.get("verification_backend") or ""),
                        "poc_transcript": draft.poc_transcript or str(f_item.get("poc_transcript") or ""),
                        "taint_path": draft.taint_path or str(f_item.get("taint_path") or ""),
                        "attacker_entry_point": draft.attacker_entry_point or str(f_item.get("attacker_entry_point") or ""),
                        "trust_boundary": draft.trust_boundary or str(f_item.get("trust_boundary") or ""),
                        "sink_expression": draft.sink_expression or str(f_item.get("sink_expression") or ""),
                        "title": draft.title,
                        "description": f"{f_item.get('description', '')}\n{draft.vulnerability_information[:1200]}",
                        "file_path": draft.file_path or str(f_item.get("file_path") or f_item.get("file") or ""),
                        "cwe": draft.weakness_cwe,
                        "program_handle": draft.program_handle,
                        "target_synced_to_latest_upstream": synced_latest,
                        "git_pull_status": str(f_item.get("git_pull_status") or ""),
                        "auto_submit_forbidden": True,
                        "submission_allowed": False,
                        "requires_archive": False,
                        "archive_present": True,
                        "archive_referenced_in_body": True,
                        "is_duplicate_intent": False,
                        "reports_dir": str(reports_root),
                        "discovered_rules": discovered_email_rules,
                    }
                    lean_dir_default = _default_lean4_dir()
                    use_live_kernel = bool(
                        require_lean4_kernel
                        or (
                            not dry_run
                            and str(draft.epistemic_status or "").upper() == EpistemicStatus.PROVEN_RUNTIME.value
                            and bool(_resolve_lake_binary(lean_dir_default))
                        )
                    )
                    if use_live_kernel:
                        lean_res = verify_draft_quality_with_lean4(lean_cand, lean_dir=lean_dir_default)
                    else:
                        l4_facts = build_draft_gate_facts(lean_cand)
                        l4_reasons = _python_draft_gate_reasons(l4_facts)
                        lean_res = {
                            "passed": len(l4_reasons) == 0,
                            "kernel_checked": False,
                            "fallback_mirror": True,
                            "theorem": "DraftQualityGate.draft_gate_sound",
                            "reasons": l4_reasons,
                            "facts": l4_facts,
                        }
                    draft.lean4_draft_gate = lean_res
                    hard_block_reasons = {
                        "deprecated_sdk_or_asset",
                        "program_testing_freeze_active",
                        "stale_checkout_not_synced_to_latest",
                        "helper_returns_string_no_deployed_sink",
                        "unchained_open_redirect_ineligible",
                        "offline_outbound_path_rewrite_no_live_authz_impact",
                        "explicitly_out_of_scope",
                        "missing_program_scope_schema",
                        "violates_program_scope_schema_rule",
                    }
                    hit_hard_blocks = [r for r in (lean_res.get("reasons") or []) if r in hard_block_reasons]
                    if hit_hard_blocks or (require_lean4_kernel and not lean_res.get("passed")):
                        rejected.append(
                            {
                                "rule_id": f_item.get("rule_id"),
                                "reason": f"blocked_lean4_draft_gate:{','.join(hit_hard_blocks or list(lean_res.get('reasons') or ['rejected']))}",
                                "lean4_draft_gate": lean_res,
                            }
                        )
                        continue
                except Exception as l4_exc:
                    if require_lean4_kernel:
                        rejected.append(
                            {
                                "rule_id": f_item.get("rule_id"),
                                "reason": f"blocked_lean4_draft_gate_error:{type(l4_exc).__name__}",
                            }
                        )
                        continue

            # Evaluate zero-violation pre-submit gate on every created draft
            raw_ps_verdict = str(
                (f_item.get("parser_sink_verdict") or {}).get("verdict", "")
                if isinstance(f_item.get("parser_sink_verdict"), dict)
                else f_item.get("parser_sink_verdict") or ""
            )
            sub_gate = evaluate_hackerone_submission_violations(
                draft,
                cool_off_mode=eff_cool_off,
                draft_only=eff_cool_off,
                policy_rules=rules_obj,
                submitted_fingerprints=sorted(ledger.get("submitted_fingerprints") or []),
                duplicate_check_status=dup_status,
                parser_sink_verdict=raw_ps_verdict,
                rl_priors=eff_rl_priors,
                require_runtime_poc=True,
                reports_dir=reports_root,
                program_schema=active_program_schema,
            )
            draft.submission_eligible = sub_gate.can_submit
            draft.submission_violation_count = sub_gate.violation_count
            draft.submission_violations = list(sub_gate.violations)
            draft.submission_gate = sub_gate.to_dict()

            safe_rule = re.sub(r"[^A-Za-z0-9_.-]+", "_", draft.source_rule_id)[:48]
            md_file = self.output_dir / f"{campaign.handle}_{safe_rule}_{draft.fingerprint[:8]}.md"
            if not dry_run:
                cool_off_banner = (
                    "> **[DRAFT ONLY — COOL-OFF ACTIVE]**: Do NOT submit during your HackerOne cool-off period. "
                    "Saved locally for review / safe on-site Draft staging only.\n\n"
                    if eff_cool_off
                    else ""
                )
                unresolved_banner = (
                    "> **[LOCAL REVIEW DRAFT — NEEDS LIVE RUNTIME PoC]**: Static independent-oracle candidate "
                    "(`epistemic_status=UNRESOLVED`). Blocked from automated HackerOne submission by the "
                    "14-check Zero-Violation Gate until a deterministic Level 3 live runtime PoC is attached.\n\n"
                    if draft.epistemic_status == EpistemicStatus.UNRESOLVED.value
                    else ""
                )
                cash_meta_lines = (
                    f"- **Cash EV / Expected Payout**: `${draft.cash_ev_usd:.2f}` (gross `${draft.expected_payout_usd:.2f}`, "
                    f"`p_valid={draft.p_valid:.2f}`, `p_dup={draft.p_duplicate:.2f}`, route=`{draft.recommended_route}`)\n"
                    f"- **Precision STRIDE**: `{draft.stride_category}` — `{draft.stride_boundary_verdict}` (`{target_boundary}`)\n"
                    f"- **Runtime PoE**: `verified={draft.poc_verified_runtime}` (`runtime={draft.required_runtime}`, cmd=`{poc_cmd}`)\n"
                    if ev_dict
                    else ""
                )
                gate_meta_line = (
                    f"- **Zero-Violation Submission Gate**: `can_submit={sub_gate.can_submit}` "
                    f"(`violations={sub_gate.violation_count}`, `{sub_gate.summary}`)\n"
                )
                md_doc = (
                    f"# {draft.title}\n\n"
                    f"{cool_off_banner}"
                    f"{unresolved_banner}"
                    f"- **HackerOne Program**: `{draft.program_handle}` ({draft.submit_url})\n"
                    f"- **Severity**: `{draft.severity_rating.upper()}`\n"
                    f"- **Weakness**: `{draft.weakness_cwe}`\n"
                    f"- **Epistemic Status**: `{draft.epistemic_status}`\n"
                    f"{cash_meta_lines}"
                    f"{gate_meta_line}"
                    f"- **Asset**: `{draft.asset_identifier}` (`scope={draft.scope_match_status}`)\n"
                    f"- **RFCHunt Evidence Lane**: `{draft.evidence_lane}` (`poe_level={draft.poe_level}`)\n\n"
                    f"{draft.vulnerability_information}\n\n"
                    f"## Security Impact\n{draft.impact}\n"
                )
                md_file.write_text(md_doc, encoding="utf-8")
                draft.markdown_path = str(md_file)
                self.ticket_store.upsert_draft(
                    draft,
                    state=ticket_state,
                    bundle_path=str(bundle_path),
                    program_name=campaign.name,
                    offers_bounties=campaign.offers_bounties,
                    reason="saved_locally_under_cool_off" if eff_cool_off else f"saved_locally_{ticket_state}",
                    target_boundary=target_boundary,
                    duplicate_check_status=dup_status,
                )
                if self.dedup_db is not None:
                    self.dedup_db.record_drafted_finding(
                        fingerprint=draft.fingerprint,
                        program=draft.program_handle,
                        draft_id=draft.draft_id,
                        title=draft.title,
                        asset_identifier=draft.asset_identifier,
                        file_path=str(f_item.get("file_path") or f_item.get("file") or ""),
                        line=int(f_item.get("line_number") or f_item.get("line") or 0),
                        rule_id=draft.source_rule_id,
                        cwe=draft.weakness_cwe,
                        severity=draft.severity_rating,
                        delivery_mode="local_md",
                        draft_url=draft.submit_url,
                        markdown_path=draft.markdown_path,
                    )
            else:
                draft.markdown_path = f"[dry-run] {md_file}"
            drafts.append(draft)

        browser_result: Optional[Dict[str, Any]] = None
        browser_submissions: List[Dict[str, Any]] = []
        if use_browser or save_draft_on_site or (submit_if_no_violations and not submit_api):
            browser_result = self.browser_porter.run_hitl_browser_session(
                campaign,
                drafts,
                search_query=query,
                cool_off_mode=eff_cool_off,
                save_draft_on_site=bool(save_draft_on_site),
                submit_if_no_violations=bool(submit_if_no_violations and not submit_api),
                hitl_approved=bool(hitl_approved),
                policy_rules=rules_obj,
                submitted_fingerprints=sorted(ledger.get("submitted_fingerprints") or []),
                rl_priors=eff_rl_priors,
                dry_run=dry_run,
                wait_for_human_fn=wait_for_human_fn,
            )
            if not dry_run and isinstance(browser_result, dict):
                draft_by_id = {d.draft_id: d for d in drafts}
                for fd in browser_result.get("filled_drafts") or []:
                    d_id = str(fd.get("draft_id") or "")
                    if not d_id:
                        continue
                    if fd.get("submitted_via_browser"):
                        d_obj = draft_by_id.get(d_id)
                        rem_id = str(fd.get("remote_report_id") or "")
                        if d_obj is not None:
                            self._save_ledger_record(d_obj, delivery_mode="hackerone_browser_submit_button", remote_id=rem_id)
                        self.ticket_store.transition_state(
                            d_id,
                            "submitted",
                            reason="submitted_via_zero_violation_browser_submit_button",
                            remote_report_id=rem_id,
                        )
                        browser_submissions.append(
                            {
                                "draft_id": d_id,
                                "remote_id": rem_id,
                                "status": "submitted",
                                "delivery_mode": "hackerone_browser_submit_button",
                            }
                        )
                    elif fd.get("site_draft_saved"):
                        self.ticket_store.transition_state(
                            d_id,
                            "draft_saved_on_site",
                            reason="saved_on_hackerone_via_save_draft_button_never_submitted",
                            site_draft_saved=True,
                        )
                    elif fd.get("site_draft_status") == "blocked_by_site_cool_off_banner_local_draft_preserved":
                        self.ticket_store.transition_state(
                            d_id,
                            "held_cool_off",
                            reason="site_cool_off_banner_blocked_form_local_draft_preserved",
                            site_draft_saved=False,
                        )

        api_submissions: List[Dict[str, Any]] = []
        if submit_api:
            for d in drafts:
                if submit_if_no_violations and not d.submission_eligible:
                    api_submissions.append(
                        {
                            "draft_id": d.draft_id,
                            "status": "blocked_by_submission_violations",
                            "submitted": False,
                            "submission_gate": d.submission_gate,
                        }
                    )
                    continue
                resp = self.api_client.submit_report_api(
                    d,
                    hitl_approved=hitl_approved,
                    cool_off_mode=eff_cool_off,
                    draft_only=eff_cool_off,
                    policy_rules=rules_obj,
                    submitted_fingerprints=sorted(ledger.get("submitted_fingerprints") or []),
                    rl_priors=eff_rl_priors,
                    dry_run=dry_run,
                )
                if dry_run:
                    api_submissions.append(resp)
                else:
                    remote_id = str((resp.get("data") or {}).get("id") or resp.get("report_id") or "")
                    eff_rid = remote_id or d.draft_id
                    r_url = f"{HACKERONE_BASE_URL}/reports/{eff_rid}"
                    self._save_ledger_record(d, delivery_mode="hackerone_api_v1", remote_id=remote_id)
                    eff_rid = remote_id or d.draft_id
                    r_url = f"{HACKERONE_BASE_URL}/reports/{eff_rid}"
                    self.ticket_store.transition_state(
                        d.draft_id,
                        "submitted",
                        reason="submitted_via_hitl_hackerone_api_v1",
                        remote_report_id=remote_id,
                    )
                    if self.dedup_db is not None:
                        self.dedup_db.record_drafted_finding(
                            fingerprint=d.fingerprint,
                            program=d.program_handle,
                            draft_id=d.draft_id,
                            title=d.title,
                            asset_identifier=d.asset_identifier,
                            rule_id=d.source_rule_id,
                            cwe=d.weakness_cwe,
                            severity=d.severity_rating,
                            delivery_mode="hackerone_api_v1",
                            remote_report_id=(int(remote_id) if remote_id.isdigit() else None),
                            draft_url=r_url,
                            markdown_path=d.markdown_path,
                        )
                    api_submissions.append(
                        {
                            "draft_id": d.draft_id,
                            "remote_id": remote_id,
                            "report_url": r_url,
                            "status": "submitted",
                        }
                    )

        draft_dicts: List[Dict[str, Any]] = []
        report_urls: List[str] = []
        sub_url_by_draft = {
            str(s.get("draft_id") or ""): str(s.get("report_url") or "")
            for s in api_submissions
            if isinstance(s, dict) and s.get("report_url")
        }
        for d in drafts:
            d_dict = d.to_dict()
            r_url = sub_url_by_draft.get(d.draft_id) or f"{HACKERONE_BASE_URL}/reports/{d.draft_id}"
            d_dict["report_url"] = r_url
            draft_dicts.append(d_dict)
            report_urls.append(r_url)

        site_saved_count = int((browser_result or {}).get("site_drafts_saved", 0) or 0)
        zero_violation_drafts_count = sum(1 for d in drafts if d.submission_eligible)
        signal_shield_suppressed_count = sum(
            1
            for rj in rejected
            if isinstance(rj, dict) and rj.get("reason") == "informative_prevented_formal_signal_shield"
        )
        result = {
            "status": "dry_run_completed" if dry_run else "completed",
            "dry_run": bool(dry_run),
            "cool_off_mode": eff_cool_off,
            "draft_only_enforced": eff_cool_off,
            "save_draft_on_site": bool(save_draft_on_site),
            "submit_if_no_violations": bool(submit_if_no_violations),
            "cash_tune_enforced": bool(cash_tune),
            "anti_slop_gate_enforced": True,
            "program_scope_schema_enforced": True,
            "program_scope_schema": (
                active_program_schema.to_summary_dict()
                if active_program_schema is not None and hasattr(active_program_schema, "to_summary_dict")
                else None
            ),
            "epistemic_gate_enforced": bool(strict_epistemic),
            "signal_filter_enforced": bool(enforce_signal_filter),
            "min_severity_enforced": effective_min_sev,
            "pre_hunt_email_rl": pre_hunt_rl,
            "gmail_h1_rl_priors": eff_rl_priors,
            "final_submit_requires_hitl": True,
            "campaign": campaign.to_dict(),
            "policy_rules": campaign.policy_rules,
            "matching_campaigns": [c.to_dict() for c in matches],
            "eligible_drafts_count": len(drafts),
            "zero_violation_drafts_count": zero_violation_drafts_count,
            "local_drafts_saved": 0 if dry_run else len(drafts),
            "site_drafts_saved": site_saved_count,
            "rejected_findings_count": len(rejected),
            "signal_shield_suppressed_count": signal_shield_suppressed_count,
            "cash_held_count": len(cash_held),
            "drafts": draft_dicts,
            "rejected": rejected,
            "browser_session": browser_result,
            "browser_submissions": browser_submissions,
            "api_submissions": api_submissions,
            "ticket_db_path": f"[dry-run] {self.ticket_store.db_path}" if dry_run else str(self.ticket_store.db_path),
            "ticket_state_summary": self.ticket_store.get_state_summary(),
            "report_url": report_urls[0] if report_urls else None,
            "report_urls": report_urls,
            "bundle_path": f"[dry-run] {bundle_path}" if dry_run else (str(bundle_path) if drafts else ""),
            "generated_at": _utc_now_iso(),
        }
        if not dry_run and drafts:
            bundle_path.write_text(json.dumps(result, indent=2), encoding="utf-8")
        return result

    def submit_draft_if_clean(
        self,
        draft: HackerOneReportDraft,
        *,
        campaign: Optional[HackerOneCampaign] = None,
        delivery_mode: str = "api",
        hitl_approved: bool = False,
        cool_off_mode: bool = False,
        policy_rules: Optional[HackerOnePolicyRules] = None,
        duplicate_check_status: str = "",
        parser_sink_verdict: str = "",
        rl_priors: Optional[Dict[str, Any]] = None,
        require_runtime_poc: bool = True,
        evidence_tier: Optional[int] = None,
        dry_run: bool = False,
        wait_for_human_fn: Optional[Callable[[str], str]] = None,
    ) -> Dict[str, Any]:
        """Unconditionally forbidden under Draft-Only HITL Law."""
        raise PermissionError(
            "Draft-Only HITL Law: automated HackerOne report submission is strictly forbidden. "
            "Stage draft and click Submit Report manually in the browser."
        )


class HackerOneAutonomousRunner:
    """
    Policy-Aware Autonomous HackerOne Campaign & Audit Orchestrator (`--hackerone --hackerone-auto`):
      1. Human logs in once (Browser HITL Checkpoint 1 or HackerOne API v1 credentials).
      2. Discovers open campaigns and reads each program's Policy & Structured Scope.
      3. Enforces HackerOne's 3-Tier RoE compliance matrix:
         - Tier 1 (`explicitly_prohibited`): BLOCKS all live automated scanning to preserve Safe Harbor.
         - Tier 2 (`permitted_with_limits_and_attribution`): Configures `TokenBucketRateLimiter(max_rps)`
           and required custom attribution headers (`X-HackerOne: <username>`) + `no_out_of_scope_redirects=True`.
         - Tier 3 (`in_scope_only`): Restricts audits strictly to in-scope assets.
      4. Autonomously runs read-only white-box RFCHunt `--all` (+ `--phi` if enabled) on in-scope
         open-source `SOURCE_CODE` git repos inside an isolated temporary directory (or local `repo_path`).
         Live remote host checks require BOTH policy compliance AND explicit human approval.
      5. Filters findings through the Anti-Slop PoC Gate + `<ZK_PII:TYPE:HASH8>` redaction and
         pre-fills HackerOne drafts up to the final human Submit click.
    """

    def __init__(
        self,
        *,
        porter: Optional[HackerOnePorter] = None,
        output_dir: str = "reports/hackerone",
        workspace_root: Optional[Path] = None,
    ) -> None:
        self.porter = porter or HackerOnePorter(output_dir=output_dir, workspace_root=workspace_root)
        self.output_dir = self.porter.output_dir

    @staticmethod
    def _shallow_clone_repo(repo_url: str, dst_dir: Path) -> Path:
        safe_url = validate_source_repo_url(repo_url)
        repo_slug = safe_url.rstrip("/").split("/")[-1]
        clone_dir = dst_dir / re.sub(r"[^A-Za-z0-9._-]+", "_", repo_slug)
        from engine.host_containment import silent_subprocess_run

        proc = silent_subprocess_run(
            ["git", "clone", "--depth", "1", "--no-tags", safe_url, str(clone_dir)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=None,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"git clone failed for {safe_url}: {(proc.stderr or proc.stdout)[:300]}")
        return clone_dir

    def _audit_and_verify_repo(
        self,
        repo_dir: Path,
        *,
        camp: HackerOneCampaign,
        rules: HackerOnePolicyRules,
        enable_phi_scan: bool,
        enable_ensemble: bool,
        scan_depth: int = 100,
        max_verify_candidates: int = 25,
        poe_local_fallback: bool = True,
    ) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
        """
        Runs full-depth unified static/ensemble scanning, Deep Repo Audit
        trust-boundary review, Container/Local-Sandbox POE==3 verification, and
        multi-language evidence verification against an in-scope local repository
        before HackerOne eligibility filtering.
        """
        from engine.mantis_integrator import run_unified_all_scans

        scan_out_dir = self.output_dir / f"auto_audit_{camp.handle}"
        h1_program_meta = {
            "handle": camp.handle,
            "name": camp.name,
            "offers_bounties": camp.offers_bounties,
            "policy_text": camp.policy_text,
            "in_scope_repos": list(rules.in_scope_repos),
        }
        scan_res = run_unified_all_scans(
            repo=str(repo_dir),
            depth=max(1, min(100, int(scan_depth or 100))),
            reports_dir=str(scan_out_dir),
            enable_external_scanners=False,
            enable_phi_scan=enable_phi_scan,
            enable_ensemble=enable_ensemble,
            auto_install_tools=False,
            include_models=False,
            custom_headers=list(rules.required_headers),
            user_agent=rules.required_user_agent,
            max_rps=rules.max_rps,
            scan_profile="hackerone",
            program_meta=h1_program_meta,
            policy_text=camp.policy_text,
            _skip_pre_hunt_rl_sync=True,
        )
        primary: List[Dict[str, Any]] = list(scan_res.get("verified_exploits") or []) + list(
            scan_res.get("deterministic_static_findings") or []
        )
        # Also include any escalated multi-hop ARTEX chains with HIGH/CRITICAL potential impact
        seen_ids = {id(x) for x in primary}
        for item in (scan_res.get("findings") or []):
            if not isinstance(item, dict) or id(item) in seen_ids:
                continue
            pot = str(item.get("potential_impact") or "").strip().upper()
            if (item.get("chain_steps") or item.get("low_medium_chain_escalation")) and pot in ("HIGH", "CRITICAL"):
                primary.append(item)
                seen_ids.add(id(item))

        telemetry: Dict[str, Any] = {
            "scan_depth": max(1, min(100, int(scan_depth or 100))),
            "phi_findings": int((scan_res.get("engines") or {}).get("phi_scanner", {}).get("total_findings", 0)),
            "deep_audit_trust_files": 0,
            "deep_audit_findings": 0,
            "poe_status": "skipped",
            "poe_verified_count": 0,
            "evidence_reproduced_count": 0,
        }

        # Stage 2: Deep Repo Audit Trust-Boundary Review
        try:
            from engine.deep_repo_audit import run_deep_repo_audit

            deep_rep = run_deep_repo_audit(
                repo_dir,
                output_dir=scan_out_dir,
                enable_live_proxy_fuzz=False,
                enable_trust_boundary_review=True,
                enable_coverage_fuzz=False,
                approval_mode="policy",
                scan_profile="hackerone",
            )
            tb_dict = deep_rep.trust_boundary_review if isinstance(deep_rep.trust_boundary_review, dict) else {}
            telemetry["deep_audit_trust_files"] = int(tb_dict.get("files_reviewed", 0) or 0)
            if deep_rep.findings:
                telemetry["deep_audit_findings"] = len(deep_rep.findings)
                primary.extend(deep_rep.findings)
        except Exception as da_exc:
            telemetry["deep_audit_error"] = str(da_exc)

        # Stage 3: Container / Local OS-Sandboxed POE==3 Verification on prioritized production candidates
        if primary:
            try:
                from engine.poe_container_verifier import ContainerPOEVerifier

                poe_verifier = ContainerPOEVerifier(
                    allow_local_sandbox_fallback=bool(poe_local_fallback),
                )
                poe_batch = poe_verifier.verify_findings(
                    primary,
                    repo_path=str(repo_dir),
                    max_candidates=max(1, int(max_verify_candidates or 25)),
                    scan_profile="hackerone",
                )
                telemetry["poe_status"] = poe_batch.status
                telemetry["poe_verified_count"] = int(poe_batch.verified_poe3_count)
                if poe_batch.results:
                    primary = ContainerPOEVerifier.apply_verifications_to_findings(
                        primary,
                        poe_batch.results,
                        drop_false_positives=False,
                    )
            except Exception as poe_exc:
                telemetry["poe_error"] = str(poe_exc)

            # Stage 4: Multi-Language Evidence-Producing Verification Ladder (Hypothesis, fast-check, etc.)
            try:
                from engine.evidence_verifiers import verify_findings_with_evidence_ladder

                ev_batch = verify_findings_with_evidence_ladder(
                    primary,
                    repo_path=str(repo_dir),
                    max_candidates=max(1, int(max_verify_candidates or 25)),
                    scan_profile="hackerone",
                )
                primary = list(ev_batch.get("findings") or primary)
                telemetry["evidence_reproduced_count"] = int(ev_batch.get("reproduced_runtime_count", 0) or 0)
            except Exception as ev_exc:
                telemetry["evidence_verifier_error"] = str(ev_exc)

        telemetry["primary_findings"] = len(primary)
        telemetry["proven_runtime_count"] = sum(
            1
            for f in primary
            if str(f.get("epistemic_status") or "").strip().upper() == EpistemicStatus.PROVEN_RUNTIME.value
        )
        return primary, telemetry

    def run_campaign_workflow(
        self,
        *,
        program_handle: Optional[str] = None,
        query: str = "",
        max_programs: int = 2,
        local_repo_path: Optional[str] = None,
        policy_text_override: str = "",
        structured_scopes_override: Optional[Sequence[Dict[str, Any]]] = None,
        researcher_username: str = "",
        use_api: bool = False,
        use_browser: bool = False,
        enable_phi_scan: bool = True,
        enable_ensemble: bool = True,
        min_severity: str = "high",
        max_reports: int = 5,
        include_ai_disclosure: bool = False,
        cool_off_mode: bool = False,
        save_draft_on_site: bool = False,
        submit_if_no_violations: bool = False,
        submit_api: bool = False,
        hitl_approved: bool = False,
        strict_epistemic: bool = True,
        enforce_signal_filter: bool = True,
        dry_run: bool = False,
        scan_depth: int = 100,
        max_verify_candidates: int = 25,
        poe_local_fallback: bool = True,
        wait_for_human_fn: Optional[Callable[[str], str]] = None,
        eligibility_db: Optional[Any] = None,
        enforce_eligibility: bool = False,
        external_policy_urls: Sequence[str] = (),
        external_policy_docs: Optional[Dict[str, str]] = None,
        policy_scopes_html: str = "",
        fetch_external_policies: bool = False,
    ) -> Dict[str, Any]:
        """Executes the full policy-aware autonomous HackerOne workflow (or safe `--dry-run` plan)."""
        eff_cool_off = bool(cool_off_mode or is_cool_off_env_enabled())
        if eff_cool_off and (submit_if_no_violations or submit_api) and not dry_run:
            raise PermissionError(
                "Refusing HackerOne autonomous submission while cool-off / draft-only mode is active."
            )
        eff_elig_db = eligibility_db
        if eff_elig_db is None and enforce_eligibility:
            from engine.program_eligibility_db import ProgramEligibilityDB

            eff_elig_db = ProgramEligibilityDB()
        eff_user = (researcher_username or self.porter.api_client.username or "").strip()
        effective_min_sev = "critical" if str(min_severity or "high").strip().lower() == "critical" else "high"
        from engine.gmail_h1_rl_ingester import is_program_in_testing_freeze, run_pre_hunt_h1_email_rl_sync

        reports_root = self.output_dir.parent if self.output_dir.name.lower() == "hackerone" else self.output_dir
        pre_hunt_rl = run_pre_hunt_h1_email_rl_sync(reports_dir=reports_root, dry_run=dry_run)
        eff_rl_priors = pre_hunt_rl.get("priors")
        campaigns: List[HackerOneCampaign] = []
        discovery_meta: Dict[str, Any] = {"source": "direct_or_override"}

        if policy_text_override or structured_scopes_override is not None:
            handle = validate_hackerone_handle(program_handle or "target-program")
            rules = parse_hackerone_program_policy(
                handle,
                policy_text_override,
                structured_scopes=structured_scopes_override,
                researcher_username=eff_user,
            )
            campaigns.append(
                HackerOneCampaign(
                    handle=handle,
                    name=handle,
                    url=f"{HACKERONE_BASE_URL}/{handle}",
                    submit_url=f"{HACKERONE_BASE_URL}/{handle}/reports/new",
                    in_scope_assets=list(rules.in_scope_repos) + list(rules.in_scope_hosts),
                    out_of_scope_assets=list(rules.out_of_scope_assets),
                    policy_text=policy_text_override[:8000],
                    policy_rules=rules.to_dict(),
                    source="policy_override",
                )
            )
        elif use_api and not dry_run and self.porter.api_client.has_credentials:
            if program_handle:
                campaigns.append(self.porter.api_client.fetch_campaign_scope(program_handle, researcher_username=eff_user))
            else:
                target_n = max(1, int(max_programs or 2))
                listed = self.porter.api_client.list_campaigns(query=query, limit=max(10, target_n * 4))
                if eff_elig_db is not None and listed:
                    eligible_listed = [c for c in listed if eff_elig_db.is_eligible(c.handle)]
                    if eligible_listed:
                        listed = eligible_listed
                    try:
                        from engine.ml_program_selector import rank_hackerone_programs

                        ranked_res = rank_hackerone_programs(eligibility_db=eff_elig_db)
                        rank_order = {
                            str(r["handle"]).lower(): int(r.get("rank", 9999))
                            for r in (ranked_res.get("ranked_programs") or [])
                            if isinstance(r, dict) and r.get("handle")
                        }
                        listed = sorted(listed, key=lambda c: (rank_order.get(c.handle.lower(), 9999), c.handle.lower()))
                    except Exception:
                        pass
                for c_item in listed[:target_n]:
                    campaigns.append(self.porter.api_client.fetch_campaign_scope(c_item.handle, researcher_username=eff_user))
            discovery_meta = {"source": "hackerone_api_v1", "campaigns_count": len(campaigns)}
        elif use_browser:
            b_disc = self.porter.browser_porter.discover_and_read_campaigns_browser(
                program_handle=program_handle,
                search_query=query,
                max_programs=max_programs,
                researcher_username=eff_user,
                dry_run=dry_run,
                wait_for_human_fn=wait_for_human_fn,
            )
            discovery_meta = b_disc
            for c_dict in b_disc.get("campaigns") or []:
                campaigns.append(HackerOneCampaign(**c_dict))

        if not campaigns:
            selected, _ = self.porter.resolve_campaign(
                program_handle=program_handle,
                query=query,
                use_api=False,
                researcher_username=eff_user,
                policy_text_override=policy_text_override,
                dry_run=dry_run,
            )
            campaigns = [selected]

        program_results: List[Dict[str, Any]] = []
        for camp in campaigns[: max(1, int(max_programs or 2))]:
            active_freeze = is_program_in_testing_freeze(camp.handle, reports_dir=reports_root)
            if active_freeze is not None:
                program_results.append(
                    {
                        "program_handle": camp.handle,
                        "eligible": False,
                        "status": "blocked_testing_freeze",
                        "testing_freeze": active_freeze,
                        "campaign": camp.to_dict(),
                        "roe_compliance": {
                            "safe_harbor_status": "blocked_by_program_testing_freeze",
                            "live_scan_policy_decision": "BLOCKED_PROGRAM_TESTING_FREEZE",
                        },
                        "audit_actions": [
                            {
                                "action": "blocked_program_testing_freeze",
                                "program_handle": camp.handle,
                                "freeze_start_utc": active_freeze.get("freeze_start_utc", ""),
                                "freeze_end_utc": active_freeze.get("freeze_end_utc", ""),
                            }
                        ],
                        "port_result": {
                            "status": "blocked_testing_freeze",
                            "eligible_drafts_count": 0,
                            "drafts": [],
                        },
                    }
                )
                continue

            if eff_elig_db is not None and not eff_elig_db.is_eligible(camp.handle):
                port_blocked = self.porter.port_findings(
                    [],
                    program_handle=camp.handle,
                    query=query,
                    dry_run=dry_run,
                    eligibility_db=eff_elig_db,
                    enforce_eligibility=True,
                )
                program_results.append(
                    {
                        "program_handle": camp.handle,
                        "eligible": False,
                        "status": "blocked_ineligible",
                        "campaign": camp.to_dict(),
                        "roe_compliance": {
                            "safe_harbor_status": "blocked_by_program_eligibility_db",
                            "live_scan_policy_decision": "BLOCKED_INELIGIBLE_PROGRAM",
                        },
                        "audit_actions": [
                            {
                                "action": "blocked_ineligible_program",
                                "program_handle": camp.handle,
                            }
                        ],
                        "port_result": port_blocked,
                    }
                )
                continue

            if eff_elig_db is not None and eff_elig_db.get(camp.handle) is not None:
                cap_check = eff_elig_db.evaluate_target_capability(
                    camp.handle,
                    repo_path=local_repo_path,
                )
                if cap_check.get("disqualified"):
                    program_results.append(
                        {
                            "program_handle": camp.handle,
                            "eligible": False,
                            "status": "disqualified_pre_scan",
                            "campaign": camp.to_dict(),
                            "capability_check": cap_check,
                            "roe_compliance": {
                                "safe_harbor_status": "disqualified_by_capability_gate",
                                "live_scan_policy_decision": f"DISQUALIFIED_PRE_SCAN:{cap_check.get('reason')}",
                            },
                            "audit_actions": [
                                {
                                    "action": "disqualified_pre_scan",
                                    "program_handle": camp.handle,
                                    "reason": cap_check.get("reason"),
                                }
                            ],
                            "port_result": {
                                "status": "disqualified_pre_scan",
                                "eligible_drafts_count": 0,
                                "drafts": [],
                            },
                        }
                    )
                    continue

            rules = parse_hackerone_program_policy(
                camp.handle,
                camp.policy_text,
                structured_scopes=structured_scopes_override,
                researcher_username=eff_user,
            )
            if camp.policy_rules:
                # Preserve any already-parsed structured scope repos/hosts
                for r_url in camp.policy_rules.get("in_scope_repos") or []:
                    if r_url not in rules.in_scope_repos:
                        rules.in_scope_repos.append(r_url)
                for h_id in camp.policy_rules.get("in_scope_hosts") or []:
                    if h_id not in rules.in_scope_hosts:
                        rules.in_scope_hosts.append(h_id)
            camp.policy_rules = rules.to_dict()

            # Mandatory Pre-Testing Program Scope & Acceptable-Rules Schema Gate (runs BEFORE cloning/auditing ANY repo)
            from engine.program_scope_schema import (
                enforce_program_schema_before_testing,
                evaluate_target_against_program_schema,
            )

            eff_camp_scopes = structured_scopes_override
            if eff_camp_scopes is None:
                camp_schema_dict = (
                    camp.program_scope_schema
                    if isinstance(camp.program_scope_schema, dict)
                    else {}
                )
                rich_in = [
                    dict(x)
                    for x in (camp_schema_dict.get("in_scope_assets") or [])
                    if isinstance(x, dict) and x.get("asset_identifier")
                ]
                rich_out = [
                    dict(x)
                    for x in (camp_schema_dict.get("out_of_scope_assets") or [])
                    if isinstance(x, dict) and x.get("asset_identifier")
                ]
                if rich_in or rich_out:
                    eff_camp_scopes = rich_in + rich_out
                else:
                    eff_camp_scopes = [
                        {"asset_identifier": a, "eligible_for_submission": True}
                        for a in (camp.in_scope_assets or [])
                    ] + [
                        {"asset_identifier": o, "eligible_for_submission": False}
                        for o in (camp.out_of_scope_assets or [])
                    ]
            active_schema, pre_test_check = enforce_program_schema_before_testing(
                camp.handle,
                repo_path=local_repo_path if (local_repo_path and Path(local_repo_path).exists()) else None,
                mode="static",
                program_name=camp.name,
                policy_text=camp.policy_text,
                structured_scopes=eff_camp_scopes or None,
                policy_scopes_html=policy_scopes_html,
                external_policy_urls=external_policy_urls,
                external_policy_docs=external_policy_docs,
                eligibility_db=eff_elig_db,
                researcher_username=eff_user,
                reports_dir=reports_root,
                allow_network=bool(fetch_external_policies and not dry_run),
                dry_run=dry_run,
                persist=not dry_run,
            )
            camp.program_scope_schema = active_schema.to_dict()

            if not pre_test_check.allowed:
                block_status = (
                    "blocked_testing_freeze"
                    if pre_test_check.status == "blocked_testing_freeze"
                    else "blocked_program_scope_schema"
                )
                program_results.append(
                    {
                        "program_handle": camp.handle,
                        "eligible": False,
                        "status": block_status,
                        "campaign": camp.to_dict(),
                        "program_scope_schema": active_schema.to_summary_dict(),
                        "pre_test_schema_check": pre_test_check.to_dict(),
                        "roe_compliance": {
                            "safe_harbor_status": "blocked_by_program_scope_schema",
                            "live_scan_policy_decision": f"BLOCKED_PROGRAM_SCHEMA:{pre_test_check.status}",
                        },
                        "audit_actions": [
                            {
                                "action": "blocked_before_testing_by_program_scope_schema",
                                "program_handle": camp.handle,
                                "status": pre_test_check.status,
                                "violated_rules": list(pre_test_check.violated_rules),
                                "rationale": pre_test_check.rationale,
                            }
                        ],
                        "port_result": {
                            "status": block_status,
                            "eligible_drafts_count": 0,
                            "drafts": [],
                            "program_scope_schema": active_schema.to_summary_dict(),
                        },
                    }
                )
                continue

            # Enforce HackerOne 3-Tier RoE Compliance Decision (merging ProgramScopeSchema constraints)
            effective_auto_prohibited = bool(
                rules.automated_scanning_prohibited
                or active_schema.testing_constraints.automated_scanning_prohibited
            )
            effective_in_scope_hosts = list(
                dict.fromkeys([*(rules.in_scope_hosts or []), *(active_schema.in_scope_hosts or [])])
            )
            effective_in_scope_repos = list(
                dict.fromkeys([*(rules.in_scope_repos or []), *(active_schema.in_scope_repos or [])])
            )
            effective_excluded_vuln_classes = sorted(
                set(rules.excluded_vuln_classes or []) | set(active_schema.excluded_vuln_classes or [])
            )
            if effective_auto_prohibited:
                live_scan_policy_decision = "BLOCKED_BY_ROE_EXPLICITLY_PROHIBITED_SAFE_HARBOR"
            elif rules.missing_attribution_username:
                live_scan_policy_decision = "BLOCKED_MISSING_REQUIRED_ATTRIBUTION_USERNAME"
            elif effective_in_scope_hosts:
                live_scan_policy_decision = "ELIGIBLE_WITH_RATE_LIMIT_AND_HITL_APPROVAL"
            else:
                live_scan_policy_decision = "NO_LIVE_HOSTS_IN_SCOPE"

            # Determine read-only source code audit targets
            audit_findings: List[Dict[str, Any]] = []
            audit_actions: List[Dict[str, Any]] = []

            if local_repo_path and Path(local_repo_path).exists():
                if dry_run:
                    audit_actions.append(
                        {
                            "action": "dry_run_would_audit_local_repo",
                            "repo_path": str(Path(local_repo_path).resolve()),
                            "engines": ["unified_all_scans", "phi_scanner"] if enable_phi_scan else ["unified_all_scans"],
                        }
                    )
                else:
                    resolved_local = Path(local_repo_path).resolve()
                    primary, tel = self._audit_and_verify_repo(
                        resolved_local,
                        camp=camp,
                        rules=rules,
                        enable_phi_scan=enable_phi_scan,
                        enable_ensemble=enable_ensemble,
                        scan_depth=scan_depth,
                        max_verify_candidates=max_verify_candidates,
                        poe_local_fallback=poe_local_fallback,
                    )
                    audit_findings.extend(primary)
                    audit_actions.append(
                        {
                            "action": "audited_local_repo_readonly",
                            "repo_path": str(resolved_local),
                            **tel,
                        }
                    )
            elif effective_in_scope_repos:
                for repo_url in effective_in_scope_repos[:2]:
                    repo_schema_check = evaluate_target_against_program_schema(
                        active_schema,
                        target_repo=repo_url,
                        mode="static",
                    )
                    if not repo_schema_check.allowed:
                        audit_actions.append(
                            {
                                "action": "blocked_repo_before_clone_by_program_scope_schema",
                                "repo_url": repo_url,
                                "pre_test_schema_check": repo_schema_check.to_dict(),
                            }
                        )
                        continue
                    if dry_run:
                        audit_actions.append(
                            {
                                "action": "dry_run_would_clone_and_audit_in_scope_repo",
                                "repo_url": repo_url,
                                "engines": ["unified_all_scans", "deep_repo_audit", "poe_verifier", "evidence_verifiers", "phi_scanner"] if enable_phi_scan else ["unified_all_scans", "deep_repo_audit", "poe_verifier", "evidence_verifiers"],
                            }
                        )
                    else:
                        tmp_dir = Path(tempfile.mkdtemp(prefix=f"rfchunt_h1_{camp.handle}_"))
                        try:
                            cloned = self._shallow_clone_repo(repo_url, tmp_dir)
                            primary, tel = self._audit_and_verify_repo(
                                cloned,
                                camp=camp,
                                rules=rules,
                                enable_phi_scan=enable_phi_scan,
                                enable_ensemble=enable_ensemble,
                                scan_depth=scan_depth,
                                max_verify_candidates=max_verify_candidates,
                                poe_local_fallback=poe_local_fallback,
                            )
                            audit_findings.extend(primary)
                            audit_actions.append(
                                {
                                    "action": "cloned_and_audited_in_scope_repo_readonly",
                                    "repo_url": repo_url,
                                    **tel,
                                }
                            )
                        except Exception as clone_exc:
                            audit_actions.append(
                                {
                                    "action": "repo_clone_or_audit_error",
                                    "repo_url": repo_url,
                                    "error": str(clone_exc),
                                }
                            )
                        finally:
                            shutil.rmtree(tmp_dir, ignore_errors=True)

            stride_model_res: Optional[Dict[str, Any]] = None
            if local_repo_path and Path(local_repo_path).exists() and not dry_run:
                try:
                    from engine.stride_engine import DynamicStrideThreatEngine

                    stride_model_res = DynamicStrideThreatEngine.analyze_repository(
                        str(Path(local_repo_path).resolve()),
                        findings=audit_findings,
                        policy_text=camp.policy_text,
                        reports_dir=self.output_dir / f"stride_{camp.handle}",
                        scan_profile="hackerone",
                    )
                except Exception:
                    stride_model_res = None

            port_res = self.porter.port_findings(
                audit_findings,
                program_handle=camp.handle,
                query=query,
                min_severity=effective_min_sev,
                max_reports=max_reports,
                use_api=bool(use_api or submit_api),
                use_browser=(use_browser or save_draft_on_site or (submit_if_no_violations and not submit_api))
                and (bool(audit_findings) or dry_run),
                submit_api=bool(submit_api),
                submit_if_no_violations=bool(submit_if_no_violations),
                hitl_approved=bool(hitl_approved),
                researcher_username=eff_user,
                include_ai_disclosure=bool(include_ai_disclosure or rules.ai_disclosure_required),
                policy_text_override=camp.policy_text,
                cool_off_mode=eff_cool_off,
                draft_only=eff_cool_off,
                save_draft_on_site=bool(save_draft_on_site) and (bool(audit_findings) or dry_run),
                strict_epistemic=strict_epistemic,
                enforce_signal_filter=enforce_signal_filter,
                cash_tune=True,
                stride_model=stride_model_res,
                dry_run=dry_run,
                wait_for_human_fn=wait_for_human_fn,
                rl_priors=eff_rl_priors,
                repo_path=local_repo_path,
                _skip_pre_hunt_rl_sync=True,
                eligibility_db=eff_elig_db,
                enforce_eligibility=enforce_eligibility,
                structured_scopes_override=structured_scopes_override,
                external_policy_urls=external_policy_urls,
                external_policy_docs=external_policy_docs,
                policy_scopes_html=policy_scopes_html,
                program_schema=active_schema,
            )

            from engine.proxy_auto_switcher import evaluate_proxy_switch

            h1_proxy_decision = evaluate_proxy_switch(
                repo_path=local_repo_path if (local_repo_path and Path(local_repo_path).exists()) else None,
                target_host=(effective_in_scope_hosts[0] if effective_in_scope_hosts else None),
                findings=audit_findings,
                custom_headers=list(rules.required_headers),
                user_agent=rules.required_user_agent,
                max_rps=rules.max_rps,
                policy_text=camp.policy_text,
                automated_scanning_prohibited=effective_auto_prohibited,
                authorized=bool(not effective_auto_prohibited and not rules.missing_attribution_username and effective_in_scope_hosts),
                dry_run=dry_run,
            ).to_dict()

            program_results.append(
                {
                    "program_handle": camp.handle,
                    "campaign": camp.to_dict(),
                    "program_scope_schema": active_schema.to_summary_dict(),
                    "pre_test_schema_check": pre_test_check.to_dict(),
                    "roe_compliance": {
                        "automation_tier": rules.automation_tier,
                        "automated_scanning_prohibited": effective_auto_prohibited,
                        "prohibition_evidence": rules.prohibition_evidence,
                        "max_rps": rules.max_rps,
                        "required_headers": rules.required_headers,
                        "required_user_agent": rules.required_user_agent,
                        "no_out_of_scope_redirects": rules.no_out_of_scope_redirects,
                        "poc_required": rules.poc_required,
                        "ai_disclosure_required": rules.ai_disclosure_required,
                        "excluded_vuln_classes": effective_excluded_vuln_classes,
                        "cool_off_enforced": eff_cool_off,
                        "safe_harbor_status": rules.safe_harbor_status,
                        "live_scan_policy_decision": live_scan_policy_decision,
                    },
                    "proxy_switch_decision": h1_proxy_decision,
                    "audit_actions": audit_actions,
                    "port_result": port_res,
                }
            )

        summary = {
            "status": "dry_run_autonomous_plan_ready" if dry_run else "autonomous_workflow_completed",
            "mode": "hackerone_policy_aware_autonomous",
            "dry_run": bool(dry_run),
            "cool_off_mode": eff_cool_off,
            "save_draft_on_site": bool(save_draft_on_site),
            "safe_harbor_roe_enforced": True,
            "program_scope_schema_enforced": True,
            "epistemic_gate_enforced": bool(strict_epistemic),
            "signal_filter_enforced": bool(enforce_signal_filter),
            "min_severity_enforced": effective_min_sev,
            "pre_hunt_email_rl": pre_hunt_rl,
            "gmail_h1_rl_priors": eff_rl_priors,
            "final_submit_requires_hitl": True,
            "discovery": discovery_meta,
            "programs_evaluated": len(program_results),
            "program_results": program_results,
            "generated_at": _utc_now_iso(),
        }
        if not dry_run:
            self.output_dir.mkdir(parents=True, exist_ok=True)
            auto_report = self.output_dir / "hackerone_autonomous_summary.json"
            auto_report.write_text(json.dumps(summary, indent=2), encoding="utf-8")
            summary["summary_path"] = str(auto_report)
        return summary


def load_findings_for_hackerone(
    *,
    findings_json: Optional[str] = None,
    reports_dir: str = "reports",
) -> List[Dict[str, Any]]:
    """Loads eligible findings from an explicit JSON file or `reports/combined_audit_summary.json`."""
    candidates: List[Path] = []
    if findings_json:
        candidates.append(Path(findings_json))
    candidates.append(Path(reports_dir) / "combined_audit_summary.json")
    for p in candidates:
        if not p.is_file():
            continue
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            continue
        if isinstance(data, list):
            return [x for x in data if isinstance(x, dict)]
        if isinstance(data, dict):
            primary: List[Dict[str, Any]] = []
            for key in ("verified_exploits", "deterministic_static_findings"):
                items = data.get(key)
                if isinstance(items, list):
                    primary.extend(x for x in items if isinstance(x, dict))
            if primary:
                return primary
            raw_f = data.get("findings")
            if isinstance(raw_f, list):
                return [x for x in raw_f if isinstance(x, dict)]
    return []
