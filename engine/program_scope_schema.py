"""
Mandatory Pre-Testing Program Scope & Acceptable-Rules Schema Engine
(`engine/program_scope_schema.py`).
====================================================================

Enforces a permanent pre-testing invariant across ALL HackerOne / bug-bounty
workflows in RFCHunt: **before testing ANY program**, parse the program's scope
and policy sources into a canonical, persisted, machine-enforceable
`ProgramScopeSchema`, then enforce that schema as hard rules during target
selection, scanning, finding triage, draft porting, and Lean 4 draft gating.

Sources Parsed Deterministically (Zero Mocks / Zero Hardcoded Program Stubs):
  1. HackerOne API `structured_scopes` (asset_identifier, asset_type,
     `eligible_for_submission`, `eligible_for_bounty`, `max_severity`,
     `instruction`).
  2. HackerOne `policy_scopes` pages (e.g. `https://hackerone.com/okg/policy_scopes`
     HTML tables, embedded JSON/GraphQL/REST payloads, or Markdown scope tables).
  3. HackerOne API `scope_exclusions` and accepted `weaknesses` (CWEs).
  4. Inline program policy text (3-tier RoE automation policy, rate limits,
     required headers/User-Agent, AI disclosure, severity/PoC standards,
     out-of-scope vulnerability lists, conditional chaining requirements).
  5. Linked external program policy / criteria URLs (e.g.
     `https://www.shopify.com/bugbounty/criteria?q=ineligible-issues`, including
     unwrapping HackerOne external-link redirect modal URLs).
  6. Persisted email-discovered rules (`reports/rl_calibration/gmail_h1_rl_state.json`)
     including active testing freezes (e.g. Manulife year-end freeze) and
     deprecated/retired SDK notices.

Non-Negotiable Security & Profile Invariants:
  - Strict `scan_profile="general"` vs. `scan_profile="hackerone"` isolation:
    regular non-HackerOne scans NEVER invoke or demote findings via this engine.
  - Lossless zero-skip accounting (`dropped_count == 0`): finding evaluations
    return structured verdicts without deleting findings.
  - Fail-closed SSRF guard on ALL external policy URL fetches:
    HTTPS-only, rejects embedded credentials/control characters, validates
    initial host AND every HTTP redirect hop through
    `engine.safe_network_validator.validate_target_host(..., allow_private=False)`
    (blocking RFC1918, loopback, link-local/IMDS `169.254.169.254`, CGNAT,
    ULA, IPv4-mapped IPv6), bounded response size, and strictly skipped when
    `RFCHUNT_OFFLINE=1`, `dry_run=True`, or `allow_network=False`.
  - Zero `shell=True`, zero Windows Registry / global `PATH` mutations,
    strict UTF-8 file I/O (`encoding="utf-8"`).
"""

from __future__ import annotations

import gzip
import hashlib
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
import zlib
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

PROGRAM_SCOPE_SCHEMA_VERSION = "rfchunt.program_scope_schema.v1"

SEVERITY_RANK: dict[str, int] = {
    "none": 0,
    "info": 1,
    "informational": 1,
    "low": 2,
    "medium": 3,
    "moderate": 3,
    "high": 4,
    "critical": 5,
}

ALLOWED_ASSET_TYPES = frozenset(
    {
        "WILDCARD",
        "URL",
        "DOMAIN",
        "API",
        "SOURCE_CODE",
        "CIDR",
        "IP_ADDRESS",
        "GOOGLE_PLAY_APP_ID",
        "APPLE_STORE_APP_ID",
        "OTHER_APK",
        "OTHER_IPA",
        "MOBILE",
        "AI_MODEL",
        "SMART_CONTRACT",
        "HARDWARE",
        "DOWNLOADABLE_EXECUTABLES",
        "WINDOWS_APP_STORE_APP_ID",
        "OTHER",
    }
)

_SAFE_HANDLE_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,79}$")
_CWE_RE = re.compile(r"\bCWE-(\d{1,5})\b", re.IGNORECASE)
_REPO_SLUG_RE = re.compile(
    r"(?:https?://)?(?:www\.)?(?:github\.com|gitlab\.com|bitbucket\.org)/"
    r"([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?(?:[/?#]|$)",
    re.IGNORECASE,
)
_URL_IN_TEXT_RE = re.compile(r"https://[^\s\"'<>)\]]+", re.IGNORECASE)
_MD_LINK_RE = re.compile(r"\[([^\]]{1,160})\]\((https?://[^)\s]+)\)", re.IGNORECASE)
_HREF_LINK_RE = re.compile(r"""href\s*=\s*["'](https?://[^"']+)["']""", re.IGNORECASE)

_POLICY_URL_KEYWORDS: tuple[str, ...] = (
    "bounty",
    "bugbounty",
    "bug-bounty",
    "bug_bounty",
    "criteria",
    "ineligible",
    "eligible",
    "policy",
    "scope",
    "security",
    "disclosure",
    "vdp",
    "rules",
    "guidelines",
    "safe-harbor",
    "safeharbor",
    "reward",
    "out-of-scope",
    "exclusions",
)

_IGNORED_EXTERNAL_URL_HOSTS = frozenset(
    {
        "twitter.com",
        "x.com",
        "facebook.com",
        "instagram.com",
        "linkedin.com",
        "youtube.com",
        "youtu.be",
        "fonts.googleapis.com",
        "fonts.gstatic.com",
        "www.w3.org",
        "schema.org",
    }
)

# Canonical vulnerability class definitions: (vuln_class, canonical_cwes, regex_patterns)
_VULN_CLASS_SPECS: tuple[tuple[str, tuple[str, ...], tuple[str, ...]], ...] = (
    (
        "open_redirect",
        ("CWE-601",),
        (
            r"\bopen\s+redirects?\b",
            r"\bunvalidated\s+redirects?\b",
            r"\burl\s+redirection\s+to\s+untrusted\s+site\b",
            r"\bCWE-601\b",
        ),
    ),
    (
        "self_xss",
        ("CWE-79",),
        (
            r"\bself[\s-]+xss\b",
            r"\bself\s+cross[\s-]+site\s+scripting\b",
        ),
    ),
    (
        "clickjacking",
        ("CWE-1021",),
        (
            r"\bclickjacking\b",
            r"\bui\s+redressing\b",
            r"\bx-frame-options\b",
            r"\bframe-ancestors\b",
            r"\bCWE-1021\b",
        ),
    ),
    (
        "csrf_logout_or_low_impact",
        ("CWE-352",),
        (
            r"\blogout\s+csrf\b",
            r"\blogin\s+csrf\b",
            r"\bcsrf\s+on\s+(?:logout|login|unauthenticated|low[\s-]+impact|forms?\s+with\s+no\s+sensitive)\b",
            r"\bcross[\s-]+site\s+request\s+forgery\s+on\s+(?:logout|login|unauthenticated)\b",
        ),
    ),
    (
        "missing_security_headers",
        ("CWE-693",),
        (
            r"\bmissing\s+(?:http\s+)?security\s+headers?\b",
            r"\bmissing\s+(?:best[\s-]+practice\s+)?headers?\b",
            r"\bmissing\s+(?:csp|hsts|content-security-policy|strict-transport-security|x-content-type-options)\b",
            r"\bmissing\s+cookie\s+flags?\b",
            r"\bcookie\s+without\s+(?:httponly|secure|samesite)\b",
        ),
    ),
    (
        "rate_limiting_or_brute_force",
        ("CWE-307",),
        (
            r"\bmissing\s+rate\s+limit(?:ing|s)?\b",
            r"\black\s+of\s+rate\s+limit(?:ing|s)?\b",
            r"\bno\s+rate\s+limit(?:ing|s)?\b",
            r"\bbrute[\s-]+force\b",
            r"\bcredential\s+stuffing\b",
            r"\bCWE-307\b",
        ),
    ),
    (
        "dos_or_ddos",
        ("CWE-400", "CWE-770"),
        (
            r"\bdenial\s+of\s+service\b",
            r"\b(?:d?dos)\s+attacks?\b",
            r"\bvolumetric\s+dos\b",
            r"\bresource\s+exhaustion\b",
            r"\bapplication[\s-]+level\s+dos\b",
            r"\bflooding\b",
        ),
    ),
    (
        "social_engineering_or_phishing",
        ("CWE-451",),
        (
            r"\bsocial\s+engineering\b",
            r"\bphishing\b",
            r"\bphysical\s+attacks?\b",
            r"\bcontent\s+spoofing\b",
            r"\btext\s+injection\b",
        ),
    ),
    (
        "spf_dkim_dmarc",
        ("CWE-290",),
        (
            r"\bspf\b.{0,24}\b(?:dkim|dmarc)\b",
            r"\bmissing\s+(?:spf|dkim|dmarc)\b",
            r"\bemail\s+spoofing\b",
        ),
    ),
    (
        "tls_ssl_ciphers_only",
        ("CWE-327",),
        (
            r"\bssl\s*/?\s*tls\s+(?:ciphers?|best\s+practices?|configurations?)\b",
            r"\bweak\s+(?:ssl|tls)\s+ciphers?\b",
            r"\bssl\s+issues?\b",
        ),
    ),
    (
        "version_or_banner_disclosure",
        ("CWE-200",),
        (
            r"\bsoftware\s+version\s+disclosure\b",
            r"\bserver\s+banner\s+identification\b",
            r"\bstack\s+traces?\s+without\b",
            r"\bdescriptive\s+error\s+messages?\b",
        ),
    ),
    (
        "tabnabbing",
        ("CWE-1022",),
        (
            r"\btabnabbing\b",
            r"\breverse\s+tabnabbing\b",
            r"\bnoopener\b",
        ),
    ),
    (
        "account_or_username_enumeration",
        ("CWE-204",),
        (
            r"\b(?:username|user|email|account)\s+enumeration\b",
        ),
    ),
    (
        "cors_misconfiguration_no_impact",
        ("CWE-942",),
        (
            r"\bcors\s+misconfiguration\s+without\b",
            r"\bpermissive\s+cors\s+without\b",
        ),
    ),
    (
        "host_header_no_impact",
        ("CWE-644",),
        (
            r"\bhost\s+header\s+injection\s+without\b",
        ),
    ),
    (
        "deprecated_or_eol_component",
        (),
        (
            r"\bdeprecated\s+(?:sdk|library|package|api|repo|repository|asset|version|product)\b",
            r"\bno\s+longer\s+(?:supported|maintained)\b",
            r"\bend[\s-]+of[\s-]+life\b",
            r"\barchived\s+(?:repo|repository|sdk|project)\b",
        ),
    ),
    (
        "theoretical_or_scanner_only",
        (),
        (
            r"\btheoretical\s+(?:vulnerabilit(?:y|ies)|issues?|bugs?)\b",
            r"\bwithout\s+(?:a\s+)?(?:working\s+)?(?:poc|proof[\s-]+of[\s-]+concept|demonstrat(?:ed|ing)\s+(?:security\s+)?impact)\b",
            r"\bautomated\s+scanner\s+output\b",
            r"\breports?\s+from\s+automated\s+(?:tools?|scanners?)\b",
        ),
    ),
    (
        "helper_string_only_no_sink",
        (),
        (
            r"\bhelper\s+(?:function|method)\s+without\s+(?:a\s+)?(?:deployed|live|http)\s+sink\b",
            r"\burl\s+constructor\s+without\s+redirect\b",
        ),
    ),
    # High-impact / typically accepted classes (for positive allow-rules & chain matching)
    (
        "oauth_token_theft",
        ("CWE-601", "CWE-287"),
        (
            r"\boauth\s+(?:token|code)\s+(?:theft|leak|hijack|steal)\b",
            r"\btoken\s+(?:theft|exfiltration|hijack)\b",
            r"\bredirect_uri\s+bypass\b",
        ),
    ),
    (
        "account_takeover",
        ("CWE-287",),
        (
            r"\baccount\s+takeover\b",
            r"\bato\b",
            r"\bsession\s+hijack(?:ing)?\b",
            r"\bcredential\s+theft\b",
        ),
    ),
    (
        "ssrf",
        ("CWE-918",),
        (
            r"\bssrf\b",
            r"\bserver[\s-]+side\s+request\s+forgery\b",
            r"\bCWE-918\b",
        ),
    ),
    (
        "xss",
        ("CWE-79",),
        (
            r"\b(?:stored|reflected|dom[\s-]+based)\s+xss\b",
            r"\bcross[\s-]+site\s+scripting\b",
        ),
    ),
    (
        "rce_or_command_injection",
        ("CWE-78", "CWE-94"),
        (
            r"\bremote\s+code\s+execution\b",
            r"\brce\b",
            r"\bcommand\s+injection\b",
            r"\bCWE-78\b",
            r"\bCWE-94\b",
        ),
    ),
    (
        "sql_injection",
        ("CWE-89",),
        (
            r"\bsql\s+injection\b",
            r"\bsqli\b",
            r"\bCWE-89\b",
        ),
    ),
    (
        "idor_or_bola",
        ("CWE-639", "CWE-284"),
        (
            r"\bidor\b",
            r"\bbola\b",
            r"\binsecure\s+direct\s+object\s+reference\b",
            r"\bbroken\s+object\s+level\s+authorization\b",
            r"\bCWE-639\b",
        ),
    ),
    (
        "auth_bypass",
        ("CWE-287", "CWE-306"),
        (
            r"\bauthentication\s+bypass\b",
            r"\bauth\s+bypass\b",
            r"\bauthorization\s+bypass\b",
            r"\bprivilege\s+escalation\b",
            r"\bCWE-287\b",
        ),
    ),
    (
        "request_smuggling",
        ("CWE-444",),
        (
            r"\brequest\s+smuggling\b",
            r"\bdesync\b",
            r"\bCWE-444\b",
        ),
    ),
    (
        "path_traversal",
        ("CWE-22",),
        (
            r"\bpath\s+traversal\b",
            r"\bdirectory\s+traversal\b",
            r"\barbitrary\s+file\s+(?:read|write)\b",
            r"\bCWE-22\b",
        ),
    ),
)

_COMPILED_VULN_SPECS: tuple[tuple[str, tuple[str, ...], tuple[re.Pattern[str], ...]], ...] = tuple(
    (cls_name, cwes, tuple(re.compile(pat, re.IGNORECASE) for pat in pats))
    for cls_name, cwes, pats in _VULN_CLASS_SPECS
)

_CHAIN_QUALIFIER_RE = re.compile(
    r"\b(?:unless|except\s+when|only\s+if|without)\b[^.\n]{0,140}\b"
    r"(?:chain(?:ed|ing)?|combin(?:ed|ing)|escalat(?:ed|ing)|oauth|token|xss|ssrf|account\s+takeover|ato|session|sensitive\s+data|impact|auth(?:entication|orization)?\s+bypass|rce|sql\s+injection|sqli|idor|bola|path\s+traversal|csrf)\b",
    re.IGNORECASE,
)

_CHAIN_SPLIT_RE = re.compile(
    r"\b(?:unless|except\s+when|only\s+if|without\s+demonstrat(?:ing|ed)|without\s+(?:additional|chained|demonstrated|showing|proving)|without)\b",
    re.IGNORECASE,
)

_MIGRATION_SPLIT_RE = re.compile(
    r"\b(?:please\s+)?(?:migrate\s+to|migrat(?:ed|ing)\s+to|replaced\s+by|upgrad(?:e|ing)\s+to|switch\s+to|instead\s+use|use\s+[^\n,.;]{1,60}\s+instead|superseded\s+by)\b",
    re.IGNORECASE,
)

_GENERIC_SDK_TOKENS = frozenset(
    {
        "api-client",
        "web-sdk",
        "web-client",
        "rest-api",
        "core-api",
        "graph-api",
        "http-client",
        "test-api",
        "old-sdk",
        "legacy-api",
        "legacy-sdk",
        "base-api",
        "client-sdk",
        "server-api",
    }
)

_HIGH_IMPACT_CHAIN_CLASSES: tuple[str, ...] = (
    "oauth_token_theft",
    "account_takeover",
    "ssrf",
    "xss",
    "rce_or_command_injection",
    "sql_injection",
    "idor_or_bola",
    "auth_bypass",
    "request_smuggling",
    "path_traversal",
)

_NEGATED_SPAN_RE = re.compile(
    r"\b(?:without\s+(?:demonstrating\s+|showing\s+|proving\s+)?(?:any\s+)?|"
    r"no\s+(?:verified\s+|chained\s+|additional\s+|demonstrated\s+)?|"
    r"does\s+not\s+(?:demonstrate|enable|lead\s+to|result\s+in|allow|achieve)\s+|"
    r"not\s+(?:chained|combined|escalated)\s+(?:with|to)\s+|"
    r"unable\s+to\s+(?:achieve|demonstrate|escalate\s+to)\s+)"
    r"[^.;\n]{0,110}",
    re.IGNORECASE,
)

_NUMERIC_IP_LABEL_RE = re.compile(r"^(?:0x[0-9a-f]+|0[0-7]+|\d+)$", re.IGNORECASE)

_INELIGIBLE_HEADING_RE = re.compile(
    r"\b(?:ineligible|out[\s-]+of[\s-]+scope|non[\s-]+qualifying|excluded|not\s+eligible|"
    r"known\s+issues?|won'?t\s+fix|not\s+accepted|do\s+not\s+report|invalid\s+reports?)\b",
    re.IGNORECASE,
)

_ELIGIBLE_HEADING_RE = re.compile(
    r"\b(?:in[\s-]+scope|eligible\s+(?:issues?|vulnerabilities?|assets?)|qualifying\s+vulnerabilities?|"
    r"what\s+we(?:'re|\s+are)\s+looking\s+for|target\s+assets?|accepted\s+vulnerabilities?)\b",
    re.IGNORECASE,
)

_CHAIN_EVIDENCE_IN_FINDING_RE = re.compile(
    r"\b(?:oauth\s+(?:token|code)\s+(?:theft|leak|steal|hijack)|account\s+takeover|session\s+hijack|"
    r"token\s+(?:theft|exfiltration)|chained\s+(?:with|to)\s+(?:ssrf|xss|ato|oauth|csrf|rce)|"
    r"redirect_uri\s+bypass\s+leak|javascript:\s*xss)\b",
    re.IGNORECASE,
)

_DEPRECATED_LINE_RE = re.compile(
    r"(?:deprecated|end[\s-]+of[\s-]+life|no\s+longer\s+(?:supported|maintained)|archived|retired|legacy\s+unsupported)"
    r"[^.\n]{0,120}",
    re.IGNORECASE,
)

_BANNED_TOOLS_RE = re.compile(
    r"\b(?:no\s+(?:use\s+of\s+)?|do\s+not\s+use\s+|prohibit(?:ed|s)?\s+(?:the\s+use\s+of\s+)?)"
    r"([^.\n;]{0,100})\b",
    re.IGNORECASE,
)

_TOOL_PROHIBITION_LINE_RE = re.compile(
    r"\b(?:prohibit(?:ed|s)?|forbidden|banned|not\s+(?:allowed|permitted)|do\s+not\s+use|disallowed)\b",
    re.IGNORECASE,
)

_KNOWN_TOOL_NAMES = (
    "nuclei",
    "owasp zap",
    "zap",
    "burp",
    "sqlmap",
    "acunetix",
    "nessus",
    "nikto",
    "dirbuster",
    "gobuster",
    "ffuf",
    "hydra",
    "metasploit",
    "nmap",
)


def _utc_now_iso() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def normalize_program_handle(handle: str) -> str:
    cleaned = str(handle or "").strip().lower()
    if cleaned.startswith("https://hackerone.com/"):
        cleaned = cleaned[len("https://hackerone.com/") :].split("/", 1)[0].split("?", 1)[0].strip().lower()
    cleaned = re.sub(r"[^a-z0-9._-]+", "", cleaned)
    return cleaned


def _canonical_sha256(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _normalize_repo_slug(raw: str) -> str:
    txt = str(raw or "").strip()
    if not txt:
        return ""
    m = _REPO_SLUG_RE.search(txt)
    if m:
        return m.group(1).strip("/").lower()
    if "/" in txt and " " not in txt and "://" not in txt and not txt.startswith(("/", "\\")):
        # Never mistake IPv4/IPv6 CIDR blocks (e.g. `203.0.113.0/24`, `2001:db8::/32`) for `owner/repo`
        try:
            ipaddress.ip_network(txt, strict=False)
            return ""
        except ValueError:
            pass
        parts = [p for p in txt.strip("/").split("/") if p]
        if len(parts) == 2 and all(re.match(r"^[A-Za-z0-9_.-]+$", p) for p in parts):
            return f"{parts[0]}/{parts[1].removesuffix('.git')}".lower()
    return ""


def _canonical_asset_key(ident: str) -> str:
    """Canonical deduplication key unifying repo URLs/slugs and normalized URL/host forms."""
    s = str(ident or "").strip()
    if not s:
        return ""
    slug = _normalize_repo_slug(s)
    if slug:
        return f"repo:{slug}"
    low = s.lower().strip()
    if "://" in low:
        try:
            p = urllib.parse.urlparse(low)
            host = (p.hostname or "").strip().lower().rstrip(".")
            path = (p.path or "").rstrip("/")
            if host:
                port_part = f":{p.port}" if p.port and p.port not in (80, 443) else ""
                return f"url:{host}{port_part}{path}"
        except ValueError:
            pass
    return low.rstrip("/")


def _read_git_origin_slug(repo_path: str | Path) -> str:
    """Reads `.git/config` directly (zero subprocesses) to extract origin `owner/repo` slug."""
    try:
        root = Path(repo_path).resolve(strict=False)
        git_dir = root / ".git"
        if git_dir.is_file():
            ptr = git_dir.read_text(encoding="utf-8", errors="replace").strip()
            if ptr.lower().startswith("gitdir:"):
                rel = ptr.split(":", 1)[1].strip()
                git_dir = (root / rel).resolve(strict=False)
        cfg = git_dir / "config"
        if not cfg.is_file():
            return ""
        text = cfg.read_text(encoding="utf-8", errors="replace")
        in_origin = False
        for line in text.splitlines():
            s = line.strip()
            if s.startswith("["):
                in_origin = s.lower() == '[remote "origin"]'
                continue
            if in_origin and s.lower().startswith("url"):
                parts = s.split("=", 1)
                if len(parts) == 2:
                    raw_url = parts[1].strip()
                    # Support git@github.com:owner/repo.git and https://github.com/owner/repo.git
                    m_ssh = re.match(
                        r"^git@(?:github\.com|gitlab\.com|bitbucket\.org):([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?$",
                        raw_url,
                        re.IGNORECASE,
                    )
                    if m_ssh:
                        return m_ssh.group(1).lower()
                    slug = _normalize_repo_slug(raw_url)
                    if slug:
                        return slug
    except OSError:
        return ""
    return ""


def _normalize_severity(raw: Any, default: str = "") -> str:
    s = str(raw or "").strip().lower()
    if s in SEVERITY_RANK:
        return "medium" if s == "moderate" else ("info" if s == "informational" else s)
    return default


def _extract_cwes(text: str) -> list[str]:
    found: list[str] = []
    for m in _CWE_RE.finditer(text or ""):
        code = f"CWE-{m.group(1)}"
        if code not in found:
            found.append(code)
    return found


def _classify_vuln_classes(text: str) -> list[tuple[str, tuple[str, ...]]]:
    matches: list[tuple[str, tuple[str, ...]]] = []
    seen: set[str] = set()
    blob = str(text or "")
    for cls_name, cwes, pats in _COMPILED_VULN_SPECS:
        if any(p.search(blob) for p in pats) and cls_name not in seen:
            seen.add(cls_name)
            matches.append((cls_name, cwes))
    return matches


# ---------------------------------------------------------------------------
# Data Structures
# ---------------------------------------------------------------------------


@dataclass
class ScopeAssetEntry:
    """Single structured scope asset entry (in-scope or explicitly out-of-scope)."""

    asset_identifier: str
    asset_type: str = "OTHER"
    eligible_for_submission: bool = True
    eligible_for_bounty: bool = False
    max_severity: str = ""
    instruction: str = ""
    deprecated: bool = False
    source: str = "structured_scopes"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ScopeAssetEntry:
        return cls(
            asset_identifier=str(data.get("asset_identifier") or "").strip(),
            asset_type=str(data.get("asset_type") or "OTHER").strip().upper(),
            eligible_for_submission=bool(data.get("eligible_for_submission", True)),
            eligible_for_bounty=bool(data.get("eligible_for_bounty", False)),
            max_severity=_normalize_severity(data.get("max_severity"), ""),
            instruction=str(data.get("instruction") or "").strip(),
            deprecated=bool(data.get("deprecated", False)),
            source=str(data.get("source") or "structured_scopes").strip(),
        )


@dataclass
class VulnerabilityRule:
    """Executable program rule governing an acceptable, excluded, or conditional vuln class."""

    rule_id: str
    vuln_class: str
    decision: str  # "allow" | "exclude" | "conditional_require_chain"
    cwes: list[str] = field(default_factory=list)
    required_chain_classes: list[str] = field(default_factory=list)
    required_evidence_level: int = 3
    rationale: str = ""
    source: str = "policy_text"
    source_url: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> VulnerabilityRule:
        return cls(
            rule_id=str(data.get("rule_id") or ""),
            vuln_class=str(data.get("vuln_class") or ""),
            decision=str(data.get("decision") or "exclude"),
            cwes=[str(c) for c in (data.get("cwes") or []) if str(c).strip()],
            required_chain_classes=[
                str(c) for c in (data.get("required_chain_classes") or []) if str(c).strip()
            ],
            required_evidence_level=int(data.get("required_evidence_level") or 3),
            rationale=str(data.get("rationale") or ""),
            source=str(data.get("source") or "policy_text"),
            source_url=str(data.get("source_url") or ""),
        )


@dataclass
class ExternalPolicySource:
    """Audit record for each discovered or fetched external program policy/criteria URL."""

    url: str
    resolved_url: str = ""
    status: str = "discovered"
    http_status: int = 0
    content_sha256: str = ""
    extracted_rules_count: int = 0
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ExternalPolicySource:
        return cls(
            url=str(data.get("url") or ""),
            resolved_url=str(data.get("resolved_url") or ""),
            status=str(data.get("status") or "discovered"),
            http_status=int(data.get("http_status") or 0),
            content_sha256=str(data.get("content_sha256") or ""),
            extracted_rules_count=int(data.get("extracted_rules_count") or 0),
            error=str(data.get("error") or ""),
        )


@dataclass
class ProgramTestingConstraints:
    """Executable RoE & operational testing boundaries derived from program policy."""

    automation_tier: str = "in_scope_only"
    automated_scanning_prohibited: bool = False
    max_rps: float = 2.0
    required_headers: list[str] = field(default_factory=list)
    required_user_agent: str | None = None
    missing_attribution_username: bool = False
    no_out_of_scope_redirects: bool = True
    poc_required: bool = True
    min_severity_floor: str = "high"
    required_evidence_level: int = 3
    ai_disclosure_required: bool = False
    requires_self_hosted_instance_evidence: bool = False
    testing_freeze_active: bool = False
    testing_freeze: dict[str, Any] | None = None
    require_latest_upstream_sync: bool = True
    banned_tools: list[str] = field(default_factory=list)
    allowed_environments: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ProgramTestingConstraints:
        return cls(
            automation_tier=str(data.get("automation_tier") or "in_scope_only"),
            automated_scanning_prohibited=bool(data.get("automated_scanning_prohibited", False)),
            max_rps=float(data.get("max_rps") or 0.0),
            required_headers=[str(h) for h in (data.get("required_headers") or []) if str(h).strip()],
            required_user_agent=(
                str(data["required_user_agent"]).strip()
                if data.get("required_user_agent")
                else None
            ),
            missing_attribution_username=bool(data.get("missing_attribution_username", False)),
            no_out_of_scope_redirects=bool(data.get("no_out_of_scope_redirects", True)),
            poc_required=bool(data.get("poc_required", True)),
            min_severity_floor=_normalize_severity(data.get("min_severity_floor"), "high") or "high",
            required_evidence_level=int(data.get("required_evidence_level") or 3),
            ai_disclosure_required=bool(data.get("ai_disclosure_required", False)),
            requires_self_hosted_instance_evidence=bool(
                data.get("requires_self_hosted_instance_evidence", False)
            ),
            testing_freeze_active=bool(data.get("testing_freeze_active", False)),
            testing_freeze=(
                dict(data["testing_freeze"]) if isinstance(data.get("testing_freeze"), Mapping) else None
            ),
            require_latest_upstream_sync=bool(data.get("require_latest_upstream_sync", True)),
            banned_tools=[str(t) for t in (data.get("banned_tools") or []) if str(t).strip()],
            allowed_environments=[str(e) for e in (data.get("allowed_environments") or []) if str(e).strip()],
        )


@dataclass
class ProgramScopeSchema:
    """Canonical executable Program Scope & Acceptable-Rules Schema built BEFORE testing."""

    program_handle: str
    program_name: str = ""
    schema_version: str = PROGRAM_SCOPE_SCHEMA_VERSION
    policy_url: str = ""
    policy_scopes_url: str = ""
    parsed_at_utc: str = ""
    schema_sha256: str = ""
    parsed_sources: list[str] = field(default_factory=list)
    in_scope_assets: list[ScopeAssetEntry] = field(default_factory=list)
    out_of_scope_assets: list[ScopeAssetEntry] = field(default_factory=list)
    in_scope_repos: list[str] = field(default_factory=list)
    in_scope_hosts: list[str] = field(default_factory=list)
    accepted_cwes: list[str] = field(default_factory=list)
    excluded_cwes: list[str] = field(default_factory=list)
    accepted_vuln_classes: list[str] = field(default_factory=list)
    excluded_vuln_classes: list[str] = field(default_factory=list)
    conditional_vuln_rules: list[VulnerabilityRule] = field(default_factory=list)
    vulnerability_rules: list[VulnerabilityRule] = field(default_factory=list)
    scope_exclusions: list[dict[str, Any]] = field(default_factory=list)
    external_policy_urls: list[str] = field(default_factory=list)
    external_policy_sources: list[ExternalPolicySource] = field(default_factory=list)
    deprecated_components: list[str] = field(default_factory=list)
    testing_constraints: ProgramTestingConstraints = field(default_factory=ProgramTestingConstraints)
    raw_policy_excerpt: str = ""
    policy_version_at: str = ""

    def recompute_hash(self) -> str:
        payload = self.to_dict()
        payload.pop("schema_sha256", None)
        payload.pop("parsed_at_utc", None)
        self.schema_sha256 = _canonical_sha256(payload)
        return self.schema_sha256

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "program_handle": self.program_handle,
            "program_name": self.program_name,
            "policy_url": self.policy_url,
            "policy_scopes_url": self.policy_scopes_url,
            "parsed_at_utc": self.parsed_at_utc,
            "schema_sha256": self.schema_sha256,
            "parsed_sources": list(self.parsed_sources),
            "in_scope_assets": [a.to_dict() for a in self.in_scope_assets],
            "out_of_scope_assets": [a.to_dict() for a in self.out_of_scope_assets],
            "in_scope_repos": list(self.in_scope_repos),
            "in_scope_hosts": list(self.in_scope_hosts),
            "accepted_cwes": list(self.accepted_cwes),
            "excluded_cwes": list(self.excluded_cwes),
            "accepted_vuln_classes": list(self.accepted_vuln_classes),
            "excluded_vuln_classes": list(self.excluded_vuln_classes),
            "conditional_vuln_rules": [r.to_dict() for r in self.conditional_vuln_rules],
            "vulnerability_rules": [r.to_dict() for r in self.vulnerability_rules],
            "scope_exclusions": list(self.scope_exclusions),
            "external_policy_urls": list(self.external_policy_urls),
            "external_policy_sources": [s.to_dict() for s in self.external_policy_sources],
            "deprecated_components": list(self.deprecated_components),
            "testing_constraints": self.testing_constraints.to_dict(),
            "raw_policy_excerpt": self.raw_policy_excerpt,
            "policy_version_at": self.policy_version_at,
        }

    def to_summary_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "program_handle": self.program_handle,
            "program_name": self.program_name,
            "schema_sha256": self.schema_sha256,
            "parsed_at_utc": self.parsed_at_utc,
            "parsed_sources": list(self.parsed_sources),
            "in_scope_assets_count": len(self.in_scope_assets),
            "out_of_scope_assets_count": len(self.out_of_scope_assets),
            "in_scope_repos_count": len(self.in_scope_repos),
            "in_scope_hosts_count": len(self.in_scope_hosts),
            "accepted_vuln_classes": list(self.accepted_vuln_classes),
            "excluded_vuln_classes": list(self.excluded_vuln_classes),
            "conditional_vuln_classes": [r.vuln_class for r in self.conditional_vuln_rules],
            "scope_exclusions_count": len(self.scope_exclusions),
            "external_policy_urls": list(self.external_policy_urls),
            "deprecated_components": list(self.deprecated_components),
            "testing_freeze_active": bool(self.testing_constraints.testing_freeze_active),
            "automated_scanning_prohibited": bool(self.testing_constraints.automated_scanning_prohibited),
            "max_rps": float(self.testing_constraints.max_rps),
            "min_severity_floor": self.testing_constraints.min_severity_floor,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ProgramScopeSchema:
        tc_raw = data.get("testing_constraints")
        tc = (
            ProgramTestingConstraints.from_dict(tc_raw)
            if isinstance(tc_raw, Mapping)
            else ProgramTestingConstraints()
        )
        obj = cls(
            program_handle=normalize_program_handle(str(data.get("program_handle") or "")),
            program_name=str(data.get("program_name") or ""),
            schema_version=str(data.get("schema_version") or PROGRAM_SCOPE_SCHEMA_VERSION),
            policy_url=str(data.get("policy_url") or ""),
            policy_scopes_url=str(data.get("policy_scopes_url") or ""),
            parsed_at_utc=str(data.get("parsed_at_utc") or ""),
            schema_sha256=str(data.get("schema_sha256") or ""),
            parsed_sources=[str(s) for s in (data.get("parsed_sources") or []) if str(s).strip()],
            in_scope_assets=[
                ScopeAssetEntry.from_dict(a)
                for a in (data.get("in_scope_assets") or [])
                if isinstance(a, Mapping)
            ],
            out_of_scope_assets=[
                ScopeAssetEntry.from_dict(a)
                for a in (data.get("out_of_scope_assets") or [])
                if isinstance(a, Mapping)
            ],
            in_scope_repos=[str(r) for r in (data.get("in_scope_repos") or []) if str(r).strip()],
            in_scope_hosts=[str(h) for h in (data.get("in_scope_hosts") or []) if str(h).strip()],
            accepted_cwes=[str(c) for c in (data.get("accepted_cwes") or []) if str(c).strip()],
            excluded_cwes=[str(c) for c in (data.get("excluded_cwes") or []) if str(c).strip()],
            accepted_vuln_classes=[
                str(v) for v in (data.get("accepted_vuln_classes") or []) if str(v).strip()
            ],
            excluded_vuln_classes=[
                str(v) for v in (data.get("excluded_vuln_classes") or []) if str(v).strip()
            ],
            conditional_vuln_rules=[
                VulnerabilityRule.from_dict(r)
                for r in (data.get("conditional_vuln_rules") or [])
                if isinstance(r, Mapping)
            ],
            vulnerability_rules=[
                VulnerabilityRule.from_dict(r)
                for r in (data.get("vulnerability_rules") or [])
                if isinstance(r, Mapping)
            ],
            scope_exclusions=[
                dict(x) for x in (data.get("scope_exclusions") or []) if isinstance(x, Mapping)
            ],
            external_policy_urls=[
                str(u) for u in (data.get("external_policy_urls") or []) if str(u).strip()
            ],
            external_policy_sources=[
                ExternalPolicySource.from_dict(s)
                for s in (data.get("external_policy_sources") or [])
                if isinstance(s, Mapping)
            ],
            deprecated_components=[
                str(d) for d in (data.get("deprecated_components") or []) if str(d).strip()
            ],
            testing_constraints=tc,
            raw_policy_excerpt=str(data.get("raw_policy_excerpt") or ""),
            policy_version_at=str(data.get("policy_version_at") or ""),
        )
        if not obj.schema_sha256:
            obj.recompute_hash()
        return obj


@dataclass
class PreTestTargetCheckResult:
    """Result of evaluating a target repo/URL/host against a ProgramScopeSchema BEFORE testing."""

    allowed: bool
    status: str
    program_handle: str
    schema_parsed: bool
    schema_sha256: str = ""
    target_matched_asset: str = ""
    asset_eligible_for_submission: bool = True
    asset_eligible_for_bounty: bool = False
    asset_max_severity: str = ""
    live_testing_allowed: bool = False
    violated_rules: list[str] = field(default_factory=list)
    required_headers: list[str] = field(default_factory=list)
    max_rps: float = 0.0
    recommended_action: str = "proceed_in_scope"
    rationale: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ProgramSchemaFindingVerdict:
    """Lossless compliance verdict evaluating a finding against a ProgramScopeSchema."""

    allowed: bool
    verdict: str
    program_handle: str
    schema_parsed: bool
    schema_sha256: str = ""
    matched_rules: list[str] = field(default_factory=list)
    violated_rules: list[str] = field(default_factory=list)
    asset_match_status: str = "not_specified"
    recommended_action: str = "allow_candidate"
    rationale: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


# ---------------------------------------------------------------------------
# SSRF-Safe External Policy URL Validation & Fetching (Fail-Closed)
# ---------------------------------------------------------------------------


def unwrap_hackerone_redirect_url(raw_url: str) -> str:
    """
    Unwraps HackerOne external-link redirect modal URLs (e.g.
    `https://hackerone.com/redirect?signature=...&url=https%3A%2F%2Fwww.shopify.com%2Fbugbounty%2Fcriteria%3Fq%3Dineligible-issues`)
    into the underlying target HTTPS URL (up to 3 nested redirect hops).
    """
    s = str(raw_url or "").strip()
    if not s:
        return ""
    for _ in range(3):
        try:
            parsed = urllib.parse.urlparse(s)
        except ValueError:
            return s
        host = (parsed.hostname or "").strip().lower()
        if host in ("hackerone.com", "www.hackerone.com") and parsed.path.rstrip("/").lower() == "/redirect":
            qs = urllib.parse.parse_qs(parsed.query)
            target_vals = qs.get("url") or qs.get("to") or []
            if target_vals and target_vals[0].strip():
                nxt = target_vals[0].strip()
                if nxt == s:
                    break
                s = nxt
                continue
        break
    return s


def _is_shorthand_or_obfuscated_ip(host: str) -> bool:
    """
    Detects non-canonical numeric IPv4 encodings (integer `2130706433`, hex `0x7f000001`,
    octal `0177.0.0.1`, short dotted `127.1`) that bypass naive `ipaddress.ip_address` parsing.
    """
    h = str(host or "").strip().lower().rstrip(".")
    if not h or ":" in h:
        return False
    labels = h.split(".")
    if not (1 <= len(labels) <= 4):
        return False
    if not all(_NUMERIC_IP_LABEL_RE.match(lbl) for lbl in labels):
        return False
    # Canonical 4-label decimal IPv4 without leading zeros is handled by ipaddress.ip_address
    return not (
        len(labels) == 4 and all(lbl.isdigit() and (lbl == "0" or not lbl.startswith("0")) for lbl in labels)
    )


def validate_external_policy_url(
    raw_url: str,
    *,
    resolve_dns: bool = True,
) -> tuple[bool, str, str]:
    """
    Fail-closed SSRF & URL-hygiene validator for external program policy / criteria URLs.

    Returns `(is_safe, normalized_url, reason)`.
    Enforces:
      - Unwraps HackerOne `/redirect?url=...` links first and validates the real target.
      - HTTPS-only (`https://`) — rejects `http://`, `file://`, `javascript:`, `ftp://`, etc.
      - Zero control characters, whitespace, NUL bytes, or embedded `user:pass@` credentials.
      - Rejects localhost, `.localhost`/`.local`/`.internal`, obfuscated numeric/hex/octal IPs,
        and non-standard ports (only 443 / 8443).
      - Always validates IP literals via `validate_target_host(..., allow_private=False)` with
        zero network I/O; performs DNS resolution ONLY when `resolve_dns=True`.
    """
    if not isinstance(raw_url, str) or not raw_url.strip():
        return False, "", "empty_url"
    candidate = unwrap_hackerone_redirect_url(raw_url.strip())
    if not candidate:
        return False, "", "empty_unwrapped_url"
    if any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in candidate):
        return False, "", "forbidden_control_or_whitespace_characters"
    try:
        parsed = urllib.parse.urlparse(candidate)
    except ValueError as exc:
        return False, "", f"malformed_url:{exc}"

    if (parsed.scheme or "").lower() != "https":
        return False, "", f"non_https_scheme_rejected:{parsed.scheme or 'missing'}"
    if parsed.username is not None or parsed.password is not None:
        return False, "", "embedded_credentials_rejected"
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        return False, "", "missing_hostname"
    if host in ("localhost", "localhost.localdomain", "0.0.0.0", "::") or host.endswith(
        (".localhost", ".local", ".internal")
    ):
        return False, "", f"ssrf_private_or_local_host_blocked:{host}"
    if _is_shorthand_or_obfuscated_ip(host):
        return False, "", f"ssrf_obfuscated_ip_host_blocked:{host}"

    try:
        port = parsed.port
    except ValueError:
        return False, "", "invalid_port"
    if port is not None and port not in (443, 8443):
        return False, "", f"non_standard_policy_port_rejected:{port}"

    from engine.safe_network_validator import validate_target_host

    try:
        ipaddress.ip_address(host)
        is_ip_literal = True
    except ValueError:
        is_ip_literal = False

    if is_ip_literal or resolve_dns:
        ok_host, host_reason = validate_target_host(host, allow_private=False)
        if not ok_host:
            return False, "", f"ssrf_blocked:{host_reason}"

    clean_url = urllib.parse.urlunparse(
        (
            "https",
            parsed.netloc,
            parsed.path or "/",
            "",
            parsed.query,
            "",
        )
    )
    return True, clean_url, "ok"


def _resolve_pinned_public_ip(host: str, port: int) -> tuple[bool, str, str]:
    """
    Resolves `host` ONCE, validates EVERY returned address against private/metadata/loopback/
    mapped ranges via `safe_network_validator`, and returns a pinned IP to eliminate DNS
    rebinding TOCTOU between validation and TCP connect.
    """
    from engine.safe_network_validator import is_safe_target_ip, validate_target_host

    ok_host, host_reason = validate_target_host(host, allow_private=False)
    if not ok_host:
        return False, "", f"ssrf_blocked:{host_reason}"
    try:
        ipaddress.ip_address(host)
        return True, host, "ok"
    except ValueError:
        pass
    try:
        addr_info = socket.getaddrinfo(host, int(port), type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        return False, "", f"dns_resolution_failed:{exc}"
    if not addr_info:
        return False, "", "dns_resolution_empty"
    pinned_ip = ""
    for item in addr_info:
        ip_str = str(item[4][0])
        if not is_safe_target_ip(ip_str, allow_private=False):
            return False, "", f"ssrf_dns_rebind_or_private_ip_blocked:{ip_str}"
        if not pinned_ip:
            pinned_ip = ip_str
    return True, pinned_ip, "ok"


class _PinnedIPHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection connecting strictly to a pre-validated IP while preserving TLS SNI & hostname check."""

    def __init__(
        self,
        host: str,
        port: int | None = None,
        *,
        pinned_ip: str,
        expected_host: str,
        timeout: float = 10.0,
        context: ssl.SSLContext | None = None,
    ) -> None:
        eff_ctx = context or ssl.create_default_context()
        eff_ctx.check_hostname = True
        eff_ctx.verify_mode = ssl.CERT_REQUIRED
        super().__init__(host, port=port, timeout=timeout, context=eff_ctx)
        self._pinned_ip = pinned_ip
        self._expected_host = expected_host

    def connect(self) -> None:
        raw_sock = socket.create_connection((self._pinned_ip, self.port), self.timeout, self.source_address)
        try:
            self.sock = self._context.wrap_socket(raw_sock, server_hostname=self._expected_host)
        except Exception:
            raw_sock.close()
            raise


class _PinnedIPHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, *, pinned_ip: str, expected_host: str) -> None:
        super().__init__(context=ssl.create_default_context())
        self._pinned_ip = pinned_ip
        self._expected_host = expected_host

    def https_open(self, req: urllib.request.Request) -> http.client.HTTPResponse:
        def _conn_factory(host: str, **kwargs: Any) -> _PinnedIPHTTPSConnection:
            return _PinnedIPHTTPSConnection(
                host,
                port=kwargs.get("port"),
                pinned_ip=self._pinned_ip,
                expected_host=self._expected_host,
                timeout=float(kwargs.get("timeout", 10.0) or 10.0),
                context=self._context,
            )

        return self.do_open(_conn_factory, req)


def _decode_bounded_response_body(resp: Any, max_bytes: int) -> bytes:
    """Reads up to `max_bytes` and safely bounded-decompresses gzip/deflate (anti-gzip-bomb)."""
    cap = max(64, int(max_bytes))
    raw_bytes = resp.read(cap + 1)
    truncated_raw = len(raw_bytes) > cap
    if truncated_raw:
        raw_bytes = raw_bytes[:cap]

    hdrs = getattr(resp, "headers", None)
    enc = str(hdrs.get("Content-Encoding") or "").strip().lower() if hdrs else ""
    if "gzip" in enc or (not enc and raw_bytes.startswith(b"\x1f\x8b")):
        try:
            decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
            out = decomp.decompress(raw_bytes, cap)
            return out[:cap]
        except zlib.error:
            try:
                return gzip.decompress(raw_bytes)[:cap]
            except OSError:
                return raw_bytes
    if "deflate" in enc:
        for wbits in (zlib.MAX_WBITS, -zlib.MAX_WBITS):
            try:
                decomp = zlib.decompressobj(wbits)
                return decomp.decompress(raw_bytes, cap)[:cap]
            except zlib.error:
                continue
    return raw_bytes


def extract_external_policy_urls(
    policy_text: str,
    *,
    extra_urls: Sequence[str] = (),
) -> list[str]:
    """
    Discovers candidate external program policy / criteria URLs from policy Markdown/HTML
    (including HackerOne redirect modals) plus explicit `extra_urls`.
    Filters out social/CDN/asset URLs and deduplicates normalized HTTPS URLs.
    """
    candidates: list[tuple[str, str]] = []
    txt = str(policy_text or "")

    for label, url in _MD_LINK_RE.findall(txt):
        candidates.append((label, url))
    for url in _HREF_LINK_RE.findall(txt):
        candidates.append(("", url))
    for url in _URL_IN_TEXT_RE.findall(txt):
        cleaned = url.rstrip(".,;:!?)")
        candidates.append(("", cleaned))
    for eu in extra_urls or ():
        if str(eu or "").strip():
            candidates.append(("explicit_external_policy", str(eu).strip()))

    out: list[str] = []
    seen: set[str] = set()
    for label, raw_u in candidates:
        unwrapped = unwrap_hackerone_redirect_url(raw_u)
        try:
            p = urllib.parse.urlparse(unwrapped)
        except ValueError:
            continue
        if (p.scheme or "").lower() != "https":
            continue
        host = (p.hostname or "").strip().lower().rstrip(".")
        if not host or host in _IGNORED_EXTERNAL_URL_HOSTS:
            continue
        if host in ("github.com", "gitlab.com", "bitbucket.org") and not any(
            k in (p.path or "").lower() for k in ("security.md", "policy", "bounty", "advisories")
        ):
            continue
        # Keep HackerOne policy_scopes links and any explicit URL or keyword-matching external policy URL
        is_explicit = label == "explicit_external_policy"
        is_h1_policy_scopes = host in ("hackerone.com", "www.hackerone.com") and "policy_scopes" in (
            p.path or ""
        ).lower()
        combined = f"{label} {p.path} {p.query}".lower()
        has_policy_kw = any(kw in combined for kw in _POLICY_URL_KEYWORDS)
        if not (is_explicit or is_h1_policy_scopes or has_policy_kw):
            continue
        if host in ("hackerone.com", "www.hackerone.com") and not (is_explicit or is_h1_policy_scopes):
            continue
        norm_u = urllib.parse.urlunparse(("https", p.netloc, p.path or "/", "", p.query, ""))
        if norm_u not in seen:
            seen.add(norm_u)
            out.append(norm_u)
    return out


class _NoAutoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _extract_assigned_json_blobs(script_text: str) -> list[str]:
    """Safely extracts JSON object payloads from SPA state assignments like `window.__APOLLO_STATE__ = {...}`."""
    blobs: list[str] = []
    for m in re.finditer(
        r"(?:window\.)?(?:__APOLLO_STATE__|__NEXT_DATA__|__INITIAL_STATE__|__PRELOADED_STATE__|structuredScopes)\s*=\s*(\{)",
        script_text or "",
    ):
        start = m.start(1)
        depth = 0
        in_str = False
        esc = False
        end = -1
        for i in range(start, min(len(script_text), start + 262_144)):
            ch = script_text[i]
            if in_str:
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == '"':
                    in_str = False
                continue
            if ch == '"':
                in_str = True
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    end = i + 1
                    break
        if end > start:
            blobs.append(script_text[start:end])
    return blobs


class _StructuredHTMLTextExtractor(HTMLParser):
    """Extracts clean structured text, heading-scoped HTML tables, and SPA JSON payloads (stdlib-only)."""

    _BLOCK_TAGS = frozenset(
        {
            "h1",
            "h2",
            "h3",
            "h4",
            "h5",
            "h6",
            "p",
            "li",
            "div",
            "section",
            "article",
            "br",
            "tr",
            "dt",
            "dd",
        }
    )
    _SKIP_TAGS = frozenset({"script", "style", "noscript", "svg", "template"})

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._skip_depth = 0
        self._heading_tag: str = ""
        self._heading_buf: list[str] = []
        self._scope_section: str = "neutral"
        self._chunks: list[str] = []
        self.tables: list[list[list[str]]] = []
        self.table_contexts: list[str] = []
        self._in_table = False
        self._cur_table: list[list[str]] = []
        self._cur_table_ctx: str = "neutral"
        self._cur_row: list[str] | None = None
        self._cur_cell: list[str] | None = None
        self.links: list[tuple[str, str]] = []
        self._cur_link_href: str = ""
        self._cur_link_text: list[str] = []
        self.script_json_blobs: list[str] = []
        self._capture_script_mode: str = ""  # "" | "json" | "js"
        self._cur_script_chunks: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        for prop_attr in ("data-react-props", "data-props", "data-structured-scopes"):
            raw_prop = attr_map.get(prop_attr, "").strip()
            if raw_prop.startswith(("{", "[")):
                self.script_json_blobs.append(raw_prop)
        if t == "script":
            stype = attr_map.get("type", "").lower()
            sid = attr_map.get("id", "").lower()
            if "json" in stype or sid in ("__next_data__", "policy-scopes-data", "structured-scopes"):
                self._capture_script_mode = "json"
                self._cur_script_chunks = []
            elif not stype or "javascript" in stype:
                self._capture_script_mode = "js"
                self._cur_script_chunks = []
        if t in self._SKIP_TAGS:
            self._skip_depth += 1
            return
        if self._skip_depth > 0:
            return
        if t in ("h1", "h2", "h3", "h4", "h5", "h6"):
            self._heading_tag = t
            self._heading_buf = []
            self._chunks.append(f"\n{'#' * int(t[1])} ")
        elif t == "li":
            self._chunks.append("\n- ")
        elif t in self._BLOCK_TAGS:
            self._chunks.append("\n")
        if t == "table":
            self._in_table = True
            self._cur_table = []
            self._cur_table_ctx = self._scope_section
        elif t == "tr" and self._in_table:
            self._cur_row = []
        elif t in ("td", "th") and self._cur_row is not None:
            self._cur_cell = []
        elif t == "a":
            href = attr_map.get("href", "").strip()
            if href:
                self._cur_link_href = href
                self._cur_link_text = []

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "script" and self._capture_script_mode:
            blob = "".join(self._cur_script_chunks).strip()
            if blob:
                if self._capture_script_mode == "json":
                    self.script_json_blobs.append(blob)
                else:
                    self.script_json_blobs.extend(_extract_assigned_json_blobs(blob))
            self._capture_script_mode = ""
            self._cur_script_chunks = []
        if t in self._SKIP_TAGS:
            self._skip_depth = max(0, self._skip_depth - 1)
            return
        if self._skip_depth > 0:
            return
        if t == self._heading_tag:
            heading_txt = re.sub(r"\s+", " ", "".join(self._heading_buf)).strip()
            if _INELIGIBLE_HEADING_RE.search(heading_txt):
                self._scope_section = "out_of_scope"
            elif _ELIGIBLE_HEADING_RE.search(heading_txt):
                self._scope_section = "in_scope"
            self._chunks.append("\n")
            self._heading_tag = ""
            self._heading_buf = []
        elif t in self._BLOCK_TAGS:
            self._chunks.append("\n")
        if t in ("td", "th") and self._cur_cell is not None and self._cur_row is not None:
            cell_txt = re.sub(r"\s+", " ", "".join(self._cur_cell)).strip()
            self._cur_row.append(cell_txt)
            self._cur_cell = None
        elif t == "tr" and self._cur_row is not None:
            if any(c.strip() for c in self._cur_row):
                self._cur_table.append(self._cur_row)
            self._cur_row = None
        elif t == "table" and self._in_table:
            if self._cur_table:
                self.tables.append(self._cur_table)
                self.table_contexts.append(self._cur_table_ctx)
            self._cur_table = []
            self._in_table = False
        elif t == "a" and self._cur_link_href:
            label = re.sub(r"\s+", " ", "".join(self._cur_link_text)).strip()
            self.links.append((label, self._cur_link_href))
            self._cur_link_href = ""
            self._cur_link_text = []

    def handle_data(self, data: str) -> None:
        if self._capture_script_mode:
            self._cur_script_chunks.append(data)
            return
        if self._skip_depth > 0:
            return
        self._chunks.append(data)
        if self._heading_tag:
            self._heading_buf.append(data)
        if self._cur_cell is not None:
            self._cur_cell.append(data)
        if self._cur_link_href:
            self._cur_link_text.append(data)

    def get_text(self) -> str:
        raw = "".join(self._chunks)
        lines = [re.sub(r"[ \t]+", " ", ln).strip() for ln in raw.splitlines()]
        return "\n".join(ln for ln in lines if ln)


def fetch_external_policy_document(
    url: str,
    *,
    allow_network: bool = False,
    dry_run: bool = False,
    timeout_sec: float = 10.0,
    max_bytes: int = 524_288,
    max_redirects: int = 3,
    opener: urllib.request.OpenerDirector | None = None,
) -> tuple[str, ExternalPolicySource]:
    """
    Fetches an external program policy / criteria document with fail-closed SSRF
    validation on BOTH the initial URL and every HTTP redirect hop, using single-resolution
    IP pinning to eliminate DNS-rebinding TOCTOU and bounded gzip/deflate decompression.

    Never performs DNS lookups or network I/O when `dry_run=True`, `allow_network=False`,
    or `RFCHUNT_OFFLINE=1`.
    """
    # Phase 1: Pure offline SSRF & URL hygiene check (zero DNS packets!)
    ok_syn, norm_url, syn_reason = validate_external_policy_url(url, resolve_dns=False)
    if not ok_syn:
        return "", ExternalPolicySource(
            url=str(url or ""),
            resolved_url="",
            status="ssrf_blocked",
            error=syn_reason,
        )
    if dry_run:
        return "", ExternalPolicySource(
            url=str(url or ""),
            resolved_url=norm_url,
            status="dry_run_skipped",
        )
    if not allow_network or os.environ.get("RFCHUNT_OFFLINE") == "1":
        return "", ExternalPolicySource(
            url=str(url or ""),
            resolved_url=norm_url,
            status="offline_skipped",
        )

    current_url = norm_url
    headers = {
        "User-Agent": "RFCHunt-PolicySchemaParser/1.0 (+https://github.com/oyesanyf/rfchunt)",
        "Accept": "text/html,application/json,text/markdown,text/plain;q=0.9,*/*;q=0.1",
        "Accept-Encoding": "gzip, deflate, identity",
    }

    for _hop in range(max(0, int(max_redirects)) + 1):
        # Phase 2: Online DNS validation & IP pinning on EVERY hop (eliminates TOCTOU DNS rebinding)
        if opener is not None:
            ok_live, current_url, live_reason = validate_external_policy_url(current_url, resolve_dns=True)
            if not ok_live:
                return "", ExternalPolicySource(
                    url=str(url or ""),
                    resolved_url=current_url,
                    status="ssrf_blocked",
                    error=live_reason if _hop == 0 else f"redirect_hop_blocked:{live_reason}",
                )
            eff_opener = opener
        else:
            parsed_hop = urllib.parse.urlparse(current_url)
            hop_host = (parsed_hop.hostname or "").strip().lower().rstrip(".")
            hop_port = parsed_hop.port or 443
            ok_pin, pinned_ip, pin_reason = _resolve_pinned_public_ip(hop_host, hop_port)
            if not ok_pin:
                return "", ExternalPolicySource(
                    url=str(url or ""),
                    resolved_url=current_url,
                    status="ssrf_blocked",
                    error=pin_reason if _hop == 0 else f"redirect_hop_blocked:{pin_reason}",
                )
            eff_opener = urllib.request.build_opener(
                _NoAutoRedirectHandler(),
                _PinnedIPHTTPSHandler(pinned_ip=pinned_ip, expected_host=hop_host),
            )

        req = urllib.request.Request(current_url, headers=headers, method="GET")
        try:
            with eff_opener.open(req, timeout=float(timeout_sec)) as resp:
                status_code = int(getattr(resp, "status", 200) or 200)
                location = resp.headers.get("Location") if getattr(resp, "headers", None) else None
                if status_code in (301, 302, 303, 307, 308) and location:
                    next_raw = urllib.parse.urljoin(current_url, str(location).strip())
                    ok_next, norm_next, next_reason = validate_external_policy_url(next_raw, resolve_dns=False)
                    if not ok_next:
                        return "", ExternalPolicySource(
                            url=str(url or ""),
                            resolved_url=current_url,
                            status="ssrf_blocked",
                            http_status=status_code,
                            error=f"redirect_hop_blocked:{next_reason}",
                        )
                    current_url = norm_next
                    continue
                if not (200 <= status_code < 300):
                    return "", ExternalPolicySource(
                        url=str(url or ""),
                        resolved_url=current_url,
                        status="fetch_error",
                        http_status=status_code,
                        error=f"http_error:{status_code}",
                    )
                raw_bytes = _decode_bounded_response_body(resp, max_bytes)
                text = raw_bytes.decode("utf-8", errors="replace")
                digest = hashlib.sha256(raw_bytes).hexdigest()
                return text, ExternalPolicySource(
                    url=str(url or ""),
                    resolved_url=current_url,
                    status="parsed",
                    http_status=status_code,
                    content_sha256=digest,
                )
        except urllib.error.HTTPError as http_exc:
            code = int(getattr(http_exc, "code", 0) or 0)
            location = http_exc.headers.get("Location") if getattr(http_exc, "headers", None) else None
            if code in (301, 302, 303, 307, 308) and location:
                next_raw = urllib.parse.urljoin(current_url, str(location).strip())
                ok_next, norm_next, next_reason = validate_external_policy_url(next_raw, resolve_dns=False)
                if not ok_next:
                    return "", ExternalPolicySource(
                        url=str(url or ""),
                        resolved_url=current_url,
                        status="ssrf_blocked",
                        http_status=code,
                        error=f"redirect_hop_blocked:{next_reason}",
                    )
                current_url = norm_next
                continue
            return "", ExternalPolicySource(
                url=str(url or ""),
                resolved_url=current_url,
                status="fetch_error",
                http_status=code,
                error=f"http_error:{code}",
            )
        except Exception as exc:  # noqa: BLE001
            return "", ExternalPolicySource(
                url=str(url or ""),
                resolved_url=current_url,
                status="fetch_error",
                error=f"{type(exc).__name__}:{str(exc)[:180]}",
            )

    return "", ExternalPolicySource(
        url=str(url or ""),
        resolved_url=current_url,
        status="fetch_error",
        error="too_many_redirects",
    )


# ---------------------------------------------------------------------------
# Multi-Format Scope & External Criteria Parsers
# ---------------------------------------------------------------------------


def _infer_asset_type(identifier: str, raw_type: str = "") -> str:
    rt = re.sub(r"[^A-Z0-9_]+", "_", str(raw_type or "").strip().upper()).strip("_")
    if rt in ALLOWED_ASSET_TYPES:
        return rt
    rt_aliases = {
        "WEB": "URL",
        "WEBSITE": "URL",
        "WEB_APP": "URL",
        "WEB_APPLICATION": "URL",
        "DOMAIN_NAME": "DOMAIN",
        "HOST": "DOMAIN",
        "WILDCARD_DOMAIN": "WILDCARD",
        "REPO": "SOURCE_CODE",
        "GITHUB": "SOURCE_CODE",
        "GIT": "SOURCE_CODE",
        "ANDROID": "GOOGLE_PLAY_APP_ID",
        "IOS": "APPLE_STORE_APP_ID",
        "APK": "OTHER_APK",
        "IPA": "OTHER_IPA",
        "LLM": "AI_MODEL",
        "AI": "AI_MODEL",
    }
    if rt in rt_aliases:
        return rt_aliases[rt]
    low = str(identifier or "").strip().lower()
    if any(h in low for h in ("github.com/", "gitlab.com/", "bitbucket.org/")):
        return "SOURCE_CODE"
    if low.startswith("*.") or "*." in low:
        return "WILDCARD"
    if low.startswith(("http://", "https://")):
        return "API" if "/api" in low or "api." in low else "URL"
    if re.match(r"^\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}$", low):
        return "CIDR"
    if re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", low):
        return "IP_ADDRESS"
    if re.match(r"^com\.[a-z0-9_.]+$", low):
        return "GOOGLE_PLAY_APP_ID"
    if "." in low and " " not in low:
        return "DOMAIN"
    return "OTHER"


def _parse_bool_cell(val: Any, default: bool = True) -> bool:
    if isinstance(val, bool):
        return val
    s = str(val or "").strip().lower()
    if not s:
        return default
    if s in ("true", "yes", "eligible", "in scope", "in-scope", "in_scope", "bounty", "paid", "1", "y"):
        return True
    if s in (
        "false",
        "no",
        "ineligible",
        "not eligible",
        "out of scope",
        "out-of-scope",
        "out_of_scope",
        "none",
        "0",
        "n",
        "no bounty",
    ):
        return False
    if "out of scope" in s or "ineligible" in s or "not eligible" in s or s.startswith("no "):
        return False
    if "in scope" in s or "eligible" in s or "yes" in s:
        return True
    return default


def _extract_scope_dicts_from_json(obj: Any) -> list[dict[str, Any]]:
    """
    Recursively extracts HackerOne `structured_scopes` records from arbitrary JSON/GraphQL
    payloads, normalizing both snake_case and camelCase field names.
    """
    found: list[dict[str, Any]] = []
    seen_ids: set[tuple[str, bool]] = set()

    def _walk(node: Any) -> None:
        if isinstance(node, list):
            for item in node:
                _walk(item)
            return
        if not isinstance(node, Mapping):
            return
        attrs = node.get("attributes") if isinstance(node.get("attributes"), Mapping) else node
        if isinstance(attrs, Mapping):
            raw_ident = attrs.get("asset_identifier")
            if raw_ident is None:
                raw_ident = attrs.get("assetIdentifier")
            ident = str(raw_ident or "").strip()
            if ident:
                raw_elig = attrs.get("eligible_for_submission")
                if raw_elig is None:
                    raw_elig = attrs.get("eligibleForSubmission")
                if raw_elig is None:
                    raw_elig = attrs.get("in_scope")
                if raw_elig is None:
                    raw_elig = attrs.get("inScope")
                elig = _parse_bool_cell(raw_elig, True)
                raw_bounty = attrs.get("eligible_for_bounty")
                if raw_bounty is None:
                    raw_bounty = attrs.get("eligibleForBounty")
                raw_type = attrs.get("asset_type")
                if raw_type is None:
                    raw_type = attrs.get("assetType")
                raw_sev = attrs.get("max_severity")
                if raw_sev is None:
                    raw_sev = attrs.get("maxSeverity")
                raw_instr = attrs.get("instruction")
                if raw_instr is None:
                    raw_instr = attrs.get("description")
                key = (ident.lower(), elig)
                if key not in seen_ids:
                    seen_ids.add(key)
                    found.append(
                        {
                            "asset_identifier": ident,
                            "asset_type": str(raw_type or ""),
                            "eligible_for_submission": elig,
                            "eligible_for_bounty": _parse_bool_cell(raw_bounty, False),
                            "max_severity": str(raw_sev or ""),
                            "instruction": str(raw_instr or ""),
                        }
                    )
        for k, v in node.items():
            if k in ("attributes",):
                continue
            if isinstance(v, (dict, list)):
                _walk(v)

    _walk(obj)
    return found


def _locate_scope_table_columns(header: Sequence[str]) -> tuple[int, int, int, int, int, int]:
    """Resolves `(asset_col, type_col, elig_col, bounty_col, sev_col, instr_col)` without bounty/submission collision."""
    hdr = [str(c or "").strip().lower() for c in header]
    asset_col = next(
        (i for i, h in enumerate(hdr) if any(k in h for k in ("asset", "domain", "target", "identifier"))),
        -1,
    )
    if asset_col < 0:
        asset_col = next((i for i, h in enumerate(hdr) if "scope" in h), 0)
    type_col = next((i for i, h in enumerate(hdr) if "type" in h), -1)
    bounty_col = next(
        (i for i, h in enumerate(hdr) if ("bounty" in h or "reward" in h) and i != asset_col),
        -1,
    )
    elig_col = next(
        (
            i
            for i, h in enumerate(hdr)
            if i != asset_col
            and i != bounty_col
            and (
                any(k in h for k in ("submission", "in scope", "in-scope", "coverage", "scope"))
                or ("eligible" in h and "bounty" not in h and "reward" not in h)
            )
        ),
        -1,
    )
    sev_col = next((i for i, h in enumerate(hdr) if "severity" in h), -1)
    instr_col = next(
        (i for i, h in enumerate(hdr) if any(k in h for k in ("instruction", "note", "detail", "description"))),
        -1,
    )
    return asset_col, type_col, elig_col, bounty_col, sev_col, instr_col


def parse_policy_scopes_document(
    raw_content: str,
    *,
    source: str = "policy_scopes",
) -> tuple[list[ScopeAssetEntry], list[str]]:
    """
    Parses a HackerOne `policy_scopes` document (e.g. `https://hackerone.com/okg/policy_scopes`
    HTML page, embedded SPA JSON/GraphQL dump, or Markdown scope table) into structured
    `ScopeAssetEntry` records plus any discovered external policy URLs.
    """
    text = str(raw_content or "").strip()
    if not text:
        return [], []

    entries: list[ScopeAssetEntry] = []
    discovered_urls: list[str] = []
    seen_keys: set[tuple[str, bool]] = set()

    def _add_entry(entry: ScopeAssetEntry) -> None:
        if not entry.asset_identifier:
            return
        key = (entry.asset_identifier.lower(), bool(entry.eligible_for_submission))
        if key not in seen_keys:
            seen_keys.add(key)
            entries.append(entry)

    # 1. Direct JSON payload
    if text.startswith(("{", "[")):
        try:
            parsed_json = json.loads(text)
            for rec in _extract_scope_dicts_from_json(parsed_json):
                ident = str(rec.get("asset_identifier") or "").strip()
                instr = str(rec.get("instruction") or "").strip()
                dep = bool(_DEPRECATED_LINE_RE.search(f"{ident} {instr}"))
                _add_entry(
                    ScopeAssetEntry(
                        asset_identifier=ident,
                        asset_type=_infer_asset_type(ident, str(rec.get("asset_type") or "")),
                        eligible_for_submission=_parse_bool_cell(rec.get("eligible_for_submission"), True),
                        eligible_for_bounty=_parse_bool_cell(rec.get("eligible_for_bounty"), False),
                        max_severity=_normalize_severity(rec.get("max_severity"), ""),
                        instruction=instr,
                        deprecated=dep,
                        source=source,
                    )
                )
            return entries, extract_external_policy_urls(text)
        except json.JSONDecodeError:
            pass

    # 2. HTML document (embedded JSON/SPA script tags + heading-aware HTML tables + links)
    looks_html = (
        "<html" in text.lower()
        or "<table" in text.lower()
        or "<script" in text.lower()
        or "<tr" in text.lower()
        or "data-react-props" in text.lower()
    )
    if looks_html:
        parser = _StructuredHTMLTextExtractor()
        parser.feed(text)
        for label, href in parser.links:
            for u in extract_external_policy_urls(f"[{label}]({href})"):
                if u not in discovered_urls:
                    discovered_urls.append(u)
        for blob in parser.script_json_blobs:
            try:
                jdoc = json.loads(blob)
            except json.JSONDecodeError:
                continue
            for rec in _extract_scope_dicts_from_json(jdoc):
                ident = str(rec.get("asset_identifier") or "").strip()
                instr = str(rec.get("instruction") or "").strip()
                dep = bool(_DEPRECATED_LINE_RE.search(f"{ident} {instr}"))
                _add_entry(
                    ScopeAssetEntry(
                        asset_identifier=ident,
                        asset_type=_infer_asset_type(ident, str(rec.get("asset_type") or "")),
                        eligible_for_submission=_parse_bool_cell(rec.get("eligible_for_submission"), True),
                        eligible_for_bounty=_parse_bool_cell(rec.get("eligible_for_bounty"), False),
                        max_severity=_normalize_severity(rec.get("max_severity"), ""),
                        instruction=instr,
                        deprecated=dep,
                        source=f"{source}:embedded_json",
                    )
                )

        # Parse HTML scope tables (header-aware AND heading-section-aware)
        for t_idx, table in enumerate(parser.tables):
            if len(table) < 2:
                continue
            table_ctx = parser.table_contexts[t_idx] if t_idx < len(parser.table_contexts) else "neutral"
            default_elig = table_ctx != "out_of_scope"
            asset_col, type_col, elig_col, bounty_col, sev_col, instr_col = _locate_scope_table_columns(table[0])
            for row in table[1:]:
                if asset_col >= len(row):
                    continue
                ident = row[asset_col].strip()
                if not ident or ident.lower() in ("asset", "asset identifier", "target"):
                    continue
                raw_type = row[type_col] if (0 <= type_col < len(row)) else ""
                raw_elig = row[elig_col] if (0 <= elig_col < len(row)) else ""
                raw_bounty = row[bounty_col] if (0 <= bounty_col < len(row)) else ""
                raw_sev = row[sev_col] if (0 <= sev_col < len(row)) else ""
                raw_instr = row[instr_col] if (0 <= instr_col < len(row)) else ""
                row_blob = " ".join(row).lower()
                if raw_elig:
                    elig_sub = _parse_bool_cell(raw_elig, default_elig)
                elif "out of scope" in row_blob or "ineligible" in row_blob:
                    elig_sub = False
                else:
                    elig_sub = default_elig
                elig_bounty = _parse_bool_cell(raw_bounty, False) if raw_bounty else False
                max_sev = _normalize_severity(raw_sev, "")
                if max_sev == "none":
                    elig_sub = False
                dep = bool(_DEPRECATED_LINE_RE.search(f"{ident} {raw_instr}"))
                _add_entry(
                    ScopeAssetEntry(
                        asset_identifier=ident,
                        asset_type=_infer_asset_type(ident, raw_type),
                        eligible_for_submission=elig_sub,
                        eligible_for_bounty=elig_bounty if elig_sub else False,
                        max_severity=max_sev,
                        instruction=raw_instr,
                        deprecated=dep,
                        source=f"{source}:html_table",
                    )
                )
        plain_text = parser.get_text()
    else:
        plain_text = text

    for u in extract_external_policy_urls(plain_text):
        if u not in discovered_urls:
            discovered_urls.append(u)

    # 3. Markdown pipe tables (`| Asset | Type | Eligible | Bounty | Max Severity |`), heading-section-aware
    md_lines = plain_text.splitlines()
    md_section = "neutral"
    idx = 0
    while idx < len(md_lines):
        ln = md_lines[idx].strip()
        if ln.startswith("#") or (len(ln) <= 70 and ln.endswith(":") and not ln.startswith("|")):
            if _INELIGIBLE_HEADING_RE.search(ln):
                md_section = "out_of_scope"
            elif _ELIGIBLE_HEADING_RE.search(ln):
                md_section = "in_scope"
            idx += 1
            continue
        if ln.startswith("|") and ln.endswith("|") and idx + 1 < len(md_lines) and "---" in md_lines[idx + 1]:
            hdr = [c.strip().lower() for c in ln.strip("|").split("|")]
            asset_col, type_col, elig_col, bounty_col, sev_col, instr_col = _locate_scope_table_columns(hdr)
            default_elig = md_section != "out_of_scope"
            idx += 2
            while idx < len(md_lines) and md_lines[idx].strip().startswith("|"):
                cells = [c.strip().strip("`") for c in md_lines[idx].strip().strip("|").split("|")]
                if asset_col < len(cells) and cells[asset_col]:
                    ident = cells[asset_col]
                    raw_type = cells[type_col] if (0 <= type_col < len(cells)) else ""
                    raw_elig = cells[elig_col] if (0 <= elig_col < len(cells)) else ""
                    raw_bounty = cells[bounty_col] if (0 <= bounty_col < len(cells)) else ""
                    raw_sev = cells[sev_col] if (0 <= sev_col < len(cells)) else ""
                    raw_instr = cells[instr_col] if (0 <= instr_col < len(cells)) else ""
                    row_blob = " ".join(cells).lower()
                    if raw_elig:
                        elig_sub = _parse_bool_cell(raw_elig, default_elig)
                    elif "out of scope" in row_blob or "ineligible" in row_blob:
                        elig_sub = False
                    else:
                        elig_sub = default_elig
                    elig_bounty = _parse_bool_cell(raw_bounty, False) if raw_bounty else False
                    max_sev = _normalize_severity(raw_sev, "")
                    if max_sev == "none":
                        elig_sub = False
                    dep = bool(_DEPRECATED_LINE_RE.search(f"{ident} {raw_instr}"))
                    _add_entry(
                        ScopeAssetEntry(
                            asset_identifier=ident,
                            asset_type=_infer_asset_type(ident, raw_type),
                            eligible_for_submission=elig_sub,
                            eligible_for_bounty=elig_bounty if elig_sub else False,
                            max_severity=max_sev,
                            instruction=raw_instr,
                            deprecated=dep,
                            source=f"{source}:markdown_table",
                        )
                    )
                idx += 1
            continue
        idx += 1

    return entries, discovered_urls


def parse_policy_rules_from_document(
    raw_content: str,
    *,
    source: str = "policy_text",
    source_url: str = "",
) -> dict[str, Any]:
    """
    Deterministically parses a program policy or external criteria document (HTML or Markdown/text,
    such as `https://www.shopify.com/bugbounty/criteria?q=ineligible-issues`) into structured
    `VulnerabilityRule` objects, deprecated component hints, banned tools, and discovered external links.
    """
    raw = str(raw_content or "").strip()
    if not raw:
        return {
            "rules": [],
            "deprecated_components": [],
            "banned_tools": [],
            "discovered_urls": [],
            "min_severity_floor": "",
            "poc_required": False,
        }

    if "<html" in raw.lower() or "<body" in raw.lower() or "<li" in raw.lower() or "<h2" in raw.lower():
        extractor = _StructuredHTMLTextExtractor()
        extractor.feed(raw)
        plain = extractor.get_text()
        discovered_urls = extract_external_policy_urls(raw)
        for lbl, href in extractor.links:
            for u in extract_external_policy_urls(f"[{lbl}]({href})"):
                if u not in discovered_urls:
                    discovered_urls.append(u)
    else:
        plain = raw
        discovered_urls = extract_external_policy_urls(raw)

    rules: list[VulnerabilityRule] = []
    seen_rules: set[tuple[str, str]] = set()
    deprecated_components: list[str] = []
    banned_tools: list[str] = []
    min_severity_floor = ""
    poc_required = False

    # URL hint (e.g., `?q=ineligible-issues` starts in ineligible context by default if no heading precedes)
    url_low = str(source_url or "").lower()
    section_mode = (
        "exclude"
        if any(k in url_low for k in ("ineligible", "out-of-scope", "excluded", "non-qualifying"))
        else "neutral"
    )

    lines = plain.splitlines()
    for idx, raw_line in enumerate(lines, start=1):
        ln = raw_line.strip()
        if not ln:
            continue
        ln_low = ln.lower()

        # Detect section heading transitions (never allow short inline prose sentences like
        # "Clickjacking is not eligible." to corrupt section_mode for subsequent lines!)
        ln_no_bullet = not ln.startswith(("-", "*", "•"))
        has_vuln_mention = bool(_classify_vuln_classes(ln))
        is_explicit_md_heading = ln.startswith("#")
        is_colon_heading = len(ln) <= 90 and ln.endswith(":") and ln_no_bullet and not has_vuln_mention
        is_title_heading = (
            len(ln) <= 65
            and ln_no_bullet
            and not ln.endswith((".", "!", "?"))
            and not has_vuln_mention
            and bool(_INELIGIBLE_HEADING_RE.search(ln) or _ELIGIBLE_HEADING_RE.search(ln))
        )
        if is_explicit_md_heading or is_colon_heading or is_title_heading:
            if _INELIGIBLE_HEADING_RE.search(ln):
                section_mode = "exclude"
            elif _ELIGIBLE_HEADING_RE.search(ln):
                section_mode = "allow"
            else:
                section_mode = "neutral"

        # Check PoC and severity hints
        if any(
            tok in ln_low
            for tok in (
                "proof of concept",
                "proof-of-concept",
                "working poc",
                "reproducible poc",
                "demonstrate security impact",
                "deployed application",
            )
        ):
            poc_required = True
        if re.search(r"\b(?:high\s+and\s+critical\s+only|minimum\s+severity[:\s]+high|only\s+high[\s/]+critical)\b", ln_low):
            min_severity_floor = "high"
        elif re.search(r"\bcritical\s+(?:vulnerabilities?\s+)?only\b", ln_low):
            min_severity_floor = "critical"

        # Check banned automated tools (supports both "prohibited: sqlmap" and "sqlmap is prohibited")
        m_ban = _BANNED_TOOLS_RE.search(ln)
        if m_ban:
            span = m_ban.group(1).lower()
            for tool_nm in _KNOWN_TOOL_NAMES:
                if tool_nm in span and tool_nm not in banned_tools:
                    banned_tools.append(tool_nm)
        elif _TOOL_PROHIBITION_LINE_RE.search(ln):
            for tool_nm in _KNOWN_TOOL_NAMES:
                if re.search(rf"\b{re.escape(tool_nm)}\b", ln_low) and tool_nm not in banned_tools:
                    banned_tools.append(tool_nm)

        # Check deprecated / EOL / archived components (strip migration/replacement clauses first!)
        if _DEPRECATED_LINE_RE.search(ln):
            dep_span = _MIGRATION_SPLIT_RE.split(ln, maxsplit=1)[0]
            # Capture explicit repo URLs or bare `owner/repo` slugs mentioned on the deprecated side only
            for m_slug in _REPO_SLUG_RE.finditer(dep_span):
                slug = m_slug.group(1).lower()
                if slug not in deprecated_components:
                    deprecated_components.append(slug)
            _prose_pairs = {
                "and/or",
                "http/https",
                "yes/no",
                "high/critical",
                "low/medium",
                "client/server",
                "read/write",
                "in/out",
                "web/api",
                "ios/android",
                "eol/deprecated",
                "deprecated/archived",
                "deprecated/retired",
            }
            for m_bare in re.finditer(
                r"(?<![A-Za-z0-9_.:/])([A-Za-z0-9][A-Za-z0-9_.-]{1,40}/[A-Za-z0-9][A-Za-z0-9_.-]{2,60})(?![A-Za-z0-9_./])",
                dep_span,
            ):
                cand = m_bare.group(1).lower().rstrip(".")
                if cand in _prose_pairs or cand.startswith(("http/", "https/")):
                    continue
                if ("-" in cand or "_" in cand or "." in cand) and cand not in deprecated_components:
                    deprecated_components.append(cand)
            for m_sdk in re.finditer(
                r"\b([a-z0-9_.-]+(?:[-_](?:sdk|api|php|client|gem|plugin|v[0-9]+)))\b",
                dep_span,
                re.IGNORECASE,
            ):
                tok = m_sdk.group(1).lower()
                if len(tok) >= 5 and tok not in _GENERIC_SDK_TOKENS and tok not in deprecated_components:
                    deprecated_components.append(tok)

        # Split contrastive multi-clause sentences ("X is eligible, but Y is ineligible")
        _excl_rx = re.compile(
            r"\b(?:ineligible|out[\s-]+of[\s-]+scope|not\s+eligible|excluded|non[\s-]+qualifying|"
            r"will\s+not\s+(?:be\s+)?(?:reward|accept|qualify)|do\s+not\s+(?:submit|report)|not\s+accepted)\b",
            re.IGNORECASE,
        )
        _allow_rx = re.compile(
            r"\b(?:eligible\s+for\s+(?:bounty|submission)|is\s+eligible|are\s+eligible|"
            r"in[\s-]+scope|accepted\s+vulnerabilit|we\s+reward)\b",
            re.IGNORECASE,
        )
        clauses = (
            re.split(r"(?:,\s*but\s+|;\s*however,?\s+|\s+whereas\s+)", ln, flags=re.IGNORECASE)
            if (_excl_rx.search(ln_low) and _allow_rx.search(ln_low))
            else [ln]
        )

        for clause in clauses:
            cl = clause.strip()
            if not cl:
                continue
            cl_low = cl.lower()
            line_excludes = bool(_excl_rx.search(cl_low))
            line_allows = bool(_allow_rx.search(cl_low))
            eff_mode = "exclude" if line_excludes else ("allow" if line_allows else section_mode)
            if eff_mode == "neutral":
                continue

            has_chain_qualifier = bool(_CHAIN_QUALIFIER_RE.search(cl))
            if eff_mode == "exclude" and has_chain_qualifier:
                # Separate subject vuln class(es) from chain-target classes ("unless chained with X")
                # so chain targets and their CWEs NEVER pollute excluded/conditional rules!
                split_parts = _CHAIN_SPLIT_RE.split(cl, maxsplit=1)
                subject_part = split_parts[0].strip() if split_parts else cl
                qualifier_part = split_parts[1].strip() if len(split_parts) > 1 else ""
                matched_classes = _classify_vuln_classes(subject_part)
                subject_cwes = _extract_cwes(subject_part)
                qualifier_classes = [c for c, _ in _classify_vuln_classes(qualifier_part)]
            else:
                subject_part = cl
                qualifier_part = ""
                matched_classes = _classify_vuln_classes(cl)
                subject_cwes = _extract_cwes(cl)
                qualifier_classes = []

            if not matched_classes:
                continue

            for cls_name, default_cwes in matched_classes:
                decision = eff_mode
                req_chains: list[str] = []
                if eff_mode == "exclude" and (
                    has_chain_qualifier
                    or cls_name == "open_redirect"
                    or re.search(
                        r"\b(?:standalone|unchained|simple|without\s+(?:additional|chained|demonstrated)\s+impact)\b",
                        cl_low,
                    )
                ):
                    decision = "conditional_require_chain"
                    req_chains = list(
                        dict.fromkeys(
                            [c for c in qualifier_classes if c != cls_name]
                            + [c for c in _HIGH_IMPACT_CHAIN_CLASSES if c != cls_name]
                        )
                    )

                key = (cls_name, decision)
                if key in seen_rules:
                    continue
                seen_rules.add(key)
                # Only attach inline CWEs when this is the sole matched class on the subject,
                # or the CWE already belongs to default_cwes (prevents CWE cross-contamination!)
                if len(matched_classes) == 1:
                    cwes = sorted(set(list(default_cwes) + subject_cwes))
                else:
                    cwes = sorted(set(default_cwes))
                rules.append(
                    VulnerabilityRule(
                        rule_id=f"SCHEMA-{cls_name.upper()}-{idx:03d}",
                        vuln_class=cls_name,
                        decision=decision,
                        cwes=cwes,
                        required_chain_classes=req_chains,
                        required_evidence_level=3,
                        rationale=cl[:260],
                        source=source,
                        source_url=source_url,
                    )
                )

    return {
        "rules": rules,
        "deprecated_components": deprecated_components,
        "banned_tools": banned_tools,
        "discovered_urls": discovered_urls,
        "min_severity_floor": min_severity_floor,
        "poc_required": poc_required,
    }


# ---------------------------------------------------------------------------
# Master ProgramScopeSchema Builder, Persistence & Pre-Testing Enforcement
# ---------------------------------------------------------------------------


def build_program_scope_schema(
    program_handle: str,
    *,
    program_name: str = "",
    policy_text: str = "",
    structured_scopes: Sequence[Mapping[str, Any]] | None = None,
    scope_exclusions: Sequence[Mapping[str, Any]] | None = None,
    weaknesses: Sequence[Mapping[str, Any]] | None = None,
    policy_scopes_html: str = "",
    policy_scopes_path: str | Path | None = None,
    external_policy_urls: Sequence[str] = (),
    external_policy_docs: Mapping[str, str] | None = None,
    eligibility_record: Any | None = None,
    researcher_username: str = "",
    reports_dir: str | Path = "reports",
    discovered_email_rules: Mapping[str, Any] | None = None,
    allow_network: bool = False,
    dry_run: bool = False,
    policy_version_at: str = "",
) -> ProgramScopeSchema:
    """
    Builds a canonical, machine-enforceable `ProgramScopeSchema` from ALL available
    program scope, policy, `policy_scopes`, `/scope_exclusions`, external criteria URL,
    `ProgramEligibilityDB`, and email-discovered rule sources BEFORE testing begins.
    """
    handle = normalize_program_handle(program_handle or "generic") or "generic"
    parsed_sources: list[str] = []
    in_scope_map: dict[str, ScopeAssetEntry] = {}
    out_scope_map: dict[str, ScopeAssetEntry] = {}
    in_scope_repos: list[str] = []
    in_scope_hosts: list[str] = []
    deprecated_components: list[str] = []
    vuln_rules: list[VulnerabilityRule] = []
    accepted_cwes: list[str] = []
    excluded_cwes: list[str] = []
    normalized_exclusions: list[dict[str, Any]] = []
    ext_sources: list[ExternalPolicySource] = []

    def _register_asset(entry: ScopeAssetEntry) -> None:
        ident = entry.asset_identifier.strip()
        if not ident:
            return
        k = _canonical_asset_key(ident)
        if not k:
            return
        if entry.deprecated:
            dep_low = ident.lower()
            if dep_low not in deprecated_components:
                deprecated_components.append(dep_low)
            slug = _normalize_repo_slug(ident)
            if slug and slug not in deprecated_components:
                deprecated_components.append(slug)
        if not entry.eligible_for_submission or entry.max_severity == "none":
            entry.eligible_for_submission = False
            entry.eligible_for_bounty = False
            out_scope_map[k] = entry
            in_scope_map.pop(k, None)
            return
        # Explicit out-of-scope always dominates in-scope fail-closed
        if k in out_scope_map:
            return
        existing = in_scope_map.get(k)
        if existing is not None:
            # Preserve richer structured_scopes / policy_scopes metadata instead of letting bare policy_text overwrite it
            merged_bounty = bool(existing.eligible_for_bounty or entry.eligible_for_bounty)
            merged_sev = existing.max_severity or entry.max_severity
            if existing.max_severity and entry.max_severity:
                merged_sev = (
                    existing.max_severity
                    if SEVERITY_RANK.get(existing.max_severity, 0) >= SEVERITY_RANK.get(entry.max_severity, 0)
                    else entry.max_severity
                )
            merged_instr = existing.instruction or entry.instruction
            merged_type = existing.asset_type if existing.asset_type not in ("", "OTHER") else entry.asset_type
            merged_dep = bool(existing.deprecated or entry.deprecated)
            merged_src = (
                existing.source
                if existing.source in ("structured_scopes", "policy_scopes")
                else entry.source
            )
            in_scope_map[k] = ScopeAssetEntry(
                asset_identifier=existing.asset_identifier or entry.asset_identifier,
                asset_type=merged_type,
                eligible_for_submission=True,
                eligible_for_bounty=merged_bounty,
                max_severity=merged_sev,
                instruction=merged_instr,
                deprecated=merged_dep,
                source=merged_src,
            )
        else:
            in_scope_map[k] = entry
        slug = _normalize_repo_slug(ident)
        if slug:
            repo_url = ident if ident.lower().startswith("https://") else f"https://github.com/{slug}"
            if repo_url not in in_scope_repos:
                in_scope_repos.append(repo_url)
        elif (
            entry.asset_type in ("WILDCARD", "URL", "DOMAIN", "API", "CIDR", "IP_ADDRESS")
            and ident not in in_scope_hosts
        ):
            in_scope_hosts.append(ident)

    _rule_priority = {"allow": 1, "conditional_require_chain": 2, "exclude": 3}
    vuln_rules_by_class: dict[str, VulnerabilityRule] = {}

    def _register_rule(rule: VulnerabilityRule) -> None:
        existing = vuln_rules_by_class.get(rule.vuln_class)
        if existing is None or _rule_priority.get(rule.decision, 0) > _rule_priority.get(existing.decision, 0):
            vuln_rules_by_class[rule.vuln_class] = rule

    # 1. Structured scopes (API or inline override)
    if structured_scopes:
        parsed_sources.append("structured_scopes")
        for sc in structured_scopes:
            if not isinstance(sc, Mapping):
                continue
            attrs = sc.get("attributes") if isinstance(sc.get("attributes"), Mapping) else sc
            ident = str(attrs.get("asset_identifier") or "").strip()
            if not ident:
                continue
            instr = str(attrs.get("instruction") or "").strip()
            elig_sub = _parse_bool_cell(attrs.get("eligible_for_submission"), True)
            elig_bounty = _parse_bool_cell(attrs.get("eligible_for_bounty"), False)
            max_sev = _normalize_severity(attrs.get("max_severity"), "")
            dep = bool(_DEPRECATED_LINE_RE.search(f"{ident} {instr}"))
            _register_asset(
                ScopeAssetEntry(
                    asset_identifier=ident,
                    asset_type=_infer_asset_type(ident, str(attrs.get("asset_type") or "")),
                    eligible_for_submission=elig_sub,
                    eligible_for_bounty=elig_bounty,
                    max_severity=max_sev,
                    instruction=instr,
                    deprecated=dep,
                    source="structured_scopes",
                )
            )

    # 2. `policy_scopes` document (local file or inline HTML/JSON/Markdown)
    eff_ps_doc = str(policy_scopes_html or "")
    if not eff_ps_doc and policy_scopes_path:
        ps_p = Path(policy_scopes_path)
        if ps_p.is_file():
            eff_ps_doc = ps_p.read_text(encoding="utf-8", errors="replace")
    ps_discovered_urls: list[str] = []
    if eff_ps_doc.strip():
        parsed_sources.append("policy_scopes_document")
        ps_entries, ps_discovered_urls = parse_policy_scopes_document(eff_ps_doc, source="policy_scopes")
        for pe in ps_entries:
            _register_asset(pe)

    # 3. ProgramEligibilityDB record (if supplied)
    rec_dict: dict[str, Any] = {}
    if eligibility_record is not None:
        parsed_sources.append("program_eligibility_db")
        rec_dict = (
            eligibility_record.to_dict()
            if hasattr(eligibility_record, "to_dict")
            else (dict(eligibility_record) if isinstance(eligibility_record, Mapping) else dict(vars(eligibility_record)))
        )
        for oos_a in rec_dict.get("out_of_scope_assets") or []:
            _register_asset(
                ScopeAssetEntry(
                    asset_identifier=str(oos_a).strip(),
                    asset_type=_infer_asset_type(str(oos_a)),
                    eligible_for_submission=False,
                    eligible_for_bounty=False,
                    source="program_eligibility_db",
                )
            )
        for in_a in rec_dict.get("in_scope_assets") or []:
            _register_asset(
                ScopeAssetEntry(
                    asset_identifier=str(in_a).strip(),
                    asset_type=_infer_asset_type(str(in_a)),
                    eligible_for_submission=True,
                    eligible_for_bounty=bool(rec_dict.get("offers_bounties", False)),
                    source="program_eligibility_db",
                )
            )
        for in_r in rec_dict.get("in_scope_repos") or []:
            _register_asset(
                ScopeAssetEntry(
                    asset_identifier=str(in_r).strip(),
                    asset_type="SOURCE_CODE",
                    eligible_for_submission=True,
                    eligible_for_bounty=bool(rec_dict.get("offers_bounties", False)),
                    source="program_eligibility_db",
                )
            )

    # 4. HackerOne RoE policy parser (`parse_hackerone_program_policy`) + inline policy rules
    from engine.hackerone_porter import parse_hackerone_program_policy

    roe_rules = parse_hackerone_program_policy(
        handle,
        policy_text or "",
        structured_scopes=list(structured_scopes) if structured_scopes else None,
        researcher_username=researcher_username,
    )
    for r_repo in roe_rules.in_scope_repos:
        if r_repo not in in_scope_repos:
            in_scope_repos.append(r_repo)
        _register_asset(
            ScopeAssetEntry(
                asset_identifier=r_repo,
                asset_type="SOURCE_CODE",
                eligible_for_submission=True,
                eligible_for_bounty=bool(rec_dict.get("offers_bounties", False)),
                source="policy_text",
            )
        )
    for r_host in roe_rules.in_scope_hosts:
        if r_host not in in_scope_hosts:
            in_scope_hosts.append(r_host)
        _register_asset(
            ScopeAssetEntry(
                asset_identifier=r_host,
                asset_type=_infer_asset_type(r_host),
                eligible_for_submission=True,
                eligible_for_bounty=bool(rec_dict.get("offers_bounties", False)),
                source="policy_text",
            )
        )
    for r_oos in roe_rules.out_of_scope_assets:
        _register_asset(
            ScopeAssetEntry(
                asset_identifier=r_oos,
                asset_type=_infer_asset_type(r_oos),
                eligible_for_submission=False,
                eligible_for_bounty=False,
                source="policy_text",
            )
        )

    banned_tools: list[str] = []
    min_sev_floor = "high"
    if (policy_text or "").strip():
        parsed_sources.append("inline_policy_text")
        pol_parsed = parse_policy_rules_from_document(
            policy_text,
            source="inline_policy_text",
            source_url=f"https://hackerone.com/{handle}",
        )
        for vr in pol_parsed["rules"]:
            _register_rule(vr)
        for dep in pol_parsed["deprecated_components"]:
            if dep not in deprecated_components:
                deprecated_components.append(dep)
        for bt in pol_parsed["banned_tools"]:
            if bt not in banned_tools:
                banned_tools.append(bt)
        if pol_parsed["min_severity_floor"]:
            min_sev_floor = pol_parsed["min_severity_floor"]

    # 5. HackerOne API `/scope_exclusions`
    if scope_exclusions:
        parsed_sources.append("api_scope_exclusions")
        for ex in scope_exclusions:
            if not isinstance(ex, Mapping):
                continue
            attrs = ex.get("attributes") if isinstance(ex.get("attributes"), Mapping) else ex
            title = str(attrs.get("title") or attrs.get("category") or "").strip()
            desc = str(attrs.get("description") or attrs.get("details") or "").strip()
            cat = str(attrs.get("category") or "").strip()
            entry_rec = {"category": cat, "title": title, "description": desc}
            if title or desc or cat:
                normalized_exclusions.append(entry_rec)
                combined_ex = f"{cat} {title} {desc}"
                ex_parsed = parse_policy_rules_from_document(
                    f"Out of Scope:\n- {combined_ex}",
                    source="api_scope_exclusions",
                    source_url=f"https://hackerone.com/{handle}/policy_scopes",
                )
                for vr in ex_parsed["rules"]:
                    _register_rule(vr)
                for dep in ex_parsed["deprecated_components"]:
                    if dep not in deprecated_components:
                        deprecated_components.append(dep)

    # 6. HackerOne API `/weaknesses` (accepted CWEs)
    if weaknesses:
        parsed_sources.append("api_weaknesses")
        for wk in weaknesses:
            if not isinstance(wk, Mapping):
                continue
            attrs = wk.get("attributes") if isinstance(wk.get("attributes"), Mapping) else wk
            ext_id = str(attrs.get("external_id") or attrs.get("cwe") or "").strip().upper()
            if ext_id.startswith("CWE-") and ext_id not in accepted_cwes:
                accepted_cwes.append(ext_id)

    # 7. External policy / criteria URLs (e.g., https://www.shopify.com/bugbounty/criteria?q=ineligible-issues)
    all_ext_urls = extract_external_policy_urls(
        policy_text or "",
        extra_urls=list(external_policy_urls or ()) + list(ps_discovered_urls) + list((external_policy_docs or {}).keys()),
    )
    inline_docs_norm: dict[str, str] = {}
    for raw_k, raw_v in (external_policy_docs or {}).items():
        if raw_v:
            ok_u, norm_u, _ = validate_external_policy_url(str(raw_k), resolve_dns=False)
            inline_docs_norm[norm_u if ok_u else str(raw_k).strip()] = str(raw_v)

    for ext_u in all_ext_urls:
        if ext_u in inline_docs_norm:
            doc_text = inline_docs_norm[ext_u]
            digest = hashlib.sha256(doc_text.encode("utf-8", errors="replace")).hexdigest()
            src_rec = ExternalPolicySource(
                url=ext_u,
                resolved_url=ext_u,
                status="inline_supplied",
                http_status=200,
                content_sha256=digest,
            )
        else:
            doc_text, src_rec = fetch_external_policy_document(
                ext_u,
                allow_network=allow_network,
                dry_run=dry_run,
            )

        if doc_text.strip():
            # If the external URL is a HackerOne policy_scopes page, also extract structured assets
            if "policy_scopes" in ext_u.lower():
                extra_assets, _ = parse_policy_scopes_document(doc_text, source=f"external:{ext_u}")
                for ea in extra_assets:
                    _register_asset(ea)
            ext_parsed = parse_policy_rules_from_document(
                doc_text,
                source="external_policy_url",
                source_url=ext_u,
            )
            for vr in ext_parsed["rules"]:
                _register_rule(vr)
            for dep in ext_parsed["deprecated_components"]:
                if dep not in deprecated_components:
                    deprecated_components.append(dep)
            for bt in ext_parsed["banned_tools"]:
                if bt not in banned_tools:
                    banned_tools.append(bt)
            if ext_parsed["min_severity_floor"]:
                min_sev_floor = ext_parsed["min_severity_floor"]
            src_rec.extracted_rules_count = len(ext_parsed["rules"])
            if "external_policy_url" not in parsed_sources:
                parsed_sources.append("external_policy_url")
        ext_sources.append(src_rec)

    # 8. Email-discovered HackerOne rules (testing freezes, deprecated components, RoE notices)
    testing_freeze: dict[str, Any] | None = None
    try:
        from engine.gmail_h1_rl_ingester import (
            is_program_in_testing_freeze,
            load_discovered_h1_email_rules,
        )

        eff_email_rules = (
            discovered_email_rules
            if discovered_email_rules is not None
            else load_discovered_h1_email_rules(reports_dir=reports_dir)
        )
        if handle != "generic":
            testing_freeze = is_program_in_testing_freeze(
                handle,
                reports_dir=reports_dir,
                discovered_rules=eff_email_rules,
            )
            if testing_freeze is not None:
                parsed_sources.append("email_testing_freeze_rule")
            # Merge any program-specific deprecated components from discovered email rules
            for dep_item in (eff_email_rules or {}).get("deprecated_assets") or []:
                if isinstance(dep_item, Mapping):
                    dh = normalize_program_handle(str(dep_item.get("program_handle") or ""))
                    if dh in ("", handle):
                        comp = str(dep_item.get("asset") or dep_item.get("component") or "").strip().lower()
                        if comp and comp not in deprecated_components:
                            deprecated_components.append(comp)
    except Exception:  # noqa: BLE001
        testing_freeze = None

    # Merge RoE constraints from inline policy + ProgramEligibilityDB
    auto_prohibited = bool(
        roe_rules.automated_scanning_prohibited
        or rec_dict.get("roe_automated_prohibited", False)
        or str(rec_dict.get("roe_automation_tier") or "") == "explicitly_prohibited"
    )
    eff_max_rps = 0.0 if auto_prohibited else float(
        roe_rules.max_rps if roe_rules.max_rps is not None else (rec_dict.get("roe_max_rps") or 2.0)
    )
    req_headers = list(
        dict.fromkeys(
            list(roe_rules.required_headers or [])
            + [str(h) for h in (rec_dict.get("roe_required_headers") or []) if str(h).strip()]
        )
    )
    req_ua = roe_rules.required_user_agent or (str(rec_dict.get("roe_user_agent") or "").strip() or None)
    missing_attr = bool(
        roe_rules.missing_attribution_username
        or any("<MISSING_HACKERONE_USERNAME>" in h for h in req_headers)
    )

    pol_low_all = (policy_text or "").lower()
    inferred_ai_disclosure = bool(
        re.search(
            r"\b(?:disclose\s+(?:any\s+)?ai(?:\s+tool)?\s+usage|ai\s+usage\s*&\s*disclosure|must\s+disclose\s+ai)\b",
            pol_low_all,
        )
    )
    inferred_self_hosted_evidence = bool(
        re.search(
            r"\b(?:own\s+gitlab\s+installation|self[- ]managed\s+(?:gitlab\s+)?installation|against\s+your\s+own\s+[a-z0-9_-]+\s+installation)\b",
            pol_low_all,
        )
    )

    constraints = ProgramTestingConstraints(
        automation_tier="explicitly_prohibited" if auto_prohibited else roe_rules.automation_tier,
        automated_scanning_prohibited=auto_prohibited,
        max_rps=eff_max_rps,
        required_headers=req_headers,
        required_user_agent=req_ua,
        missing_attribution_username=missing_attr,
        no_out_of_scope_redirects=bool(roe_rules.no_out_of_scope_redirects),
        poc_required=bool(roe_rules.poc_required),
        min_severity_floor=min_sev_floor,
        required_evidence_level=3,
        ai_disclosure_required=bool(
            roe_rules.ai_disclosure_required
            or rec_dict.get("roe_ai_disclosure_required", False)
            or inferred_ai_disclosure
        ),
        requires_self_hosted_instance_evidence=inferred_self_hosted_evidence,
        testing_freeze_active=testing_freeze is not None,
        testing_freeze=testing_freeze,
        require_latest_upstream_sync=True,
        banned_tools=sorted(set(banned_tools)),
    )

    out_keys = set(out_scope_map.keys())
    in_scope_repos = [r for r in in_scope_repos if _canonical_asset_key(r) not in out_keys]
    in_scope_hosts = [h for h in in_scope_hosts if _canonical_asset_key(h) not in out_keys]

    vuln_rules = list(vuln_rules_by_class.values())
    for vr in vuln_rules:
        if vr.decision == "exclude":
            for cwe in vr.cwes:
                if cwe not in excluded_cwes:
                    excluded_cwes.append(cwe)
        elif vr.decision == "allow":
            for cwe in vr.cwes:
                if cwe not in accepted_cwes:
                    accepted_cwes.append(cwe)

    accepted_classes = sorted({r.vuln_class for r in vuln_rules if r.decision == "allow"})
    excluded_classes = sorted({r.vuln_class for r in vuln_rules if r.decision == "exclude"})
    conditional_rules = [r for r in vuln_rules if r.decision == "conditional_require_chain"]

    if not parsed_sources:
        parsed_sources.append("baseline_program_handle")

    schema = ProgramScopeSchema(
        program_handle=handle,
        program_name=program_name or str(rec_dict.get("name") or handle),
        schema_version=PROGRAM_SCOPE_SCHEMA_VERSION,
        policy_url=f"https://hackerone.com/{handle}",
        policy_scopes_url=f"https://hackerone.com/{handle}/policy_scopes",
        parsed_at_utc=_utc_now_iso(),
        parsed_sources=sorted(set(parsed_sources)),
        in_scope_assets=list(in_scope_map.values()),
        out_of_scope_assets=list(out_scope_map.values()),
        in_scope_repos=in_scope_repos,
        in_scope_hosts=in_scope_hosts,
        accepted_cwes=sorted(set(accepted_cwes)),
        excluded_cwes=sorted(set(excluded_cwes)),
        accepted_vuln_classes=accepted_classes,
        excluded_vuln_classes=excluded_classes,
        conditional_vuln_rules=conditional_rules,
        vulnerability_rules=vuln_rules,
        scope_exclusions=normalized_exclusions,
        external_policy_urls=all_ext_urls,
        external_policy_sources=ext_sources,
        deprecated_components=sorted(set(deprecated_components)),
        testing_constraints=constraints,
        raw_policy_excerpt=(policy_text or "")[:4000],
        policy_version_at=str(policy_version_at or ""),
    )
    schema.recompute_hash()
    return schema


def schema_cache_path(
    program_handle: str,
    *,
    reports_dir: str | Path = "reports",
) -> Path:
    safe_h = normalize_program_handle(program_handle or "generic") or "generic"
    return Path(reports_dir) / "program_schemas" / f"{safe_h}.json"


def save_program_scope_schema(
    schema: ProgramScopeSchema,
    *,
    reports_dir: str | Path = "reports",
    dry_run: bool = False,
) -> Path | None:
    """Atomically persists a `ProgramScopeSchema` as UTF-8 JSON (no-op when `dry_run=True`)."""
    out_path = schema_cache_path(schema.program_handle, reports_dir=reports_dir)
    if dry_run:
        return None
    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = out_path.with_suffix(".json.tmp")
    tmp_path.write_text(json.dumps(schema.to_dict(), indent=2, default=str), encoding="utf-8")
    os.replace(tmp_path, out_path)
    return out_path


def load_program_scope_schema(
    program_handle: str,
    *,
    reports_dir: str | Path = "reports",
) -> ProgramScopeSchema | None:
    """Loads a previously persisted `ProgramScopeSchema` from disk if present and valid."""
    p = schema_cache_path(program_handle, reports_dir=reports_dir)
    if not p.is_file():
        return None
    try:
        raw = json.loads(p.read_text(encoding="utf-8", errors="replace"))
        if isinstance(raw, Mapping) and raw.get("program_handle"):
            return ProgramScopeSchema.from_dict(raw)
    except (OSError, ValueError, TypeError):
        return None
    return None


def _merge_schemas(base: ProgramScopeSchema, fresh: ProgramScopeSchema) -> ProgramScopeSchema:
    """Merges a cached schema with newly parsed fresh sources (fresh explicit facts win)."""
    in_map = {_canonical_asset_key(a.asset_identifier): a for a in base.in_scope_assets if a.asset_identifier.strip()}
    out_map = {_canonical_asset_key(a.asset_identifier): a for a in base.out_of_scope_assets if a.asset_identifier.strip()}
    for a in fresh.out_of_scope_assets:
        k = _canonical_asset_key(a.asset_identifier)
        if not k:
            continue
        out_map[k] = a
        in_map.pop(k, None)
    for a in fresh.in_scope_assets:
        k = _canonical_asset_key(a.asset_identifier)
        if k and k not in out_map:
            in_map[k] = a

    _rule_priority = {"allow": 1, "conditional_require_chain": 2, "exclude": 3}
    rules_map: dict[str, VulnerabilityRule] = {r.vuln_class: r for r in base.vulnerability_rules}
    for r in fresh.vulnerability_rules:
        prev_r = rules_map.get(r.vuln_class)
        if prev_r is None or _rule_priority.get(r.decision, 0) >= _rule_priority.get(prev_r.decision, 0):
            rules_map[r.vuln_class] = r
    merged_rules = list(rules_map.values())

    ext_src_map = {s.url: s for s in base.external_policy_sources}
    for s in fresh.external_policy_sources:
        prev = ext_src_map.get(s.url)
        is_skip_status = s.status.startswith("skipped_") or s.status.endswith("_skipped")
        if (
            prev is None
            or s.status in ("parsed", "inline_supplied")
            or (prev.status not in ("parsed", "inline_supplied") and not is_skip_status)
        ):
            ext_src_map[s.url] = s

    base_tc = base.testing_constraints
    tc = ProgramTestingConstraints.from_dict(fresh.testing_constraints.to_dict())
    has_fresh_roe = bool(
        {"inline_policy_text", "program_eligibility_db"} & set(fresh.parsed_sources)
    )
    if base_tc.automated_scanning_prohibited or tc.automated_scanning_prohibited:
        tc.automated_scanning_prohibited = True
        tc.automation_tier = "explicitly_prohibited"
        tc.max_rps = 0.0
    else:
        _default_tiers = ("", "in_scope_only", "in_scope_only_manual_verify")
        if (not has_fresh_roe and base_tc.automation_tier) or (
            tc.automation_tier in _default_tiers and base_tc.automation_tier not in _default_tiers
        ):
            tc.automation_tier = base_tc.automation_tier
        if not has_fresh_roe and base_tc.max_rps > 0.0:
            tc.max_rps = base_tc.max_rps
        elif base_tc.max_rps > 0.0 and tc.max_rps > 0.0:
            tc.max_rps = min(base_tc.max_rps, tc.max_rps)
        elif base_tc.max_rps > 0.0:
            tc.max_rps = base_tc.max_rps
    tc.banned_tools = sorted(set(base_tc.banned_tools + tc.banned_tools))
    tc.required_headers = list(dict.fromkeys(base_tc.required_headers + tc.required_headers))
    tc.required_user_agent = tc.required_user_agent or base_tc.required_user_agent
    tc.missing_attribution_username = bool(
        tc.missing_attribution_username
        or (not has_fresh_roe and base_tc.missing_attribution_username)
    )
    tc.no_out_of_scope_redirects = bool(
        tc.no_out_of_scope_redirects or base_tc.no_out_of_scope_redirects
    )
    tc.poc_required = bool(tc.poc_required or base_tc.poc_required)
    if SEVERITY_RANK.get(base_tc.min_severity_floor, 0) > SEVERITY_RANK.get(tc.min_severity_floor, 0):
        tc.min_severity_floor = base_tc.min_severity_floor
    tc.required_evidence_level = max(
        int(base_tc.required_evidence_level or 3),
        int(tc.required_evidence_level or 3),
    )
    tc.ai_disclosure_required = bool(
        base_tc.ai_disclosure_required or tc.ai_disclosure_required
    )
    tc.require_latest_upstream_sync = bool(
        base_tc.require_latest_upstream_sync or tc.require_latest_upstream_sync
    )
    tc.allowed_environments = list(
        dict.fromkeys(base_tc.allowed_environments + tc.allowed_environments)
    )
    merged_out_keys = set(out_map.keys())
    merged_repos = [
        r for r in dict.fromkeys(base.in_scope_repos + fresh.in_scope_repos) if _canonical_asset_key(r) not in merged_out_keys
    ]
    merged_hosts = [
        h for h in dict.fromkeys(base.in_scope_hosts + fresh.in_scope_hosts) if _canonical_asset_key(h) not in merged_out_keys
    ]
    merged_excluded_cwes = sorted({c for r in merged_rules if r.decision == "exclude" for c in r.cwes})
    merged_accepted_cwes = sorted(
        set(base.accepted_cwes + fresh.accepted_cwes + [c for r in merged_rules if r.decision == "allow" for c in r.cwes])
        - set(merged_excluded_cwes)
    )

    merged_handle = fresh.program_handle or base.program_handle
    merged_program_name = (
        fresh.program_name
        if fresh.program_name and fresh.program_name.lower() != merged_handle.lower()
        else (base.program_name or fresh.program_name)
    )
    merged_sources = sorted(set(base.parsed_sources + fresh.parsed_sources))
    if len(merged_sources) > 1 and "baseline_program_handle" in merged_sources:
        merged_sources = [s for s in merged_sources if s != "baseline_program_handle"]

    merged = ProgramScopeSchema(
        program_handle=merged_handle,
        program_name=merged_program_name,
        schema_version=PROGRAM_SCOPE_SCHEMA_VERSION,
        policy_url=fresh.policy_url or base.policy_url,
        policy_scopes_url=fresh.policy_scopes_url or base.policy_scopes_url,
        parsed_at_utc=_utc_now_iso(),
        parsed_sources=merged_sources,
        in_scope_assets=list(in_map.values()),
        out_of_scope_assets=list(out_map.values()),
        in_scope_repos=merged_repos,
        in_scope_hosts=merged_hosts,
        accepted_cwes=merged_accepted_cwes,
        excluded_cwes=merged_excluded_cwes,
        accepted_vuln_classes=sorted({r.vuln_class for r in merged_rules if r.decision == "allow"}),
        excluded_vuln_classes=sorted({r.vuln_class for r in merged_rules if r.decision == "exclude"}),
        conditional_vuln_rules=[r for r in merged_rules if r.decision == "conditional_require_chain"],
        vulnerability_rules=merged_rules,
        scope_exclusions=list(fresh.scope_exclusions or base.scope_exclusions),
        external_policy_urls=list(dict.fromkeys(base.external_policy_urls + fresh.external_policy_urls)),
        external_policy_sources=list(ext_src_map.values()),
        deprecated_components=sorted(set(base.deprecated_components + fresh.deprecated_components)),
        testing_constraints=tc,
        raw_policy_excerpt=fresh.raw_policy_excerpt or base.raw_policy_excerpt,
        policy_version_at=fresh.policy_version_at or base.policy_version_at,
    )
    merged.recompute_hash()
    return merged


def build_or_load_program_scope_schema(
    program_handle: str,
    *,
    program_name: str = "",
    policy_text: str = "",
    structured_scopes: Sequence[Mapping[str, Any]] | None = None,
    scope_exclusions: Sequence[Mapping[str, Any]] | None = None,
    weaknesses: Sequence[Mapping[str, Any]] | None = None,
    policy_scopes_html: str = "",
    policy_scopes_path: str | Path | None = None,
    external_policy_urls: Sequence[str] = (),
    external_policy_docs: Mapping[str, str] | None = None,
    eligibility_db: Any | None = None,
    eligibility_db_path: str | Path | None = None,
    program_meta: Mapping[str, Any] | None = None,
    researcher_username: str = "",
    reports_dir: str | Path = "reports",
    discovered_email_rules: Mapping[str, Any] | None = None,
    allow_network: bool = False,
    dry_run: bool = False,
    persist: bool = True,
) -> ProgramScopeSchema:
    """
    Mandatory pre-testing schema builder/loader: hydrates cached schema + ProgramEligibilityDB
    + inline/API/external sources, refreshes freeze & deprecation rules, persists (unless
    `dry_run=True` or `persist=False`), and returns the authoritative `ProgramScopeSchema`.
    """
    handle = normalize_program_handle(program_handle or (program_meta or {}).get("handle") or "generic") or "generic"
    cached = load_program_scope_schema(handle, reports_dir=reports_dir)

    elig_rec: Any = None
    if handle != "generic":
        if eligibility_db is not None:
            try:
                elig_rec = eligibility_db.get(handle)
            except Exception:  # noqa: BLE001
                elig_rec = None
        elif eligibility_db_path is not None and Path(eligibility_db_path).is_file():
            try:
                from engine.program_eligibility_db import ProgramEligibilityDB

                elig_rec = ProgramEligibilityDB(db_path=eligibility_db_path).get(handle)
            except Exception:  # noqa: BLE001
                elig_rec = None

    # Hydrate optional fields from program_meta if not passed directly
    eff_policy_text = policy_text or str((program_meta or {}).get("policy_text") or "")
    eff_scopes = list(structured_scopes) if structured_scopes is not None else None
    if eff_scopes is None and isinstance((program_meta or {}).get("structured_scopes"), list):
        eff_scopes = list((program_meta or {})["structured_scopes"])
    if eff_scopes is None and isinstance((program_meta or {}).get("in_scope_repos"), list):
        pm_scopes: list[dict[str, Any]] = []
        for r in (program_meta or {}).get("in_scope_repos") or []:
            pm_scopes.append({"asset_identifier": str(r), "asset_type": "SOURCE_CODE", "eligible_for_submission": True})
        for a in (program_meta or {}).get("in_scope_assets") or []:
            pm_scopes.append({"asset_identifier": str(a), "eligible_for_submission": True})
        for o in (program_meta or {}).get("out_of_scope_assets") or []:
            pm_scopes.append({"asset_identifier": str(o), "eligible_for_submission": False})
        if pm_scopes:
            eff_scopes = pm_scopes

    eff_exclusions = list(scope_exclusions) if scope_exclusions is not None else None
    if eff_exclusions is None and isinstance((program_meta or {}).get("scope_exclusions"), list):
        eff_exclusions = list((program_meta or {})["scope_exclusions"])

    eff_ext_urls = list(external_policy_urls or ())
    if isinstance((program_meta or {}).get("external_policy_urls"), list):
        for u in (program_meta or {})["external_policy_urls"]:
            if str(u).strip() and str(u).strip() not in eff_ext_urls:
                eff_ext_urls.append(str(u).strip())

    fresh = build_program_scope_schema(
        handle,
        program_name=program_name or str((program_meta or {}).get("name") or ""),
        policy_text=eff_policy_text,
        structured_scopes=eff_scopes,
        scope_exclusions=eff_exclusions,
        weaknesses=weaknesses,
        policy_scopes_html=policy_scopes_html,
        policy_scopes_path=policy_scopes_path,
        external_policy_urls=eff_ext_urls,
        external_policy_docs=external_policy_docs,
        eligibility_record=elig_rec,
        researcher_username=researcher_username,
        reports_dir=reports_dir,
        discovered_email_rules=discovered_email_rules,
        allow_network=allow_network,
        dry_run=dry_run,
    )

    schema = _merge_schemas(cached, fresh) if cached is not None else fresh
    if persist and not dry_run and handle != "generic":
        save_program_scope_schema(schema, reports_dir=reports_dir, dry_run=False)
    return schema


# ---------------------------------------------------------------------------
# Pre-Testing Target Enforcement & Finding Compliance Evaluation
# ---------------------------------------------------------------------------


def _extract_url_host_and_path(raw: str) -> tuple[str, str]:
    """Extracts `(normalized_host, normalized_path)` from a URL or host/path asset string."""
    s = str(raw or "").strip()
    if not s:
        return "", ""
    cand = s if "://" in s else (f"https://{s}" if "/" in s else "")
    if not cand:
        return "", ""
    try:
        p = urllib.parse.urlparse(cand)
    except ValueError:
        return "", ""
    h = (p.hostname or "").strip().lower().rstrip(".")
    path = (p.path or "").strip()
    while path.endswith("/*"):
        path = path[:-2]
    path = path.rstrip("/")
    return h, path


def _path_matches_prefix(target_path: str, scope_path: str) -> bool:
    """Segment-boundary URL path prefix match (`/admin` matches `/admin` and `/admin/x`, NOT `/administrator`)."""
    tp = (target_path or "").rstrip("/")
    sp = (scope_path or "").rstrip("/")
    if not sp:
        return True
    return tp == sp or tp.startswith(sp + "/")


def _asset_matches_target(
    entry: ScopeAssetEntry,
    *,
    target_hosts: Sequence[str],
    target_slugs: Sequence[str],
    target_tokens: Sequence[str],
    target_urls: Sequence[str] = (),
) -> bool:
    """Strict DNS label-boundary, CIDR, URL path-prefix, and normalized repo-slug matcher (zero suffix spoofing)."""
    from engine.program_eligibility_db import host_matches_scope_pattern

    ident = entry.asset_identifier.strip().lower()
    if not ident:
        return False

    # CIDR subnet matching (IPv4 & IPv6) BEFORE repo-slug matching
    if entry.asset_type == "CIDR" or ("/" in ident and "://" not in ident and not ident.startswith("*.")):
        try:
            net = ipaddress.ip_network(ident, strict=False)
            for th in target_hosts:
                try:
                    if ipaddress.ip_address(th) in net:
                        return True
                except ValueError:
                    continue
            return False
        except ValueError:
            pass

    entry_slug = _normalize_repo_slug(ident)
    if entry_slug:
        # Support org wildcard repos like `github.com/anthropics/*`
        if entry_slug.endswith("/*"):
            org_prefix = entry_slug[:-1]
            return any(ts.startswith(org_prefix) for ts in target_slugs)
        return any(ts == entry_slug for ts in target_slugs)

    # URL path-scoped matching when asset specifies a non-root path (e.g. https://example.com/admin/)
    if "://" in ident or (entry.asset_type in ("URL", "API") and "/" in ident):
        scope_host, scope_path = _extract_url_host_and_path(ident)
        if scope_host and scope_path:
            if not target_urls:
                return False
            for tu in target_urls:
                t_host, t_path = _extract_url_host_and_path(tu)
                if t_host and host_matches_scope_pattern(t_host, scope_host) and _path_matches_prefix(t_path, scope_path):
                    return True
            return False

    is_domain_like = (
        entry.asset_type in ("WILDCARD", "URL", "DOMAIN", "API", "IP_ADDRESS", "CIDR")
        or ident.startswith("*.")
        or "://" in ident
        or (bool(re.match(r"^[a-z0-9*.-]+\.[a-z*]{2,}$", ident.split("/", 1)[0])) and "/" not in ident)
    )
    if is_domain_like:
        for th in target_hosts:
            if host_matches_scope_pattern(th, ident):
                return True
        return False

    return any(ident == tok or (len(ident) >= 6 and ident in tok) for tok in target_tokens)


def evaluate_target_against_program_schema(
    schema: ProgramScopeSchema | None,
    *,
    target_repo: str = "",
    repo_path: str | Path | None = None,
    target_url: str = "",
    host: str = "",
    asset_identifier: str = "",
    mode: str = "static",  # "static" | "live"
    target_synced_to_latest: bool | None = None,
) -> PreTestTargetCheckResult:
    """
    Fail-closed Pre-Testing Target Gate: MUST be called BEFORE testing/scanning any
    target repository, host, or URL under a HackerOne / bug-bounty program.
    """
    if schema is None or not isinstance(schema, ProgramScopeSchema) or not schema.program_handle:
        return PreTestTargetCheckResult(
            allowed=False,
            status="blocked_missing_program_schema",
            program_handle="",
            schema_parsed=False,
            violated_rules=["missing_program_scope_schema"],
            recommended_action="parse_program_scope_schema_first",
            rationale="Program scope schema must be parsed before testing any program.",
        )

    tc = schema.testing_constraints
    violated: list[str] = []

    # 1. Active program testing freeze blocks ALL testing immediately
    if tc.testing_freeze_active:
        violated.append("program_testing_freeze_active")
        return PreTestTargetCheckResult(
            allowed=False,
            status="blocked_testing_freeze",
            program_handle=schema.program_handle,
            schema_parsed=True,
            schema_sha256=schema.schema_sha256,
            live_testing_allowed=False,
            violated_rules=violated,
            required_headers=list(tc.required_headers),
            max_rps=0.0,
            recommended_action="hold_until_testing_freeze_ends",
            rationale=f"Active testing freeze for program '{schema.program_handle}': {tc.testing_freeze}",
        )

    # 2. Stale checkout block (Automattic #4340692 precedent)
    if target_synced_to_latest is False and tc.require_latest_upstream_sync:
        violated.append("stale_checkout_not_synced_to_latest")
        return PreTestTargetCheckResult(
            allowed=False,
            status="blocked_stale_checkout",
            program_handle=schema.program_handle,
            schema_parsed=True,
            schema_sha256=schema.schema_sha256,
            live_testing_allowed=False,
            violated_rules=violated,
            required_headers=list(tc.required_headers),
            max_rps=float(tc.max_rps),
            recommended_action="sync_repo_to_latest_upstream_first",
            rationale="Target checkout is stale / behind upstream trunk; sync to latest before testing.",
        )

    # 3. Live-mode RoE checks
    live_allowed = not tc.automated_scanning_prohibited and not tc.missing_attribution_username
    if str(mode or "static").strip().lower() == "live":
        if tc.automated_scanning_prohibited:
            violated.append("automated_scanning_prohibited_by_roe")
            return PreTestTargetCheckResult(
                allowed=False,
                status="blocked_automated_scanning_prohibited",
                program_handle=schema.program_handle,
                schema_parsed=True,
                schema_sha256=schema.schema_sha256,
                live_testing_allowed=False,
                violated_rules=violated,
                required_headers=list(tc.required_headers),
                max_rps=0.0,
                recommended_action="manual_or_static_source_review_only",
                rationale=f"Program '{schema.program_handle}' explicitly prohibits automated live scanning.",
            )
        if tc.missing_attribution_username:
            violated.append("missing_required_attribution_username")
            return PreTestTargetCheckResult(
                allowed=False,
                status="blocked_missing_attribution_username",
                program_handle=schema.program_handle,
                schema_parsed=True,
                schema_sha256=schema.schema_sha256,
                live_testing_allowed=False,
                violated_rules=violated,
                required_headers=list(tc.required_headers),
                max_rps=float(tc.max_rps),
                recommended_action="configure_researcher_username_header",
                rationale=f"Program '{schema.program_handle}' requires researcher attribution header before live testing.",
            )

    # 4. Collect target identifiers (repo slugs, hosts, tokens)
    from engine.program_eligibility_db import _normalize_hostname

    target_hosts: list[str] = []
    target_slugs: list[str] = []
    target_tokens: list[str] = []
    target_urls: list[str] = []

    for raw_val in (target_repo, target_url, host, asset_identifier):
        s = str(raw_val or "").strip()
        if not s:
            continue
        target_tokens.append(s.lower())
        slug = _normalize_repo_slug(s)
        if slug and slug not in target_slugs:
            target_slugs.append(slug)
        if not slug:
            if "://" in s and s not in target_urls:
                target_urls.append(s)
            h = _normalize_hostname(s)
            if h and ("." in h or ":" in h) and h not in target_hosts:
                target_hosts.append(h)

    if repo_path is not None:
        rp = Path(repo_path)
        target_tokens.append(rp.name.lower())
        origin_slug = _read_git_origin_slug(rp)
        if origin_slug and origin_slug not in target_slugs:
            target_slugs.append(origin_slug)
        elif "__" in rp.name:
            cand_slug = _normalize_repo_slug(rp.name.replace("__", "/"))
            if cand_slug and cand_slug not in target_slugs:
                target_slugs.append(cand_slug)

    has_explicit_target = bool(target_hosts or target_slugs or target_tokens)
    explicit_non_path_target = bool(
        str(target_repo or "").strip()
        or str(target_url or "").strip()
        or str(host or "").strip()
        or str(asset_identifier or "").strip()
    )

    # 5. Check deprecated components (e.g., shopify/shopify-api-php)
    if has_explicit_target and schema.deprecated_components:
        check_vals = set(target_slugs) | set(target_hosts) | set(target_tokens)
        for dep in schema.deprecated_components:
            dep_low = dep.lower().strip()
            if not dep_low:
                continue
            if any(dep_low == cv or (len(dep_low) >= 6 and dep_low in cv) for cv in check_vals):
                violated.append(f"deprecated_component:{dep_low}")
                return PreTestTargetCheckResult(
                    allowed=False,
                    status="blocked_deprecated_asset",
                    program_handle=schema.program_handle,
                    schema_parsed=True,
                    schema_sha256=schema.schema_sha256,
                    target_matched_asset=dep_low,
                    asset_eligible_for_submission=False,
                    asset_eligible_for_bounty=False,
                    live_testing_allowed=False,
                    violated_rules=violated,
                    required_headers=list(tc.required_headers),
                    max_rps=float(tc.max_rps),
                    recommended_action="skip_deprecated_asset",
                    rationale=f"Target matches deprecated/retired component '{dep_low}' excluded by program schema.",
                )

    # 6. Explicit out-of-scope assets ALWAYS win fail-closed (even under wildcards)
    if has_explicit_target:
        for oos_entry in schema.out_of_scope_assets:
            if _asset_matches_target(
                oos_entry,
                target_hosts=target_hosts,
                target_slugs=target_slugs,
                target_tokens=target_tokens,
                target_urls=target_urls,
            ):
                violated.append(f"out_of_scope_asset:{oos_entry.asset_identifier}")
                return PreTestTargetCheckResult(
                    allowed=False,
                    status="blocked_out_of_scope_asset",
                    program_handle=schema.program_handle,
                    schema_parsed=True,
                    schema_sha256=schema.schema_sha256,
                    target_matched_asset=oos_entry.asset_identifier,
                    asset_eligible_for_submission=False,
                    asset_eligible_for_bounty=False,
                    asset_max_severity=oos_entry.max_severity or "none",
                    live_testing_allowed=False,
                    violated_rules=violated,
                    required_headers=list(tc.required_headers),
                    max_rps=float(tc.max_rps),
                    recommended_action="skip_out_of_scope_target",
                    rationale=(
                        f"Target matches explicitly ineligible / out-of-scope asset "
                        f"'{oos_entry.asset_identifier}' in program '{schema.program_handle}' schema."
                    ),
                )

    # 7. Match against in-scope assets
    if has_explicit_target and schema.in_scope_assets:
        for in_entry in schema.in_scope_assets:
            if _asset_matches_target(
                in_entry,
                target_hosts=target_hosts,
                target_slugs=target_slugs,
                target_tokens=target_tokens,
                target_urls=target_urls,
            ):
                if in_entry.deprecated:
                    violated.append(f"deprecated_in_scope_asset:{in_entry.asset_identifier}")
                    return PreTestTargetCheckResult(
                        allowed=False,
                        status="blocked_deprecated_asset",
                        program_handle=schema.program_handle,
                        schema_parsed=True,
                        schema_sha256=schema.schema_sha256,
                        target_matched_asset=in_entry.asset_identifier,
                        asset_eligible_for_submission=False,
                        asset_eligible_for_bounty=False,
                        asset_max_severity=in_entry.max_severity,
                        live_testing_allowed=False,
                        violated_rules=violated,
                        required_headers=list(tc.required_headers),
                        max_rps=float(tc.max_rps),
                        recommended_action="skip_deprecated_asset",
                        rationale=f"Asset '{in_entry.asset_identifier}' is marked deprecated/unsupported.",
                    )
                return PreTestTargetCheckResult(
                    allowed=True,
                    status="allowed_in_scope",
                    program_handle=schema.program_handle,
                    schema_parsed=True,
                    schema_sha256=schema.schema_sha256,
                    target_matched_asset=in_entry.asset_identifier,
                    asset_eligible_for_submission=True,
                    asset_eligible_for_bounty=bool(in_entry.eligible_for_bounty),
                    asset_max_severity=in_entry.max_severity,
                    live_testing_allowed=live_allowed,
                    violated_rules=[],
                    required_headers=list(tc.required_headers),
                    max_rps=float(tc.max_rps),
                    recommended_action="proceed_in_scope",
                    rationale=(
                        f"Target verified in-scope against '{in_entry.asset_identifier}' "
                        f"(bounty={in_entry.eligible_for_bounty}, max_severity={in_entry.max_severity or 'unspecified'})."
                    ),
                )

        # Fail-closed when schema declares explicit scope assets and an identified target matches NONE
        if target_hosts or target_slugs or explicit_non_path_target:
            violated.append("unmatched_structured_scope_asset")
            return PreTestTargetCheckResult(
                allowed=False,
                status="blocked_unmatched_scope_asset",
                program_handle=schema.program_handle,
                schema_parsed=True,
                schema_sha256=schema.schema_sha256,
                asset_eligible_for_submission=False,
                asset_eligible_for_bounty=False,
                live_testing_allowed=False,
                violated_rules=violated,
                required_headers=list(tc.required_headers),
                max_rps=float(tc.max_rps),
                recommended_action="skip_unmatched_scope_target",
                rationale=(
                    f"Target ({target_slugs or target_hosts or target_tokens}) does not match any "
                    f"in-scope asset in program '{schema.program_handle}' schema."
                ),
            )

    return PreTestTargetCheckResult(
        allowed=True,
        status="allowed_schema_parsed",
        program_handle=schema.program_handle,
        schema_parsed=True,
        schema_sha256=schema.schema_sha256,
        live_testing_allowed=live_allowed,
        violated_rules=[],
        required_headers=list(tc.required_headers),
        max_rps=float(tc.max_rps),
        recommended_action="proceed_with_program_rules",
        rationale=f"Program '{schema.program_handle}' scope schema parsed and active constraints satisfied.",
    )


def evaluate_finding_against_program_schema(
    schema: ProgramScopeSchema | Mapping[str, Any] | None,
    finding: Mapping[str, Any],
) -> ProgramSchemaFindingVerdict:
    """
    Losslessly evaluates a candidate finding/draft against every acceptable & excluded
    rule in `ProgramScopeSchema`. Never mutates or drops findings (`dropped_count == 0`).
    Accepts either a `ProgramScopeSchema` instance or a serialized dict representation.
    """
    if isinstance(schema, Mapping) and schema.get("program_handle"):
        try:
            schema = ProgramScopeSchema.from_dict(schema)
        except Exception:  # noqa: BLE001
            schema = None
    if schema is None or not isinstance(schema, ProgramScopeSchema) or not schema.program_handle:
        return ProgramSchemaFindingVerdict(
            allowed=False,
            verdict="MISSING_PROGRAM_SCHEMA",
            program_handle="",
            schema_parsed=False,
            violated_rules=["missing_program_scope_schema"],
            recommended_action="parse_program_scope_schema_first",
            rationale="Program scope schema must be parsed before evaluating HackerOne findings.",
        )

    matched_rules: list[str] = []
    violated_rules: list[str] = []
    rationale_parts: list[str] = []

    tc = schema.testing_constraints
    if tc.testing_freeze_active:
        return ProgramSchemaFindingVerdict(
            allowed=False,
            verdict="BLOCKED_TESTING_FREEZE",
            program_handle=schema.program_handle,
            schema_parsed=True,
            schema_sha256=schema.schema_sha256,
            violated_rules=["program_testing_freeze_active"],
            recommended_action="hold_testing_freeze",
            rationale=f"Program '{schema.program_handle}' has an active testing freeze.",
        )

    # 0. Stale checkout / already-fixed-upstream check (Automattic #4340692 precedent)
    raw_synced = finding.get("target_synced_to_latest_upstream")
    if raw_synced is None:
        raw_synced = finding.get("target_synced_to_latest")
    is_stale_finding = (
        raw_synced is False
        or bool(finding.get("is_stale_checkout"))
        or bool(finding.get("already_fixed_upstream"))
    )
    if is_stale_finding and tc.require_latest_upstream_sync:
        violated_rules.append("stale_checkout_not_synced_to_latest")
        rationale_parts.append(
            "Finding originated from a stale checkout or code already fixed on latest upstream trunk."
        )

    # 1. Asset scope check for the finding
    raw_target_url = str(finding.get("target_url") or finding.get("url") or "").strip()
    asset_id = str(
        finding.get("asset_identifier")
        or raw_target_url
        or finding.get("host")
        or ""
    ).strip()
    target_repo = str(finding.get("github_repo") or finding.get("repo_url") or "").strip()
    repo_p = finding.get("repo_path") or finding.get("repo_root")
    file_p = str(finding.get("file_path") or finding.get("file") or "").strip()
    asset_match_status = "not_specified"

    if asset_id or target_repo or repo_p or raw_target_url:
        eff_t_url = raw_target_url or (asset_id if "://" in asset_id else "")
        t_check = evaluate_target_against_program_schema(
            schema,
            target_repo=target_repo,
            repo_path=repo_p if repo_p and Path(str(repo_p)).exists() else None,
            target_url=eff_t_url,
            asset_identifier=asset_id,
            mode="static",
        )
        asset_match_status = t_check.status
        if not t_check.allowed:
            violated_rules.extend(t_check.violated_rules)
            rationale_parts.append(t_check.rationale)
        elif t_check.target_matched_asset:
            matched_rules.append(f"in_scope_asset:{t_check.target_matched_asset}")
            # Enforce per-asset max_severity cap if asset only accepts low/none
            if t_check.asset_max_severity:
                floor_rank = SEVERITY_RANK.get(tc.min_severity_floor, 4)
                max_rank = SEVERITY_RANK.get(t_check.asset_max_severity, 5)
                if max_rank < floor_rank:
                    violated_rules.append(
                        f"asset_max_severity_below_floor:{t_check.asset_max_severity}<{tc.min_severity_floor}"
                    )
                    rationale_parts.append(
                        f"Asset '{t_check.target_matched_asset}' caps max severity at '{t_check.asset_max_severity}'."
                    )

    # 2. Check deprecated components against finding blob
    blob = " ".join(
        [
            str(finding.get("title") or ""),
            str(finding.get("description") or ""),
            str(finding.get("summary") or ""),
            str(finding.get("impact") or ""),
            str(finding.get("rule_id") or ""),
            str(finding.get("cwe") or finding.get("cwe_id") or finding.get("weakness_cwe") or ""),
            file_p,
            asset_id,
            target_repo,
        ]
    )
    blob_low = blob.lower()
    for dep in schema.deprecated_components:
        dep_low = dep.lower().strip()
        if dep_low and len(dep_low) >= 5 and dep_low in blob_low:
            violated_rules.append(f"deprecated_component:{dep_low}")
            rationale_parts.append(f"Finding targets deprecated component '{dep_low}'.")

    # 3. Classify finding vulnerability classes & CWEs
    finding_classes = {cls_name for cls_name, _ in _classify_vuln_classes(blob)}
    finding_cwes = set(_extract_cwes(blob))
    raw_cwe = str(finding.get("cwe") or finding.get("cwe_id") or finding.get("weakness_cwe") or "").strip().upper()
    if raw_cwe.startswith("CWE-"):
        finding_cwes.add(raw_cwe)

    # 4. Enforce conditional chaining rules (e.g. unchained open redirect CWE-601)
    # Strip negated spans ("no account takeover", "without SSRF") before checking positive chain evidence!
    positive_blob = _NEGATED_SPAN_RE.sub(" ", blob)
    positive_classes = {cls_name for cls_name, _ in _classify_vuln_classes(positive_blob)}
    has_chain_proof = bool(
        finding.get("chained_impact_verified")
        or finding.get("chain_verified")
        or finding.get("chain_steps")
        or _CHAIN_EVIDENCE_IN_FINDING_RE.search(positive_blob)
    )
    for crule in schema.conditional_vuln_rules:
        class_hit = crule.vuln_class in finding_classes or bool(set(crule.cwes) & finding_cwes)
        if not class_hit:
            continue
        req_chain_set = set(crule.required_chain_classes) - {crule.vuln_class}
        chain_class_hit = bool(req_chain_set & positive_classes)
        if not (has_chain_proof or chain_class_hit):
            violated_rules.append(f"conditional_chain_required:{crule.vuln_class}")
            rationale_parts.append(
                f"Program schema rule {crule.rule_id} ({crule.source_url or crule.source}) excludes standalone "
                f"'{crule.vuln_class}' unless chained with {', '.join(crule.required_chain_classes) or 'higher impact'}."
            )
        else:
            matched_rules.append(f"conditional_chain_satisfied:{crule.vuln_class}")

    # 5. Enforce excluded vulnerability classes
    cond_classes = {r.vuln_class for r in schema.conditional_vuln_rules}
    narrow_subclass_only = frozenset(
        {
            "self_xss",
            "csrf_logout_or_low_impact",
            "cors_misconfiguration_no_impact",
            "host_header_no_impact",
            "version_or_banner_disclosure",
            "spf_dkim_dmarc",
            "tls_ssl_ciphers_only",
            "account_or_username_enumeration",
            "rate_limiting_or_brute_force",
            "social_engineering_or_phishing",
        }
    )
    for vrule in schema.vulnerability_rules:
        if vrule.decision != "exclude":
            continue
        if vrule.vuln_class in cond_classes:
            continue
        if vrule.vuln_class in finding_classes:
            violated_rules.append(f"excluded_vuln_class:{vrule.vuln_class}")
            rationale_parts.append(
                f"Program schema rule {vrule.rule_id} ({vrule.source_url or vrule.source}) excludes '{vrule.vuln_class}': {vrule.rationale[:140]}"
            )
        elif vrule.cwes and (set(vrule.cwes) & finding_cwes) and vrule.vuln_class not in narrow_subclass_only:
            violated_rules.append(f"excluded_cwe:{','.join(sorted(set(vrule.cwes) & finding_cwes))}")
            rationale_parts.append(
                f"Finding CWE matches excluded rule {vrule.rule_id} ({vrule.vuln_class})."
            )

    # 6. Check severity floor when severity is explicitly supplied
    raw_sev = _normalize_severity(finding.get("severity") or finding.get("severity_rating"), "")
    if raw_sev:
        floor_rank = SEVERITY_RANK.get(tc.min_severity_floor, 4)
        if SEVERITY_RANK.get(raw_sev, 0) < floor_rank:
            violated_rules.append(f"below_program_min_severity:{raw_sev}<{tc.min_severity_floor}")
            rationale_parts.append(
                f"Finding severity '{raw_sev}' is below program schema floor '{tc.min_severity_floor}'."
            )

    # Deduplicate while preserving order
    violated_unique = list(dict.fromkeys(violated_rules))
    matched_unique = list(dict.fromkeys(matched_rules))

    if violated_unique:
        primary_verdict = "VIOLATES_PROGRAM_SCHEMA_RULE"
        if any(v.startswith("conditional_chain_required:") for v in violated_unique):
            primary_verdict = "VIOLATES_CONDITIONAL_CHAIN_RULE"
        elif "stale_checkout_not_synced_to_latest" in violated_unique:
            primary_verdict = "STALE_CHECKOUT_PER_PROGRAM_SCHEMA"
        elif any(v.startswith(("out_of_scope_asset:", "unmatched_structured_scope")) for v in violated_unique):
            primary_verdict = "OUT_OF_SCOPE_PER_PROGRAM_SCHEMA"
        elif any(v.startswith("deprecated_component:") for v in violated_unique):
            primary_verdict = "DEPRECATED_ASSET_PER_PROGRAM_SCHEMA"
        return ProgramSchemaFindingVerdict(
            allowed=False,
            verdict=primary_verdict,
            program_handle=schema.program_handle,
            schema_parsed=True,
            schema_sha256=schema.schema_sha256,
            matched_rules=matched_unique,
            violated_rules=violated_unique,
            asset_match_status=asset_match_status,
            recommended_action="github_hardening_pr",
            rationale="; ".join(rationale_parts)[:500],
        )

    return ProgramSchemaFindingVerdict(
        allowed=True,
        verdict="COMPLIANT_WITH_PROGRAM_SCHEMA",
        program_handle=schema.program_handle,
        schema_parsed=True,
        schema_sha256=schema.schema_sha256,
        matched_rules=matched_unique,
        violated_rules=[],
        asset_match_status=asset_match_status,
        recommended_action="allow_candidate",
        rationale=f"Finding complies with parsed ProgramScopeSchema for '{schema.program_handle}' ({schema.schema_sha256[:12]}).",
    )


def enforce_program_schema_before_testing(
    program_handle: str,
    *,
    target_repo: str = "",
    repo_path: str | Path | None = None,
    target_url: str = "",
    host: str = "",
    asset_identifier: str = "",
    mode: str = "static",
    target_synced_to_latest: bool | None = None,
    program_name: str = "",
    policy_text: str = "",
    structured_scopes: Sequence[Mapping[str, Any]] | None = None,
    scope_exclusions: Sequence[Mapping[str, Any]] | None = None,
    weaknesses: Sequence[Mapping[str, Any]] | None = None,
    policy_scopes_html: str = "",
    policy_scopes_path: str | Path | None = None,
    external_policy_urls: Sequence[str] = (),
    external_policy_docs: Mapping[str, str] | None = None,
    eligibility_db: Any | None = None,
    eligibility_db_path: str | Path | None = None,
    program_meta: Mapping[str, Any] | None = None,
    researcher_username: str = "",
    reports_dir: str | Path = "reports",
    discovered_email_rules: Mapping[str, Any] | None = None,
    allow_network: bool = False,
    dry_run: bool = False,
    persist: bool = True,
) -> tuple[ProgramScopeSchema, PreTestTargetCheckResult]:
    """
    Single authoritative mandatory pre-testing gate:
      1. Parses/builds/loads the program's `ProgramScopeSchema` from ALL available sources.
      2. Persists it under `<reports_dir>/program_schemas/<handle>.json` (unless `dry_run=True`).
      3. Evaluates the target repo/host/URL fail-closed against every rule in the schema.
    """
    schema = build_or_load_program_scope_schema(
        program_handle,
        program_name=program_name,
        policy_text=policy_text,
        structured_scopes=structured_scopes,
        scope_exclusions=scope_exclusions,
        weaknesses=weaknesses,
        policy_scopes_html=policy_scopes_html,
        policy_scopes_path=policy_scopes_path,
        external_policy_urls=external_policy_urls,
        external_policy_docs=external_policy_docs,
        eligibility_db=eligibility_db,
        eligibility_db_path=eligibility_db_path,
        program_meta=program_meta,
        researcher_username=researcher_username,
        reports_dir=reports_dir,
        discovered_email_rules=discovered_email_rules,
        allow_network=allow_network,
        dry_run=dry_run,
        persist=persist,
    )
    check = evaluate_target_against_program_schema(
        schema,
        target_repo=target_repo,
        repo_path=repo_path,
        target_url=target_url,
        host=host,
        asset_identifier=asset_identifier,
        mode=mode,
        target_synced_to_latest=target_synced_to_latest,
    )
    return schema, check


__all__ = [
    "ALLOWED_ASSET_TYPES",
    "PROGRAM_SCOPE_SCHEMA_VERSION",
    "SEVERITY_RANK",
    "ExternalPolicySource",
    "PreTestTargetCheckResult",
    "ProgramSchemaFindingVerdict",
    "ProgramScopeSchema",
    "ProgramTestingConstraints",
    "ScopeAssetEntry",
    "VulnerabilityRule",
    "build_or_load_program_scope_schema",
    "build_program_scope_schema",
    "enforce_program_schema_before_testing",
    "evaluate_finding_against_program_schema",
    "evaluate_target_against_program_schema",
    "extract_external_policy_urls",
    "fetch_external_policy_document",
    "load_program_scope_schema",
    "normalize_program_handle",
    "parse_policy_rules_from_document",
    "parse_policy_scopes_document",
    "save_program_scope_schema",
    "schema_cache_path",
    "unwrap_hackerone_redirect_url",
    "validate_external_policy_url",
]
