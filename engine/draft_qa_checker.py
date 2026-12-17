"""
HackerOne Draft Quality Assurance (QA Phase) Checker & Auto-Fixer (`draft_qa_checker.py`).
==========================================================================================
Automated pre-submission Quality Assurance gate that inspects saved HackerOne Drafts
(and newly authored report drafts prior to staging) for formatting corruption, missing
citations, broken/omitted code ranges, overbroad platform claims, and upstream source
mismatches — automatically repairing deterministic text/formatting defects and producing
an actionable edit queue with clickable HackerOne report URLs.

Defect Classes Checked:
  1. QA_HTML_ENTITY_IN_CODE        (CRITICAL, auto-fixable): Literal &lt;, &gt;, &amp;,
     &quot;, &#39;, &#x27; inside Markdown inline code spans or fenced code blocks.
  2. QA_HTML_ENTITY_IN_PROSE       (HIGH, auto-fixable): Stray HTML entities in Markdown
     prose outside code spans.
  3. QA_FUNNY_OR_CONTROL_CHARS     (CRITICAL, auto-fixable): ASCII control characters
     (0x00-0x08, 0x0B, 0x0C, 0x0E-0x1F), U+FFFD replacement glyphs, or cp1252 mojibake.
  4. QA_UNBALANCED_CODE_FENCE      (CRITICAL): Unmatched triple-backtick code fences.
  5. QA_TITLE_LENGTH_OR_TRUNCATION (CRITICAL): Empty title, >150 char HackerOne cap, or
     abrupt truncation.
  6. QA_MISSING_REQUIRED_SECTIONS  (HIGH): Missing Summary / Code / Verification /
     Remediation / Impact sections.
  7. QA_MISSING_CLICKABLE_GITHUB_URL (HIGH): Repo/branch/file referenced without any
     clickable https://github.com/.../blob/... URL.
  8. QA_OMITTED_CITED_LINE_RANGE   (HIGH): Code header advertises line ranges (e.g.
     "lines 525-595 & 633-682") while skipping entire cited ranges in the code block.
  9. QA_NETLINK_SELINUX_OVERCLAIM  (HIGH, auto-fixable): Overclaiming unrestricted
     Android `untrusted_app` access to NETLINK_GENERIC without noting SELinux policy.
 10. QA_NLA_LEN_MISSING_HDRLEN     (HIGH): Analyzing `nla->nla_len` length math without
     accounting for `NLA_HDRLEN` (4 bytes) / `nla_len(nla)`.
 11. QA_STRNCPY_ZEROED_BSS_NITPICK (MEDIUM): Overclaiming missing NUL-termination on
     `strncpy(..., len)` into a static zero-initialized `[MAX + 1]` buffer.
 12. QA_UPSTREAM_FILE_NOT_FOUND    (CRITICAL, online check): Cited GitHub URL returns
     non-200 on raw.githubusercontent.com.
 13. QA_LINE_NUMBER_MISMATCH       (CRITICAL, online check): Quoted `NNN: <code>` line
     does not match the upstream source file near line NNN.
 14. QA_CONSTANT_MISMATCH          (CRITICAL, online check): Claimed macro value or
     Generic Netlink family name contradicts the upstream `#define` in source.

Strictly safe & defensive: NEVER clicks Submit or Delete, NEVER bypasses access controls,
and NEVER generates exploit payloads.
"""

from __future__ import annotations

import asyncio
import json
import re
import sqlite3
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union
from urllib import error as urllib_error
from urllib import request as urllib_request

from engine.harness2_engine import LeakFirewall
from engine.scan_accuracy_gate import (
    SCAN_PROFILE_GENERAL,
    SCAN_PROFILE_HACKERONE,
    resolve_scan_profile,
)

try:
    import httpx
except Exception:  # pragma: no cover - optional runtime dependency fallback
    httpx = None  # type: ignore[assignment]


DEFAULT_QA_DB = Path("reports/ensemble_hunt/draft_qa_tracker.sqlite3")
DEFAULT_QA_AUDIT_MD = Path("reports/ensemble_hunt/qa_draft_audit.md")
DEFAULT_QA_EDIT_QUEUE_JSON = Path("reports/ensemble_hunt/qa_edit_queue.json")
DEFAULT_HACKERONE_BASE_URL = "https://hackerone.com"
HACKERONE_MAX_TITLE_LEN = 150

ALLOWED_ARCHIVE_EXTENSIONS: Tuple[str, ...] = (
    ".zip",
    ".tar.gz",
    ".tgz",
    ".tar.bz2",
    ".tar.xz",
    ".tar",
    ".rar",
    ".7z",
)

# Per-program mandatory HackerOne submission requirements (preventing automated
# "Needs More Info" bounces such as Vercel OSS missing-archive auto-checks).
PROGRAM_SUBMISSION_REQUIREMENTS: Dict[str, Dict[str, Any]] = {
    "vercel": {
        "requires_archive_attachment": True,
        "allowed_archive_exts": ALLOWED_ARCHIVE_EXTENSIONS,
        "external_links_forbidden_for_poc": True,
        "requires_runtime_trace": False,
        "signal_gate": 1.0,
        "min_bounty_severity": "high",
        "requires_affected_version": True,
        "bounty_eligible_oss_repos": frozenset(
            {
                "vercel/next.js",
                "nuxt/nuxt",
                "vercel/swr",
                "sveltejs/svelte",
                "vercel/turborepo",
                "vercel/ai",
                "vercel/vercel",
                "vercel/workflow",
                "vercel/flags",
                "nitrojs/nitro",
                "better-auth/better-auth",
                "vercel-labs/agent-skills",
                "vercel-labs/skills",
                "vercel/eve",
                "vercel/chat",
                "vercel/ms",
                "sveltejs/kit",
            }
        ),
        "no_bounty_oss_repos": ("vercel/async-sema",),
        "no_bounty_oss_orgs": ("vercel", "vercel-labs", "nuxt", "nitrojs", "sveltejs"),
        "policy_effective_utc": "2026-12-17T00:00:00Z",
        "reason": (
            "Vercel open-source reports require a directly uploaded verification archive "
            "(.zip, .tar.gz, .rar, .7z); external links are rejected and auto-moved to Needs More Info."
        ),
    },
    "ibm": {
        "requires_archive_attachment": False,
        "requires_runtime_trace": True,
        "signal_gate": None,
        "reason": (
            "IBM triage requires end-to-end runtime/CLI/SDK trace output "
            "(standalone unit/sanitizer calls are insufficient)."
        ),
    },
    "anthropic": {
        "requires_archive_attachment": False,
        "requires_runtime_trace": False,
        "signal_gate": None,
        "reason": (
            "Anthropic paid cash program has zero Signal gate and does not enforce an "
            "automated verification-archive attachment check."
        ),
    },
}


def normalize_program_handle(program: str) -> str:
    """Normalize a HackerOne program name/handle for requirement lookups."""
    norm = (program or "").strip().lower().replace("_", "-").replace(" ", "-")
    if norm.startswith("vercel"):
        return "vercel"
    if norm.startswith("ibm"):
        return "ibm"
    if norm.startswith("anthropic"):
        return "anthropic"
    return norm


def _is_valid_archive_attachment(item: Union[str, Path]) -> bool:
    """Return True iff `item` points to an existing local archive with an allowed extension."""
    path = Path(item)
    low_name = path.name.lower()
    if not any(low_name.endswith(ext) for ext in ALLOWED_ARCHIVE_EXTENSIONS):
        return False
    try:
        return path.is_file() and path.stat().st_size > 0
    except OSError:
        return False


def _normalize_oss_repo_slug(repo: str) -> str:
    """Normalize a GitHub repository URL or `owner/repo` reference to lowercase `owner/repo`."""
    raw = str(repo or "").strip()
    if not raw:
        return ""
    m = re.search(r"(?:https?://)?github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)", raw, re.IGNORECASE)
    slug = m.group(1) if m else raw
    slug = slug.strip().strip("/").lower()
    if slug.endswith(".git"):
        slug = slug[:-4]
    parts = [p for p in slug.split("/") if p]
    if len(parts) >= 2:
        return f"{parts[0]}/{parts[1]}"
    return slug


def check_program_submission_requirements(
    program: str,
    *,
    attachments: Optional[Sequence[Union[str, Path]]] = None,
    has_runtime_trace: Optional[bool] = None,
    severity: Optional[str] = None,
    repo: Optional[str] = None,
    is_platform: bool = False,
) -> List[QADefect]:
    """Check program-specific mandatory HackerOne submission prerequisites."""
    key = normalize_program_handle(program)
    req = PROGRAM_SUBMISSION_REQUIREMENTS.get(key)
    if not req:
        return []

    defects: List[QADefect] = []
    if req.get("requires_archive_attachment"):
        valid_archives = [
            str(a) for a in (attachments or ()) if _is_valid_archive_attachment(a)
        ]
        if not valid_archives:
            defects.append(
                QADefect(
                    code="QA_MISSING_REQUIRED_ARCHIVE",
                    severity="CRITICAL",
                    message=(
                        f"Program `{key}` requires a directly uploaded local archive "
                        f"({', '.join(ALLOWED_ARCHIVE_EXTENSIONS[:4])}, etc.). "
                        f"External links do not satisfy this gate. {req['reason']}"
                    ),
                    auto_fixable=False,
                    sample=f"program={key}",
                )
            )
    if req.get("requires_runtime_trace") and has_runtime_trace is False:
        defects.append(
            QADefect(
                code="QA_MISSING_RUNTIME_TRACE",
                severity="HIGH",
                message=f"Program `{key}` requires end-to-end runtime trace output. {req['reason']}",
                auto_fixable=False,
                sample=f"program={key}",
            )
        )
    if req.get("min_bounty_severity") == "high" and not is_platform and severity is not None:
        sev_norm = str(severity).strip().lower()
        if sev_norm and sev_norm not in ("high", "critical"):
            defects.append(
                QADefect(
                    code="QA_BELOW_MIN_BOUNTY_SEVERITY",
                    severity="HIGH",
                    message=(
                        f"Program `{key}` OSS policy pays bounties only for High or Critical findings "
                        f"(got severity `{severity}`; Low/Medium are accepted with $0 bounty)."
                    ),
                    auto_fixable=False,
                    sample=f"program={key},severity={sev_norm}",
                )
            )
    if repo is not None and str(repo).strip() and not is_platform:
        slug = _normalize_oss_repo_slug(repo)
        eligible_repos = {str(r).lower() for r in (req.get("bounty_eligible_oss_repos") or ())}
        no_bounty_repos = {str(r).lower() for r in (req.get("no_bounty_oss_repos") or ())}
        no_bounty_orgs = {str(o).lower() for o in (req.get("no_bounty_oss_orgs") or ())}
        owner = slug.split("/", 1)[0] if "/" in slug else ""
        if slug in no_bounty_repos or (owner in no_bounty_orgs and slug not in eligible_repos):
            defects.append(
                QADefect(
                    code="QA_VERCEL_OSS_NO_BOUNTY_REPO",
                    severity="HIGH",
                    message=(
                        f"Repository `{slug}` is not bounty-eligible under `{key}` OSS policy "
                        "(excluded or unlisted org repository; accepted with $0 bounty)."
                    ),
                    auto_fixable=False,
                    sample=f"program={key},repo={slug}",
                )
            )
    return defects

_HTML_ENTITY_MAP: Dict[str, str] = {
    "&lt;": "<",
    "&gt;": ">",
    "&quot;": '"',
    "&#39;": "'",
    "&#x27;": "'",
    "&#x2F;": "/",
    "&amp;": "&",
}

_HTML_ENTITY_RE = re.compile(r"&(?:lt|gt|quot|amp|#39|#x27|#x2F);", re.IGNORECASE)
_PROSE_ENTITY_RE = re.compile(r"&(?:lt|gt|quot|#39|#x27);", re.IGNORECASE)
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ufffd]")
_MOJIBAKE_RE = re.compile(r"(?:\u00e2\u20ac[\u201c\u201d\u2018\u2019\u2013\u2014\u00a2]|\u00c3[\u00a0-\u00bf])")
_GITHUB_BLOB_URL_RE = re.compile(
    r"https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/blob/([^\s)\]`\"'>#]+?)(?:#L\d+(?:-L\d+)?)?(?=[\s)\]`\"'>]|$)"
)
_REPO_SLUG_RE = re.compile(
    r"`([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)`"
)
_NON_REPO_SLUG_PREFIXES = frozenset(
    {
        "application",
        "text",
        "image",
        "audio",
        "video",
        "font",
        "multipart",
        "message",
        "model",
        "api",
        "auth",
        "v1",
        "v2",
        "src",
        "app",
        "lib",
        "pkg",
        "cmd",
        "internal",
        "engine",
        "tests",
        "test",
        "spec",
        "routes",
        "handlers",
        "controllers",
        "models",
        "services",
        "utils",
        "scripts",
        "config",
    }
)
_SOURCE_FILE_EXT_RE = re.compile(
    r"\.(?:py|js|jsx|ts|tsx|mjs|cjs|go|rs|c|h|cc|cpp|hpp|java|kt|rb|php|cs|swift|sql|sh|yaml|yml|json|toml|md|txt)$",
    re.IGNORECASE,
)
_AI_SLOP_FILLER_RE = re.compile(
    r"(?:\b(?:in\s+theory|theoretically\s+possible|could\s+potentially\s+allow\s+an\s+attacker|"
    r"may\s+or\s+may\s+not\s+be\s+exploitable|without\s+verifying\s+whether|"
    r"based\s+on\s+static\s+analysis\s+alone|as\s+an\s+ai(?:\s+language\s+model)?|"
    r"as\s+a\s+language\s+model|placeholder\s+proof\s+of\s+concept|insert\s+payload\s+here|"
    r"todo:\s*verify|hypothetical\s+impact|assuming\s+untrusted\s+input\s+reaches|"
    r"it\s+is\s+worth\s+noting\s+that)\b)",
    re.IGNORECASE,
)
_RAW_SECRET_OR_KEY_RE = re.compile(
    r"(?:-----BEGIN\s+(?:RSA\s+|EC\s+|DSA\s+|OPENSSH\s+|PGP\s+)?PRIVATE\s+KEY-----|"
    r"\b(?:sk-(?:ant-|proj-|svcacct-)?[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9_]{24,}|"
    r"AKIA[0-9A-Z]{16}|AIzaSy[A-Za-z0-9_-]{33}|xox[baprs]-[0-9A-Za-z-]{10,48})\b|"
    r"\bAuthorization\s*:\s*Bearer\s+[A-Za-z0-9._-]{16,})",
    re.IGNORECASE,
)
_RAW_SSN_RE = re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")
_CLAIMED_SYMBOL_RE = re.compile(
    r"\b(?:function|method|handler|endpoint|def|class)\s+`([A-Za-z_][A-Za-z0-9_]{2,64})`",
    re.IGNORECASE,
)
_ASSET_FILE_CITE_RE = re.compile(r"-\s+\*\*Asset / File\*\*:\s*`([^`]+?)(?::(\d+))?`")
_FILE_CITE_RE = re.compile(r"\bFile:\s*`([^`]+?)(?::(\d+))?`", re.IGNORECASE)
_FENCED_BLOCK_RE = re.compile(r"(```[^\n]*\n)(.*?)(\n```)", re.DOTALL)
_INLINE_CODE_RE = re.compile(r"(`+)([^`\n]+?)\1")
_NUMBERED_CODE_LINE_RE = re.compile(r"^\s*(\d{1,5})\s*:\s?(.*)$")
_LINE_RANGE_CLAUSE_RE = re.compile(
    r"\blines?\s+((?:\d{1,5}(?:\s*(?:-|\u2013|\u2014)\s*\d{1,5})?)"
    r"(?:\s*(?:,|&|/|and)\s*\d{1,5}(?:\s*(?:-|\u2013|\u2014)\s*\d{1,5})?)*)",
    re.IGNORECASE,
)
_PAIR_RANGE_RE = re.compile(r"(\d{1,5})\s*(?:-|\u2013|\u2014)\s*(\d{1,5})")
_DEFINE_INT_RE = re.compile(r"^\s*#\s*define\s+([A-Z][A-Z0-9_]{2,})\s+(0x[0-9a-fA-F]+|\d+)\b")
_DEFINE_STR_RE = re.compile(r'^\s*#\s*define\s+([A-Z][A-Z0-9_]*FAMILY_NAME[A-Z0-9_]*)\s+"([^"]+)"')
_GENL_FAMILY_CLAIM_RE = re.compile(
    r"(?:resolve\s+the|family(?:\s+name)?(?:\s+is)?)\s+[`\"]([A-Za-z0-9_.-]+)[`\"]\s*(?:Generic\s+Netlink|genl)?",
    re.IGNORECASE,
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class QADefect:
    code: str
    severity: str  # CRITICAL | HIGH | MEDIUM
    message: str
    auto_fixable: bool = False
    sample: str = ""
    line_hint: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class SourceCheckResult:
    github_url: str
    raw_url: str
    http_status: int
    line_count: int = 0
    verified_lines: int = 0
    mismatched_lines: List[Dict[str, Any]] = field(default_factory=list)
    constant_mismatches: List[Dict[str, Any]] = field(default_factory=list)
    error: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class QAReportResult:
    report_id: int
    url: str
    program: str
    title: str
    state: str
    qa_status: str  # PASS | AUTO_FIXED_PENDING_PUSH | NEEDS_SOURCE_EDIT | FAIL
    defects: List[QADefect] = field(default_factory=list)
    auto_fix_applied: bool = False
    auto_fix_changes: List[str] = field(default_factory=list)
    original_title: str = ""
    repaired_title: str = ""
    original_body: str = ""
    repaired_body: str = ""
    source_checks: List[SourceCheckResult] = field(default_factory=list)
    edit_applied_live: bool = False
    checked_at_utc: str = field(default_factory=_utc_now_iso)

    @property
    def blocking_defect_count(self) -> int:
        return sum(1 for d in self.defects if d.severity in ("CRITICAL", "HIGH"))

    def to_dict(self, include_bodies: bool = False) -> Dict[str, Any]:
        data: Dict[str, Any] = {
            "report_id": self.report_id,
            "url": self.url,
            "program": self.program,
            "title": self.title,
            "state": self.state,
            "qa_status": self.qa_status,
            "blocking_defect_count": self.blocking_defect_count,
            "defects": [d.to_dict() for d in self.defects],
            "auto_fix_applied": self.auto_fix_applied,
            "auto_fix_changes": list(self.auto_fix_changes),
            "source_checks": [s.to_dict() for s in self.source_checks],
            "edit_applied_live": self.edit_applied_live,
            "checked_at_utc": self.checked_at_utc,
        }
        if include_bodies:
            data["original_title"] = self.original_title
            data["repaired_title"] = self.repaired_title
            data["original_body"] = self.original_body
            data["repaired_body"] = self.repaired_body
        return data


@dataclass
class QASuiteSummary:
    checked_at_utc: str
    total_audited: int
    passed_count: int
    auto_fixed_pending_push_count: int
    needs_source_edit_count: int
    failed_count: int
    total_defects: int
    defect_counts_by_code: Dict[str, int]
    results: List[QAReportResult]
    audit_markdown_path: str = ""
    edit_queue_json_path: str = ""

    def to_dict(self, include_bodies: bool = False) -> Dict[str, Any]:
        return {
            "checked_at_utc": self.checked_at_utc,
            "total_audited": self.total_audited,
            "passed_count": self.passed_count,
            "auto_fixed_pending_push_count": self.auto_fixed_pending_push_count,
            "needs_source_edit_count": self.needs_source_edit_count,
            "failed_count": self.failed_count,
            "total_defects": self.total_defects,
            "defect_counts_by_code": dict(self.defect_counts_by_code),
            "audit_markdown_path": self.audit_markdown_path,
            "edit_queue_json_path": self.edit_queue_json_path,
            "results": [r.to_dict(include_bodies=include_bodies) for r in self.results],
        }


def _unescape_entities(text: str, *, include_amp: bool = True) -> str:
    def _repl(match: re.Match[str]) -> str:
        tok = match.group(0)
        low = tok.lower()
        if low == "&amp;" and not include_amp:
            return tok
        return _HTML_ENTITY_MAP.get(low, _HTML_ENTITY_MAP.get(tok, tok))

    pattern = _HTML_ENTITY_RE if include_amp else _PROSE_ENTITY_RE
    return pattern.sub(_repl, text)


def _strip_control_chars(text: str) -> str:
    cleaned = _CONTROL_CHAR_RE.sub("", text)
    # Repair the most frequent UTF-8-as-cp1252 sequences deterministically
    replacements = {
        "\u00e2\u20ac\u201d": " - ",
        "\u00e2\u20ac\u201c": "-",
        "\u00e2\u20ac\u2122": "'",
        "\u00e2\u20ac\u0153": '"',
        "\u00e2\u20ac\u009d": '"',
    }
    for bad, good in replacements.items():
        cleaned = cleaned.replace(bad, good)
    return cleaned


def _count_fence_lines(body: str) -> int:
    return sum(1 for ln in body.splitlines() if ln.lstrip().startswith("```"))


def _split_fenced_segments(body: str) -> List[Tuple[bool, str]]:
    """Split markdown into (is_code_fence, segment_text) segments."""
    segments: List[Tuple[bool, str]] = []
    pos = 0
    for m in _FENCED_BLOCK_RE.finditer(body):
        if m.start() > pos:
            segments.append((False, body[pos : m.start()]))
        segments.append((True, m.group(0)))
        pos = m.end()
    if pos < len(body):
        segments.append((False, body[pos:]))
    return segments


def _extract_github_blob_urls(body: str) -> List[Tuple[str, str]]:
    """Return list of (github_blob_url, raw_githubusercontent_url) deduplicated."""
    seen: set[str] = set()
    out: List[Tuple[str, str]] = []
    for m in _GITHUB_BLOB_URL_RE.finditer(body):
        owner, repo, ref_and_path = m.group(1), m.group(2), m.group(3)
        ref_and_path = ref_and_path.rstrip(".,;:")
        gh_url = f"https://github.com/{owner}/{repo}/blob/{ref_and_path}"
        raw_url = f"https://raw.githubusercontent.com/{owner}/{repo}/{ref_and_path}"
        if raw_url not in seen:
            seen.add(raw_url)
            out.append((gh_url, raw_url))
    return out


def _normalize_code_for_match(line: str) -> str:
    # Strip trailing inline review annotations like `// <-- ...` or `# <-- ...`
    stripped = re.sub(r"\s*(?://|#)\s*<--.*$", "", line)
    # Collapse whitespace for resilient comparison across tabs vs spaces
    return re.sub(r"\s+", " ", stripped).strip()


def _check_omitted_line_ranges(body: str) -> List[QADefect]:
    """Detect code headers promising e.g. `lines 525-595 & 633-682` while skipping an entire range."""
    defects: List[QADefect] = []
    lines = body.splitlines()
    i = 0
    while i < len(lines):
        if lines[i].lstrip().startswith("```"):
            header_ctx = "\n".join(lines[max(0, i - 3) : i])
            advertised: List[Tuple[int, int]] = []
            if not re.search(r"\b(?:selected\s+excerpts?|within\s+lines?|elided)\b", header_ctx, re.IGNORECASE):
                for cm in _LINE_RANGE_CLAUSE_RE.finditer(header_ctx):
                    for pm in _PAIR_RANGE_RE.finditer(cm.group(1)):
                        s_ln, e_ln = int(pm.group(1)), int(pm.group(2))
                        if e_ln > s_ln:
                            advertised.append((s_ln, e_ln))
            end_i = i + 1
            block_nums: List[int] = []
            while end_i < len(lines) and not lines[end_i].lstrip().startswith("```"):
                nm = _NUMBERED_CODE_LINE_RE.match(lines[end_i])
                if nm:
                    block_nums.append(int(nm.group(1)))
                end_i += 1
            if advertised and block_nums:
                for start_ln, end_ln in advertised:
                    # Flag if an advertised multi-line range (>= 15 lines) has ZERO numbered lines inside its first 70%
                    span = end_ln - start_ln
                    if span >= 15:
                        head_cutoff = start_ln + int(span * 0.7)
                        in_head = [n for n in block_nums if start_ln <= n <= head_cutoff]
                        if not in_head:
                            defects.append(
                                QADefect(
                                    code="QA_OMITTED_CITED_LINE_RANGE",
                                    severity="HIGH",
                                    message=(
                                        f"Header cites lines {start_ln}-{end_ln}, but lines "
                                        f"{start_ln}-{head_cutoff} are completely omitted from the code block."
                                    ),
                                    auto_fixable=False,
                                    sample=f"lines {start_ln}-{end_ln}",
                                    line_hint=start_ln,
                                )
                            )
            i = end_i + 1
            continue
        i += 1
    return defects


def auto_repair_markdown(title: str, body: str) -> Tuple[str, str, List[str]]:
    """
    Deterministically repair safe, lossless formatting and framing defects:
      1. Unescape HTML entities (&lt;, &gt;, &amp;, &quot;, &#39;) inside fenced blocks & inline code spans.
      2. Unescape stray &lt;, &gt;, &quot;, &#39; in Markdown prose.
      3. Strip control characters, U+FFFD, and cp1252 mojibake from title and body.
      4. Refine overbroad `untrusted_app` Netlink claims with accurate Android SELinux framing.
    """
    changes: List[str] = []

    repaired_title = _strip_control_chars(title).strip()
    if repaired_title != title.strip():
        changes.append("Cleaned control/mojibake characters from title")
    unescaped_title = _unescape_entities(repaired_title, include_amp=False)
    if unescaped_title != repaired_title:
        repaired_title = unescaped_title
        changes.append("Unescaped HTML entities in title")

    repaired = _strip_control_chars(body)
    if repaired != body:
        changes.append("Cleaned control/mojibake characters from body")

    # Pass 1: unescape entities inside fenced code blocks, inline code spans, and prose
    code_entity_fixes = 0
    prose_entity_fixes = 0
    rebuilt_parts: List[str] = []
    for is_fence, seg in _split_fenced_segments(repaired):
        if is_fence:
            hits = len(_HTML_ENTITY_RE.findall(seg))
            if hits:
                code_entity_fixes += hits
                seg = _unescape_entities(seg, include_amp=True)
            rebuilt_parts.append(seg)
        else:
            # Handle inline code spans separately from prose
            out_chunks: List[str] = []
            last = 0
            for m in _INLINE_CODE_RE.finditer(seg):
                prose_part = seg[last : m.start()]
                p_hits = len(_PROSE_ENTITY_RE.findall(prose_part))
                if p_hits:
                    prose_entity_fixes += p_hits
                    prose_part = _unescape_entities(prose_part, include_amp=False)
                out_chunks.append(prose_part)

                span_full = m.group(0)
                c_hits = len(_HTML_ENTITY_RE.findall(span_full))
                if c_hits:
                    code_entity_fixes += c_hits
                    span_full = _unescape_entities(span_full, include_amp=True)
                out_chunks.append(span_full)
                last = m.end()

            tail = seg[last:]
            t_hits = len(_PROSE_ENTITY_RE.findall(tail))
            if t_hits:
                prose_entity_fixes += t_hits
                tail = _unescape_entities(tail, include_amp=False)
            out_chunks.append(tail)
            rebuilt_parts.append("".join(out_chunks))

    repaired = "".join(rebuilt_parts)
    if code_entity_fixes:
        changes.append(f"Unescaped {code_entity_fixes} HTML entity occurrence(s) inside code blocks/spans")
    if prose_entity_fixes:
        changes.append(f"Unescaped {prose_entity_fixes} stray HTML entity occurrence(s) in prose")

    # Pass 2: refine overbroad Android `untrusted_app` claims on NETLINK_GENERIC drivers
    if re.search(r"\b(?:NETLINK_GENERIC|genl_ops|genl_family|GENL_ADMIN_PERM)\b", repaired, re.IGNORECASE):
        if re.search(r"untrusted_app", repaired, re.IGNORECASE) and not re.search(
            r"SELinux|netlink_generic_socket", repaired, re.IGNORECASE
        ):
            updated = re.sub(
                r"[Aa]ny\s+unprivileged\s+(?:local\s+)?Android\s+app(?:lication)?\s*\(`?untrusted_app`?\)",
                "Any local process permitted `NETLINK_GENERIC` socket access without `CAP_NET_ADMIN` "
                "(e.g., `shell` or non-privileged vendor SELinux domains)",
                repaired,
            )
            if updated != repaired:
                repaired = updated
                changes.append("Refined overbroad Android untrusted_app NETLINK_GENERIC claim with SELinux framing")

    return repaired_title, repaired, changes


def _check_raw_phi_or_secrets(title: str, body: str) -> List[str]:
    """Detects unredacted secrets, private keys, or raw HIPAA PHI in draft title/body."""
    hits: List[str] = []
    combined = f"{title}\n{body}"
    if _RAW_SECRET_OR_KEY_RE.search(combined):
        hits.append("raw_secret_or_private_key")
    if _RAW_SSN_RE.search(combined):
        hits.append("raw_ssn")
    try:
        from engine.phi_scanner import PresidioGlinerPiiZeroGuard

        guard = PresidioGlinerPiiZeroGuard(enable_ml=False, enable_presidio=False)
        for label, txt in (("title", title), ("body", body)):
            if not txt:
                continue
            scrubbed, proof = guard.scrub_and_prove(txt)
            if scrubbed != txt and getattr(proof, "redacted_count", 0) > 0:
                tag = f"phi_guard_{label}"
                if tag not in hits:
                    hits.append(tag)
    except Exception:
        pass
    return hits


def _verify_local_repo_citations(body: str, repo_root: Union[str, Path]) -> List[QADefect]:
    """Verifies cited relative files, numbered lines, and named symbols exist verbatim inside `repo_root`."""
    defects: List[QADefect] = []
    root = Path(repo_root)
    if not root.is_dir():
        return defects
    try:
        root_res = root.resolve(strict=True)
    except OSError:
        return defects

    cited_files: List[Tuple[str, int]] = []
    for rx in (_ASSET_FILE_CITE_RE, _FILE_CITE_RE):
        for m in rx.finditer(body):
            rel = m.group(1).strip().replace("\\", "/")
            ln = int(m.group(2) or 1)
            if rel and rel not in ("repository", "network-target") and not rel.startswith(("http://", "https://")):
                cited_files.append((rel, ln))

    if not cited_files:
        return defects

    primary_text: Optional[str] = None
    primary_rel = ""
    for rel, ln in cited_files:
        clean_rel = rel.lstrip("./").lstrip("/")
        try:
            cand = (root_res / clean_rel).resolve(strict=True)
            if not cand.is_relative_to(root_res) or not cand.is_file():
                raise FileNotFoundError(clean_rel)
            if primary_text is None:
                primary_text = cand.read_text(encoding="utf-8", errors="replace")
                primary_rel = clean_rel
                src_lines = primary_text.splitlines()
                if ln > max(1, len(src_lines) + 5):
                    defects.append(
                        QADefect(
                            code="QA_LOCAL_SYMBOL_OR_LINE_NOT_FOUND",
                            severity="CRITICAL",
                            message=f"Cited line {clean_rel}:{ln} exceeds file length ({len(src_lines)} lines).",
                            auto_fixable=False,
                            sample=f"{clean_rel}:{ln}",
                            line_hint=ln,
                        )
                    )
        except (OSError, FileNotFoundError, ValueError):
            defects.append(
                QADefect(
                    code="QA_LOCAL_SYMBOL_OR_LINE_NOT_FOUND",
                    severity="CRITICAL",
                    message=f"Cited source file `{rel}` does not exist inside `{root_res.name}`.",
                    auto_fixable=False,
                    sample=rel,
                    line_hint=ln,
                )
            )

    if primary_text is not None:
        src_lines = primary_text.splitlines()
        norm_src = [_normalize_code_for_match(x) for x in src_lines]
        for is_fence, seg in _split_fenced_segments(body):
            if not is_fence:
                continue
            clean_seg = _unescape_entities(seg, include_amp=True)
            for raw_ln in clean_seg.splitlines()[1:-1]:
                nm = _NUMBERED_CODE_LINE_RE.match(raw_ln)
                if not nm:
                    continue
                ln_no = int(nm.group(1))
                quoted = _normalize_code_for_match(nm.group(2))
                if not quoted or quoted in ("{", "}", "};", "...", "return;"):
                    continue
                if ln_no < 1 or ln_no > len(src_lines):
                    defects.append(
                        QADefect(
                            code="QA_LOCAL_SYMBOL_OR_LINE_NOT_FOUND",
                            severity="CRITICAL",
                            message=f"Quoted line `{primary_rel}:{ln_no}` is out of bounds (max {len(src_lines)}).",
                            auto_fixable=False,
                            sample=f"L{ln_no}: {quoted[:80]}",
                            line_hint=ln_no,
                        )
                    )
                    break
                win = norm_src[max(0, ln_no - 4) : min(len(norm_src), ln_no + 3)]
                if not any(quoted in cand or cand in quoted for cand in win if cand):
                    defects.append(
                        QADefect(
                            code="QA_LOCAL_SYMBOL_OR_LINE_NOT_FOUND",
                            severity="CRITICAL",
                            message=f"Quoted line `{primary_rel}:{ln_no}` does not match verbatim source in repository.",
                            auto_fixable=False,
                            sample=f"L{ln_no}: {quoted[:80]}",
                            line_hint=ln_no,
                        )
                    )
                    break

        for sym_m in _CLAIMED_SYMBOL_RE.finditer(body):
            sym = sym_m.group(1)
            if sym not in primary_text:
                defects.append(
                    QADefect(
                        code="QA_LOCAL_SYMBOL_OR_LINE_NOT_FOUND",
                        severity="CRITICAL",
                        message=f"Cited symbol `{sym}` was not found verbatim in `{primary_rel}`.",
                        auto_fixable=False,
                        sample=sym,
                    )
                )
                break
    return defects


def audit_draft_text(
    *,
    report_id: int,
    title: str,
    body: str,
    program: str = "",
    state: str = "Draft",
    base_url: str = DEFAULT_HACKERONE_BASE_URL,
    repo_root: Optional[Union[str, Path]] = None,
    attachments: Optional[Sequence[Union[str, Path]]] = None,
    has_runtime_trace: Optional[bool] = None,
) -> QAReportResult:
    """Run all deterministic offline QA rules + generate auto-repaired text."""
    defects: List[QADefect] = []
    url = f"{base_url.rstrip('/')}/reports/{report_id}"

    # 1. Title validation
    if not title or not title.strip():
        defects.append(
            QADefect(
                code="QA_TITLE_LENGTH_OR_TRUNCATION",
                severity="CRITICAL",
                message="Report title is empty.",
                auto_fixable=False,
            )
        )
    else:
        if len(title) > HACKERONE_MAX_TITLE_LEN:
            defects.append(
                QADefect(
                    code="QA_TITLE_LENGTH_OR_TRUNCATION",
                    severity="CRITICAL",
                    message=f"Title length {len(title)} exceeds HackerOne's {HACKERONE_MAX_TITLE_LEN}-character limit.",
                    auto_fixable=False,
                    sample=title[-40:],
                )
            )
        if title.rstrip().endswith(("...", "(", "[", "/", ":", "-", ",")):
            defects.append(
                QADefect(
                    code="QA_TITLE_LENGTH_OR_TRUNCATION",
                    severity="CRITICAL",
                    message="Title appears truncated at the end.",
                    auto_fixable=False,
                    sample=title[-40:],
                )
            )

    # 2. Control chars / mojibake in title or body
    ctrl_hits = _CONTROL_CHAR_RE.findall(title) + _CONTROL_CHAR_RE.findall(body)
    moj_hits = _MOJIBAKE_RE.findall(title) + _MOJIBAKE_RE.findall(body)
    if ctrl_hits or moj_hits:
        defects.append(
            QADefect(
                code="QA_FUNNY_OR_CONTROL_CHARS",
                severity="CRITICAL",
                message=(
                    f"Detected {len(ctrl_hits)} control/replacement char(s) and "
                    f"{len(moj_hits)} mojibake sequence(s)."
                ),
                auto_fixable=True,
                sample=repr((ctrl_hits + moj_hits)[:3]),
            )
        )

    # 3. Unbalanced code fences
    fence_count = _count_fence_lines(body)
    if fence_count % 2 != 0:
        defects.append(
            QADefect(
                code="QA_UNBALANCED_CODE_FENCE",
                severity="CRITICAL",
                message=f"Unbalanced triple-backtick code fences ({fence_count} fence markers).",
                auto_fixable=False,
            )
        )

    # 4. HTML entities inside fenced code blocks & inline code spans vs prose
    code_entities: List[str] = []
    prose_entities: List[str] = []
    for is_fence, seg in _split_fenced_segments(body):
        if is_fence:
            code_entities.extend(_HTML_ENTITY_RE.findall(seg))
        else:
            last = 0
            for m in _INLINE_CODE_RE.finditer(seg):
                prose_entities.extend(_PROSE_ENTITY_RE.findall(seg[last : m.start()]))
                code_entities.extend(_HTML_ENTITY_RE.findall(m.group(0)))
                last = m.end()
            prose_entities.extend(_PROSE_ENTITY_RE.findall(seg[last:]))

    if code_entities:
        defects.append(
            QADefect(
                code="QA_HTML_ENTITY_IN_CODE",
                severity="CRITICAL",
                message=(
                    f"Found {len(code_entities)} literal HTML entity occurrence(s) inside Markdown "
                    f"code blocks/spans (HackerOne renders them verbatim as e.g. {code_entities[0]})."
                ),
                auto_fixable=True,
                sample=", ".join(sorted(set(code_entities))[:5]),
            )
        )
    if prose_entities:
        defects.append(
            QADefect(
                code="QA_HTML_ENTITY_IN_PROSE",
                severity="HIGH",
                message=f"Found {len(prose_entities)} stray HTML entity occurrence(s) in Markdown prose.",
                auto_fixable=True,
                sample=", ".join(sorted(set(prose_entities))[:5]),
            )
        )

    # 5. Required report sections (aligned with build_hackerone_report_draft & synthesize_llm_narrative)
    low_body = body.lower()
    missing_sections: List[str] = []
    if not re.search(r"(?:^|\n)#{1,3}\s*(?:executive\s+summary|vulnerability\s+summary|summary|overview)", low_body):
        missing_sections.append("Summary")
    if not re.search(
        r"(?:^|\n)#{1,3}\s*(?:steps\s+to\s+reproduce(?:\s*\(poc\))?|reproduction|verification(?:\s+breakdown)?|"
        r"proof\s+of\s+concept|poc|runtime\s+verification\s+status)",
        low_body,
    ):
        missing_sections.append("Verification")
    if not re.search(
        r"(?:^|\n)#{1,3}\s*(?:recommended\s+remediation|remediation(?:\s+guidance)?|recommended\s+fix|fix|mitigation)",
        low_body,
    ):
        missing_sections.append("Remediation")
    if not re.search(r"(?:^|\n)#{1,3}\s*(?:security\s+impact|impact)", low_body):
        missing_sections.append("Impact")
    if missing_sections:
        defects.append(
            QADefect(
                code="QA_MISSING_REQUIRED_SECTIONS",
                severity="HIGH",
                message=f"Missing standard HackerOne section heading(s): {', '.join(missing_sections)}.",
                auto_fixable=False,
                sample=", ".join(missing_sections),
            )
        )

    # 6. Clickable GitHub URL check when referencing repo/branch/commit/upstream-path
    gh_urls = _extract_github_blob_urls(body)
    slug_matches = [
        m.group(1)
        for m in _REPO_SLUG_RE.finditer(body)
        if m.group(1).split("/", 1)[0].lower() not in _NON_REPO_SLUG_PREFIXES
        and not _SOURCE_FILE_EXT_RE.search(m.group(1))
    ]
    is_local_draft_card = bool(_ASSET_FILE_CITE_RE.search(body))
    has_repo_ref = bool(
        slug_matches
        or re.search(r"\b(?:branch|commit|vendor/|packages/)\b", body)
        or (not is_local_draft_card and re.search(r"\b(?:lib/|src/)\b", body))
    )
    if has_repo_ref and not gh_urls and "https://github.com/" not in body:
        defects.append(
            QADefect(
                code="QA_MISSING_CLICKABLE_GITHUB_URL",
                severity="HIGH",
                message="Report cites source repository/branch/files without any clickable https://github.com/... URL.",
                auto_fixable=False,
            )
        )

    # 6b. Ticket #695414 Anti-AI-Slop filler / speculative boilerplate guard
    slop_m = _AI_SLOP_FILLER_RE.search(f"{title}\n{body}")
    if slop_m:
        defects.append(
            QADefect(
                code="QA_AI_SLOP_FILLER",
                severity="HIGH",
                message=(
                    f"Ticket #695414 quality gate rejected speculative/AI-filler phrase `{slop_m.group(0)}`; "
                    "replace with concrete verified facts and reproduction evidence."
                ),
                auto_fixable=False,
                sample=slop_m.group(0),
            )
        )

    # 6c. Zero raw PHI / secrets exposure check
    phi_secret_hits = _check_raw_phi_or_secrets(title, body)
    if phi_secret_hits:
        defects.append(
            QADefect(
                code="QA_RAW_PHI_OR_SECRET_EXPOSED",
                severity="CRITICAL",
                message=f"Draft contains unredacted raw PHI or secret material ({', '.join(phi_secret_hits)}).",
                auto_fixable=False,
                sample=", ".join(phi_secret_hits),
            )
        )

    # 6d. Local repository symbol/file/line verbatim verification when `repo_root` is provided
    if repo_root is not None:
        defects.extend(_verify_local_repo_citations(body, repo_root))

    # 6e. Program-specific mandatory submission requirements (e.g. Vercel OSS archive gate)
    defects.extend(
        check_program_submission_requirements(
            program,
            attachments=attachments,
            has_runtime_trace=has_runtime_trace,
        )
    )

    # 7. Omitted cited line ranges
    defects.extend(_check_omitted_line_ranges(body))

    # 8. Android SELinux NETLINK_GENERIC overclaim
    if re.search(r"\b(?:NETLINK_GENERIC|genl_ops|genl_family|GENL_ADMIN_PERM)\b", body, re.IGNORECASE):
        if re.search(r"\buntrusted_app\b", body, re.IGNORECASE) and not re.search(
            r"\b(?:SELinux|netlink_generic_socket)\b", body, re.IGNORECASE
        ):
            defects.append(
                QADefect(
                    code="QA_NETLINK_SELINUX_OVERCLAIM",
                    severity="HIGH",
                    message=(
                        "Report claims `untrusted_app` can directly access NETLINK_GENERIC without noting "
                        "Android SELinux `netlink_generic_socket` policy boundaries."
                    ),
                    auto_fixable=True,
                    sample="untrusted_app + NETLINK_GENERIC",
                )
            )

    # 9. Netlink `nla->nla_len` accounting for NLA_HDRLEN
    if re.search(r"nla->nla_len\)?\s*(?:<|&lt;)", body) and not re.search(
        r"\bNLA_HDRLEN\b|\bnla_len\s*\(", body
    ):
        defects.append(
            QADefect(
                code="QA_NLA_LEN_MISSING_HDRLEN",
                severity="HIGH",
                message="Analyzes `nla->nla_len` bounds without accounting for `NLA_HDRLEN` (4 bytes) / `nla_len(nla)`.",
                auto_fixable=False,
            )
        )

    # 10. Static zeroed BSS strncpy NUL-termination nitpick check
    if re.search(r"strncpy.*?(?:does not|fails to|without)\s+(?:guarantee\s+)?NUL", body, re.IGNORECASE):
        if re.search(r"\bMAX_[A-Z0-9_]+\s*\+\s*1\b", body) and re.search(r"\bstatic\b", body):
            defects.append(
                QADefect(
                    code="QA_STRNCPY_ZEROED_BSS_NITPICK",
                    severity="MEDIUM",
                    message=(
                        "Claims `strncpy` lacks NUL-termination into a static `[MAX + 1]` buffer — verify "
                        "whether buffer is zero-initialized/memset-cleared before keeping this claim."
                    ),
                    auto_fixable=False,
                )
            )

    # Generate auto-repaired version
    repaired_title, repaired_body, fix_changes = auto_repair_markdown(title, body)
    auto_fixed = bool(fix_changes)

    blocking = [d for d in defects if d.severity in ("CRITICAL", "HIGH")]
    unfixable_blocking = [d for d in blocking if not d.auto_fixable]
    if not blocking:
        qa_status = "PASS"
    elif auto_fixed and not unfixable_blocking:
        qa_status = "AUTO_FIXED_PENDING_PUSH"
    elif unfixable_blocking:
        qa_status = "NEEDS_SOURCE_EDIT"
    else:
        qa_status = "FAIL"

    return QAReportResult(
        report_id=report_id,
        url=url,
        program=program,
        title=title,
        state=state,
        qa_status=qa_status,
        defects=defects,
        auto_fix_applied=auto_fixed,
        auto_fix_changes=fix_changes,
        original_title=title,
        repaired_title=repaired_title,
        original_body=body,
        repaired_body=repaired_body,
    )


def verify_body_against_upstream_source(
    body: str,
    github_url: str,
    raw_url: str,
    upstream_text: str,
    http_status: int = 200,
) -> Tuple[SourceCheckResult, List[QADefect]]:
    """Verify quoted numbered code lines and `#define` constants/family names against real upstream source."""
    defects: List[QADefect] = []
    if http_status != 200:
        res = SourceCheckResult(
            github_url=github_url,
            raw_url=raw_url,
            http_status=http_status,
            error=f"Upstream raw file returned HTTP {http_status}",
        )
        defects.append(
            QADefect(
                code="QA_UPSTREAM_FILE_NOT_FOUND",
                severity="CRITICAL",
                message=f"Cited GitHub source returned HTTP {http_status}: {raw_url}",
                auto_fixable=False,
                sample=raw_url,
            )
        )
        return res, defects

    src_lines = upstream_text.splitlines()
    norm_src = [_normalize_code_for_match(ln) for ln in src_lines]

    # Extract upstream #define numeric constants and GENL family name strings
    define_ints: Dict[str, int] = {}
    define_families: Dict[str, str] = {}
    for ln in src_lines:
        m_int = _DEFINE_INT_RE.match(ln)
        if m_int:
            try:
                define_ints[m_int.group(1)] = int(m_int.group(2), 0)
            except ValueError:
                pass
        m_fam = _DEFINE_STR_RE.match(ln)
        if m_fam:
            define_families[m_fam.group(1)] = m_fam.group(2)

    verified_lines = 0
    mismatched_lines: List[Dict[str, Any]] = []
    constant_mismatches: List[Dict[str, Any]] = []

    # Check numbered lines inside fenced blocks (after unescaping any HTML entities for comparison)
    for is_fence, seg in _split_fenced_segments(body):
        if not is_fence:
            continue
        clean_seg = _unescape_entities(seg, include_amp=True)
        for raw_ln in clean_seg.splitlines()[1:-1]:
            nm = _NUMBERED_CODE_LINE_RE.match(raw_ln)
            if not nm:
                continue
            ln_no = int(nm.group(1))
            quoted_norm = _normalize_code_for_match(nm.group(2))
            if not quoted_norm or quoted_norm in ("{", "}", "};", "...", "return;"):
                continue
            if ln_no < 1 or ln_no > len(src_lines):
                mismatched_lines.append(
                    {"line": ln_no, "quoted": quoted_norm, "actual": "<out-of-range>"}
                )
                continue
            # Allow +/- 2 line tolerance before marking mismatch
            window_lo = max(0, ln_no - 3)
            window_hi = min(len(norm_src), ln_no + 2)
            window = norm_src[window_lo:window_hi]
            if any(quoted_norm in cand or cand in quoted_norm for cand in window if cand):
                verified_lines += 1
            else:
                mismatched_lines.append(
                    {
                        "line": ln_no,
                        "quoted": quoted_norm,
                        "actual": norm_src[ln_no - 1],
                    }
                )

    if mismatched_lines:
        defects.append(
            QADefect(
                code="QA_LINE_NUMBER_MISMATCH",
                severity="CRITICAL",
                message=(
                    f"{len(mismatched_lines)} quoted numbered code line(s) do not match upstream "
                    f"{github_url} (first: L{mismatched_lines[0]['line']})."
                ),
                auto_fixable=False,
                sample=f"L{mismatched_lines[0]['line']}: {mismatched_lines[0]['quoted'][:80]}",
                line_hint=int(mismatched_lines[0]["line"]),
            )
        )

    # Check numeric macro value claims like `MAX_URL_LEN == 64` or `MAX_URL_LEN = 64`
    for macro, actual_val in define_ints.items():
        if macro not in body:
            continue
        claim_re = re.compile(rf"\b{re.escape(macro)}\b\s*(?:==|=|is)\s*(0x[0-9a-fA-F]+|\d+)\b")
        for m in claim_re.finditer(body):
            claimed_val = int(m.group(1), 0)
            if claimed_val != actual_val:
                constant_mismatches.append(
                    {"name": macro, "claimed": claimed_val, "actual": actual_val}
                )
                defects.append(
                    QADefect(
                        code="QA_CONSTANT_MISMATCH",
                        severity="CRITICAL",
                        message=(
                            f"Report claims `{macro}` is `{claimed_val}`, but upstream source defines "
                            f"`#define {macro} {actual_val}`."
                        ),
                        auto_fixable=False,
                        sample=f"{macro}: claimed {claimed_val} != actual {actual_val}",
                    )
                )

    # Check Generic Netlink family name claims against `#define ..._FAMILY_NAME "..."`
    if define_families:
        actual_names = set(define_families.values())
        for m in _GENL_FAMILY_CLAIM_RE.finditer(body):
            claimed_fam = m.group(1)
            if claimed_fam not in actual_names and claimed_fam not in define_families:
                constant_mismatches.append(
                    {"name": "GENL_FAMILY_NAME", "claimed": claimed_fam, "actual": sorted(actual_names)}
                )
                defects.append(
                    QADefect(
                        code="QA_CONSTANT_MISMATCH",
                        severity="CRITICAL",
                        message=(
                            f"Report cites Generic Netlink family `{claimed_fam}`, but upstream source defines "
                            f"{sorted(actual_names)}."
                        ),
                        auto_fixable=False,
                        sample=f"family `{claimed_fam}` != {sorted(actual_names)}",
                    )
                )

    res = SourceCheckResult(
        github_url=github_url,
        raw_url=raw_url,
        http_status=http_status,
        line_count=len(src_lines),
        verified_lines=verified_lines,
        mismatched_lines=mismatched_lines,
        constant_mismatches=constant_mismatches,
    )
    return res, defects


class DraftQATrackerDB:
    """SQLite WAL persistence for HackerOne Draft QA Phase results and edit verification."""

    def __init__(self, db_path: str | Path = DEFAULT_QA_DB) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        from engine.sqlite_utils import open_sqlite_wal

        conn = open_sqlite_wal(self.db_path, timeout=30.0, busy_timeout_ms=30000)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS qa_draft_results (
                    report_id INTEGER PRIMARY KEY,
                    url TEXT NOT NULL,
                    program TEXT NOT NULL DEFAULT '',
                    title TEXT NOT NULL DEFAULT '',
                    state TEXT NOT NULL DEFAULT 'Draft',
                    qa_status TEXT NOT NULL DEFAULT 'UNCHECKED',
                    blocking_defect_count INTEGER NOT NULL DEFAULT 0,
                    defects_json TEXT NOT NULL DEFAULT '[]',
                    auto_fix_applied INTEGER NOT NULL DEFAULT 0,
                    auto_fix_changes_json TEXT NOT NULL DEFAULT '[]',
                    edit_applied_live INTEGER NOT NULL DEFAULT 0,
                    checked_at_utc TEXT NOT NULL DEFAULT ''
                );
                """
            )

    def upsert_result(self, result: QAReportResult) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO qa_draft_results (
                    report_id, url, program, title, state, qa_status,
                    blocking_defect_count, defects_json, auto_fix_applied,
                    auto_fix_changes_json, edit_applied_live, checked_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(report_id) DO UPDATE SET
                    url=excluded.url,
                    program=excluded.program,
                    title=excluded.title,
                    state=excluded.state,
                    qa_status=excluded.qa_status,
                    blocking_defect_count=excluded.blocking_defect_count,
                    defects_json=excluded.defects_json,
                    auto_fix_applied=excluded.auto_fix_applied,
                    auto_fix_changes_json=excluded.auto_fix_changes_json,
                    edit_applied_live=excluded.edit_applied_live,
                    checked_at_utc=excluded.checked_at_utc
                """,
                (
                    result.report_id,
                    result.url,
                    result.program,
                    result.title,
                    result.state,
                    result.qa_status,
                    result.blocking_defect_count,
                    json.dumps([d.to_dict() for d in result.defects]),
                    int(result.auto_fix_applied),
                    json.dumps(result.auto_fix_changes),
                    int(result.edit_applied_live),
                    result.checked_at_utc,
                ),
            )

    def get_qa_status_map(self) -> Dict[int, str]:
        with self._connect() as conn:
            rows = conn.execute("SELECT report_id, qa_status FROM qa_draft_results").fetchall()
        return {int(r["report_id"]): str(r["qa_status"]) for r in rows}

    def list_results(self) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM qa_draft_results ORDER BY blocking_defect_count DESC, report_id ASC"
            ).fetchall()
        out: List[Dict[str, Any]] = []
        for r in rows:
            out.append(
                {
                    "report_id": int(r["report_id"]),
                    "url": str(r["url"]),
                    "program": str(r["program"]),
                    "title": str(r["title"]),
                    "state": str(r["state"]),
                    "qa_status": str(r["qa_status"]),
                    "blocking_defect_count": int(r["blocking_defect_count"]),
                    "defects": json.loads(str(r["defects_json"] or "[]")),
                    "auto_fix_applied": bool(r["auto_fix_applied"]),
                    "auto_fix_changes": json.loads(str(r["auto_fix_changes_json"] or "[]")),
                    "edit_applied_live": bool(r["edit_applied_live"]),
                    "checked_at_utc": str(r["checked_at_utc"]),
                }
            )
        return out


def render_qa_markdown(summary: QASuiteSummary) -> str:
    """Render a clickable Markdown QA Phase report with every HackerOne Draft URL."""
    lines: List[str] = [
        "# HackerOne Draft Quality Assurance (QA Phase) Audit",
        "",
        f"- **Audited (UTC):** `{summary.checked_at_utc}`",
        f"- **Total Drafts Audited:** `{summary.total_audited}`",
        f"- **QA PASS (Zero Blocking Defects):** `{summary.passed_count}`",
        f"- **Auto-Fixed (Ready to Push via Edit Information):** `{summary.auto_fixed_pending_push_count}`",
        f"- **Needs Source-Verified Edit:** `{summary.needs_source_edit_count}`",
        f"- **Failed:** `{summary.failed_count}`",
        f"- **Total Defects Detected:** `{summary.total_defects}`",
        "",
    ]

    if summary.defect_counts_by_code:
        lines.append("## Defect Breakdown")
        lines.append("")
        lines.append("| Defect Code | Count |")
        lines.append("|---|---:|")
        for code, cnt in sorted(summary.defect_counts_by_code.items(), key=lambda kv: (-kv[1], kv[0])):
            lines.append(f"| `{code}` | {cnt} |")
        lines.append("")

    flagged = [r for r in summary.results if r.qa_status != "PASS"]
    if flagged:
        lines.append("## Drafts Requiring QA Edit (Clickable HackerOne URLs)")
        lines.append("")
        lines.append("| Report | Program | QA Status | Blocking | Defect Codes | Auto-Fix Ready |")
        lines.append("|---|---|---|---:|---|---|")
        for r in flagged:
            codes = ", ".join(sorted({d.code for d in r.defects})) or "none"
            lines.append(
                f"| [#{r.report_id}]({r.url}) | `{r.program}` | `{r.qa_status}` | "
                f"{r.blocking_defect_count} | `{codes}` | `{'yes' if r.auto_fix_applied else 'no'}` |"
            )
        lines.append("")

    passed = [r for r in summary.results if r.qa_status == "PASS"]
    if passed:
        lines.append("## QA PASS Drafts (Verified Clean)")
        lines.append("")
        lines.append("| Report | Program | Title |")
        lines.append("|---|---|---|")
        for r in passed:
            lines.append(f"| [#{r.report_id}]({r.url}) | `{r.program}` | {r.title} |")
        lines.append("")

    return "\n".join(lines)


def assert_qa_passed(
    title: str,
    body: str,
    *,
    report_id: int = 0,
    program: str = "",
    repo_root: Optional[Union[str, Path]] = None,
) -> QAReportResult:
    """
    Pre-staging hard QA gate: returns QAReportResult and raises ValueError if any
    CRITICAL or HIGH defect remains unfixed.
    """
    res = audit_draft_text(
        report_id=report_id,
        title=title,
        body=body,
        program=program,
        repo_root=repo_root,
    )
    if res.blocking_defect_count > 0:
        codes = ", ".join(sorted({d.code for d in res.defects if d.severity in ("CRITICAL", "HIGH")}))
        raise ValueError(
            f"QA Phase gate rejected draft #{report_id} ({res.qa_status}): "
            f"{res.blocking_defect_count} blocking defect(s) [{codes}]"
        )
    return res


class DraftQAChecker:
    """
    High-throughput, semaphore-bounded QA Phase engine for HackerOne drafts.

    Supports:
      - Offline deterministic markdown/entity/structure/SELinux QA + lossless auto-repair.
      - Concurrent `raw.githubusercontent.com` source-truth verification (HTTP 200,
        quoted line matching, `#define` numeric constant & GENL family name verification).
      - Generating a clickable QA dashboard (`qa_draft_audit.md`) and a machine-readable
        `qa_edit_queue.json` containing the exact repaired text for every flagged draft.
    """

    def __init__(
        self,
        db: Optional[DraftQATrackerDB] = None,
        *,
        base_url: str = DEFAULT_HACKERONE_BASE_URL,
        max_concurrency: int = 6,
        timeout_s: float = 12.0,
        raw_fetcher: Optional[Callable[[str], Tuple[int, str]]] = None,
    ) -> None:
        self.db = db or DraftQATrackerDB()
        self.base_url = base_url.rstrip("/")
        self.max_concurrency = max(1, min(16, int(max_concurrency)))
        self.timeout_s = float(timeout_s)
        self._raw_fetcher = raw_fetcher

    def _fetch_raw_sync(self, raw_url: str) -> Tuple[int, str]:
        req = urllib_request.Request(
            raw_url,
            headers={"User-Agent": "RFCHunt-DraftQAChecker/1.0 (read-only)"},
            method="GET",
        )
        try:
            with urllib_request.urlopen(req, timeout=self.timeout_s) as resp:
                return int(getattr(resp, "status", 200)), resp.read().decode("utf-8", errors="replace")
        except urllib_error.HTTPError as exc:
            return int(exc.code), ""
        except Exception:
            return 0, ""

    async def _fetch_raw(
        self,
        raw_url: str,
        sem: asyncio.Semaphore,
        cache: Dict[str, Tuple[int, str]],
        client: Any = None,
    ) -> Tuple[int, str]:
        if raw_url in cache:
            return cache[raw_url]
        async with sem:
            if raw_url in cache:
                return cache[raw_url]
            if self._raw_fetcher is not None:
                res = await asyncio.to_thread(self._raw_fetcher, raw_url)
            elif client is not None:
                try:
                    resp = await client.get(raw_url, follow_redirects=True)
                    res = (int(resp.status_code), resp.text if resp.status_code == 200 else "")
                except Exception:
                    res = (0, "")
            else:
                res = await asyncio.to_thread(self._fetch_raw_sync, raw_url)
            cache[raw_url] = res
            return res

    async def audit_snapshots_async(
        self,
        snapshots: Iterable[Dict[str, Any]],
        *,
        verify_sources: bool = True,
        out_md: Optional[str | Path] = DEFAULT_QA_AUDIT_MD,
        out_edit_queue: Optional[str | Path] = DEFAULT_QA_EDIT_QUEUE_JSON,
    ) -> QASuiteSummary:
        snap_list = [s for s in snapshots if isinstance(s, dict)]
        results: List[QAReportResult] = []
        for snap in snap_list:
            rid = int(snap.get("id") or snap.get("report_id") or 0)
            if rid <= 0:
                continue
            title = str(snap.get("title") or "")
            body = str(snap.get("vulnerability_information") or snap.get("body") or "")
            team = snap.get("team") if isinstance(snap.get("team"), dict) else {}
            program = str(snap.get("team_handle") or team.get("handle") or snap.get("program") or "")
            state = str(snap.get("state") or "Draft")
            results.append(
                audit_draft_text(
                    report_id=rid,
                    title=title,
                    body=body,
                    program=program,
                    state=state,
                    base_url=self.base_url,
                )
            )

        if verify_sources and results:
            sem = asyncio.Semaphore(self.max_concurrency)
            raw_cache: Dict[str, Tuple[int, str]] = {}

            async def _verify_one(res: QAReportResult, client: Any = None) -> None:
                urls = _extract_github_blob_urls(res.repaired_body)
                for gh_url, raw_url in urls:
                    status, text = await self._fetch_raw(raw_url, sem, raw_cache, client=client)
                    src_res, src_defects = verify_body_against_upstream_source(
                        res.original_body, gh_url, raw_url, text, http_status=status
                    )
                    res.source_checks.append(src_res)
                    if src_defects:
                        res.defects.extend(src_defects)
                # Re-evaluate qa_status after online source verification
                blocking = [d for d in res.defects if d.severity in ("CRITICAL", "HIGH")]
                unfixable = [d for d in blocking if not d.auto_fixable]
                if not blocking:
                    res.qa_status = "PASS"
                elif res.auto_fix_applied and not unfixable:
                    res.qa_status = "AUTO_FIXED_PENDING_PUSH"
                elif unfixable:
                    res.qa_status = "NEEDS_SOURCE_EDIT"
                else:
                    res.qa_status = "FAIL"

            if httpx is not None and self._raw_fetcher is None:
                async with httpx.AsyncClient(
                    timeout=self.timeout_s,
                    headers={"User-Agent": "RFCHunt-DraftQAChecker/1.0 (read-only)"},
                ) as client:
                    await asyncio.gather(*(_verify_one(r, client=client) for r in results))
            else:
                await asyncio.gather(*(_verify_one(r, client=None) for r in results))

        defect_counts: Dict[str, int] = {}
        total_defects = 0
        for r in results:
            self.db.upsert_result(r)
            for d in r.defects:
                total_defects += 1
                defect_counts[d.code] = defect_counts.get(d.code, 0) + 1

        summary = QASuiteSummary(
            checked_at_utc=_utc_now_iso(),
            total_audited=len(results),
            passed_count=sum(1 for r in results if r.qa_status == "PASS"),
            auto_fixed_pending_push_count=sum(1 for r in results if r.qa_status == "AUTO_FIXED_PENDING_PUSH"),
            needs_source_edit_count=sum(1 for r in results if r.qa_status == "NEEDS_SOURCE_EDIT"),
            failed_count=sum(1 for r in results if r.qa_status == "FAIL"),
            total_defects=total_defects,
            defect_counts_by_code=defect_counts,
            results=results,
            audit_markdown_path=str(out_md) if out_md else "",
            edit_queue_json_path=str(out_edit_queue) if out_edit_queue else "",
        )

        if out_md:
            from engine.sqlite_utils import atomic_write_text

            md_path = Path(out_md)
            md_path.parent.mkdir(parents=True, exist_ok=True)
            atomic_write_text(md_path, render_qa_markdown(summary), encoding="utf-8")

        if out_edit_queue:
            q_path = Path(out_edit_queue)
            q_path.parent.mkdir(parents=True, exist_ok=True)
            queue_items = [
                {
                    "report_id": r.report_id,
                    "url": r.url,
                    "program": r.program,
                    "qa_status": r.qa_status,
                    "auto_fix_applied": r.auto_fix_applied,
                    "auto_fix_changes": r.auto_fix_changes,
                    "defects": [d.to_dict() for d in r.defects],
                    "repaired_title": r.repaired_title,
                    "repaired_body": r.repaired_body,
                }
                for r in results
                if r.qa_status != "PASS"
            ]
            from engine.sqlite_utils import atomic_write_json

            atomic_write_json(q_path, queue_items, indent=2, ensure_ascii=False)

        return summary

    def audit_snapshots(
        self,
        snapshots: Iterable[Dict[str, Any]],
        *,
        verify_sources: bool = True,
        out_md: Optional[str | Path] = DEFAULT_QA_AUDIT_MD,
        out_edit_queue: Optional[str | Path] = DEFAULT_QA_EDIT_QUEUE_JSON,
    ) -> QASuiteSummary:
        return asyncio.run(
            self.audit_snapshots_async(
                snapshots,
                verify_sources=verify_sources,
                out_md=out_md,
                out_edit_queue=out_edit_queue,
            )
        )


def ollama_triage_and_qa(
    *,
    finding: Optional[Dict[str, Any]] = None,
    title: str = "",
    body: str = "",
    code_snippet: str = "",
    endpoint: Optional[str] = None,
    probe_timeout_sec: float = 0.4,
    ollama_qa_fn: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Delegates to `engine.hackerone_draft_intel.ollama_triage_and_qa` for unified local QA."""
    from engine.hackerone_draft_intel import ollama_triage_and_qa as _impl

    return _impl(
        finding=finding,
        title=title,
        body=body,
        code_snippet=code_snippet,
        endpoint=endpoint,
        probe_timeout_sec=probe_timeout_sec,
        ollama_qa_fn=ollama_qa_fn,
    )


_SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
_RUBRIC_PENALTY = {"CRITICAL": 0.35, "HIGH": 0.20, "MEDIUM": 0.10, "LOW": 0.05}

_QA_DEFECT_LESSONS: dict[str, str] = {
    "QA_HTML_ENTITY_IN_CODE": (
        "Run auto_repair_markdown or unescape HTML entities inside fenced blocks and inline code spans before staging."
    ),
    "QA_HTML_ENTITY_IN_PROSE": (
        "Decode stray HTML entities in Markdown prose outside code spans."
    ),
    "QA_FUNNY_OR_CONTROL_CHARS": (
        "Strip ASCII control characters, U+FFFD replacement glyphs, and cp1252 mojibake with UTF-8 encoding discipline."
    ),
    "QA_UNBALANCED_CODE_FENCE": (
        "Ensure every opening triple-backtick code fence has a matching closing fence."
    ),
    "QA_TITLE_LENGTH_OR_TRUNCATION": (
        "Keep report titles non-empty, untruncated, and within the 150-character limit."
    ),
    "QA_MISSING_REQUIRED_SECTIONS": (
        "Include all required headings: Summary, Verification/Steps to Reproduce, Impact, and Remediation."
    ),
    "QA_MISSING_CLICKABLE_GITHUB_URL": (
        "Include a pinned clickable https://github.com/<owner>/<repo>/blob/<sha>/<file> URL when citing repository paths."
    ),
    "QA_AI_SLOP_FILLER": (
        "Remove speculative filler phrases and report only concrete verified facts and deterministic evidence."
    ),
    "QA_RAW_PHI_OR_SECRET_EXPOSED": (
        "Redact all private keys, bearer tokens, API secrets, and raw PHI before saving or exporting reports."
    ),
    "QA_LOCAL_SYMBOL_OR_LINE_NOT_FOUND": (
        "Verify every cited relative file path, numbered code line, and symbol verbatim against the local repository."
    ),
    "QA_OMITTED_CITED_LINE_RANGE": (
        "Include all advertised line ranges inside code blocks or mark selected excerpts explicitly."
    ),
    "QA_MISSING_REQUIRED_ARCHIVE": (
        "Attach a valid local verification archive (.zip or .tar.gz) when targeting programs requiring archive uploads."
    ),
    "QA_MISSING_RUNTIME_TRACE": (
        "Attach end-to-end runtime CLI/SDK trace output when targeting programs requiring runtime execution traces."
    ),
    "QA_NETLINK_SELINUX_OVERCLAIM": (
        "Qualify Android NETLINK_GENERIC reachability claims with SELinux netlink_generic_socket policy boundaries."
    ),
    "QA_NLA_LEN_MISSING_HDRLEN": (
        "Account for NLA_HDRLEN (4 bytes) / nla_len(nla) when analyzing Netlink attribute bounds."
    ),
    "QA_STRNCPY_ZEROED_BSS_NITPICK": (
        "Verify whether static [MAX+1] buffers are zero-initialized before flagging strncpy NUL-termination."
    ),
}


def _synthesize_body_from_finding(item: Mapping[str, Any]) -> str:
    """Build deterministic Markdown only from non-empty finding fields without masking missing sections."""
    sections: list[str] = []
    summary = str(item.get("summary") or item.get("description") or "").strip()
    if summary:
        sections.append(f"## Summary\n\n{summary}")
    evidence = str(item.get("evidence") or item.get("reproducer") or item.get("proof_evidence") or "").strip()
    file_path = str(item.get("file_path") or item.get("file") or "").strip()
    line_no = item.get("line_start") or item.get("line_number") or item.get("line")
    if evidence or file_path:
        loc = f"- **Asset / File**: `{file_path}:{line_no}`\n" if file_path and line_no else (
            f"- **Asset / File**: `{file_path}`\n" if file_path else ""
        )
        ev_block = f"```\n{evidence}\n```" if evidence else ""
        sections.append(f"## Verification\n\n{loc}{ev_block}".strip())
    impact = str(item.get("impact") or "").strip()
    if impact:
        sections.append(f"## Impact\n\n{impact}")
    remediation = str(item.get("remediation") or "").strip()
    if remediation:
        sections.append(f"## Remediation\n\n{remediation}")
    return "\n\n".join(sections)


class QAFlywheelAutorater:
    """
    Eval Quality Flywheel & Autorater Calibration for `draft_qa_checker.py`.

    Evaluates batches of `general` audit findings or `hackerone` report drafts via
    `audit_draft_text`, clusters recurring defects (`loss_clusters`), computes strict
    calibration metrics without relaxing blocking QA gates, and emits deterministic
    `{cue, lesson, evidence}` improvement cues for Harness² `Library` ingestion.
    """

    @classmethod
    def evaluate_report_batch(
        cls,
        items: Sequence[Mapping[str, Any]],
        *,
        scan_profile: str = SCAN_PROFILE_HACKERONE,
        repo_root: str | Path | None = None,
    ) -> dict[str, Any]:
        eff_profile = resolve_scan_profile(scan_profile)
        results: list[QAReportResult] = []
        rubric_scores: list[float] = []
        status_counts: dict[str, int] = {
            "PASS": 0,
            "AUTO_FIXED_PENDING_PUSH": 0,
            "NEEDS_SOURCE_EDIT": 0,
            "FAIL": 0,
        }

        cluster_buckets: dict[tuple[str, str], dict[str, Any]] = {}

        for idx, raw_item in enumerate(items, start=1):
            if not isinstance(raw_item, Mapping):
                raise TypeError(f"QAFlywheelAutorater item at index {idx - 1} must be a mapping")
            raw_id = raw_item.get("report_id")
            if raw_id is None or str(raw_id).strip() == "":
                raw_id = raw_item.get("id")
            display_id = str(raw_id).strip() if raw_id is not None and str(raw_id).strip() else str(idx)
            try:
                rid = (
                    int(raw_id)
                    if raw_id is not None and not isinstance(raw_id, bool)
                    else idx
                )
            except (TypeError, ValueError):
                rid = idx
            title = str(raw_item.get("title") or "")
            if "body" in raw_item:
                body = str(raw_item.get("body") or "")
            elif "vulnerability_information" in raw_item:
                body = str(raw_item.get("vulnerability_information") or "")
            else:
                body = _synthesize_body_from_finding(raw_item)

            program = (
                ""
                if eff_profile == SCAN_PROFILE_GENERAL
                else str(raw_item.get("program") or raw_item.get("program_handle") or raw_item.get("team_handle") or "")
            )
            state = str(raw_item.get("state") or ("GeneralAudit" if eff_profile == SCAN_PROFILE_GENERAL else "Draft"))
            item_repo_root = raw_item.get("repo_root") if raw_item.get("repo_root") is not None else repo_root

            res = audit_draft_text(
                report_id=rid,
                title=title,
                body=body,
                program=program,
                state=state,
                repo_root=item_repo_root,
                attachments=raw_item.get("attachments"),
                has_runtime_trace=raw_item.get("has_runtime_trace"),
            )
            results.append(res)
            status_counts[res.qa_status] = status_counts.get(res.qa_status, 0) + 1

            penalty = sum(_RUBRIC_PENALTY.get(str(d.severity).upper(), 0.05) for d in res.defects)
            score = round(max(0.0, 1.0 - penalty), 4)
            rubric_scores.append(score)

            for defect in res.defects:
                d_code = str(defect.code or "QA_UNKNOWN")
                d_sev = str(defect.severity or "HIGH").upper()
                key = (d_code, d_sev)
                bucket = cluster_buckets.setdefault(
                    key,
                    {
                        "code": d_code,
                        "severity": d_sev,
                        "count": 0,
                        "affected_reports": set(),
                        "auto_fixable": True,
                        "sample_messages": [],
                        "sample_snippets": [],
                    },
                )
                bucket["count"] += 1
                bucket["affected_reports"].add(display_id)
                bucket["auto_fixable"] = bool(bucket["auto_fixable"] and defect.auto_fixable)
                msg = str(defect.message or "").strip()
                if msg and msg not in bucket["sample_messages"] and len(bucket["sample_messages"]) < 3:
                    bucket["sample_messages"].append(msg[:200])
                samp = str(defect.sample or "").strip()
                if samp and samp not in bucket["sample_snippets"] and len(bucket["sample_snippets"]) < 3:
                    bucket["sample_snippets"].append(samp[:120])

        total = len(results)
        pass_rate = round(sum(1 for r in results if r.qa_status == "PASS") / float(total), 4) if total else 0.0
        auto_fixed_rate = round(sum(1 for r in results if r.auto_fix_applied) / float(total), 4) if total else 0.0
        blocking_defect_rate = (
            round(sum(1 for r in results if r.blocking_defect_count > 0) / float(total), 4) if total else 0.0
        )
        mean_rubric_score = round(sum(rubric_scores) / float(total), 4) if total else 0.0

        sorted_buckets = sorted(
            cluster_buckets.values(),
            key=lambda b: (-int(b["count"]), _SEVERITY_RANK.get(b["severity"], 9), str(b["code"])),
        )
        loss_clusters: list[dict[str, Any]] = []
        improvement_cues: list[dict[str, str]] = []

        for bucket in sorted_buckets:
            affected = sorted(bucket["affected_reports"])
            code = str(bucket["code"])
            sev = str(bucket["severity"])
            cnt = int(bucket["count"])
            loss_clusters.append(
                {
                    "code": code,
                    "severity": sev,
                    "count": cnt,
                    "affected_reports": affected,
                    "auto_fixable": bool(bucket["auto_fixable"]),
                    "sample_messages": list(bucket["sample_messages"]),
                    "sample_snippets": list(bucket["sample_snippets"]),
                }
            )
            lesson = _QA_DEFECT_LESSONS.get(
                code,
                f"Resolve recurring `{code}` ({sev}) quality defects before staging reports.",
            )
            cue_entry = {
                "cue": f"When validating `{eff_profile}` security reports for `{code}` ({sev})",
                "lesson": lesson,
                "evidence": (
                    f"Observed {cnt} `{code}` ({sev}) defect(s) across "
                    f"{len(affected)}/{total} report(s) under `{eff_profile}` profile."
                ),
            }
            improvement_cues.append(cue_entry)

        if improvement_cues:
            LeakFirewall.assert_tree_clean(
                {
                    f"cue_{i}/{k}": v
                    for i, cue_obj in enumerate(improvement_cues)
                    for k, v in cue_obj.items()
                }
            )

        return {
            "scan_profile": eff_profile,
            "total_evaluated": total,
            "pass_rate": pass_rate,
            "auto_fixed_rate": auto_fixed_rate,
            "blocking_defect_rate": blocking_defect_rate,
            "mean_rubric_score": mean_rubric_score,
            "status_counts": status_counts,
            "loss_clusters": loss_clusters,
            "improvement_cues": improvement_cues,
            "results": [r.to_dict() for r in results],
        }
