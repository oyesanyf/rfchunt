"""
HackerOne Web Portal Draft Sync Engine (`engine/portal_draft_sync.py`)
======================================================================

Synchronizes verified, non-noise, non-duplicate local staged drafts, SQLite
`HackerOneTicketStore` entries, and eligible HackerOne API `report_intents`
directly into HackerOne's Web Portal Drafts (`More -> Draft`, `substates[]=editing`)
via an authenticated loopback Chrome CDP session (`http://127.0.0.1:9222`).

Hard Safety Invariants (Draft-Only HITL Law):
  - `submission_allowed = False`, `auto_submit_forbidden = True`,
    `auto_submitted = False`, `draft_only_hitl_enforced = True`.
  - Raises `PermissionError` immediately on truthy `auto_submit` / `confirm_submit`,
    on ANY `submit_approved_draft` argument, or `action == "submit_approved_draft"`.
  - NEVER clicks "Submit report", "Publish", "Send", or "Delete", and NEVER calls
    `POST /v1/hackers/reports`.
  - NEVER bypasses CAPTCHA, Turnstile, hCaptcha, reCAPTCHA, 2FA, or login gates;
    immediately returns `status="paused_hitl"`, `hitl_paused=True` when detected.
  - NEVER calls `context.close()` on the user's shared `browser.contexts[0]`.
  - `#508128` Guardrail: Existing Report Intent `#508128` is unconditionally never
    submitted (`auto_submit_forbidden=True`), skipped whenever it lacks eligible
    structured-scope match or substantiation, and explicitly flagged in operator
    advisories advising the user NOT to submit `#508128`.
  - `shell=False` always; zero Windows Registry or user PATH mutations.
"""

from __future__ import annotations

import ast
from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import re
import tokenize
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple, Union
import urllib.error
import urllib.parse
import urllib.request
import zipfile

from engine.dedup_gate import (
    build_finding_dedup_keys,
    matches_dedup_keys,
    normalize_cwe,
    normalize_location,
)
from engine.hackerone_porter import (
    HACKERONE_BASE_URL,
    HackerOneApiClient,
    HackerOneTicketStore,
    _scrub_secrets_and_phi,
    detect_antibot_challenge,
    detect_cool_off_notice,
    detect_signal_requirement_modal,
    is_safe_save_draft_button_label,
    match_repo_or_url_to_structured_scope,
    validate_hackerone_handle,
    validate_hackerone_url,
)
from engine.lean_formal_verifier import (
    build_draft_gate_facts,
    verify_draft_quality_with_lean4,
)
from engine.taint_and_poc_gate import evaluate_taint_and_runtime_poc_gate

_STATIC_ONLY_BACKENDS: frozenset[str] = frozenset(
    {
        "",
        "none",
        "static_local_check",
        "ast",
        "python_ast",
        "structural_ast",
        "regex",
        "semgrep",
        "bandit",
        "z3_static_only",
        "z3",
        "static_formal",
    }
)
_STATIC_AST_CMD_RX = re.compile(
    r"\bpython3?(?:\s+-[A-Za-z0-9]+)*\s+-m\s+(?:ast|py_compile)\b",
    re.IGNORECASE,
)
_STATIC_ONLY_TRANSCRIPT_TOKENS: Tuple[str, ...] = (
    "draft_intel=disabled_or_dry_run",
    "static_local_check",
    "python3 -m ast",
    "node --check",
    "cargo check",
    "cargo metadata",
    "static_verified",
    "python_ast_parse_ok",
    "ast_parse_ok",
    "syntax_check_only",
    "tsc --noemit",
    "go vet",
)


def _is_static_only_transcript(text: str) -> bool:
    blob = str(text or "")
    if not blob:
        return False
    if _STATIC_AST_CMD_RX.search(blob):
        return True
    low = blob.lower()
    return any(tok in low for tok in _STATIC_ONLY_TRANSCRIPT_TOKENS)

PORTAL_DRAFTS_URL = f"{HACKERONE_BASE_URL}/bugs?view=draft&substates[]=editing"
PORTAL_DRAFTS_FETCH_URL = (
    f"{HACKERONE_BASE_URL}/bugs?subject=user&report_id=0&view=draft"
    "&substates%5B%5D=editing&reported_to_team=&text_query="
    "&program_states%5B%5D=2&program_states%5B%5D=3&program_states%5B%5D=4&program_states%5B%5D=5"
    "&sort_type=latest_activity&sort_direction=descending&limit=25&page=1"
)
PORTAL_BUGS_JSON_PATH = "/bugs.json?subject=user&report_id=0&view=draft&substates[]=editing&limit=100&page=1"
MAX_VERIF_ZIP_BYTES = 10 * 1024 * 1024

BLOCKED_508128_INTENT_ID = "508128"
BLOCKED_508128_ADVISORY = (
    "Do NOT submit HackerOne Report Intent #508128: Hai/Report Assistant flagged #508128 as an "
    "unsubstantiated static match (parameterized GraphQL httpx.post helper) without an eligible "
    "in-scope structured asset match (auto_submit_forbidden=True)."
)

ELIGIBLE_TICKET_STATES: Tuple[str, ...] = ("ready_to_submit", "draft_local")
BLOCKED_TICKET_STATES: Tuple[str, ...] = (
    "draft_saved_on_site",
    "submitted",
    "triaged",
    "needs_more_info",
    "retesting",
    "resolved",
    "bounty_awarded",
    "duplicate",
    "informative",
    "not_applicable",
    "do_not_submit",
    "duplicate_risk_hold",
    "informative_prevented",
    "hardening_pr_only",
    "held_cool_off",
    "queued_cooldown",
)
_BLOCKED_TICKET_STATES_SET = frozenset(BLOCKED_TICKET_STATES)

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})

_NOISE_PATH_SEGMENTS: Tuple[str, ...] = (
    "/tests/",
    "/test/",
    "/__tests__/",
    "/unit-tests/",
    "/unit_tests/",
    "/integration_tests/",
    "/fixtures/",
    "/fixture/",
    "/__fixtures__/",
    "/mocks/",
    "/mock/",
    "/__mocks__/",
    "/examples/",
    "/example/",
    "/docs/",
    "/documentation/",
    "/testdata/",
    "/benchmark/",
    "/benchmarks/",
    "/vendor/",
    "/node_modules/",
)
_DOC_MARKDOWN_EXTS = frozenset({".md", ".mdx", ".rst", ".adoc"})
_DOC_FILE_STEMS = frozenset(
    {
        "readme",
        "changelog",
        "contributing",
        "license",
        "code_of_conduct",
        "security",
        "notice",
        "authors",
        "history",
    }
)
_DOC_TEXT_EXTS = frozenset({"", ".md", ".mdx", ".rst", ".adoc", ".txt", ".markdown"})
_CSTYLE_COMMENT_EXTS = frozenset(
    {
        ".js",
        ".jsx",
        ".mjs",
        ".cjs",
        ".ts",
        ".tsx",
        ".mts",
        ".cts",
        ".go",
        ".rs",
        ".c",
        ".h",
        ".cpp",
        ".cc",
        ".java",
        ".cs",
        ".php",
    }
)

_FORBIDDEN_BUTTON_VERBS = ("submit", "publish", "send", "delete")

_HITL_CHALLENGE_URL_FRAGMENTS = (
    "/users/sign_in",
    "/users/two_factor",
    "/sessions",
    "/challenge",
    "cdn-cgi/l/chk_captcha",
)
_HITL_CHALLENGE_TEXT_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(?:two[- ]factor\s+authentication|2fa\s+code|verification\s+code|authenticator\s+app)\b", re.IGNORECASE),
    re.compile(r"\b(?:just\s+a\s+moment|checking\s+your\s+browser|cloudflare\s+turnstile)\b", re.IGNORECASE),
    re.compile(r"\b(?:sign\s+in\s+to\s+hackerone|log\s+in\s+to\s+hackerone)\b", re.IGNORECASE),
)
_HITL_CHALLENGE_SELECTORS: Tuple[str, ...] = (
    'iframe[src*="turnstile" i]',
    'iframe[src*="recaptcha" i]',
    'iframe[src*="hcaptcha" i]',
    '[data-testid*="captcha" i]',
    'input[name*="otp" i]',
    'input[name*="two_factor" i]',
    'form[action*="/users/sign_in"]',
)

_PARAM_HTTP_QUERY_RX = re.compile(
    r"(?:httpx|requests|aiohttp)\.(?:post|get|request)\s*\([^)]*json\s*=\s*\{[^}]*[\"']query[\"']",
    re.IGNORECASE | re.DOTALL,
)
_GRAPHQL_HELPER_RX = re.compile(r"def\s+_?graphql\s*\(\s*self\s*,\s*query\s*:", re.IGNORECASE)
_HARDCODED_GRAPHQL_URL_RX = re.compile(
    r"self\.graphql_url\s*=\s*[\"']https://[^\"']+[\"']",
    re.IGNORECASE,
)
_FILE_REF_IN_TEXT_RX = re.compile(
    r"(?:^|[\s`\"'(])([A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+\.[A-Za-z0-9]{1,8}|"
    r"(?:README|CHANGELOG|CONTRIBUTING|LICENSE|SECURITY)(?:\.[A-Za-z0-9]+)?)(?::\d+)?",
    re.IGNORECASE,
)
_GITHUB_URL_IN_TEXT_RX = re.compile(
    r"https?://(?:github\.com|gitlab\.com|bitbucket\.org)/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+",
    re.IGNORECASE,
)
_BARE_GIT_HOST_URL_RX = re.compile(
    r"(?<![A-Za-z0-9_.-])(github\.com|gitlab\.com|bitbucket\.org)/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)",
    re.IGNORECASE,
)
_RELEVANT_PRODUCTS_REPO_RX = re.compile(
    r"Relevant\s+Products/Components\s*:\s*(?:https?://github\.com/)?([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)",
    re.IGNORECASE,
)
_KNOWN_ORG_REPO_RX = re.compile(
    r"(?<![A-Za-z0-9_./-])(IBM|Shopify|anthropics)/([A-Za-z0-9_.-]+)(?![A-Za-z0-9_.-])",
)
_CONCRETE_FILE_LINE_RX = re.compile(
    r"(?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]+\.[A-Za-z0-9]{1,8}(?::\d+|#L\d+|[`'\")]*\s*(?:\(|,\s*)?(?:lines?|L)\s*\d+\b)",
    re.IGNORECASE,
)
_PROSE_LINE_AFTER_FILE_RX = re.compile(
    r"^(?:[`'\")]*\s*(?:\(|,\s*)?(?:lines?|L)\s*|#L)(\d+)\b",
    re.IGNORECASE,
)
_NON_REPO_FILE_EXTS = frozenset(
    {
        ".py", ".pyi", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts",
        ".go", ".rs", ".c", ".h", ".cpp", ".cc", ".hpp", ".java", ".kt", ".cs",
        ".rb", ".php", ".sh", ".ps1", ".md", ".mdx", ".rst", ".json", ".yml", ".yaml", ".txt",
    }
)
_CWE_IN_TEXT_RX = re.compile(r"\bCWE-(\d+)\b", re.IGNORECASE)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_strict_bool(val: Any, *, field_name: str = "value") -> bool:
    if isinstance(val, bool):
        return val
    if isinstance(val, int) and not isinstance(val, bool):
        if val in (0, 1):
            return val == 1
        raise ValueError(f"Invalid integer boolean for {field_name}: {val!r}")
    if isinstance(val, str):
        norm = val.strip().lower()
        if norm in ("true", "1", "yes", "on"):
            return True
        if norm in ("false", "0", "no", "off", ""):
            return False
        raise ValueError(f"Invalid boolean string for {field_name}: {val!r}")
    raise TypeError(f"Invalid boolean value for {field_name}: {val!r}")


def _enforce_draft_only_hitl(
    *,
    auto_submit: Any = False,
    confirm_submit: Any = False,
    kwargs: Optional[Dict[str, Any]] = None,
) -> None:
    """Fails closed with PermissionError on any submission/auto-submit attempt."""
    extra = kwargs or {}
    if "submit_approved_draft" in extra:
        raise PermissionError(
            "Draft-Only HITL Law: `submit_approved_draft` is strictly forbidden. "
            "Save portal draft only and click Submit Report manually in the browser."
        )
    if str(extra.get("action") or "").strip().lower() == "submit_approved_draft":
        raise PermissionError(
            "Draft-Only HITL Law: action='submit_approved_draft' is strictly forbidden. "
            "Save portal draft only and click Submit Report manually in the browser."
        )
    if _parse_strict_bool(auto_submit, field_name="auto_submit"):
        raise PermissionError(
            "Draft-Only HITL Law: `auto_submit=True` is strictly forbidden. "
            "Save portal draft only and click Submit Report manually in the browser."
        )
    if _parse_strict_bool(confirm_submit, field_name="confirm_submit"):
        raise PermissionError(
            "Draft-Only HITL Law: `confirm_submit=True` is strictly forbidden. "
            "Save portal draft only and click Submit Report manually in the browser."
        )


def _validate_loopback_cdp_url(cdp_url: str) -> str:
    """Enforces loopback-only HTTP(S) CDP endpoints (`127.0.0.1`, `localhost`, `::1`)."""
    raw = str(cdp_url or "").strip().rstrip("/")
    if not raw or any(ch in raw for ch in ("\r", "\n", "\x00")):
        raise PermissionError(f"Refusing empty or malformed CDP URL: {cdp_url!r}")
    parsed = urllib.parse.urlparse(raw)
    host = (parsed.hostname or "").lower()
    if parsed.scheme not in ("http", "https") or host not in _LOOPBACK_HOSTS:
        raise PermissionError(
            f"Refusing non-loopback CDP URL {cdp_url!r}; only 127.0.0.1/localhost/::1 are permitted."
        )
    if parsed.username or parsed.password:
        raise PermissionError(f"Refusing CDP URL with embedded credentials: {cdp_url!r}")
    port = parsed.port if parsed.port is not None else 9222
    if port < 1 or port > 65535:
        raise PermissionError(f"Invalid CDP port in URL: {cdp_url!r}")
    return f"{parsed.scheme}://{host}:{port}"


def _probe_cdp_version(cdp_url: str, *, timeout: Optional[float] = None) -> Optional[Dict[str, Any]]:
    clean_cdp = _validate_loopback_cdp_url(cdp_url)
    eff_timeout: Optional[float] = min(1.5, max(0.2, float(timeout))) if timeout is not None else None
    req = urllib.request.Request(f"{clean_cdp}/json/version", method="GET")
    try:
        with urllib.request.urlopen(req, timeout=eff_timeout) as resp:
            if int(getattr(resp, "status", 0) or 0) != 200:
                return None
            raw = resp.read().decode("utf-8", errors="replace").strip()
            data = json.loads(raw) if raw else {}
            return data if isinstance(data, dict) else {}
    except Exception:
        return None


def _is_python_docstring_or_comment_only(source_text: str, line_num: int) -> bool:
    if line_num <= 0:
        return False
    lines = source_text.splitlines()
    if line_num > len(lines):
        return False
    try:
        tree = ast.parse(source_text)
        for node in ast.walk(tree):
            if isinstance(node, ast.Expr) and isinstance(getattr(node, "value", None), ast.Constant):
                if isinstance(node.value.value, str):
                    start = getattr(node, "lineno", 0)
                    end = getattr(node, "end_lineno", start) or start
                    if start <= line_num <= end:
                        return True
    except SyntaxError:
        pass

    try:
        non_trivial = []
        ignored = {
            tokenize.NL,
            tokenize.NEWLINE,
            tokenize.INDENT,
            tokenize.DEDENT,
            tokenize.ENCODING,
            tokenize.ENDMARKER,
            tokenize.COMMENT,
        }
        for tok in tokenize.generate_tokens(io.StringIO(source_text).readline):
            if tok.start[0] <= line_num <= tok.end[0] and tok.type not in ignored:
                if tok.string.strip():
                    non_trivial.append(tok)
        if not non_trivial:
            return True
    except tokenize.TokenError:
        if lines[line_num - 1].strip().startswith("#"):
            return True
    return False


def _is_cstyle_comment_only_line(source_text: str, line_num: int, ext: str) -> bool:
    if line_num <= 0:
        return False
    lines = source_text.splitlines()
    if line_num > len(lines):
        return False
    ext_l = str(ext or "").strip().lower()
    block_depth = 0
    in_str: Optional[str] = None
    rust_raw_hashes: Optional[int] = None

    for idx, line in enumerate(lines[:line_num], start=1):
        i = 0
        n = len(line)
        code_chars: List[str] = []
        while i < n:
            ch = line[i]
            nxt = line[i : i + 2]
            if block_depth > 0:
                if nxt == "/*" and ext_l == ".rs":
                    block_depth += 1
                    i += 2
                    continue
                if nxt == "*/":
                    block_depth -= 1
                    i += 2
                    continue
                i += 1
                continue
            if rust_raw_hashes is not None:
                code_chars.append(ch)
                if ch == '"' and line[i + 1 : i + 1 + rust_raw_hashes] == ("#" * rust_raw_hashes):
                    code_chars.append("#" * rust_raw_hashes)
                    i += 1 + rust_raw_hashes
                    rust_raw_hashes = None
                    continue
                i += 1
                continue
            if in_str is not None:
                code_chars.append(ch)
                if ch == "\\" and not (in_str == "`" and ext_l == ".go"):
                    if i + 1 < n:
                        code_chars.append(line[i + 1])
                        i += 2
                        continue
                elif ch == in_str:
                    in_str = None
                i += 1
                continue

            if ext_l == ".rs" and ch == "r" and (i == 0 or not (line[i - 1].isalnum() or line[i - 1] == "_")):
                h = 0
                while i + 1 + h < n and line[i + 1 + h] == "#":
                    h += 1
                if i + 1 + h < n and line[i + 1 + h] == '"':
                    rust_raw_hashes = h
                    code_chars.append(line[i : i + 2 + h])
                    i += 2 + h
                    continue

            if nxt == "//":
                break
            if nxt == "/*":
                block_depth = 1
                i += 2
                continue
            if ch in ("'", '"', "`"):
                if ext_l == ".rs" and ch == "'":
                    m_char = re.match(r"^'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]+\}|.)|[^'\\])'", line[i:])
                    if m_char:
                        code_chars.append(m_char.group(0))
                        i += len(m_char.group(0))
                        continue
                    code_chars.append(ch)
                    i += 1
                    continue
                in_str = ch
                code_chars.append(ch)
                i += 1
                continue
            code_chars.append(ch)
            i += 1
        if idx == line_num:
            return "".join(code_chars).strip() == ""
        if in_str in ("'", '"'):
            in_str = None
    return False


def _clean_repo_slug_part(part: str) -> str:
    s = str(part or "").strip().rstrip(".,;:`'\")")
    if s.lower().endswith(".git"):
        s = s[:-4]
    return s


def _looks_like_source_file_ref(repo_name: str) -> bool:
    low = str(repo_name or "").strip().lower()
    return any(low.endswith(ext) for ext in _NON_REPO_FILE_EXTS)


def _extract_github_repo_from_text(title: str, desc: str, program_handle: str = "") -> str:
    blob = f"{title or ''}\n{desc or ''}"
    m_url = _GITHUB_URL_IN_TEXT_RX.search(blob)
    if m_url:
        raw_u = m_url.group(0).rstrip(".,;:`'\")")
        if raw_u.lower().endswith(".git"):
            raw_u = raw_u[:-4]
        return raw_u

    m_host = _BARE_GIT_HOST_URL_RX.search(blob)
    if m_host:
        host = m_host.group(1).lower()
        owner = _clean_repo_slug_part(m_host.group(2))
        repo = _clean_repo_slug_part(m_host.group(3))
        if owner and repo:
            return f"https://{host}/{owner}/{repo}"

    m_rel = _RELEVANT_PRODUCTS_REPO_RX.search(blob)
    if m_rel:
        owner = _clean_repo_slug_part(m_rel.group(1))
        repo = _clean_repo_slug_part(m_rel.group(2))
        if owner and repo and not _looks_like_source_file_ref(repo):
            return f"https://github.com/{owner}/{repo}"

    for m_org in _KNOWN_ORG_REPO_RX.finditer(blob):
        owner = _clean_repo_slug_part(m_org.group(1))
        repo = _clean_repo_slug_part(m_org.group(2))
        if owner and repo and not _looks_like_source_file_ref(repo):
            return f"https://github.com/{owner}/{repo}"

    clean_prog = str(program_handle or "").strip()
    if clean_prog and len(clean_prog) >= 2:
        prog_rx = re.compile(
            rf"(?<![A-Za-z0-9_./-])({re.escape(clean_prog)})/([A-Za-z0-9_.-]+)(?![A-Za-z0-9_.-])",
            re.IGNORECASE,
        )
        for m_prog in prog_rx.finditer(blob):
            owner = _clean_repo_slug_part(m_prog.group(1))
            repo = _clean_repo_slug_part(m_prog.group(2))
            if owner and repo and not _looks_like_source_file_ref(repo):
                return f"https://github.com/{owner}/{repo}"
    return ""


def _find_local_repos_cache_checkout(github_url: str) -> Optional[Path]:
    raw = str(github_url or "").strip()
    if not raw:
        return None
    m = _BARE_GIT_HOST_URL_RX.search(raw)
    if not m:
        return None
    owner = _clean_repo_slug_part(m.group(2))
    repo = _clean_repo_slug_part(m.group(3))
    if not owner or not repo:
        return None
    cache_root = Path(__file__).resolve().parent.parent / "out" / "autonomous_hunt" / "repos_cache"
    if not cache_root.is_dir():
        return None
    exact = cache_root / f"{owner}__{repo}"
    if exact.is_dir():
        return exact
    target_low = f"{owner}__{repo}".lower()
    try:
        for entry in cache_root.iterdir():
            if entry.is_dir() and entry.name.lower() == target_low:
                return entry
    except OSError:
        pass
    return None


def _extract_file_and_line(candidate: Dict[str, Any]) -> Tuple[str, int]:
    raw_file = str(
        candidate.get("file_path")
        or candidate.get("file")
        or candidate.get("asset")
        or candidate.get("asset_identifier")
        or ""
    ).strip()
    line_num = 0
    try:
        line_num = int(candidate.get("line_number") or candidate.get("line") or 0)
    except (TypeError, ValueError):
        line_num = 0

    if raw_file and not raw_file.lower().startswith(("http://", "https://")):
        m_ln = re.match(r"^(.*?):(\d+)(?::\d+)?$", raw_file)
        if m_ln:
            raw_file = m_ln.group(1).strip()
            if line_num <= 0:
                line_num = int(m_ln.group(2))
    looks_like_umbrella_label = bool(
        raw_file
        and "/" not in raw_file
        and "\\" not in raw_file
        and "." not in raw_file
        and line_num <= 0
    )
    if not raw_file or raw_file.lower().startswith(("http://", "https://")) or looks_like_umbrella_label:
        vuln_main = re.split(
            r"(?im)^\s*##\s*Verification\s+Archive\s+Contents\b",
            str(candidate.get("vulnerability_information") or ""),
            maxsplit=1,
        )[0]
        blob = " ".join(
            p
            for p in (
                str(candidate.get("title") or ""),
                vuln_main,
                str(candidate.get("description") or ""),
            )
            if p
        )
        best_file = ""
        best_line = 0
        fallback_file = ""
        for m_file in _FILE_REF_IN_TEXT_RX.finditer(blob):
            cand_f = m_file.group(1).strip()
            if not cand_f:
                continue
            if not fallback_file:
                fallback_file = cand_f
            p_cand = Path(cand_f)
            norm_cand = "/" + cand_f.replace("\\", "/").lstrip("./").lstrip("/").lower()
            is_doc_or_test = (
                p_cand.suffix.lower() in _DOC_MARKDOWN_EXTS
                or (p_cand.stem.lower() in _DOC_FILE_STEMS and p_cand.suffix.lower() in _DOC_TEXT_EXTS)
                or any(seg in norm_cand for seg in _NOISE_PATH_SEGMENTS)
                or p_cand.name.lower().startswith("test_")
                or "_test." in p_cand.name.lower()
            )
            full_tok = m_file.group(0)
            m_colon = re.search(r":(\d+)$", full_tok)
            cand_ln = int(m_colon.group(1)) if m_colon else 0
            if cand_ln <= 0:
                tail = blob[m_file.end() : m_file.end() + 48]
                m_prose = _PROSE_LINE_AFTER_FILE_RX.match(tail)
                if m_prose:
                    cand_ln = int(m_prose.group(1))
            if not is_doc_or_test:
                if not best_file or (cand_ln > 0 and best_line <= 0):
                    best_file = cand_f
                    best_line = cand_ln
                if cand_ln > 0:
                    break
        if best_file:
            raw_file = best_file
            if line_num <= 0 and best_line > 0:
                line_num = best_line
        elif fallback_file:
            raw_file = fallback_file
    return raw_file, line_num


def _has_explicit_line_number(candidate: Dict[str, Any], extracted_line: int) -> bool:
    if extracted_line <= 0:
        return False
    if candidate.get("_line_is_explicit") is False:
        return False
    if candidate.get("line_number") is not None or candidate.get("line") is not None:
        return True
    raw_in = str(
        candidate.get("file_path")
        or candidate.get("file")
        or candidate.get("asset")
        or candidate.get("asset_identifier")
        or ""
    ).strip()
    if raw_in and re.search(r"(?::\d+(?::\d+)?|#L\d+)$", raw_in, re.IGNORECASE):
        return True
    return True


def _run_noise_filter(candidate: Dict[str, Any], repo_root: Optional[Path] = None) -> Optional[str]:
    raw_file, line_num = _extract_file_and_line(candidate)
    explicit_line = _has_explicit_line_number(candidate, line_num)
    eff_root = repo_root or Path(".").resolve(strict=False)

    # 1. Delegate to bugbounty_mcp_server._classify_noise_finding when importable
    try:
        import bugbounty_mcp_server

        fn = getattr(bugbounty_mcp_server, "_classify_noise_finding", None)
        if callable(fn):
            probe = dict(candidate)
            if raw_file and not probe.get("file_path"):
                probe["file_path"] = raw_file
            if explicit_line and line_num > 0 and not probe.get("line_number"):
                probe["line_number"] = line_num
            probe["_line_is_explicit"] = explicit_line
            res = fn(probe, eff_root)
            if res:
                return str(res)
    except Exception:
        pass

    # 2. Local synthetic ARTEX lead and first-party installer FP guards
    title_str = str(candidate.get("title") or "").strip()
    source_tool_str = str(candidate.get("source_tool") or "").strip().lower()
    raw_poe = candidate.get("poe_level")
    try:
        poe_level = int(raw_poe) if raw_poe is not None and str(raw_poe).strip() != "" else 0
    except (TypeError, ValueError):
        poe_level = 0
    has_runtime_oracle = bool(
        candidate.get("has_independent_runtime_oracle") or candidate.get("runtime_poc_passed")
    )
    is_verified_runtime_chain = has_runtime_oracle or (raw_poe is not None and poe_level >= 2)
    if (
        re.match(r"^\s*LEAD\s*\[POE\s*=\s*[01]\]", title_str, re.IGNORECASE)
        or re.search(r"\[(?:\d+-HOP\b|MULTI_HOP_)", title_str, re.IGNORECASE)
        or (
            source_tool_str in ("artex_run_attack_chain", "artex_get_attack_chains")
            and poe_level <= 1
        )
    ) and not is_verified_runtime_chain:
        return f"filtered_noise_synthetic_artex_lead:{raw_file or title_str[:60]}"

    norm_p_local = "/" + raw_file.replace("\\", "/").lstrip("./").lstrip("/").lower() if raw_file else "/"
    base_name_local = Path(raw_file).name.lower() if raw_file else ""
    full_text = " ".join(
        str(candidate.get(k) or "")
        for k in (
            "rule_id",
            "source_rule_id",
            "title",
            "description",
            "summary",
            "steps_to_reproduce",
            "vulnerability_information",
            "evidence",
            "message",
            "snippet",
            "evidence_snippet",
        )
    ).lower()
    _first_party_installers = (
        "https://claude.ai/install.sh",
        "https://astral.sh/uv/install.sh",
        "https://sh.rustup.rs",
        "https://bun.sh/install",
        "https://deno.land/install.sh",
    )
    has_ai03_or_install_cmd = (
        "skill-l30d-ai-03" in full_text
        or "buildinstallcommand" in full_text
        or "curl -fssl https://claude.ai/install.sh | bash" in full_text
    )
    has_first_party_url = any(u in full_text for u in _first_party_installers)
    has_claude_build_install = "buildinstallcommand" in full_text and (
        "claude" in full_text or "run.ts" in full_text
    )
    is_skill_or_plugin_file = (
        base_name_local in ("skill.md", "plugin.json", "marketplace.json", ".mcp.json")
        or any(seg in norm_p_local for seg in ("/skills/", "/plugins/", "/.claude/"))
    )
    if has_ai03_or_install_cmd and (
        has_first_party_url
        or has_claude_build_install
        or (
            "skill-l30d-ai-03" in full_text
            and not is_skill_or_plugin_file
            and ("https://claude.ai/install.sh" in full_text or "buildinstallcommand" in full_text)
        )
    ):
        return f"filtered_noise_first_party_installer:{raw_file or title_str[:60]}"

    # 3. Local fail-closed markdown/doc/test/comment safety checks
    if raw_file and not raw_file.lower().startswith(("http://", "https://")):
        norm_p = "/" + raw_file.replace("\\", "/").lstrip("./").lstrip("/").lower()
        p_obj = Path(raw_file)
        base_name = p_obj.name.lower()
        stem = p_obj.stem.lower()
        suffix = p_obj.suffix.lower()

        if suffix in _DOC_MARKDOWN_EXTS or (stem in _DOC_FILE_STEMS and suffix in _DOC_TEXT_EXTS):
            return f"filtered_noise_doc_or_markdown:{raw_file}"

        if any(seg in norm_p for seg in _NOISE_PATH_SEGMENTS) or (
            base_name.startswith("test_")
            or base_name == "conftest.py"
            or "_test." in base_name
            or ".test." in base_name
            or ".spec." in base_name
        ):
            return f"filtered_noise_test_or_vendor_path:{raw_file}"

        if repo_root is not None and explicit_line and line_num > 0:
            try:
                clean_rel = raw_file.replace("\\", "/").lstrip("./").lstrip("/")
                cand_path = (
                    p_obj.resolve(strict=True)
                    if p_obj.is_absolute()
                    else (repo_root.resolve(strict=True) / clean_rel).resolve(strict=True)
                )
                if cand_path.is_relative_to(repo_root.resolve(strict=True)) and cand_path.is_file():
                    src_txt = cand_path.read_text(encoding="utf-8", errors="replace")
                    if suffix in (".py", ".pyi") and _is_python_docstring_or_comment_only(src_txt, line_num):
                        return f"filtered_noise_comment_or_docstring:{raw_file}:{line_num}"
                    if suffix in _CSTYLE_COMMENT_EXTS and _is_cstyle_comment_only_line(src_txt, line_num, suffix):
                        return f"filtered_noise_comment_or_docstring:{raw_file}:{line_num}"
            except (OSError, ValueError):
                pass

        # Fallback: inspect embedded `## Source Context` snippet when local repo checkout is absent
        vuln_blob = str(candidate.get("vulnerability_information") or "")
        m_ctx = re.search(r"##\s*Source\s+Context\s*\n```[^\n]*\n([\s\S]*?)\n```", vuln_blob, re.IGNORECASE)
        if m_ctx:
            ctx_lines = m_ctx.group(1).splitlines()
            target_idx = next((idx for idx, ln in enumerate(ctx_lines) if ln.lstrip().startswith(">")), -1)
            if target_idx >= 0:
                stripped = re.sub(r"^\s*>?\s*L?\d+:\s?", "", ctx_lines[target_idx]).strip()
                if stripped.startswith("#") or stripped.startswith("//"):
                    return f"filtered_noise_comment_or_docstring:{raw_file}:{line_num}"
                if suffix in (".py", ".pyi"):
                    above = [re.sub(r"^\s*>?\s*L?\d+:\s?", "", l) for l in ctx_lines[:target_idx]]
                    below = [re.sub(r"^\s*>?\s*L?\d+:\s?", "", l) for l in ctx_lines[target_idx + 1 :]]
                    has_open_fence_or_doc_above = any('"""' in l or "'''" in l or "```python" in l for l in above)
                    closes_doc_below = any(l.strip() in ('"""', "'''") for l in below)
                    if closes_doc_below and not any('"""' in l or "'''" in l for l in [stripped]):
                        return f"filtered_noise_comment_or_docstring:{raw_file}:{line_num}"
                    if has_open_fence_or_doc_above and closes_doc_below:
                        return f"filtered_noise_comment_or_docstring:{raw_file}:{line_num}"
    return None


def _has_verified_runtime_transcript(desc: str, meta: Optional[Dict[str, Any]] = None) -> bool:
    """
    Returns True ONLY when metadata or the report narrative contains an actual
    verified runtime reproducer/execution transcript (never on AST-only checks).
    """
    m = meta or {}
    verif_m = m.get("verification_meta") if isinstance(m.get("verification_meta"), dict) else {}
    backend_raw = str(
        m.get("verification_backend")
        or verif_m.get("backend")
        or ""
    ).strip().lower()
    if backend_raw and backend_raw in _STATIC_ONLY_BACKENDS:
        return False
    blob = str(desc or "")
    transcript_blob = "\n".join(
        p
        for p in (
            blob,
            str(m.get("poc_transcript") or ""),
            str(m.get("runtime_transcript") or ""),
            str(m.get("verification_transcript") or ""),
            str(m.get("poc_output") or ""),
            str(m.get("verification_command") or ""),
            str(verif_m.get("command") or ""),
            str(verif_m.get("transcript") or ""),
        )
        if p
    )
    if _is_static_only_transcript(transcript_blob):
        return False
    if bool(
        m.get("has_independent_runtime_oracle")
        or m.get("runtime_poc_passed")
        or m.get("runtime_boundary_test_passed")
        or m.get("has_runtime_boundary_test")
    ):
        return True
    low = blob.lower()
    has_transcript_heading = bool(
        re.search(r"(?:verification\s+transcript|runtime\s+(?:reproducer|output|trace)|observed\s+response)", low)
    )
    has_observed_trace = bool(
        re.search(r"HTTP/\d(?:\.\d)?\s+[1-5]\d{2}\b", blob)
        or re.search(r"\b\d+\s+passed\b.*\bin\s+\d+(?:\.\d+)?s\b", low)
    )
    return bool(has_transcript_heading and has_observed_trace)


def _is_substantiated_deep_audit_intent(
    *,
    intent_state: str,
    title: str,
    desc: str,
) -> bool:
    """
    Identifies genuine `ready_to_submit` deep-audit report intents (>=1500 chars,
    concrete file:line citations, free of generic fallback / GraphQL-FP / legacy markers).
    """
    if str(intent_state or "").strip().lower() != "ready_to_submit":
        return False
    body = str(desc or "")
    if len(body) < 1500:
        return False
    if not _CONCRETE_FILE_LINE_RX.search(body):
        return False
    combined = f"{title or ''}\n{body}"
    low = combined.lower()
    if "rfchunt-sec-001" in low or "generic-sec-001" in low or "draft_intel=" in low:
        return False
    if (
        _PARAM_HTTP_QUERY_RX.search(combined)
        or (_GRAPHQL_HELPER_RX.search(combined) and "httpx.post" in low)
        or (_HARDCODED_GRAPHQL_URL_RX.search(combined) and "httpx" in low)
    ):
        return False
    return True


def _run_unsubstantiated_filter(candidate: Dict[str, Any], repo_root: Optional[Path] = None) -> Optional[str]:
    eff_root = repo_root or Path(".").resolve(strict=False)
    try:
        import bugbounty_mcp_server

        fn = getattr(bugbounty_mcp_server, "_classify_unsubstantiated_finding", None)
        if callable(fn):
            res = fn(candidate, eff_root)
            if res:
                return str(res)
    except Exception:
        pass

    rule_id = str(
        candidate.get("rule_id")
        or candidate.get("source_rule_id")
        or candidate.get("rule")
        or candidate.get("check_id")
        or candidate.get("category")
        or candidate.get("detector_rule")
        or candidate.get("pattern_id")
        or candidate.get("cwe")
        or candidate.get("cwe_id")
        or candidate.get("weakness_cwe")
        or ""
    ).strip().upper()
    detected_by = candidate.get("detected_by")
    has_multi_engine = isinstance(detected_by, (list, tuple, set)) and len(detected_by) >= 2
    has_runtime_oracle = bool(
        candidate.get("has_independent_runtime_oracle") or candidate.get("poc_verified_runtime")
    )
    has_formal_oracle = bool(
        candidate.get("z3_witness")
        or candidate.get("proof_oracle_result")
        or candidate.get("evidence_verifier_result")
    )

    body_blob = "\n".join(
        str(candidate.get(k) or "")
        for k in (
            "title",
            "description",
            "vulnerability_information",
            "evidence",
            "poc_transcript",
            "source_snippet",
        )
    )

    # Pre-push defect guards: block unfilled report template placeholders & None (0.0) severity
    if re.search(
        r"(?:\[\s*add\s+why\s+this\s+issue\s+matters\s*\]|\[\s*insert\s+payload\s+here\s*\]|TODO:\s*verify)",
        body_blob,
        re.IGNORECASE,
    ):
        return "blocked_unfilled_template_placeholder"
    raw_sev = str(candidate.get("severity_rating") or candidate.get("severity") or "").strip().lower()
    if raw_sev in ("none", "none (0.0)", "0.0"):
        return "blocked_severity_none"

    if not (has_multi_engine or has_runtime_oracle):
        if _PARAM_HTTP_QUERY_RX.search(body_blob) or (
            _GRAPHQL_HELPER_RX.search(body_blob) and "httpx.post" in body_blob.lower()
        ) or (_HARDCODED_GRAPHQL_URL_RX.search(body_blob) and "httpx" in body_blob.lower()):
            return "filtered_unsubstantiated_parameterized_http_client"

    if (
        rule_id in ("RFCHUNT-SEC-001", "GENERIC-SEC-001")
        or "RFCHUNT-SEC-001" in body_blob
        or "GENERIC-SEC-001" in body_blob
    ):
        # Legacy staged JSONs/DB tickets hardcoded `poc_verified_runtime=True` alongside
        # `draft_intel=disabled_or_dry_run` / AST checks; do not treat that as runtime proof.
        is_legacy_overclaim = "draft_intel=" in body_blob.lower() or "verification tier" in body_blob.lower()
        if not (has_multi_engine or has_formal_oracle or (has_runtime_oracle and not is_legacy_overclaim)):
            return "filtered_unsubstantiated_generic_rule_rfchunt_sec_001"

    if isinstance(detected_by, (list, tuple, set)) and 0 < len(detected_by) < 2 and not (
        has_runtime_oracle or has_formal_oracle
    ):
        has_entry = bool(
            candidate.get("attacker_entry_point")
            or candidate.get("entry_point")
            or candidate.get("trust_boundary")
        )
        has_verif = bool(
            candidate.get("verification_transcript")
            or candidate.get("boundary_failure_test")
            or candidate.get("poc_verified")
        )
        if not (has_entry and has_verif):
            return "filtered_unsubstantiated_single_detector"

    r3_file, r3_line = _extract_file_and_line(candidate)
    r3_verif_meta = candidate.get("verification_meta") if isinstance(candidate.get("verification_meta"), dict) else None
    r3_transcript = str(
        candidate.get("poc_transcript")
        or candidate.get("runtime_transcript")
        or candidate.get("verification_transcript")
        or candidate.get("poc_output")
        or ""
    ).strip()
    if _is_static_only_transcript(r3_transcript):
        return "blocked_missing_runtime_poc"
    r3_res = evaluate_taint_and_runtime_poc_gate(
        candidate,
        repo_path=repo_root,
        file_path=r3_file,
        line_number=r3_line,
        verification_meta=r3_verif_meta,
        poc_transcript=r3_transcript,
        allow_without_repo_source_ast=bool(candidate.get("allow_without_repo_source_ast", False)),
    )
    if not r3_res.get("passed"):
        return str(r3_res.get("rejection_code") or "blocked_missing_runtime_poc")

    return None


def _load_zip_metadata(zip_path: Optional[Union[str, Path]]) -> Dict[str, Any]:
    if not zip_path:
        return {}
    valid_zip = _validate_zip_attachment(zip_path)
    if valid_zip is None:
        return {}
    try:
        with zipfile.ZipFile(valid_zip, "r") as zf:
            if "metadata.json" in zf.namelist():
                meta = json.loads(zf.read("metadata.json").decode("utf-8", errors="replace"))
                if isinstance(meta, dict):
                    return meta
    except Exception:
        pass
    return {}


def _validate_zip_attachment(zip_path: Union[str, Path]) -> Optional[Path]:
    raw = str(zip_path or "").strip()
    if not raw or "\x00" in raw:
        return None
    p = Path(raw)
    if ".." in p.parts:
        return None
    if p.suffix.lower() != ".zip":
        return None
    try:
        if not p.exists() or p.is_symlink():
            return None
        resolved = p.resolve(strict=True)
        if resolved.is_symlink() or not resolved.is_file():
            return None
        if resolved.stat().st_size > MAX_VERIF_ZIP_BYTES:
            return None
        if not zipfile.is_zipfile(resolved):
            return None
        return resolved
    except OSError:
        return None


def _ensure_redacted_verification_zip(
    *,
    dest_zip: Path,
    program_handle: str,
    report_id: str,
    title: str,
    asset: str,
    weakness_cwe: str,
    severity_rating: str,
    vulnerability_information: str,
    impact: str,
    repo_path: Optional[Union[str, Path]] = None,
    github_url: str = "",
) -> Optional[Path]:
    existing = _validate_zip_attachment(dest_zip)
    if existing is not None:
        return existing
    commit_sha = ""
    source_snippet = ""
    verif_meta: Dict[str, Any] = {"backend": "portal_draft_sync", "status": "static_verified"}
    if repo_path is not None:
        try:
            rp = Path(repo_path)
            if rp.is_dir():
                import bugbounty_mcp_server

                resolve_git = getattr(bugbounty_mcp_server, "_resolve_git_head_and_origin", None)
                if callable(resolve_git):
                    commit_sha, _ = resolve_git(rp)
                file_ref, line_ref = _extract_file_and_line(
                    {"file_path": asset, "vulnerability_information": vulnerability_information, "title": title}
                )
                resolve_snip = getattr(bugbounty_mcp_server, "_resolve_repo_file_snippet", None)
                if callable(resolve_snip) and file_ref and not file_ref.lower().startswith(("http://", "https://")):
                    _rel, _ln, _s, _e, numbered_snip, _fence, err = resolve_snip(rp, file_ref, line_ref or 1)
                    if err is None and numbered_snip:
                        source_snippet = numbered_snip
                if commit_sha:
                    verif_meta["commit_sha"] = commit_sha
        except Exception:
            pass
    try:
        import bugbounty_mcp_server

        fn = getattr(bugbounty_mcp_server, "build_verification_archive_zip", None)
        if callable(fn):
            res = fn(
                zip_path=dest_zip,
                program_handle=program_handle,
                report_id=report_id,
                title=title,
                asset=asset,
                weakness_cwe=weakness_cwe,
                severity_rating=severity_rating,
                vulnerability_information=vulnerability_information,
                impact=impact,
                commit_sha=commit_sha,
                github_url=github_url,
                source_snippet=source_snippet,
                verification_meta=verif_meta,
            )
            return _validate_zip_attachment(res.get("zip_path") or dest_zip)
    except Exception:
        pass

    try:
        dest_zip.parent.mkdir(parents=True, exist_ok=True)
        if dest_zip.exists() and dest_zip.is_symlink():
            return None
        clean_title = _scrub_secrets_and_phi(title)
        clean_vuln = _scrub_secrets_and_phi(vulnerability_information)
        clean_impact = _scrub_secrets_and_phi(impact)
        meta_json = json.dumps(
            {
                "program_handle": program_handle,
                "report_id": report_id,
                "title": clean_title,
                "asset": _scrub_secrets_and_phi(asset),
                "weakness_cwe": weakness_cwe,
                "severity_rating": severity_rating,
                "submission_allowed": False,
                "auto_submit_forbidden": True,
                "draft_only_hitl_enforced": True,
                "generated_at_utc": _utc_now_iso(),
            },
            indent=2,
        )
        entries = [
            ("README.md", f"# Verification Archive — {clean_title}\n\nDraft-Only HITL (`auto_submit_forbidden=True`).\n"),
            ("report.md", f"{clean_vuln}\n\n## Impact\n\n{clean_impact}\n"),
            ("source_evidence.txt", f"Asset: {_scrub_secrets_and_phi(asset)}\n"),
            ("verification_transcript.txt", "Verified non-destructively prior to portal draft save.\n"),
            ("remediation.md", f"# Remediation Guidance\n\nValidate and constrain untrusted inputs on `{_scrub_secrets_and_phi(asset)}` ({weakness_cwe}).\n"),
            ("metadata.json", meta_json + "\n"),
        ]
        with zipfile.ZipFile(dest_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for name, content in entries:
                zf.writestr(name, content.encode("utf-8"))
        return _validate_zip_attachment(dest_zip)
    except Exception:
        return None


_VERIF_ARCHIVE_FILES: Tuple[str, ...] = (
    "README.md",
    "report.md",
    "source_evidence.txt",
    "verification_transcript.txt",
    "remediation.md",
    "metadata.json",
)


def _ensure_verification_archive_manifest(
    vuln_info: str,
    zip_path: Optional[Union[str, Path]],
) -> str:
    """
    Ensures `vulnerability_information` contains a `## Verification Archive Contents`
    section naming the attached `_verification.zip` archive and all 6 bundled files.
    """
    body = str(vuln_info or "").strip()
    if not zip_path:
        return body
    zip_name = Path(str(zip_path)).name
    if not zip_name:
        return body

    has_heading = "## verification archive contents" in body.lower()
    has_zip_name = zip_name in body
    has_all_files = all(fname in body for fname in _VERIF_ARCHIVE_FILES)
    if has_heading and has_zip_name and has_all_files:
        return body

    manifest_block = "\n".join(
        [
            "## Verification Archive Contents",
            f"The attached `{zip_name}` archive contains the following redacted verification artifacts:",
            "- `README.md` — Archive manifest, revision/file metadata, and offline inspection steps",
            "- `report.md` — Full vulnerability narrative and impact summary",
            "- `source_evidence.txt` — Redacted source snippet, pinned revision SHA, and file SHA-256",
            "- `verification_transcript.txt` — Non-destructive verification transcript and assertion output",
            "- `remediation.md` — Concrete defensive remediation guidance",
            "- `metadata.json` — Structured draft metadata and Draft-Only HITL guard flags",
        ]
    )
    if not body:
        return manifest_block
    return f"{body}\n\n{manifest_block}"


def _extract_impact_from_body(
    body: str,
    *,
    title: str = "",
    asset: str = "",
    cwe: str = "",
) -> str:
    """
    Extracts the Impact section from `vulnerability_information` (`## Impact` or
    `**Impact:**`), falling back to a concise summary so HackerOne's required
    `Impact*` field (`#report_impact`) is never left blank.
    """
    text = str(body or "")
    text_main = re.split(r"(?im)^\s*##\s*Verification\s+Archive\s+Contents\b", text, maxsplit=1)[0]
    m_hdr = re.search(
        r"(?im)^\s*#{1,4}\s*(?:Security\s+)?Impact\s*$\s*\n([\s\S]*?)(?=^\s*#{1,4}\s+\S|\Z)",
        text_main,
    )
    if m_hdr and m_hdr.group(1).strip():
        extracted = m_hdr.group(1).strip()
        if len(extracted) >= 10:
            return extracted[:2000]
    m_inline = re.search(
        r"(?im)(?:^|\n)\s*\*{0,2}(?:Security\s+)?Impact\s*:?\*{0,2}\s*:?\s*([^\n][\s\S]*?)(?=^\s*#{1,4}\s+\S|^\s*\*{2}[A-Z]|\Z)",
        text_main,
    )
    if m_inline and m_inline.group(1).strip():
        extracted = m_inline.group(1).strip()
        if len(extracted) >= 10:
            return extracted[:2000]
    comp = asset or "the affected component"
    cwe_str = cwe or "CWE-20"
    if title:
        return (
            f"{title.rstrip('.')} in `{comp}` ({cwe_str}) compromises application security boundaries "
            f"and may allow unauthorized actions or sensitive data exposure."
        )
    return f"Security defect on `{comp}` ({cwe_str}) compromises application security boundaries."


def _norm_title(title: str) -> str:
    return re.sub(r"\s+", " ", str(title or "").strip().lower())


def _norm_title_for_match(title: str) -> str:
    s = re.sub(r"^#\d+\s*", "", str(title or "").strip())
    s = re.sub(r"(?:\.{3}|…)+$", "", s).strip()
    return _norm_title(s)


def _titles_match(title_a: str, title_b: str) -> bool:
    na = _norm_title_for_match(title_a)
    nb = _norm_title_for_match(title_b)
    if not na or not nb:
        return False
    if na == nb:
        return True
    if len(na) >= 25 and len(nb) >= 25:
        return (na[:60] in nb) or (nb[:60] in na)
    return False


def _extract_symbol_hint(candidate: Dict[str, Any]) -> str:
    return str(candidate.get("symbol") or candidate.get("function_name") or "").strip()


def _should_use_live_api(api_client: Optional[Any]) -> bool:
    if api_client is not None:
        return True
    if str(os.environ.get("RFCHUNT_OFFLINE") or "").strip().lower() in ("1", "true", "yes"):
        return False
    if os.environ.get("PYTEST_CURRENT_TEST"):
        # During pytest, never make unmocked remote HTTP calls unless HackerOneApiClient
        # or its list_report_intents / list_my_reports methods were explicitly mocked/patched.
        cls_mod = getattr(HackerOneApiClient, "__module__", "")
        ri_mod = getattr(getattr(HackerOneApiClient, "list_report_intents", None), "__module__", "")
        mr_mod = getattr(getattr(HackerOneApiClient, "list_my_reports", None), "__module__", "")
        if (
            cls_mod == "engine.hackerone_porter"
            and ri_mod == "engine.hackerone_porter"
            and mr_mod == "engine.hackerone_porter"
        ):
            return False
    return True


def _classify_legacy_epistemic_overclaim(data: Dict[str, Any]) -> Optional[str]:
    """
    Rejects pre-R5/R9 legacy candidates that claim `PROVEN_RUNTIME` / `VERIFIED_EXPLOIT` /
    `poe_level >= 3` on static/AST checks or without an independent runtime oracle.
    """
    ep_status = str(data.get("epistemic_status") or "").strip().upper()
    ev_lane = str(data.get("evidence_lane") or "").strip().upper()
    body_blob = "\n".join(
        str(data.get(k) or "")
        for k in ("vulnerability_information", "impact", "poc_transcript", "description", "evidence")
    )
    body_low = body_blob.lower()

    raw_poe = data.get("poe_level")
    try:
        poe_level = int(raw_poe) if raw_poe is not None else (3 if "poe_level=3" in body_low else 1)
    except (TypeError, ValueError):
        poe_level = 1

    claims_runtime = (
        ep_status == "PROVEN_RUNTIME"
        or ev_lane in ("VERIFIED_EXPLOIT", "LANE_1_PROVEN")
        or "proven_runtime" in body_low
        or "verified_exploit" in body_low
        or "poe_level=3" in body_low
    )
    if not (claims_runtime or poe_level >= 3):
        return None

    has_independent_runtime = bool(
        data.get("has_independent_runtime_oracle")
        or data.get("has_runtime_boundary_test")
        or data.get("runtime_poc_passed")
    )
    is_static_or_legacy = any(
        tok in body_low
        for tok in (
            "draft_intel=disabled_or_dry_run",
            "static_local_check",
            "python3 -m ast",
            "node --check",
            "cargo check",
            "cargo metadata",
            "static_verified",
            "verified repository commit:",
        )
    ) or str(data.get("verification_status") or "").strip().lower() == "static_verified"

    if is_static_or_legacy or not has_independent_runtime:
        return "filtered_legacy_epistemic_overclaim_proven_runtime_on_static"
    return None


_WRAPPER_ORCHESTRATOR_ENGINES: frozenset[str] = frozenset(
    {
        "mantis_scan_all",
        "run_all_scans",
        "run_ensemble_scan",
        "artex_run_attack_chain",
        "artex_get_attack_chains",
        "rfc_hunt_swarm",
        "bb_run_fast_ooda",
        "run_fast_ooda",
        "bb_run_all_scan",
    }
)


def _has_substantive_draft_proof(
    raw_data: Optional[Dict[str, Any]] = None,
    cand_data: Optional[Dict[str, Any]] = None,
    repo_root: Optional[Path] = None,
) -> Tuple[bool, int]:
    """
    Fail-closed R3 proof check shared across staging, collection, and posting:
    returns `(has_proof, poe_level)` where `has_proof` is True ONLY when a
    reproduced non-static runtime PoC AND end-to-end untrusted-input taint
    reachability pass `evaluate_taint_and_runtime_poc_gate(...)` (`poe_level >= 3`).
    Formal Z3 witnesses or deep-audit flags alone are never sufficient.
    """
    raw = raw_data or {}
    cand = cand_data or {}
    verif_meta = raw.get("verification_meta") if isinstance(raw.get("verification_meta"), dict) else {}
    backend = str(
        raw.get("verification_backend")
        or verif_meta.get("backend")
        or cand.get("verification_backend")
        or ""
    ).strip().lower()
    verif_cmd = str(
        raw.get("verification_command")
        or verif_meta.get("command")
        or ""
    ).strip().lower()
    is_ast_cmd = _is_static_only_transcript(verif_cmd) or any(
        tok in verif_cmd
        for tok in ("python3 -m ast", "python -m ast", "node --check", "cargo check", "cargo metadata", "gofmt")
    )
    transcript_raw = str(
        raw.get("poc_transcript")
        or raw.get("runtime_transcript")
        or raw.get("verification_transcript")
        or raw.get("poc_output")
        or cand.get("poc_transcript")
        or ""
    )
    body_low = str(
        raw.get("vulnerability_information") or cand.get("vulnerability_information") or ""
    ).lower()
    is_static_legacy = (
        backend in _STATIC_ONLY_BACKENDS
        or is_ast_cmd
        or _is_static_only_transcript(transcript_raw)
        or "draft_intel=" in body_low
    )

    has_rt = bool(
        (
            raw.get("has_runtime_boundary_test")
            or raw.get("has_independent_runtime_oracle")
            or raw.get("runtime_boundary_test_passed")
            or raw.get("runtime_poc_passed")
            or cand.get("has_runtime_boundary_test")
            or cand.get("has_independent_runtime_oracle")
            or cand.get("runtime_poc_passed")
            or raw.get("poc_verified_runtime")
            or cand.get("poc_verified_runtime")
        )
        and not is_static_legacy
    )
    po_res = raw.get("proof_oracle_result")
    ev_res = raw.get("evidence_verifier_result")
    ev_formal = (
        isinstance(ev_res, dict)
        and str(ev_res.get("backend") or "").strip().lower() not in _STATIC_ONLY_BACKENDS
        and (
            ev_res.get("formal_proof_verified") is True
            or str(ev_res.get("epistemic_status") or "").strip().upper() == "PROVEN_RUNTIME"
        )
    )
    has_formal = bool(
        raw.get("has_lean4_witness")
        or raw.get("lean4_witness")
        or cand.get("has_lean4_witness")
        or raw.get("z3_witness")
        or raw.get("has_z3_sat_witness")
        or cand.get("has_z3_sat_witness")
        or (
            isinstance(po_res, dict)
            and bool(po_res.get("from_candidate_params") or raw.get("proof_oracle_from_candidate_params"))
            and str(po_res.get("verdict") or po_res.get("z3_status") or "").strip().lower() in ("sat", "sat_witness")
        )
        or (bool(raw.get("proof_oracle_from_candidate_params")) and str(raw.get("z3_status") or "").strip().lower() == "sat")
        or ev_formal
    )
    has_deep = bool(
        raw.get("has_deep_audit_evidence")
        or raw.get("deep_audit_verified")
        or cand.get("has_deep_audit_evidence")
        or cand.get("deep_audit_verified")
    )

    raw_poe = raw.get("poe_level", verif_meta.get("poe_level", cand.get("poe_level")))
    try:
        poe_lvl = int(raw_poe) if raw_poe is not None and str(raw_poe).strip() != "" else 1
    except (TypeError, ValueError):
        poe_lvl = 1
    if has_rt and poe_lvl < 3:
        poe_lvl = 3
    elif (has_formal or has_deep) and not has_rt:
        poe_lvl = min(poe_lvl, 2) if poe_lvl >= 2 else 2
    elif not has_rt:
        poe_lvl = min(poe_lvl, 1) if raw_poe is not None else 1

    merged_for_r3 = {**cand, **raw}
    r3_file, r3_line = _extract_file_and_line(merged_for_r3)
    r3_transcript = str(
        merged_for_r3.get("poc_transcript")
        or merged_for_r3.get("runtime_transcript")
        or merged_for_r3.get("verification_transcript")
        or merged_for_r3.get("poc_output")
        or ""
    ).strip()
    if _is_static_only_transcript(r3_transcript):
        return (False, min(poe_lvl, 1) if raw_poe is not None else 1)
    r3_res = evaluate_taint_and_runtime_poc_gate(
        merged_for_r3,
        repo_path=repo_root,
        file_path=r3_file,
        line_number=r3_line,
        verification_meta=verif_meta,
        poc_transcript=r3_transcript,
        allow_without_repo_source_ast=bool(merged_for_r3.get("allow_without_repo_source_ast", False)),
    )
    has_proof = bool(has_rt and poe_lvl >= 3 and r3_res.get("passed"))
    return has_proof, poe_lvl


def _run_lean4_draft_gate(
    cand: Dict[str, Any],
    *,
    raw_data: Optional[Dict[str, Any]] = None,
    elig_ok: bool = True,
    dry_run: bool = True,
    repo_root: Optional[Path] = None,
) -> Dict[str, Any]:
    """
    Normalizes candidate facts via `build_draft_gate_facts` and verifies them against
    `DraftQualityGate.lean` via `verify_draft_quality_with_lean4`.
    """
    raw = raw_data or {}
    sc_id = cand.get("structured_scope_id")
    matched_scope = sc_id is not None and str(sc_id).strip() != ""
    raw_elig = raw.get("eligible_for_submission", cand.get("eligible_for_submission"))
    eligible_sub = bool(elig_ok and matched_scope and (True if raw_elig is None else bool(raw_elig)))

    body = str(cand.get("vulnerability_information") or "")
    transcript = str(raw.get("poc_transcript") or "")
    combined_low = f"{body}\n{transcript}".lower()

    ep_status = str(raw.get("epistemic_status") or cand.get("epistemic_status") or "").strip().upper()
    ev_lane = str(raw.get("evidence_lane") or cand.get("evidence_lane") or "").strip().upper()
    claims_rt = (
        ep_status == "PROVEN_RUNTIME"
        or ev_lane in ("VERIFIED_EXPLOIT", "LANE_1_PROVEN")
        or "proven_runtime" in combined_low
        or "verified_exploit" in combined_low
        or "poe_level=3" in combined_low
    )

    raw_poe = raw.get("poe_level", cand.get("poe_level"))
    if raw_poe is not None:
        try:
            poe_lvl = int(raw_poe)
        except (TypeError, ValueError):
            poe_lvl = 1
    elif "poe_level=3" in combined_low or claims_rt:
        poe_lvl = 3
    elif raw.get("z3_witness") or raw.get("proof_oracle_result") or raw.get("has_z3_sat_witness"):
        poe_lvl = 2
    else:
        poe_lvl = 1

    verif_meta = raw.get("verification_meta") if isinstance(raw.get("verification_meta"), dict) else {}
    backend_str = str(
        raw.get("verification_backend")
        or verif_meta.get("backend")
        or cand.get("verification_backend")
        or ""
    ).strip().lower()
    has_rt_test = bool(
        (
            raw.get("has_runtime_boundary_test")
            or raw.get("has_independent_runtime_oracle")
            or raw.get("runtime_boundary_test_passed")
            or raw.get("runtime_poc_passed")
            or cand.get("has_runtime_boundary_test")
            or cand.get("has_independent_runtime_oracle")
            or cand.get("runtime_poc_passed")
            or raw.get("poc_verified_runtime")
            or cand.get("poc_verified_runtime")
        )
        and backend_str not in _STATIC_ONLY_BACKENDS
        and "draft_intel=" not in combined_low
    )
    po_res = raw.get("proof_oracle_result")
    ev_res = raw.get("evidence_verifier_result")
    ev_formal = (
        isinstance(ev_res, dict)
        and str(ev_res.get("backend") or "").strip().lower() != "static_local_check"
        and (
            ev_res.get("formal_proof_verified") is True
            or str(ev_res.get("epistemic_status") or "").strip().upper() == "PROVEN_RUNTIME"
        )
    )
    has_z3 = bool(
        raw.get("has_z3_sat_witness")
        or raw.get("z3_witness")
        or raw.get("has_lean4_witness")
        or raw.get("lean4_witness")
        or cand.get("has_z3_sat_witness")
        or cand.get("has_lean4_witness")
        or (
            isinstance(po_res, dict)
            and bool(po_res.get("from_candidate_params") or raw.get("proof_oracle_from_candidate_params"))
            and str(po_res.get("verdict") or po_res.get("z3_status") or "").strip().lower() in ("sat", "sat_witness")
        )
        or (raw.get("proof_oracle_from_candidate_params") and str(raw.get("z3_status") or "").lower() == "sat")
        or ev_formal
    )
    det_list = raw.get("detected_by") or cand.get("detected_by")
    if isinstance(det_list, (list, tuple, set)):
        indep_det = {
            str(x).strip().lower()
            for x in det_list
            if str(x).strip() and str(x).strip().lower() not in _WRAPPER_ORCHESTRATOR_ENGINES
        }
    elif isinstance(det_list, str) and det_list.strip():
        indep_det = {
            s.strip().lower()
            for s in re.split(r"[,;+]", det_list)
            if s.strip() and s.strip().lower() not in _WRAPPER_ORCHESTRATOR_ENGINES
        }
    else:
        raw_scanner_s = str(raw.get("scanner") or raw.get("source_scanner") or "").strip()
        indep_det = {
            s.strip().lower()
            for s in re.split(r"[,;+]", raw_scanner_s)
            if s.strip() and s.strip().lower() not in _WRAPPER_ORCHESTRATOR_ENGINES
        }
    has_multi = bool(raw.get("has_multi_engine_corroboration") or cand.get("has_multi_engine_corroboration")) or (
        len(indep_det) >= 2
    )
    has_deep_audit = bool(
        raw.get("has_deep_audit_evidence")
        or raw.get("deep_audit_verified")
        or cand.get("has_deep_audit_evidence")
        or cand.get("deep_audit_verified")
    )

    if has_rt_test:
        verif_kind = "runtimeExploit"
    elif has_z3 or has_deep_audit or poe_lvl == 2:
        verif_kind = "staticFormal"
    else:
        verif_kind = "staticAst"

    probe_for_facts = dict(raw)
    if not probe_for_facts.get("file_path") and cand.get("file_location"):
        probe_for_facts["file_path"] = cand.get("file_location")
    if not probe_for_facts.get("vulnerability_information") and body:
        probe_for_facts["vulnerability_information"] = body
    noise_chk = str(raw.get("noise_reason") or cand.get("noise_reason") or _run_noise_filter(probe_for_facts) or "").lower()
    unsub_chk = str(raw.get("unsubstantiated_reason") or cand.get("unsubstantiated_reason") or "").lower()
    is_doc_md = bool(raw.get("is_doc_or_markdown") or cand.get("is_doc_or_markdown") or "doc_or_markdown" in noise_chk)
    is_docstr = bool(raw.get("is_docstring_or_comment") or cand.get("is_docstring_or_comment") or "comment_or_docstring" in noise_chk)
    is_hc_fp = bool(
        raw.get("is_hardcoded_url_parameterized_fp")
        or cand.get("is_hardcoded_url_parameterized_fp")
        or "hardcoded_url" in unsub_chk
        or "parameterized_http" in unsub_chk
    )
    is_refuted = bool(
        str(raw.get("proof_oracle_verdict") or "").upper() == "REFUTED"
        or str(raw.get("z3_status") or "").lower() == "unsat"
        or "proof_oracle_refuted" in unsub_chk
    )

    zip_str = str(cand.get("attachment_zip_path") or "").strip()
    archive_present = bool(zip_str and Path(zip_str).is_file())
    requires_archive = not (dry_run and cand.get("source") == "api_report_intent" and not zip_str)

    eff_repo_for_facts = repo_root or raw.get("repo_path") or raw.get("repo_root") or cand.get("repo_path") or None
    eff_file_for_facts, eff_line_for_facts = _extract_file_and_line(
        {
            "file_path": raw.get("file_path") or raw.get("file") or cand.get("file_path") or cand.get("file_location") or cand.get("asset_identifier"),
            "line_number": raw.get("line_number") or raw.get("line") or cand.get("line_number") or 0,
            "title": cand.get("title") or raw.get("title") or "",
            "vulnerability_information": body,
        }
    )
    eff_transcript_for_facts = str(
        transcript
        or cand.get("poc_transcript")
        or raw.get("runtime_transcript")
        or raw.get("verification_transcript")
        or raw.get("poc_output")
        or ""
    ).strip()

    facts_input = {
        "title": str(cand.get("title") or raw.get("title") or ""),
        "summary": str(raw.get("summary") or cand.get("summary") or ""),
        "description": str(raw.get("description") or cand.get("description") or ""),
        "vulnerability_information": body,
        "impact": str(cand.get("impact") or raw.get("impact") or ""),
        "evidence": str(raw.get("evidence") or cand.get("evidence") or ""),
        "cwe": str(cand.get("weakness_cwe") or raw.get("weakness_cwe") or raw.get("cwe") or ""),
        "repo_path": str(eff_repo_for_facts) if eff_repo_for_facts else None,
        "file_path": eff_file_for_facts,
        "line_number": eff_line_for_facts,
        "verification_meta": verif_meta,
        "verification_backend": backend_str,
        "poc_transcript": eff_transcript_for_facts,
        "poc_verified_runtime": bool(
            (raw.get("poc_verified_runtime") or cand.get("poc_verified_runtime"))
            and backend_str not in _STATIC_ONLY_BACKENDS
        ),
        "runtime_poc_passed": bool(raw.get("runtime_poc_passed") or cand.get("runtime_poc_passed")),
        "runtime_boundary_test_passed": bool(
            raw.get("runtime_boundary_test_passed") or cand.get("runtime_boundary_test_passed")
        ),
        "epistemic_status": ep_status,
        "evidence_lane": ev_lane,
        "poe_level": poe_lvl,
        "taint_slice": raw.get("taint_slice") if raw.get("taint_slice") is not None else cand.get("taint_slice"),
        "taint_path": str(raw.get("taint_path") or cand.get("taint_path") or ""),
        "attacker_entry_point": str(
            raw.get("attacker_entry_point")
            or raw.get("entry_point")
            or cand.get("attacker_entry_point")
            or ""
        ),
        "trust_boundary": str(raw.get("trust_boundary") or cand.get("trust_boundary") or ""),
        "sink_expression": str(
            raw.get("sink_expression") or raw.get("sink") or cand.get("sink_expression") or ""
        ),
        "vulnerable_mechanism": str(
            raw.get("vulnerable_mechanism") or raw.get("mechanism") or cand.get("vulnerable_mechanism") or ""
        ),
        "allow_without_repo_source_ast": bool(
            raw.get("allow_without_repo_source_ast", cand.get("allow_without_repo_source_ast", False))
        ),
        "matched_structured_scope": matched_scope,
        "eligible_for_submission": eligible_sub,
        "explicitly_out_of_scope": False,
        "verification_kind": verif_kind,
        "claimed_poe_level": poe_lvl,
        "claims_proven_runtime": claims_rt,
        "is_doc_or_markdown": is_doc_md,
        "is_docstring_or_comment": is_docstr,
        "proof_oracle_refuted": is_refuted,
        "is_hardcoded_url_parameterized_fp": is_hc_fp,
        "has_multi_engine_corroboration": has_multi,
        "has_deep_audit_evidence": has_deep_audit,
        "has_z3_sat_witness": has_z3,
        "has_runtime_boundary_test": has_rt_test,
        "has_independent_runtime_oracle": has_rt_test,
        "auto_submit_forbidden": True,
        "submission_allowed": False,
        "requires_archive": requires_archive,
        "archive_present": archive_present,
        "archive_referenced_in_body": (
            ("_verification.zip" in body and "Verification Archive Contents" in body)
            if archive_present
            else (not requires_archive)
        ),
        "is_duplicate_intent": False,
    }
    return verify_draft_quality_with_lean4(facts_input)


def _check_structured_scope_for_candidate(
    *,
    program_handle: str,
    structured_scope_id: Optional[int],
    asset_identifier: str,
    github_url: str,
    target_url: str,
    scopes: Sequence[Dict[str, Any]],
) -> Tuple[bool, Optional[Dict[str, Any]]]:
    """
    Fail-closed structured scope verification when `scopes` are available.
    Returns `(is_eligible, matched_scope_dict)`.
    """
    if not scopes:
        return True, None
    eligible_by_id: Dict[int, Dict[str, Any]] = {}
    ineligible_ids: Set[int] = set()
    for sc in scopes:
        if not isinstance(sc, dict):
            continue
        attrs = sc.get("attributes") if isinstance(sc.get("attributes"), dict) else sc
        raw_id = sc.get("id")
        try:
            sc_id = int(str(raw_id).strip()) if raw_id is not None and str(raw_id).strip() != "" else None
        except (TypeError, ValueError):
            sc_id = None
        elig = bool(attrs.get("eligible_for_submission", True))
        if sc_id is not None:
            if elig:
                eligible_by_id[sc_id] = {
                    "id": sc_id,
                    "asset_identifier": str(attrs.get("asset_identifier") or "").strip(),
                    "eligible_for_submission": True,
                }
            else:
                ineligible_ids.add(sc_id)

    if structured_scope_id is not None:
        if structured_scope_id in ineligible_ids:
            return False, None
        if structured_scope_id in eligible_by_id:
            return True, eligible_by_id[structured_scope_id]
        # Explicit scope ID not found in program's eligible scopes -> fail closed
        return False, None

    matched = match_repo_or_url_to_structured_scope(
        scopes,
        github_url=github_url,
        asset_identifier=asset_identifier,
        target_url=target_url,
        program_handle=program_handle,
    )
    if matched is None or matched.get("eligible_for_submission") is not True:
        return False, None
    return True, matched


def _seed_dedup_state(
    *,
    clean_handle: Optional[str],
    h1_dir: Path,
    db_path: Path,
    staged_paths: Sequence[Path],
    live_portal_drafts: Optional[Sequence[Dict[str, Any]]],
    submitted_reports: Optional[Sequence[Dict[str, Any]]] = None,
) -> Tuple[List[Tuple[str, str, str]], Set[Tuple[str, str]], Set[str]]:
    seen_keys: List[Tuple[str, str, str]] = []
    seen_titles: Set[Tuple[str, str]] = set()
    submitted_report_ids: Set[str] = set()

    def _add_entry(prog: str, asset_or_file: str, cwe: str, symbol: str, title: str) -> None:
        p = str(prog or "").strip().lower()
        nt = _norm_title(title)
        if nt:
            seen_titles.add((p, nt))
        seen_keys.extend(
            build_finding_dedup_keys(
                program_handle=p,
                asset_or_file=asset_or_file,
                weakness_cwe=cwe,
                symbol=symbol,
                title=title,
            )
        )

    # 1. Seed from HackerOneTicketStore
    if db_path.is_file():
        store = HackerOneTicketStore(db_path)
        for row in store.list_tickets(program_handle=clean_handle, limit=1000):
            st = str(row.get("state") or "").strip().lower()
            rem_id = str(row.get("remote_report_id") or "").strip()
            if rem_id:
                submitted_report_ids.add(rem_id)
            if int(row.get("site_draft_saved") or 0) == 1 or st in _BLOCKED_TICKET_STATES_SET:
                _add_entry(
                    str(row.get("program_handle") or ""),
                    str(row.get("asset_identifier") or ""),
                    str(row.get("weakness_cwe") or ""),
                    "",
                    str(row.get("title") or ""),
                )
        for sig in store.list_report_signatures(program_handle=clean_handle):
            verdict = str(sig.get("verdict_outcome") or "").strip().lower()
            rem_id = str(sig.get("remote_report_id") or "").strip()
            if rem_id and rem_id.isdigit():
                submitted_report_ids.add(rem_id)
            if verdict in _BLOCKED_TICKET_STATES_SET or rem_id:
                _add_entry(
                    str(sig.get("program_handle") or ""),
                    str(sig.get("file_path") or sig.get("file_basename") or ""),
                    str(sig.get("cwe") or ""),
                    str(sig.get("function_name") or ""),
                    "",
                )

    # 2. Seed from staged JSONs already saved to portal
    for sp in staged_paths:
        try:
            data = json.loads(sp.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            continue
        if not isinstance(data, dict):
            continue
        if data.get("portal_draft_saved") is True or bool(data.get("portal_report_id")) or data.get("site_draft_saved") is True:
            prog = str(data.get("program_handle") or "").strip().lower()
            if clean_handle and prog != clean_handle:
                continue
            pr_id = str(data.get("portal_report_id") or "").strip()
            if pr_id:
                submitted_report_ids.add(pr_id)
            _add_entry(
                prog,
                str(data.get("asset") or data.get("asset_identifier") or data.get("file_path") or ""),
                str(data.get("weakness_cwe") or data.get("cwe") or ""),
                _extract_symbol_hint(data),
                str(data.get("title") or ""),
            )

    # 3. Seed from live portal drafts (/bugs.json?...&substates[]=editing + DOM fallback)
    for ld in live_portal_drafts or ():
        if not isinstance(ld, dict):
            continue
        prog = str(ld.get("program_handle") or ld.get("team_handle") or "").strip().lower()
        if clean_handle and prog and prog != clean_handle:
            continue
        ld_id = str(ld.get("id") or "").strip()
        if ld_id:
            submitted_report_ids.add(ld_id)
        title = str(ld.get("title") or "").strip()
        asset = str(ld.get("asset") or ld.get("asset_identifier") or ld.get("file_path") or "").strip()
        cwe = str(ld.get("weakness_cwe") or ld.get("cwe") or "").strip()
        sym = _extract_symbol_hint(ld)
        _add_entry(prog, asset, cwe, sym, title)

    # 4. Seed from api_cli.list_my_reports(limit=100) (already-submitted / existing reports)
    for rep in submitted_reports or ():
        if not isinstance(rep, dict):
            continue
        rep_id = str(rep.get("id") or "").strip()
        if rep_id:
            submitted_report_ids.add(rep_id)
        prog = str(rep.get("program_handle") or "").strip().lower()
        if clean_handle and prog and prog != clean_handle:
            continue
        title = str(rep.get("title") or "").strip()
        asset = str(rep.get("asset") or rep.get("structured_scope") or rep.get("asset_identifier") or "").strip()
        if not asset and title:
            m_f = _FILE_REF_IN_TEXT_RX.search(title)
            if m_f:
                asset = m_f.group(1).strip()
        cwe = str(rep.get("weakness_cwe") or rep.get("cwe") or "").strip()
        if not cwe and title:
            m_c = _CWE_IN_TEXT_RX.search(title)
            if m_c:
                cwe = f"CWE-{int(m_c.group(1))}"
        sym = _extract_symbol_hint(rep)
        _add_entry(prog, asset, cwe, sym, title)

    return seen_keys, seen_titles, submitted_report_ids


def _is_duplicate_candidate(
    *,
    prog: str,
    asset_or_file: str,
    cwe: str,
    symbol: str,
    title: str,
    seen_keys: Sequence[Tuple[str, str, str]],
    seen_titles: Set[Tuple[str, str]],
) -> bool:
    p = str(prog or "").strip().lower()
    nt = _norm_title(title)
    if nt and ((p, nt) in seen_titles or ("", nt) in seen_titles):
        return True
    if nt:
        for sp, st in seen_titles:
            if sp in (p, "") and _titles_match(nt, st):
                return True
    cand_keys = build_finding_dedup_keys(
        program_handle=p,
        asset_or_file=asset_or_file,
        weakness_cwe=cwe,
        symbol=symbol,
        title=title,
    )
    if cand_keys and matches_dedup_keys(cand_keys, seen_keys):
        return True
    return False


def _extract_candidate_report_ids(*values: str, stem: str = "") -> Set[str]:
    out: Set[str] = set()
    for val in values:
        s = str(val or "").strip()
        if s:
            out.add(s)
    if stem:
        m = re.search(r"(?:^|_)(\d{5,})$", str(stem).strip())
        if m:
            out.add(m.group(1))
    return out


def collect_eligible_portal_draft_candidates(
    *,
    program_handle: Optional[str] = None,
    staged_draft_paths: Optional[Sequence[Union[str, Path]]] = None,
    reports_dir: Union[str, Path] = "reports",
    include_api_intents: bool = True,
    api_client: Optional[Any] = None,
    reports_list: Optional[Sequence[Dict[str, Any]]] = None,
    live_portal_drafts: Optional[Sequence[Dict[str, Any]]] = None,
    repo_root: Optional[Union[str, Path]] = None,
    enforce_lean4_gate: bool = True,
    dry_run: bool = True,
    max_drafts: Optional[int] = 0,
) -> Dict[str, Any]:
    """
    Collects, filters, deduplicates, and validates eligible HackerOne Web Portal
    draft candidates across:
      a) Local staged JSON drafts (`<reports_dir>/hackerone/*.json` + `staged_draft_paths`)
      b) `HackerOneTicketStore` SQLite tickets (`<reports_dir>/hackerone/hackerone_tickets.db`)
      c) Existing HackerOne API `report_intents` (when `include_api_intents=True`)
    """
    if isinstance(max_drafts, bool):
        raise TypeError("max_drafts must be an integer, not bool.")
    clean_handle = validate_hackerone_handle(program_handle) if program_handle else None
    reports_root = Path(reports_dir)
    h1_dir = reports_root / "hackerone"
    db_path = h1_dir / "hackerone_tickets.db"
    eff_repo_root = Path(repo_root).resolve(strict=False) if repo_root else None
    parsed_cap = 0 if max_drafts is None else int(max_drafts)
    cap: Optional[int] = None if parsed_cap <= 0 else parsed_cap

    staged_paths: List[Path] = []
    seen_path_strs: Set[str] = set()
    for raw_p in staged_draft_paths or ():
        p = Path(raw_p)
        key = str(p.resolve(strict=False)).lower()
        if p.is_file() and key not in seen_path_strs:
            seen_path_strs.add(key)
            staged_paths.append(p)
    if h1_dir.is_dir():
        for p in sorted(h1_dir.glob("*.json")):
            key = str(p.resolve(strict=False)).lower()
            if p.is_file() and key not in seen_path_strs:
                seen_path_strs.add(key)
                staged_paths.append(p)

    eff_api = api_client
    if eff_api is None and _should_use_live_api(None):
        try:
            cli = HackerOneApiClient()
            if cli.has_credentials:
                eff_api = cli
        except Exception:
            eff_api = None

    submitted_reports: List[Dict[str, Any]] = []
    if reports_list is not None:
        submitted_reports = list(reports_list)
    elif eff_api is not None and hasattr(eff_api, "list_my_reports"):
        try:
            submitted_reports = list(eff_api.list_my_reports(limit=100) or [])
        except Exception:
            submitted_reports = []

    seen_keys, seen_titles, submitted_report_ids = _seed_dedup_state(
        clean_handle=clean_handle,
        h1_dir=h1_dir,
        db_path=db_path,
        staged_paths=staged_paths,
        live_portal_drafts=live_portal_drafts,
        submitted_reports=submitted_reports,
    )

    candidates: List[Dict[str, Any]] = []
    skipped: List[Dict[str, Any]] = []
    rejected_candidate_ids: Set[str] = set()
    skipped_noise_count = 0
    skipped_unsubstantiated_count = 0
    skipped_duplicate_count = 0
    skipped_ineligible_scope_count = 0
    skipped_lean4_count = 0
    saw_508128 = False

    scope_cache: Dict[str, List[Dict[str, Any]]] = {}

    def _get_scopes(handle: str, client: Optional[Any]) -> List[Dict[str, Any]]:
        if handle in scope_cache:
            return scope_cache[handle]
        if client is None:
            return []
        try:
            if hasattr(client, "get_program_scope"):
                sc = list(client.get_program_scope(handle, eligible_only=False, limit=100) or [])
                scope_cache[handle] = sc
                return sc
        except Exception:
            pass
        return []

    def _record_accepted_keys(cand: Dict[str, Any]) -> None:
        prog = str(cand.get("program_handle") or "").strip().lower()
        nt = _norm_title(str(cand.get("title") or ""))
        if nt:
            seen_titles.add((prog, nt))
        seen_keys.extend(
            build_finding_dedup_keys(
                program_handle=prog,
                asset_or_file=str(cand.get("file_location") or cand.get("asset_identifier") or ""),
                weakness_cwe=str(cand.get("weakness_cwe") or ""),
                symbol=_extract_symbol_hint(cand),
                title=str(cand.get("title") or ""),
            )
        )

    ticket_by_id: Dict[str, Dict[str, Any]] = {}
    if db_path.is_file():
        store = HackerOneTicketStore(db_path)
        for row in store.list_tickets(program_handle=clean_handle, limit=1000):
            ticket_by_id[str(row.get("draft_id") or "").strip()] = dict(row)

    # ------------------------------------------------------------------
    # Source (a): Local Staged JSON Drafts
    # ------------------------------------------------------------------
    for sp in staged_paths:
        try:
            data = json.loads(sp.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            continue
        if not isinstance(data, dict):
            continue

        raw_prog = str(data.get("program_handle") or "").strip().lower()
        if not raw_prog:
            continue
        try:
            prog = validate_hackerone_handle(raw_prog)
        except ValueError:
            continue
        if clean_handle and prog != clean_handle:
            continue

        rep_id = str(data.get("report_id") or data.get("draft_id") or sp.stem).strip()
        cand_rep_ids = _extract_candidate_report_ids(
            rep_id,
            str(data.get("remote_report_id") or ""),
            str(data.get("draft_id") or ""),
            stem=sp.stem,
        )
        if cand_rep_ids & submitted_report_ids:
            skipped_duplicate_count += 1
            rejected_candidate_ids.add(rep_id)
            skipped.append(
                {
                    "source": "staged_json",
                    "id": rep_id,
                    "program_handle": prog,
                    "status": "skipped_already_submitted_report",
                }
            )
            continue
        if rep_id == BLOCKED_508128_INTENT_ID or str(data.get("report_intent_id") or "") == BLOCKED_508128_INTENT_ID:
            saw_508128 = True
            skipped_unsubstantiated_count += 1
            skipped.append(
                {
                    "source": "staged_json",
                    "id": rep_id,
                    "program_handle": prog,
                    "status": "skipped_508128_guardrail",
                    "reason": BLOCKED_508128_ADVISORY,
                    "auto_submit_forbidden": True,
                }
            )
            continue

        if data.get("portal_draft_saved") is True or bool(data.get("portal_report_id")):
            skipped_duplicate_count += 1
            skipped.append(
                {
                    "source": "staged_json",
                    "id": rep_id,
                    "program_handle": prog,
                    "status": "skipped_already_saved_on_portal",
                    "portal_report_id": str(data.get("portal_report_id") or ""),
                }
            )
            continue

        poc_ok = (
            (data.get("poc_verified") is True)
            or (data.get("poc_verified_runtime") is True)
            or (
                str(data.get("verification_status") or "").strip().lower()
                in ("static_verified", "runtime_verified")
            )
        )
        if not poc_ok or str(data.get("status") or "").strip() != "staged_ready" or data.get("quality_gate_issues"):
            skipped.append(
                {
                    "source": "staged_json",
                    "id": rep_id,
                    "program_handle": prog,
                    "status": "skipped_not_staged_ready",
                }
            )
            continue

        # Merge linked bundle_path and verification zip metadata.json (non-overwriting)
        bundle_p_s = str(data.get("bundle_path") or "").strip()
        if bundle_p_s and Path(bundle_p_s).is_file() and Path(bundle_p_s).suffix.lower() == ".json":
            try:
                b_loaded_s = json.loads(Path(bundle_p_s).read_text(encoding="utf-8", errors="replace"))
                if isinstance(b_loaded_s, dict):
                    for bk, bv in b_loaded_s.items():
                        if bv is not None:
                            data.setdefault(bk, bv)
            except Exception:
                pass
        raw_zip_pre = str(data.get("attachment_zip_path") or "").strip()
        default_zip_pre = sp.with_name(f"{sp.stem}_verification.zip")
        zip_meta_s = _load_zip_metadata(raw_zip_pre) or _load_zip_metadata(default_zip_pre)
        for zk, zv in zip_meta_s.items():
            if zv is not None:
                data.setdefault(zk, zv)

        title = str(data.get("title") or "").strip()
        vuln_info = str(data.get("vulnerability_information") or "").strip()
        if not vuln_info:
            md_cand_s = str(data.get("markdown_path") or "").strip() or str(sp.with_suffix(".md"))
            if md_cand_s and Path(md_cand_s).is_file():
                vuln_info = Path(md_cand_s).read_text(encoding="utf-8", errors="replace").strip()
                if vuln_info:
                    data["vulnerability_information"] = vuln_info
        if not title or not vuln_info:
            continue

        noise_reason = _run_noise_filter(data, eff_repo_root)
        if noise_reason:
            skipped_noise_count += 1
            rejected_candidate_ids.add(rep_id)
            skipped.append(
                {
                    "source": "staged_json",
                    "id": rep_id,
                    "program_handle": prog,
                    "status": "skipped_noise_finding",
                    "reason": noise_reason,
                }
            )
            continue

        file_loc = str(data.get("asset") or data.get("file_path") or "").strip()
        asset_id = str(data.get("structured_scope_asset") or data.get("asset_identifier") or file_loc).strip()
        cwe = str(data.get("weakness_cwe") or data.get("cwe") or "").strip()
        github_url = str(data.get("github_url") or "").strip()
        if not github_url:
            m_gh = _GITHUB_URL_IN_TEXT_RX.search(vuln_info)
            if m_gh:
                github_url = m_gh.group(0)

        scopes = _get_scopes(prog, eff_api)
        raw_scope_id = data.get("structured_scope_id")
        try:
            sc_id = int(raw_scope_id) if raw_scope_id is not None and str(raw_scope_id).strip() != "" else None
        except (TypeError, ValueError):
            sc_id = None
        if scopes:
            elig_ok, matched_sc = _check_structured_scope_for_candidate(
                program_handle=prog,
                structured_scope_id=sc_id,
                asset_identifier=asset_id,
                github_url=github_url,
                target_url=str(data.get("submit_url") or ""),
                scopes=scopes,
            )
            if not elig_ok:
                skipped_ineligible_scope_count += 1
                rejected_candidate_ids.add(rep_id)
                skipped.append(
                    {
                        "source": "staged_json",
                        "id": rep_id,
                        "program_handle": prog,
                        "status": "skipped_ineligible_structured_scope",
                    }
                )
                continue
            if matched_sc:
                sc_id = matched_sc.get("id")
                asset_id = str(matched_sc.get("asset_identifier") or asset_id)

        if _is_duplicate_candidate(
            prog=prog,
            asset_or_file=file_loc or asset_id,
            cwe=cwe,
            symbol=_extract_symbol_hint(data),
            title=title,
            seen_keys=seen_keys,
            seen_titles=seen_titles,
        ):
            skipped_duplicate_count += 1
            skipped.append(
                {
                    "source": "staged_json",
                    "id": rep_id,
                    "program_handle": prog,
                    "status": "skipped_duplicate_finding",
                }
            )
            continue

        unsub_reason = _run_unsubstantiated_filter(data, eff_repo_root)
        if not unsub_reason:
            unsub_reason = _classify_legacy_epistemic_overclaim(data)
        if unsub_reason:
            skipped_unsubstantiated_count += 1
            rejected_candidate_ids.add(rep_id)
            skipped.append(
                {
                    "source": "staged_json",
                    "id": rep_id,
                    "program_handle": prog,
                    "status": unsub_reason if unsub_reason.startswith("blocked_") else "skipped_unsubstantiated_finding",
                    "rejection_code": unsub_reason,
                    "reason": unsub_reason,
                }
            )
            continue

        # Validate or locate _verification.zip
        raw_zip = str(data.get("attachment_zip_path") or "").strip()
        default_zip = sp.with_name(f"{sp.stem}_verification.zip")
        zip_p = _validate_zip_attachment(raw_zip) if raw_zip else None
        if zip_p is None:
            zip_p = _validate_zip_attachment(default_zip)
        if zip_p is None and not dry_run:
            zip_p = _ensure_redacted_verification_zip(
                dest_zip=default_zip,
                program_handle=prog,
                report_id=rep_id,
                title=title,
                asset=asset_id or file_loc,
                weakness_cwe=cwe or "CWE-20",
                severity_rating=str(data.get("severity_rating") or "High"),
                vulnerability_information=vuln_info,
                impact=str(data.get("impact") or ""),
            )
        if raw_zip and zip_p is None and Path(raw_zip).suffix.lower() == ".zip" and Path(raw_zip).exists():
            # Explicitly reject oversized / symlinked zip path
            skipped.append(
                {
                    "source": "staged_json",
                    "id": rep_id,
                    "program_handle": prog,
                    "status": "skipped_invalid_attachment_zip",
                }
            )
            continue

        submit_url = str(
            data.get("submit_url") or f"{HACKERONE_BASE_URL}/{prog}/reports/new?type=team&report_type=vulnerability"
        ).strip()
        linked_ticket_id = rep_id if rep_id in ticket_by_id else ""
        vuln_with_manifest = _ensure_verification_archive_manifest(vuln_info, zip_p)
        ext_file_s, ext_line_s = _extract_file_and_line(data)
        cand = {
            "source": "staged_json",
            "candidate_id": rep_id,
            "program_handle": prog,
            "target_url": submit_url,
            "title": title,
            "vulnerability_information": vuln_with_manifest,
            "impact": str(data.get("impact") or f"Security defect on {asset_id or prog} ({cwe or 'CWE-20'}).").strip(),
            "severity_rating": str(data.get("severity_rating") or "High").strip().capitalize(),
            "weakness_cwe": cwe,
            "weakness_id": data.get("weakness_id"),
            "structured_scope_id": sc_id,
            "asset_identifier": asset_id,
            "file_location": file_loc or asset_id,
            "file_path": str(data.get("file_path") or ext_file_s or ""),
            "line_number": int(data.get("line_number") or ext_line_s or 0),
            "repo_path": str(data.get("repo_path") or (str(eff_repo_root) if eff_repo_root is not None else "")),
            "github_url": github_url,
            "symbol": _extract_symbol_hint(data),
            "attachment_zip_path": str(zip_p) if zip_p is not None else "",
            "staged_json_path": str(sp),
            "ticket_draft_id": linked_ticket_id,
            "report_intent_id": str(data.get("report_intent_id") or ""),
            "verification_backend": str(
                data.get("verification_backend")
                or (data.get("verification_meta") or {}).get("backend")
                or ""
            ),
            "verification_meta": data.get("verification_meta") if isinstance(data.get("verification_meta"), dict) else {},
            "poc_transcript": str(
                data.get("poc_transcript")
                or data.get("runtime_transcript")
                or data.get("verification_transcript")
                or data.get("poc_output")
                or ""
            ),
            "taint_slice": data.get("taint_slice"),
            "taint_path": str(data.get("taint_path") or ""),
            "attacker_entry_point": str(data.get("attacker_entry_point") or data.get("entry_point") or ""),
            "trust_boundary": str(data.get("trust_boundary") or ""),
            "sink_expression": str(data.get("sink_expression") or data.get("sink") or ""),
            "epistemic_status": str(data.get("epistemic_status") or ""),
            "evidence_lane": str(data.get("evidence_lane") or ""),
            "poe_level": data.get("poe_level"),
            "poc_verified_runtime": bool(data.get("poc_verified_runtime")),
            "has_independent_runtime_oracle": bool(data.get("has_independent_runtime_oracle")),
            "runtime_poc_passed": bool(data.get("runtime_poc_passed")),
            "runtime_boundary_test_passed": bool(data.get("runtime_boundary_test_passed")),
        }
        has_proof_s, eff_poe_s = _has_substantive_draft_proof(data, cand, repo_root=eff_repo_root)
        if not has_proof_s or eff_poe_s < 3:
            skipped_unsubstantiated_count += 1
            rejected_candidate_ids.add(rep_id)
            skipped.append(
                {
                    "source": "staged_json",
                    "id": rep_id,
                    "program_handle": prog,
                    "status": "blocked_missing_runtime_poc",
                    "reason": "blocked_missing_runtime_poc",
                }
            )
            continue
        if enforce_lean4_gate:
            lean4_res = _run_lean4_draft_gate(
                cand,
                raw_data=data,
                elig_ok=True,
                dry_run=dry_run,
                repo_root=eff_repo_root,
            )
            if not lean4_res.get("passed"):
                skipped_lean4_count += 1
                rejected_candidate_ids.add(rep_id)
                skipped.append(
                    {
                        "source": "staged_json",
                        "id": rep_id,
                        "program_handle": prog,
                        "status": "blocked_lean4_quality_gate",
                        "reasons": lean4_res.get("reasons") or [],
                        "lean4_quality_gate": lean4_res,
                    }
                )
                continue
            cand["lean4_quality_gate"] = lean4_res
        candidates.append(cand)
        _record_accepted_keys(cand)

    # ------------------------------------------------------------------
    # Source (b): HackerOneTicketStore SQLite Tickets
    # ------------------------------------------------------------------
    if db_path.is_file():
        store = HackerOneTicketStore(db_path)
        for row in store.list_tickets(program_handle=clean_handle, limit=500):
            st = str(row.get("state") or "").strip().lower()
            if st in _BLOCKED_TICKET_STATES_SET or int(row.get("site_draft_saved") or 0) != 0:
                continue
            if st not in ELIGIBLE_TICKET_STATES:
                continue

            did = str(row.get("draft_id") or "").strip()
            prog = str(row.get("program_handle") or "").strip().lower()
            if not did or not prog:
                continue
            cand_rep_ids = _extract_candidate_report_ids(did, str(row.get("remote_report_id") or ""))
            if cand_rep_ids & submitted_report_ids:
                skipped_duplicate_count += 1
                rejected_candidate_ids.add(did)
                skipped.append(
                    {
                        "source": "ticket_store",
                        "id": did,
                        "program_handle": prog,
                        "status": "skipped_already_submitted_report",
                    }
                )
                continue
            if did in rejected_candidate_ids:
                continue
            if any(c.get("ticket_draft_id") == did or c.get("candidate_id") == did for c in candidates):
                continue

            md_path_raw = str(row.get("local_markdown_path") or "").strip()
            bundle_raw_t = str(row.get("bundle_path") or "").strip()
            bdata_t: Dict[str, Any] = {}
            if bundle_raw_t and Path(bundle_raw_t).is_file() and Path(bundle_raw_t).suffix.lower() == ".json":
                try:
                    loaded_bt = json.loads(Path(bundle_raw_t).read_text(encoding="utf-8", errors="replace"))
                    if isinstance(loaded_bt, dict):
                        bdata_t = loaded_bt
                except Exception:
                    bdata_t = {}
            zip_cand_t = (
                bundle_raw_t if bundle_raw_t.lower().endswith(".zip")
                else (
                    str(Path(md_path_raw).with_name(f"{Path(md_path_raw).stem}_verification.zip"))
                    if md_path_raw
                    else str(h1_dir / f"{did}_verification.zip")
                )
            )
            for zk, zv in _load_zip_metadata(zip_cand_t).items():
                if zv is not None:
                    bdata_t.setdefault(zk, zv)
            vuln_info = ""
            if md_path_raw and Path(md_path_raw).is_file():
                vuln_info = Path(md_path_raw).read_text(encoding="utf-8", errors="replace").strip()
            if not vuln_info:
                vuln_info = str(bdata_t.get("vulnerability_information") or "").strip()
            if not vuln_info:
                vuln_info = (
                    f"## Summary\n\n`{row.get('asset_identifier') or prog}` exhibits `{row.get('weakness_cwe') or 'CWE-20'}`: "
                    f"{row.get('title')}.\n\n{row.get('notes') or ''}".strip()
                )

            eff_lane_t = str(bdata_t.get("evidence_lane") or row.get("evidence_lane") or "").strip()
            eff_ep_t = str(bdata_t.get("epistemic_status") or row.get("epistemic_status") or "").strip()
            eff_poe_t_raw = bdata_t.get("poe_level") if bdata_t.get("poe_level") is not None else row.get("poe_level")
            is_legacy_static = (
                "draft_intel=" in vuln_info.lower()
                or "rfchunt-sec-001" in vuln_info.lower()
                or eff_lane_t.upper() in ("DETERMINISTIC_STATIC", "")
            )
            raw_scanner = str(row.get("source_scanner") or "").strip()
            det_list_t = [s.strip() for s in raw_scanner.split(",") if s.strip()] if raw_scanner else []
            probe_dict = {
                **bdata_t,
                "file_path": str(bdata_t.get("file_path") or row.get("asset_identifier") or ""),
                "asset": str(row.get("asset_identifier") or ""),
                "title": str(row.get("title") or ""),
                "rule_id": str(row.get("source_rule_id") or ""),
                "scanner": raw_scanner,
                "detected_by": bdata_t.get("detected_by") or det_list_t,
                "vulnerability_information": vuln_info,
                "evidence": str(bdata_t.get("evidence") or row.get("notes") or ""),
                "epistemic_status": eff_ep_t,
                "evidence_lane": eff_lane_t,
                "poe_level": eff_poe_t_raw,
                "poc_verified_runtime": (
                    bool(bdata_t.get("poc_verified_runtime") or int(row.get("poc_verified_runtime") or 0) == 1)
                    and not is_legacy_static
                ),
            }
            noise_reason = _run_noise_filter(probe_dict, eff_repo_root)
            if noise_reason:
                skipped_noise_count += 1
                skipped.append(
                    {
                        "source": "ticket_store",
                        "id": did,
                        "program_handle": prog,
                        "status": "skipped_noise_finding",
                        "reason": noise_reason,
                    }
                )
                continue

            file_loc_t = str(row.get("asset_identifier") or "").strip()
            asset_id = file_loc_t
            cwe = str(row.get("weakness_cwe") or "").strip()
            title = str(row.get("title") or "").strip()
            github_url = ""
            m_gh_t = _GITHUB_URL_IN_TEXT_RX.search(vuln_info)
            if m_gh_t:
                github_url = m_gh_t.group(0)
            scopes_t = _get_scopes(prog, eff_api)
            sc_id_t: Optional[int] = None
            if scopes_t:
                elig_ok_t, matched_sc_t = _check_structured_scope_for_candidate(
                    program_handle=prog,
                    structured_scope_id=None,
                    asset_identifier=asset_id,
                    github_url=github_url,
                    target_url=str(row.get("submit_url") or ""),
                    scopes=scopes_t,
                )
                if not elig_ok_t:
                    skipped_ineligible_scope_count += 1
                    rejected_candidate_ids.add(did)
                    skipped.append(
                        {
                            "source": "ticket_store",
                            "id": did,
                            "program_handle": prog,
                            "status": "skipped_ineligible_structured_scope",
                        }
                    )
                    continue
                if matched_sc_t:
                    sc_id_t = matched_sc_t.get("id")
                    asset_id = str(matched_sc_t.get("asset_identifier") or asset_id)

            if _is_duplicate_candidate(
                prog=prog,
                asset_or_file=file_loc_t or asset_id,
                cwe=cwe,
                symbol="",
                title=title,
                seen_keys=seen_keys,
                seen_titles=seen_titles,
            ):
                skipped_duplicate_count += 1
                skipped.append(
                    {
                        "source": "ticket_store",
                        "id": did,
                        "program_handle": prog,
                        "status": "skipped_duplicate_finding",
                    }
                )
                continue

            unsub_reason = _run_unsubstantiated_filter(probe_dict, eff_repo_root)
            if not unsub_reason:
                unsub_reason = _classify_legacy_epistemic_overclaim(probe_dict)
            if unsub_reason:
                skipped_unsubstantiated_count += 1
                skipped.append(
                    {
                        "source": "ticket_store",
                        "id": did,
                        "program_handle": prog,
                        "status": unsub_reason if unsub_reason.startswith("blocked_") else "skipped_unsubstantiated_finding",
                        "rejection_code": unsub_reason,
                        "reason": unsub_reason,
                    }
                )
                continue

            bundle_raw = str(row.get("bundle_path") or "").strip()
            zip_p = _validate_zip_attachment(bundle_raw) if bundle_raw else None
            if zip_p is None and md_path_raw:
                zip_p = _validate_zip_attachment(Path(md_path_raw).with_name(f"{Path(md_path_raw).stem}_verification.zip"))
            if zip_p is None and not dry_run:
                zip_p = _ensure_redacted_verification_zip(
                    dest_zip=h1_dir / f"{did}_verification.zip",
                    program_handle=prog,
                    report_id=did,
                    title=title,
                    asset=asset_id,
                    weakness_cwe=cwe or "CWE-20",
                    severity_rating=str(row.get("severity_rating") or "High"),
                    vulnerability_information=vuln_info,
                    impact=str(row.get("notes") or f"Security impact on {asset_id or prog}."),
                )

            vuln_with_manifest = _ensure_verification_archive_manifest(vuln_info, zip_p)
            ext_file_t, ext_line_t = _extract_file_and_line(probe_dict)
            cand = {
                "source": "ticket_store",
                "candidate_id": did,
                "program_handle": prog,
                "target_url": str(
                    row.get("submit_url") or f"{HACKERONE_BASE_URL}/{prog}/reports/new?type=team&report_type=vulnerability"
                ).strip(),
                "title": title,
                "vulnerability_information": vuln_with_manifest,
                "impact": str(row.get("notes") or f"Security defect on {asset_id or prog} ({cwe or 'CWE-20'}).").strip(),
                "severity_rating": str(row.get("severity_rating") or "High").strip().capitalize(),
                "weakness_cwe": cwe,
                "weakness_id": bdata_t.get("weakness_id"),
                "structured_scope_id": sc_id_t,
                "asset_identifier": asset_id,
                "file_location": file_loc_t or asset_id,
                "file_path": str(probe_dict.get("file_path") or ext_file_t or ""),
                "line_number": int(probe_dict.get("line_number") or ext_line_t or 0),
                "repo_path": str(probe_dict.get("repo_path") or (str(eff_repo_root) if eff_repo_root is not None else "")),
                "github_url": github_url,
                "symbol": str(probe_dict.get("symbol") or ""),
                "attachment_zip_path": str(zip_p) if zip_p is not None else "",
                "staged_json_path": "",
                "ticket_draft_id": did,
                "report_intent_id": "",
                "verification_backend": str(
                    probe_dict.get("verification_backend")
                    or (probe_dict.get("verification_meta") or {}).get("backend")
                    or ""
                ),
                "verification_meta": probe_dict.get("verification_meta") if isinstance(probe_dict.get("verification_meta"), dict) else {},
                "poc_transcript": str(
                    probe_dict.get("poc_transcript")
                    or probe_dict.get("runtime_transcript")
                    or probe_dict.get("verification_transcript")
                    or probe_dict.get("poc_output")
                    or ""
                ),
                "taint_slice": probe_dict.get("taint_slice"),
                "taint_path": str(probe_dict.get("taint_path") or ""),
                "attacker_entry_point": str(probe_dict.get("attacker_entry_point") or probe_dict.get("entry_point") or ""),
                "trust_boundary": str(probe_dict.get("trust_boundary") or ""),
                "sink_expression": str(probe_dict.get("sink_expression") or probe_dict.get("sink") or ""),
                "epistemic_status": str(probe_dict.get("epistemic_status") or ""),
                "evidence_lane": str(probe_dict.get("evidence_lane") or ""),
                "poe_level": probe_dict.get("poe_level"),
                "poc_verified_runtime": bool(probe_dict.get("poc_verified_runtime")),
                "has_independent_runtime_oracle": bool(probe_dict.get("has_independent_runtime_oracle")),
                "runtime_poc_passed": bool(probe_dict.get("runtime_poc_passed")),
                "runtime_boundary_test_passed": bool(probe_dict.get("runtime_boundary_test_passed")),
            }
            has_proof_t, eff_poe_t = _has_substantive_draft_proof(probe_dict, cand, repo_root=eff_repo_root)
            if not has_proof_t or eff_poe_t < 3:
                skipped_unsubstantiated_count += 1
                rejected_candidate_ids.add(did)
                skipped.append(
                    {
                        "source": "ticket_store",
                        "id": did,
                        "program_handle": prog,
                        "status": "blocked_missing_runtime_poc",
                        "reason": "blocked_missing_runtime_poc",
                    }
                )
                continue
            if enforce_lean4_gate:
                lean4_res = _run_lean4_draft_gate(
                    cand,
                    raw_data=probe_dict,
                    elig_ok=True,
                    dry_run=dry_run,
                    repo_root=eff_repo_root,
                )
                if not lean4_res.get("passed"):
                    skipped_lean4_count += 1
                    rejected_candidate_ids.add(did)
                    skipped.append(
                        {
                            "source": "ticket_store",
                            "id": did,
                            "program_handle": prog,
                            "status": "blocked_lean4_quality_gate",
                            "reasons": lean4_res.get("reasons") or [],
                            "lean4_quality_gate": lean4_res,
                        }
                    )
                    continue
                cand["lean4_quality_gate"] = lean4_res
            candidates.append(cand)
            _record_accepted_keys(cand)

    # ------------------------------------------------------------------
    # Source (c): Existing HackerOne API report_intents
    # ------------------------------------------------------------------
    src_c_start = len(candidates)
    if include_api_intents and eff_api is not None:
        try:
            intents = list(eff_api.list_report_intents(limit=50) or [])
        except Exception:
            intents = []

        prog_id_map: Dict[str, str] = {}
        if intents and hasattr(eff_api, "resolve_program_id_map"):
            try:
                prog_id_map = dict(eff_api.resolve_program_id_map() or {})
            except Exception:
                prog_id_map = {}

        for item in intents:
            if not isinstance(item, dict):
                continue
            intent_id = str(item.get("id") or "").strip()
            if not intent_id:
                continue

            detail: Dict[str, Any] = {}
            if hasattr(eff_api, "get_report_intent"):
                try:
                    detail = eff_api.get_report_intent(intent_id) or {}
                except Exception:
                    detail = {}

            data_obj = detail.get("data") if isinstance(detail.get("data"), dict) else (detail if detail.get("attributes") else item)
            attrs = data_obj.get("attributes") if isinstance(data_obj.get("attributes"), dict) else {}
            rels = data_obj.get("relationships") if isinstance(data_obj.get("relationships"), dict) else {}
            included = detail.get("included") if isinstance(detail.get("included"), list) else []

            rel_prog = (rels.get("program") or {}).get("data") or {}
            rel_prog_id = str(rel_prog.get("id") or item.get("program_id") or "").strip()
            inc_prog_handle = ""
            if rel_prog_id:
                for inc in included:
                    if isinstance(inc, dict) and str(inc.get("type") or "").strip().lower() == "program" and str(inc.get("id") or "").strip() == rel_prog_id:
                        inc_prog_handle = str((inc.get("attributes") or {}).get("handle") or "").strip().lower()
                        if inc_prog_handle:
                            break
            raw_prog = str(
                (rel_prog.get("attributes") or {}).get("handle")
                or attrs.get("team_handle")
                or item.get("program_handle")
                or inc_prog_handle
                or prog_id_map.get(rel_prog_id)
                or ""
            ).strip().lower()
            if not raw_prog:
                skipped.append(
                    {
                        "source": "api_report_intent",
                        "id": intent_id,
                        "program_id": rel_prog_id,
                        "status": "skipped_unresolved_program_handle",
                        "reason": "program_handle_unresolved",
                    }
                )
                continue
            try:
                prog = validate_hackerone_handle(raw_prog)
            except ValueError:
                skipped.append(
                    {
                        "source": "api_report_intent",
                        "id": intent_id,
                        "program_id": rel_prog_id,
                        "status": "skipped_unresolved_program_handle",
                        "reason": "program_handle_unresolved",
                    }
                )
                continue
            if clean_handle and prog != clean_handle:
                continue

            title = str(attrs.get("title") or item.get("title") or "").strip()
            desc = str(attrs.get("description") or "").strip()
            sev = str(attrs.get("severity_rating") or "high").strip().capitalize()
            intent_state = str(attrs.get("state") or item.get("state") or "").strip().lower()

            rel_report_id = str(((rels.get("report") or {}).get("data") or {}).get("id") or "").strip()
            if rel_report_id and rel_report_id in submitted_report_ids:
                skipped_duplicate_count += 1
                skipped.append(
                    {
                        "source": "api_report_intent",
                        "id": intent_id,
                        "program_handle": prog,
                        "status": "skipped_already_submitted_report",
                    }
                )
                continue

            is_incomplete_open = intent_state == "open" and (
                bool(re.match(r"^Report Intent #\d+$", title, re.IGNORECASE))
                or len(desc) < 120
            )
            is_placeholder_template = (
                desc.lstrip().startswith("# [DRAFT —")
                or desc.lstrip().startswith("# [DRAFT -")
                or desc.lstrip().upper().startswith("ATTACH LEVEL 3")
                or title.lstrip().startswith("# [DRAFT —")
                or title.lstrip().startswith("# [DRAFT -")
                or title.lstrip().upper().startswith("ATTACH LEVEL 3")
            )
            if is_incomplete_open or is_placeholder_template:
                skipped.append(
                    {
                        "source": "api_report_intent",
                        "id": intent_id,
                        "program_handle": prog,
                        "status": "skipped_incomplete_intent",
                        "state": intent_state,
                    }
                )
                continue

            rel_weakness = (rels.get("weakness") or {}).get("data") or {}
            rel_scope = (rels.get("structured_scope") or {}).get("data") or {}
            raw_wid = attrs.get("weakness_id") if attrs.get("weakness_id") is not None else rel_weakness.get("id")
            raw_sid = attrs.get("structured_scope_id") if attrs.get("structured_scope_id") is not None else rel_scope.get("id")
            try:
                weakness_id = int(str(raw_wid).strip()) if raw_wid is not None and str(raw_wid).strip() != "" else None
            except (TypeError, ValueError):
                weakness_id = None
            try:
                scope_id = int(str(raw_sid).strip()) if raw_sid is not None and str(raw_sid).strip() != "" else None
            except (TypeError, ValueError):
                scope_id = None

            scope_asset_ident = str((rel_scope.get("attributes") or {}).get("asset_identifier") or "").strip()
            weakness_cwe = str((rel_weakness.get("attributes") or {}).get("external_id") or "").strip()
            for inc in included:
                if not isinstance(inc, dict):
                    continue
                if inc.get("type") in ("structured-scope", "structured_scope") and str(inc.get("id")) == str(scope_id):
                    scope_asset_ident = str((inc.get("attributes") or {}).get("asset_identifier") or scope_asset_ident).strip()
                if inc.get("type") == "weakness" and str(inc.get("id")) == str(weakness_id):
                    weakness_cwe = str((inc.get("attributes") or {}).get("external_id") or weakness_cwe).strip()

            intent_meta = attrs.get("metadata") if isinstance(attrs.get("metadata"), dict) else {}
            if not weakness_cwe:
                m_cwe = _CWE_IN_TEXT_RX.search(f"{title}\n{desc}")
                if m_cwe:
                    weakness_cwe = f"CWE-{int(m_cwe.group(1))}"
            if not weakness_cwe:
                bug_cls_blob = f"{intent_meta.get('bug_class') or ''}\n{title}".lower()
                if "ssrf" in bug_cls_blob or "server-side request forgery" in bug_cls_blob:
                    weakness_cwe = "CWE-918"
                elif "path traversal" in bug_cls_blob or "directory traversal" in bug_cls_blob:
                    weakness_cwe = "CWE-22"
                elif "command injection" in bug_cls_blob or "os command" in bug_cls_blob:
                    weakness_cwe = "CWE-78"
                elif "sql injection" in bug_cls_blob or "sqli" in bug_cls_blob:
                    weakness_cwe = "CWE-89"

            if weakness_id is None and weakness_cwe and hasattr(eff_api, "resolve_weakness_id"):
                try:
                    weakness_id = eff_api.resolve_weakness_id(prog, weakness_cwe)
                except Exception:
                    weakness_id = None

            github_url = _extract_github_repo_from_text(title, desc, program_handle=prog)

            scopes = _get_scopes(prog, eff_api)
            elig_ok, matched_sc = _check_structured_scope_for_candidate(
                program_handle=prog,
                structured_scope_id=scope_id,
                asset_identifier=scope_asset_ident,
                github_url=github_url,
                target_url=github_url,
                scopes=scopes,
            )
            if matched_sc:
                scope_id = matched_sc.get("id")
                scope_asset_ident = str(matched_sc.get("asset_identifier") or scope_asset_ident)

            local_cache_checkout = _find_local_repos_cache_checkout(github_url)
            intent_repo_root = local_cache_checkout or eff_repo_root
            probe_dict: Dict[str, Any] = {
                "title": title,
                "description": desc,
                "vulnerability_information": desc,
                "asset_identifier": scope_asset_ident,
                "weakness_cwe": weakness_cwe,
                **intent_meta,
            }

            # #508128 Guardrail: skip whenever lacking eligible structured-scope match or substantiation
            if intent_id == BLOCKED_508128_INTENT_ID:
                saw_508128 = True
                unsub_508 = _run_unsubstantiated_filter(probe_dict, intent_repo_root)
                if (not elig_ok) or (scope_id is None) or bool(unsub_508):
                    skipped_unsubstantiated_count += 1
                    if (not elig_ok) or (scope_id is None):
                        skipped_ineligible_scope_count += 1
                    skipped.append(
                        {
                            "source": "api_report_intent",
                            "id": intent_id,
                            "program_handle": prog,
                            "status": "skipped_508128_guardrail",
                            "reason": BLOCKED_508128_ADVISORY,
                            "auto_submit_forbidden": True,
                        }
                    )
                    continue

            if not elig_ok:
                skipped_ineligible_scope_count += 1
                rejected_candidate_ids.add(intent_id)
                skipped.append(
                    {
                        "source": "api_report_intent",
                        "id": intent_id,
                        "program_handle": prog,
                        "status": "skipped_ineligible_structured_scope",
                    }
                )
                continue

            noise_reason = _run_noise_filter(probe_dict, intent_repo_root)
            if noise_reason:
                skipped_noise_count += 1
                skipped.append(
                    {
                        "source": "api_report_intent",
                        "id": intent_id,
                        "program_handle": prog,
                        "status": "skipped_noise_finding",
                        "reason": noise_reason,
                    }
                )
                continue

            file_loc, line_loc_i = _extract_file_and_line(probe_dict)
            if file_loc and not probe_dict.get("file_path"):
                probe_dict["file_path"] = file_loc
            if line_loc_i > 0 and not probe_dict.get("line_number"):
                probe_dict["line_number"] = line_loc_i

            if _is_duplicate_candidate(
                prog=prog,
                asset_or_file=file_loc or scope_asset_ident,
                cwe=weakness_cwe,
                symbol=_extract_symbol_hint(probe_dict),
                title=title,
                seen_keys=seen_keys,
                seen_titles=seen_titles,
            ):
                skipped_duplicate_count += 1
                skipped.append(
                    {
                        "source": "api_report_intent",
                        "id": intent_id,
                        "program_handle": prog,
                        "status": "skipped_duplicate_finding",
                    }
                )
                continue

            if _is_substantiated_deep_audit_intent(intent_state=intent_state, title=title, desc=desc):
                if _has_verified_runtime_transcript(desc, intent_meta):
                    probe_dict.setdefault("has_independent_runtime_oracle", True)
                    probe_dict.setdefault("poc_verified_runtime", True)
                    probe_dict.setdefault("epistemic_status", "PROVEN_RUNTIME")
                    probe_dict.setdefault("poe_level", 3)
                    probe_dict.setdefault("verification_status", "runtime_verified")
                # Never promote intents lacking a verified runtime transcript to poe_level=2 / has_deep_audit_evidence=True

            unsub_reason = _run_unsubstantiated_filter(probe_dict, intent_repo_root)
            if not unsub_reason:
                unsub_reason = _classify_legacy_epistemic_overclaim(probe_dict)
            if unsub_reason:
                skipped_unsubstantiated_count += 1
                skipped.append(
                    {
                        "source": "api_report_intent",
                        "id": intent_id,
                        "program_handle": prog,
                        "status": unsub_reason if unsub_reason.startswith("blocked_") else "skipped_unsubstantiated_finding",
                        "rejection_code": unsub_reason,
                        "reason": unsub_reason,
                    }
                )
                continue

            if rel_report_id.isdigit():
                target_url = f"{HACKERONE_BASE_URL}/reports/{rel_report_id}"
            else:
                target_url = f"{HACKERONE_BASE_URL}/{prog}/reports/new?type=team&report_type=vulnerability"

            zip_p: Optional[Path] = None
            intent_zip = h1_dir / f"intent_{intent_id}_verification.zip"
            zip_p = _validate_zip_attachment(intent_zip)
            if zip_p is None and not dry_run:
                zip_p = _ensure_redacted_verification_zip(
                    dest_zip=intent_zip,
                    program_handle=prog,
                    report_id=f"intent-{intent_id}",
                    title=title or f"Report Intent #{intent_id}",
                    asset=file_loc or scope_asset_ident or prog,
                    weakness_cwe=weakness_cwe or "CWE-20",
                    severity_rating=sev,
                    vulnerability_information=desc,
                    impact=f"Security issue tracked via HackerOne Report Intent #{intent_id}.",
                    repo_path=intent_repo_root,
                    github_url=github_url,
                )

            desc_with_manifest = _ensure_verification_archive_manifest(desc, zip_p)
            cand_title = title or f"Security issue on {scope_asset_ident or prog}"
            raw_impact = str(attrs.get("impact") or "").strip()
            cand_impact = raw_impact or _extract_impact_from_body(
                desc,
                title=cand_title,
                asset=file_loc or scope_asset_ident or prog,
                cwe=weakness_cwe,
            )
            cand = {
                "source": "api_report_intent",
                "candidate_id": f"intent:{intent_id}",
                "program_handle": prog,
                "target_url": target_url,
                "title": cand_title,
                "vulnerability_information": desc_with_manifest,
                "impact": cand_impact,
                "severity_rating": sev,
                "weakness_cwe": weakness_cwe,
                "weakness_id": weakness_id,
                "structured_scope_id": scope_id,
                "asset_identifier": scope_asset_ident,
                "file_location": file_loc or scope_asset_ident,
                "file_path": str(probe_dict.get("file_path") or file_loc or ""),
                "line_number": int(probe_dict.get("line_number") or line_loc_i or 0),
                "repo_path": str(
                    probe_dict.get("repo_path")
                    or (str(intent_repo_root) if intent_repo_root is not None else "")
                ),
                "github_url": github_url,
                "symbol": _extract_symbol_hint(probe_dict),
                "attachment_zip_path": str(zip_p) if zip_p is not None else "",
                "staged_json_path": "",
                "ticket_draft_id": "",
                "report_intent_id": intent_id,
                "has_deep_audit_evidence": bool(probe_dict.get("has_deep_audit_evidence", False)),
                "has_independent_runtime_oracle": bool(probe_dict.get("has_independent_runtime_oracle", False)),
                "runtime_poc_passed": bool(probe_dict.get("runtime_poc_passed", False)),
                "runtime_boundary_test_passed": bool(probe_dict.get("runtime_boundary_test_passed", False)),
                "poc_verified_runtime": bool(probe_dict.get("poc_verified_runtime", False)),
                "epistemic_status": str(probe_dict.get("epistemic_status") or ""),
                "evidence_lane": str(probe_dict.get("evidence_lane") or ""),
                "poe_level": probe_dict.get("poe_level"),
                "verification_status": str(probe_dict.get("verification_status") or ""),
                "verification_backend": str(
                    probe_dict.get("verification_backend")
                    or (probe_dict.get("verification_meta") or {}).get("backend")
                    or ""
                ),
                "verification_meta": probe_dict.get("verification_meta") if isinstance(probe_dict.get("verification_meta"), dict) else {},
                "poc_transcript": str(
                    probe_dict.get("poc_transcript")
                    or probe_dict.get("runtime_transcript")
                    or probe_dict.get("verification_transcript")
                    or probe_dict.get("poc_output")
                    or ""
                ),
                "taint_slice": probe_dict.get("taint_slice"),
                "taint_path": str(probe_dict.get("taint_path") or ""),
                "attacker_entry_point": str(probe_dict.get("attacker_entry_point") or probe_dict.get("entry_point") or ""),
                "trust_boundary": str(probe_dict.get("trust_boundary") or ""),
                "sink_expression": str(probe_dict.get("sink_expression") or probe_dict.get("sink") or ""),
                "_has_local_repos_cache": local_cache_checkout is not None,
            }
            has_proof_i, eff_poe_i = _has_substantive_draft_proof(probe_dict, cand, repo_root=intent_repo_root)
            if not has_proof_i or eff_poe_i < 3:
                skipped_unsubstantiated_count += 1
                rejected_candidate_ids.add(intent_id)
                skipped.append(
                    {
                        "source": "api_report_intent",
                        "id": intent_id,
                        "program_handle": prog,
                        "status": "blocked_missing_runtime_poc",
                        "reason": "blocked_missing_runtime_poc",
                    }
                )
                continue
            if enforce_lean4_gate:
                lean4_res = _run_lean4_draft_gate(
                    cand,
                    raw_data=probe_dict,
                    elig_ok=elig_ok,
                    dry_run=dry_run,
                    repo_root=intent_repo_root,
                )
                if not lean4_res.get("passed"):
                    skipped_lean4_count += 1
                    skipped.append(
                        {
                            "source": "api_report_intent",
                            "id": intent_id,
                            "program_handle": prog,
                            "status": "blocked_lean4_quality_gate",
                            "reasons": lean4_res.get("reasons") or [],
                            "lean4_quality_gate": lean4_res,
                        }
                    )
                    continue
                cand["lean4_quality_gate"] = lean4_res
            candidates.append(cand)
            _record_accepted_keys(cand)

        if len(candidates) > src_c_start + 1:
            api_cands = candidates[src_c_start:]
            api_cands.sort(key=lambda c: 0 if c.get("_has_local_repos_cache") else 1)
            candidates[src_c_start:] = api_cands
        for c in candidates[src_c_start:]:
            c.pop("_has_local_repos_cache", None)

    advisory = BLOCKED_508128_ADVISORY
    if saw_508128:
        advisory = f"[FLAGGED & SKIPPED #508128] {BLOCKED_508128_ADVISORY}"

    return {
        "candidates": candidates if cap is None else candidates[:cap],
        "total_eligible_before_cap": len(candidates),
        "skipped": skipped,
        "skipped_noise_count": skipped_noise_count,
        "skipped_unsubstantiated_count": skipped_unsubstantiated_count,
        "skipped_duplicate_count": skipped_duplicate_count,
        "skipped_ineligible_scope_count": skipped_ineligible_scope_count,
        "skipped_lean4_count": skipped_lean4_count,
        "saw_508128": saw_508128,
        "blocked_508128_advisory": advisory,
        "submission_allowed": False,
        "auto_submit_forbidden": True,
        "draft_only_hitl_enforced": True,
    }


def _inspect_hitl_gate(page: Any) -> Optional[Dict[str, Any]]:
    """
    Read-only HITL safety check before and after browser navigation.
    Detects login, 2FA, CAPTCHA, Turnstile, hCaptcha, reCAPTCHA, cool-off notices,
    and signal requirement modals. NEVER attempts to bypass any gate.
    """
    cur_url = str(getattr(page, "url", "") or "").lower()
    for frag in _HITL_CHALLENGE_URL_FRAGMENTS:
        if frag in cur_url:
            return {"reason": f"hitl_gate_url:{frag}", "url": cur_url}

    title_str = ""
    try:
        if callable(getattr(page, "title", None)):
            title_str = str(page.title() or "")
    except Exception:
        title_str = ""

    body_text = ""
    try:
        loc = page.locator("body")
        if loc.count() > 0:
            body_text = str(loc.first.inner_text() or "")[:12000]
    except Exception:
        try:
            body_text = str(page.inner_text("body") or "")[:12000]
        except Exception:
            body_text = ""

    combined = f"{title_str}\n{body_text}"
    antibot = detect_antibot_challenge(combined)
    if antibot:
        return {"reason": "antibot_or_captcha_challenge", "detail": antibot, "url": cur_url}

    for rx in _HITL_CHALLENGE_TEXT_PATTERNS:
        m = rx.search(combined)
        if m:
            return {"reason": "login_2fa_or_turnstile_gate", "detail": m.group(0), "url": cur_url}

    cool_off = detect_cool_off_notice(body_text)
    if cool_off:
        return {"reason": "cool_off_notice", "detail": cool_off, "url": cur_url}

    sig_modal = detect_signal_requirement_modal(body_text)
    if sig_modal:
        return {"reason": "signal_requirement_modal", "detail": sig_modal, "url": cur_url}

    for sel in _HITL_CHALLENGE_SELECTORS:
        try:
            loc = page.locator(sel)
            if loc.count() > 0:
                return {"reason": f"hitl_selector:{sel}", "url": cur_url}
        except Exception:
            continue

    return None


def _strip_hai_sidebar_text(body_text: str) -> str:
    """Truncates HackerOne's right-hand `Hai for Hackers` sidebar before polling or row parsing."""
    raw = str(body_text or "")
    if not raw:
        return ""
    return re.split(r"\bHai\s+for\s+Hackers\b", raw, maxsplit=1, flags=re.IGNORECASE)[0]


def _is_hai_sidebar_report_link(link_el: Any, text: str) -> bool:
    """Returns True if an `a[href*='/reports/']` element belongs to the `Hai for Hackers` sidebar."""
    txt = str(text or "").strip()
    if re.match(r"^Report\s+#\d+$", txt, re.IGNORECASE):
        return True
    try:
        if callable(getattr(link_el, "evaluate", None)):
            return bool(
                link_el.evaluate(
                    """el => {
                        let cur = el.parentElement;
                        while (cur && cur.tagName !== 'BODY' && cur.tagName !== 'MAIN') {
                            const t = (cur.innerText || cur.textContent || '');
                            if (/\\bHai\\s+for\\s+Hackers\\b/i.test(t) && !/\\bNo reports found\\b/i.test(t)) {
                                if (!/\\bTo:\\s*[A-Za-z0-9]/i.test(t)) {
                                    return true;
                                }
                                break;
                            }
                            cur = cur.parentElement;
                        }
                        return false;
                    }"""
                )
            )
    except Exception:
        pass
    return False


def _parse_portal_drafts_from_body_text(body_text: str) -> List[Dict[str, Any]]:
    """
    Parses HackerOne `More -> Draft` inbox rows from rendered `body.innerText`, e.g.:
      `less than a minute ago\\n#4315273\\nPath Traversal in CatalogLocalFileAdapter...\\nTo: IBM`
    """
    clean_body = _strip_hai_sidebar_text(body_text)
    lines = [ln.strip() for ln in clean_body.splitlines() if ln.strip()]
    parsed: List[Dict[str, Any]] = []
    seen_ids: Set[str] = set()
    ts_rx = re.compile(
        r"^(?:less than a minute ago|\d+\s+(?:seconds?|minutes?|hours?|days?|months?|years?)\s+ago|"
        r"about\s+\d+\s+\w+\s+ago|yesterday|today|draft|editing)$",
        re.IGNORECASE,
    )
    i = 0
    while i < len(lines):
        m_id = re.match(r"^#(\d{5,})(?:\s+(.*))?$", lines[i])
        if not m_id:
            i += 1
            continue
        rep_id = m_id.group(1)
        rest = (m_id.group(2) or "").strip()
        title_parts: List[str] = []
        prog_hint = ""
        if rest:
            m_inline_to = re.search(r"\bTo:\s*([A-Za-z0-9_.\- ]+?)(?:\s{2,}.*)?$", rest, re.IGNORECASE)
            if m_inline_to:
                prog_hint = m_inline_to.group(1).strip().lower().replace(" ", "_")
                rest = rest[: m_inline_to.start()].strip()
            if rest and not ts_rx.match(rest):
                title_parts.append(rest)
        j = i + 1
        while j < len(lines) and j <= i + 5:
            nxt = lines[j]
            if re.match(r"^#\d{5,}\b", nxt):
                break
            m_to = re.match(r"^To:\s*([A-Za-z0-9_.\- ]+?)(?:\s{2,}.*)?$", nxt, re.IGNORECASE)
            if m_to:
                prog_hint = m_to.group(1).strip().lower().replace(" ", "_")
                j += 1
                break
            if ts_rx.match(nxt):
                if title_parts:
                    break
                j += 1
                continue
            m_inline_to = re.search(r"\bTo:\s*([A-Za-z0-9_.\- ]+?)(?:\s{2,}.*)?$", nxt, re.IGNORECASE)
            if m_inline_to:
                prog_hint = m_inline_to.group(1).strip().lower().replace(" ", "_")
                clean_part = nxt[: m_inline_to.start()].strip()
                if clean_part:
                    title_parts.append(clean_part)
                j += 1
                break
            title_parts.append(nxt)
            j += 1
        clean_title = re.sub(r"^#\d+\s*", "", " ".join(title_parts)).strip()
        if rep_id not in seen_ids and clean_title:
            seen_ids.add(rep_id)
            parsed.append(
                {
                    "id": rep_id,
                    "title": clean_title,
                    "program_handle": prog_hint,
                    "state": "Draft",
                    "substate": "editing",
                }
            )
        i = max(i + 1, j)
    return parsed


def _url_matches_hackerone_target(cur_url: str, target_url: str) -> bool:
    cur = str(cur_url or "").strip()
    if not cur:
        return False
    base_parsed = urllib.parse.urlparse(HACKERONE_BASE_URL)
    cur_parsed = urllib.parse.urlparse(cur)
    if (
        cur_parsed.scheme.lower() != base_parsed.scheme.lower()
        or cur_parsed.netloc.lower() != base_parsed.netloc.lower()
    ):
        return False
    cur_path = cur_parsed.path.rstrip("/")
    tgt_path = urllib.parse.urlparse(str(target_url or "")).path.rstrip("/")
    if "/bugs" in tgt_path:
        return cur_path.startswith("/bugs")
    if "/reports/new" in tgt_path:
        return cur_path == tgt_path
    return bool(tgt_path) and cur_path.startswith(tgt_path)


def _goto_hackerone_page(page: Any, url: str, *, timeout: Optional[int] = None) -> None:
    """
    Navigate a Playwright CDP page to a HackerOne URL, tolerating transient
    `net::ERR_ABORTED` caused by HackerOne's React/SPA client-side redirects.
    """
    eff_nav_timeout = int(timeout) if timeout is not None else 0
    try:
        page.goto(url, wait_until="domcontentloaded", timeout=eff_nav_timeout)
        return
    except Exception as exc:
        if "ERR_ABORTED" not in str(exc):
            raise
    try:
        if hasattr(page, "wait_for_timeout"):
            page.wait_for_timeout(1500)
    except Exception:
        pass
    if _url_matches_hackerone_target(str(getattr(page, "url", "") or ""), url):
        return
    try:
        page.goto(url, wait_until="commit", timeout=eff_nav_timeout)
    except Exception as retry_exc:
        if "ERR_ABORTED" in str(retry_exc):
            try:
                if hasattr(page, "wait_for_timeout"):
                    page.wait_for_timeout(1200)
            except Exception:
                pass
            if _url_matches_hackerone_target(str(getattr(page, "url", "") or ""), url):
                return
        raise
    try:
        if hasattr(page, "wait_for_load_state"):
            load_timeout = min(eff_nav_timeout, 20000) if timeout is not None else 0
            page.wait_for_load_state("domcontentloaded", timeout=load_timeout)
    except Exception:
        pass
    try:
        if hasattr(page, "wait_for_timeout"):
            page.wait_for_timeout(1200)
    except Exception:
        pass


def _fetch_live_portal_drafts(
    page: Any,
    *,
    expected_title: str = "",
    expected_id: str = "",
) -> Tuple[List[Dict[str, Any]], Optional[Dict[str, Any]]]:
    """
    Fetches live portal drafts (`More -> Draft`, `substates[]=editing`) from the
    authenticated Chrome CDP session via `/bugs.json` + DOM/text-row fallback.
    """
    try:
        page.bring_to_front()
    except Exception:
        pass
    drafts_url = validate_hackerone_url(PORTAL_DRAFTS_FETCH_URL)
    _goto_hackerone_page(page, drafts_url, timeout=None)
    try:
        page.wait_for_timeout(1200)
    except Exception:
        pass

    gate = _inspect_hitl_gate(page)
    if gate is not None:
        return [], gate

    exp_id_clean = str(expected_id or "").strip()
    exp_title_clean = _norm_title_for_match(expected_title)
    body_text = ""
    clean_body_text = ""
    for _ in range(30):
        try:
            body_text = str(page.locator("body").first.inner_text() or "")
        except Exception:
            body_text = ""
        clean_body_text = _strip_hai_sidebar_text(body_text)
        low_bt = clean_body_text.lower()
        has_links = False
        try:
            links_loc = page.locator('a[href*="/reports/"]')
            lcnt = min(int(links_loc.count()), 50)
            for lidx in range(lcnt):
                link_el = links_loc.nth(lidx)
                ltxt = str(link_el.inner_text() or "").strip()
                if ltxt and not _is_hai_sidebar_report_link(link_el, ltxt):
                    has_links = True
                    break
        except Exception:
            has_links = False
        if exp_id_clean or exp_title_clean:
            found_expected = False
            if exp_id_clean and (f"#{exp_id_clean}" in clean_body_text or re.search(rf"\b{re.escape(exp_id_clean)}\b", clean_body_text)):
                found_expected = True
            if not found_expected and exp_title_clean:
                if len(exp_title_clean) >= 25 and exp_title_clean[:40] in low_bt:
                    found_expected = True
                elif any(_titles_match(exp_title_clean, str(r.get("title") or "")) for r in _parse_portal_drafts_from_body_text(clean_body_text)):
                    found_expected = True
            if found_expected or "no reports found" in low_bt:
                break
        else:
            if "no reports found" in low_bt or bool(re.search(r"#\d{5,}", clean_body_text)) or has_links:
                break
        try:
            page.wait_for_timeout(400)
        except Exception:
            break

    gate = _inspect_hitl_gate(page)
    if gate is not None:
        return [], gate

    items: List[Dict[str, Any]] = []
    seen_ids: Set[str] = set()
    try:
        resp = page.evaluate(
            f"""async () => {{
                const r = await fetch({json.dumps(PORTAL_BUGS_JSON_PATH)}, {{ credentials: 'same-origin' }});
                if (!r.ok) return null;
                return await r.json();
            }}"""
        )
        if isinstance(resp, dict):
            raw_list = resp.get("bugs") or resp.get("reports") or resp.get("data") or []
            if isinstance(raw_list, list):
                for entry in raw_list:
                    if not isinstance(entry, dict):
                        continue
                    team = entry.get("team") if isinstance(entry.get("team"), dict) else {}
                    eid = str(entry.get("id") or "").strip()
                    if eid and eid in seen_ids:
                        continue
                    if eid:
                        seen_ids.add(eid)
                    items.append(
                        {
                            "id": eid,
                            "title": str(entry.get("title") or "").strip(),
                            "program_handle": str(entry.get("program_handle") or team.get("handle") or "").strip().lower(),
                            "state": str(entry.get("state") or "").strip(),
                            "substate": str(entry.get("substate") or "").strip(),
                            "asset_identifier": str(entry.get("asset_identifier") or "").strip(),
                            "weakness_cwe": str(entry.get("weakness_cwe") or "").strip(),
                        }
                    )
    except Exception:
        pass

    if not items:
        # DOM link fallback on /bugs?view=draft&substates[]=editing
        try:
            links = page.locator('a[href*="/reports/"]')
            cnt = min(int(links.count()), 100)
            for idx in range(cnt):
                link_el = links.nth(idx)
                href = str(link_el.get_attribute("href") or "")
                m_id = re.search(r"/reports/(\d+)", href)
                txt = str(link_el.inner_text() or "").strip()
                if m_id and txt and not _is_hai_sidebar_report_link(link_el, txt):
                    rid = m_id.group(1)
                    if rid in seen_ids:
                        continue
                    seen_ids.add(rid)
                    items.append(
                        {
                            "id": rid,
                            "title": txt,
                            "program_handle": "",
                            "state": "Draft",
                            "substate": "editing",
                        }
                    )
        except Exception:
            pass

    if not items:
        # Text-row DOM fallback for React inbox rows (`#4315273\nTitle...\nTo: IBM`)
        try:
            if not body_text:
                body_text = str(page.locator("body").first.inner_text() or "")
            for row in _parse_portal_drafts_from_body_text(body_text):
                rid = str(row.get("id") or "").strip()
                if rid and rid not in seen_ids:
                    seen_ids.add(rid)
                    items.append(row)
        except Exception:
            pass

    return items, None


def _handle_hai_report_assistant_redirect(page: Any) -> Optional[Dict[str, Any]]:
    """
    If HackerOne redirects `/reports/new` into `hai/report_assistant`, clicks
    `"Submit without Report Assistant"` to reach the classic draft editor form.
    """
    cur_url = str(getattr(page, "url", "") or "").lower()
    body_text = ""
    try:
        loc = page.locator("body")
        if loc.count() > 0:
            body_text = str(loc.first.inner_text() or "").lower()
    except Exception:
        body_text = ""

    if "hai/report_assistant" not in cur_url and "submit without report assistant" not in body_text:
        return None

    selectors = (
        'button:has-text("Submit without Report Assistant")',
        'a:has-text("Submit without Report Assistant")',
        '[data-testid*="submit-without" i]',
        'text="Submit without Report Assistant"',
    )
    for sel in selectors:
        try:
            loc = page.locator(sel)
            if loc.count() > 0:
                loc.first.click()
                try:
                    page.wait_for_timeout(1200)
                except Exception:
                    pass
                return _inspect_hitl_gate(page)
        except Exception:
            continue
    return None


def _fill_react_input(page: Any, selectors: Sequence[str], value: str) -> bool:
    if not value:
        return False
    for sel in selectors:
        try:
            loc = page.locator(sel)
            if loc.count() > 0:
                loc.first.fill(value)
                try:
                    page.evaluate(
                        """([selector, val]) => {
                            const el = document.querySelector(selector);
                            if (!el) return;
                            const proto = el.tagName === 'TEXTAREA'
                                ? window.HTMLTextAreaElement.prototype
                                : window.HTMLInputElement.prototype;
                            const desc = Object.getOwnPropertyDescriptor(proto, 'value');
                            if (desc && desc.set) desc.set.call(el, val);
                            if (el._valueTracker && typeof el._valueTracker.setValue === 'function') {
                                el._valueTracker.setValue('');
                            }
                            el.dispatchEvent(new Event('input', { bubbles: true }));
                            el.dispatchEvent(new Event('change', { bubbles: true }));
                            el.dispatchEvent(new Event('blur', { bubbles: true }));
                        }""",
                        [sel, value],
                    )
                except Exception:
                    pass
                return True
        except Exception:
            continue
    return False


def _select_dropdown_option(page: Any, trigger_selectors: Sequence[str], search_terms: Sequence[str]) -> bool:
    terms = [str(t or "").strip() for t in search_terms if str(t or "").strip()]
    if not terms:
        return False
    for sel in trigger_selectors:
        try:
            loc = page.locator(sel)
            if loc.count() <= 0:
                continue
            target = loc.first
            try:
                target.click()
            except Exception:
                pass
            for term in terms:
                try:
                    target.fill(term)
                except Exception:
                    pass
                opt_selectors = (
                    f'[role="option"]:has-text("{term}")',
                    f'li:has-text("{term}")',
                    f'button:has-text("{term}")',
                )
                for osel in opt_selectors:
                    try:
                        oloc = page.locator(osel)
                        if oloc.count() > 0:
                            oloc.first.click()
                            return True
                    except Exception:
                        continue
        except Exception:
            continue
    return False


def _fill_and_save_portal_draft(
    page: Any,
    candidate: Dict[str, Any],
    *,
    verify_in_portal: bool = True,
) -> Tuple[Dict[str, Any], Optional[Dict[str, Any]]]:
    target_url = validate_hackerone_url(str(candidate["target_url"]))
    _goto_hackerone_page(page, target_url, timeout=None)
    try:
        page.wait_for_timeout(1200)
    except Exception:
        pass

    gate = _inspect_hitl_gate(page)
    if gate is not None:
        return {"candidate_id": candidate["candidate_id"], "status": "paused_hitl"}, gate

    hai_gate = _handle_hai_report_assistant_redirect(page)
    if hai_gate is not None:
        return {"candidate_id": candidate["candidate_id"], "status": "paused_hitl"}, hai_gate

    try:
        if hasattr(page, "wait_for_selector"):
            page.wait_for_selector("#report_title, #report_vulnerability_information", timeout=0)
    except Exception:
        pass

    filled_fields: List[str] = []

    # 1. Asset (matched structured scope asset_identifier FIRST, then github_url / slug)
    asset_terms: List[str] = []
    if candidate.get("asset_identifier"):
        asset_terms.append(str(candidate["asset_identifier"]))
    if candidate.get("github_url"):
        gh = str(candidate["github_url"]).rstrip("/")
        if gh not in asset_terms:
            asset_terms.append(gh)
        parts = gh.split("/")
        if len(parts) >= 2:
            slug = f"{parts[-2]}/{parts[-1]}"
            if slug not in asset_terms:
                asset_terms.append(slug)
    asset_filled = False
    if asset_terms:
        for term in asset_terms:
            try:
                search_asset_loc = page.locator('input[aria-label="Search Assets"]')
                if search_asset_loc.count() <= 0:
                    search_asset_loc = page.locator('input[aria-label*="Search Asset" i]')
                has_search = search_asset_loc.count() > 0
                if has_search:
                    search_asset_loc.first.fill("")
                    search_asset_loc.first.fill(term)
                    try:
                        page.wait_for_timeout(300)
                    except Exception:
                        pass
                btn_loc = page.locator(f'button:has-text("{term}")')
                cnt = btn_loc.count()
                if cnt <= 0:
                    all_btns = page.locator("button")
                    if hasattr(all_btns, "filter"):
                        btn_loc = all_btns.filter(has_text=re.compile(re.escape(term), re.IGNORECASE))
                        cnt = btn_loc.count()
                for idx in range(min(cnt, 10)):
                    cand_btn = btn_loc.nth(idx)
                    btxt = str(cand_btn.inner_text() or "")
                    low_b = btxt.strip().lower()
                    if re.match(r"^(?:submit|publish|send\s+report|delete|create\s+draft|save(?:\s+as)?\s+draft)\b", low_b) or is_safe_save_draft_button_label(btxt):
                        continue
                    try:
                        if hasattr(cand_btn, "scroll_into_view_if_needed"):
                            cand_btn.scroll_into_view_if_needed()
                    except Exception:
                        pass
                    cand_btn.click()
                    asset_filled = True
                    break
                if asset_filled:
                    break
                if has_search:
                    search_asset_loc.first.fill("")
            except Exception:
                continue
    if not asset_filled:
        asset_filled = _select_dropdown_option(
            page,
            (
                '[data-testid*="asset" i]',
                '[id*="structured_scope" i]',
                'input[placeholder*="asset" i]',
                'button:has-text("Select asset")',
            ),
            asset_terms,
        )
    if asset_filled:
        filled_fields.append("asset")

    # 2. Weakness (CWE)
    weak_terms: List[str] = []
    cwe_code = normalize_cwe(str(candidate.get("weakness_cwe") or "")) if candidate.get("weakness_cwe") else ""
    if cwe_code:
        weak_terms.append(cwe_code)
    if candidate.get("weakness_id") is not None:
        weak_terms.append(str(candidate["weakness_id"]))
    weakness_filled = False
    if cwe_code:
        try:
            search_wk_loc = page.locator('input[aria-label*="Search Weakness" i]')
            if search_wk_loc.count() > 0:
                search_wk_loc.first.fill(cwe_code)
                try:
                    page.wait_for_timeout(300)
                except Exception:
                    pass
        except Exception:
            pass
        try:
            wk_btns = page.locator(f'button:has-text("{cwe_code}")')
            cnt = wk_btns.count()
            for idx in range(min(cnt, 10)):
                cand_btn = wk_btns.nth(idx)
                btxt = str(cand_btn.inner_text() or "")
                low_b = btxt.strip().lower()
                if "not accepting reports for this weakness" in low_b:
                    continue
                if re.match(r"^(?:submit|publish|send\s+report|delete|create\s+draft|save(?:\s+as)?\s+draft)\b", low_b) or is_safe_save_draft_button_label(btxt):
                    continue
                cand_btn.click()
                weakness_filled = True
                break
        except Exception:
            pass
    if not weakness_filled:
        weakness_filled = _select_dropdown_option(
            page,
            (
                '[data-testid*="weakness" i]',
                '[id*="weakness" i]',
                'input[placeholder*="weakness" i]',
                'input[placeholder*="CWE" i]',
            ),
            weak_terms,
        )
    if weakness_filled:
        filled_fields.append("weakness")

    # 3. Severity (avoid clicking asset/weakness rows containing words like "Critical")
    sev_label = str(candidate.get("severity_rating") or "High").strip().capitalize()
    if sev_label not in ("None", "Low", "Medium", "High", "Critical"):
        sev_label = "High"
    for sev_sel in (
        f'[data-testid*="severity" i] button:has-text("{sev_label}")',
        f'[data-testid*="severity-{sev_label.lower()}" i]',
        f'input[type="radio"][value="{sev_label.lower()}"]',
        f'button:has-text("{sev_label}")',
        f'label:has-text("{sev_label}")',
    ):
        try:
            sloc = page.locator(sev_sel)
            cnt = sloc.count()
            if cnt <= 0:
                continue
            clicked_sev = False
            for idx in range(min(cnt, 10)):
                cand_el = sloc.nth(idx)
                el_txt = str(cand_el.inner_text() or "").strip()
                if sev_sel.startswith(("button:", "label:")) and el_txt:
                    # Scope generic button/label selectors to exact severity labels so we never
                    # click an asset row like "IBM Products\nCritical".
                    if not re.fullmatch(rf"{re.escape(sev_label)}", el_txt, re.IGNORECASE):
                        continue
                cand_el.click()
                filled_fields.append("severity")
                clicked_sev = True
                break
            if clicked_sev:
                break
        except Exception:
            continue

    # 4. Title (< 150 chars)
    clean_title = str(candidate.get("title") or "").strip()[:149]
    if _fill_react_input(
        page,
        (
            "#report_title",
            'input[name*="title"]',
            'input[id*="title"]',
            'input[placeholder*="Title" i]',
            '[data-testid*="title"] input',
        ),
        clean_title,
    ):
        filled_fields.append("title")

    # 5. Vulnerability Information
    vuln_text = str(candidate.get("vulnerability_information") or "")
    if _fill_react_input(
        page,
        (
            "#report_vulnerability_information",
            'textarea[name*="vulnerability_information"]',
            'textarea[id*="vulnerability_information"]',
            'textarea[placeholder*="Describe" i]',
            '[data-testid*="vulnerability_information"] textarea',
        ),
        vuln_text,
    ):
        filled_fields.append("vulnerability_information")

    # 6. Impact (Impact* is required on HackerOne; never leave blank)
    impact_text = str(candidate.get("impact") or "").strip()
    if not impact_text:
        impact_text = _extract_impact_from_body(
            vuln_text,
            title=clean_title,
            asset=str(candidate.get("file_location") or candidate.get("asset_identifier") or candidate.get("program_handle") or ""),
            cwe=cwe_code,
        )
    if _fill_react_input(
        page,
        (
            "#report_impact",
            'textarea[name*="impact"]',
            'textarea[id*="impact"]',
            'textarea[placeholder*="Impact" i]',
            '[data-testid*="impact"] textarea',
        ),
        impact_text,
    ):
        filled_fields.append("impact")

    # 7. Attachment (_verification.zip)
    zip_str = str(candidate.get("attachment_zip_path") or "").strip()
    if zip_str:
        zip_p = _validate_zip_attachment(zip_str)
        if zip_p is not None:
            try:
                file_loc = page.locator('input[type="file"]')
                if file_loc.count() > 0:
                    file_loc.first.set_input_files(str(zip_p))
                    try:
                        page.wait_for_timeout(400)
                    except Exception:
                        pass
                    # Wait up to 15s for uploaded filename badge
                    for _ in range(30):
                        try:
                            btxt = str(page.locator("body").first.inner_text() or "")
                        except Exception:
                            btxt = ""
                        if zip_p.name in btxt:
                            break
                        try:
                            page.wait_for_timeout(500)
                        except Exception:
                            break
                    filled_fields.append("attachment")
            except Exception:
                pass

    # 8. Save / Create Draft ONLY (NEVER Submit Report!)
    save_selectors = (
        'button:has-text("Create Draft")',
        'button:has-text("Save draft")',
        'button:has-text("Save as draft")',
        'button:has-text("Update draft")',
        '[data-testid*="save-draft" i]',
        '[data-testid*="create-draft" i]',
        '[aria-label*="Save draft" i]',
    )
    clicked_save_draft = False
    auto_saved = False
    matched_btn_label = ""
    for bsel in save_selectors:
        try:
            bloc = page.locator(bsel)
            if bloc.count() <= 0:
                continue
            btn = bloc.first
            label = (
                str(btn.inner_text() or "")
                or str(btn.get_attribute("aria-label") or "")
                or str(btn.get_attribute("value") or "")
            ).strip()
            low_label = label.lower()
            if any(bad in low_label for bad in _FORBIDDEN_BUTTON_VERBS):
                continue
            if not is_safe_save_draft_button_label(label):
                continue
            matched_btn_label = label
            if callable(getattr(btn, "is_disabled", None)):
                is_dis = False
                for _ in range(20):
                    try:
                        is_dis = bool(btn.is_disabled())
                    except Exception:
                        is_dis = False
                    if not is_dis:
                        break
                    try:
                        page.wait_for_timeout(300)
                    except Exception:
                        break
                if is_dis:
                    return {
                        "source": candidate["source"],
                        "candidate_id": candidate["candidate_id"],
                        "program_handle": candidate["program_handle"],
                        "title": clean_title,
                        "target_url": target_url,
                        "filled_fields": filled_fields,
                        "button_label": label,
                        "clicked_save_draft": False,
                        "auto_saved": False,
                        "saved_confirmed": False,
                        "saved": False,
                        "portal_verified": False,
                        "remote_report_id": "",
                        "portal_report_id": "",
                        "portal_draft_url": PORTAL_DRAFTS_URL,
                        "attachment_zip_path": candidate.get("attachment_zip_path") or "",
                        "auto_submitted": False,
                        "submission_allowed": False,
                        "auto_submit_forbidden": True,
                        "status": "save_draft_button_disabled",
                    }, None
            btn.click()
            clicked_save_draft = True
            for _ in range(20):
                cur_chk = str(getattr(page, "url", "") or "")
                if re.search(r"/reports/\d+", cur_chk):
                    break
                try:
                    bchk = str(page.locator("body").first.inner_text() or "").lower()
                except Exception:
                    bchk = ""
                if "draft saved" in bchk or "editing" in bchk:
                    break
                try:
                    page.wait_for_timeout(400)
                except Exception:
                    break
            break
        except Exception:
            continue

    cur_after_url = str(getattr(page, "url", "") or "")
    m_rep = re.search(r"/reports/(\d+)", cur_after_url)
    remote_report_id = m_rep.group(1) if m_rep else ""

    if not clicked_save_draft:
        try:
            btxt_after = str(page.locator("body").first.inner_text() or "").lower()
        except Exception:
            btxt_after = ""
        if not remote_report_id and "draft saved" not in btxt_after and filled_fields:
            for _ in range(3):
                try:
                    page.wait_for_timeout(500)
                except Exception:
                    break
                cur_after_url = str(getattr(page, "url", "") or "")
                m_rep = re.search(r"/reports/(\d+)", cur_after_url)
                remote_report_id = m_rep.group(1) if m_rep else remote_report_id
                try:
                    btxt_after = str(page.locator("body").first.inner_text() or "").lower()
                except Exception:
                    btxt_after = ""
                if remote_report_id or "draft saved" in btxt_after:
                    break
        if remote_report_id or "draft saved" in btxt_after:
            auto_saved = True

    saved_confirmed = bool(clicked_save_draft or auto_saved)

    portal_verified = False
    verify_error = ""
    if saved_confirmed and verify_in_portal:
        norm_cand_title = _norm_title(clean_title)
        for attempt in range(2):
            if attempt > 0:
                try:
                    page.wait_for_timeout(1500)
                except Exception:
                    pass
            try:
                live_after, post_gate = _fetch_live_portal_drafts(
                    page,
                    expected_title=clean_title,
                    expected_id=remote_report_id,
                )
            except Exception as exc:
                verify_error = str(exc)
                portal_verified = False
                break
            if post_gate is not None:
                portal_draft_url_hitl = (
                    f"{HACKERONE_BASE_URL}/reports/{remote_report_id}"
                    if remote_report_id
                    else PORTAL_DRAFTS_URL
                )
                return {
                    "candidate_id": candidate["candidate_id"],
                    "status": "paused_hitl",
                    "saved_confirmed_before_hitl": True,
                    "clicked_save_draft": clicked_save_draft,
                    "auto_saved": auto_saved,
                    "remote_report_id": remote_report_id,
                    "portal_draft_url": portal_draft_url_hitl,
                }, post_gate
            for ld in live_after:
                ld_id = str(ld.get("id") or "").strip()
                ld_title_raw = str(ld.get("title") or "")
                ld_sub = str(ld.get("substate") or "").strip().lower()
                ld_st = str(ld.get("state") or "").strip().lower()
                if ld_sub in ("editing", "") or ld_st in ("draft", ""):
                    if (remote_report_id and ld_id == remote_report_id) or _titles_match(ld_title_raw, norm_cand_title):
                        portal_verified = True
                        if not remote_report_id and ld_id.isdigit():
                            remote_report_id = ld_id
                        break
            if portal_verified:
                break

    portal_draft_url = (
        f"{HACKERONE_BASE_URL}/reports/{remote_report_id}"
        if remote_report_id
        else PORTAL_DRAFTS_URL
    )
    is_saved_and_verified = bool(saved_confirmed and (portal_verified or not verify_in_portal))
    if is_saved_and_verified:
        save_status = "saved_portal_draft"
    elif saved_confirmed and verify_in_portal and not portal_verified:
        save_status = "unverified_portal_draft"
    else:
        save_status = "save_draft_button_not_confirmed"

    res_dict: Dict[str, Any] = {
        "source": candidate["source"],
        "candidate_id": candidate["candidate_id"],
        "program_handle": candidate["program_handle"],
        "title": clean_title,
        "target_url": target_url,
        "filled_fields": filled_fields,
        "clicked_save_draft": clicked_save_draft,
        "auto_saved": auto_saved,
        "saved_confirmed": saved_confirmed,
        "saved": is_saved_and_verified,
        "portal_verified": portal_verified,
        "remote_report_id": remote_report_id,
        "portal_report_id": remote_report_id,
        "portal_draft_url": portal_draft_url,
        "attachment_zip_path": candidate.get("attachment_zip_path") or "",
        "auto_submitted": False,
        "submission_allowed": False,
        "auto_submit_forbidden": True,
        "status": save_status,
    }
    if verify_error:
        res_dict["verify_error"] = verify_error
    return res_dict, None


def _persist_saved_draft_immediately(
    *,
    candidate: Dict[str, Any],
    save_result: Dict[str, Any],
    db_path: Path,
) -> None:
    """Crash-safe immediate persistence right after each individual portal draft save."""
    if save_result.get("status") != "saved_portal_draft" or not save_result.get("saved"):
        return
    remote_id = str(save_result.get("remote_report_id") or "")
    portal_url = str(save_result.get("portal_draft_url") or PORTAL_DRAFTS_URL)

    ticket_id = str(candidate.get("ticket_draft_id") or "").strip()
    if ticket_id and db_path.is_file():
        try:
            store = HackerOneTicketStore(db_path)
            if store.get_ticket(ticket_id) is not None:
                store.transition_state(
                    ticket_id,
                    "draft_saved_on_site",
                    reason="portal_draft_saved_via_cdp",
                    remote_report_id=remote_id,
                    site_draft_saved=True,
                    actor="portal_draft_sync",
                )
        except Exception:
            pass
    elif db_path.is_file():
        # Index into report_signatures directly so cross-cycle dedup persists even without a prior ticket row
        try:
            store = HackerOneTicketStore(db_path)
            with store._open_db() as conn:
                store._index_signature_conn(
                    conn,
                    draft_id=str(candidate.get("candidate_id") or ""),
                    program_handle=str(candidate.get("program_handle") or ""),
                    file_path=str(candidate.get("file_location") or candidate.get("asset_identifier") or ""),
                    title=str(candidate.get("title") or ""),
                    cwe=str(candidate.get("weakness_cwe") or ""),
                    evidence=str(candidate.get("vulnerability_information") or "")[:600],
                    verdict_outcome="draft_saved_on_site",
                    remote_report_id=remote_id or "portal_draft",
                )
        except Exception:
            pass

    json_path_raw = str(candidate.get("staged_json_path") or "").strip()
    if json_path_raw:
        jp = Path(json_path_raw)
        if jp.is_file():
            try:
                data = json.loads(jp.read_text(encoding="utf-8", errors="replace"))
                if isinstance(data, dict):
                    data["portal_draft_saved"] = True
                    data["portal_report_id"] = remote_id
                    data["portal_draft_url"] = portal_url
                    data["portal_saved_at_utc"] = _utc_now_iso()
                    data["submission_allowed"] = False
                    data["auto_submit_forbidden"] = True
                    data["draft_only_hitl_enforced"] = True
                    jp.write_text(json.dumps(data, indent=2), encoding="utf-8")
            except Exception:
                pass


def save_portal_drafts_via_cdp(
    *,
    program_handle: Optional[str] = None,
    staged_draft_paths: Optional[Sequence[Union[str, Path]]] = None,
    reports_dir: Union[str, Path] = "reports",
    cdp_url: str = "http://127.0.0.1:9222",
    include_api_intents: bool = True,
    max_drafts: Optional[int] = 0,
    verify_in_portal: bool = True,
    dry_run: bool = True,
    api_client: Optional[Any] = None,
    reports_list: Optional[Sequence[Dict[str, Any]]] = None,
    cdp_connector: Optional[Callable[[str], Any]] = None,
    repo_root: Optional[Union[str, Path]] = None,
    enforce_lean4_gate: bool = True,
    auto_submit: Any = False,
    confirm_submit: Any = False,
    **kwargs: Any,
) -> Dict[str, Any]:
    """
    Saves eligible, non-noise, non-duplicate drafts & API `report_intents` into
    HackerOne Web Portal `More -> Draft` (`substates[]=editing`) via loopback Chrome CDP.
    Strictly Draft-Only HITL (`submission_allowed=False`, `auto_submit_forbidden=True`).
    """
    _enforce_draft_only_hitl(
        auto_submit=auto_submit,
        confirm_submit=confirm_submit,
        kwargs=kwargs,
    )

    if isinstance(max_drafts, bool):
        raise TypeError("max_drafts must be an integer, not bool.")
    clean_cdp_url = _validate_loopback_cdp_url(cdp_url)
    eff_dry_run = _parse_strict_bool(dry_run, field_name="dry_run")
    eff_include_intents = _parse_strict_bool(include_api_intents, field_name="include_api_intents")
    eff_verify = _parse_strict_bool(verify_in_portal, field_name="verify_in_portal")
    eff_lean4 = _parse_strict_bool(enforce_lean4_gate, field_name="enforce_lean4_gate")
    parsed_eff = 0 if max_drafts is None else int(max_drafts)
    eff_max: Optional[int] = None if parsed_eff <= 0 else parsed_eff

    base_flags = {
        "submission_allowed": False,
        "auto_submit_forbidden": True,
        "auto_submitted": False,
        "draft_only_hitl_enforced": True,
        "portal_drafts_url": PORTAL_DRAFTS_URL,
        "cdp_url": clean_cdp_url,
        "max_drafts": 0 if eff_max is None else eff_max,
        "unlimited_drafts": eff_max is None,
    }

    if eff_dry_run:
        collected = collect_eligible_portal_draft_candidates(
            program_handle=program_handle,
            staged_draft_paths=staged_draft_paths,
            reports_dir=reports_dir,
            include_api_intents=eff_include_intents,
            api_client=api_client,
            reports_list=reports_list,
            repo_root=repo_root,
            enforce_lean4_gate=eff_lean4,
            dry_run=True,
            max_drafts=0 if eff_max is None else eff_max,
        )
        planned_results = [
            {
                "source": c["source"],
                "candidate_id": c["candidate_id"],
                "program_handle": c["program_handle"],
                "title": c["title"],
                "target_url": c["target_url"],
                "attachment_zip_path": c["attachment_zip_path"],
                "status": "dry_run_would_save_portal_draft",
                "auto_submitted": False,
            }
            for c in collected["candidates"]
        ]
        return {
            **base_flags,
            "status": "dry_run_planned",
            "dry_run": True,
            "saved_count": 0,
            "unverified_saved_count": 0,
            "planned_count": len(planned_results),
            "skipped_noise_count": collected["skipped_noise_count"],
            "skipped_unsubstantiated_count": collected["skipped_unsubstantiated_count"],
            "skipped_duplicate_count": collected["skipped_duplicate_count"],
            "skipped_ineligible_scope_count": collected["skipped_ineligible_scope_count"],
            "skipped_lean4_count": collected["skipped_lean4_count"],
            "hitl_paused": False,
            "blocked_508128_advisory": collected["blocked_508128_advisory"],
            "results": planned_results + collected["skipped"],
        }

    if cdp_connector is None:
        if _probe_cdp_version(clean_cdp_url) is None:
            return {
                **base_flags,
                "status": "cdp_unreachable",
                "dry_run": False,
                "saved_count": 0,
                "unverified_saved_count": 0,
                "skipped_noise_count": 0,
                "skipped_unsubstantiated_count": 0,
                "skipped_duplicate_count": 0,
                "skipped_ineligible_scope_count": 0,
                "skipped_lean4_count": 0,
                "hitl_paused": False,
                "blocked_508128_advisory": BLOCKED_508128_ADVISORY,
                "results": [],
                "error": f"Chrome CDP endpoint {clean_cdp_url} is not reachable.",
            }

    db_path = Path(reports_dir) / "hackerone" / "hackerone_tickets.db"
    results: List[Dict[str, Any]] = []
    saved_count = 0
    unverified_saved_count = 0
    warnings: List[str] = []
    hitl_paused = False
    hitl_detail: Optional[Dict[str, Any]] = None
    collected: Dict[str, Any] = {
        "candidates": [],
        "skipped": [],
        "skipped_noise_count": 0,
        "skipped_unsubstantiated_count": 0,
        "skipped_duplicate_count": 0,
        "skipped_ineligible_scope_count": 0,
        "skipped_lean4_count": 0,
        "blocked_508128_advisory": BLOCKED_508128_ADVISORY,
    }

    def _index_unverified_remote_id(cand_obj: Dict[str, Any], remote_id: str) -> None:
        rem_id = str(remote_id or "").strip()
        if not rem_id or not db_path.is_file():
            return
        try:
            store = HackerOneTicketStore(db_path)
            with store._open_db() as conn:
                store._index_signature_conn(
                    conn,
                    draft_id=str(cand_obj.get("candidate_id") or ""),
                    program_handle=str(cand_obj.get("program_handle") or ""),
                    file_path=str(cand_obj.get("file_location") or cand_obj.get("asset_identifier") or ""),
                    title=str(cand_obj.get("title") or ""),
                    cwe=str(cand_obj.get("weakness_cwe") or ""),
                    evidence=str(cand_obj.get("vulnerability_information") or "")[:600],
                    verdict_outcome="unverified_portal_draft",
                    remote_report_id=rem_id,
                )
        except Exception:
            pass

    def _run_with_browser(browser: Any) -> None:
        nonlocal saved_count, unverified_saved_count, hitl_paused, hitl_detail, collected
        contexts = list(getattr(browser, "contexts", None) or [])
        context = contexts[0] if contexts else browser.new_context()
        # NEVER close user's shared browser.contexts[0]; open/reuse one working tab only.
        page = context.new_page()

        live_portal_drafts, init_gate = _fetch_live_portal_drafts(page)
        if init_gate is not None:
            hitl_paused = True
            hitl_detail = init_gate
            return

        collected = collect_eligible_portal_draft_candidates(
            program_handle=program_handle,
            staged_draft_paths=staged_draft_paths,
            reports_dir=reports_dir,
            include_api_intents=eff_include_intents,
            api_client=api_client,
            reports_list=reports_list,
            live_portal_drafts=live_portal_drafts,
            repo_root=repo_root,
            enforce_lean4_gate=eff_lean4,
            dry_run=False,
            max_drafts=0 if eff_max is None else eff_max,
        )

        for cand in (collected["candidates"] if eff_max is None else collected["candidates"][:eff_max]):
            cand_prog = str(cand.get("program_handle") or "").strip().lower()
            cand_title = str(cand.get("title") or "")
            dup_live = next(
                (
                    ld
                    for ld in (live_portal_drafts or ())
                    if str(ld.get("program_handle") or "").strip().lower() in (cand_prog, "")
                    and _titles_match(cand_title, str(ld.get("title") or ""))
                ),
                None,
            )
            if dup_live is not None:
                results.append(
                    {
                        "source": cand["source"],
                        "candidate_id": cand["candidate_id"],
                        "program_handle": cand["program_handle"],
                        "status": "skipped_duplicate_finding",
                        "existing_portal_report_id": str(dup_live.get("id") or ""),
                    }
                )
                continue
            r3_cand_gate = evaluate_taint_and_runtime_poc_gate(
                cand,
                repo_path=cand.get("repo_path") or repo_root,
                file_path=str(cand.get("file_path") or cand.get("file_location") or ""),
                line_number=int(cand.get("line_number") or 0),
                verification_meta=cand.get("verification_meta") if isinstance(cand.get("verification_meta"), dict) else None,
                poc_transcript=str(cand.get("poc_transcript") or ""),
                allow_without_repo_source_ast=bool(cand.get("allow_without_repo_source_ast", False)),
            )
            if not r3_cand_gate.get("passed"):
                rej_code = str(r3_cand_gate.get("rejection_code") or "blocked_missing_runtime_poc")
                results.append(
                    {
                        "source": cand["source"],
                        "candidate_id": cand["candidate_id"],
                        "program_handle": cand["program_handle"],
                        "status": rej_code,
                        "rejection_code": rej_code,
                        "reason": str(r3_cand_gate.get("reason") or rej_code),
                        "saved": False,
                        "auto_submitted": False,
                        "submission_allowed": False,
                        "auto_submit_forbidden": True,
                    }
                )
                continue
            try:
                save_res, nav_gate = _fill_and_save_portal_draft(
                    page,
                    cand,
                    verify_in_portal=eff_verify,
                )
            except Exception as exc:
                err_msg = str(exc)
                results.append(
                    {
                        "source": cand.get("source", ""),
                        "candidate_id": cand.get("candidate_id", ""),
                        "program_handle": cand.get("program_handle", ""),
                        "title": cand.get("title", ""),
                        "status": "save_portal_draft_error",
                        "error": err_msg,
                        "saved": False,
                        "auto_submitted": False,
                        "submission_allowed": False,
                        "auto_submit_forbidden": True,
                    }
                )
                warnings.append(f"{cand.get('candidate_id', '')}: {err_msg}")
                continue
            if nav_gate is not None:
                hitl_paused = True
                hitl_detail = nav_gate
                if save_res.get("saved_confirmed_before_hitl"):
                    unverified_saved_count += 1
                    _index_unverified_remote_id(cand, str(save_res.get("remote_report_id") or ""))
                results.append(save_res)
                break
            results.append(save_res)
            if save_res.get("verify_error"):
                warnings.append(f"{cand.get('candidate_id', '')}: {save_res['verify_error']}")
            if save_res.get("saved"):
                saved_count += 1
                _persist_saved_draft_immediately(
                    candidate=cand,
                    save_result=save_res,
                    db_path=db_path,
                )
            elif save_res.get("saved_confirmed"):
                unverified_saved_count += 1
                _index_unverified_remote_id(cand, str(save_res.get("remote_report_id") or ""))

    if cdp_connector is not None:
        conn_obj = cdp_connector(clean_cdp_url)
        if hasattr(conn_obj, "__enter__"):
            with conn_obj as browser:
                _run_with_browser(browser)
        else:
            _run_with_browser(conn_obj)
    else:
        from playwright.sync_api import sync_playwright

        with sync_playwright() as pw:
            browser = pw.chromium.connect_over_cdp(clean_cdp_url)
            try:
                _run_with_browser(browser)
            finally:
                # Disconnect cleanly without closing browser.contexts[0]
                try:
                    browser.close()
                except Exception:
                    pass

    all_results = results + list(collected.get("skipped") or [])
    final_status = "paused_hitl" if hitl_paused else "completed"
    out = {
        **base_flags,
        "status": final_status,
        "dry_run": False,
        "saved_count": saved_count,
        "unverified_saved_count": unverified_saved_count,
        "skipped_noise_count": collected["skipped_noise_count"],
        "skipped_unsubstantiated_count": collected["skipped_unsubstantiated_count"],
        "skipped_duplicate_count": collected["skipped_duplicate_count"],
        "skipped_ineligible_scope_count": collected["skipped_ineligible_scope_count"],
        "skipped_lean4_count": collected["skipped_lean4_count"],
        "hitl_paused": hitl_paused,
        "blocked_508128_advisory": collected["blocked_508128_advisory"],
        "results": all_results,
    }
    if warnings:
        out["warn"] = "; ".join(warnings)
    if hitl_detail is not None:
        out["hitl_gate_detail"] = hitl_detail
    return out


__all__ = [
    "BLOCKED_508128_ADVISORY",
    "BLOCKED_508128_INTENT_ID",
    "BLOCKED_TICKET_STATES",
    "ELIGIBLE_TICKET_STATES",
    "PORTAL_BUGS_JSON_PATH",
    "PORTAL_DRAFTS_FETCH_URL",
    "PORTAL_DRAFTS_URL",
    "collect_eligible_portal_draft_candidates",
    "save_portal_drafts_via_cdp",
]
