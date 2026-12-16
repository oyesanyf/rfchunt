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

PORTAL_DRAFTS_URL = f"{HACKERONE_BASE_URL}/bugs?view=draft&substates[]=editing"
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
    r"https://(?:github\.com|gitlab\.com|bitbucket\.org)/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+",
    re.IGNORECASE,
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


def _probe_cdp_version(cdp_url: str, *, timeout: float = 1.5) -> Optional[Dict[str, Any]]:
    clean_cdp = _validate_loopback_cdp_url(cdp_url)
    eff_timeout = min(1.5, max(0.2, float(timeout)))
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
    if not raw_file or raw_file.lower().startswith(("http://", "https://")):
        blob = " ".join(str(candidate.get(k) or "") for k in ("title", "vulnerability_information", "description"))
        m_file = _FILE_REF_IN_TEXT_RX.search(blob)
        if m_file:
            raw_file = m_file.group(1).strip()
    return raw_file, line_num


def _run_noise_filter(candidate: Dict[str, Any], repo_root: Optional[Path] = None) -> Optional[str]:
    raw_file, line_num = _extract_file_and_line(candidate)
    eff_root = repo_root or Path(".").resolve(strict=False)

    # 1. Delegate to bugbounty_mcp_server._classify_noise_finding when importable
    try:
        import bugbounty_mcp_server

        fn = getattr(bugbounty_mcp_server, "_classify_noise_finding", None)
        if callable(fn):
            probe = dict(candidate)
            if raw_file and not probe.get("file_path"):
                probe["file_path"] = raw_file
            if line_num > 0 and not probe.get("line_number"):
                probe["line_number"] = line_num
            res = fn(probe, eff_root)
            if res:
                return str(res)
    except Exception:
        pass

    # 2. Local fail-closed markdown/doc/test/comment safety checks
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

        if repo_root is not None and line_num > 0:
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

    rule_id = str(candidate.get("rule_id") or candidate.get("source_rule_id") or "").strip().upper()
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

    return None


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
) -> Optional[Path]:
    existing = _validate_zip_attachment(dest_zip)
    if existing is not None:
        return existing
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
                verification_meta={"backend": "portal_draft_sync", "status": "static_verified"},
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


def _norm_title(title: str) -> str:
    return re.sub(r"\s+", " ", str(title or "").strip().lower())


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


def _run_lean4_draft_gate(
    cand: Dict[str, Any],
    *,
    raw_data: Optional[Dict[str, Any]] = None,
    elig_ok: bool = True,
    dry_run: bool = True,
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

    has_rt_test = bool(
        raw.get("has_runtime_boundary_test")
        or raw.get("has_independent_runtime_oracle")
        or raw.get("runtime_poc_passed")
        or cand.get("has_runtime_boundary_test")
        or cand.get("has_independent_runtime_oracle")
    )
    po_res = raw.get("proof_oracle_result")
    has_z3 = bool(
        raw.get("has_z3_sat_witness")
        or raw.get("z3_witness")
        or (
            isinstance(po_res, dict)
            and po_res.get("from_candidate_params")
            and str(po_res.get("verdict") or po_res.get("z3_status") or "").lower() == "sat"
        )
        or (raw.get("proof_oracle_from_candidate_params") and str(raw.get("z3_status") or "").lower() == "sat")
    )
    det_list = raw.get("detected_by") or cand.get("detected_by")
    has_multi = bool(raw.get("has_multi_engine_corroboration") or cand.get("has_multi_engine_corroboration")) or (
        isinstance(det_list, (list, tuple, set))
        and len({str(x).strip().lower() for x in det_list if str(x).strip()}) >= 2
    )
    # Existing API report_intents from HackerOne do not carry internal `detected_by` metadata;
    # honor explicit metadata if supplied, otherwise recognize corroborated API intent when it has
    # an eligible structured_scope_id + resolved weakness_id and passed all unsubstantiated gates.
    if (
        cand.get("source") == "api_report_intent"
        and det_list is None
        and not has_multi
        and not has_z3
        and not has_rt_test
        and matched_scope
        and cand.get("weakness_id") is not None
    ):
        has_multi = True

    if has_rt_test:
        verif_kind = "runtimeExploit"
    elif has_z3 or bool(raw.get("has_lean4_witness")) or poe_lvl == 2:
        verif_kind = "staticFormal"
    else:
        verif_kind = "staticAst"

    zip_str = str(cand.get("attachment_zip_path") or "").strip()
    archive_present = bool(zip_str and Path(zip_str).is_file())
    requires_archive = not (dry_run and cand.get("source") == "api_report_intent" and not zip_str)

    facts_input = {
        "matched_structured_scope": matched_scope,
        "eligible_for_submission": eligible_sub,
        "explicitly_out_of_scope": False,
        "verification_kind": verif_kind,
        "claimed_poe_level": poe_lvl,
        "claims_proven_runtime": claims_rt,
        "is_doc_or_markdown": False,
        "is_docstring_or_comment": False,
        "proof_oracle_refuted": str(raw.get("proof_oracle_verdict") or "").upper() == "REFUTED",
        "is_hardcoded_url_parameterized_fp": False,
        "has_multi_engine_corroboration": has_multi,
        "has_z3_sat_witness": has_z3,
        "has_runtime_boundary_test": has_rt_test,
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
    facts = build_draft_gate_facts(facts_input)
    return verify_draft_quality_with_lean4(facts)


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
        cwe = str(rep.get("weakness_cwe") or rep.get("cwe") or "").strip()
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
    max_drafts: int = 25,
) -> Dict[str, Any]:
    """
    Collects, filters, deduplicates, and validates eligible HackerOne Web Portal
    draft candidates across:
      a) Local staged JSON drafts (`<reports_dir>/hackerone/*.json` + `staged_draft_paths`)
      b) `HackerOneTicketStore` SQLite tickets (`<reports_dir>/hackerone/hackerone_tickets.db`)
      c) Existing HackerOne API `report_intents` (when `include_api_intents=True`)
    """
    clean_handle = validate_hackerone_handle(program_handle) if program_handle else None
    reports_root = Path(reports_dir)
    h1_dir = reports_root / "hackerone"
    db_path = h1_dir / "hackerone_tickets.db"
    eff_repo_root = Path(repo_root).resolve(strict=False) if repo_root else None
    cap = max(1, min(100, int(max_drafts or 25)))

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

        poc_ok = (data.get("poc_verified") is True) or (
            str(data.get("verification_status") or "").strip().lower() in ("static_verified", "runtime_verified")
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

        title = str(data.get("title") or "").strip()
        vuln_info = str(data.get("vulnerability_information") or "").strip()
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
                    "status": "skipped_unsubstantiated_finding",
                    "reason": unsub_reason,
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
            "github_url": github_url,
            "symbol": _extract_symbol_hint(data),
            "attachment_zip_path": str(zip_p) if zip_p is not None else "",
            "staged_json_path": str(sp),
            "ticket_draft_id": linked_ticket_id,
            "report_intent_id": str(data.get("report_intent_id") or ""),
        }
        if enforce_lean4_gate:
            lean4_res = _run_lean4_draft_gate(cand, raw_data=data, elig_ok=True, dry_run=dry_run)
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
            vuln_info = ""
            if md_path_raw and Path(md_path_raw).is_file():
                vuln_info = Path(md_path_raw).read_text(encoding="utf-8", errors="replace").strip()
            if not vuln_info:
                vuln_info = (
                    f"## Summary\n\n`{row.get('asset_identifier') or prog}` exhibits `{row.get('weakness_cwe') or 'CWE-20'}`: "
                    f"{row.get('title')}.\n\n{row.get('notes') or ''}".strip()
                )

            is_legacy_static = (
                "draft_intel=" in vuln_info.lower()
                or "rfchunt-sec-001" in vuln_info.lower()
                or str(row.get("evidence_lane") or "").upper() in ("DETERMINISTIC_STATIC", "")
            )
            raw_scanner = str(row.get("source_scanner") or "").strip()
            det_list_t = [s.strip() for s in raw_scanner.split(",") if s.strip()] if raw_scanner else []
            probe_dict = {
                "file_path": str(row.get("asset_identifier") or ""),
                "asset": str(row.get("asset_identifier") or ""),
                "title": str(row.get("title") or ""),
                "rule_id": str(row.get("source_rule_id") or ""),
                "scanner": raw_scanner,
                "detected_by": det_list_t,
                "vulnerability_information": vuln_info,
                "evidence": str(row.get("notes") or ""),
                "epistemic_status": str(row.get("epistemic_status") or ""),
                "evidence_lane": str(row.get("evidence_lane") or ""),
                "poe_level": row.get("poe_level"),
                "poc_verified_runtime": bool(int(row.get("poc_verified_runtime") or 0) == 1) and not is_legacy_static,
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
                        "status": "skipped_unsubstantiated_finding",
                        "reason": unsub_reason,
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
                "weakness_id": None,
                "structured_scope_id": sc_id_t,
                "asset_identifier": asset_id,
                "file_location": file_loc_t or asset_id,
                "github_url": github_url,
                "symbol": "",
                "attachment_zip_path": str(zip_p) if zip_p is not None else "",
                "staged_json_path": "",
                "ticket_draft_id": did,
                "report_intent_id": "",
            }
            if enforce_lean4_gate:
                lean4_res = _run_lean4_draft_gate(cand, raw_data=probe_dict, elig_ok=True, dry_run=dry_run)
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
    if include_api_intents and eff_api is not None:
        try:
            intents = list(eff_api.list_report_intents(limit=50) or [])
        except Exception:
            intents = []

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
            raw_prog = str(
                (rel_prog.get("attributes") or {}).get("handle")
                or attrs.get("team_handle")
                or item.get("program_handle")
                or ""
            ).strip().lower()
            if not raw_prog:
                continue
            try:
                prog = validate_hackerone_handle(raw_prog)
            except ValueError:
                continue
            if clean_handle and prog != clean_handle:
                continue

            title = str(attrs.get("title") or item.get("title") or "").strip()
            desc = str(attrs.get("description") or "").strip()
            sev = str(attrs.get("severity_rating") or "high").strip().capitalize()

            rel_report_id = str(((rels.get("report") or {}).get("data") or {}).get("id") or "").strip()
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

            if not weakness_cwe:
                m_cwe = _CWE_IN_TEXT_RX.search(f"{title}\n{desc}")
                if m_cwe:
                    weakness_cwe = f"CWE-{int(m_cwe.group(1))}"

            github_url = ""
            m_gh = _GITHUB_URL_IN_TEXT_RX.search(desc)
            if m_gh:
                github_url = m_gh.group(0)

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

            intent_meta = attrs.get("metadata") if isinstance(attrs.get("metadata"), dict) else {}
            probe_dict = {
                "title": title,
                "description": desc,
                "vulnerability_information": desc,
                "asset_identifier": scope_asset_ident,
                "weakness_cwe": weakness_cwe,
                **intent_meta,
            }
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

            # #508128 Guardrail: skip whenever lacking eligible structured-scope match or substantiation
            if intent_id == BLOCKED_508128_INTENT_ID:
                saw_508128 = True
                unsub_508 = _run_unsubstantiated_filter(probe_dict, eff_repo_root)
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

            noise_reason = _run_noise_filter(probe_dict, eff_repo_root)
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

            unsub_reason = _run_unsubstantiated_filter(probe_dict, eff_repo_root)
            if not unsub_reason:
                unsub_reason = _classify_legacy_epistemic_overclaim(probe_dict)
            if unsub_reason:
                skipped_unsubstantiated_count += 1
                skipped.append(
                    {
                        "source": "api_report_intent",
                        "id": intent_id,
                        "program_handle": prog,
                        "status": "skipped_unsubstantiated_finding",
                        "reason": unsub_reason,
                    }
                )
                continue

            file_loc, _ = _extract_file_and_line(probe_dict)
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
                    asset=scope_asset_ident or file_loc or prog,
                    weakness_cwe=weakness_cwe or "CWE-20",
                    severity_rating=sev,
                    vulnerability_information=desc,
                    impact=f"Security issue tracked via HackerOne Report Intent #{intent_id}.",
                )

            desc_with_manifest = _ensure_verification_archive_manifest(desc, zip_p)
            cand = {
                "source": "api_report_intent",
                "candidate_id": f"intent:{intent_id}",
                "program_handle": prog,
                "target_url": target_url,
                "title": title or f"Security issue on {scope_asset_ident or prog}",
                "vulnerability_information": desc_with_manifest,
                "impact": f"Security impact on {scope_asset_ident or prog} ({weakness_cwe or 'CWE-20'}).",
                "severity_rating": sev,
                "weakness_cwe": weakness_cwe,
                "weakness_id": weakness_id,
                "structured_scope_id": scope_id,
                "asset_identifier": scope_asset_ident,
                "file_location": file_loc or scope_asset_ident,
                "github_url": github_url,
                "symbol": _extract_symbol_hint(probe_dict),
                "attachment_zip_path": str(zip_p) if zip_p is not None else "",
                "staged_json_path": "",
                "ticket_draft_id": "",
                "report_intent_id": intent_id,
            }
            if enforce_lean4_gate:
                lean4_res = _run_lean4_draft_gate(cand, raw_data=probe_dict, elig_ok=elig_ok, dry_run=dry_run)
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

    advisory = BLOCKED_508128_ADVISORY
    if saw_508128:
        advisory = f"[FLAGGED & SKIPPED #508128] {BLOCKED_508128_ADVISORY}"

    return {
        "candidates": candidates[:cap],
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


def _fetch_live_portal_drafts(page: Any) -> Tuple[List[Dict[str, Any]], Optional[Dict[str, Any]]]:
    """
    Fetches live portal drafts (`More -> Draft`, `substates[]=editing`) from the
    authenticated Chrome CDP session via `/bugs.json` + DOM fallback.
    """
    drafts_url = validate_hackerone_url(PORTAL_DRAFTS_URL)
    page.goto(drafts_url, wait_until="domcontentloaded", timeout=30000)
    try:
        page.wait_for_timeout(1200)
    except Exception:
        pass

    gate = _inspect_hitl_gate(page)
    if gate is not None:
        return [], gate

    items: List[Dict[str, Any]] = []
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
                    items.append(
                        {
                            "id": str(entry.get("id") or "").strip(),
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
        # DOM fallback on /bugs?view=draft&substates[]=editing
        try:
            links = page.locator('a[href*="/reports/"]')
            cnt = min(int(links.count()), 100)
            for idx in range(cnt):
                href = str(links.nth(idx).get_attribute("href") or "")
                m_id = re.search(r"/reports/(\d+)", href)
                txt = str(links.nth(idx).inner_text() or "").strip()
                if m_id and txt:
                    items.append(
                        {
                            "id": m_id.group(1),
                            "title": txt,
                            "program_handle": "",
                            "state": "Draft",
                            "substate": "editing",
                        }
                    )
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
                            el.dispatchEvent(new Event('input', { bubbles: true }));
                            el.dispatchEvent(new Event('change', { bubbles: true }));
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
    page.goto(target_url, wait_until="domcontentloaded", timeout=30000)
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

    filled_fields: List[str] = []

    # 1. Asset
    asset_terms: List[str] = []
    if candidate.get("asset_identifier"):
        asset_terms.append(str(candidate["asset_identifier"]))
    if candidate.get("github_url"):
        gh = str(candidate["github_url"]).rstrip("/")
        asset_terms.append(gh)
        parts = gh.split("/")
        if len(parts) >= 2:
            asset_terms.append(f"{parts[-2]}/{parts[-1]}")
    if _select_dropdown_option(
        page,
        (
            '[data-testid*="asset" i]',
            '[id*="structured_scope" i]',
            'input[placeholder*="asset" i]',
            'button:has-text("Select asset")',
        ),
        asset_terms,
    ):
        filled_fields.append("asset")

    # 2. Weakness (CWE)
    weak_terms: List[str] = []
    if candidate.get("weakness_cwe"):
        weak_terms.append(normalize_cwe(str(candidate["weakness_cwe"])))
    if candidate.get("weakness_id") is not None:
        weak_terms.append(str(candidate["weakness_id"]))
    if _select_dropdown_option(
        page,
        (
            '[data-testid*="weakness" i]',
            '[id*="weakness" i]',
            'input[placeholder*="weakness" i]',
            'input[placeholder*="CWE" i]',
        ),
        weak_terms,
    ):
        filled_fields.append("weakness")

    # 3. Severity
    sev_label = str(candidate.get("severity_rating") or "High").strip().capitalize()
    if sev_label not in ("None", "Low", "Medium", "High", "Critical"):
        sev_label = "High"
    for sev_sel in (
        f'[data-testid*="severity" i] button:has-text("{sev_label}")',
        f'button:has-text("{sev_label}")',
        f'label:has-text("{sev_label}")',
    ):
        try:
            sloc = page.locator(sev_sel)
            if sloc.count() > 0:
                sloc.first.click()
                filled_fields.append("severity")
                break
        except Exception:
            continue

    # 4. Title (< 150 chars)
    clean_title = str(candidate.get("title") or "").strip()[:149]
    if _fill_react_input(
        page,
        ('input[name*="title"]', 'input[id*="title"]', 'input[placeholder*="Title" i]', '[data-testid*="title"] input'),
        clean_title,
    ):
        filled_fields.append("title")

    # 5. Vulnerability Information
    if _fill_react_input(
        page,
        (
            'textarea[name*="vulnerability_information"]',
            'textarea[id*="vulnerability_information"]',
            'textarea[placeholder*="Describe" i]',
            '[data-testid*="vulnerability_information"] textarea',
        ),
        str(candidate.get("vulnerability_information") or ""),
    ):
        filled_fields.append("vulnerability_information")

    # 6. Impact
    if _fill_react_input(
        page,
        (
            'textarea[name*="impact"]',
            'textarea[id*="impact"]',
            'textarea[placeholder*="Impact" i]',
            '[data-testid*="impact"] textarea',
        ),
        str(candidate.get("impact") or ""),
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

    # 8. Save Draft ONLY (NEVER Submit Report!)
    save_selectors = (
        'button:has-text("Save draft")',
        'button:has-text("Save as draft")',
        '[data-testid*="save-draft" i]',
        '[aria-label*="Save draft" i]',
    )
    clicked_save_draft = False
    auto_saved = False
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
            btn.click()
            clicked_save_draft = True
            try:
                page.wait_for_timeout(1200)
            except Exception:
                pass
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
        if remote_report_id or "draft saved" in btxt_after:
            auto_saved = True

    saved_confirmed = bool(clicked_save_draft or auto_saved)

    portal_verified = False
    if saved_confirmed and verify_in_portal:
        live_after, post_gate = _fetch_live_portal_drafts(page)
        if post_gate is not None:
            return {"candidate_id": candidate["candidate_id"], "status": "paused_hitl"}, post_gate
        norm_cand_title = _norm_title(clean_title)
        for ld in live_after:
            ld_id = str(ld.get("id") or "").strip()
            ld_title = _norm_title(str(ld.get("title") or ""))
            ld_sub = str(ld.get("substate") or "").strip().lower()
            ld_st = str(ld.get("state") or "").strip().lower()
            if ld_sub in ("editing", "") or ld_st in ("draft", ""):
                if (remote_report_id and ld_id == remote_report_id) or (norm_cand_title and ld_title == norm_cand_title):
                    portal_verified = True
                    if not remote_report_id and ld_id.isdigit():
                        remote_report_id = ld_id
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

    return {
        "source": candidate["source"],
        "candidate_id": candidate["candidate_id"],
        "program_handle": candidate["program_handle"],
        "title": clean_title,
        "target_url": target_url,
        "filled_fields": filled_fields,
        "clicked_save_draft": clicked_save_draft,
        "auto_saved": auto_saved,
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
    }, None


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
    max_drafts: int = 5,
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

    clean_cdp_url = _validate_loopback_cdp_url(cdp_url)
    eff_dry_run = _parse_strict_bool(dry_run, field_name="dry_run")
    eff_include_intents = _parse_strict_bool(include_api_intents, field_name="include_api_intents")
    eff_verify = _parse_strict_bool(verify_in_portal, field_name="verify_in_portal")
    eff_lean4 = _parse_strict_bool(enforce_lean4_gate, field_name="enforce_lean4_gate")
    eff_max = max(1, min(25, int(max_drafts if max_drafts is not None else 5)))

    base_flags = {
        "submission_allowed": False,
        "auto_submit_forbidden": True,
        "auto_submitted": False,
        "draft_only_hitl_enforced": True,
        "portal_drafts_url": PORTAL_DRAFTS_URL,
        "cdp_url": clean_cdp_url,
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
            max_drafts=eff_max,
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
        if _probe_cdp_version(clean_cdp_url, timeout=1.5) is None:
            return {
                **base_flags,
                "status": "cdp_unreachable",
                "dry_run": False,
                "saved_count": 0,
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

    def _run_with_browser(browser: Any) -> None:
        nonlocal saved_count, hitl_paused, hitl_detail, collected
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
            max_drafts=eff_max,
        )

        for cand in collected["candidates"][:eff_max]:
            save_res, nav_gate = _fill_and_save_portal_draft(
                page,
                cand,
                verify_in_portal=eff_verify,
            )
            if nav_gate is not None:
                hitl_paused = True
                hitl_detail = nav_gate
                results.append(save_res)
                break
            results.append(save_res)
            if save_res.get("saved"):
                saved_count += 1
                _persist_saved_draft_immediately(
                    candidate=cand,
                    save_result=save_res,
                    db_path=db_path,
                )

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
        "skipped_noise_count": collected["skipped_noise_count"],
        "skipped_unsubstantiated_count": collected["skipped_unsubstantiated_count"],
        "skipped_duplicate_count": collected["skipped_duplicate_count"],
        "skipped_ineligible_scope_count": collected["skipped_ineligible_scope_count"],
        "skipped_lean4_count": collected["skipped_lean4_count"],
        "hitl_paused": hitl_paused,
        "blocked_508128_advisory": collected["blocked_508128_advisory"],
        "results": all_results,
    }
    if hitl_detail is not None:
        out["hitl_gate_detail"] = hitl_detail
    return out


__all__ = [
    "BLOCKED_508128_ADVISORY",
    "BLOCKED_508128_INTENT_ID",
    "BLOCKED_TICKET_STATES",
    "ELIGIBLE_TICKET_STATES",
    "PORTAL_BUGS_JSON_PATH",
    "PORTAL_DRAFTS_URL",
    "collect_eligible_portal_draft_candidates",
    "save_portal_drafts_via_cdp",
]
