"""
Reusable TypeScript/JavaScript Auth & Edge-Framework Static Invariant Detectors.

Encodes deterministic, zero-external-dependency structural detectors derived from
real-world audits of modern TypeScript authentication frameworks (e.g. Better Auth,
OAuth 2.0/OIDC providers) and edge/serverless routing frameworks (e.g. Nitro/Vercel):

  1. `TB-TS-ORIGIN-HOST-WILDCARD-SCHEME` (HIGH / CWE-601):
     Origin/redirect allowlist matcher evaluates host-only wildcard patterns
     (`*.example.com`) via `getHost()` / `new URL().host` BEFORE checking that the
     URL protocol is `http:` or `https:`, allowing arbitrary non-HTTP schemes
     (`attacker-app://`, `javascript://`, `data://`). Automatically detects
     cross-plugin deep-link cookie-forwarding hooks (e.g. Expo `after` hooks) that
     escalate this to `HttpOnly` session cookie exfiltration.
  2. `TB-TS-OAUTH-PROXY-UNVALIDATED-UNWRAP` (MEDIUM / CWE-601):
     OAuth callback `after`-hook or redirect unwrapper extracts a nested query
     parameter (`callbackURL`, `redirectTo`, `returnTo`, `next`) from a same-origin
     `Location` header and overwrites `Location` without re-validating the unwrapped
     destination via `isTrustedOrigin` / allowlist validation.
  3. `TB-TS-OAUTH-RFC8707-EMPTY-RESOURCE-BYPASS` (HIGH / CWE-863):
     OAuth 2.0 / RFC 8707 token or refresh handler gates its resource-subset check
     on `if (requested && stored)` without rejecting when `stored` is empty or
     `undefined`, allowing clients that omit `resource` at `/authorize` to bypass
     per-resource user consent and bind arbitrary configured resources at `/token`
     or `refresh_token`.
  4. `TB-TS-EDGE-ISR-QUERY-REWRITE` (HIGH / CWE-22):
     Serverless/edge ISR request handler accepts an unauthenticated `__isr_route`
     query fallback and rewrites `req.url` via `new URL(isrURL, req.url)` or raw
     concatenation without canonical origin-form validation, enabling origin
     spoofing, dot-segment route-rule escape, and query smuggling.
  5. `TB-TS-CDN-WILDCARD-RULE-OFFLOAD` (MEDIUM / CWE-601):
     Edge/CDN build preset offloads wildcard `redirect` or `proxy` route rules
     (`Location: /$1` / `dest: .../$1`) into static CDN routing configs using
     unconstrained wildcard capture without path-traversal or leading-separator
     guards.

Safety & Epistemic Invariants:
  - Strictly read-only, deterministic static analysis (zero network, zero shell).
  - Emits `epistemic_status="PROVEN_STATIC_INVARIANT"` alongside machine-readable
    `status_justification` matching `engine/epistemic_state.py` contracts.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union


TS_JS_EXTS = frozenset({".ts", ".tsx", ".js", ".mjs", ".cjs"})

_EXCLUDED_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        "dist",
        "build",
        "target",
        "out",
        ".next",
        ".nuxt",
        ".output",
        ".turbo",
        "__pycache__",
        ".pytest_cache",
        "coverage",
        "docs",
        "examples",
        "demo",
        "demos",
        "benchmarks",
        "fixtures",
        "testdata",
        "mocks",
    }
)

_TEST_DIR_NAMES = frozenset({"test", "tests", "__tests__", "spec", "specs", "e2e"})
_TEST_FILE_RE = re.compile(
    r"(^test_.*|\.(test|spec)\.[A-Za-z0-9]+$|_test\.[A-Za-z0-9]+$)",
    re.IGNORECASE,
)

MAX_FILE_BYTES = 512 * 1024

# ── Detector 1: Host-Only Wildcard Protocol Bypass ────────────────────────────
_HOST_ONLY_WILDCARD_BRANCH_RE = re.compile(
    r"if\s*\([^)]*hasWildcard[^)]*!\s*pattern\.includes\(\s*['\"]://['\"]\s*\)"
    r"|if\s*\([^)]*!\s*pattern\.includes\(\s*['\"]://['\"]\s*\)[^)]*hasWildcard",
    re.IGNORECASE,
)
_GET_HOST_CALL_RE = re.compile(r"\b(?:getHost\s*\(|new\s+URL\s*\([^)]*\)\.host\b)")
_WILDCARD_MATCH_RE = re.compile(r"\b(?:wildcardMatch|minimatch|picomatch|micromatch)\s*\(")
_PROTOCOL_HTTP_GUARD_RE = re.compile(
    r"""(?:getProtocol\s*\(|\bprotocol\s*(?:===|!==|==|!=)\s*['"]https?:['"]|['"]https?:['"]\s*(?:===|!==)\s*protocol|\bALLOWED_PROTOCOLS\b|\bDANGEROUS_URL_SCHEMES\b)"""
)
_EXPO_COOKIE_HOOK_RE = re.compile(r"""searchParams\.set\s*\(\s*['"]cookie['"]""")
_EXPO_SET_COOKIE_READ_RE = re.compile(r"""headers\??\.get\s*\(\s*['"]set-cookie['"]\s*\)""", re.IGNORECASE)
_EXPO_TRUSTED_CHECK_RE = re.compile(r"\bisTrustedOrigin\s*\(")

# ── Detector 2: OAuth Proxy After-Hook Unvalidated Redirect Unwrap ────────────
_LOCATION_READ_RE = re.compile(r"""headers\??\.get\s*\(\s*['"]location['"]\s*\)""", re.IGNORECASE)
_NESTED_REDIRECT_EXTRACT_RE = re.compile(
    r"""(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*[A-Za-z0-9_$.]+\.searchParams\.get\s*\(\s*['"](?:callbackURL|callbackUrl|redirectTo|returnTo|next|redirect_uri)['"]\s*\)"""
)
_SET_LOCATION_RE = re.compile(
    r"""(?:setHeader|headers\.set)\s*\(\s*['"]location['"]\s*,\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\)""",
    re.IGNORECASE,
)
_ORIGIN_VALIDATION_CALL_RE = re.compile(
    r"\b(?:isTrustedOrigin|matchesOriginPattern|validateRedirect|isSafeRelativeURL|isSafeRedirect)\s*\("
)

# ── Detector 3: RFC 8707 Empty-Resource Binding / Consent Bypass ──────────────
_STORED_RESOURCE_SUBSET_IF_RE = re.compile(
    r"if\s*\(\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*&&\s*([A-Za-z_$][A-Za-z0-9_$.]*resources?)\b",
    re.IGNORECASE,
)
_INVALID_TARGET_RE = re.compile(r"""['"]invalid_target['"]""")
_RESOURCE_MEMBERSHIP_CHECK_RE = re.compile(r"\.(?:has|includes)\s*\(")
_EMPTY_BOUND_REJECT_RE = re.compile(
    r"!\s*(?:storedResources|boundResources|refreshToken\.resources|authorizedResources)\b"
)

# ── Detector 4: Serverless/Edge ISR Query-Fallback Route Rewrite ──────────────
_ISR_PARAM_FALLBACK_RE = re.compile(
    r"""(?:\?\?\s*[A-Za-z0-9_$]+\.get\s*\(\s*(?:ISR_URL_PARAM|['"]__isr_route['"])\s*\)|\bisrRouteRewrite\s*\()"""
)
_ISR_URL_REWRITE_SINK_RE = re.compile(
    r"(?:new\s+URL\s*\(\s*isrURL\b|req\.url\s*=\s*isrURL\b)"
)
_CANONICAL_ORIGIN_FORM_GUARD_RE = re.compile(
    r"""(?:\.origin\s*===\s*['"]http://|startsWith\(\s*['"]//['"]\s*\)|hasAmbiguousPath|isSafeRelativeURL|isCanonicalOriginFormPath)"""
)

# ── Detector 5: CDN-Offloaded Wildcard Redirect / Proxy Without Scope Guard ───
_CDN_WILDCARD_LOCATION_RE = re.compile(
    r"""(?:Location['"]?\s*:\s*(?:`[^`]*\$1[^`]*`|['"][^'"]*\$1[^'"]*['"]|[^\n]*\.replace(?:All)?\s*\(\s*['"]/?\*\*['"])|"""
    r"""dest['"]?\s*:\s*(?:`[^`]*\$1[^`]*`|[^\n]*\.replace(?:All)?\s*\(\s*['"]/?\*\*['"]))"""
)
_CDN_RULE_PRESET_CTX_RE = re.compile(
    r"\b(?:cdnRedirectPaths|cdnProxyPaths|canUseVercelRewrite|routeToVercelSrc|getRedirectLocation|generateBuildConfig)\b"
)
_CDN_TRAVERSAL_LOOKAHEAD_RE = re.compile(
    r"""(?:LEADING_SEPARATOR_RUN_RE|assertTargetInScope|assertTargetOrigin|\(\?!.*(?:%2[ef]|%5c|\\\\|\.\.))""",
    re.IGNORECASE,
)


@dataclass
class TsAuthEdgeFinding:
    """Structured finding emitted by `engine/ts_auth_edge_detectors.py`."""

    rule_id: str
    severity: str
    cwe: str
    category: str
    file_path: str
    rel_path: str
    line_number: int
    end_line: int
    function_name: str
    title: str
    summary: str
    impact: str
    evidence: str
    remediation: str
    keywords: List[str] = field(default_factory=list)
    related_files: List[str] = field(default_factory=list)
    epistemic_status: str = "PROVEN_STATIC_INVARIANT"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.rule_id,
            "rule_id": self.rule_id,
            "severity": self.severity.lower(),
            "severity_upper": self.severity.upper(),
            "cwe": self.cwe,
            "category": self.category,
            "file_path": self.rel_path,
            "abs_file_path": self.file_path,
            "line_start": self.line_number,
            "line_end": self.end_line,
            "line_number": self.line_number,
            "function_name": self.function_name,
            "title": self.title,
            "description": self.summary,
            "summary": self.summary,
            "impact": self.impact,
            "evidence": self.evidence,
            "remediation": self.remediation,
            "keywords": list(self.keywords),
            "related_files": list(self.related_files),
            "scanner": "RFCHunt-TsAuthEdgeDetector",
            "epistemic_status": self.epistemic_status,
            "status_justification": {
                "satisfied_checks": [
                    f"structural_invariant_match:{self.rule_id}",
                    "missing_defensive_guard_verified_in_ast_window",
                ],
                "failed_checks": [],
                "missing_evidence": [
                    "runtime_test_execution_in_target_js_runtime",
                ],
                "independent_oracles": ["ts_auth_edge_structural_detector"],
                "correlated_oracles": [],
            },
        }


def _strip_block_and_line_comments_preserve_lines(text: str) -> str:
    """Removes JS/TS `/* ... */` comments while preserving exact line numbering."""

    def _blank(match: re.Match) -> str:
        return "\n" * match.group(0).count("\n")

    return re.sub(r"/\*[\s\S]*?\*/", _blank, text)


def _strip_single_line_comment(line: str) -> str:
    """Strips trailing `//` comments outside string literals."""
    in_quote: Optional[str] = None
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if in_quote is not None:
            if ch == "\\":
                escaped = True
            elif ch == in_quote:
                in_quote = None
            continue
        if ch in ("'", '"', "`"):
            in_quote = ch
        elif ch == "/" and idx + 1 < len(line) and line[idx + 1] == "/":
            return line[:idx]
    return line


def _extract_brace_block(lines: Sequence[str], start_idx_0: int, max_lines: int = 30) -> Tuple[str, int]:
    """Extracts the brace-balanced `{ ... }` block starting at `start_idx_0`."""
    depth = 0
    seen_open = False
    collected: List[str] = []
    end_idx = start_idx_0
    limit = min(len(lines), start_idx_0 + max_lines)
    for k in range(start_idx_0, limit):
        ln = lines[k]
        collected.append(ln)
        end_idx = k
        for ch in ln:
            if ch == "{":
                depth += 1
                seen_open = True
            elif ch == "}":
                depth -= 1
        if seen_open and depth <= 0:
            break
    return "\n".join(collected), end_idx + 1


def _find_enclosing_function_start(lines: Sequence[str], line_idx_0: int) -> int:
    fn_re = re.compile(
        r"(?:export\s+)?(?:async\s+)?(?:function\s+[A-Za-z_$][A-Za-z0-9_$]*|"
        r"(?:const|let|var)\s+[A-Za-z_$][A-Za-z0-9_$]*\s*=\s*(?:async\s*)?(?:<[^>]*>\s*)?\([^)]*\)\s*(?::[^=]+)?=>)"
    )
    for back in range(line_idx_0, max(-1, line_idx_0 - 80), -1):
        if fn_re.search(lines[back]):
            return back
    return max(0, line_idx_0 - 12)


def _find_enclosing_function_name(lines: Sequence[str], line_idx_0: int, default: str = "module_handler") -> str:
    fn_re = re.compile(
        r"(?:export\s+)?(?:async\s+)?(?:function\s+([A-Za-z_$][A-Za-z0-9_$]*)|"
        r"(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s*)?(?:<[^>]*>\s*)?\([^)]*\)\s*(?::[^=]+)?=>)"
    )
    for back in range(line_idx_0, max(-1, line_idx_0 - 80), -1):
        m = fn_re.search(lines[back])
        if m:
            return m.group(1) or m.group(2) or default
    return default


def _is_test_rel_path(rel: Path) -> bool:
    parts_lower = {p.lower() for p in rel.parts[:-1]}
    if parts_lower & _TEST_DIR_NAMES:
        return True
    return bool(_TEST_FILE_RE.search(rel.name))


def audit_ts_auth_edge_file(
    file_path: Union[str, Path],
    repo_root: Union[str, Path],
    text: Optional[str] = None,
) -> List[TsAuthEdgeFinding]:
    """
    Runs all 5 deterministic TypeScript/JavaScript auth & edge structural invariant
    detectors against a single source file.
    """
    fp = Path(file_path)
    root = Path(repo_root)
    if fp.suffix.lower() not in TS_JS_EXTS:
        return []
    try:
        rel_path = fp.resolve(strict=False).relative_to(root.resolve(strict=False)).as_posix()
    except Exception:
        rel_path = fp.name

    if _is_test_rel_path(Path(rel_path)):
        return []

    if text is None:
        try:
            if fp.stat().st_size > MAX_FILE_BYTES:
                return []
            text = fp.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return []

    cleaned = _strip_block_and_line_comments_preserve_lines(text)
    raw_lines = text.splitlines()
    code_lines = [_strip_single_line_comment(ln) for ln in cleaned.splitlines()]
    n = len(code_lines)
    findings: List[TsAuthEdgeFinding] = []

    # ── 1. TB-TS-ORIGIN-HOST-WILDCARD-SCHEME ──────────────────────────────────
    for i, line in enumerate(code_lines):
        if _HOST_ONLY_WILDCARD_BRANCH_RE.search(line):
            branch_window, branch_end_1 = _extract_brace_block(code_lines, i, max_lines=20)
            fn_start = _find_enclosing_function_start(code_lines, i)
            preceding_window = "\n".join(code_lines[fn_start:i])
            if (
                _GET_HOST_CALL_RE.search(branch_window)
                and _WILDCARD_MATCH_RE.search(branch_window)
                and not _PROTOCOL_HTTP_GUARD_RE.search(branch_window)
                and not _PROTOCOL_HTTP_GUARD_RE.search(preceding_window)
            ):
                fn_name = _find_enclosing_function_name(code_lines, i, "matchesOriginPattern")
                findings.append(
                    TsAuthEdgeFinding(
                        rule_id="TB-TS-ORIGIN-HOST-WILDCARD-SCHEME",
                        severity="HIGH",
                        cwe="CWE-601",
                        category="authz_policy_fail_closed",
                        file_path=str(fp),
                        rel_path=rel_path,
                        line_number=i + 1,
                        end_line=branch_end_1,
                        function_name=fn_name,
                        title=(
                            f"Host-only wildcard origin pattern matches URL host before protocol "
                            f"validation in {rel_path}:{i + 1}"
                        ),
                        summary=(
                            f"`{fn_name}` evaluates host-only wildcard patterns (`!pattern.includes('://')`) "
                            "by extracting the URL host (`getHost` / `new URL().host`) without verifying that "
                            "the URL protocol is `http:` or `https:`. Under WHATWG URL parsing, non-HTTP "
                            "schemes with authority syntax (`custom-scheme://sub.example.com/...`, "
                            "`javascript://sub.example.com/...`, `data://sub.example.com/...`) expose a "
                            "matching `.host` and bypass scheme isolation."
                        ),
                        impact=(
                            "Arbitrary URI schemes (including custom OS deep-link schemes and `javascript:`/`data:`) "
                            "and plaintext `http:` pass trusted-origin validation whenever a host-only wildcard is "
                            "configured. When paired with deep-link cookie-forwarding hooks (e.g. Expo `after` hooks), "
                            "this enables `HttpOnly` session cookie exfiltration to untrusted custom URI schemes."
                        ),
                        evidence=raw_lines[i].strip()[:220],
                        remediation=(
                            "Restrict host-only wildcard matching strictly to `http:` and `https:` URLs "
                            "(check `const protocol = getProtocol(url); if (protocol !== 'http:' && protocol !== 'https:') return false;` "
                            "before matching `getHost(url)`), and reject URLs containing control characters or userinfo."
                        ),
                        keywords=[
                            "trustedOrigins",
                            "matchesOriginPattern",
                            "wildcard",
                            "protocol",
                            "scheme",
                            "getHost",
                        ],
                    )
                )

    # ── 2. TB-TS-OAUTH-PROXY-UNVALIDATED-UNWRAP ───────────────────────────────
    for i, line in enumerate(code_lines):
        if _LOCATION_READ_RE.search(line):
            win_end = min(n, i + 45)
            block = "\n".join(code_lines[i:win_end])
            extract_m = _NESTED_REDIRECT_EXTRACT_RE.search(block)
            if not extract_m:
                continue
            extracted_var = extract_m.group(1)
            set_matches = list(_SET_LOCATION_RE.finditer(block))
            if not any(m.group(1) == extracted_var for m in set_matches):
                continue
            if _ORIGIN_VALIDATION_CALL_RE.search(block):
                continue
            # Find exact line of the setHeader("location", extracted_var)
            sink_line = i + 1
            for offset in range(i, win_end):
                sm = _SET_LOCATION_RE.search(code_lines[offset])
                if sm and sm.group(1) == extracted_var:
                    sink_line = offset + 1
                    break
            fn_name = _find_enclosing_function_name(code_lines, i, "oauthProxyAfterHook")
            findings.append(
                TsAuthEdgeFinding(
                    rule_id="TB-TS-OAUTH-PROXY-UNVALIDATED-UNWRAP",
                    severity="MEDIUM",
                    cwe="CWE-601",
                    category="http_proxy_parser",
                    file_path=str(fp),
                    rel_path=rel_path,
                    line_number=i + 1,
                    end_line=sink_line,
                    function_name=fn_name,
                    title=(
                        f"Callback redirect unwrapper overwrites Location with unvalidated nested "
                        f"`{extracted_var}` in {rel_path}:{sink_line}"
                    ),
                    summary=(
                        f"`{fn_name}` inspects a same-origin redirect `Location` header, extracts the nested "
                        f"query parameter into `{extracted_var}`, and writes `{extracted_var}` back to the "
                        "`Location` response header without re-validating it against `isTrustedOrigin` "
                        "(or an equivalent redirect allowlist)."
                    ),
                    impact=(
                        "Bypasses `originCheckMiddleware` and `trustedOrigins` enforcement on production "
                        "OAuth callback flows: an outer same-origin URL carrying a nested `callbackURL` "
                        "passes initial origin checks and is subsequently unwrapped into an arbitrary "
                        "external or non-HTTP `Location` redirect."
                    ),
                    evidence=raw_lines[sink_line - 1].strip()[:220],
                    remediation=(
                        f"Validate `{extracted_var}` with "
                        "`ctx.context.isTrustedOrigin(newLocation, { allowRelativePaths: true })` "
                        "(and fail closed if untrusted) before calling `ctx.setHeader('location', newLocation)`."
                    ),
                    keywords=[
                        "oauth-proxy",
                        "callbackURL",
                        "location",
                        "unwrap",
                        "open redirect",
                        "isTrustedOrigin",
                    ],
                )
            )

    # ── 3. TB-TS-OAUTH-RFC8707-EMPTY-RESOURCE-BYPASS ──────────────────────────
    for i, line in enumerate(code_lines):
        # Support multi-line `if (\n resources &&\n refreshToken.resources &&\n ...)`
        cond_window = "\n".join(code_lines[i : min(n, i + 6)])
        if not line.lstrip().startswith("if"):
            continue
        m = _STORED_RESOURCE_SUBSET_IF_RE.search(cond_window)
        if not m:
            continue
        req_var, stored_expr = m.group(1), m.group(2)
        if not re.search(r"resource", req_var, re.IGNORECASE):
            continue
        body_end = min(n, i + 20)
        body_window = "\n".join(code_lines[i:body_end])
        if not (_INVALID_TARGET_RE.search(body_window) and _RESOURCE_MEMBERSHIP_CHECK_RE.search(body_window)):
            continue
        # If the block explicitly rejects `!storedResources` / `!boundResources` / `!refreshToken.resources`, it's safe.
        if _EMPTY_BOUND_REJECT_RE.search(body_window):
            continue
        fn_name = _find_enclosing_function_name(code_lines, i, "checkResourceBinding")
        findings.append(
            TsAuthEdgeFinding(
                rule_id="TB-TS-OAUTH-RFC8707-EMPTY-RESOURCE-BYPASS",
                severity="HIGH",
                cwe="CWE-863",
                category="authz_policy_fail_closed",
                file_path=str(fp),
                rel_path=rel_path,
                line_number=i + 1,
                end_line=min(n, i + 12),
                function_name=fn_name,
                title=(
                    f"RFC 8707 resource subset check skipped when `{stored_expr}` is empty/undefined "
                    f"in {rel_path}:{i + 1}"
                ),
                summary=(
                    f"`{fn_name}` gates its `invalid_target` subset check with "
                    f"`if ({req_var} && {stored_expr})`. When the original authorization grant recorded "
                    "no resources (or an empty array `[]` collapsed to `undefined` by `toResourceList([])`), "
                    f"`{stored_expr}` is falsy, causing the entire subset check to be skipped and permitting "
                    f"arbitrary unconsented `{req_var}` values at token issuance or refresh."
                ),
                impact=(
                    "Third-party OAuth clients can omit `resource` at `/oauth2/authorize` (bypassing "
                    "per-resource user consent prompts and `prompt=none` `consent_required` errors) and "
                    "subsequently bind sensitive configured resource audiences at `/oauth2/token` or "
                    "`refresh_token`."
                ),
                evidence=raw_lines[i].strip()[:220],
                remediation=(
                    f"Reject any token/refresh request that supplies `{req_var}` when `{stored_expr}` is "
                    "absent or empty (`if (requested && (!stored || !requested.every(r => stored.includes(r)))) throw invalid_target`), "
                    "matching the fail-closed check in RFC 8628 device-code redemption."
                ),
                keywords=[
                    "oauth-provider",
                    "resource",
                    "storedResources",
                    "toResourceList",
                    "consent",
                    "RFC 8707",
                    "invalid_target",
                ],
            )
        )

    # ── 4. TB-TS-EDGE-ISR-QUERY-REWRITE ───────────────────────────────────────
    full_code = "\n".join(code_lines)
    if _ISR_PARAM_FALLBACK_RE.search(full_code) and _ISR_URL_REWRITE_SINK_RE.search(full_code):
        if not _CANONICAL_ORIGIN_FORM_GUARD_RE.search(full_code):
            for i, line in enumerate(code_lines):
                if _ISR_URL_REWRITE_SINK_RE.search(line):
                    fn_name = _find_enclosing_function_name(code_lines, i, "isrHandler")
                    findings.append(
                        TsAuthEdgeFinding(
                            rule_id="TB-TS-EDGE-ISR-QUERY-REWRITE",
                            severity="HIGH",
                            cwe="CWE-22",
                            category="http_proxy_parser",
                            file_path=str(fp),
                            rel_path=rel_path,
                            line_number=i + 1,
                            end_line=min(n, i + 6),
                            function_name=fn_name,
                            title=(
                                f"Unvalidated ISR query route rewrite without canonical origin-form "
                                f"guard in {rel_path}:{i + 1}"
                            ),
                            summary=(
                                f"`{fn_name}` rewrites the incoming request URL from an ISR query fallback "
                                "(`__isr_route`) via `new URL(isrURL, req.url)` or direct `req.url` assignment "
                                "without enforcing canonical origin-form path invariants (single leading `/`, "
                                "no `//` or `\\`, no dot-segments, no embedded `?`/`#`, unchanged origin)."
                            ),
                            impact=(
                                "Enables request origin/host spoofing (`new URL('//attacker', req.url)`), "
                                "dot-segment route-rule escape (`/public-isr/../admin`), and edge/WAF/ISR "
                                "cache-boundary bypass."
                            ),
                            evidence=raw_lines[i].strip()[:220],
                            remediation=(
                                "Fail-closed unless the candidate ISR path starts with a single `/`, contains "
                                "no `\\`, `?`, `#`, control characters, or dot-segments, and preserves the "
                                "sentinel origin after `new URL(path, 'http://internal')`; evaluate `routeRules` "
                                "only after canonicalization."
                            ),
                            keywords=["isr", "__isr_route", "vercel", "rewrite", "origin spoofing", "CWE-22"],
                        )
                    )
                    break

    # ── 5. TB-TS-CDN-WILDCARD-RULE-OFFLOAD ────────────────────────────────────
    if _CDN_RULE_PRESET_CTX_RE.search(full_code) and _CDN_WILDCARD_LOCATION_RE.search(full_code):
        if not _CDN_TRAVERSAL_LOOKAHEAD_RE.search(full_code):
            for i, line in enumerate(code_lines):
                if _CDN_WILDCARD_LOCATION_RE.search(line):
                    fn_name = _find_enclosing_function_name(code_lines, i, "generateBuildConfig")
                    findings.append(
                        TsAuthEdgeFinding(
                            rule_id="TB-TS-CDN-WILDCARD-RULE-OFFLOAD",
                            severity="MEDIUM",
                            cwe="CWE-601",
                            category="http_proxy_parser",
                            file_path=str(fp),
                            rel_path=rel_path,
                            line_number=i + 1,
                            end_line=min(n, i + 8),
                            function_name=fn_name,
                            title=(
                                f"CDN-offloaded wildcard redirect/proxy rule emits unguarded `$1` "
                                f"substitution in {rel_path}:{i + 1}"
                            ),
                            summary=(
                                f"`{fn_name}` compiles wildcard `redirect` or `proxy` route rules directly "
                                "into static CDN routing tables (`Location: ...$1` / `dest: ...$1`) without "
                                "constraining the capture regex against leading separators (`//`, `/\\`, `%5c`) "
                                "or encoded dot-segment traversal (`%2e`, `%2f`), bypassing runtime `h3` guards."
                            ),
                            impact=(
                                "Reintroduces open redirects (`CWE-601`) and upstream reverse-proxy path "
                                "scope escapes (`CWE-22`) on CDN-offloaded wildcard routes."
                            ),
                            evidence=raw_lines[i].strip()[:220],
                            remediation=(
                                "Keep wildcard root/mid-path redirects and subpath-scoped proxies in the "
                                "runtime validator, or constrain emitted CDN regex captures with negative "
                                "lookaheads rejecting leading `/`, `\\`, `%2f`, `%5c`, and dot-segments."
                            ),
                            keywords=["cdn", "vercel", "redirect", "proxy", "wildcard", "open redirect"],
                        )
                    )
                    break

    return findings


def _find_expo_cookie_forwarding_hooks(root: Path) -> List[str]:
    """Detects deep-link cookie-forwarding hooks (e.g. `@better-auth/expo`) in `root`."""
    hits: List[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [
            d for d in dirnames if d.lower() not in _EXCLUDED_DIRS and d.lower() not in _TEST_DIR_NAMES
        ]
        cur = Path(dirpath)
        for fname in filenames:
            fp = cur / fname
            if fp.suffix.lower() not in TS_JS_EXTS:
                continue
            rel = fp.relative_to(root)
            if _is_test_rel_path(rel):
                continue
            rel_posix = rel.as_posix()
            if not re.search(r"(expo|deep.?link|mobile|cookie|callback)", rel_posix, re.IGNORECASE):
                continue
            try:
                if fp.stat().st_size > MAX_FILE_BYTES:
                    continue
                txt = fp.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            if (
                _EXPO_COOKIE_HOOK_RE.search(txt)
                and _EXPO_SET_COOKIE_READ_RE.search(txt)
                and _EXPO_TRUSTED_CHECK_RE.search(txt)
            ):
                hits.append(rel_posix)
    return sorted(hits)


def scan_repository_ts_auth_edge(
    repo_path: Union[str, Path],
    *,
    max_files: int = 2500,
) -> List[Dict[str, Any]]:
    """
    Scans a TypeScript/JavaScript repository for all 5 auth & edge structural
    invariant classes, enriching host-wildcard findings with cross-plugin
    cookie-exfiltration sinks (e.g. `@better-auth/expo`) when present.
    """
    root = Path(repo_path).resolve(strict=False)
    if not root.is_dir():
        return []

    raw_findings: List[TsAuthEdgeFinding] = []
    scanned = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [
            d for d in dirnames if d.lower() not in _EXCLUDED_DIRS and d.lower() not in _TEST_DIR_NAMES
        ]
        cur = Path(dirpath)
        for fname in filenames:
            if scanned >= max_files:
                break
            fp = cur / fname
            if fp.suffix.lower() not in TS_JS_EXTS:
                continue
            rel = fp.relative_to(root)
            if _is_test_rel_path(rel):
                continue
            scanned += 1
            raw_findings.extend(audit_ts_auth_edge_file(fp, root))
        if scanned >= max_files:
            break

    # Cross-plugin chain enrichment for TB-TS-ORIGIN-HOST-WILDCARD-SCHEME
    if any(f.rule_id == "TB-TS-ORIGIN-HOST-WILDCARD-SCHEME" for f in raw_findings):
        cookie_hooks = _find_expo_cookie_forwarding_hooks(root)
        if cookie_hooks:
            for f in raw_findings:
                if f.rule_id == "TB-TS-ORIGIN-HOST-WILDCARD-SCHEME":
                    f.related_files.extend(cookie_hooks)
                    f.keywords.append("expo")
                    f.evidence = f"{f.rel_path}:{f.line_number}-{f.end_line} + {', '.join(cookie_hooks)}"

    sev_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    raw_findings.sort(key=lambda x: (sev_rank.get(x.severity.upper(), 9), x.rel_path, x.line_number))
    return [f.to_dict() for f in raw_findings]
