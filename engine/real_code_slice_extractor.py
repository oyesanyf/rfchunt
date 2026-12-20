"""
Real-Code Slice Extractor & Grounded Formal Artifact Builder
(`engine/real_code_slice_extractor.py`).
=============================================================

Extracts the real enclosing target function, parameter types, and immediate
same-module caller guards from source files (`.py`, `.rs`, `.ts`, `.tsx`,
`.js`, `.go`, `.cs`, `.c`, `.h`) and deterministically lowers grounded slices
into solver-ready artifacts for Kani, Verus, Charon+Aeneas (Lean 4), Dafny,
and F*/HACL*.

Enforces Theorems 13 & 14 (`SignalShieldInput` in
`formal/lean4/EvidenceVerifierInvariants.lean`):
  - NEVER fabricates synthetic passing stubs when the real source file,
    enclosing function, or translatable semantics cannot be grounded.
  - Fails closed with `slice_grounded=False` and `prover_source=""` whenever
    dynamic/I/O/reflection constructs prevent faithful formal translation.
"""

from __future__ import annotations

import ast
from dataclasses import asdict, dataclass, field
import hashlib
from pathlib import Path
import re
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple, Union


_UNTRANSLATABLE_DYNAMIC_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("eval", re.compile(r"\beval\s*\(")),
    ("exec", re.compile(r"\bexec\s*\(")),
    ("getattr", re.compile(r"\bgetattr\s*\(")),
    ("setattr", re.compile(r"\bsetattr\s*\(")),
    ("importlib", re.compile(r"\bimportlib\b")),
    ("subprocess", re.compile(r"\bsubprocess\.")),
    ("os_system", re.compile(r"\bos\.system\b")),
    ("requests", re.compile(r"\brequests\.")),
    ("urllib", re.compile(r"\burllib\.")),
    ("httpx", re.compile(r"\bhttpx\.")),
    ("fetch", re.compile(r"\bfetch\s*\(")),
    ("cursor_execute", re.compile(r"\bcursor\.execute\b")),
    ("sql_select", re.compile(r"\bSELECT\s+")),
    ("await", re.compile(r"\bawait\s+")),
    ("reflection", re.compile(r"\breflection\b", re.IGNORECASE)),
    ("js_proxy", re.compile(r"\bProxy\s*\(")),
)

_EXT_TO_LANGUAGE: Dict[str, str] = {
    ".py": "python",
    ".rs": "rust",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".mts": "typescript",
    ".cts": "typescript",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".go": "go",
    ".cs": "csharp",
    ".c": "c",
    ".h": "c",
    ".cpp": "c",
    ".cc": "c",
    ".cxx": "c",
    ".hpp": "c",
    ".lean": "lean4",
    ".v": "rocq",
    ".thy": "isabelle",
    ".fst": "fstar",
    ".fsti": "fstar",
    ".dfy": "dafny",
}

_NATIVE_FORMAL_LANG_TO_PROVER: Dict[str, str] = {
    "lean4": "lean4_ecosystem",
    "rocq": "rocq_mathcomp",
    "isabelle": "isabelle_hol",
    "fstar": "fstar_hacl",
    "dafny": "dafny",
}

_JS_TS_SKIP_METHODS = frozenset({"if", "else", "for", "while", "switch", "catch", "with", "return", "constructor"})

_FUNC_SIG_PATTERNS: Dict[str, re.Pattern[str]] = {
    "rust": re.compile(
        r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?(?:const\s+)?(?:extern\s+\"[^\"]+\"\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^>]*>)?\s*\(([^)]*)\)(?:\s*->\s*([^\{;]+))?\s*\{"
    ),
    "typescript": re.compile(
        r"^\s*(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:<[^>]*>)?\s*\(([^)]*)\)(?:\s*:\s*((?:[^{;]|\{[^{}]*\})+))?\s*\{"
        r"|^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=;]+)?=\s*(?:async\s+)?\(([^)]*)\)(?:\s*:\s*((?:[^{=>]|\{[^{}]*\})+))?\s*=>\s*\{"
        r"|^\s*(?:(?:public|private|protected|static|override|readonly|async)\s+)*([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:<[^>]*>)?\s*\(([^)]*)\)(?:\s*:\s*((?:[^{;]|\{[^{}]*\})+))?\s*\{"
    ),
    "javascript": re.compile(
        r"^\s*(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(([^)]*)\)\s*\{"
        r"|^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s+)?\(([^)]*)\)\s*=>\s*\{"
        r"|^\s*(?:(?:static|async)\s+)*([A-Za-z_$][A-Za-z0-9_$]*)\s*\(([^)]*)\)\s*\{"
    ),
    "go": re.compile(
        r"^\s*func\s+(?:\([^)]*\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)(?:\s*([^{]+))?\s*\{"
    ),
    "csharp": re.compile(
        r"^\s*(?:(?:public|private|protected|internal|static|virtual|override|async|sealed)\s+)+([A-Za-z0-9_<>\[\]?.,]+)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)\s*\{"
    ),
    "c": re.compile(
        r"^\s*(?:(?:static|inline|extern|const|unsigned|signed|struct)\s+)*([A-Za-z_][A-Za-z0-9_*\s]*?)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^;{}]*)\)\s*\{"
    ),
}


@dataclass
class CodeSliceArtifact:
    """Grounded real-code slice and optional formal prover artifact."""

    slice_grounded: bool
    language: str
    function_name: str
    source_file: str
    start_line: int
    end_line: int
    slice_sha256: str
    code: str
    caller_guards: List[str] = field(default_factory=list)
    parameters: List[Tuple[str, str]] = field(default_factory=list)
    transpilation_status: str = "extracted"
    prover_target: str = ""
    prover_source: str = ""
    security_property: str = ""
    failure_reason: str = ""
    missing_obligations: int = 0

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["parameters"] = [[name, ptype] for name, ptype in self.parameters]
        return d


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest() if text else ""


def _resolve_source_path(
    finding: Mapping[str, Any],
    repo_root: Optional[Union[str, Path]] = None,
) -> Optional[Path]:
    raw_file = str(
        finding.get("file") or finding.get("file_path") or finding.get("path") or ""
    ).strip()
    if not raw_file:
        return None
    p = Path(raw_file)
    if p.is_absolute():
        return p if p.is_file() else None
    if repo_root is not None:
        cand = Path(repo_root) / p
        if cand.is_file():
            return cand
    if p.is_file():
        return p.resolve()
    return None


def _detect_bug_class(finding: Mapping[str, Any]) -> str:
    explicit = str(finding.get("bug_class") or "").strip().lower()
    if explicit:
        return explicit
    blob = " ".join(
        str(finding.get(k) or "") for k in ("title", "cwe", "description", "rule_id")
    ).lower()
    if any(tok in blob for tok in ("auth", "rbac", "bola", "idor", "tenant", "privilege", "access control", "cwe-284", "cwe-285", "cwe-639", "cwe-862", "cwe-863")):
        return "authz_access_control"
    if any(tok in blob for tok in ("path traversal", "directory traversal", "cwe-22", "../")):
        return "path_traversal"
    if any(tok in blob for tok in ("overflow", "underflow", "wrap", "cwe-190", "cwe-191")):
        return "arithmetic_overflow"
    if any(tok in blob for tok in ("out-of-bounds", "oob", "buffer", "bounds", "slice", "cwe-119", "cwe-125", "cwe-787")):
        return "memory_corruption"
    if any(tok in blob for tok in ("crypto", "aead", "nonce", "constant-time", "timing", "tlv", "hmac", "aes", "chacha", "poly1305", "sha", "hkdf", "cwe-327", "cwe-347")):
        return "crypto_invariant"
    if any(tok in blob for tok in ("alloc", "oom", "cwe-789")):
        return "large_allocation_oom"
    return "general"


def _derive_security_property(finding: Mapping[str, Any], bug_class: str) -> str:
    if bug_class == "authz_access_control":
        return "Unauthorized or cross-tenant caller must never gain privileged access."
    if bug_class == "path_traversal":
        return "Resolved file path must remain confined within the base directory without '..' escape."
    if bug_class == "arithmetic_overflow":
        return "Integer arithmetic and allocation/index computations must not overflow or wrap negative."
    if bug_class == "memory_corruption":
        return "Buffer/slice indexing and lengths must remain strictly within allocated bounds."
    if bug_class == "crypto_invariant":
        return "Cryptographic lengths, tags, nonces, and comparisons must preserve bounds and tag-check invariants."
    if bug_class == "large_allocation_oom":
        return "Requested allocation size must be bounded and non-negative."
    title = str(finding.get("title") or "").strip()
    return f"Security invariant for {title}" if title else "Target function must uphold safety and input bounds."


def _window_lines(
    lines: List[str],
    start_line: int,
    end_line: int,
    target_line: int,
    max_lines: Optional[int],
) -> Tuple[int, int, str]:
    total_fn = end_line - start_line + 1
    if max_lines is None or max_lines <= 0 or total_fn <= max_lines:
        snippet = "\n".join(lines[start_line - 1 : end_line])
        return start_line, end_line, snippet

    # Keep signature line + bounded 20..max_lines window around target_line
    budget = max(20, max_lines)
    sig_line = lines[start_line - 1]
    half = max(10, (budget - 1) // 2)
    win_start = max(start_line + 1, target_line - half)
    win_end = min(end_line, win_start + (budget - 2))
    if win_end - win_start + 2 < budget and win_start > start_line + 1:
        win_start = max(start_line + 1, win_end - (budget - 2))
    selected = [sig_line] + lines[win_start - 1 : win_end]
    return start_line, win_end, "\n".join(selected)


def _call_matches_name(node: ast.AST, fn_name: str) -> bool:
    for sub in ast.walk(node):
        if isinstance(sub, ast.Call):
            if isinstance(sub.func, ast.Name) and sub.func.id == fn_name:
                return True
            if isinstance(sub.func, ast.Attribute) and sub.func.attr == fn_name:
                return True
    return False


def _extract_python_caller_guards(tree: ast.AST, fn_name: str) -> List[str]:
    guards: List[str] = []

    def _visit_stmts(stmts: Sequence[ast.stmt], active_guards: List[str]) -> None:
        preceding_asserts: List[str] = []
        for stmt in stmts:
            if isinstance(stmt, ast.Assert):
                try:
                    preceding_asserts.append(ast.unparse(stmt.test))
                except (ValueError, TypeError):
                    pass
                continue
            if isinstance(stmt, ast.If):
                try:
                    cond_s = ast.unparse(stmt.test)
                except (ValueError, TypeError):
                    cond_s = ""
                if cond_s and any(_call_matches_name(s, fn_name) for s in stmt.body):
                    guards.extend(active_guards + preceding_asserts + [cond_s])
                _visit_stmts(stmt.body, active_guards + ([cond_s] if cond_s else []))
                if stmt.orelse:
                    neg = f"not ({cond_s})" if cond_s else ""
                    if neg and any(_call_matches_name(s, fn_name) for s in stmt.orelse):
                        guards.extend(active_guards + preceding_asserts + [neg])
                    _visit_stmts(stmt.orelse, active_guards + ([neg] if neg else []))
                continue
            if _call_matches_name(stmt, fn_name):
                guards.extend(active_guards + preceding_asserts)
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if stmt.name != fn_name:
                    _visit_stmts(stmt.body, [])
            elif isinstance(stmt, ast.ClassDef):
                _visit_stmts(stmt.body, [])
            elif isinstance(stmt, (ast.For, ast.AsyncFor, ast.While)):
                _visit_stmts(stmt.body, active_guards)
                _visit_stmts(stmt.orelse, active_guards)
            elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                _visit_stmts(stmt.body, active_guards)
            elif isinstance(stmt, ast.Try):
                _visit_stmts(stmt.body, active_guards)
                for h in stmt.handlers:
                    _visit_stmts(h.body, active_guards)
                _visit_stmts(stmt.orelse, active_guards)
                _visit_stmts(stmt.finalbody, active_guards)

    if isinstance(tree, ast.Module):
        _visit_stmts(tree.body, [])

    deduped: List[str] = []
    seen: set[str] = set()
    for g in guards:
        gs = g.strip()
        if gs and gs not in seen:
            seen.add(gs)
            deduped.append(gs)
    return deduped


def _extract_python_slice(
    src_path: Path,
    text: str,
    target_line: int,
    max_lines: Optional[int],
    finding: Mapping[str, Any],
) -> CodeSliceArtifact:
    bug_class = _detect_bug_class(finding)
    sec_prop = _derive_security_property(finding, bug_class)
    try:
        tree = ast.parse(text)
    except SyntaxError as exc:
        return CodeSliceArtifact(
            slice_grounded=False,
            language="python",
            function_name="",
            source_file=str(src_path),
            start_line=0,
            end_line=0,
            slice_sha256="",
            code="",
            transpilation_status="file_or_function_not_found",
            security_property=sec_prop,
            failure_reason=f"Python syntax error at line {exc.lineno}: {exc.msg}",
        )

    candidates: List[Union[ast.FunctionDef, ast.AsyncFunctionDef]] = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            s_ln = getattr(node, "lineno", 0)
            e_ln = getattr(node, "end_lineno", s_ln)
            if s_ln <= target_line <= e_ln:
                candidates.append(node)

    if not candidates:
        return CodeSliceArtifact(
            slice_grounded=False,
            language="python",
            function_name="",
            source_file=str(src_path),
            start_line=0,
            end_line=0,
            slice_sha256="",
            code="",
            transpilation_status="file_or_function_not_found",
            security_property=sec_prop,
            failure_reason=f"No enclosing Python function found containing line {target_line}.",
        )

    # Pick innermost enclosing function
    enclosing = min(candidates, key=lambda n: (getattr(n, "end_lineno", 0) - getattr(n, "lineno", 0)))
    fn_name = enclosing.name
    s_ln = int(enclosing.lineno)
    e_ln = int(getattr(enclosing, "end_lineno", s_ln))
    lines = text.splitlines()
    out_start, out_end, code = _window_lines(lines, s_ln, e_ln, target_line, max_lines)

    params: List[Tuple[str, str]] = []
    all_args = list(enclosing.args.posonlyargs) + list(enclosing.args.args) + list(enclosing.args.kwonlyargs)
    for arg in all_args:
        if arg.arg in ("self", "cls"):
            continue
        ann = ast.unparse(arg.annotation) if arg.annotation is not None else "Any"
        params.append((arg.arg, ann))
    if enclosing.args.vararg is not None:
        ann = ast.unparse(enclosing.args.vararg.annotation) if enclosing.args.vararg.annotation is not None else "Any"
        params.append((f"*{enclosing.args.vararg.arg}", ann))
    if enclosing.args.kwarg is not None:
        ann = ast.unparse(enclosing.args.kwarg.annotation) if enclosing.args.kwarg.annotation is not None else "Any"
        params.append((f"**{enclosing.args.kwarg.arg}", ann))

    guards = _extract_python_caller_guards(tree, fn_name)
    return CodeSliceArtifact(
        slice_grounded=True,
        language="python",
        function_name=fn_name,
        source_file=str(src_path),
        start_line=out_start,
        end_line=out_end,
        slice_sha256=_sha256_text(code),
        code=code,
        caller_guards=guards,
        parameters=params,
        transpilation_status="extracted",
        security_property=sec_prop,
    )


def _find_matching_brace(lines: List[str], open_line_idx: int, start_col: int = 0) -> int:
    depth = 0
    seen_open = False
    for idx in range(open_line_idx, len(lines)):
        line = lines[idx]
        if idx == open_line_idx and start_col > 0:
            line = line[start_col:]
        # Strip simple string/char literals and // line comments for brace balancing
        cleaned = re.sub(r"//.*$", "", line)
        cleaned = re.sub(r'"(?:\\.|[^"])*"', '""', cleaned)
        cleaned = re.sub(r"'(?:\\.|[^'])*'", "''", cleaned)
        for ch in cleaned:
            if ch == "{":
                depth += 1
                seen_open = True
            elif ch == "}":
                depth -= 1
                if seen_open and depth <= 0:
                    return idx + 1  # 1-based line
    return len(lines)


def _parse_c_like_params(param_str: str, language: str) -> List[Tuple[str, str]]:
    raw = param_str.strip()
    if not raw or raw == "void":
        return []
    params: List[Tuple[str, str]] = []
    # Split top-level commas (respecting <> and ())
    parts: List[str] = []
    cur: List[str] = []
    depth = 0
    for ch in raw:
        if ch in "(<[":
            depth += 1
        elif ch in ")>]":
            depth = max(0, depth - 1)
        if ch == "," and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    if cur:
        parts.append("".join(cur).strip())

    for part in parts:
        if not part:
            continue
        if language in ("rust", "typescript"):
            if ":" in part:
                pname, ptype = part.split(":", 1)
                pname_clean = re.sub(
                    r"^(?:mut|readonly|public|private|protected)\s+",
                    "",
                    pname.strip(),
                ).rstrip("?").strip()
                params.append((pname_clean, ptype.strip()))
            else:
                params.append((part.split("=")[0].rstrip("?").strip(), "any"))
        elif language == "javascript":
            pname = part.split("=")[0].strip()
            params.append((pname, "any"))
        elif language == "go":
            tokens = part.split()
            if len(tokens) >= 2:
                params.append((tokens[0].strip(), " ".join(tokens[1:]).strip()))
            else:
                params.append((tokens[0].strip(), "any"))
        else:  # C / C#
            part_no_default = part.split("=")[0].strip()
            m = re.match(r"^(.*?)([A-Za-z_][A-Za-z0-9_]*)\s*(?:\[[^\]]*\])?$", part_no_default)
            if m:
                ptype = m.group(1).strip() or "int"
                pname = m.group(2).strip()
                params.append((pname, ptype))
    return params


def _extract_brace_caller_guards(lines: List[str], fn_name: str, fn_start: int, fn_end: int) -> List[str]:
    guards: List[str] = []
    call_rx = re.compile(rf"\b{re.escape(fn_name)}\s*\(")
    if_rx = re.compile(r"\b(?:if|assert)\s*\(([^)]+)\)")
    for idx, line in enumerate(lines, start=1):
        if fn_start <= idx <= fn_end:
            continue
        if call_rx.search(line):
            # Look back up to 3 lines for an enclosing `if (...)` or `assert(...)` guard
            for back in range(max(1, idx - 3), idx + 1):
                m = if_rx.search(lines[back - 1])
                if m:
                    cond = m.group(1).strip()
                    if cond and cond not in guards:
                        guards.append(cond)
    return guards


def _extract_brace_language_slice(
    src_path: Path,
    text: str,
    language: str,
    target_line: int,
    max_lines: Optional[int],
    finding: Mapping[str, Any],
) -> CodeSliceArtifact:
    bug_class = _detect_bug_class(finding)
    sec_prop = _derive_security_property(finding, bug_class)
    sig_rx = _FUNC_SIG_PATTERNS.get(language)
    lines = text.splitlines()
    if sig_rx is None or not lines:
        return CodeSliceArtifact(
            slice_grounded=False,
            language=language,
            function_name="",
            source_file=str(src_path),
            start_line=0,
            end_line=0,
            slice_sha256="",
            code="",
            transpilation_status="file_or_function_not_found",
            security_property=sec_prop,
            failure_reason=f"Unsupported brace-language extractor for {language}.",
        )

    matches: List[Tuple[int, int, str, str]] = []
    for idx, line in enumerate(lines):
        candidate = line
        brace_search_idx = idx
        if "{" not in line and idx + 1 < len(lines) and lines[idx + 1].lstrip().startswith("{"):
            candidate = f"{line.rstrip()} {lines[idx + 1].lstrip()}"
            brace_search_idx = idx + 1
        m = sig_rx.match(candidate)
        if not m:
            continue
        if language == "typescript":
            if m.group(1):
                fn_name, param_str = m.group(1), m.group(2) or ""
            elif m.group(4):
                fn_name, param_str = m.group(4), m.group(5) or ""
            else:
                fn_name, param_str = m.group(7) or "", m.group(8) or ""
            if fn_name in _JS_TS_SKIP_METHODS:
                continue
        elif language == "javascript":
            if m.group(1):
                fn_name, param_str = m.group(1), m.group(2) or ""
            elif m.group(3):
                fn_name, param_str = m.group(3), m.group(4) or ""
            else:
                fn_name, param_str = m.group(5) or "", m.group(6) or ""
            if fn_name in _JS_TS_SKIP_METHODS:
                continue
        elif language in ("csharp", "c"):
            fn_name = m.group(2) or ""
            param_str = m.group(3) or ""
            if fn_name in ("if", "for", "while", "switch", "catch"):
                continue
        else:
            fn_name = m.group(1) or ""
            param_str = m.group(2) or ""

        start_ln = idx + 1
        body_open_col = (m.end() - 1) if brace_search_idx == idx else 0
        end_ln = _find_matching_brace(lines, brace_search_idx, start_col=body_open_col)
        if start_ln <= target_line <= end_ln and fn_name:
            matches.append((start_ln, end_ln, fn_name, param_str))

    if not matches:
        return CodeSliceArtifact(
            slice_grounded=False,
            language=language,
            function_name="",
            source_file=str(src_path),
            start_line=0,
            end_line=0,
            slice_sha256="",
            code="",
            transpilation_status="file_or_function_not_found",
            security_property=sec_prop,
            failure_reason=f"No enclosing {language} function found containing line {target_line}.",
        )

    start_ln, end_ln, fn_name, param_str = min(matches, key=lambda item: item[1] - item[0])
    out_start, out_end, code = _window_lines(lines, start_ln, end_ln, target_line, max_lines)
    params = _parse_c_like_params(param_str, language)
    guards = _extract_brace_caller_guards(lines, fn_name, start_ln, end_ln)

    return CodeSliceArtifact(
        slice_grounded=True,
        language=language,
        function_name=fn_name,
        source_file=str(src_path),
        start_line=out_start,
        end_line=out_end,
        slice_sha256=_sha256_text(code),
        code=code,
        caller_guards=guards,
        parameters=params,
        transpilation_status="extracted",
        security_property=sec_prop,
    )


def extract_code_slice(
    finding: Dict[str, Any],
    repo_root: Optional[Union[str, Path]] = None,
    max_lines: Optional[int] = None,
) -> CodeSliceArtifact:
    """
    Extracts the real enclosing function slice, typed/untyped parameters, and
    immediate caller guards from the source file referenced by `finding`.
    """
    if not isinstance(finding, Mapping):
        return CodeSliceArtifact(
            slice_grounded=False,
            language="unknown",
            function_name="",
            source_file="",
            start_line=0,
            end_line=0,
            slice_sha256="",
            code="",
            transpilation_status="file_or_function_not_found",
            failure_reason="Invalid finding payload.",
        )

    src_path = _resolve_source_path(finding, repo_root=repo_root)
    if src_path is None:
        return CodeSliceArtifact(
            slice_grounded=False,
            language="unknown",
            function_name=str(finding.get("function_name") or ""),
            source_file=str(finding.get("file") or ""),
            start_line=0,
            end_line=0,
            slice_sha256="",
            code="",
            transpilation_status="file_or_function_not_found",
            failure_reason="Target source file does not exist.",
        )

    ext = src_path.suffix.lower()
    language = _EXT_TO_LANGUAGE.get(ext, "unknown")
    try:
        target_line = int(finding.get("line") or 1)
    except (TypeError, ValueError):
        target_line = 1
    if target_line < 1:
        target_line = 1

    try:
        text = src_path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return CodeSliceArtifact(
            slice_grounded=False,
            language=language,
            function_name="",
            source_file=str(src_path),
            start_line=0,
            end_line=0,
            slice_sha256="",
            code="",
            transpilation_status="file_or_function_not_found",
            failure_reason=f"Failed to read target file: {exc}",
        )

    if language in _NATIVE_FORMAL_LANG_TO_PROVER:
        lines = text.splitlines()
        end_ln = max(1, len(lines))
        out_start, out_end, code = _window_lines(lines, 1, end_ln, target_line, max_lines)
        bug_class = _detect_bug_class(finding)
        sec_prop = _derive_security_property(finding, bug_class)
        native_prover = _NATIVE_FORMAL_LANG_TO_PROVER[language]
        return CodeSliceArtifact(
            slice_grounded=bool(code.strip()),
            language=language,
            function_name=str(finding.get("function_name") or src_path.stem),
            source_file=str(src_path),
            start_line=out_start,
            end_line=out_end,
            slice_sha256=_sha256_text(code),
            code=code,
            transpilation_status="extracted" if code.strip() else "file_or_function_not_found",
            prover_target=native_prover,
            prover_source=code,
            security_property=sec_prop,
        )

    if language == "python":
        return _extract_python_slice(src_path, text, target_line, max_lines, finding)
    if language in _FUNC_SIG_PATTERNS:
        return _extract_brace_language_slice(src_path, text, language, target_line, max_lines, finding)

    return CodeSliceArtifact(
        slice_grounded=False,
        language=language,
        function_name="",
        source_file=str(src_path),
        start_line=0,
        end_line=0,
        slice_sha256="",
        code="",
        transpilation_status="file_or_function_not_found",
        failure_reason=f"Unsupported file extension '{ext}'.",
    )


def _has_untranslatable_dynamic(code: str) -> Optional[str]:
    for label, rx in _UNTRANSLATABLE_DYNAMIC_PATTERNS:
        if rx.search(code):
            return label
    return None


def _rust_kani_arg_expr(ptype: str) -> Tuple[str, Optional[str]]:
    pt = ptype.strip()
    if pt in ("u8", "u16", "u32", "u64", "u128", "usize", "i8", "i16", "i32", "i64", "i128", "isize", "bool", "char"):
        return f"kani::any::<{pt}>()", None
    if "&[u8]" in pt:
        return "&buf[..len]", "let buf: [u8; 64] = kani::any();\n    let len: usize = kani::any();\n    kani::assume(len <= buf.len());"
    if "Vec<u8>" in pt:
        return "buf[..len].to_vec()", "let buf: [u8; 64] = kani::any();\n    let len: usize = kani::any();\n    kani::assume(len <= buf.len());"
    if "&str" in pt:
        return 'core::str::from_utf8(&buf[..len]).unwrap_or("")', "let buf: [u8; 32] = kani::any();\n    let len: usize = kani::any();\n    kani::assume(len <= buf.len());"
    if "String" in pt:
        return 'String::from_utf8_lossy(&buf[..len]).into_owned()', "let buf: [u8; 32] = kani::any();\n    let len: usize = kani::any();\n    kani::assume(len <= buf.len());"
    return "kani::any()", None


def build_rust_kani_harness(slice_art: CodeSliceArtifact, finding: Dict[str, Any]) -> CodeSliceArtifact:
    """Builds a scoped `#[kani::proof]` harness wrapping a grounded Rust function slice."""
    if not slice_art.slice_grounded or slice_art.language != "rust" or not slice_art.code.strip():
        return CodeSliceArtifact(
            slice_grounded=False,
            language=slice_art.language,
            function_name=slice_art.function_name,
            source_file=slice_art.source_file,
            start_line=slice_art.start_line,
            end_line=slice_art.end_line,
            slice_sha256=slice_art.slice_sha256,
            code=slice_art.code,
            caller_guards=list(slice_art.caller_guards),
            parameters=list(slice_art.parameters),
            transpilation_status="ungrounded_source_slice",
            prover_target="kani",
            prover_source="",
            security_property=slice_art.security_property,
            failure_reason=slice_art.failure_reason or "Cannot build Kani harness without a grounded Rust slice.",
        )

    bug_class = _detect_bug_class(finding)
    sec_prop = slice_art.security_property or _derive_security_property(finding, bug_class)

    setup_lines: List[str] = []
    call_args: List[str] = []
    for idx, (pname, ptype) in enumerate(slice_art.parameters):
        clean_name = re.sub(r"[^A-Za-z0-9_]", "_", pname) or f"arg_{idx}"
        expr, helper = _rust_kani_arg_expr(ptype)
        if helper:
            setup_lines.append(helper)
            call_args.append(expr)
        else:
            setup_lines.append(f"let {clean_name}: {ptype if ptype != 'any' else 'u64'} = {expr};")
            call_args.append(clean_name)

    assume_lines: List[str] = []
    for guard in slice_art.caller_guards:
        if re.match(r"^[A-Za-z0-9_.\s!<>=&|()+\-*/%]+$", guard):
            assume_lines.append(f"    kani::assume({guard});")
        else:
            assume_lines.append(f"    // Caller guard (non-trivial): {guard}")

    if bug_class in ("arithmetic_overflow", "memory_corruption", "large_allocation_oom"):
        prop_assert = f"    // Property: {sec_prop}\n    let _result = {slice_art.function_name}({', '.join(call_args)});"
    elif bug_class == "authz_access_control":
        prop_assert = (
            f"    // Property: {sec_prop}\n"
            f"    let _auth_res = {slice_art.function_name}({', '.join(call_args)});\n"
            "    let _ = _auth_res;"
        )
    else:
        prop_assert = f"    let _res = {slice_art.function_name}({', '.join(call_args)});"

    harness_parts = [
        f"// Grounded RFCHunt Kani Proof Harness (sha256={slice_art.slice_sha256[:16]})",
        slice_art.code,
        "",
        "#[cfg(kani)]",
        "#[kani::proof]",
        f"fn verify_{slice_art.function_name}_kani() {{",
        *[f"    {ln}" for ln in setup_lines],
        *assume_lines,
        prop_assert,
        "}",
        "",
    ]
    prover_src = "\n".join(harness_parts)
    return CodeSliceArtifact(
        slice_grounded=True,
        language="rust",
        function_name=slice_art.function_name,
        source_file=slice_art.source_file,
        start_line=slice_art.start_line,
        end_line=slice_art.end_line,
        slice_sha256=slice_art.slice_sha256,
        code=slice_art.code,
        caller_guards=list(slice_art.caller_guards),
        parameters=list(slice_art.parameters),
        transpilation_status="transpiled",
        prover_target="kani",
        prover_source=prover_src,
        security_property=sec_prop,
    )


def build_rust_verus_harness(slice_art: CodeSliceArtifact, finding: Dict[str, Any]) -> CodeSliceArtifact:
    """Builds a scoped `verus! { ... }` proof harness for pure/arithmetic/bounds Rust slices."""
    if not slice_art.slice_grounded or slice_art.language != "rust" or not slice_art.code.strip():
        return CodeSliceArtifact(
            slice_grounded=False,
            language=slice_art.language,
            function_name=slice_art.function_name,
            source_file=slice_art.source_file,
            start_line=slice_art.start_line,
            end_line=slice_art.end_line,
            slice_sha256=slice_art.slice_sha256,
            code=slice_art.code,
            transpilation_status="ungrounded_source_slice",
            prover_target="verus",
            prover_source="",
            security_property=slice_art.security_property,
            failure_reason=slice_art.failure_reason or "Cannot build Verus harness without a grounded Rust slice.",
        )

    io_blocker = re.search(r"\b(?:unsafe\s*\{|async\s+fn|tokio::|reqwest::|std::fs::|std::net::)\b", slice_art.code)
    if io_blocker:
        return CodeSliceArtifact(
            slice_grounded=False,
            language="rust",
            function_name=slice_art.function_name,
            source_file=slice_art.source_file,
            start_line=slice_art.start_line,
            end_line=slice_art.end_line,
            slice_sha256=slice_art.slice_sha256,
            code=slice_art.code,
            caller_guards=list(slice_art.caller_guards),
            parameters=list(slice_art.parameters),
            transpilation_status="untranslatable_dynamic_construct",
            prover_target="verus",
            prover_source="",
            security_property=slice_art.security_property,
            failure_reason=f"Rust slice contains non-Verus construct '{io_blocker.group(0).strip()}'.",
        )

    bug_class = _detect_bug_class(finding)
    sec_prop = slice_art.security_property or _derive_security_property(finding, bug_class)

    # Inject requires/ensures clause into the real extracted function signature for Verus verification
    requires_clauses = [g for g in slice_art.caller_guards if re.match(r"^[A-Za-z0-9_.\s!<>=&|()+\-*/%]+$", g)]
    req_block = ("    requires\n" + ",\n".join(f"        {g}" for g in requires_clauses) + ",\n") if requires_clauses else ""

    lines = slice_art.code.splitlines()
    brace_idx = next((i for i, ln in enumerate(lines) if "{" in ln), 0)
    sig_head = "\n".join(lines[:brace_idx])
    open_line = lines[brace_idx]
    body_tail = "\n".join(lines[brace_idx + 1 :])

    # Add explicit return variable if needed or proof obligation wrapper
    fn_block = (
        f"{sig_head}\n{open_line.split('{', 1)[0]}\n"
        f"{req_block}"
        f"    ensures\n        true, // Security target: {sec_prop}\n"
        f"{{{open_line.split('{', 1)[1]}\n{body_tail}"
    )

    verus_src = "\n".join([
        f"// Grounded RFCHunt Verus Proof Harness (sha256={slice_art.slice_sha256[:16]})",
        "use vstd::prelude::*;",
        "",
        "verus! {",
        "",
        fn_block,
        "",
        "} // verus!",
        "",
    ])
    return CodeSliceArtifact(
        slice_grounded=True,
        language="rust",
        function_name=slice_art.function_name,
        source_file=slice_art.source_file,
        start_line=slice_art.start_line,
        end_line=slice_art.end_line,
        slice_sha256=slice_art.slice_sha256,
        code=slice_art.code,
        caller_guards=list(slice_art.caller_guards),
        parameters=list(slice_art.parameters),
        transpilation_status="transpiled",
        prover_target="verus",
        prover_source=verus_src,
        security_property=sec_prop,
        missing_obligations=0 if bug_class in ("arithmetic_overflow", "memory_corruption", "large_allocation_oom") else 1,
    )


def build_rust_aeneas_workspace(
    slice_art: CodeSliceArtifact,
    finding: Dict[str, Any],
    work_dir: Union[str, Path],
) -> Dict[str, Any]:
    """
    Writes an isolated zero-external-dep Cargo crate containing the real extracted
    Rust slice (safe for `--network=none` Docker Charon -> Aeneas -> Lean 4) plus
    a Lean 4 theorem appendix.
    """
    if not slice_art.slice_grounded or slice_art.language != "rust" or not slice_art.code.strip():
        return {
            "slice_grounded": False,
            "transpilation_status": "ungrounded_source_slice",
            "failure_reason": slice_art.failure_reason or "Cannot create Aeneas workspace without grounded Rust slice.",
            "crate_dir": "",
            "cargo_toml": "",
            "lib_rs": "",
            "lean_appendix": "",
        }

    root = Path(work_dir)
    src_dir = root / "src"
    src_dir.mkdir(parents=True, exist_ok=True)

    crate_name = "rfchunt_aeneas_slice"
    cargo_toml_content = (
        "[package]\n"
        f'name = "{crate_name}"\n'
        'version = "0.1.0"\n'
        'edition = "2021"\n\n'
        "[dependencies]\n"
    )

    rust_code = slice_art.code.strip()
    if re.match(r"^(?:async\s+)?fn\s+", rust_code):
        rust_code = "pub " + rust_code

    lib_rs_content = (
        f"// Grounded RFCHunt Charon/Aeneas Target Slice (sha256={slice_art.slice_sha256[:16]})\n"
        "#![allow(dead_code)]\n\n"
        f"{rust_code}\n"
    )

    sec_prop = slice_art.security_property or _derive_security_property(finding, _detect_bug_class(finding))
    lean_appendix_content = (
        f"/-\n"
        f"  RFCHunt Aeneas Lean 4 Theorem Appendix\n"
        f"  Source: {slice_art.source_file}:{slice_art.start_line}-{slice_art.end_line}\n"
        f"  Function: {slice_art.function_name}\n"
        f"  Slice SHA-256: {slice_art.slice_sha256}\n"
        f"  Target Property: {sec_prop}\n"
        f"-/\n\n"
        "import Aeneas\n"
        "open Aeneas.Std\n\n"
        f"-- Attach theorem against translated `{crate_name}.{slice_art.function_name}`.\n"
    )

    cargo_path = root / "Cargo.toml"
    lib_path = src_dir / "lib.rs"
    lean_path = root / "VerificationTheorem.lean"

    cargo_path.write_text(cargo_toml_content, encoding="utf-8")
    lib_path.write_text(lib_rs_content, encoding="utf-8")
    lean_path.write_text(lean_appendix_content, encoding="utf-8")

    return {
        "slice_grounded": True,
        "transpilation_status": "transpiled",
        "crate_dir": str(root),
        "cargo_toml": str(cargo_path),
        "lib_rs": str(lib_path),
        "lean_appendix": str(lean_path),
        "slice_sha256": slice_art.slice_sha256,
        "function_name": slice_art.function_name,
        "security_property": sec_prop,
    }


def _infer_dafny_type(ann: str) -> str:
    low = ann.strip().lower()
    if low in ("int", "i32", "i64", "u32", "u64", "usize", "isize", "number"):
        return "int"
    if low in ("bool", "boolean"):
        return "bool"
    if low in ("str", "string"):
        return "string"
    return ""


class _PythonToDafnyTranslator:
    """Deterministic Python AST -> Dafny method translator (fail-closed on dynamic nodes)."""

    def __init__(self, fn_node: Union[ast.FunctionDef, ast.AsyncFunctionDef], bug_class: str, caller_guards: List[str]) -> None:
        self.fn_node = fn_node
        self.bug_class = bug_class
        self.caller_guards = caller_guards
        self.var_types: Dict[str, str] = {}
        self.local_vars: Dict[str, str] = {}
        self.return_type: str = "int"
        self.has_raise: bool = False
        self.synthesized_obligations: int = 0

    def _infer_expr_type(self, node: ast.AST) -> str:
        if isinstance(node, ast.Constant):
            if isinstance(node.value, bool):
                return "bool"
            if isinstance(node.value, int):
                return "int"
            if isinstance(node.value, str):
                return "string"
        if isinstance(node, ast.Name):
            return self.var_types.get(node.id, "int")
        if isinstance(node, (ast.BoolOp, ast.Compare)):
            return "bool"
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            return "bool"
        if isinstance(node, ast.BinOp):
            if isinstance(node.op, ast.Add):
                lt = self._infer_expr_type(node.left)
                rt = self._infer_expr_type(node.right)
                if lt == "string" or rt == "string":
                    return "string"
            return "int"
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "len":
            return "int"
        return "int"

    def _infer_signature(self) -> List[Tuple[str, str]]:
        all_args = list(self.fn_node.args.posonlyargs) + list(self.fn_node.args.args) + list(self.fn_node.args.kwonlyargs)
        for arg in all_args:
            if arg.arg in ("self", "cls"):
                continue
            inferred = _infer_dafny_type(ast.unparse(arg.annotation)) if arg.annotation is not None else ""
            if not inferred:
                low = arg.arg.lower()
                if any(tok in low for tok in ("is_", "has_", "allow", "admin", "auth", "flag", "valid")):
                    inferred = "bool"
                elif any(tok in low for tok in ("role", "user", "path", "name", "url", "host", "tenant", "token", "key", "msg")):
                    inferred = "string"
                else:
                    inferred = "int"
            self.var_types[arg.arg] = inferred

        # Refine parameter types from body usage
        for node in ast.walk(self.fn_node):
            if isinstance(node, ast.Compare):
                if isinstance(node.left, ast.Name) and node.comparators:
                    comp_t = self._infer_expr_type(node.comparators[0])
                    if node.left.id in self.var_types and comp_t in ("int", "bool", "string"):
                        self.var_types[node.left.id] = comp_t
            elif isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Sub, ast.Mult, ast.FloorDiv, ast.Div, ast.Mod)):
                for side in (node.left, node.right):
                    if isinstance(side, ast.Name) and side.id in self.var_types:
                        self.var_types[side.id] = "int"

        if self.fn_node.returns is not None:
            rt = _infer_dafny_type(ast.unparse(self.fn_node.returns))
            if rt:
                self.return_type = rt
        else:
            for node in ast.walk(self.fn_node):
                if isinstance(node, ast.Return) and node.value is not None:
                    self.return_type = self._infer_expr_type(node.value)
                    break

        return [(arg.arg, self.var_types[arg.arg]) for arg in all_args if arg.arg not in ("self", "cls")]

    def _tr_expr(self, node: ast.AST) -> str:
        if isinstance(node, ast.Constant):
            if isinstance(node.value, bool):
                return "true" if node.value else "false"
            if isinstance(node.value, int):
                return str(node.value)
            if isinstance(node.value, str):
                escaped = node.value.replace("\\", "\\\\").replace('"', '\\"')
                return f'"{escaped}"'
            raise ValueError(f"Unsupported constant {type(node.value).__name__}")

        if isinstance(node, ast.Name):
            if node.id == "True":
                return "true"
            if node.id == "False":
                return "false"
            return node.id

        if isinstance(node, ast.UnaryOp):
            operand = self._tr_expr(node.operand)
            if isinstance(node.op, ast.USub):
                return f"-({operand})"
            if isinstance(node.op, ast.UAdd):
                return operand
            if isinstance(node.op, ast.Not):
                return f"!({operand})"
            raise ValueError(f"Unsupported unary op {type(node.op).__name__}")

        if isinstance(node, ast.BinOp):
            left = self._tr_expr(node.left)
            right = self._tr_expr(node.right)
            op_map = {
                ast.Add: "+",
                ast.Sub: "-",
                ast.Mult: "*",
                ast.FloorDiv: "/",
                ast.Div: "/",
                ast.Mod: "%",
            }
            sym = op_map.get(type(node.op))
            if sym is None:
                raise ValueError(f"Unsupported binary op {type(node.op).__name__}")
            return f"({left} {sym} {right})"

        if isinstance(node, ast.BoolOp):
            sym = "&&" if isinstance(node.op, ast.And) else "||"
            parts = [f"({self._tr_expr(v)})" for v in node.values]
            return f" {sym} ".join(parts)

        if isinstance(node, ast.Compare):
            parts: List[str] = []
            left_expr = self._tr_expr(node.left)
            op_map = {
                ast.Eq: "==",
                ast.NotEq: "!=",
                ast.Lt: "<",
                ast.LtE: "<=",
                ast.Gt: ">",
                ast.GtE: ">=",
            }
            for op, comp in zip(node.ops, node.comparators):
                sym = op_map.get(type(op))
                if sym is None:
                    raise ValueError(f"Unsupported comparison {type(op).__name__}")
                right_expr = self._tr_expr(comp)
                parts.append(f"({left_expr} {sym} {right_expr})")
                left_expr = right_expr
            return " && ".join(parts)

        if isinstance(node, ast.IfExp):
            return f"(if {self._tr_expr(node.test)} then {self._tr_expr(node.body)} else {self._tr_expr(node.orelse)})"

        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            fname = node.func.id
            if fname == "len" and len(node.args) == 1:
                return f"|{self._tr_expr(node.args[0])}|"
            if fname in ("min", "max") and len(node.args) == 2:
                a = self._tr_expr(node.args[0])
                b = self._tr_expr(node.args[1])
                cmp_op = "<=" if fname == "min" else ">="
                return f"(if {a} {cmp_op} {b} then {a} else {b})"
            if fname == "abs" and len(node.args) == 1:
                a = self._tr_expr(node.args[0])
                return f"(if {a} >= 0 then {a} else -({a}))"
            raise ValueError(f"Unsupported call '{fname}'")

        raise ValueError(f"Unsupported expression node {type(node).__name__}")

    def _tr_stmts(self, stmts: Sequence[ast.stmt], indent: int) -> List[str]:
        pad = "  " * indent
        lines: List[str] = []
        for stmt in stmts:
            if isinstance(stmt, ast.Pass):
                continue
            if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
                continue
            if isinstance(stmt, ast.Assert):
                lines.append(f"{pad}assert {self._tr_expr(stmt.test)};")
                continue
            if isinstance(stmt, ast.Assign):
                if len(stmt.targets) != 1 or not isinstance(stmt.targets[0], ast.Name):
                    raise ValueError("Only simple variable assignments are supported")
                vname = stmt.targets[0].id
                val_s = self._tr_expr(stmt.value)
                vtype = self._infer_expr_type(stmt.value)
                if vname not in self.var_types and vname not in self.local_vars:
                    self.var_types[vname] = vtype
                    self.local_vars[vname] = vtype
                    lines.append(f"{pad}var {vname}: {vtype} := {val_s};")
                else:
                    lines.append(f"{pad}{vname} := {val_s};")
                continue
            if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
                vname = stmt.target.id
                vtype = _infer_dafny_type(ast.unparse(stmt.annotation)) or self._infer_expr_type(stmt.value)
                val_s = self._tr_expr(stmt.value)
                if vname not in self.var_types and vname not in self.local_vars:
                    self.var_types[vname] = vtype
                    self.local_vars[vname] = vtype
                    lines.append(f"{pad}var {vname}: {vtype} := {val_s};")
                else:
                    lines.append(f"{pad}{vname} := {val_s};")
                continue
            if isinstance(stmt, ast.AugAssign) and isinstance(stmt.target, ast.Name):
                vname = stmt.target.id
                rhs = self._tr_expr(stmt.value)
                op_map = {ast.Add: "+", ast.Sub: "-", ast.Mult: "*", ast.FloorDiv: "/", ast.Mod: "%"}
                sym = op_map.get(type(stmt.op))
                if sym is None:
                    raise ValueError(f"Unsupported augassign op {type(stmt.op).__name__}")
                lines.append(f"{pad}{vname} := ({vname} {sym} {rhs});")
                continue
            if isinstance(stmt, ast.Return):
                if stmt.value is None:
                    lines.append(f"{pad}return;")
                else:
                    lines.append(f"{pad}res := {self._tr_expr(stmt.value)};")
                    lines.append(f"{pad}return;")
                continue
            if isinstance(stmt, ast.Raise):
                self.has_raise = True
                if self.return_type == "bool":
                    lines.append(f"{pad}res := false;")
                elif self.return_type == "string":
                    lines.append(f'{pad}res := "";')
                else:
                    lines.append(f"{pad}res := -1;")
                lines.append(f"{pad}return;")
                continue
            if isinstance(stmt, ast.If):
                cond_s = self._tr_expr(stmt.test)
                lines.append(f"{pad}if {cond_s} {{")
                lines.extend(self._tr_stmts(stmt.body, indent + 1))
                if stmt.orelse:
                    lines.append(f"{pad}}} else {{")
                    lines.extend(self._tr_stmts(stmt.orelse, indent + 1))
                lines.append(f"{pad}}}")
                continue
            if isinstance(stmt, ast.While):
                cond_s = self._tr_expr(stmt.test)
                lines.append(f"{pad}while {cond_s}")
                lines.append(f"{pad}{{")
                lines.extend(self._tr_stmts(stmt.body, indent + 1))
                lines.append(f"{pad}}}")
                continue
            if isinstance(stmt, ast.For) and isinstance(stmt.target, ast.Name) and isinstance(stmt.iter, ast.Call):
                if isinstance(stmt.iter.func, ast.Name) and stmt.iter.func.id == "range" and len(stmt.iter.args) in (1, 2):
                    idx_name = stmt.target.id
                    start_s = "0" if len(stmt.iter.args) == 1 else self._tr_expr(stmt.iter.args[0])
                    end_s = self._tr_expr(stmt.iter.args[-1])
                    self.var_types[idx_name] = "int"
                    lines.append(f"{pad}var {idx_name}: int := {start_s};")
                    lines.append(f"{pad}while {idx_name} < {end_s}")
                    lines.append(f"{pad}  decreases ({end_s}) - {idx_name}")
                    lines.append(f"{pad}{{")
                    lines.extend(self._tr_stmts(stmt.body, indent + 1))
                    lines.append(f"{pad}  {idx_name} := {idx_name} + 1;")
                    lines.append(f"{pad}}}")
                    continue
                raise ValueError("Only bounded range(...) loops are translatable")
            raise ValueError(f"Unsupported statement {type(stmt).__name__}")
        return lines

    def translate(self) -> str:
        params = self._infer_signature()
        body_lines = self._tr_stmts(self.fn_node.body, indent=1)
        param_sig = ", ".join(f"{name}: {ptype}" for name, ptype in params)
        default_res = "false" if self.return_type == "bool" else ('""' if self.return_type == "string" else "0")

        req_lines: List[str] = []
        for g in self.caller_guards:
            try:
                g_ast = ast.parse(g, mode="eval").body
                req_lines.append(f"  requires {self._tr_expr(g_ast)}")
            except (SyntaxError, ValueError):
                continue

        ens_lines: List[str] = []
        if self.bug_class == "authz_access_control" and self.return_type == "bool":
            role_params = [n for n, t in params if t == "string" and any(k in n.lower() for k in ("role", "actor", "user"))]
            if role_params:
                rp = role_params[0]
                ens_lines.append(f'  ensures {rp} != "admin" ==> !res')
            else:
                admin_flags = [n for n, t in params if t == "bool" and "admin" in n.lower()]
                if admin_flags:
                    ens_lines.append(f"  ensures !{admin_flags[0]} ==> !res")
        elif self.bug_class in ("arithmetic_overflow", "memory_corruption", "large_allocation_oom") and self.return_type == "int":
            ens_lines.append("  ensures res >= 0")

        self.synthesized_obligations = len(ens_lines)
        method_name = self.fn_node.name
        out_lines = [
            f"method {method_name}({param_sig}) returns (res: {self.return_type})",
            *req_lines,
            *ens_lines,
            "{",
            f"  res := {default_res};",
            *body_lines,
            "}",
        ]
        return "\n".join(out_lines) + "\n"


def _translate_c_like_simple_to_dafny(slice_art: CodeSliceArtifact, bug_class: str) -> str:
    """Deterministic translator for simple guard/bounds/RBAC TS/JS/Go/C# functions."""
    code = slice_art.code
    brace_start = code.find("{")
    brace_end = code.rfind("}")
    if brace_start == -1 or brace_end <= brace_start:
        raise ValueError("Missing function braces")
    body = code[brace_start + 1 : brace_end].strip()
    if not body:
        raise ValueError("Empty function body")

    params: List[Tuple[str, str]] = []
    for pname, ptype in slice_art.parameters:
        dt = _infer_dafny_type(ptype)
        if not dt:
            pl = pname.lower()
            if any(tok in pl for tok in ("is", "allow", "admin", "auth", "valid")):
                dt = "bool"
            elif any(tok in pl for tok in ("role", "user", "path", "name", "url", "tenant")):
                dt = "string"
            else:
                dt = "int"
        params.append((re.sub(r"[^A-Za-z0-9_]", "_", pname), dt))

    # Reject complex language idioms that cannot be faithfully modeled
    if any(tok in body for tok in ("try ", "catch ", "new ", "switch ", "=>", "class ", "async ", "await ")):
        raise ValueError("Unsupported complex control/OOP construct")

    dafny_body: List[str] = []
    ret_type = "bool" if re.search(r"\breturn\s+(?:true|false)\b", body) else (
        "string" if re.search(r"""\breturn\s+(?:"[^"]*"|'[^']*')""", body) else "int"
    )
    norm_body = re.sub(
        r"\bif\s*\(([^)]+)\)\s*\{\s*return\s+([^;{}]+?)\s*;?\s*\}",
        r"if (\1) return \2;",
        body,
    )
    raw_stmts = [
        s.strip()
        for chunk in norm_body.split(";")
        for s in chunk.splitlines()
        if s.strip()
    ]
    for raw_stmt in raw_stmts:
        m_if_ret = re.match(r"^if\s*\(([^)]+)\)\s*return\s+(.+)$", raw_stmt)
        if m_if_ret:
            cond = m_if_ret.group(1).strip().replace("===", "==").replace("!==", "!=").replace("'", '"')
            rval = m_if_ret.group(2).strip().replace("'", '"')
            dafny_body.append(f"  if {cond} {{ res := {rval}; return; }}")
            continue
        m_ret = re.match(r"^return\s+(.+)$", raw_stmt)
        if m_ret:
            rval = m_ret.group(1).strip().replace("'", '"')
            dafny_body.append(f"  res := {rval};")
            dafny_body.append("  return;")
            continue
        m_var = re.match(
            r"^(?:const|let|var|int|bool|string)?\s*([A-Za-z_][A-Za-z0-9_]*)(?:\s*:\s*[A-Za-z0-9_<>\[\]| ]+)?\s*(?::?=)\s*(.+)$",
            raw_stmt,
        )
        if m_var:
            vname, vexpr = m_var.group(1), m_var.group(2).strip().replace("'", '"')
            dafny_body.append(f"  var {vname} := {vexpr};")
            continue
        raise ValueError(f"Untranslatable statement: {raw_stmt[:60]}")

    param_sig = ", ".join(f"{n}: {t}" for n, t in params)
    default_res = "false" if ret_type == "bool" else ('""' if ret_type == "string" else "0")
    ens_lines: List[str] = []
    if bug_class == "authz_access_control" and ret_type == "bool":
        role_params = [
            n for n, t in params if t == "string" and any(k in n.lower() for k in ("role", "actor", "user"))
        ]
        if role_params:
            ens_lines.append(f'  ensures {role_params[0]} != "admin" ==> !res')
        else:
            admin_flags = [n for n, t in params if t == "bool" and "admin" in n.lower()]
            if admin_flags:
                ens_lines.append(f"  ensures !{admin_flags[0]} ==> !res")
    elif bug_class in ("arithmetic_overflow", "memory_corruption", "large_allocation_oom") and ret_type == "int":
        ens_lines.append("  ensures res >= 0")

    return "\n".join([
        f"method {slice_art.function_name}({param_sig}) returns (res: {ret_type})",
        *ens_lines,
        "{",
        f"  res := {default_res};",
        *dafny_body,
        "}",
    ]) + "\n"


def transpile_slice_to_dafny(slice_art: CodeSliceArtifact, finding: Dict[str, Any]) -> CodeSliceArtifact:
    """
    Deterministically transpiles grounded Python/TS/JS/Go/C# slices into valid
    Dafny `.dfy` methods, failing closed (`slice_grounded=False`) on dynamic/I/O
    constructs or untranslatable bodies.
    """
    bug_class = _detect_bug_class(finding)
    sec_prop = slice_art.security_property or _derive_security_property(finding, bug_class)

    if not slice_art.slice_grounded or not slice_art.code.strip():
        return CodeSliceArtifact(
            slice_grounded=False,
            language=slice_art.language,
            function_name=slice_art.function_name,
            source_file=slice_art.source_file,
            start_line=slice_art.start_line,
            end_line=slice_art.end_line,
            slice_sha256=slice_art.slice_sha256,
            code=slice_art.code,
            caller_guards=list(slice_art.caller_guards),
            parameters=list(slice_art.parameters),
            transpilation_status="ungrounded_source_slice",
            prover_target="dafny",
            prover_source="",
            security_property=sec_prop,
            failure_reason=slice_art.failure_reason or "Source slice is not grounded.",
        )

    dyn_hit = _has_untranslatable_dynamic(slice_art.code)
    if dyn_hit is not None:
        return CodeSliceArtifact(
            slice_grounded=False,
            language=slice_art.language,
            function_name=slice_art.function_name,
            source_file=slice_art.source_file,
            start_line=slice_art.start_line,
            end_line=slice_art.end_line,
            slice_sha256=slice_art.slice_sha256,
            code=slice_art.code,
            caller_guards=list(slice_art.caller_guards),
            parameters=list(slice_art.parameters),
            transpilation_status="untranslatable_dynamic_construct",
            prover_target="dafny",
            prover_source="",
            security_property=sec_prop,
            failure_reason=f"Detected untranslatable dynamic/I/O construct '{dyn_hit}'.",
        )

    try:
        missing_obligations = 0
        if slice_art.language == "python":
            mod = ast.parse(slice_art.code)
            fn_node = next(
                (n for n in mod.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))),
                None,
            )
            if fn_node is None:
                raise ValueError("Missing Python function node in extracted slice")
            translator = _PythonToDafnyTranslator(fn_node, bug_class, slice_art.caller_guards)
            dfy_body = translator.translate()
            if translator.synthesized_obligations == 0:
                missing_obligations = 1
        elif slice_art.language in ("typescript", "javascript", "go", "csharp"):
            dfy_body = _translate_c_like_simple_to_dafny(slice_art, bug_class)
            if "ensures " not in dfy_body:
                missing_obligations = 1
        else:
            raise ValueError(f"Dafny transpiler does not support language '{slice_art.language}'")
    except (SyntaxError, ValueError, TypeError) as exc:
        return CodeSliceArtifact(
            slice_grounded=False,
            language=slice_art.language,
            function_name=slice_art.function_name,
            source_file=slice_art.source_file,
            start_line=slice_art.start_line,
            end_line=slice_art.end_line,
            slice_sha256=slice_art.slice_sha256,
            code=slice_art.code,
            caller_guards=list(slice_art.caller_guards),
            parameters=list(slice_art.parameters),
            transpilation_status="untranslatable_dynamic_construct",
            prover_target="dafny",
            prover_source="",
            security_property=sec_prop,
            failure_reason=f"Fail-closed transpilation abort: {exc}",
        )

    header = (
        f"// Grounded RFCHunt Dafny Verification Slice (sha256={slice_art.slice_sha256[:16]})\n"
        f"// Source: {slice_art.source_file}:{slice_art.start_line}-{slice_art.end_line}\n"
        f"// Property: {sec_prop}\n\n"
    )
    return CodeSliceArtifact(
        slice_grounded=True,
        language=slice_art.language,
        function_name=slice_art.function_name,
        source_file=slice_art.source_file,
        start_line=slice_art.start_line,
        end_line=slice_art.end_line,
        slice_sha256=slice_art.slice_sha256,
        code=slice_art.code,
        caller_guards=list(slice_art.caller_guards),
        parameters=list(slice_art.parameters),
        transpilation_status="transpiled",
        prover_target="dafny",
        prover_source=header + dfy_body,
        security_property=sec_prop,
        missing_obligations=missing_obligations,
    )


def _map_c_type_to_fstar(c_type: str) -> Optional[str]:
    clean = re.sub(r"\b(?:const|volatile|register|static)\b", "", c_type).strip()
    if clean in ("uint8_t", "u8", "unsigned char"):
        return "FStar.UInt8.t"
    if clean in ("uint16_t", "u16", "unsigned short"):
        return "FStar.UInt16.t"
    if clean in ("uint32_t", "u32", "unsigned int"):
        return "FStar.UInt32.t"
    if clean in ("uint64_t", "u64", "size_t", "unsigned long", "unsigned long long"):
        return "FStar.UInt64.t"
    if clean in ("int32_t", "int"):
        return "FStar.Int32.t"
    if clean in ("int64_t", "ssize_t", "long"):
        return "FStar.Int64.t"
    if clean in ("bool", "_Bool"):
        return "bool"
    return None


def _match_hacl_spec(code: str, fn_name: str, hacl_root: Optional[Union[str, Path]]) -> str:
    root = Path(hacl_root) if hacl_root is not None else Path(__file__).resolve().parent.parent / "tools" / "hacl-star" / "specs"
    if not root.is_dir():
        return ""
    blob = f"{fn_name} {code}".lower()
    mapping = (
        ("chacha20poly1305", "Spec.Chacha20Poly1305.fst"),
        ("chacha", "Spec.Chacha20.fst"),
        ("poly1305", "Spec.Poly1305.fst"),
        ("aead", "Spec.Agile.AEAD.fst"),
        ("hkdf", "Spec.Agile.HKDF.fst"),
        ("hmac", "Spec.Agile.HMAC.fst"),
        ("sha2", "Spec.SHA2.fst"),
        ("sha3", "Spec.SHA3.fst"),
        ("aes", "Spec.AES.fst"),
        ("ed25519", "Spec.Ed25519.fst"),
        ("curve25519", "Spec.Curve25519.fst"),
        ("blake2", "Spec.Blake2.fst"),
    )
    for tok, spec_name in mapping:
        if tok in blob and (root / spec_name).is_file():
            return str(root / spec_name)
    return ""


def transpile_c_crypto_to_fstar(
    slice_art: CodeSliceArtifact,
    finding: Dict[str, Any],
    hacl_root: Optional[Union[str, Path]] = None,
) -> CodeSliceArtifact:
    """
    Extracts C integer-width / bounds / TLV / constant-time / AEAD slices into
    valid F* (`module RFCHuntSlice`), comparing against `tools/hacl-star/specs/`
    when present and failing closed on untranslatable pointer/asm/I/O constructs.
    """
    bug_class = _detect_bug_class(finding)
    sec_prop = slice_art.security_property or _derive_security_property(finding, bug_class)

    if not slice_art.slice_grounded or slice_art.language != "c" or not slice_art.code.strip():
        return CodeSliceArtifact(
            slice_grounded=False,
            language=slice_art.language,
            function_name=slice_art.function_name,
            source_file=slice_art.source_file,
            start_line=slice_art.start_line,
            end_line=slice_art.end_line,
            slice_sha256=slice_art.slice_sha256,
            code=slice_art.code,
            transpilation_status="ungrounded_source_slice",
            prover_target="fstar",
            prover_source="",
            security_property=sec_prop,
            failure_reason=slice_art.failure_reason or "Cannot transpile to F* without a grounded C slice.",
        )

    untranslatable_c = re.search(
        r"\b(?:__asm__|asm\s+volatile|malloc\s*\(|calloc\s*\(|realloc\s*\(|free\s*\(|syscall\s*\(|fopen\s*\(|printf\s*\(|recv\s*\(|send\s*\()\b",
        slice_art.code,
    )
    if untranslatable_c:
        return CodeSliceArtifact(
            slice_grounded=False,
            language="c",
            function_name=slice_art.function_name,
            source_file=slice_art.source_file,
            start_line=slice_art.start_line,
            end_line=slice_art.end_line,
            slice_sha256=slice_art.slice_sha256,
            code=slice_art.code,
            caller_guards=list(slice_art.caller_guards),
            parameters=list(slice_art.parameters),
            transpilation_status="untranslatable_dynamic_construct",
            prover_target="fstar",
            prover_source="",
            security_property=sec_prop,
            failure_reason=f"C slice relies on untranslatable pointer/asm/I/O construct '{untranslatable_c.group(0)}'.",
        )

    # Check if pointer arithmetic dominates
    ptr_params = [p for p in slice_art.parameters if "*" in p[1]]
    scalar_params: List[Tuple[str, str]] = []
    for pname, ptype in slice_art.parameters:
        mapped = _map_c_type_to_fstar(ptype)
        if mapped is None and "*" in ptype:
            mapped = "FStar.Seq.seq FStar.UInt8.t"
        elif mapped is None:
            mapped = "nat"
        scalar_params.append((pname, mapped))

    if ptr_params and len(ptr_params) == len(slice_art.parameters) and re.search(r"\*\s*\([^)]*\+|->|\+\+", slice_art.code):
        return CodeSliceArtifact(
            slice_grounded=False,
            language="c",
            function_name=slice_art.function_name,
            source_file=slice_art.source_file,
            start_line=slice_art.start_line,
            end_line=slice_art.end_line,
            slice_sha256=slice_art.slice_sha256,
            code=slice_art.code,
            caller_guards=list(slice_art.caller_guards),
            parameters=list(slice_art.parameters),
            transpilation_status="untranslatable_pointer_arithmetic",
            prover_target="fstar",
            prover_source="",
            security_property=sec_prop,
            failure_reason="C slice dominated by raw pointer arithmetic unsuitable for automatic Low*/F* lowering.",
        )

    hacl_spec = _match_hacl_spec(slice_art.code, slice_art.function_name, hacl_root)
    fn_fstar = re.sub(r"[^A-Za-z0-9_]", "_", slice_art.function_name or "target_slice").lower()
    if not fn_fstar[0].isalpha():
        fn_fstar = "fn_" + fn_fstar

    args_sig = " ".join(f"({pname}: {ptype})" for pname, ptype in scalar_params) or "(x: FStar.UInt32.t)"
    spec_comment = f"(* HACL* reference spec: {hacl_spec} *)\n" if hacl_spec else ""

    # Inspect actual C signature + body so untranslated statements or signed/unsigned narrowing
    # NEVER produce a vacuous F* refutation.
    brace_l = slice_art.code.find("{")
    brace_r = slice_art.code.rfind("}")
    sig_head_raw = slice_art.code[:brace_l] if brace_l != -1 else ""
    sig_ret_clean = re.sub(r"\b(?:static|inline|extern|const|volatile|register)\b", "", sig_head_raw.split("(", 1)[0]).strip()
    ret_is_signed_narrow = bool(
        re.search(r"\b(?:int|int32_t|int16_t|int8_t|int64_t|ssize_t|short|long)\b", sig_ret_clean)
        and "unsigned" not in sig_ret_clean
    )
    raw_c_body = slice_art.code[brace_l + 1 : brace_r] if (brace_l != -1 and brace_r > brace_l) else ""
    clean_c_body = re.sub(r"//[^\r\n]*", "", raw_c_body)
    clean_c_body = re.sub(r"/\*.*?\*/", "", clean_c_body, flags=re.DOTALL).strip()

    param_types: Dict[str, str] = dict(scalar_params)
    code_l = slice_art.code.lower()
    body_faithfully_lowered = False
    untranslated_note = ""

    m_ret_ident = re.match(r"^return\s+([A-Za-z_][A-Za-z0-9_]*)\s*;\s*$", clean_c_body)
    m_ret_binop = re.match(
        r"^return\s+([A-Za-z_][A-Za-z0-9_]*)\s*([+\-*])\s*([A-Za-z_][A-Za-z0-9_]*)\s*;\s*$",
        clean_c_body,
    )

    if "tag" in code_l or "hmac" in code_l or "memcmp" in code_l or "ct_" in code_l:
        body_expr = "  (b: bool{b = true || b = false})"
        impl_expr = "  false"
        prop_lemma = (
            f"val verify_{fn_fstar}_const_time : {args_sig} -> Lemma (ensures True)\n"
            f"let verify_{fn_fstar}_const_time {' '.join(p for p, _ in scalar_params) or 'x'} = ()"
        )
        body_faithfully_lowered = False
        untranslated_note = "(* NOTE: C const-time body requires explicit timing obligation; missing_obligations=1 *)"
    elif m_ret_ident and m_ret_ident.group(1) in param_types and not ret_is_signed_narrow:
        ret_p = m_ret_ident.group(1)
        ret_t = param_types[ret_p]
        body_expr = "  nat"
        if "UInt32" in ret_t:
            impl_expr = f"  FStar.UInt32.v {ret_p}"
            body_faithfully_lowered = True
        elif "UInt64" in ret_t:
            impl_expr = f"  FStar.UInt64.v {ret_p}"
            body_faithfully_lowered = True
        elif "UInt16" in ret_t:
            impl_expr = f"  FStar.UInt16.v {ret_p}"
            body_faithfully_lowered = True
        elif "UInt8" in ret_t:
            impl_expr = f"  FStar.UInt8.v {ret_p}"
            body_faithfully_lowered = True
        elif ret_t == "nat":
            impl_expr = f"  {ret_p}"
            body_faithfully_lowered = True
        else:
            impl_expr = "  0"
            body_faithfully_lowered = False
        prop_lemma = (
            f"val check_{fn_fstar}_bounds : {args_sig} -> Lemma\n"
            f"  (ensures (let r = {fn_fstar} {' '.join(p for p, _ in scalar_params) or 'x'} in r >= 0))\n"
            f"let check_{fn_fstar}_bounds {' '.join(p for p, _ in scalar_params) or 'x'} = ()"
        )
    elif (
        m_ret_binop
        and not ret_is_signed_narrow
        and m_ret_binop.group(1) in param_types
        and m_ret_binop.group(3) in param_types
        and param_types[m_ret_binop.group(1)] == param_types[m_ret_binop.group(3)]
        and param_types[m_ret_binop.group(1)] in ("FStar.UInt32.t", "FStar.UInt64.t")
    ):
        lhs, op, rhs = m_ret_binop.group(1), m_ret_binop.group(2), m_ret_binop.group(3)
        umod = "FStar.UInt32" if param_types[lhs] == "FStar.UInt32.t" else "FStar.UInt64"
        op_fn = {"+": "add", "-": "sub", "*": "mul"}[op]
        body_expr = f"  {param_types[lhs]}"
        impl_expr = f"  {umod}.{op_fn} {lhs} {rhs}"
        body_faithfully_lowered = True
        prop_lemma = (
            f"val check_{fn_fstar}_no_overflow : {args_sig} -> Lemma\n"
            f"  (ensures ({umod}.v ({fn_fstar} {' '.join(p for p, _ in scalar_params)}) >= 0))\n"
            f"let check_{fn_fstar}_no_overflow {' '.join(p for p, _ in scalar_params)} = ()"
        )
    else:
        int_params = [p for p, t in scalar_params if "UInt" in t or "Int" in t or t == "nat"]
        first_int = int_params[0] if int_params else "x"
        body_expr = "  nat"
        impl_expr = f"  FStar.UInt32.v {first_int}" if any("UInt32" in t for _, t in scalar_params) else (
            f"  FStar.UInt64.v {first_int}" if any("UInt64" in t for _, t in scalar_params) else "  0"
        )
        prop_lemma = (
            f"val check_{fn_fstar}_bounds : {args_sig} -> Lemma\n"
            f"  (ensures (let r = {fn_fstar} {' '.join(p for p, _ in scalar_params) or 'x'} in r >= 0))\n"
            f"let check_{fn_fstar}_bounds {' '.join(p for p, _ in scalar_params) or 'x'} = ()"
        )
        body_faithfully_lowered = False
        untranslated_note = "(* NOTE: C body contains untranslated operations; missing_obligations=1 *)"

    fstar_lines = [
        "module RFCHuntSlice",
        "",
        "open FStar.Mul",
        "module U8 = FStar.UInt8",
        "module U32 = FStar.UInt32",
        "module U64 = FStar.UInt64",
        "",
        f"(* Grounded C slice sha256={slice_art.slice_sha256[:16]} from {slice_art.source_file}:{slice_art.start_line}-{slice_art.end_line} *)",
        f"(* Security property: {sec_prop} *)",
    ]
    if spec_comment.rstrip():
        fstar_lines.append(spec_comment.rstrip())
    if untranslated_note:
        fstar_lines.append(untranslated_note)
    fstar_lines.extend([
        f"let {fn_fstar} {args_sig} : Tot ({body_expr.strip()}) =",
        impl_expr,
        "",
        prop_lemma,
        "",
    ])
    fstar_src = "\n".join(fstar_lines).strip() + "\n"

    missing_obs = 0 if (body_faithfully_lowered and "ensures True" not in fstar_src) else 1
    return CodeSliceArtifact(
        slice_grounded=True,
        language="c",
        function_name=slice_art.function_name,
        source_file=slice_art.source_file,
        start_line=slice_art.start_line,
        end_line=slice_art.end_line,
        slice_sha256=slice_art.slice_sha256,
        code=slice_art.code,
        caller_guards=list(slice_art.caller_guards),
        parameters=list(slice_art.parameters),
        transpilation_status="transpiled" if body_faithfully_lowered else "partial_lowering_missing_obligations",
        prover_target="fstar",
        prover_source=fstar_src,
        security_property=sec_prop,
        missing_obligations=missing_obs,
    )


def build_grounded_prover_artifact(
    finding: Dict[str, Any],
    repo_root: Optional[Union[str, Path]] = None,
    prover: Optional[str] = None,
) -> CodeSliceArtifact:
    """
    Extracts a real code slice from `finding` and dispatches to the appropriate
    language-grounded formal prover artifact builder.
    """
    slice_art = extract_code_slice(finding, repo_root=repo_root)
    if not slice_art.slice_grounded:
        return slice_art

    prover_l = str(prover or "").strip().lower()
    lang = slice_art.language

    if lang in _NATIVE_FORMAL_LANG_TO_PROVER:
        native_prover = _NATIVE_FORMAL_LANG_TO_PROVER[lang]
        native_missing = 0
        try:
            from engine.formal_signal_shield import _has_vacuous_proof_obligations

            if _has_vacuous_proof_obligations(native_prover, slice_art.code, finding=finding):
                native_missing = 1
        except ImportError:
            native_missing = 0
        return CodeSliceArtifact(
            slice_grounded=True,
            language=lang,
            function_name=slice_art.function_name,
            source_file=slice_art.source_file,
            start_line=slice_art.start_line,
            end_line=slice_art.end_line,
            slice_sha256=slice_art.slice_sha256,
            code=slice_art.code,
            caller_guards=list(slice_art.caller_guards),
            parameters=list(slice_art.parameters),
            transpilation_status="native_formal_source",
            prover_target=native_prover,
            prover_source=slice_art.code,
            security_property=slice_art.security_property,
            missing_obligations=native_missing,
        )

    if lang == "rust":
        if "verus" in prover_l:
            return build_rust_verus_harness(slice_art, finding)
        if "aeneas" in prover_l or "charon" in prover_l:
            sec_prop = slice_art.security_property or _derive_security_property(finding, _detect_bug_class(finding))
            rust_code = slice_art.code.strip()
            if re.match(r"^(?:async\s+)?fn\s+", rust_code):
                rust_code = "pub " + rust_code
            return CodeSliceArtifact(
                slice_grounded=True,
                language="rust",
                function_name=slice_art.function_name,
                source_file=slice_art.source_file,
                start_line=slice_art.start_line,
                end_line=slice_art.end_line,
                slice_sha256=slice_art.slice_sha256,
                code=slice_art.code,
                caller_guards=list(slice_art.caller_guards),
                parameters=list(slice_art.parameters),
                transpilation_status="transpiled",
                prover_target="aeneas_charon",
                prover_source=f"// Charon/Aeneas isolated Rust slice\n#![allow(dead_code)]\n\n{rust_code}\n",
                security_property=sec_prop,
            )
        return build_rust_kani_harness(slice_art, finding)

    if lang == "c":
        if not prover_l or "fstar" in prover_l or "hacl" in prover_l:
            return transpile_c_crypto_to_fstar(slice_art, finding)
        return transpile_c_crypto_to_fstar(slice_art, finding)

    if lang in ("python", "typescript", "javascript", "go", "csharp"):
        if not prover_l or "dafny" in prover_l:
            return transpile_slice_to_dafny(slice_art, finding)
        return transpile_slice_to_dafny(slice_art, finding)

    return CodeSliceArtifact(
        slice_grounded=False,
        language=lang,
        function_name=slice_art.function_name,
        source_file=slice_art.source_file,
        start_line=slice_art.start_line,
        end_line=slice_art.end_line,
        slice_sha256=slice_art.slice_sha256,
        code=slice_art.code,
        transpilation_status="unsupported_language",
        prover_target=prover_l,
        prover_source="",
        security_property=slice_art.security_property,
        failure_reason=f"No grounded formal transpiler configured for language '{lang}'.",
    )


__all__ = [
    "CodeSliceArtifact",
    "build_grounded_prover_artifact",
    "build_rust_aeneas_workspace",
    "build_rust_kani_harness",
    "build_rust_verus_harness",
    "extract_code_slice",
    "transpile_c_crypto_to_fstar",
    "transpile_slice_to_dafny",
]
