"""
Shared End-to-End Untrusted-Input Taint & Reproduced Runtime PoC Gate (R3).
===========================================================================

Single authoritative R3 gate consumed by all local draft creators, HackerOne API
intent stagers, CDP portal sync, MCP servers, and Lean 4 DraftQualityGate fact
builders.

Blocks:
  1. ``blocked_hardcoded_constant_sink``: Sinks whose reachable arguments resolve
     strictly to hardcoded constants (e.g., ``#4317190`` / ``#4317189`` pattern).
  2. ``blocked_raw_escalation_narrative``: Raw scanner / multi-hop escalation
     narratives lacking concrete untrusted input + vulnerable mechanism + sink
     (e.g., ``#4317187`` pattern).
  3. ``blocked_missing_untrusted_taint``: Claims without established end-to-end
     reachability from a recognized untrusted external input source (and
     bounded AST/call-site corroboration when ``repo_path`` is mounted).
  4. ``blocked_missing_runtime_poc``: Claims lacking a genuinely attested,
     non-static, ``poe_level >= 3`` / ``PROVEN_RUNTIME`` reproduced runtime PoC
     and non-empty runtime transcript.
"""

from __future__ import annotations

import ast
from collections.abc import Mapping
from dataclasses import asdict, is_dataclass
import os
from pathlib import Path
import re
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple, Union

try:
    from engine.call_graph_slicer import (
        CONTROL_KEYWORDS,
        LANGUAGE_BY_EXT,
        SKIP_DIR_NAMES,
        _extract_non_py_imports,
        _find_matching_brace,
        _find_matching_paren,
        _offset_to_line,
        _parse_structural_file,
        _split_top_level_args,
        _strip_comments_preserve_lines,
    )
except Exception:  # pragma: no cover - defensive fallback
    CONTROL_KEYWORDS = {
        "if", "else", "elif", "for", "while", "switch", "case", "catch", "try",
        "finally", "match", "loop", "return", "yield", "await", "throw", "raise",
        "sizeof", "typeof", "new", "delete", "synchronized", "with", "assert",
    }
    LANGUAGE_BY_EXT = {
        ".py": "python",
        ".pyw": "python",
        ".ts": "typescript",
        ".tsx": "typescript",
        ".mts": "typescript",
        ".cts": "typescript",
        ".js": "javascript",
        ".jsx": "javascript",
        ".mjs": "javascript",
        ".cjs": "javascript",
    }
    SKIP_DIR_NAMES = {
        ".git", ".hg", ".svn", "node_modules", "target", "dist", "build",
        "out", "__pycache__", ".venv", "venv", ".mypy_cache", ".pytest_cache",
        "vendor", "coverage", ".next", ".nuxt", "reports", "runs", "logs",
    }
    _extract_non_py_imports = None
    _find_matching_brace = None
    _find_matching_paren = None
    _offset_to_line = None
    _parse_structural_file = None
    _split_top_level_args = None
    _strip_comments_preserve_lines = None


# ---------------------------------------------------------------------------
# Constants & Patterns
# ---------------------------------------------------------------------------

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

_RAW_ESCALATION_MARKERS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"\bLEAD\s*\[\s*POE\s*=\s*\d+\s*\]\s*:", re.IGNORECASE),
    re.compile(r"\[\s*3-HOP\s+(?:LOW|MED|MEDIUM|HIGH)(?:/(?:LOW|MED|MEDIUM|HIGH))?\s+(?:ESCALATION|TAKEOVER)\s*\]", re.IGNORECASE),
    re.compile(r"\[\s*MULTI_HOP_[A-Z0-9_]+\s*\]", re.IGNORECASE),
    re.compile(r"\bModule-\d+-[A-Za-z0-9_]+\b"),
    re.compile(r"\[\s*(?:LOW|MED|MEDIUM)\s+ESCALATION\s*\]", re.IGNORECASE),
)

_CONSTANT_ONLY_DISCLAIMERS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"the report does not currently document this path", re.IGNORECASE),
    re.compile(r"\bfixed constant\b", re.IGNORECASE),
    re.compile(r"\bhardcoded constant\b", re.IGNORECASE),
    re.compile(r"\bhardcoded version\b", re.IGNORECASE),
    re.compile(r"\bonly (?:called|invoked) with (?:a )?(?:hardcoded|fixed|literal) (?:constant|string|version)\b", re.IGNORECASE),
    re.compile(r"\bno (?:untrusted|external|user[- ]controlled) input reaches\b", re.IGNORECASE),
)

_MISSING_POC_DISCLAIMERS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"no runtime proof of concept has been produced", re.IGNORECASE),
    re.compile(r"\bno runtime poc\b", re.IGNORECASE),
    re.compile(r"\bmissing runtime poc\b", re.IGNORECASE),
    re.compile(r"\bnot reproduced at runtime\b", re.IGNORECASE),
    re.compile(r"\bdraft_intel\s*=\s*disabled_or_dry_run\b", re.IGNORECASE),
)

_STATIC_AST_CMD_RX = re.compile(
    r"\bpython3?(?:\s+-[A-Za-z0-9]+)*\s+-m\s+(?:ast|py_compile)\b",
    re.IGNORECASE,
)

_TEST_DIR_SEGMENTS: frozenset[str] = frozenset(
    {
        "test",
        "tests",
        "__tests__",
        "spec",
        "specs",
        "__mocks__",
        "__fixtures__",
    }
)

_UNTRUSTED_SOURCE_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    (
        "http_api_input",
        re.compile(
            r"(?:\b(?:req|request)\s*\.\s*(?:body|query|params|headers|cookies|args|form|json|data|values|files|query_params|get_json|url|path)\b|"
            r"\bwebhook\s+payload\b|\b(?:graphql|rest)\s+(?:arg|argument|param|parameter|input|query|mutation)\b|"
            r"\b(?:http|api)\s+(?:request|header|query|body|param|parameter|input|payload)\b|"
            r"\b(?:untrusted|attacker[- ]controlled|user[- ]controlled|user[- ]supplied|external)\s+(?:http|api|input|param|parameter|payload|header|query|cmd|command|url|path|data)\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "ci_gha_workflow_input",
        re.compile(
            r"(?:\bcore\s*\.\s*(?:getInput|getMultilineInput|getBooleanInput)\b|"
            r"\bgithub\s*\.\s*(?:context|event(?:\.[A-Za-z0-9_.]+)?)\b|"
            r"\$\{\{\s*(?:github\.event|inputs)\b|"
            r"\bGITHUB_EVENT_PATH\b|"
            r"\b(?:pull_request|issue|comment|discussion)\s*\.\s*(?:title|body|head\.ref|label)\b|"
            r"\b(?:pr|pull request|issue|comment|workflow|github\s+actions?)\s+(?:title|body|content|payload|input|inputs|comment|branch)\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "mcp_jsonrpc_param",
        re.compile(
            r"(?:\bmcp\s+(?:tool|server|request|param|parameter|input|argument|args)\b|"
            r"\bjson[- ]?rpc\s+(?:param|params|method|payload|input|request)\b|"
            r"\b(?:tool_call\.function\.arguments|tool_use\.input|tool_args|agent_action\.tool_input)\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "cli_argv_stdin_stream",
        re.compile(
            r"(?:\b(?:process\.argv|sys\.argv|os\.Args|std::env::args|sys\.stdin|process\.stdin)\b|"
            r"\b(?:cli|command[- ]line)\s+(?:arg|args|argument|arguments|argv|stdin)\b|"
            r"\buntrusted\s+(?:file|ipc|network|socket|stream|stdin|input)\b|"
            r"\b(?:ipc|network\s+stream|websocket|socket)\s+(?:payload|message|input|data|frame)\b)",
            re.IGNORECASE,
        ),
    ),
)

_CONCRETE_MECHANISM_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    (
        "command_injection",
        re.compile(
            r"(?:\b(?:command\s+injection|os\s+command|shell\s+injection|rce|remote\s+code\s+execution)\b|"
            r"\bshell\s*=\s*True\b|"
            r"\b(?:os\.system|os\.popen|subprocess\.(?:run|Popen|call|check_output|check_call)|"
            r"child_process\.(?:exec|execSync|spawn|spawnSync)|execSync|execFile|Command::new|exec\.Command|popen)\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "code_execution",
        re.compile(
            r"(?:\b(?:code\s+injection|arbitrary\s+code\s+execution|eval\s+injection|template\s+injection|ssti)\b|"
            r"\b(?:eval|vm\.runInNewContext|vm\.runInContext|new\s+Function|render_template_string)\s*\()",
            re.IGNORECASE,
        ),
    ),
    (
        "sql_injection",
        re.compile(
            r"(?:\b(?:sql\s+injection|sqli)\b|"
            r"\b(?:cursor\.execute|conn\.execute|db\.execute|db\.query|pool\.query|connection\.query|sequelize\.query)\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "path_traversal",
        re.compile(
            r"(?:\b(?:path\s+traversal|directory\s+traversal|arbitrary\s+file\s+(?:read|write|overwrite|delete))\b|"
            r"\b(?:fs\.(?:readFile|readFileSync|writeFile|writeFileSync)|send_file|sendFile)\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "ssrf",
        re.compile(
            r"(?:\b(?:ssrf|server[- ]side\s+request\s+forgery)\b|"
            r"\b(?:requests\.(?:get|post|put|delete|request)|httpx\.(?:get|post|request)|"
            r"urllib\.request\.urlopen|axios\.(?:get|post|request)|fetch)\s*\()",
            re.IGNORECASE,
        ),
    ),
    (
        "deserialization",
        re.compile(
            r"(?:\b(?:insecure\s+deserialization|unsafe\s+deserialization)\b|"
            r"\b(?:pickle\.loads?|marshal\.loads?|yaml\.load|ObjectInputStream|readObject|unserialize)\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "xss",
        re.compile(
            r"(?:\b(?:xss|cross[- ]site\s+scripting)\b|"
            r"\b(?:dangerouslySetInnerHTML|innerHTML|document\.write)\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "workflow_or_auth_bypass",
        re.compile(
            r"(?:\b(?:workflow\s+injection|github\s+actions?\s+injection|script\s+injection|"
            r"prototype\s+pollution|open\s+redirect|xxe|csrf|idor|privilege\s+escalation|"
            r"authentication\s+bypass|authorization\s+bypass|secret\s+exfiltration)\b|"
            r"\bCWE-(?:20|22|74|77|78|79|89|94|287|352|434|502|601|611|639|798|862|863|918|1321)\b)",
            re.IGNORECASE,
        ),
    ),
)

_CONCRETE_SINK_RX = re.compile(
    r"(?:\b(?:os\.system|os\.popen|subprocess\.(?:run|Popen|call|check_output|check_call)|"
    r"child_process\.(?:exec|execSync|spawn|spawnSync)|execSync|execFile|exec|eval|"
    r"vm\.runInNewContext|vm\.runInContext|new\s+Function|cursor\.execute|db\.query|"
    r"pool\.query|fs\.(?:readFile|readFileSync|writeFile|writeFileSync)|open|send_file|sendFile|"
    r"fetch|requests\.(?:get|post|put|delete|request)|httpx\.(?:get|post|request)|axios\.(?:get|post|request)|"
    r"pickle\.loads?|yaml\.load|innerHTML|dangerouslySetInnerHTML|render_template_string|"
    r"Command::new|exec\.Command|buildInstallCommand)\s*\(?|"
    r"\$\{\{\s*(?:github\.event|inputs)\b.*?\}\}|"
    r"\b(?:run:|bash\s+-c|sh\s+-c)\b)",
    re.IGNORECASE,
)

_SINK_CALL_NAMES: frozenset[str] = frozenset(
    {
        "system",
        "popen",
        "run",
        "Popen",
        "call",
        "check_output",
        "check_call",
        "exec",
        "execSync",
        "execFile",
        "execFileSync",
        "spawn",
        "spawnSync",
        "eval",
        "Function",
        "runInNewContext",
        "runInContext",
        "runInThisContext",
        "execute",
        "query",
        "readFile",
        "readFileSync",
        "writeFile",
        "writeFileSync",
        "openSync",
        "open",
        "send_file",
        "sendFile",
        "get",
        "post",
        "put",
        "delete",
        "request",
        "urlopen",
        "fetch",
        "loads",
        "load",
        "render_template_string",
    }
)

_OPTION_KWARG_NAMES: frozenset[str] = frozenset(
    {
        "shell",
        "check",
        "capture_output",
        "text",
        "universal_newlines",
        "timeout",
        "encoding",
        "errors",
        "stdin",
        "stdout",
        "stderr",
        "close_fds",
        "bufsize",
        "start_new_session",
    }
)

_HANDLER_DECORATOR_RX = re.compile(
    r"(?:route|get|post|put|patch|delete|api_view|tool|mcp\.tool|command|handler|endpoint)",
    re.IGNORECASE,
)
_HANDLER_PARAM_NAMES: frozenset[str] = frozenset(
    {"req", "request", "http_request", "ctx", "context", "event", "payload", "argv", "args"}
)


# ---------------------------------------------------------------------------
# Internal Helpers
# ---------------------------------------------------------------------------


def _coerce_strict_bool(val: Any) -> Optional[bool]:
    if isinstance(val, bool):
        return val
    if isinstance(val, int) and val in (0, 1):
        return bool(val)
    if isinstance(val, str):
        low = val.strip().lower()
        if low in ("true", "1", "yes"):
            return True
        if low in ("false", "0", "no"):
            return False
    return None


def _safe_bool(val: Any, default: bool = False) -> bool:
    parsed = _coerce_strict_bool(val)
    return default if parsed is None else parsed


def _safe_int(val: Any, default: int = 0) -> int:
    if val is None or isinstance(val, bool):
        return default
    try:
        return int(val)
    except (ValueError, TypeError):
        return default


def _pick(mapping: Mapping[str, Any], *keys: str) -> Any:
    for k in keys:
        if k in mapping and mapping[k] is not None:
            return mapping[k]
    return None


def _normalize_candidate(candidate: Any) -> Optional[Dict[str, Any]]:
    if candidate is None:
        return None
    if isinstance(candidate, Mapping):
        return dict(candidate)
    if is_dataclass(candidate) and not isinstance(candidate, type):
        return asdict(candidate)
    to_dict = getattr(candidate, "to_dict", None)
    if callable(to_dict):
        res = to_dict()
        if isinstance(res, Mapping):
            return dict(res)
    return None


def _split_file_and_line(raw_file: str, line_number: int) -> Tuple[str, int]:
    s = str(raw_file or "").strip()
    ln = int(line_number or 0)
    if s and ln <= 0:
        m = re.match(r"^(.*):(\d+)$", s)
        if m and not re.match(r"^[A-Za-z]:$", m.group(1)):
            s = m.group(1).strip()
            ln = int(m.group(2))
    return s, max(0, ln)


def _resolve_repo_file(repo_path: Optional[Union[str, Path]], raw_file: str) -> Tuple[Optional[Path], Optional[Path], str]:
    if not repo_path or not str(repo_path).strip():
        return None, None, ""
    try:
        repo_root = Path(repo_path).resolve(strict=False)
    except OSError:
        return None, None, ""
    if not repo_root.is_dir():
        return None, None, ""

    cleaned = str(raw_file or "").strip()
    if not cleaned:
        return repo_root, None, ""

    cleaned = cleaned.replace("\\", "/").lstrip("/")
    p = Path(raw_file)
    try:
        cand = p.resolve(strict=False) if p.is_absolute() else (repo_root / cleaned).resolve(strict=False)
    except OSError:
        return repo_root, None, ""

    try:
        rel = cand.relative_to(repo_root)
    except ValueError:
        return repo_root, None, ""

    if not cand.is_file():
        return repo_root, None, rel.as_posix()
    return repo_root, cand, rel.as_posix()


def _detect_untrusted_source(text: str) -> str:
    if not text:
        return ""
    for label, rx in _UNTRUSTED_SOURCE_PATTERNS:
        m = rx.search(text)
        if m:
            return f"{label}:{m.group(0).strip()[:80]}"
    return ""


def _detect_mechanism(text: str) -> str:
    if not text:
        return ""
    for label, rx in _CONCRETE_MECHANISM_PATTERNS:
        m = rx.search(text)
        if m:
            return f"{label}:{m.group(0).strip()[:80]}"
    return ""


def _detect_sink_text(text: str) -> str:
    if not text:
        return ""
    m = _CONCRETE_SINK_RX.search(text)
    if m:
        return m.group(0).strip()[:120]
    return ""


def _is_raw_escalation_text(text: str) -> bool:
    if not text:
        return False
    return any(rx.search(text) for rx in _RAW_ESCALATION_MARKERS)


def _has_constant_only_disclaimer(text: str) -> bool:
    if not text:
        return False
    return any(rx.search(text) for rx in _CONSTANT_ONLY_DISCLAIMERS)


def _has_missing_poc_disclaimer(text: str) -> bool:
    if not text:
        return False
    return any(rx.search(text) for rx in _MISSING_POC_DISCLAIMERS)


def _is_test_or_fixture_rel_path(rel_path: str) -> bool:
    """
    Returns True if `rel_path` matches a test/spec/mock/fixture directory segment
    (`test/`, `tests/`, `__tests__/`, `spec/`, `specs/`, `__mocks__/`,
    `__fixtures__/`) or test file naming convention (`*.test.*`, `*.spec.*`,
    `test_*.py`, `*_test.py`), case-insensitive.
    """
    norm = str(rel_path or "").replace("\\", "/").strip().lower()
    if not norm:
        return False
    parts = [p for p in norm.split("/") if p and p != "."]
    if not parts:
        return False
    dir_parts = parts if norm.endswith("/") else parts[:-1]
    if any(seg in _TEST_DIR_SEGMENTS for seg in dir_parts):
        return True
    base = parts[-1]
    if ".test." in base or ".spec." in base:
        return True
    if (base.startswith("test_") and base.endswith(".py")) or base.endswith("_test.py"):
        return True
    return False


# ---------------------------------------------------------------------------
# Bounded Python AST Inspector
# ---------------------------------------------------------------------------


def _py_is_constant_expr(
    node: Optional[ast.AST],
    local_assigns: Mapping[str, List[ast.AST]],
    module_assigns: Mapping[str, List[ast.AST]],
    fn_params: Set[str],
    *,
    visited: Optional[Set[str]] = None,
    param_deps: Optional[Set[str]] = None,
    external_sources: Optional[List[str]] = None,
) -> bool:
    """
    Returns True if `node` resolves strictly to literal constants (without depending
    on any function parameter or external/non-constant value).
    Populates `param_deps` with any function parameters referenced, and
    `external_sources` if an untrusted source expression is encountered.
    """
    if node is None:
        return False
    seen = visited if visited is not None else set()
    pdeps = param_deps if param_deps is not None else set()
    ext = external_sources if external_sources is not None else []

    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return all(
            _py_is_constant_expr(
                elt, local_assigns, module_assigns, fn_params,
                visited=seen, param_deps=pdeps, external_sources=ext,
            )
            for elt in node.elts
        )
    if isinstance(node, ast.Dict):
        keys_ok = all(
            k is None or _py_is_constant_expr(
                k, local_assigns, module_assigns, fn_params,
                visited=seen, param_deps=pdeps, external_sources=ext,
            )
            for k in node.keys
        )
        vals_ok = all(
            _py_is_constant_expr(
                v, local_assigns, module_assigns, fn_params,
                visited=seen, param_deps=pdeps, external_sources=ext,
            )
            for v in node.values
        )
        return keys_ok and vals_ok
    if isinstance(node, ast.JoinedStr):
        return all(
            _py_is_constant_expr(
                v, local_assigns, module_assigns, fn_params,
                visited=seen, param_deps=pdeps, external_sources=ext,
            )
            for v in node.values
        )
    if isinstance(node, ast.FormattedValue):
        return _py_is_constant_expr(
            node.value, local_assigns, module_assigns, fn_params,
            visited=seen, param_deps=pdeps, external_sources=ext,
        )
    if isinstance(node, ast.UnaryOp):
        return _py_is_constant_expr(
            node.operand, local_assigns, module_assigns, fn_params,
            visited=seen, param_deps=pdeps, external_sources=ext,
        )
    if isinstance(node, ast.BinOp):
        left_ok = _py_is_constant_expr(
            node.left, local_assigns, module_assigns, fn_params,
            visited=seen, param_deps=pdeps, external_sources=ext,
        )
        right_ok = _py_is_constant_expr(
            node.right, local_assigns, module_assigns, fn_params,
            visited=seen, param_deps=pdeps, external_sources=ext,
        )
        return left_ok and right_ok
    if isinstance(node, ast.IfExp):
        return (
            _py_is_constant_expr(
                node.body, local_assigns, module_assigns, fn_params,
                visited=seen, param_deps=pdeps, external_sources=ext,
            )
            and _py_is_constant_expr(
                node.orelse, local_assigns, module_assigns, fn_params,
                visited=seen, param_deps=pdeps, external_sources=ext,
            )
        )
    if isinstance(node, ast.Name):
        name = node.id
        src_hit = _detect_untrusted_source(name)
        if src_hit:
            ext.append(src_hit)
        if name in fn_params:
            pdeps.add(name)
            return False
        if name in seen:
            return False
        next_seen = seen | {name}
        rhs_list = local_assigns.get(name) or module_assigns.get(name)
        if not rhs_list:
            return False
        all_const = True
        for rhs in rhs_list:
            if not _py_is_constant_expr(
                rhs, local_assigns, module_assigns, fn_params,
                visited=next_seen, param_deps=pdeps, external_sources=ext,
            ):
                all_const = False
        return all_const

    # Check untrusted source patterns in general expressions (e.g. request.args.get("cmd"), sys.argv[1])
    try:
        expr_txt = ast.unparse(node)
    except Exception:
        expr_txt = ""
    src_hit = _detect_untrusted_source(expr_txt)
    if src_hit:
        ext.append(src_hit)
        return False

    if isinstance(node, ast.Attribute):
        _py_is_constant_expr(
            node.value, local_assigns, module_assigns, fn_params,
            visited=seen, param_deps=pdeps, external_sources=ext,
        )
        return False

    if isinstance(node, ast.Subscript):
        val_ok = _py_is_constant_expr(
            node.value, local_assigns, module_assigns, fn_params,
            visited=seen, param_deps=pdeps, external_sources=ext,
        )
        slc_ok = _py_is_constant_expr(
            node.slice, local_assigns, module_assigns, fn_params,
            visited=seen, param_deps=pdeps, external_sources=ext,
        )
        return val_ok and slc_ok

    if isinstance(node, ast.Call):
        if isinstance(node.func, ast.Attribute) and node.func.attr in ("join", "format", "strip", "lower", "upper"):
            recv_ok = _py_is_constant_expr(
                node.func.value, local_assigns, module_assigns, fn_params,
                visited=seen, param_deps=pdeps, external_sources=ext,
            )
            args_ok = all(
                _py_is_constant_expr(
                    a, local_assigns, module_assigns, fn_params,
                    visited=seen, param_deps=pdeps, external_sources=ext,
                )
                for a in node.args
            )
            kw_ok = all(
                _py_is_constant_expr(
                    kw.value, local_assigns, module_assigns, fn_params,
                    visited=seen, param_deps=pdeps, external_sources=ext,
                )
                for kw in node.keywords
            )
            return recv_ok and args_ok and kw_ok
        # Propagate param_deps/external_sources from call arguments
        if isinstance(node.func, ast.Attribute):
            _py_is_constant_expr(
                node.func.value, local_assigns, module_assigns, fn_params,
                visited=seen, param_deps=pdeps, external_sources=ext,
            )
        for a in node.args:
            _py_is_constant_expr(
                a, local_assigns, module_assigns, fn_params,
                visited=seen, param_deps=pdeps, external_sources=ext,
            )
        for kw in node.keywords:
            _py_is_constant_expr(
                kw.value, local_assigns, module_assigns, fn_params,
                visited=seen, param_deps=pdeps, external_sources=ext,
            )
        return False

    # Walk any remaining child nodes to collect param_deps/external_sources
    for child in ast.iter_child_nodes(node):
        _py_is_constant_expr(
            child, local_assigns, module_assigns, fn_params,
            visited=seen, param_deps=pdeps, external_sources=ext,
        )
    return False


def _py_collect_assigns(stmts: Sequence[ast.stmt]) -> Dict[str, List[ast.AST]]:
    assigns: Dict[str, List[ast.AST]] = {}

    def _walk(body: Sequence[ast.stmt]) -> None:
        for st in body:
            if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            if isinstance(st, ast.Assign):
                for tgt in st.targets:
                    if isinstance(tgt, ast.Name):
                        assigns.setdefault(tgt.id, []).append(st.value)
            elif isinstance(st, ast.AnnAssign) and st.value is not None:
                if isinstance(st.target, ast.Name):
                    assigns.setdefault(st.target.id, []).append(st.value)
            elif isinstance(st, ast.AugAssign) and isinstance(st.target, ast.Name):
                assigns.setdefault(st.target.id, []).append(st.value)
            else:
                for attr in ("body", "orelse", "finalbody"):
                    sub = getattr(st, attr, None)
                    if isinstance(sub, list):
                        _walk(sub)
                if isinstance(st, ast.Try):
                    for h in st.handlers:
                        _walk(h.body)

    _walk(stmts)
    return assigns


def _py_call_name(call: ast.Call) -> str:
    if isinstance(call.func, ast.Name):
        return call.func.id
    if isinstance(call.func, ast.Attribute):
        return call.func.attr
    return ""


def _py_collect_functions(tree: ast.Module) -> List[Tuple[Union[ast.FunctionDef, ast.AsyncFunctionDef], List[str]]]:
    out: List[Tuple[Union[ast.FunctionDef, ast.AsyncFunctionDef], List[str]]] = []

    def _visit(stmts: Sequence[ast.stmt], cls: List[str]) -> None:
        for st in stmts:
            if isinstance(st, ast.ClassDef):
                _visit(st.body, cls + [st.name])
            elif isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef)):
                out.append((st, list(cls)))
                _visit(st.body, cls + [st.name])

    _visit(tree.body, [])
    return out


def _py_fn_params_ordered(fn: Union[ast.FunctionDef, ast.AsyncFunctionDef]) -> List[str]:
    params = [
        a.arg for a in (fn.args.posonlyargs + fn.args.args) if a.arg not in ("self", "cls")
    ]
    params.extend(a.arg for a in fn.args.kwonlyargs)
    return params


def _py_find_call_and_enclosing_fn(
    tree: ast.Module,
    line_number: int,
    sink_hint: str,
) -> Tuple[Optional[ast.Call], Optional[Union[ast.FunctionDef, ast.AsyncFunctionDef]]]:
    fns = _py_collect_functions(tree)

    def _enclosing_for_line(ln: int) -> Optional[Union[ast.FunctionDef, ast.AsyncFunctionDef]]:
        best: Optional[Union[ast.FunctionDef, ast.AsyncFunctionDef]] = None
        best_span = 10**9
        for fn, _ in fns:
            start = int(fn.lineno)
            end = int(getattr(fn, "end_lineno", start) or start)
            if start <= ln <= end and (end - start) < best_span:
                best = fn
                best_span = end - start
        return best

    all_calls: List[ast.Call] = [n for n in ast.walk(tree) if isinstance(n, ast.Call)]
    target_call: Optional[ast.Call] = None

    if line_number > 0:
        near_calls = [
            c for c in all_calls
            if int(getattr(c, "lineno", 0)) <= line_number <= int(getattr(c, "end_lineno", getattr(c, "lineno", 0)) or getattr(c, "lineno", 0))
            or abs(int(getattr(c, "lineno", 0)) - line_number) <= 1
        ]
        if near_calls:
            # Prefer exact line + known sink call name
            exact = [c for c in near_calls if int(getattr(c, "lineno", 0)) == line_number]
            pool = exact or near_calls
            sink_matches = [c for c in pool if _py_call_name(c) in _SINK_CALL_NAMES]
            target_call = sink_matches[0] if sink_matches else pool[0]

    if target_call is None and sink_hint:
        hint_low = sink_hint.lower()
        for c in all_calls:
            cname = _py_call_name(c).lower()
            if cname and cname in hint_low:
                target_call = c
                break

    if target_call is not None:
        ln = int(getattr(target_call, "lineno", line_number or 0))
        return target_call, _enclosing_for_line(ln)

    if line_number > 0:
        enc = _enclosing_for_line(line_number)
        if enc is not None:
            # Look inside enclosing function for a sink call
            fn_calls = [n for n in ast.walk(enc) if isinstance(n, ast.Call) and _py_call_name(n) in _SINK_CALL_NAMES]
            if fn_calls:
                return fn_calls[0], enc
            return None, enc

    return None, None


def _inspect_python_file_and_callers(
    repo_root: Path,
    target_file: Path,
    line_number: int,
    sink_hint: str,
) -> Dict[str, Any]:
    """
    Bounded single-file + direct-caller Python AST check.
    """
    try:
        source = target_file.read_text(encoding="utf-8", errors="replace")
        tree = ast.parse(source, filename=str(target_file))
    except (OSError, SyntaxError):
        return {"inspected": False}

    module_assigns = _py_collect_assigns(tree.body)
    target_call, enc_fn = _py_find_call_and_enclosing_fn(tree, line_number, sink_hint)

    if target_call is None and enc_fn is None:
        return {"inspected": False}

    fn_params_list = _py_fn_params_ordered(enc_fn) if enc_fn is not None else []
    fn_params_set = set(fn_params_list)
    local_assigns = _py_collect_assigns(enc_fn.body) if enc_fn is not None else {}

    # Check if enclosing function is itself an entry point (decorator or handler signature)
    enc_is_entry = False
    if enc_fn is not None:
        for dec in enc_fn.decorator_list:
            try:
                if _HANDLER_DECORATOR_RX.search(ast.unparse(dec)):
                    enc_is_entry = True
                    break
            except Exception:
                pass
        if not enc_is_entry and (fn_params_set & _HANDLER_PARAM_NAMES):
            enc_is_entry = True

    param_deps: Set[str] = set()
    external_sources: List[str] = []
    sink_expr_str = ""

    if target_call is not None:
        try:
            sink_expr_str = ast.unparse(target_call)[:160]
        except Exception:
            sink_expr_str = _py_call_name(target_call)

        data_nodes: List[ast.AST] = list(target_call.args)
        for kw in target_call.keywords:
            if kw.arg and kw.arg in _OPTION_KWARG_NAMES and isinstance(kw.value, ast.Constant):
                continue
            data_nodes.append(kw.value)

        all_direct_const = bool(data_nodes)
        for arg_node in data_nodes:
            if not _py_is_constant_expr(
                arg_node,
                local_assigns,
                module_assigns,
                fn_params_set,
                param_deps=param_deps,
                external_sources=external_sources,
            ):
                all_direct_const = False
    else:
        # Line pointed to enclosing function header without explicit call
        all_direct_const = False
        param_deps = set(fn_params_set)

    # Case 1: All sink arguments resolve strictly to constants with no parameter dependence
    if all_direct_const and not param_deps and not external_sources:
        return {
            "inspected": True,
            "hardcoded_constant_only": True,
            "accepts_non_constant": False,
            "ast_untrusted_source": "",
            "sink_expression": sink_expr_str,
        }

    # Case 2: External untrusted source directly inside enclosing function / top-level
    if external_sources:
        return {
            "inspected": True,
            "hardcoded_constant_only": False,
            "accepts_non_constant": True,
            "ast_untrusted_source": external_sources[0],
            "sink_expression": sink_expr_str,
        }

    # Case 3: Depends on enclosing function parameter(s) — check if entry point or inspect direct callers
    if param_deps and enc_fn is not None:
        if enc_is_entry:
            return {
                "inspected": True,
                "hardcoded_constant_only": False,
                "accepts_non_constant": True,
                "ast_untrusted_source": f"entry_handler_param:{','.join(sorted(param_deps))}",
                "sink_expression": sink_expr_str,
            }

        target_fn_name = enc_fn.name
        dep_indices = {
            i: p for i, p in enumerate(fn_params_list) if p in param_deps
        }

        caller_records: List[Tuple[bool, List[str]]] = []

        def _inspect_caller_tree(
            c_tree: ast.Module,
        ) -> None:
            c_mod_assigns = _py_collect_assigns(c_tree.body)
            c_fns = _py_collect_functions(c_tree)

            def _eval_call_in_scope(
                call_node: ast.Call,
                scope_assigns: Mapping[str, List[ast.AST]],
                scope_params: Set[str],
                scope_is_entry: bool,
            ) -> None:
                c_ext: List[str] = []
                c_pdeps: Set[str] = set()
                all_args_const = True

                for idx, pname in dep_indices.items():
                    arg_node: Optional[ast.AST] = None
                    if idx < len(call_node.args):
                        arg_node = call_node.args[idx]
                    else:
                        for kw in call_node.keywords:
                            if kw.arg == pname:
                                arg_node = kw.value
                                break
                    if arg_node is None:
                        # Check default argument on enc_fn
                        num_defaults = len(enc_fn.args.defaults)
                        pos_count = len(enc_fn.args.posonlyargs) + len(enc_fn.args.args)
                        def_offset = idx - (pos_count - num_defaults)
                        if 0 <= def_offset < num_defaults:
                            def_node = enc_fn.args.defaults[def_offset]
                            if not _py_is_constant_expr(
                                def_node, {}, module_assigns, set(),
                                param_deps=c_pdeps, external_sources=c_ext,
                            ):
                                all_args_const = False
                        continue

                    if not _py_is_constant_expr(
                        arg_node, scope_assigns, c_mod_assigns, scope_params,
                        param_deps=c_pdeps, external_sources=c_ext,
                    ):
                        all_args_const = False

                if c_pdeps and scope_is_entry and not c_ext:
                    c_ext.append(f"entry_handler_param:{','.join(sorted(c_pdeps))}")
                caller_records.append((all_args_const and not c_ext and not c_pdeps, c_ext))

            # Module-level calls
            for st in c_tree.body:
                if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    continue
                for n in ast.walk(st):
                    if isinstance(n, ast.Call) and _py_call_name(n) == target_fn_name:
                        _eval_call_in_scope(n, c_mod_assigns, set(), False)

            # Function-level calls
            for c_fn, _ in c_fns:
                if c_fn is enc_fn:
                    continue
                c_params = set(_py_fn_params_ordered(c_fn))
                c_assigns = _py_collect_assigns(c_fn.body)
                c_is_entry = any(
                    _HANDLER_DECORATOR_RX.search(ast.unparse(d))
                    for d in c_fn.decorator_list
                ) or bool(c_params & _HANDLER_PARAM_NAMES)
                for n in ast.walk(c_fn):
                    if isinstance(n, ast.Call) and _py_call_name(n) == target_fn_name:
                        _eval_call_in_scope(n, c_assigns, c_params, c_is_entry)

        # Same-file callers
        _inspect_caller_tree(tree)

        # Bounded direct-importer search across repo_root
        try:
            target_rel = target_file.relative_to(repo_root).as_posix()
        except ValueError:
            target_rel = target_file.name
        target_is_test = _is_test_or_fixture_rel_path(target_rel)

        scanned = 0
        for cand_py in _iter_repo_code_files(repo_root, exts={".py", ".pyw"}, limit=250):
            if cand_py == target_file:
                continue
            if not target_is_test:
                try:
                    cand_rel = cand_py.relative_to(repo_root).as_posix()
                except ValueError:
                    cand_rel = cand_py.name
                if _is_test_or_fixture_rel_path(cand_rel):
                    continue
            try:
                txt = cand_py.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if target_fn_name not in txt:
                continue
            scanned += 1
            if scanned > 25:
                break
            try:
                imp_tree = ast.parse(txt, filename=str(cand_py))
            except SyntaxError:
                continue
            _inspect_caller_tree(imp_tree)

        if caller_records:
            any_non_const = any(not is_const for is_const, _ in caller_records)
            ext_hits = [e for _, exts in caller_records for e in exts]
            if not any_non_const:
                return {
                    "inspected": True,
                    "hardcoded_constant_only": True,
                    "accepts_non_constant": False,
                    "ast_untrusted_source": "",
                    "sink_expression": sink_expr_str,
                }
            return {
                "inspected": True,
                "hardcoded_constant_only": False,
                "accepts_non_constant": True,
                "ast_untrusted_source": ext_hits[0] if ext_hits else "",
                "sink_expression": sink_expr_str,
            }

        # No callers found, but function genuinely accepts non-constant parameters
        return {
            "inspected": True,
            "hardcoded_constant_only": False,
            "accepts_non_constant": True,
            "ast_untrusted_source": "",
            "sink_expression": sink_expr_str,
        }

    return {
        "inspected": True,
        "hardcoded_constant_only": False,
        "accepts_non_constant": True,
        "ast_untrusted_source": "",
        "sink_expression": sink_expr_str,
    }


# ---------------------------------------------------------------------------
# Bounded TypeScript / JavaScript Structural Inspector
# ---------------------------------------------------------------------------


def _iter_repo_code_files(
    repo_root: Path,
    *,
    exts: Set[str],
    limit: int = 250,
) -> List[Path]:
    results: List[Path] = []
    for root_dir, dirnames, filenames in os.walk(repo_root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIR_NAMES and not d.startswith("."))
        for fname in sorted(filenames):
            p = Path(root_dir) / fname
            if p.suffix.lower() in exts:
                results.append(p)
                if len(results) >= limit:
                    return results
    return results


def _ts_strip_type_casts(expr: str) -> str:
    s = expr.strip()
    s = re.sub(r"\s+as\s+[A-Za-z_$][\w$.<>\[\]\s|&]*$", "", s).strip()
    if s.endswith("!") and not s.endswith("!="):
        s = s[:-1].strip()
    return s


def _ts_scan_initializer_end(text: str, start: int) -> int:
    """
    Scans a JS/TS initializer expression starting after `=` at `start`, tracking
    nested `{}`, `[]`, `()`, string literals, and multi-line backtick template
    literals (including `${...}` interpolations), returning the end index before
    the terminating `;`, unmatched closing `}`, or top-level statement newline.
    """
    n = len(text)
    i = start
    depth_brace = 0
    depth_bracket = 0
    depth_paren = 0
    # Stack of backtick template `${...}` brace depths when inside a template literal
    template_stack: List[int] = []
    in_template = False

    def _prev_non_ws_char(idx: int) -> str:
        k = idx - 1
        while k >= start and text[k] in (" ", "\t", "\r"):
            k -= 1
        return text[k] if k >= start else ""

    def _next_non_ws_char(idx: int) -> str:
        k = idx + 1
        while k < n and text[k] in (" ", "\t", "\r", "\n"):
            k += 1
        return text[k] if k < n else ""

    while i < n:
        ch = text[i]

        if in_template:
            if ch == "\\":
                i += 2
                continue
            if ch == "$" and i + 1 < n and text[i + 1] == "{":
                template_stack.append(0)
                in_template = False
                i += 2
                continue
            if ch == "`":
                in_template = False
                i += 1
                continue
            i += 1
            continue

        if ch in ('"', "'"):
            quote = ch
            i += 1
            while i < n:
                if text[i] == "\\":
                    i += 2
                    continue
                if text[i] == quote:
                    i += 1
                    break
                if text[i] == "\n":
                    break
                i += 1
            continue

        if ch == "`":
            in_template = True
            i += 1
            continue

        if ch == "{":
            if template_stack:
                template_stack[-1] += 1
            else:
                depth_brace += 1
            i += 1
            continue

        if ch == "}":
            if template_stack:
                if template_stack[-1] == 0:
                    template_stack.pop()
                    in_template = True
                    i += 1
                    continue
                template_stack[-1] -= 1
                i += 1
                continue
            if depth_brace > 0:
                depth_brace -= 1
                i += 1
                continue
            return i

        if ch == "[":
            depth_bracket += 1
            i += 1
            continue
        if ch == "]":
            if depth_bracket > 0:
                depth_bracket -= 1
            i += 1
            continue
        if ch == "(":
            depth_paren += 1
            i += 1
            continue
        if ch == ")":
            if depth_paren > 0:
                depth_paren -= 1
            i += 1
            continue

        if not template_stack and depth_brace == 0 and depth_bracket == 0 and depth_paren == 0:
            if ch == ";":
                return i
            if ch == "\n":
                prev_ch = _prev_non_ws_char(i)
                nxt_ch = _next_non_ws_char(i)
                if prev_ch and prev_ch not in (",", "+", "-", "*", "/", "=", "?", ":", "&", "|", ".") and nxt_ch not in (".", "?", ":", "+", ")"):
                    return i
        i += 1
    return n


def _ts_extract_bindings(stripped_code: str) -> Dict[str, List[str]]:
    bindings: Dict[str, List[str]] = {}
    n = len(stripped_code)
    i = 0

    decl_rx = re.compile(
        r"^[ \t]*(?:export[ \t]+)?(?:const|let|var)[ \t]+([A-Za-z_$][\w$]*)[ \t]*(?::[^=\n;]+)?=[ \t]*(?![=>])"
    )
    reassign_rx = re.compile(
        r"^[ \t]*([A-Za-z_$][\w$]*)[ \t]*=[ \t]*(?![=>])"
    )

    while i < n:
        line_end = stripped_code.find("\n", i)
        if line_end == -1:
            line_end = n
        line_slice = stripped_code[i:line_end]

        m = decl_rx.match(line_slice)
        if m:
            lhs = m.group(1)
            rhs_start = i + m.end()
            rhs_end = _ts_scan_initializer_end(stripped_code, rhs_start)
            rhs = stripped_code[rhs_start:rhs_end].strip()
            if lhs not in CONTROL_KEYWORDS and rhs:
                bindings.setdefault(lhs, []).append(rhs)
            i = rhs_end + 1 if rhs_end < n else n
            continue

        m_re = reassign_rx.match(line_slice)
        if m_re:
            lhs = m_re.group(1)
            rhs_start = i + m_re.end()
            rhs_end = _ts_scan_initializer_end(stripped_code, rhs_start)
            rhs = stripped_code[rhs_start:rhs_end].strip()
            if lhs not in CONTROL_KEYWORDS and rhs:
                bindings.setdefault(lhs, []).append(rhs)
            i = rhs_end + 1 if rhs_end < n else n
            continue

        i = line_end + 1

    return bindings


def _ts_extract_template_interpolations(inner: str) -> List[str]:
    """Extracts `${...}` expressions from inside backtick template contents."""
    out: List[str] = []
    n = len(inner)
    i = 0
    while i < n:
        if inner[i] == "\\":
            i += 2
            continue
        if inner[i] == "$" and i + 1 < n and inner[i + 1] == "{":
            j = i + 2
            depth = 1
            while j < n and depth > 0:
                ch = inner[j]
                if ch in ('"', "'", "`"):
                    q = ch
                    j += 1
                    while j < n:
                        if inner[j] == "\\":
                            j += 2
                            continue
                        if inner[j] == q:
                            j += 1
                            break
                        j += 1
                    continue
                if ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            if depth == 0:
                out.append(inner[i + 2 : j].strip())
                i = j + 1
                continue
        i += 1
    return out


def _ts_split_obj_entry(entry: str) -> Tuple[Optional[str], Optional[str]]:
    """Splits `{ key: value }` entry on top-level `:` outside quotes."""
    n = len(entry)
    i = 0
    while i < n:
        ch = entry[i]
        if ch in ('"', "'", "`"):
            q = ch
            i += 1
            while i < n:
                if entry[i] == "\\" and q != "`":
                    i += 2
                    continue
                if entry[i] == q:
                    i += 1
                    break
                i += 1
            continue
        if ch == ":":
            raw_key = entry[:i].strip()
            if (raw_key.startswith('"') and raw_key.endswith('"')) or (
                raw_key.startswith("'") and raw_key.endswith("'")
            ):
                raw_key = raw_key[1:-1]
            return raw_key, entry[i + 1 :].strip()
        i += 1
    return None, None


def _ts_parse_access_chain(expr: str) -> Optional[Tuple[str, List[Tuple[str, Union[str, int]]]]]:
    """Parses `base.prop`, `base["prop"]`, `base[0]` chains."""
    m_base = re.match(r"^([A-Za-z_$][\w$]*)", expr)
    if not m_base:
        return None
    base = m_base.group(1)
    pos = m_base.end()
    n = len(expr)
    steps: List[Tuple[str, Union[str, int]]] = []
    while pos < n:
        while pos < n and expr[pos].isspace():
            pos += 1
        if pos >= n:
            break
        if expr[pos] == ".":
            m_prop = re.match(r"\.\s*([A-Za-z_$][\w$]*)", expr[pos:])
            if not m_prop:
                return None
            steps.append(("prop", m_prop.group(1)))
            pos += m_prop.end()
        elif expr[pos] == "[":
            m_idx = re.match(r"""\[\s*(?:(\d+)|"([^"\\]+)"|'([^'\\]+)')\s*\]""", expr[pos:])
            if not m_idx:
                return None
            if m_idx.group(1) is not None:
                steps.append(("index", int(m_idx.group(1))))
            else:
                steps.append(("prop", m_idx.group(2) if m_idx.group(2) is not None else m_idx.group(3)))
            pos += m_idx.end()
        else:
            return None
    if not steps:
        return None
    return base, steps


def _ts_resolve_binding_lookup(
    base: str,
    steps: List[Tuple[str, Union[str, int]]],
    local_bindings: Mapping[str, List[str]],
    module_bindings: Mapping[str, List[str]],
    fn_params: Set[str],
    *,
    visited: Set[str],
    param_deps: Set[str],
    external_sources: List[str],
) -> bool:
    """
    Recursively resolves property/index lookups (`opts.version`, `opts["version"]`,
    `vers[0]`) against extracted TS/JS constant bindings. Returns True ONLY if every
    resolved binding target evaluates strictly to a constant literal.
    """
    if base in fn_params:
        param_deps.add(base)
        return False
    if base in visited:
        return False
    rhs_list = local_bindings.get(base) or module_bindings.get(base)
    if not rhs_list:
        return False

    next_visited = visited | {base}

    def _step_value(rhs_expr: str, step_idx: int, cur_seen: Set[str]) -> bool:
        s = _ts_strip_type_casts(rhs_expr)
        while s.startswith("(") and s.endswith(")"):
            inner = s[1:-1].strip()
            if not inner:
                break
            s = inner

        if step_idx >= len(steps):
            return _ts_is_constant_expr(
                s, local_bindings, module_bindings, fn_params,
                visited=cur_seen, param_deps=param_deps, external_sources=external_sources,
            )

        # Follow identifier alias (`const copy = opts`)
        if re.fullmatch(r"[A-Za-z_$][\w$]*", s):
            if s in fn_params:
                param_deps.add(s)
                return False
            if s in cur_seen:
                return False
            alias_rhs = local_bindings.get(s) or module_bindings.get(s)
            if not alias_rhs:
                return False
            return all(_step_value(ar, step_idx, cur_seen | {s}) for ar in alias_rhs)

        kind, key = steps[step_idx]
        if kind == "prop" and s.startswith("{") and s.endswith("}"):
            inner = s[1:-1].strip()
            if not inner:
                return False
            items = _split_top_level_args(inner) if _split_top_level_args else [x.strip() for x in inner.split(",")]
            matched_val: Optional[str] = None
            has_spread = False
            for it in items:
                it_s = it.strip()
                if not it_s:
                    continue
                if it_s.startswith("..."):
                    has_spread = True
                    continue
                k_name, v_expr = _ts_split_obj_entry(it_s)
                if k_name is not None and v_expr is not None:
                    if k_name == key:
                        matched_val = v_expr
                elif re.fullmatch(r"[A-Za-z_$][\w$]*", it_s) and it_s == key:
                    matched_val = it_s
            if matched_val is not None:
                return _step_value(matched_val, step_idx + 1, cur_seen)
            if has_spread:
                return False
            return False

        if kind == "index" and isinstance(key, int) and s.startswith("[") and s.endswith("]"):
            inner = s[1:-1].strip()
            if not inner:
                return False
            items = _split_top_level_args(inner) if _split_top_level_args else [x.strip() for x in inner.split(",")]
            if any(it.strip().startswith("...") for it in items[: key + 1]):
                return False
            if 0 <= key < len(items):
                return _step_value(items[key].strip(), step_idx + 1, cur_seen)
            return False

        # Chained lookup alias (`const x = other.sub`)
        sub_chain = _ts_parse_access_chain(s)
        if sub_chain is not None:
            sub_base, sub_steps = sub_chain
            return _ts_resolve_binding_lookup(
                sub_base, sub_steps + steps[step_idx:], local_bindings, module_bindings, fn_params,
                visited=cur_seen, param_deps=param_deps, external_sources=external_sources,
            )

        return False

    return all(_step_value(rhs, 0, next_visited) for rhs in rhs_list)


def _ts_is_constant_expr(
    expr: str,
    local_bindings: Mapping[str, List[str]],
    module_bindings: Mapping[str, List[str]],
    fn_params: Set[str],
    *,
    visited: Optional[Set[str]] = None,
    param_deps: Optional[Set[str]] = None,
    external_sources: Optional[List[str]] = None,
) -> bool:
    s = _ts_strip_type_casts(expr)
    if not s:
        return False
    seen = visited if visited is not None else set()
    pdeps = param_deps if param_deps is not None else set()
    ext = external_sources if external_sources is not None else []

    # Strip outer parens
    while s.startswith("(") and s.endswith(")"):
        inner = s[1:-1].strip()
        if not inner:
            break
        s = inner

    # Plain string / numeric / bool / null literals
    if re.fullmatch(r"""(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')""", s, re.DOTALL):
        return True
    if re.fullmatch(r"-?\d+(?:\.\d+)?", s):
        return True
    if s in ("true", "false", "null", "undefined"):
        return True

    # Backtick template literal
    if s.startswith("`") and s.endswith("`") and len(s) >= 2:
        inner = s[1:-1]
        interps = _ts_extract_template_interpolations(inner)
        if not interps:
            return True
        all_const = True
        for sub in interps:
            if not _ts_is_constant_expr(
                sub, local_bindings, module_bindings, fn_params,
                visited=seen, param_deps=pdeps, external_sources=ext,
            ):
                all_const = False
        return all_const

    # Array literal of constants: `["a", "b"]`
    if s.startswith("[") and s.endswith("]"):
        inner = s[1:-1].strip()
        if not inner:
            return True
        items = _split_top_level_args(inner) if _split_top_level_args else [x.strip() for x in inner.split(",")]
        return all(
            _ts_is_constant_expr(
                it, local_bindings, module_bindings, fn_params,
                visited=seen, param_deps=pdeps, external_sources=ext,
            )
            for it in items
        )

    # Object literal of constants: `{ a: "1", b: 2 }`
    if s.startswith("{") and s.endswith("}"):
        inner = s[1:-1].strip()
        if not inner:
            return True
        items = _split_top_level_args(inner) if _split_top_level_args else [x.strip() for x in inner.split(",")]
        all_const = True
        for it in items:
            k_name, v_expr = _ts_split_obj_entry(it)
            if k_name is not None and v_expr is not None:
                if not _ts_is_constant_expr(
                    v_expr, local_bindings, module_bindings, fn_params,
                    visited=seen, param_deps=pdeps, external_sources=ext,
                ):
                    all_const = False
            else:
                if not _ts_is_constant_expr(
                    it, local_bindings, module_bindings, fn_params,
                    visited=seen, param_deps=pdeps, external_sources=ext,
                ):
                    all_const = False
        return all_const

    # Single identifier
    if re.fullmatch(r"[A-Za-z_$][\w$]*", s):
        src_hit = _detect_untrusted_source(s)
        if src_hit:
            ext.append(src_hit)
        if s in fn_params:
            pdeps.add(s)
            return False
        if s in seen:
            return False
        next_seen = seen | {s}
        rhs_list = local_bindings.get(s) or module_bindings.get(s)
        if not rhs_list:
            return False
        all_const = True
        for rhs in rhs_list:
            if not _ts_is_constant_expr(
                rhs, local_bindings, module_bindings, fn_params,
                visited=next_seen, param_deps=pdeps, external_sources=ext,
            ):
                all_const = False
        return all_const

    # Untrusted source expression check (must precede property-lookup resolution)
    src_hit = _detect_untrusted_source(s)
    if src_hit:
        ext.append(src_hit)
        return False

    # Property / array index lookup against constant bindings (`opts.version`, `opts["version"]`, `vers[0]`)
    access_chain = _ts_parse_access_chain(s)
    if access_chain is not None:
        base, steps = access_chain
        if _ts_resolve_binding_lookup(
            base, steps, local_bindings, module_bindings, fn_params,
            visited=seen, param_deps=pdeps, external_sources=ext,
        ):
            return True

    # Concatenation `a + b` (only split outside quotes)
    if "+" in s and not re.search(r"['\"`][^'\"]*?\+[^'\"]*?['\"`]", s):
        parts = [p.strip() for p in s.split("+") if p.strip()]
        if len(parts) >= 2:
            all_const = True
            for part in parts:
                if not _ts_is_constant_expr(
                    part, local_bindings, module_bindings, fn_params,
                    visited=seen, param_deps=pdeps, external_sources=ext,
                ):
                    all_const = False
            return all_const

    # Propagate identifier checks for parameters & external sources
    for tok in re.findall(r"\b[A-Za-z_$][\w$]*\b", s):
        if tok in fn_params:
            pdeps.add(tok)
        elif tok in local_bindings or tok in module_bindings:
            _ts_is_constant_expr(
                tok, local_bindings, module_bindings, fn_params,
                visited=seen, param_deps=pdeps, external_sources=ext,
            )
    return False


def _ts_mask_string_literals(code: str) -> str:
    """
    Masks TS/JS string literals (`'...'`, `"..."`) and literal chunks of
    backtick template literals (`` `...` ``) outside `${...}` interpolations by
    replacing masked characters with spaces while preserving exact length and
    all `\\n` / `\\r` characters so offsets and line numbers match `code` 1:1.
    """
    n = len(code)
    out: List[str] = []
    i = 0
    in_template = False
    template_stack: List[int] = []

    while i < n:
        ch = code[i]

        if in_template:
            if ch == "\\":
                out.append(" ")
                if i + 1 < n:
                    nxt = code[i + 1]
                    out.append(nxt if nxt in ("\n", "\r") else " ")
                    i += 2
                else:
                    i += 1
                continue
            if ch == "$" and i + 1 < n and code[i + 1] == "{":
                out.append("${")
                template_stack.append(0)
                in_template = False
                i += 2
                continue
            if ch == "`":
                out.append("`")
                in_template = False
                i += 1
                continue
            out.append(ch if ch in ("\n", "\r") else " ")
            i += 1
            continue

        if ch in ("'", '"'):
            quote = ch
            out.append(quote)
            i += 1
            while i < n:
                c = code[i]
                if c == "\\":
                    out.append(" ")
                    if i + 1 < n:
                        nxt = code[i + 1]
                        if nxt == "\r" and i + 2 < n and code[i + 2] == "\n":
                            out.append("\r\n")
                            i += 3
                        else:
                            out.append(nxt if nxt in ("\n", "\r") else " ")
                            i += 2
                    else:
                        i += 1
                    continue
                if c == quote:
                    out.append(quote)
                    i += 1
                    break
                if c == "\r":
                    out.append("\r")
                    i += 1
                    if i < n and code[i] == "\n":
                        out.append("\n")
                        i += 1
                    break
                if c == "\n":
                    out.append("\n")
                    i += 1
                    break
                out.append(" ")
                i += 1
            continue

        if ch == "`":
            out.append("`")
            in_template = True
            i += 1
            continue

        if ch == "{":
            if template_stack:
                template_stack[-1] += 1
            out.append(ch)
            i += 1
            continue

        if ch == "}":
            if template_stack:
                if template_stack[-1] == 0:
                    template_stack.pop()
                    in_template = True
                else:
                    template_stack[-1] -= 1
            out.append(ch)
            i += 1
            continue

        out.append(ch)
        i += 1

    return "".join(out)


def _ts_find_matching_paren_in_masked(masked: str, open_p: int) -> int:
    """Finds the matching `)` for `(` at `open_p` inside string-masked TS/JS code."""
    n = len(masked)
    if open_p < 0 or open_p >= n or masked[open_p] != "(":
        return -1
    depth = 0
    i = open_p
    while i < n:
        ch = masked[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _ts_split_top_level_args_masked(orig_arg_str: str, masked_arg_str: str) -> List[str]:
    """
    Splits TS/JS call arguments on top-level commas using `masked_arg_str`
    (where string/template literal chunks are masked to spaces) so balanced
    `(...)`, `[...]`, `{...}` and commas inside literals never mis-split.
    Slices exact `(start, end)` spans from `orig_arg_str`.
    """
    if not masked_arg_str.strip():
        return []
    spans: List[Tuple[int, int]] = []
    depth_p = depth_b = depth_c = 0
    start = 0
    n = len(masked_arg_str)
    for idx, ch in enumerate(masked_arg_str):
        if ch == "(":
            depth_p += 1
        elif ch == ")":
            depth_p = max(0, depth_p - 1)
        elif ch == "[":
            depth_b += 1
        elif ch == "]":
            depth_b = max(0, depth_b - 1)
        elif ch == "{":
            depth_c += 1
        elif ch == "}":
            depth_c = max(0, depth_c - 1)
        elif ch == "," and depth_p == 0 and depth_b == 0 and depth_c == 0:
            spans.append((start, idx))
            start = idx + 1
    if start < n and masked_arg_str[start:].strip():
        spans.append((start, n))
    elif not spans:
        spans.append((start, n))
    return [orig_arg_str[s:e].strip() for s, e in spans]


def _ts_find_calls_by_name(stripped_code: str, fn_name: str) -> List[Tuple[int, List[str]]]:
    """Extracts `(line_no, arguments)` for all call sites of `fn_name(...)` in `stripped_code`."""
    out: List[Tuple[int, List[str]]] = []
    if not fn_name:
        return out
    masked = _ts_mask_string_literals(stripped_code)
    rx = re.compile(rf"(?:[A-Za-z_$][\w$.]*\.)?\b{re.escape(fn_name)}\s*\(")
    for m in rx.finditer(masked):
        prefix = masked[max(0, m.start() - 24) : m.start()]
        if re.search(r"\b(?:function|async\s+function)\s+$", prefix):
            continue
        open_p = m.end() - 1
        close_p = _ts_find_matching_paren_in_masked(masked, open_p)
        if close_p == -1:
            continue
        # Skip method/function definitions whose ')' is followed by optional return type + '{'
        after_p = masked[close_p + 1 : close_p + 80]
        if re.match(r"^(?:\s*:\s*[^{;=\n]+)?\s*\{", after_p):
            continue
        orig_arg_str = stripped_code[open_p + 1 : close_p]
        masked_arg_str = masked[open_p + 1 : close_p]
        args = _ts_split_top_level_args_masked(orig_arg_str, masked_arg_str)
        ln = _offset_to_line(stripped_code, m.start()) if _offset_to_line else stripped_code.count("\n", 0, m.start()) + 1
        out.append((ln, args))
    return out


def _inspect_ts_js_file_and_callers(
    repo_root: Path,
    target_file: Path,
    language: str,
    line_number: int,
    sink_hint: str,
) -> Dict[str, Any]:
    """
    Bounded single-file + direct-caller structural inspection for TypeScript/JavaScript.
    """
    if _parse_structural_file is None or _strip_comments_preserve_lines is None:
        return {"inspected": False}
    try:
        source = target_file.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return {"inspected": False}

    rel_path = target_file.relative_to(repo_root).as_posix()
    stripped = _strip_comments_preserve_lines(source, language)
    parsed = _parse_structural_file(target_file, rel_path, source, language)
    lines = source.splitlines()

    # Build module-level bindings outside function bodies (and top-level consts across file)
    module_bindings = _ts_extract_bindings(stripped)

    # Locate enclosing SymbolNode at line_number
    enc_sym = None
    best_span = 10**9
    if line_number > 0:
        for sym in parsed.symbols:
            if sym.start_line <= line_number <= sym.end_line and (sym.end_line - sym.start_line) < best_span:
                enc_sym = sym
                best_span = sym.end_line - sym.start_line

    # Locate target CallSite on/near line_number
    target_call = None
    if enc_sym is not None and line_number > 0:
        near = [c for c in enc_sym.calls if abs(c.line - line_number) <= 1]
        if near:
            exact = [c for c in near if c.line == line_number]
            pool = exact or near
            sink_c = [c for c in pool if c.callee_name in _SINK_CALL_NAMES]
            target_call = sink_c[0] if sink_c else pool[0]

    # Fallback: check top-level calls on line_number (only when NOT inside an enclosing function)
    top_level_call_args: Optional[List[str]] = None
    top_level_call_expr = ""
    if enc_sym is None and target_call is None and line_number > 0 and 1 <= line_number <= len(lines):
        stripped_lines = stripped.splitlines()
        ln_txt = stripped_lines[line_number - 1] if line_number - 1 < len(stripped_lines) else ""
        ln_masked = _ts_mask_string_literals(ln_txt)
        m_call = re.search(r"(?:[A-Za-z_$][\w$.]*\.)?([A-Za-z_$][\w$]*)\s*\(", ln_masked)
        if m_call and m_call.group(1) not in CONTROL_KEYWORDS:
            prefix = ln_masked[: m_call.start()]
            if not re.search(r"\b(?:function|class)\s*$", prefix):
                open_p = m_call.end() - 1
                close_p = _ts_find_matching_paren_in_masked(ln_masked, open_p)
                if close_p != -1:
                    after_p = ln_masked[close_p + 1 :]
                    if not re.match(r"^(?:\s*:\s*[^{;=\n]+)?\s*\{", after_p):
                        top_level_call_args = _ts_split_top_level_args_masked(
                            ln_txt[open_p + 1 : close_p],
                            ln_masked[open_p + 1 : close_p],
                        )
                        top_level_call_expr = ln_txt[m_call.start() : close_p + 1][:160]

    if enc_sym is None and top_level_call_args is None:
        # Try matching sink_hint against symbols
        if sink_hint:
            hint_low = sink_hint.lower()
            for sym in parsed.symbols:
                if sym.name.lower() in hint_low:
                    enc_sym = sym
                    break
        if enc_sym is None:
            return {"inspected": False}

    # Build local bindings for enc_sym
    local_bindings: Dict[str, List[str]] = {}
    fn_params_list: List[str] = []
    fn_params_set: Set[str] = set()
    if enc_sym is not None:
        fn_params_list = list(enc_sym.params)
        fn_params_set = set(fn_params_list)
        stripped_lines = stripped.splitlines()
        sym_stripped = "\n".join(stripped_lines[enc_sym.start_line - 1 : enc_sym.end_line])
        local_bindings = _ts_extract_bindings(sym_stripped)

    param_deps: Set[str] = set()
    external_sources: List[str] = []
    sink_expr_str = ""

    if target_call is not None:
        sink_expr_str = target_call.raw_expr[:160]
        args_to_check = list(target_call.arguments)
        # Re-extract with string-masked TS/JS scanner so escaped backticks / nested ${...} do not truncate args
        if target_call.callee_name:
            re_calls = _ts_find_calls_by_name(stripped, target_call.callee_name)
            same_line_calls = [c_args for c_ln, c_args in re_calls if c_ln == target_call.line]
            if len(same_line_calls) == 1:
                args_to_check = list(same_line_calls[0])
                if len(args_to_check) > len(target_call.arguments):
                    sink_expr_str = f"{target_call.callee_name}({', '.join(args_to_check)})"[:160]
        all_direct_const = bool(args_to_check)
        for arg in args_to_check:
            if not _ts_is_constant_expr(
                arg, local_bindings, module_bindings, fn_params_set,
                param_deps=param_deps, external_sources=external_sources,
            ):
                all_direct_const = False
    elif top_level_call_args is not None:
        sink_expr_str = top_level_call_expr
        all_direct_const = bool(top_level_call_args)
        for arg in top_level_call_args:
            if not _ts_is_constant_expr(
                arg, {}, module_bindings, set(),
                param_deps=param_deps, external_sources=external_sources,
            ):
                all_direct_const = False
    else:
        # Enclosing function matched (e.g. `function buildInstallCommand(version)` at line 100)
        assert enc_sym is not None
        stripped_lines = stripped.splitlines()
        sym_stripped = "\n".join(stripped_lines[enc_sym.start_line - 1 : enc_sym.end_line])
        sink_expr_str = (
            enc_sym.sink_matches[0]["call_text"]
            if enc_sym.sink_matches
            else f"{enc_sym.name}({', '.join(enc_sym.params)})"
        )[:160]
        # Check whether the line itself or body uses parameter(s) or hardcoded constants
        line_txt = stripped_lines[line_number - 1].strip() if 0 < line_number <= len(stripped_lines) else ""
        src_hit = _detect_untrusted_source(sym_stripped)
        if src_hit:
            external_sources.append(src_hit)
        # Check all calls & return lines inside enc_sym for parameter usage
        if fn_params_set:
            for p in fn_params_list:
                if re.search(rf"\b{re.escape(p)}\b", sym_stripped):
                    param_deps.add(p)
            all_direct_const = False
        elif line_txt:
            all_direct_const = _ts_is_constant_expr(
                line_txt, local_bindings, module_bindings, set(),
                param_deps=param_deps, external_sources=external_sources,
            )
        else:
            all_direct_const = False

    if all_direct_const and not param_deps and not external_sources:
        return {
            "inspected": True,
            "hardcoded_constant_only": True,
            "accepts_non_constant": False,
            "ast_untrusted_source": "",
            "sink_expression": sink_expr_str,
        }

    if external_sources:
        return {
            "inspected": True,
            "hardcoded_constant_only": False,
            "accepts_non_constant": True,
            "ast_untrusted_source": external_sources[0],
            "sink_expression": sink_expr_str,
        }

    if param_deps and enc_sym is not None:
        enc_is_entry = bool(fn_params_set & _HANDLER_PARAM_NAMES) or bool(enc_sym.route_pattern)
        if enc_is_entry:
            return {
                "inspected": True,
                "hardcoded_constant_only": False,
                "accepts_non_constant": True,
                "ast_untrusted_source": f"entry_handler_param:{','.join(sorted(param_deps))}",
                "sink_expression": sink_expr_str,
            }

        target_fn_name = enc_sym.name
        dep_indices = {i: p for i, p in enumerate(fn_params_list) if p in param_deps}
        caller_records: List[Tuple[bool, List[str]]] = []

        def _inspect_ts_caller_file(
            c_path: Path,
            c_source: str,
            c_lang: str,
        ) -> None:
            c_rel = c_path.relative_to(repo_root).as_posix()
            c_stripped = _strip_comments_preserve_lines(c_source, c_lang)
            c_parsed = _parse_structural_file(c_path, c_rel, c_source, c_lang)
            c_mod_bindings = _ts_extract_bindings(c_stripped)
            c_stripped_lines = c_stripped.splitlines()

            raw_calls = _ts_find_calls_by_name(c_stripped, target_fn_name)
            for call_ln, call_args in raw_calls:
                # Find enclosing symbol in caller file if any
                caller_sym = None
                c_best = 10**9
                for s in c_parsed.symbols:
                    if s.start_line <= call_ln <= s.end_line and (s.end_line - s.start_line) < c_best:
                        caller_sym = s
                        c_best = s.end_line - s.start_line

                if caller_sym is not None and caller_sym.name == target_fn_name and c_path == target_file:
                    continue

                if caller_sym is not None:
                    c_params = set(caller_sym.params)
                    c_sym_stripped = "\n".join(c_stripped_lines[caller_sym.start_line - 1 : caller_sym.end_line])
                    c_local_bindings = _ts_extract_bindings(c_sym_stripped)
                    c_is_entry = bool(c_params & _HANDLER_PARAM_NAMES) or bool(caller_sym.route_pattern)
                else:
                    c_params = set()
                    c_local_bindings = {}
                    c_is_entry = False

                c_ext: List[str] = []
                c_pdeps: Set[str] = set()
                all_args_const = True
                for idx in dep_indices:
                    if idx >= len(call_args):
                        continue
                    if not _ts_is_constant_expr(
                        call_args[idx], c_local_bindings, c_mod_bindings, c_params,
                        param_deps=c_pdeps, external_sources=c_ext,
                    ):
                        all_args_const = False

                if c_pdeps and c_is_entry and not c_ext:
                    c_ext.append(f"entry_handler_param:{','.join(sorted(c_pdeps))}")
                caller_records.append((all_args_const and not c_ext and not c_pdeps, c_ext))

        # Same-file callers
        _inspect_ts_caller_file(target_file, source, language)

        # Bounded direct-importer callers across repo_root
        target_is_test = _is_test_or_fixture_rel_path(rel_path)
        scanned = 0
        ts_exts = {".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"}
        for cand_ts in _iter_repo_code_files(repo_root, exts=ts_exts, limit=250):
            if cand_ts == target_file:
                continue
            if not target_is_test:
                try:
                    cand_rel = cand_ts.relative_to(repo_root).as_posix()
                except ValueError:
                    cand_rel = cand_ts.name
                if _is_test_or_fixture_rel_path(cand_rel):
                    continue
            try:
                txt = cand_ts.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if target_fn_name not in txt:
                continue
            scanned += 1
            if scanned > 25:
                break
            cand_lang = LANGUAGE_BY_EXT.get(cand_ts.suffix.lower(), "typescript")
            _inspect_ts_caller_file(cand_ts, txt, cand_lang)

        if caller_records:
            any_non_const = any(not is_const for is_const, _ in caller_records)
            ext_hits = [e for _, exts in caller_records for e in exts]
            if not any_non_const:
                return {
                    "inspected": True,
                    "hardcoded_constant_only": True,
                    "accepts_non_constant": False,
                    "ast_untrusted_source": "",
                    "sink_expression": sink_expr_str,
                }
            return {
                "inspected": True,
                "hardcoded_constant_only": False,
                "accepts_non_constant": True,
                "ast_untrusted_source": ext_hits[0] if ext_hits else "",
                "sink_expression": sink_expr_str,
            }

        return {
            "inspected": True,
            "hardcoded_constant_only": False,
            "accepts_non_constant": True,
            "ast_untrusted_source": "",
            "sink_expression": sink_expr_str,
        }

    return {
        "inspected": True,
        "hardcoded_constant_only": False,
        "accepts_non_constant": True,
        "ast_untrusted_source": "",
        "sink_expression": sink_expr_str,
    }


def _inspect_repo_source_ast(
    repo_root: Optional[Path],
    target_file: Optional[Path],
    line_number: int,
    sink_hint: str,
) -> Dict[str, Any]:
    if repo_root is None or target_file is None or not target_file.is_file():
        return {"inspected": False, "file_exists": False}
    ext = target_file.suffix.lower()
    lang = LANGUAGE_BY_EXT.get(ext, "")
    if lang == "python":
        return _inspect_python_file_and_callers(repo_root, target_file, line_number, sink_hint)
    if lang in ("typescript", "javascript"):
        return _inspect_ts_js_file_and_callers(repo_root, target_file, lang, line_number, sink_hint)
    return {
        "inspected": False,
        "file_exists": True,
        "unsupported_language": True,
        "language": lang or ext.lstrip("."),
    }


# ---------------------------------------------------------------------------
# Structured Taint & Runtime PoC Extraction
# ---------------------------------------------------------------------------


def _evaluate_structured_taint(cand: Mapping[str, Any]) -> Tuple[bool, str, str, str]:
    """
    Evaluates explicit structured taint fields (`taint_slice`, `taint_path`,
    `attacker_entry_point` + `trust_boundary` + `sink_expression`).
    Returns `(has_structured_taint, taint_source, mechanism, sink_expression)`.
    """
    sink_expr = str(_pick(cand, "sink_expression", "sink", "sink_call") or "").strip()
    mech_explicit = str(_pick(cand, "vulnerable_mechanism", "mechanism", "weakness_title") or "").strip()
    best_sink = sink_expr
    best_mech = mech_explicit

    # 1. Check `taint_slice`
    tslice = cand.get("taint_slice")
    if isinstance(tslice, Mapping) and tslice:
        if tslice.get("reachable") is False or tslice.get("hardcoded_constant_only") is True:
            return False, "", best_mech, best_sink
        src_val = str(
            _pick(tslice, "source", "untrusted_source", "entry_point", "taint_source", "input") or ""
        ).strip()
        sink_val = str(_pick(tslice, "sink", "sink_expression", "sink_call") or best_sink).strip()
        mech_val = str(_pick(tslice, "mechanism", "vulnerable_mechanism", "sanitizer_bypass") or best_mech).strip()
        if sink_val:
            best_sink = sink_val
        if mech_val:
            best_mech = mech_val
        slice_blob = " ".join(str(v) for v in tslice.values() if v is not None)
        detected_src = _detect_untrusted_source(src_val) or _detect_untrusted_source(slice_blob)
        if src_val and any(tok in src_val.lower() for tok in ("constant", "hardcoded", "literal", "static_config")):
            return False, "", best_mech, best_sink
        if detected_src and (sink_val or mech_val or _detect_mechanism(slice_blob) or _detect_sink_text(slice_blob)):
            return True, detected_src, mech_val or _detect_mechanism(slice_blob) or "taint_flow", sink_val or _detect_sink_text(slice_blob)

    elif isinstance(tslice, Sequence) and not isinstance(tslice, (str, bytes)) and len(tslice) >= 2:
        joined = " -> ".join(str(item) for item in tslice if item is not None)
        detected_src = _detect_untrusted_source(joined)
        if detected_src:
            return True, detected_src, best_mech or _detect_mechanism(joined) or "taint_flow", best_sink or str(tslice[-1])[:120]

    # 2. Check `taint_path`
    tpath = str(cand.get("taint_path") or "").strip()
    if tpath:
        detected_src = _detect_untrusted_source(tpath)
        detected_mech = best_mech or _detect_mechanism(tpath)
        detected_sink = best_sink or _detect_sink_text(tpath)
        if not detected_sink and "->" in tpath:
            detected_sink = tpath.rsplit("->", 1)[-1].strip()[:120]
        if detected_sink:
            best_sink = detected_sink
        if detected_mech:
            best_mech = detected_mech
        if detected_src and (detected_sink or detected_mech):
            return True, detected_src, detected_mech or "taint_flow", detected_sink

    # 3. Check `attacker_entry_point` + `trust_boundary` + `sink_expression`
    entry_pt = str(_pick(cand, "attacker_entry_point", "entry_point", "untrusted_source") or "").strip()
    trust_bnd = str(cand.get("trust_boundary") or "").strip()
    if entry_pt and trust_bnd and best_sink:
        detected_src = _detect_untrusted_source(f"{entry_pt} {trust_bnd}")
        if detected_src:
            detected_mech = best_mech or _detect_mechanism(f"{entry_pt} {trust_bnd} {best_sink}") or trust_bnd[:100]
            return True, detected_src, detected_mech, best_sink

    return False, "", best_mech, best_sink


def _evaluate_runtime_poc(
    cand: Mapping[str, Any],
    verification_meta: Optional[Mapping[str, Any]],
    poc_transcript: str,
    full_narrative_blob: str,
) -> Tuple[bool, str]:
    """
    Enforces §3.2 rule 4 (`blocked_missing_runtime_poc`).
    Returns `(has_reproduced_runtime_poc, failure_reason)`.
    """
    meta = verification_meta if isinstance(verification_meta, Mapping) else {}
    nested_meta = cand.get("verification_meta")
    if isinstance(nested_meta, Mapping):
        merged_meta: Dict[str, Any] = dict(nested_meta)
        merged_meta.update(meta)
    else:
        merged_meta = dict(meta)

    verif_res = cand.get("verif_res") if isinstance(cand.get("verif_res"), Mapping) else {}
    ev_res = cand.get("evidence_verifier_result") if isinstance(cand.get("evidence_verifier_result"), Mapping) else {}

    # 1. Explicit negative disclaimers
    if _has_missing_poc_disclaimer(full_narrative_blob) or _has_missing_poc_disclaimer(poc_transcript):
        return False, "Report/transcript contains a missing runtime PoC disclaimer."

    # 2. Genuine runtime attestation flags
    rt_attested = any(
        _coerce_strict_bool(_pick(src, *keys)) is True
        for src in (cand, merged_meta)
        for keys in (
            ("poc_verified_runtime",),
            ("has_independent_runtime_oracle",),
            ("runtime_poc_passed",),
            ("runtime_boundary_test_passed",),
        )
    )
    if not rt_attested:
        return False, "Missing genuine runtime PoC attestation (poc_verified_runtime / independent runtime oracle)."

    # 3. Non-static verification backend
    backend_raw = (
        _pick(merged_meta, "backend", "verification_backend", "verification_method")
        or _pick(cand, "verification_backend", "verification_method", "verification_mode", "verification_basis")
        or _pick(verif_res, "backend")
        or _pick(ev_res, "backend")
        or ""
    )
    backend = str(backend_raw).strip().lower()
    if backend in _STATIC_ONLY_BACKENDS:
        return False, f"Verification backend {backend!r} is static-only or unspecified; reproduced runtime execution required."

    # 4. PoE level >= 3 AND epistemic_status == "PROVEN_RUNTIME"
    poe_raw = _pick(cand, "poe_level", "claimed_poe_level", "claimedPoeLevel")
    if poe_raw is None:
        poe_raw = _pick(merged_meta, "poe_level", "claimed_poe_level")
    poe_level = _safe_int(poe_raw, default=0)

    ep_raw = _pick(cand, "epistemic_status") or _pick(merged_meta, "epistemic_status") or ""
    ep_status = str(ep_raw).strip().upper()
    if poe_level < 3 or ep_status != "PROVEN_RUNTIME":
        return (
            False,
            f"Runtime PoC requires poe_level >= 3 and epistemic_status == 'PROVEN_RUNTIME' (got poe_level={poe_level}, epistemic_status={ep_status!r}).",
        )

    # 5. Non-empty reproduced runtime transcript / PoC output
    transcript_candidates = [
        poc_transcript,
        cand.get("poc_transcript"),
        cand.get("runtime_transcript"),
        cand.get("verification_transcript"),
        cand.get("poc_output"),
        cand.get("reproduction_output"),
        merged_meta.get("poc_transcript"),
        merged_meta.get("runtime_transcript"),
        merged_meta.get("transcript"),
        merged_meta.get("stdout"),
    ]
    transcript = ""
    for item in transcript_candidates:
        if isinstance(item, str) and item.strip():
            transcript = item.strip()
            break

    if not transcript:
        # Fallback: accept explicit verified runtime transcript block inside body/evidence
        body_text = str(
            _pick(cand, "vulnerability_information", "evidence", "description") or ""
        )
        low_body = body_text.lower()
        has_heading = bool(
            re.search(
                r"(?:verification\s+transcript|runtime\s+(?:reproducer|output|trace|poc\s+output)|observed\s+response)",
                low_body,
            )
        )
        has_trace = bool(
            re.search(r"HTTP/\d(?:\.\d)?\s+[1-5]\d{2}\b", body_text)
            or re.search(r"\b\d+\s+passed\b.*\bin\s+\d+(?:\.\d+)?s\b", low_body)
            or re.search(r"\b(?:exit[_ ]code\s*[:=]\s*0|uid=\d+|stdout\s*:)", low_body)
        )
        if has_heading and has_trace:
            transcript = body_text

    if not transcript:
        return False, "Missing non-empty reproduced runtime PoC transcript."

    static_check_texts = [
        transcript,
        cand.get("verification_command"),
        cand.get("command"),
        merged_meta.get("verification_command"),
        merged_meta.get("command"),
        verif_res.get("verification_command"),
        verif_res.get("command"),
    ]
    static_blob = "\n".join(str(x) for x in static_check_texts if isinstance(x, str) and x.strip())
    low_static_blob = static_blob.lower()
    if (
        _has_missing_poc_disclaimer(static_blob)
        or _STATIC_AST_CMD_RX.search(static_blob)
        or any(
            tok in low_static_blob
            for tok in (
                "static_local_check",
                "python3 -m ast",
                "node --check",
                "cargo check",
                "python_ast_parse_ok",
                "ast_parse_ok",
                "syntax_check_only",
                "tsc --noemit",
                "go vet",
            )
        )
    ):
        return False, "Runtime PoC transcript contains static-only or missing-PoC disclaimer."

    # 6. Target-platform Runtime Fidelity check (blocks substitute Node/undici shims on workerd/Browser/Edge targets)
    from engine.runtime_fidelity_gate import RuntimeFidelityGate

    rf_verdict = RuntimeFidelityGate.evaluate_runtime_fidelity(
        cand,
        verification_meta=merged_meta,
        poc_transcript=transcript,
    )
    if not rf_verdict.runtime_environment_faithful:
        return False, f"unfaithful_substitute_runtime:{rf_verdict.rationale}"

    return True, ""


# ---------------------------------------------------------------------------
# Public Entrypoint
# ---------------------------------------------------------------------------


def evaluate_taint_and_runtime_poc_gate(
    candidate: Mapping[str, Any],
    *,
    repo_path: Optional[Union[str, Path]] = None,
    file_path: str = "",
    line_number: int = 0,
    verification_meta: Optional[Mapping[str, Any]] = None,
    poc_transcript: str = "",
    allow_without_repo_source_ast: bool = False,
) -> Dict[str, Any]:
    """
    Authoritative R3 gate validating end-to-end untrusted-input taint
    reachability and reproduced runtime PoC before local draft creation,
    HackerOne API intent staging, portal draft sync, or Lean 4 verification.
    """
    cand = _normalize_candidate(candidate)
    if cand is None:
        return {
            "passed": False,
            "rejection_code": "blocked_missing_untrusted_taint",
            "reason": "Candidate must be a non-null mapping or dataclass (fail-closed).",
            "has_untrusted_taint_reachability": False,
            "uses_hardcoded_constant_only": False,
            "is_raw_escalation_narrative": False,
            "has_reproduced_runtime_poc": False,
            "runtime_environment_faithful": False,
            "required_target_runtime": "generic_native",
            "executed_runtime": "none",
            "taint_source": "",
            "vulnerable_mechanism": "",
            "sink_expression": "",
        }

    # Resolve file_path, line_number, repo_path from args or candidate
    eff_repo_path = repo_path if repo_path is not None else _pick(cand, "repo_path", "repo_root")
    raw_file = str(file_path or _pick(cand, "file_path", "file", "asset", "source_file", "path") or "")
    eff_line = line_number if line_number and line_number > 0 else _safe_int(
        _pick(cand, "line_number", "line", "start_line"), default=0
    )
    eff_file, eff_line = _split_file_and_line(raw_file, eff_line)

    title = str(_pick(cand, "title", "name") or "")
    summary = str(_pick(cand, "summary", "description") or "")
    vuln_info = str(_pick(cand, "vulnerability_information", "body") or "")
    evidence = str(_pick(cand, "evidence", "impact") or "")
    narrative_blob = "\n".join(p for p in (title, summary, vuln_info, evidence) if p).strip()
    evidence_blob = "\n".join(p for p in (vuln_info, evidence, summary) if p).strip()

    # Structured taint metadata extraction
    struct_ok, struct_src, struct_mech, struct_sink = _evaluate_structured_taint(cand)

    # Bounded AST/structural inspection when repo_path exists
    repo_root, resolved_file, _rel_file = _resolve_repo_file(eff_repo_path, eff_file)
    sink_hint = struct_sink or str(_pick(cand, "sink_expression", "sink", "code_snippet", "snippet") or "") or title
    ast_info = _inspect_repo_source_ast(repo_root, resolved_file, eff_line, sink_hint)

    # Evaluate runtime PoC & target-platform runtime fidelity upfront so all return booleans are accurate
    from engine.runtime_fidelity_gate import RuntimeFidelityGate

    rf_verdict = RuntimeFidelityGate.evaluate_runtime_fidelity(
        cand,
        repo_path=eff_repo_path,
        verification_meta=verification_meta,
        poc_transcript=str(poc_transcript or ""),
    )
    runtime_environment_faithful = bool(rf_verdict.runtime_environment_faithful)
    has_reproduced_runtime_poc, poc_fail_reason = _evaluate_runtime_poc(
        cand,
        verification_meta,
        str(poc_transcript or ""),
        narrative_blob,
    )
    if not runtime_environment_faithful:
        has_reproduced_runtime_poc = False
        if not poc_fail_reason:
            poc_fail_reason = rf_verdict.rationale

    # Determine uses_hardcoded_constant_only
    explicit_hc_const = _coerce_strict_bool(
        _pick(cand, "uses_hardcoded_constant_only", "usesHardcodedConstantOnly", "hardcoded_constant_only")
    )
    ast_hc_const = bool(ast_info.get("inspected") and ast_info.get("hardcoded_constant_only"))
    ast_external_src = str(ast_info.get("ast_untrusted_source") or "")
    text_hc_disclaimer = _has_constant_only_disclaimer(narrative_blob) and not ast_external_src

    uses_hardcoded_constant_only = bool(
        explicit_hc_const is True or ast_hc_const or text_hc_disclaimer
    )

    # Determine is_raw_escalation_narrative
    explicit_raw_narr = _coerce_strict_bool(
        _pick(cand, "is_raw_escalation_narrative", "isRawEscalationNarrative")
    )
    raw_marker_hit = _is_raw_escalation_text(narrative_blob)

    text_src = _detect_untrusted_source(narrative_blob)
    text_mech = _detect_mechanism(narrative_blob)
    text_sink = _detect_sink_text(narrative_blob)

    effective_src = ast_external_src or struct_src or text_src
    effective_mech = struct_mech or text_mech or (str(cand.get("cwe") or cand.get("cwe_id") or "").strip() if _detect_mechanism(str(cand.get("cwe") or cand.get("cwe_id") or "")) else "")
    effective_sink = str(ast_info.get("sink_expression") or "") or struct_sink or text_sink

    # Narrative-only prose without concrete mechanism+sink (when non-empty text exists)
    lacks_concrete_mech_or_sink = bool(narrative_blob) and not (effective_mech and effective_sink) and not (
        struct_ok and (effective_mech or effective_sink)
    )
    # Only classify empty/missing-field dicts as missing_untrusted_taint rather than raw_escalation_narrative
    is_raw_escalation_narrative = bool(
        explicit_raw_narr is True
        or raw_marker_hit
        or (lacks_concrete_mech_or_sink and not uses_hardcoded_constant_only and not effective_src)
    )

    # Determine has_untrusted_taint_reachability
    explicit_taint_false = (
        _coerce_strict_bool(_pick(cand, "has_untrusted_taint_reachability", "hasUntrustedTaintReachability")) is False
    )
    has_untrusted_taint_reachability = False

    if not uses_hardcoded_constant_only and not is_raw_escalation_narrative and not explicit_taint_false:
        if repo_root is not None:
            # Mode 1: repo_path exists on disk -> mandatory AST/call-site corroboration
            if ast_info.get("inspected"):
                ast_non_const = bool(ast_info.get("accepts_non_constant"))
                if ast_external_src:
                    has_untrusted_taint_reachability = True
                elif ast_non_const and (struct_ok or (text_src and text_mech and text_sink)):
                    has_untrusted_taint_reachability = True
                elif ast_non_const and allow_without_repo_source_ast and (effective_mech or effective_sink):
                    has_untrusted_taint_reachability = True
            elif ast_info.get("unsupported_language") and ast_info.get("file_exists"):
                if struct_ok or (text_src and text_mech and text_sink):
                    has_untrusted_taint_reachability = True
                elif allow_without_repo_source_ast and (effective_mech or effective_sink):
                    has_untrusted_taint_reachability = True
            else:
                # repo_path exists, but file_path could not be resolved/parsed in repo -> fail closed
                # unless allow_without_repo_source_ast=True and structured taint exists
                if allow_without_repo_source_ast and struct_ok and not resolved_file:
                    has_untrusted_taint_reachability = True
        else:
            # Mode 2: repo_path is None (API/MCP/portal staging without local checkout)
            if struct_ok:
                has_untrusted_taint_reachability = True
            else:
                ev_src = _detect_untrusted_source(evidence_blob) or _detect_untrusted_source(narrative_blob)
                ev_mech = _detect_mechanism(evidence_blob) or _detect_mechanism(narrative_blob)
                ev_sink = _detect_sink_text(evidence_blob) or _detect_sink_text(narrative_blob) or struct_sink
                if ev_src and ev_mech and ev_sink:
                    has_untrusted_taint_reachability = True
                elif allow_without_repo_source_ast and (ev_mech and (ev_sink or ev_src)):
                    has_untrusted_taint_reachability = True

    if not has_untrusted_taint_reachability:
        # Preserve diagnostic fields but ensure passed=False
        pass

    # Deterministic rejection precedence (§3.2)
    rejection_code = ""
    reason = ""
    passed = False

    if uses_hardcoded_constant_only:
        rejection_code = "blocked_hardcoded_constant_sink"
        reason = (
            "Flagged sink receives only hardcoded constant arguments or carries an explicit "
            "constant-only / missing-path disclaimer without untrusted external input."
        )
        has_untrusted_taint_reachability = False
    elif is_raw_escalation_narrative:
        rejection_code = "blocked_raw_escalation_narrative"
        reason = (
            "Candidate matches a raw scanner/escalation narrative marker or lacks a concrete "
            "untrusted input, vulnerable mechanism, and sink."
        )
        has_untrusted_taint_reachability = False
    elif not has_untrusted_taint_reachability:
        rejection_code = "blocked_missing_untrusted_taint"
        if repo_root is not None and not ast_info.get("inspected"):
            reason = (
                "Target repo_path is mounted but file_path/line_number could not be corroborated "
                "via bounded AST/call-site inspection as accepting non-constant untrusted input."
            )
        else:
            reason = (
                "Missing end-to-end reachability from a recognized untrusted external input source "
                "through a concrete vulnerable mechanism to the sink."
            )
    elif not runtime_environment_faithful:
        rejection_code = "blocked_unfaithful_substitute_runtime"
        reason = rf_verdict.rationale or poc_fail_reason or "Runtime PoC executed in an unfaithful substitute runtime."
    elif not has_reproduced_runtime_poc:
        rejection_code = "blocked_missing_runtime_poc"
        reason = poc_fail_reason or "Missing reproduced runtime proof of concept."
    else:
        passed = True
        rejection_code = ""
        reason = "Passed R3 untrusted-input taint reachability and reproduced runtime PoC gate."

    return {
        "passed": passed,
        "rejection_code": rejection_code,
        "reason": reason,
        "has_untrusted_taint_reachability": has_untrusted_taint_reachability,
        "uses_hardcoded_constant_only": uses_hardcoded_constant_only,
        "is_raw_escalation_narrative": is_raw_escalation_narrative,
        "has_reproduced_runtime_poc": has_reproduced_runtime_poc,
        "runtime_environment_faithful": runtime_environment_faithful,
        "required_target_runtime": rf_verdict.required_runtime,
        "executed_runtime": rf_verdict.executed_runtime,
        "taint_source": effective_src if has_untrusted_taint_reachability else "",
        "vulnerable_mechanism": effective_mech,
        "sink_expression": effective_sink,
    }


def is_r3_compliant_draft(
    candidate: Mapping[str, Any],
    *,
    repo_path: Optional[Union[str, Path]] = None,
    file_path: str = "",
    line_number: int = 0,
    verification_meta: Optional[Mapping[str, Any]] = None,
    poc_transcript: str = "",
    allow_without_repo_source_ast: bool = False,
) -> bool:
    """Convenience boolean wrapper around `evaluate_taint_and_runtime_poc_gate`."""
    return bool(
        evaluate_taint_and_runtime_poc_gate(
            candidate,
            repo_path=repo_path,
            file_path=file_path,
            line_number=line_number,
            verification_meta=verification_meta,
            poc_transcript=poc_transcript,
            allow_without_repo_source_ast=allow_without_repo_source_ast,
        )["passed"]
    )
