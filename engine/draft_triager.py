"""
Autonomous Source-Grounded Draft Triage Engine (`engine/draft_triager.py`)
==========================================================================

Automatically triages RFCHunt local HackerOne drafts against actual target source
code BEFORE they pollute `reports/hackerone/` or reach HackerOne submission gates.

Core Invariants:
  1. Source-Grounded Deterministic Refutation: inspects the actual file and surrounding
     code window on disk (zero network calls, zero `shell=True`, fast < 50 ms/draft).
  2. Never Promotes Unproven Claims: deterministic triage can REFUTE false positives
     (`REFUTED_FP` / `HARDENING_ONLY`) or KEEP genuine candidates (`PASSED_NEEDS_LIVE_POC`
     / `PASSED_COMPLETED`), but NEVER promotes `UNRESOLVED` static findings to
     `PROVEN_RUNTIME` or bypasses the 14-check Zero-Violation Submission Gate.
  3. Zero-Skip Lossless Accounting: confirmed false positives are NEVER silently deleted;
     their tickets transition to `informative_prevented` / `hardening_pr_only` in SQLite
     and their Markdown files are stamped with the refutation proof and archived into
     `reports/hackerone/triaged_out/`.
"""

from __future__ import annotations

import ast
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
import re
import shutil
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

from engine.epistemic_state import EpistemicStatus


TRIAGE_VERDICT_PASSED_COMPLETED = "PASSED_COMPLETED"
TRIAGE_VERDICT_PASSED_NEEDS_LIVE_POC = "PASSED_NEEDS_LIVE_POC"
TRIAGE_VERDICT_REFUTED_FP = "REFUTED_FP"
TRIAGE_VERDICT_HARDENING_ONLY = "HARDENING_ONLY"

# Path segments / file patterns that belong to non-production tooling, fuzzing, benchmarks, or i18n
_LOCALE_SEGMENTS = frozenset({"locales", "locale", "i18n", "l10n", "translations"})
_LOCALE_FILE_RX = re.compile(r"^(?:messages|strings|translations)\.(?:js|ts|json|po|pot)$", re.IGNORECASE)
_NON_PROD_TOOLING_SEGMENTS = frozenset(
    {
        "fuzz",
        "fuzzing",
        "bench",
        "benches",
        "benchmarks",
        "benchmark",
        "examples",
        "example",
        "sample",
        "samples",
        "demo",
        "demos",
        "quickstart",
        "quickstarts",
        "docs",
        "doc",
        "fixtures",
        "fixture",
        "__fixtures__",
        "testdata",
        "test",
        "tests",
        "__tests__",
        "__mocks__",
        "mock",
        "mocks",
        "unit_tests",
        "integration_tests",
        "e2e",
        "spec",
        "specs",
        "generate",
        "codegen",
        "interop",
    }
)
_NON_PROD_TOOLING_SUBSTR_SEG_RX = re.compile(
    r"(?:^|[-_])(fuzz|fuzzing|bench|benching|benchmarks?|quickstart|quickstarts)(?:$|[-_])",
    re.IGNORECASE,
)
_NON_PROD_FILE_RX = re.compile(
    r"(^generate[-_].*[-_]tests?\.[A-Za-z0-9]+$|[-_](?:bench|benching|fuzz|fuzzer|test)\.[A-Za-z0-9]+$"
    r"|^test_[^/]+\.py$|\.(?:spec|test)\.[A-Za-z0-9]+$|^turmoil\.rs$)",
    re.IGNORECASE,
)
_LOCKFILE_ONLY_NAMES = frozenset(
    {
        "gemfile",
        "gemfile.lock",
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "npm-shrinkwrap.json",
        "cargo.lock",
        "poetry.lock",
        "pipfile.lock",
        "composer.lock",
        "go.sum",
        "uv.lock",
    }
)
_CRYPTO_TLS_FFI_PATH_OR_CTX_RX = re.compile(
    r"(?:s2n[-_]?tls|s2n[-_]?quic|\bs2n_[a-z0-9_]+|boringssl|openssl|aws[-_]?lc|libssl|libcrypto|"
    r"(?:^|/)(?:tls|ssl|crypto|cipher|ffi|bindings?)(?:/|[-_])|tls[-_]?ffi|crypto[-_]?ffi)",
    re.IGNORECASE,
)
_CRYPTO_TLS_FFI_STATIC_RULE_RX = re.compile(
    r"(?:NON[-_]?CT|CWE-208|CWE-119|CWE-120|CWE-125|CWE-190|CWE-248|CWE-400|CWE-770|CWE-787|CWE-1284|"
    r"UNBOUNDED[-_]?NUMERIC|BOUNDS|ALLOC|RUDRA|UNSAFE[-_]?RUST|CONSTANT[-_]?TIME|TIMING|FFI|PANIC)",
    re.IGNORECASE,
)
_NETWORK_BOUNDARY_INGRESS_RX = re.compile(
    r"(?:\b(?:http|https|fastapi|flask|django|express|axum|actix|gin|echo|router|endpoint|controller|"
    r"handle_request|serve_http|untrusted_header|req\.body|req\.query|request\.headers)\b)",
    re.IGNORECASE,
)
_TRADEOFF_DISCLAIMER_RX = re.compile(
    r"(?:\b(?:by\s+design|intentional(?:ly)?|documented\s+(?:trade[- ]?off|limitation|behavior|exception)|"
    r"known\s+limitation|non[- ]?goal|not\s+(?:a\s+)?security\s+boundary|threat\s+model\s+(?:excludes|note|assumption)|"
    r"explicitly\s+documented|accepted\s+risk)\b)",
    re.IGNORECASE,
)
_DEV_CLI_PATH_RX = re.compile(r"(?:^|/)(?:cmds|cli)/dev/", re.IGNORECASE)

# Documented public/shared/dev/test CA key indicators
_PUBLIC_DEV_CA_NAME_RX = re.compile(
    r"(?:chia_ca|public_ca|dev_ca|test_ca|dummy_ca|sample_ca|example_ca|snakeoil|localhost).*\.(?:key|pem)$",
    re.IGNORECASE,
)

# GitHub Actions analysis regexes
_GHA_WORKFLOW_PATH_RX = re.compile(r"(?:^|/)\.github/workflows/[^/]+\.ya?ml$", re.IGNORECASE)
_GHA_UNTRUSTED_TRIGGERS = frozenset(
    {
        "pull_request_target",
        "issue_comment",
        "issues",
        "discussion",
        "discussion_comment",
        "workflow_run",
        "fork",
    }
)
_GHA_UNTRUSTED_EXPR_RX = re.compile(
    r"\$\{\{[^}]*(?:github\.event\.(?:issue|pull_request|comment|review|discussion|commits|head_commit|pages)"
    r"|github\.head_ref)[^}]*\}\}",
    re.IGNORECASE,
)
_GHA_ANY_EXPR_RX = re.compile(r"\$\{\{\s*([^}]+?)\s*\}\}")

# Rust panic/unwrap false-positive patterns
_RUST_CONST_NONZERO_UNWRAP_RX = re.compile(
    r"\bNonZero(?:Usize|U8|U16|U32|U64|U128|Isize|I8|I16|I32|I64)::new\s*\(\s*[1-9][0-9_]*\s*\)\s*\.(?:unwrap|expect)\s*\(",
)
_RUST_CONST_REGEX_UNWRAP_RX = re.compile(
    r'\bRegex::new\s*\(\s*r?#?"[^"]+"#?\s*\)\s*\.(?:unwrap|expect)\s*\('
)
_RUST_MUTEX_POISON_UNWRAP_RX = re.compile(
    r"\.(?:lock|read|write)\s*\(\s*\)\s*\.(?:unwrap|expect)\s*\("
)

# Concrete execution / shell / LLM-prompt sinks (used to refute CWE-77/78/AISCAN-001 hallucinations)
_REAL_CMD_OR_PROMPT_SINK_RX = re.compile(
    r"(?:\bsubprocess\.(?:run|Popen|call|check_output|check_call|getoutput)\b"
    r"|\bos\.(?:system|popen|exec[lv]p?e?|spawn[lv]p?e?)\b"
    r"|\bchild_process\b|\bexecSync\b|\bexecFile\b|\bspawnSync\b|\bCommand::new\b"
    r"|\bshell\s*[:=]\s*(?:True|true)\b"
    r"|\beval\s*\(|\bexec\s*\(|\bnew\s+Function\s*\("
    r"|\b(?:openai|anthropic|ollama|langchain|litellm|llama_cpp|chat\.completions|generate_content)\b"
    r"|\bsystem_prompt\b|\bprompt_template\b|\bprompt\s*[+=])",
    re.IGNORECASE,
)

# Security / auth boundary keywords (to distinguish local config ENOENT helpers from auth gates)
_AUTH_SECURITY_BOUNDARY_RX = re.compile(
    r"\b(?:auth|authorize|authenticate|permission|isAllowed|verifySignature|signature|jwt|bearer|token|rbac|acl|csrf|origin|policy|allowlist|whitelist|admin|privilege)\b",
    re.IGNORECASE,
)
_ENOENT_DEFAULT_CATCH_RX = re.compile(
    r"(?:error\.code\s*===?\s*['\"]ENOENT['\"]|FileNotFoundError|ErrorKind::NotFound)",
    re.IGNORECASE,
)


# Crypto-hex & test-vector PHI false-positive patterns (e.g. 96-byte BLS signatures / hashes triggering Luhn PAN checks)
_PHI_CRYPTO_HEX_LITERAL_RX = re.compile(
    r'(?:\bfrom_hex\s*\(\s*"[0-9a-fA-F]{32,}"|\bhex!\s*\(\s*"[0-9a-fA-F]{32,}"|["\'][0-9a-fA-F]{64,}["\']|0x[0-9a-fA-F]{32,})',
)
_PHI_BLOCKCHAIN_FIXTURE_PATH_RX = re.compile(
    r"(?:^|/)(?:generator[-_]tests?|pool-\d|block-[0-9a-f]{6,})|\.clsp$",
    re.IGNORECASE,
)
_PHI_CRYPTO_RUST_BASENAME_RX = re.compile(
    r"(?:^|/)(?:signature|pubkey|public_key|secret_key|bls|hash|tree_hash|merkle|spend|coin|program|allocator|serde)[^/]*\.rs$",
    re.IGNORECASE,
)
_RUST_TEST_ATTR_RX = re.compile(
    r"^\s*#\[\s*(?:cfg\s*\(\s*test\s*\)|(?:tokio::)?test|rstest)\b",
)

# IBM / FastAPI / SQLAlchemy / SDK deterministic FP refutation patterns
_JWT_MINT_CALL_RX = re.compile(
    r"\b(?:create_access_token|authenticate_or_create_user|create_jwt_token|mint_[A-Za-z0-9_]*)\s*\(",
)
_JWT_SELF_MINTED_DOC_RX = re.compile(
    r"(?:only\s+for\s+tokens?\s+(?:this\s+gateway\s+)?just\s+minted|just\s+minted|self[-_ ]minted|we\s+just\s+created)",
    re.IGNORECASE,
)
_JWT_REQUEST_HEADERS_RX = re.compile(r"\brequest\.headers\b", re.IGNORECASE)
_JWT_REQUEST_COOKIE_TOKEN_RX = re.compile(
    r"(?:\b(?:token|jwt|auth|bearer|access_token|cookie_token|raw_token)\w*\s*=[^\n]*\brequest\.cookies\b"
    r"|\brequest\.cookies(?:\.get)?\s*\([^)]*(?:jwt|token|access|auth))",
    re.IGNORECASE,
)
_JWT_JKU_X5U_ALG_NONE_RX = re.compile(
    r"(?:\bjku\b|\bx5u\b|['\"]none['\"]|alg\s*[:=]\s*['\"]?none)",
    re.IGNORECASE,
)
_JWT_INFORMATIONAL_DOC_RX = re.compile(
    r"(?:don't\s+have\s+IdP\s+keys|do\s+not\s+have\s+IdP\s+keys|non-authoritative|informational\s+only"
    r"|not\s+a\s+security\s+boundary|not\s+for\s+authorization\s+decisions|TokenValidationResult)",
    re.IGNORECASE,
)
_NON_PATH_FS_SINK_RX = re.compile(
    r"(?:\b(?:open|os\.open|os\.path\.join|os\.remove|os\.unlink|os\.makedirs|os\.listdir|os\.stat|os\.walk"
    r"|Path|read_file|write_file|send_file|FileResponse|StaticFiles)\s*\("
    r"|\b(?:shutil|glob|tarfile|zipfile|subprocess)\.)",
)
_RAW_SQL_OR_TEXT_RX = re.compile(
    r"(?:\b(?:sa\.|sqlalchemy\.)?text\s*\(|\bexec_driver_sql\s*\(|\.raw\s*\("
    r"|\bexecute\s*\(\s*f?['\"][^'\"]*(?:SELECT|INSERT|UPDATE|DELETE)\b"
    r"|f['\"]\s*(?:SELECT|INSERT|UPDATE|DELETE|WITH|DROP|ALTER)\b"
    r"|['\"]\s*(?:SELECT|INSERT|UPDATE|DELETE)\b[^'\"]*['\"]\s*(?:%|\+|\.format\s*\())",
    re.IGNORECASE,
)
_JWT_TWO_PASS_VERIFY_DELEGATE_RX = re.compile(
    r"\b(?:verify_oauth_access_token|verify_external_idp_token|_try_oauth_access_token"
    r"|verify_jwt_token_cached|verify_jwt_token"
    r"|verify_credentials_cached|_verify_session_token|verify_id_token)\s*\(",
)
_JWT_MUTATING_SINK_RX = re.compile(
    r"(?:\b(?:revoke_token|set_auth_cookie|db\.add|db\.commit|db\.delete|grant_permission|promote_user)\s*\("
    r"|global_context\.state\s*\[)",
)
_JWT_CLI_INSPECT_DOC_RX = re.compile(
    r"(?:inspect-only|inspection\s+tool|--decode|non-verifying\)\s*-\s*used\s+by\s+the\s+CLI)",
    re.IGNORECASE,
)
_CONTENT_LEN_VAR_RX = re.compile(
    r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*int\s*\(\s*([^)]*content[-_]?length[^)]*)\s*\)",
    re.IGNORECASE,
)
_LLM_OR_TEMPLATE_SINK_RX = re.compile(
    r"(?:\b(?:openai|anthropic|ollama|langchain|litellm|jinja2|Template|render_template|render_template_string)\b"
    r"|\b(?:eval|exec|subprocess|os\.system)\s*\(|\bsystem_prompt\b|\bprompt_template\b)",
    re.IGNORECASE,
)
_GO_LOG_ERROR_LINE_RX = re.compile(
    r"^\s*(?:logger|log|klog|zap|slog)\.(?:Error|Errorf|Warn|Warnf|Warning|Warningf|Info|Infof|Debug|Debugf|Print|Printf)\s*\(",
)
_PROTOCOL_OPCODE_APIKEY_RX = re.compile(
    r"\b(?:k|req|hdr|header|frame|msg)?\.?ApiKey\s*==\s*apiKey[A-Z][A-Za-z0-9_]*\b",
)
_K8S_INFRA_MANIFEST_RX = re.compile(
    r"(?:kind\s*:\s*(?:DaemonSet|ClusterRole|ClusterRoleBinding|CustomResourceDefinition|NetworkAttachmentDefinition)|"
    r"aws-k8s-cni|aws-k8s-multus|aws-node|vpc-cni|kube-proxy|amazon-ecs-agent|csi-node|calico-node|cilium)",
    re.IGNORECASE,
)
_AI_AGENT_RUNTIME_CONTEXT_RX = re.compile(
    r"\b(?:openai|anthropic|ollama|langchain|llamaindex|litellm|mcp_server|fastmcp|modelcontextprotocol|"
    r"system_prompt|tool_use|agent_sandbox|llm_client|chat\.completions)\b",
    re.IGNORECASE,
)
_NET_MAC_ADDR_CONTEXT_RX = re.compile(
    r"\b(?:eni|eniwatcher|hardwareaddr|macaddr|mac_address|macaddress|netlink|eth\d+|networkinterface|subnet|vpc|ipv4)\b",
    re.IGNORECASE,
)
_CRYPTO_HMAC_CONTEXT_RX = re.compile(
    r"\b(?:hmac|sha256|sha512|sha1|blake2|poly1305|aes|gcm|signature|digest|secret_?key|api_?secret|verify_?mac|constant_?time)\b",
    re.IGNORECASE,
)
_ASYNC_IO_LOOP_CONTEXT_RX = re.compile(
    r"(?:\btokio::select!|\bpoll_read\b|\bpoll_accept\b|\bpoll_recv\b|\bctx\.Done\(\)|\brecv\(\)\.await\b|\bselect!\s*\{|\bAsyncRead\b)",
    re.IGNORECASE,
)


def _extract_enclosing_python_function(
    lines: List[str],
    line_number: int,
    *,
    tree: Optional[ast.AST] = None,
) -> Optional[Dict[str, Any]]:
    """Returns AST-derived metadata for the innermost Python function enclosing `line_number` (1-indexed)."""
    if not lines:
        return None
    if tree is None:
        try:
            tree = ast.parse("\n".join(lines))
        except SyntaxError:
            return None
    matches: List[Union[ast.FunctionDef, ast.AsyncFunctionDef]] = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            end_ln = getattr(node, "end_lineno", None) or node.lineno
            if node.lineno <= line_number <= end_ln:
                matches.append(node)
    if not matches:
        return None
    inner = max(matches, key=lambda n: n.lineno)
    end_ln = getattr(inner, "end_lineno", None) or inner.lineno
    args = [a.arg for a in inner.args.posonlyargs + inner.args.args + inner.args.kwonlyargs]
    return {
        "name": inner.name,
        "start_line": inner.lineno,
        "end_line": end_ln,
        "docstring": ast.get_docstring(inner) or "",
        "args": args,
        "func_text": "\n".join(lines[inner.lineno - 1 : end_ln]),
        "upstream_text": "\n".join(lines[inner.lineno - 1 : max(inner.lineno - 1, line_number - 1)]),
        "node": inner,
    }


def _find_jwt_decode_token_arg(lines: List[str], line_number: int) -> Tuple[bool, str, bool]:
    """
    Inspects lines near `line_number` for a `jwt.decode(...)` call.
    Returns `(found_jwt_decode, token_arg_name, has_verify_signature_false)`.
    """
    idx = max(0, min(len(lines) - 1, int(line_number or 1) - 1))
    win_start = max(0, idx - 4)
    # Never scan backwards across a function definition boundary into a preceding function
    for back in range(idx, win_start - 1, -1):
        if re.match(r"^\s*(?:async\s+)?def\s+", lines[back]):
            win_start = back
            break
    win_end = min(len(lines), idx + 5)
    win_txt = "\n".join(lines[win_start:win_end])
    matches = list(re.finditer(r"\bjwt\.decode\s*\(\s*([A-Za-z_][A-Za-z0-9_.]*)", win_txt))
    if not matches:
        return False, "", False
    best_m = min(
        matches,
        key=lambda cand: abs((win_start + 1 + win_txt[: cand.start()].count("\n")) - line_number),
    )
    call_start_line = win_start + 1 + win_txt[: best_m.start()].count("\n")
    if abs(call_start_line - line_number) > 4:
        return False, "", False
    call_tail = win_txt[best_m.start() :]
    has_unverified = bool(re.search(r"verify_signature['\"]?\s*:\s*False", call_tail))
    return True, best_m.group(1).strip(), has_unverified


def _is_token_minted_upstream(upstream_text: str, token_var: str) -> bool:
    """Returns True if `token_var` is assigned in `upstream_text` from a token-minting call."""
    if not token_var or "." in token_var:
        return False
    # Direct or tuple-unpacked assignment: `access_token = ...` or `access_token, expires_in = await create_access_token(...)`
    assign_rx = re.compile(
        rf"(?m)^\s*(?:[A-Za-z_][A-Za-z0-9_]*\s*,\s*)*\b{re.escape(token_var)}\b(?:\s*,\s*[A-Za-z_][A-Za-z0-9_]*)*\s*=\s*(.+)$"
    )
    minted = False
    for m in assign_rx.finditer(upstream_text):
        rhs = m.group(1)
        if _JWT_MINT_CALL_RX.search(rhs):
            minted = True
        elif re.search(r"\brequest\.(?:headers|cookies)\b", rhs):
            minted = False
    return minted


def _analyze_jwt_unverified_decode(
    lines: List[str],
    line_number: int,
    norm_path: str,
) -> Tuple[bool, str, str]:
    """
    Deterministic source-grounded analyzer for unverified `jwt.decode(...)` findings:
      1. `self_minted_jwt_decode`: token minted immediately upstream in the same function, OR
         inside a self-minted-only helper whose callers in the file all pass freshly minted tokens.
         NEVER refutes if the enclosing function extracts tokens from `request.headers` or `request.cookies`
         (protecting `POST /auth/logout` at `mcpgateway/routers/auth.py:312`).
      2. `client_side_token_metadata_decode`: client-side token manager TTL scheduling (`token_managers/`)
         or explicitly informational/no-IdP-key outbound token claim inspection, with no `jku`/`x5u`/`alg:none`.
    """
    found_decode, token_arg, has_unverified = _find_jwt_decode_token_arg(lines, line_number)
    if not found_decode or not has_unverified:
        return False, "", ""

    try:
        tree = ast.parse("\n".join(lines))
    except SyntaxError:
        tree = None

    func_info = _extract_enclosing_python_function(lines, line_number, tree=tree)
    if func_info is None:
        return False, "", ""

    func_name = str(func_info["name"])
    func_text = str(func_info["func_text"])
    upstream_text = str(func_info["upstream_text"])
    docstring = str(func_info["docstring"])

    # CRITICAL NEGATIVE GUARD: Never refute if enclosing function reads token from request.headers or request.cookies
    if _JWT_REQUEST_HEADERS_RX.search(func_text):
        return False, "", ""
    minted_upstream = _is_token_minted_upstream(upstream_text, token_arg)
    if _JWT_REQUEST_COOKIE_TOKEN_RX.search(func_text):
        return False, "", ""
    if "request.cookies" in func_text and not minted_upstream:
        return False, "", ""

    # 1A. Self-minted upstream in enclosing function
    if minted_upstream:
        return (
            True,
            "self_minted_jwt_decode",
            (
                f"`{norm_path}:{line_number}` (`{func_name}`) decodes `{token_arg}` immediately after minting it "
                "server-side and does not extract tokens from `request.headers` or `request.cookies`."
            ),
        )

    # 1B. Self-minted-only helper function whose docstring/comments and all in-file callers only pass freshly minted tokens
    if token_arg in func_info["args"] and _JWT_SELF_MINTED_DOC_RX.search(func_text + "\n" + docstring):
        call_rx = re.compile(rf"\b{re.escape(func_name)}\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\b")
        caller_lines: List[Tuple[int, str]] = []
        for idx, ln in enumerate(lines, 1):
            if idx == func_info["start_line"]:
                continue
            if f"def {func_name}" in ln:
                continue
            cm = call_rx.search(ln)
            if cm:
                caller_lines.append((idx, cm.group(1)))
        if caller_lines:
            all_callers_self_minted = True
            for c_line, c_arg in caller_lines:
                c_func = _extract_enclosing_python_function(lines, c_line, tree=tree)
                if c_func is None:
                    all_callers_self_minted = False
                    break
                c_ftext = str(c_func["func_text"])
                if _JWT_REQUEST_HEADERS_RX.search(c_ftext) or _JWT_REQUEST_COOKIE_TOKEN_RX.search(c_ftext):
                    all_callers_self_minted = False
                    break
                if not _is_token_minted_upstream(str(c_func["upstream_text"]), c_arg):
                    all_callers_self_minted = False
                    break
            if all_callers_self_minted:
                return (
                    True,
                    "self_minted_jwt_decode",
                    (
                        f"`{norm_path}:{line_number}` (`{func_name}`) is a self-minted-only JWT helper and all "
                        f"{len(caller_lines)} caller(s) in `{norm_path}` pass freshly minted tokens without `request.headers`/`request.cookies`."
                    ),
                )

    # 2. Client-side / informational IdP token metadata decode (never when jku/x5u/alg:none or request headers/cookies exist)
    if "request.cookies" in func_text or _JWT_JKU_X5U_ALG_NONE_RX.search(func_text):
        return False, "", ""

    low_norm = norm_path.lower()
    is_client_ttl_mgr = (
        (
            "token_managers/" in low_norm
            or "jwt_token_manager" in low_norm
            or func_name in ("_save_token_info", "_decode_jwt_expiry", "_get_jwt_expiry", "_extract_jwt_expiry")
        )
        and bool(re.search(r"\b(?:exp|iat)\b", func_text))
        and bool(re.search(r"\b(?:expire_time|refresh_time|expiry_time|buffered_expiry|EXPIRY_BUFFER|ttl)\b", func_text, re.IGNORECASE))
        and not bool(_JWT_MUTATING_SINK_RX.search(func_text))
    )
    is_informational_idp = (
        bool(_JWT_INFORMATIONAL_DOC_RX.search(func_text))
        and not bool(re.search(r"\bHTTPException\b|status\.HTTP_40[13]", func_text))
        and not bool(_JWT_MUTATING_SINK_RX.search(func_text))
    )
    if is_client_ttl_mgr or is_informational_idp:
        return (
            True,
            "client_side_token_metadata_decode",
            (
                f"`{norm_path}:{line_number}` (`{func_name}`) performs non-authoritative client-side/informational "
                "token metadata extraction (TTL scheduling or IdP claim inspection without IdP keys) with no `jku`/`x5u`/`alg:none` pattern."
            ),
        )

    # 2B. Local CLI `--decode` inspection utility (not an HTTP/auth handler)
    file_text = "\n".join(lines)
    if (
        _JWT_CLI_INSPECT_DOC_RX.search(func_text + "\n" + docstring)
        and "argparse.ArgumentParser" in file_text
        and not bool(_JWT_MUTATING_SINK_RX.search(func_text))
        and not bool(re.search(r"\b(?:Depends|HTTPException|FastAPI|APIRouter)\b", func_text))
    ):
        return (
            True,
            "cli_inspect_only_jwt_decode",
            (
                f"`{norm_path}:{line_number}` (`{func_name}`) is an explicit local CLI `--decode` inspection "
                "helper (`argparse.ArgumentParser`), not a server authentication/authorization path."
            ),
        )

    # 3. Two-pass OIDC / JWKS issuer-peek decode followed by full signature verification or verified delegation
    #    (e.g., `verify_oauth_access_token`, `verify_external_idp_token`, `_try_oauth_access_token`,
    #    `_maybe_verify_external`, `_route_idp_issued_token`).
    #    Strictly requires:
    #      - unverified decode is assigned to an `unverified`-style variable used only to peek `iss`/pre-filter,
    #      - zero state-mutating / revocation / plugin-state sinks in the enclosing function (`revoke_token`, `global_context.state[...]`),
    #      - downstream lines perform explicit `verify_signature: True` (with JWKS/signing key) OR delegate
    #        `token_arg` to a verified JWT/OAuth validator, and never return the unverified dict directly.
    end_line = int(func_info["end_line"])
    downstream_text = "\n".join(lines[min(len(lines), line_number) : end_line])
    decode_line_window = "\n".join(lines[max(0, line_number - 2) : min(len(lines), line_number + 2)])
    m_unver_var = re.search(r"([A-Za-z_][A-Za-z0-9_]*)\s*=\s*jwt\.decode\s*\(", decode_line_window)
    unver_var = m_unver_var.group(1) if m_unver_var else ""
    peeks_issuer = bool(
        re.search(r"""(?:\.get\s*\(\s*['"]iss['"]|\[\s*['"]iss['"]\s*\])""", downstream_text)
    )
    returns_unverified = bool(
        unver_var and re.search(rf"\breturn\s+{re.escape(unver_var)}\b", downstream_text)
    )
    has_mutating_sink = bool(_JWT_MUTATING_SINK_RX.search(func_text))
    has_downstream_sig_verify = bool(
        re.search(r"verify_signature['\"]?\s*:\s*True", downstream_text)
        and re.search(r"\b(?:jwks|signing_key|public_key|get_signing_key_from_jwt)\b", downstream_text, re.IGNORECASE)
    )
    has_downstream_delegate = bool(
        token_arg
        and _JWT_TWO_PASS_VERIFY_DELEGATE_RX.search(downstream_text)
        and re.search(
            rf"\b(?:verify_oauth_access_token|verify_external_idp_token|_try_oauth_access_token"
            rf"|verify_jwt_token_cached|verify_jwt_token"
            rf"|verify_credentials_cached|_verify_session_token|verify_id_token)\s*\(\s*{re.escape(token_arg)}\b",
            downstream_text,
        )
    )
    if (
        peeks_issuer
        and not returns_unverified
        and not has_mutating_sink
        and (has_downstream_sig_verify or has_downstream_delegate)
    ):
        verify_kind = "JWKS cryptographic `verify_signature=True`" if has_downstream_sig_verify else "verified OAuth/JWT delegation"
        return (
            True,
            "two_pass_oidc_iss_peek_before_jwks_verify",
            (
                f"`{norm_path}:{line_number}` (`{func_name}`) performs a two-pass OIDC `iss` peek before "
                f"{verify_kind} on `{token_arg}` with zero state-mutating sinks using unverified claims."
            ),
        )

    return False, "", ""


def _analyze_content_length_skip_guard(lines: List[str], line_number: int, norm_path: str) -> Tuple[bool, str, str]:
    """
    Refutes `INV-Z3-UNBOUNDED-NUMERIC` / `Z3-UNBOUNDED-NUMERIC-PARAM` false positives where
    `content_length = int(content_length_header)` is ONLY compared against an upper threshold
    (`> self.max_body_size` / `> max_...`) to skip reading/logging oversized bodies, with
    `ValueError` caught and zero allocation/read/slice/query-limit sinks consuming the integer.
    """
    if not lines:
        return False, "", ""
    idx = max(0, min(len(lines) - 1, int(line_number or 1) - 1))
    target_ln = lines[idx]
    m = _CONTENT_LEN_VAR_RX.search(target_ln)
    if not m:
        return False, "", ""
    var_name = m.group(1)

    func_info = _extract_enclosing_python_function(lines, line_number)
    if func_info is None:
        return False, "", ""
    end_line = int(func_info["end_line"])
    downstream_text = "\n".join(lines[min(len(lines), line_number) : min(end_line, line_number + 90)])

    # Negative guard: reject if var_name is ever used in an allocation, read, slice, loop, multiply, or DB limit sink
    alloc_or_sink_rx = re.compile(
        rf"(?:\b(?:read|recv|bytearray|bytes|range|malloc|calloc|realloc|alloc|seek|truncate|limit|offset)\s*\([^)]*\b{re.escape(var_name)}\b"
        rf"|\[\s*[^]]*\b{re.escape(var_name)}\b"
        rf"|(?:b?['\"][^'\"]*['\"]|\[[^\]]+\])\s*\*\s*{re.escape(var_name)}\b"
        rf"|\b{re.escape(var_name)}\s*\*\s*(?:b?['\"][^'\"]*['\"]|\[[^\]]+\]))",
        re.IGNORECASE,
    )
    if alloc_or_sink_rx.search(downstream_text):
        return False, "", ""

    has_upper_skip_guard = bool(
        re.search(
            rf"\bif\s+{re.escape(var_name)}\s*>=?\s*[^\n]*(?:max_|limit|threshold|size)",
            downstream_text,
            re.IGNORECASE,
        )
    )
    has_skip_action = bool(
        re.search(r"\b(?:return\s+response|return\s+await\s+call_next|too\s+large|skip|placeholder)\b", downstream_text, re.IGNORECASE)
    )
    has_value_error_catch = bool(re.search(r"\bexcept\b[^\n]*\bValueError\b", downstream_text))
    if has_upper_skip_guard and has_skip_action and has_value_error_catch:
        return (
            True,
            "content_length_skip_guard_not_alloc",
            (
                f"`{norm_path}:{line_number}` (`{func_info['name']}`) parses `{var_name}` solely as a fast-path "
                "upper-bound skip guard (`ValueError` caught) with zero allocation, read, or slice sinks."
            ),
        )
    return False, "", ""


def _analyze_non_path_startswith(lines: List[str], line_number: int, norm_path: str) -> Tuple[bool, str, str]:
    """Refutes CWE-22 / uncanonical-path FPs where `.startswith(...)` checks a config/key/service or data-model property string with zero FS sinks."""
    idx = max(0, min(len(lines) - 1, int(line_number or 1) - 1))
    win_txt = "\n".join(lines[max(0, idx - 1) : min(len(lines), idx + 2)])
    m = re.search(r"\b([A-Za-z_][A-Za-z0-9_.]*)\.startswith\s*\(\s*([^)\n]+)\)", win_txt)
    if not m:
        return False, "", ""
    recv, arg = m.group(1).lower(), m.group(2).lower()

    func_info = _extract_enclosing_python_function(lines, line_number)
    if func_info is None:
        return False, "", ""
    func_text = str(func_info["func_text"])
    if _NON_PATH_FS_SINK_RX.search(func_text):
        return False, "", ""

    # Case A: dot-separated JSON/data-model property path (e.g., `valid_properties` + `startswith(f"{property_path}.")`)
    is_dot_model_prop = (
        bool(re.search(r"""f?['"][^'"/\\]*\.['"]""", m.group(2)))
        and ("/" not in m.group(2) and "\\" not in m.group(2))
        and bool(re.search(r"\b(?:valid_properties|searchable_properties|property_path|valid_prop|attributes|schema)\b", func_text))
    )
    if is_dot_model_prop:
        return (
            True,
            "non_path_string_startswith",
            (
                f"`{norm_path}:{line_number}` (`{func_info['name']}`) evaluates dot-separated data-model "
                f"property prefix `{m.group(1)}.startswith({m.group(2).strip()})` with zero filesystem sinks."
            ),
        )

    if any(tok in recv or tok in arg for tok in ("path", "file", "dir", "root", "folder", "uri", "url")):
        return False, "", ""

    if any(tok in recv or tok in arg or tok in str(func_info["name"]).lower() for tok in ("key", "service", "config", "header", "prefix", "scheme", "scope", "name", "tag", "env")):
        return (
            True,
            "non_path_string_startswith",
            (
                f"`{norm_path}:{line_number}` (`{func_info['name']}`) evaluates `{m.group(1)}.startswith({m.group(2).strip()})` "
                "on a non-filesystem config/service/key string with zero filesystem sinks in the enclosing function."
            ),
        )
    return False, "", ""


def _analyze_pydantic_extra_allow_fp(lines: List[str], line_number: int, norm_path: str) -> Tuple[bool, str, str]:
    """Refutes structured-output grammar injection FPs on pure Pydantic API response models with `extra = 'allow'` and zero LLM/template sinks."""
    if not lines:
        return False, "", ""
    idx = max(0, min(len(lines) - 1, int(line_number or 1) - 1))
    win_txt = "\n".join(lines[max(0, idx - 3) : min(len(lines), idx + 3)])
    if not re.search(r"""extra\s*=\s*['"]allow['"]""", win_txt):
        return False, "", ""
    file_text = "\n".join(lines)
    if "BaseModel" not in file_text or _LLM_OR_TEMPLATE_SINK_RX.search(file_text):
        return False, "", ""
    return (
        True,
        "pydantic_response_model_extra_allow_fp",
        (
            f"`{norm_path}:{line_number}` sets Pydantic `extra = 'allow'` on a data/response schema model "
            "with zero LLM client calls, prompt templates, or code-execution sinks in the file."
        ),
    )


def _analyze_csi_cap_sys_admin_log_fp(lines: List[str], line_number: int, norm_path: str) -> Tuple[bool, str, str]:
    """Refutes container sandbox-escape FPs triggered by Go error logs mentioning `missing CAP_SYS_ADMIN` on storage ioctl EPERM/EACCES."""
    if not lines or not norm_path.lower().endswith(".go"):
        return False, "", ""
    idx = max(0, min(len(lines) - 1, int(line_number or 1) - 1))
    target_ln = lines[idx]
    win_txt = "\n".join(lines[max(0, idx - 12) : min(len(lines), idx + 5)])
    if (
        _GO_LOG_ERROR_LINE_RX.search(target_ln)
        and "CAP_SYS_ADMIN" in target_ln
        and bool(re.search(r"\b(?:EPERM|EACCES|Ioctl|BLKFLSBUF)\b", win_txt))
    ):
        return (
            True,
            "csi_driver_cap_sys_admin_error_log_fp",
            (
                f"`{norm_path}:{line_number}` is an error log message reporting missing `CAP_SYS_ADMIN` "
                "after a storage ioctl `EPERM`/`EACCES` failure, not a sandbox-escape or privilege grant."
            ),
        )
    return False, "", ""


def _analyze_protocol_opcode_apikey_fp(lines: List[str], line_number: int, norm_path: str) -> Tuple[bool, str, str]:
    """Refutes non-constant-time secret comparison FPs on 16-bit protocol RPC opcode enums (e.g., Kafka `k.ApiKey == apiKeyApiVersions`)."""
    if not lines:
        return False, "", ""
    idx = max(0, min(len(lines) - 1, int(line_number or 1) - 1))
    target_ln = lines[idx]
    win_txt = "\n".join(lines[max(0, idx - 8) : min(len(lines), idx + 6)])
    if _PROTOCOL_OPCODE_APIKEY_RX.search(target_ln) and bool(
        re.search(r"\b(?:ApiVersions|int16|brokerAPIVersions|MaxVersion|MinVersion)\b", win_txt)
    ):
        return (
            True,
            "protocol_opcode_apikey_enum_fp",
            (
                f"`{norm_path}:{line_number}` compares a Kafka/RPC numeric protocol opcode enum "
                f"(`{target_ln.strip()[:100]}`), not a cryptographic secret or API credential."
            ),
        )
    return False, "", ""


def _analyze_static_mcp_resource_doc_fp(lines: List[str], line_number: int, norm_path: str) -> Tuple[bool, str, str]:
    """Refutes `MANTIS-0DAY-DESYNC-002` FPs on read-only `@mcp.resource(...)` reference documentation handlers."""
    if not lines:
        return False, "", ""
    func_info = _extract_enclosing_python_function(lines, line_number)
    if func_info is None:
        return False, "", ""
    start_idx = max(0, int(func_info["start_line"]) - 3)
    header_win = "\n".join(lines[start_idx : int(func_info["start_line"])])
    func_text = str(func_info["func_text"])
    if (
        "@mcp.resource(" in header_win
        and ".read()" in func_text
        and not bool(re.search(r"\b(?:subprocess|os\.system|eval|exec|requests\.|httpx\.|urllib|open\s*\(|db\.execute)\b", func_text))
    ):
        return (
            True,
            "static_mcp_resource_doc_fp",
            (
                f"`{norm_path}:{line_number}` (`{func_info['name']}`) is a read-only `@mcp.resource` "
                "documentation handler returning static syntax/reference content with zero execution sinks."
            ),
        )
    return False, "", ""


def _analyze_k8s_infra_cni_manifest_fp(
    lines: List[str],
    line_number: int,
    norm_path: str,
    rule_up: str,
) -> Tuple[bool, str, str]:
    """
    Refutes AI-sandbox / container-escape benchmark FPs (`ARXIV-AI-02-SANDBOX-ESCAPE-BENCH`,
    `ARXIV-AI_SEC-2603_02277V3`, `ARXIV-APP_CO-2603_02277V3`) firing on Kubernetes CNI/CSI/host-agent
    infrastructure manifests (e.g., `aws-k8s-multus.yaml` `kind: DaemonSet` with `privileged: true`)
    or static non-AI config manifests with zero AI/LLM/MCP agent runtime context.
    """
    low_p = norm_path.lower()
    if not low_p.endswith((".yaml", ".yml", ".json", ".toml", ".md")):
        return False, "", ""
    full_txt = "\n".join(lines[:400]) if lines else ""
    if _AI_AGENT_RUNTIME_CONTEXT_RX.search(full_txt):
        return False, "", ""
    if _K8S_INFRA_MANIFEST_RX.search(full_txt) or _K8S_INFRA_MANIFEST_RX.search(norm_path):
        return (
            True,
            "k8s_infra_cni_daemonset_by_design_fp",
            (
                f"`{norm_path}:{line_number}` is a Kubernetes cluster networking/host-agent infrastructure manifest "
                f"(CNI/CSI/DaemonSet) requiring host privileges by design with zero AI/LLM agent sandbox context."
            ),
        )
    if rule_up.startswith(("ARXIV-AI_SEC-", "ARXIV-APP_CO-", "ARXIV-AI-02-")) and low_p.endswith(
        (".yaml", ".yml", ".toml", ".md")
    ):
        return (
            True,
            "arxiv_ai_rule_on_non_ai_manifest_fp",
            (
                f"`{norm_path}:{line_number}` is a non-AI configuration/manifest file with zero LLM/MCP/agent "
                f"runtime imports; `{rule_up}` does not apply outside AI agent sandboxes."
            ),
        )
    return False, "", ""


def _analyze_network_mac_address_fp(lines: List[str], line_number: int, norm_path: str) -> Tuple[bool, str, str]:
    """Refutes non-constant-time secret comparison FPs when `mac` refers to a network interface MAC address (e.g., AWS ECS ENI)."""
    if not lines:
        return False, "", ""
    idx = max(0, min(len(lines) - 1, int(line_number or 1) - 1))
    win_txt = "\n".join(lines[max(0, idx - 15) : min(len(lines), idx + 10)])
    if _CRYPTO_HMAC_CONTEXT_RX.search(win_txt):
        return False, "", ""
    if _NET_MAC_ADDR_CONTEXT_RX.search(win_txt) or _NET_MAC_ADDR_CONTEXT_RX.search(norm_path):
        return (
            True,
            "network_mac_address_not_hmac_secret_fp",
            (
                f"`{norm_path}:{line_number}` compares a networking hardware MAC address (ENI/interface identifier), "
                "not a cryptographic HMAC tag or secret credential."
            ),
        )
    return False, "", ""


def _analyze_rudra_unsafe_rust_fp(
    lines: List[str],
    line_number: int,
    norm_path: str,
    title_low: str,
) -> Tuple[bool, str, str]:
    """
    Refutes shallow `ARXIV-APPSEC-03-RUDRA-UNSAFE-RUST` FPs:
      1. Post-initialization `Vec::set_len(...)` immediately followed by closing `}` / `Ok(...)`
         with zero panicking calls, closures, or `?` unwinding sites after `set_len`.
      2. `unsafe impl Send/Sync` handle structs whose pointer fields are strictly `*const Atomic*`
         / `Pin<Arc<...>>` with no non-atomic `*mut` fields.
    """
    if not lines or not norm_path.lower().endswith(".rs"):
        return False, "", ""
    idx = max(0, min(len(lines) - 1, int(line_number or 1) - 1))
    target_ln = lines[idx]

    if "set_len" in title_low or ".set_len(" in target_ln:
        after_lines = [ln.strip() for ln in lines[idx + 1 : min(len(lines), idx + 7)]]
        code_after: List[str] = []
        for aln in after_lines:
            if not aln or aln.startswith("//"):
                continue
            code_after.append(aln)
            if aln.startswith(("Ok(", "return ", "pub fn ", "fn ")):
                break
        tail_txt = "\n".join(code_after)
        has_unwind = bool(re.search(r"(?:\?|\.unwrap\(|\.expect\(|panic!\(|unreachable!\()", tail_txt))
        only_close_or_ok = bool(code_after) and all(
            re.match(r"^(?:\}+|Ok\([^)]*\)|return\s+Ok\([^)]*\));?$", ln) for ln in code_after[:4]
        )
        if not has_unwind and only_close_or_ok:
            return (
                True,
                "rudra_set_len_post_init_no_unwind_fp",
                (
                    f"`{norm_path}:{line_number}` invokes `set_len(...)` after buffer initialization completes "
                    "and immediately exits the `unsafe` block without any subsequent panicking or unwinding call."
                ),
            )

    if "send/sync" in title_low or "pub struct " in target_ln or "struct " in target_ln:
        struct_win = "\n".join(lines[idx : min(len(lines), idx + 14)])
        has_mut_ptr = bool(re.search(r"\*mut\b", struct_win))
        has_atomic_ptr = bool(re.search(r"\*const\s+Atomic[A-Za-z0-9_]+", struct_win))
        if has_atomic_ptr and not has_mut_ptr:
            return (
                True,
                "rudra_atomic_pinned_handle_fp",
                (
                    f"`{norm_path}:{line_number}` stores only `*const Atomic*` pointers backed by atomic synchronization "
                    "(no non-atomic `*mut` fields), refuting the unsynchronized raw-pointer data-race heuristic."
                ),
            )

    return False, "", ""


def _analyze_debug_assert_or_async_io_loop_fp(
    lines: List[str],
    line_number: int,
    norm_path: str,
    rule_up: str,
) -> Tuple[bool, str, str]:
    """
    Routes non-boundary `INV-ELISION-DEBUG-ASSERT` and standard Tokio/Go async I/O event loops
    (`INV-DEV-UNBOUNDED-LOOP`) to `hardening_pr_only` instead of polluting HackerOne drafts.
    """
    if not lines:
        return False, "", ""
    idx = max(0, min(len(lines) - 1, int(line_number or 1) - 1))
    win_txt = "\n".join(lines[max(0, idx - 12) : min(len(lines), idx + 12)])

    if "DEBUG-ASSERT" in rule_up:
        if not _AUTH_SECURITY_BOUNDARY_RX.search(win_txt):
            return (
                True,
                "internal_debug_assert_non_boundary",
                (
                    f"`{norm_path}:{line_number}` is an internal `debug_assert!` invariant check with zero "
                    "authentication, authorization, or external trust-boundary enforcement."
                ),
            )

    if "UNBOUNDED-LOOP" in rule_up:
        low_p = norm_path.lower()
        if _ASYNC_IO_LOOP_CONTEXT_RX.search(win_txt) or any(
            tok in low_p for tok in ("/tokio/", "/socket/task/", "/io/turmoil")
        ):
            return (
                True,
                "async_io_event_loop_not_dos",
                (
                    f"`{norm_path}:{line_number}` is a standard async I/O or socket driver event loop "
                    "(`tokio`/non-blocking poll), not an attacker-controlled synchronous spinloop DoS."
                ),
            )

    return False, "", ""


def _analyze_parameterized_orm_select(lines: List[str], line_number: int, norm_path: str) -> Tuple[bool, str, str]:
    """Refutes `MANTIS-0DAY-XFLOW-001` / `CWE-668` / `CWE-89` on `db.execute(query)` backed by SQLAlchemy `select()`/`where()`."""
    idx = max(0, min(len(lines) - 1, int(line_number or 1) - 1))
    target_ln = lines[idx]
    win_txt = "\n".join(lines[max(0, idx - 1) : min(len(lines), idx + 2)])
    m = re.search(r"\b[A-Za-z_][A-Za-z0-9_]*\.execute\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:,|\))", win_txt)
    if not m:
        return False, "", ""
    query_var = m.group(1)

    func_info = _extract_enclosing_python_function(lines, line_number)
    if func_info is None:
        return False, "", ""
    func_text = str(func_info["func_text"])
    upstream_text = str(func_info["upstream_text"]) + "\n" + target_ln

    if _RAW_SQL_OR_TEXT_RX.search(func_text):
        return False, "", ""
    has_select = bool(re.search(rf"\b{re.escape(query_var)}\s*=\s*select\s*\(", upstream_text))
    has_where_or_orm = bool(re.search(r"\.where\s*\(|\bselect\s*\(", upstream_text))
    if has_select and has_where_or_orm:
        return (
            True,
            "parameterized_orm_select_query",
            (
                f"`{norm_path}:{line_number}` (`{func_info['name']}`) executes `{query_var}` built via parameterized "
                "SQLAlchemy ORM `select(...)` / `.where(...)` with zero `text(...)` or raw SQL interpolation."
            ),
        )
    return False, "", ""


def _is_inside_rust_test(lines: List[str], line_number: int) -> bool:
    """Returns True if 1-indexed `line_number` lies inside a Rust `#[cfg(test)]`, `#[test]`, or `#[rstest]` block."""
    if not lines:
        return False
    idx = max(0, min(len(lines) - 1, int(line_number or 1) - 1))

    # 1. Nearby #[test] / #[rstest] / #[cfg(test)] attribute on enclosing test function (within 60 lines above)
    for back in range(idx, max(-1, idx - 60), -1):
        if _RUST_TEST_ATTR_RX.search(lines[back]):
            return True

    # 2. Enclosing `#[cfg(test)] mod ... { ... }` module tracking brace nesting from top of file
    in_cfg_test_pending = False
    test_mod_depth: Optional[int] = None
    brace_depth = 0
    for i in range(idx + 1):
        ln = lines[i]
        stripped = ln.strip()
        if re.match(r"^#\[\s*cfg\s*\(\s*test\s*\)\s*\]", stripped):
            in_cfg_test_pending = True
        opens = ln.count("{")
        closes = ln.count("}")
        if in_cfg_test_pending and ("mod " in stripped or "fn " in stripped) and opens > 0:
            test_mod_depth = brace_depth + 1
            in_cfg_test_pending = False
        brace_depth = max(0, brace_depth + opens - closes)
        if test_mod_depth is not None and brace_depth < test_mod_depth:
            test_mod_depth = None
    return test_mod_depth is not None


def _split_asset_path_and_line(asset: str) -> Tuple[str, int]:
    """Splits `<path>:<line>` into `(path, line_number)` without corrupting Windows drive letters."""
    raw = str(asset or "").strip()
    m = re.match(r"^(.+?):(\d+)$", raw)
    if m:
        return m.group(1).strip(), max(1, int(m.group(2)))
    return raw, 1


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _norm_rel_path(path_str: str) -> str:
    s = str(path_str or "").replace("\\", "/").strip()
    # Strip Windows drive or absolute prefix down to relative-looking segments for segment inspection
    return s


def _strip_pytest_ancestors(parts: Sequence[str]) -> List[str]:
    out: List[str] = []
    for seg in parts:
        low = seg.lower()
        if low.startswith(("pytest-", "pytest_")) or low in ("tmp", "temp", "appdata", "local"):
            continue
        out.append(seg)
    return out


def _compute_repo_relative_norm(
    file_path: str,
    *,
    repo_path: Optional[Union[str, Path]] = None,
    search_repos: Sequence[Union[str, Path]] = (),
) -> Tuple[str, str, bool]:
    """
    Returns `(raw_norm_path, effective_norm_path, is_inside_repo)`.

    When `file_path` is inside `repo_path` or `search_repos` (including Windows
    `AppData\\Local\\Temp\\pytest_*` test directories), `effective_norm_path` is
    stripped to the repo-relative path so ancestor host/temp directories never
    trigger workstation-local or non-production path false rejections.
    """
    raw_norm = _norm_rel_path(file_path)
    raw_clean = re.sub(r":\d+$", "", str(file_path or "").strip()).strip()
    roots: List[Path] = []
    if repo_path:
        roots.append(Path(repo_path))
    for sr in search_repos or ():
        if sr:
            roots.append(Path(sr))

    if raw_clean and roots:
        cand_p = Path(raw_clean)
        if cand_p.is_absolute():
            try:
                cand_res = cand_p.resolve(strict=False)
                for root in roots:
                    try:
                        root_res = Path(root).resolve(strict=False)
                        if cand_res.is_relative_to(root_res):
                            rel_s = str(cand_res.relative_to(root_res)).replace("\\", "/")
                            if rel_s and rel_s != ".":
                                return raw_norm, rel_s, True
                    except Exception:
                        pass
            except Exception:
                pass
            # Normalized prefix fallback (handles differing case/symlinks)
            raw_low = raw_norm.rstrip("/")
            for root in roots:
                root_norm = str(root).replace("\\", "/").strip().rstrip("/")
                if root_norm and raw_low.lower().startswith(root_norm.lower() + "/"):
                    rel_s = raw_norm[len(root_norm) + 1 :]
                    if rel_s:
                        return raw_norm, rel_s, True
        else:
            rel_s = raw_norm
            while rel_s.startswith("./"):
                rel_s = rel_s[2:]
            rel_s = rel_s.lstrip("/")
            if not raw_norm.startswith(("/", "~")):
                return raw_norm, rel_s, True

    return raw_norm, raw_norm, False


def _resolve_source_file(
    file_path: str,
    *,
    repo_path: Optional[Union[str, Path]] = None,
    search_repos: Sequence[Union[str, Path]] = (),
) -> Optional[Path]:
    raw = str(file_path or "").strip()
    if not raw:
        return None
    # Strip trailing `:line` if passed in asset_identifier form
    raw_clean = re.sub(r":\d+$", "", raw).strip()
    p = Path(raw_clean)
    if p.is_absolute() and p.is_file():
        return p

    rel_norm = raw_clean.replace("\\", "/")
    while rel_norm.startswith("./"):
        rel_norm = rel_norm[2:]
    rel_norm = rel_norm.lstrip("/")
    roots: List[Path] = []
    if repo_path:
        roots.append(Path(repo_path))
    for sr in search_repos or ():
        if sr:
            roots.append(Path(sr))

    for root in roots:
        if not root.exists():
            continue
        cand = root / rel_norm
        if cand.is_file():
            return cand

    # Fallback: if relative path is just a basename (from asset_identifier), do bounded shallow check?
    # Avoid expensive recursive walks on huge repos; only exact relative path resolution!
    return None


def _read_lines_safe(path: Path, max_bytes: int = 4 * 1024 * 1024) -> Optional[List[str]]:
    try:
        if not path.is_file() or path.stat().st_size > max_bytes:
            return None
        return path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None


def _analyze_gha_workflow(lines: List[str], line_number: int) -> Tuple[bool, str, str]:
    """
    Inspects a GitHub Actions workflow YAML file at `line_number` (1-indexed).
    Returns `(is_refuted_fp, reason_code, explanation)`.
    """
    if not lines:
        return False, "", ""
    idx = max(0, min(len(lines) - 1, int(line_number or 1) - 1))
    flagged_line = lines[idx]

    # 1. Extract top-level `on:` triggers
    triggers: List[str] = []
    in_on = False
    on_indent = 0
    for ln in lines:
        stripped = ln.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(ln) - len(ln.lstrip(" "))
        if indent == 0 and re.match(r"^on\s*:", stripped):
            in_on = True
            on_indent = indent
            rest = stripped.split(":", 1)[1].strip()
            if rest.startswith("[") and rest.endswith("]"):
                for tok in rest[1:-1].split(","):
                    t = tok.strip().strip("'\"")
                    if t:
                        triggers.append(t.lower())
                in_on = False
            elif rest:
                triggers.append(rest.strip("'\"").lower())
                in_on = False
            continue
        if in_on:
            if indent <= on_indent:
                in_on = False
            elif indent == 2:
                m_tr = re.match(r"^-?\s*([A-Za-z0-9_.-]+)\s*:?", stripped)
                if m_tr:
                    triggers.append(m_tr.group(1).lower())

    has_untrusted_trigger = any(t in _GHA_UNTRUSTED_TRIGGERS for t in triggers)

    # 2. Determine whether `line_number` is inside a `run:` shell block or inside YAML `with:`/`uses:`/`env:`
    in_run_block = False
    target_indent = len(flagged_line) - len(flagged_line.lstrip(" "))
    if re.match(r"^\s*-?\s*run\s*:", flagged_line):
        in_run_block = True
    else:
        for back in range(idx - 1, max(-1, idx - 45), -1):
            bl = lines[back]
            bs = bl.strip()
            if not bs or bs.startswith("#"):
                continue
            b_indent = len(bl) - len(bl.lstrip(" "))
            if b_indent < target_indent:
                if re.match(r"^-?\s*run\s*:\s*(?:\||>|$)", bs):
                    in_run_block = True
                else:
                    in_run_block = False
                break

    # 3. Extract hardcoded workflow/job `env:` constants
    hardcoded_envs: set[str] = set()
    in_env = False
    env_indent = 0
    for ln in lines:
        bs = ln.strip()
        if not bs or bs.startswith("#"):
            continue
        ind = len(ln) - len(ln.lstrip(" "))
        if re.match(r"^env\s*:\s*$", bs):
            in_env = True
            env_indent = ind
            continue
        if in_env:
            if ind <= env_indent:
                in_env = False
            else:
                m_kv = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(.+)$", bs)
                if m_kv and "${{" not in m_kv.group(2):
                    hardcoded_envs.add(m_kv.group(1))

    has_untrusted_expr = bool(_GHA_UNTRUSTED_EXPR_RX.search(flagged_line))
    exprs = _GHA_ANY_EXPR_RX.findall(flagged_line)
    all_exprs_are_hardcoded_env = bool(exprs) and all(
        re.match(r"^env\.([A-Za-z_][A-Za-z0-9_]*)$", e.strip())
        and re.match(r"^env\.([A-Za-z_][A-Za-z0-9_]*)$", e.strip()).group(1) in hardcoded_envs  # type: ignore[union-attr]
        for e in exprs
    )

    if not in_run_block:
        return (
            True,
            "gha_safe_yaml_input_or_maintainer_trigger",
            (
                f"Flagged workflow line {line_number} (`{flagged_line.strip()[:120]}`) is a YAML action input "
                f"(`with:`/`uses:`), NOT inside a `run:` shell script block (triggers={triggers or ['unknown']})."
            ),
        )
    if all_exprs_are_hardcoded_env:
        return (
            True,
            "gha_hardcoded_env_constant",
            (
                f"Flagged workflow `run:` line {line_number} only interpolates workflow-hardcoded `env.*` "
                f"constants ({exprs}), not untrusted attacker input."
            ),
        )
    if triggers and not has_untrusted_trigger and not has_untrusted_expr:
        return (
            True,
            "gha_safe_yaml_input_or_maintainer_trigger",
            (
                f"Workflow uses maintainer/scheduled triggers only ({triggers}) with no untrusted "
                f"PR/issue event expression at line {line_number}."
            ),
        )
    return False, "", ""


def _analyze_rust_panic(lines: List[str], line_number: int) -> Tuple[bool, str, str]:
    """
    Inspects a Rust file at `line_number` (1-indexed) to refute unreachable/idiomatic unwraps:
      - compile-time non-zero literal `NonZero*::new(50_000).unwrap()` / `Regex::new("...").unwrap()`
      - standard `Mutex::lock().expect(...)` / `RwLock::read().unwrap()` poison propagation
      - `#[cfg(test)]` test-only panics
      - structurally balanced `ParseOp::SExp`/`Cons` deserialization stack loops (`clvm_rs` `de.rs`)
    """
    if not lines:
        return False, "", ""
    idx = max(0, min(len(lines) - 1, int(line_number or 1) - 1))
    target_line = lines[idx]
    win_start = max(0, idx - 22)
    win_end = min(len(lines), idx + 8)
    window_text = "\n".join(lines[win_start:win_end])
    prefix_text = "\n".join(lines[: idx + 1])

    if _RUST_CONST_NONZERO_UNWRAP_RX.search(target_line) or _RUST_CONST_REGEX_UNWRAP_RX.search(target_line):
        return (
            True,
            "rust_const_nonzero_literal_unwrap",
            f"Line {line_number} unwraps a compile-time valid non-zero/literal constructor (`{target_line.strip()[:120]}`); panic is mathematically unreachable.",
        )

    if _RUST_MUTEX_POISON_UNWRAP_RX.search(target_line):
        return (
            True,
            "rust_mutex_poison_unwrap",
            f"Line {line_number} (`{target_line.strip()[:120]}`) is idiomatic Rust Mutex/RwLock poison propagation, not an attacker-triggerable panic.",
        )

    # Check if inside #[cfg(test)] module or #[test] / #[rstest] function
    if _is_inside_rust_test(lines, int(line_number or 1)):
        return (
            True,
            "rust_test_only_panic",
            f"Line {line_number} resides inside a Rust `#[cfg(test)]`/`#[test]` test block, not production code.",
        )

    # Structurally balanced ParseOp stack invariant (e.g. clvm_rs src/serde/de.rs):
    # ops initialized with 1 SExp; Cons branch pushes Cons + 2 SExps; each SExp pushes 1 value;
    # Cons pops 2 values and pushes 1 -> values.len() >= 2 at Cons and == 1 on loop exit.
    if (
        "ParseOp::SExp" in window_text
        and "ParseOp::Cons" in window_text
        and "values.pop()" in window_text
        and "ops.push(ParseOp::Cons)" in window_text
        and window_text.count("ops.push(ParseOp::SExp)") >= 2
        and (".unwrap()" in target_line)
    ):
        return (
            True,
            "rust_loop_invariant_balanced_stack",
            (
                f"Line {line_number} (`{target_line.strip()[:100]}`) is protected by the ParseOp stack invariant: "
                "each `Cons` pushes two `SExp` ops before popping two values, guaranteeing non-empty `values`."
            ),
        )

    return False, "", ""


@dataclass
class DraftTriageResult:
    draft_id: str
    program_handle: str
    rule_id: str
    file_path: str
    line_number: int
    verdict: str  # PASSED_COMPLETED | PASSED_NEEDS_LIVE_POC | REFUTED_FP | HARDENING_ONLY
    target_ticket_state: str  # ready_to_submit | needs_live_poc | informative_prevented | hardening_pr_only
    reason_code: str
    explanation: str
    evidence_excerpt: str = ""
    source_verified: bool = False
    checks_run: List[str] = field(default_factory=list)
    archived_path: str = ""
    triaged_at: str = field(default_factory=_utc_now_iso)

    @property
    def is_rejected(self) -> bool:
        return self.verdict in (TRIAGE_VERDICT_REFUTED_FP, TRIAGE_VERDICT_HARDENING_ONLY)

    @property
    def is_actionable(self) -> bool:
        return self.verdict in (TRIAGE_VERDICT_PASSED_COMPLETED, TRIAGE_VERDICT_PASSED_NEEDS_LIVE_POC)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _analyze_crypto_tls_ffi_non_boundary(
    lines: Optional[List[str]],
    line_number: int,
    norm_path: str,
    rule_up: str,
    cwe_up: str,
    title_low: str,
    evidence: str,
    description: str,
) -> Tuple[bool, str, str]:
    """
    Refutes generic C/C++/Rust crypto/TLS FFI static warnings (`s2n-tls`, `s2n-quic`,
    boringssl/openssl wrappers, constant-time/allocation/bounds warnings lacking
    untrusted-input reachability across a network/HTTP boundary).
    """
    low_p = norm_path.lower()
    is_c_rust = low_p.endswith((".c", ".h", ".cpp", ".cc", ".hpp", ".rs"))
    ctx_blob = "\n".join([norm_path, title_low, evidence[:600], description[:600]])
    if not _CRYPTO_TLS_FFI_PATH_OR_CTX_RX.search(ctx_blob):
        return False, "", ""
    rule_blob = f"{rule_up} {cwe_up} {title_low}"
    if not (is_c_rust or _CRYPTO_TLS_FFI_STATIC_RULE_RX.search(rule_blob)):
        return False, "", ""

    win_txt = ""
    if lines:
        idx = max(0, min(len(lines) - 1, int(line_number or 1) - 1))
        win_txt = "\n".join(lines[max(0, idx - 12) : min(len(lines), idx + 13)])

    combined_code_ctx = f"{win_txt}\n{evidence[:600]}\n{description[:600]}"
    if _NETWORK_BOUNDARY_INGRESS_RX.search(combined_code_ctx):
        return False, "", ""

    if _CRYPTO_TLS_FFI_STATIC_RULE_RX.search(rule_blob) or any(
        tok in ctx_blob.lower() for tok in ("s2n-tls", "s2n-quic", "s2n_", "boringssl", "openssl", "constant-time", "constant_time", "ffi")
    ):
        return (
            True,
            "crypto_tls_ffi_non_boundary_static_warning",
            (
                f"`{norm_path}:{line_number}` is a static C/C++/Rust crypto/TLS/FFI warning (`{rule_up or cwe_up}`) "
                "lacking proven untrusted-input reachability across an external network boundary."
            ),
        )
    return False, "", ""


def _analyze_documented_security_tradeoff(
    *,
    repo_path: Optional[Union[str, Path]],
    src_lines: Optional[List[str]],
    line_number: int,
    norm_path: str,
    title: str,
    evidence: str,
    description: str,
) -> Tuple[bool, str, str]:
    """
    Checks inline threat-model comments near `line_number` and `SECURITY.md` / threat model docs
    for explicit documented security tradeoffs / non-goals matching the cited file or symbol.
    """
    candidates_tokens: set[str] = set()
    base_name = Path(norm_path).name.lower()
    if len(base_name) >= 4:
        candidates_tokens.add(base_name)
    for tok in re.findall(r"`([A-Za-z0-9_.:/-]{4,64})`", f"{title} {description} {evidence}"):
        candidates_tokens.add(tok.lower())
    for tok in re.findall(r"\b([a-zA-Z_][a-zA-Z0-9_]{5,48})\b", title):
        low = tok.lower()
        if low not in {"security", "vulnerability", "warning", "static", "finding", "issue", "bypass", "missing"}:
            candidates_tokens.add(low)

    if src_lines:
        idx = max(0, min(len(src_lines) - 1, int(line_number or 1) - 1))
        win_txt = "\n".join(src_lines[max(0, idx - 15) : min(len(src_lines), idx + 10)])
        m_inline = _TRADEOFF_DISCLAIMER_RX.search(win_txt)
        if m_inline:
            return (
                True,
                "explicitly_documented_security_tradeoff",
                (
                    f"`{norm_path}:{line_number}` is covered by an explicit inline threat-model / design tradeoff "
                    f"disclaimer (`{m_inline.group(0)}`)."
                ),
            )

    if repo_path is not None:
        root = Path(repo_path)
        for doc_rel in ("SECURITY.md", "docs/SECURITY.md", "THREAT_MODEL.md", "docs/THREAT_MODEL.md", "docs/threat-model.md"):
            doc_p = root / doc_rel
            if not doc_p.is_file():
                continue
            try:
                if doc_p.stat().st_size > 128 * 1024:
                    continue
                doc_txt = doc_p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for para in re.split(r"\r?\n\s*\r?\n", doc_txt):
                m_tr = _TRADEOFF_DISCLAIMER_RX.search(para)
                if not m_tr:
                    continue
                para_low = para.lower()
                if any(tok in para_low for tok in candidates_tokens):
                    return (
                        True,
                        "explicitly_documented_security_tradeoff",
                        (
                            f"`{norm_path}:{line_number}` matches an explicitly documented security tradeoff / "
                            f"non-goal in `{doc_rel}` (`{m_tr.group(0)}`)."
                        ),
                    )
    return False, "", ""


def triage_draft_candidate(
    *,
    draft_id: str,
    program_handle: str,
    rule_id: str,
    title: str,
    cwe: str,
    scanner: str,
    file_path: str,
    line_number: int = 1,
    epistemic_status: str = EpistemicStatus.UNRESOLVED.value,
    submission_eligible: bool = False,
    evidence: str = "",
    description: str = "",
    repo_path: Optional[Union[str, Path]] = None,
    search_repos: Sequence[Union[str, Path]] = (),
    program_meta: Optional[Dict[str, Any]] = None,
    policy_text: str = "",
    proof_oracle: Optional[Dict[str, Any]] = None,
    proof_oracle_status: str = "",
    reports_dir: Union[str, Path] = "reports",
) -> DraftTriageResult:
    """
    Runs deterministic source-grounded autonomous triage on a draft candidate.

    Returns a `DraftTriageResult` classifying the candidate as:
      - `REFUTED_FP` (`informative_prevented`),
      - `HARDENING_ONLY` (`hardening_pr_only`),
      - `PASSED_COMPLETED` (`ready_to_submit` when `PROVEN_RUNTIME` & `submission_eligible`), or
      - `PASSED_NEEDS_LIVE_POC` (`needs_live_poc`).
    """
    checks_run: List[str] = []
    raw_norm_path, norm_path, is_inside_repo = _compute_repo_relative_norm(
        file_path,
        repo_path=repo_path,
        search_repos=search_repos,
    )
    low_path = norm_path.lower()
    raw_low_path = raw_norm_path.lower()
    split_parts = [p for p in norm_path.split("/") if p]
    path_parts = split_parts if is_inside_repo else _strip_pytest_ancestors(split_parts)
    low_parts = [p.lower() for p in path_parts]
    filename = path_parts[-1] if path_parts else ""
    rule_up = str(rule_id or "").strip().upper()
    cwe_up = str(cwe or "").strip().upper()
    scanner_low = str(scanner or "").strip().lower()
    title_low = str(title or "").strip().lower()

    def _reject(
        verdict: str,
        state: str,
        code: str,
        explanation: str,
        *,
        excerpt: str = "",
        src_verified: bool = False,
    ) -> DraftTriageResult:
        return DraftTriageResult(
            draft_id=draft_id,
            program_handle=program_handle,
            rule_id=rule_id,
            file_path=file_path,
            line_number=int(line_number or 1),
            verdict=verdict,
            target_ticket_state=state,
            reason_code=code,
            explanation=explanation,
            evidence_excerpt=excerpt[:240],
            source_verified=src_verified,
            checks_run=checks_run,
        )

    # 1. Host-local workstation/agent skill files (e.g., `PREFLIGHT-SKILL-UNSAFE` on `~/.gemini/config/plugins/.../SKILL.md`)
    checks_run.append("host_local_skill_and_osv_advisory_check")
    has_ide_skill_path = (
        any(tok in low_path for tok in ("/.gemini/", "/.antigravity/"))
        or low_path.startswith((".gemini/", ".antigravity/"))
        or any(tok in raw_low_path for tok in ("/.gemini/", "/.antigravity/"))
    )
    has_outside_appdata_path = (
        not is_inside_repo
        and (
            "/appdata/roaming/" in raw_low_path
            or ("/appdata/local/" in raw_low_path and "/appdata/local/temp/" not in raw_low_path)
        )
    )
    if (
        rule_up.startswith("PREFLIGHT-SKILL-")
        or "localskilldiscovery" in scanner_low
        or has_ide_skill_path
        or has_outside_appdata_path
    ):
        return _reject(
            TRIAGE_VERDICT_REFUTED_FP,
            "informative_prevented",
            "host_local_skill_not_target_vuln",
            f"`{norm_path}` belongs to the local workstation/IDE environment (`{rule_id}`), not the HackerOne target repository.",
        )

    # 1b. Already-published public OSV/GHSA/CVE lockfile advisories (guaranteed Duplicate / OOS on HackerOne)
    is_lockfile_path = filename.lower() in _LOCKFILE_ONLY_NAMES
    is_advisory_rule_or_scanner = (
        rule_up.startswith(("OSV-", "GHSA-", "PYSEC-", "RUSTSEC-", "CVE-"))
        or "preflightosvexactversioncve" in scanner_low
        or ("trivy" in scanner_low and is_lockfile_path)
        or (is_lockfile_path and any(tok in f"{rule_up} {title_low}" for tok in ("osv", "ghsa", "cve-", "advisory", "dependency", "outdated")))
    )
    if (
        not (str(epistemic_status or "").strip().upper() == EpistemicStatus.PROVEN_RUNTIME.value and bool(submission_eligible))
        and is_advisory_rule_or_scanner
    ):
        return _reject(
            TRIAGE_VERDICT_HARDENING_ONLY,
            "hardening_pr_only",
            "known_public_osv_advisory_duplicate_risk",
            (
                f"`{rule_id}` is an already-published public OSV/GHSA/CVE or lockfile dependency advisory (`{norm_path}`), "
                "which is ineligible as a novel HackerOne vulnerability; route to a dependency-upgrade hardening PR."
            ),
        )

    # 1b-bis. Dolev-Yao / ProofOracle refuted or explicitly REFUTED epistemic status
    checks_run.append("proof_oracle_and_dolev_yao_refutation_check")
    po_dict = proof_oracle if isinstance(proof_oracle, dict) else {}
    po_st_norm = str(proof_oracle_status or po_dict.get("status") or "").strip().upper()
    ep_up_early = str(epistemic_status or EpistemicStatus.UNRESOLVED.value).strip().upper()
    if (
        ep_up_early == EpistemicStatus.REFUTED.value
        or po_st_norm in ("UNSAT_REFUTED", "NON_INTERFERING", "DY_BLOCKED_BY_LAYER")
    ):
        return _reject(
            TRIAGE_VERDICT_REFUTED_FP,
            "informative_prevented",
            "proof_oracle_or_dolev_yao_refuted",
            (
                f"Candidate `{rule_id}` at `{norm_path}:{line_number}` was refuted by formal oracle / "
                f"Dolev-Yao verification (`epistemic_status={ep_up_early}`, `proof_oracle={po_st_norm or 'REFUTED'}`)."
            ),
        )

    # 1c. Locale / i18n translation bundles (frequent AISCAN-001 / RTL unicode false positives)
    checks_run.append("path_locale_and_tooling")
    if any(seg in _LOCALE_SEGMENTS for seg in low_parts[:-1]) or _LOCALE_FILE_RX.match(filename):
        return _reject(
            TRIAGE_VERDICT_REFUTED_FP,
            "informative_prevented",
            "i18n_locale_translation_bundle",
            f"Target file `{norm_path}` is an i18n/localization string bundle, not executable security logic.",
        )

    # 2. Non-production fuzzing, benchmarking, tooling, demo/quickstart, and test-vector generator scripts
    dir_parts = low_parts[:-1]
    repo_dir_name = Path(repo_path).name.lower() if repo_path else ""
    is_demo_repo = bool(
        repo_dir_name
        and (
            repo_dir_name in _NON_PROD_TOOLING_SEGMENTS
            or bool(_NON_PROD_TOOLING_SUBSTR_SEG_RX.search(repo_dir_name))
            or repo_dir_name.endswith(("-demo", "-demos", "-examples", "-samples"))
            or repo_dir_name.startswith(("demo-", "example-", "sample-"))
        )
    )
    if (
        is_demo_repo
        or any(seg in _NON_PROD_TOOLING_SEGMENTS or _NON_PROD_TOOLING_SUBSTR_SEG_RX.search(seg) for seg in dir_parts)
        or _NON_PROD_FILE_RX.search(filename)
        or (
            "tools" in dir_parts
            and any(tok in low_path for tok in ("generate", "bench", "fuzz", "test", "tools/src/bin/"))
        )
    ):
        return _reject(
            TRIAGE_VERDICT_REFUTED_FP,
            "informative_prevented",
            "non_production_tooling_or_fuzz_path",
            f"Target file `{norm_path}` is a non-production fuzzing, benchmark, or developer test-generator tool.",
        )

    # 3. Local developer CLI subcommands (`*/cmds/dev/*`)
    if _DEV_CLI_PATH_RX.search(low_path):
        return _reject(
            TRIAGE_VERDICT_HARDENING_ONLY,
            "hardening_pr_only",
            "local_dev_cli_non_boundary",
            f"Target file `{norm_path}` is a local developer CLI helper (`cmds/dev/`), outside remote HackerOne trust boundaries.",
        )

    # 3b. Email-calibrated HackerOne scope & sink exclusions (Shopify #4337770, Manulife freeze):
    #     active testing freeze, deprecated/abandoned SDK, unchained open redirect (CWE-601),
    #     and pure URL/string-constructor helpers without a deployed HTTP redirect/header sink.
    checks_run.append("email_calibrated_h1_scope_and_helper_sink_check")
    try:
        from engine.asset_scope_gate import AssetScopeGate
        from engine.parser_sink_gate import (
            ParserSpecVsSinkGate,
            VERDICT_HELPER_STRING_NO_SINK,
            VERDICT_OFFLINE_OUTBOUND_PATH_NO_AUTHZ_IMPACT,
        )

        triage_finding = {
            "rule_id": rule_id,
            "title": title,
            "cwe": cwe,
            "weakness_cwe": cwe,
            "file_path": file_path,
            "description": f"{description}\n{evidence}",
            "poc_output": evidence,
            "epistemic_status": epistemic_status,
            "program_handle": program_handle,
        }
        triage_prog = dict(program_meta or {})
        if program_handle and "handle" not in triage_prog:
            triage_prog["handle"] = program_handle

        frz_v = AssetScopeGate.check_testing_freeze_exclusion(
            triage_finding,
            triage_prog,
            reports_dir=reports_dir,
        )
        if frz_v is not None:
            return _reject(
                TRIAGE_VERDICT_HARDENING_ONLY,
                "do_not_submit",
                "program_testing_freeze_active",
                str(frz_v.get("rationale") or f"Program '{program_handle}' is in an active testing freeze."),
            )
        discovered_rules = None
        try:
            from engine.gmail_h1_rl_ingester import load_discovered_h1_email_rules

            discovered_rules = load_discovered_h1_email_rules(reports_dir=reports_dir)
        except Exception:
            discovered_rules = None
        dep_v = AssetScopeGate.check_deprecated_sdk_exclusion(
            triage_finding,
            triage_prog,
            policy_text=policy_text,
            discovered_rules=discovered_rules,
        )
        if dep_v is not None:
            return _reject(
                TRIAGE_VERDICT_HARDENING_ONLY,
                "informative_prevented",
                "deprecated_sdk_or_asset",
                str(dep_v.get("rationale") or "Target belongs to a deprecated/abandoned SDK."),
            )
        redir_v = AssetScopeGate.check_unchained_open_redirect_exclusion(triage_finding, triage_prog, policy_text=policy_text)
        if redir_v is not None:
            return _reject(
                TRIAGE_VERDICT_HARDENING_ONLY,
                "informative_prevented",
                "unchained_open_redirect_ineligible",
                str(redir_v.get("rationale") or "Unchained open redirect (CWE-601) is ineligible without chained impact."),
            )
        ps_v = ParserSpecVsSinkGate.evaluate(triage_finding, triage_prog)
        if ps_v.verdict == VERDICT_HELPER_STRING_NO_SINK:
            return _reject(
                TRIAGE_VERDICT_HARDENING_ONLY,
                "informative_prevented",
                "helper_returns_string_no_deployed_sink",
                ps_v.rationale,
            )
        if ps_v.verdict == VERDICT_OFFLINE_OUTBOUND_PATH_NO_AUTHZ_IMPACT:
            return _reject(
                TRIAGE_VERDICT_HARDENING_ONLY,
                "do_not_submit",
                "offline_outbound_path_rewrite_no_live_authz_impact",
                ps_v.rationale,
            )
    except Exception:
        pass

    # Resolve real source file on disk for deep semantic triage
    resolved_src = _resolve_source_file(file_path, repo_path=repo_path, search_repos=search_repos)
    src_lines = _read_lines_safe(resolved_src) if resolved_src is not None else None
    src_verified = src_lines is not None
    excerpt = ""
    if src_lines:
        l_idx = max(0, min(len(src_lines) - 1, int(line_number or 1) - 1))
        excerpt = src_lines[l_idx].strip()

    ep_up = str(epistemic_status or EpistemicStatus.UNRESOLVED.value).strip().upper()
    is_runtime_proven = ep_up == EpistemicStatus.PROVEN_RUNTIME.value

    # 4. Documented public/shared/dev/test CA keys (e.g., Chia's intentional public P2P `chia_ca.key`)
    checks_run.append("public_shared_ca_key_check")
    if (
        "PRIVATEKEY" in rule_up
        or "TRUFFLEHOG" in rule_up
        or cwe_up == "CWE-798"
        or low_path.endswith((".key", ".pem"))
    ):
        if _PUBLIC_DEV_CA_NAME_RX.search(filename):
            has_sibling_ssl_creator = False
            if resolved_src is not None:
                sib_names = {p.name.lower() for p in resolved_src.parent.iterdir() if p.is_file()}
                has_sibling_ssl_creator = bool(
                    {"create_ssl.py", "chia_ca.crt", "renewedselfsignedca.conf"} & sib_names
                )
            return _reject(
                TRIAGE_VERDICT_REFUTED_FP,
                "informative_prevented",
                "documented_public_shared_ca_key",
                (
                    f"`{norm_path}` is an intentionally committed public/shared or dev/test CA key "
                    f"(sibling_ssl_tooling={has_sibling_ssl_creator}), not a leaked private credential."
                ),
                excerpt=excerpt,
                src_verified=src_verified,
            )

    # 5. GitHub Actions workflow expression injection grounding
    checks_run.append("gha_workflow_injection_check")
    if (
        not is_runtime_proven
        and (
            "GHA" in rule_up
            or _GHA_WORKFLOW_PATH_RX.search(low_path)
            or "github actions" in title_low
        )
        and src_lines is not None
    ):
        is_fp, r_code, r_expl = _analyze_gha_workflow(src_lines, int(line_number or 1))
        if is_fp:
            return _reject(
                TRIAGE_VERDICT_REFUTED_FP,
                "informative_prevented",
                r_code,
                r_expl,
                excerpt=excerpt,
                src_verified=True,
            )

    # 6. Rust panic / unwrap reachability grounding
    checks_run.append("rust_panic_reachability_check")
    if (
        not is_runtime_proven
        and ("PANIC" in rule_up or cwe_up == "CWE-248")
        and src_lines is not None
    ):
        is_fp, r_code, r_expl = _analyze_rust_panic(src_lines, int(line_number or 1))
        if is_fp:
            return _reject(
                TRIAGE_VERDICT_REFUTED_FP,
                "informative_prevented",
                r_code,
                r_expl,
                excerpt=excerpt,
                src_verified=True,
            )

    # 7. Command / shell / AI prompt injection sink grounding (refutes AISCAN-001 / CWE-77 / CWE-78 false alarms)
    checks_run.append("cmd_and_prompt_sink_grounding")
    is_cmd_or_ai_claim = bool(
        rule_up.startswith("AISCAN")
        or "aiscan" in scanner_low
        or cwe_up in ("CWE-77", "CWE-78")
        or "ai risk finding" in title_low
    )
    if not is_runtime_proven and is_cmd_or_ai_claim and not _GHA_WORKFLOW_PATH_RX.search(low_path) and src_lines is not None:
        l_idx = max(0, min(len(src_lines) - 1, int(line_number or 1) - 1))
        win_txt = "\n".join(src_lines[max(0, l_idx - 12) : min(len(src_lines), l_idx + 13)])
        if not _REAL_CMD_OR_PROMPT_SINK_RX.search(win_txt):
            return _reject(
                TRIAGE_VERDICT_REFUTED_FP,
                "informative_prevented",
                "no_command_or_prompt_sink_at_location",
                (
                    f"Source inspection of `{norm_path}:{line_number}` (±12 lines) found ZERO shell, "
                    f"subprocess, eval, or LLM-prompt execution sink matching `{rule_id}` ({cwe_up})."
                ),
                excerpt=excerpt,
                src_verified=True,
            )

    # 8. Fail-open local config default helper grounding (`INV-RULE5-FAIL-OPEN` / `CWE-636`)
    checks_run.append("fail_open_config_default_check")
    if not is_runtime_proven and ("FAIL-OPEN" in rule_up or cwe_up == "CWE-636") and src_lines is not None:
        file_txt = "\n".join(src_lines)
        l_idx = max(0, min(len(src_lines) - 1, int(line_number or 1) - 1))
        win_txt = "\n".join(src_lines[max(0, l_idx - 15) : min(len(src_lines), l_idx + 15)])
        if _ENOENT_DEFAULT_CATCH_RX.search(win_txt) and not _AUTH_SECURITY_BOUNDARY_RX.search(file_txt):
            return _reject(
                TRIAGE_VERDICT_REFUTED_FP,
                "informative_prevented",
                "local_config_enoent_default_not_auth_boundary",
                (
                    f"`{norm_path}:{line_number}` only returns a default boolean on missing local config "
                    f"(`ENOENT`/`FileNotFoundError`) and rethrows other errors; no authentication or authorization boundary is present."
                ),
                excerpt=excerpt,
                src_verified=True,
            )

    # 9. Path traversal in standalone local/dev scripts without remote handler context
    checks_run.append("path_traversal_boundary_check")
    if not is_runtime_proven and (cwe_up == "CWE-22" or "PATH" in rule_up) and any(
        seg in ("tools", "scripts", "bin") for seg in dir_parts
    ):
        return _reject(
            TRIAGE_VERDICT_HARDENING_ONLY,
            "hardening_pr_only",
            "non_boundary_offline_script_path",
            f"`{norm_path}:{line_number}` is inside a developer script directory (`tools/`/`scripts/`), not an externally reachable endpoint.",
            excerpt=excerpt,
            src_verified=src_verified,
        )

    # 10. Crypto hex test vectors / Rust #[cfg(test)] assertions / blockchain fixtures triggering PHI-HIPAA-* rules
    checks_run.append("phi_crypto_hex_or_test_fixture_check")
    is_phi_claim = bool(
        rule_up.startswith("PHI-")
        or cwe_up == "CWE-359"
        or "phiscanner" in scanner_low
        or "phi" in scanner_low
        or "hipaa phi" in title_low
    )
    if not is_runtime_proven and is_phi_claim:
        if _PHI_BLOCKCHAIN_FIXTURE_PATH_RX.search(low_path):
            return _reject(
                TRIAGE_VERDICT_REFUTED_FP,
                "informative_prevented",
                "phi_blockchain_test_fixture_fp",
                f"`{norm_path}:{line_number}` is a blockchain/generator test fixture whose numeric amounts/hashes falsely match PHI/PAN regexes.",
                excerpt=excerpt,
                src_verified=src_verified,
            )
        if src_lines is not None:
            l_idx = max(0, min(len(src_lines) - 1, int(line_number or 1) - 1))
            target_ln = src_lines[l_idx]
            win_txt = "\n".join(src_lines[max(0, l_idx - 3) : min(len(src_lines), l_idx + 4)])
            in_rust_test = low_path.endswith(".rs") and _is_inside_rust_test(src_lines, int(line_number or 1))
            has_crypto_hex = bool(_PHI_CRYPTO_HEX_LITERAL_RX.search(target_ln) or _PHI_CRYPTO_HEX_LITERAL_RX.search(win_txt))
            if in_rust_test or has_crypto_hex:
                return _reject(
                    TRIAGE_VERDICT_REFUTED_FP,
                    "informative_prevented",
                    "phi_crypto_hex_or_test_vector_fp",
                    (
                        f"Source inspection of `{norm_path}:{line_number}` confirmed a cryptographic hex literal "
                        f"or Rust test assertion (`in_rust_test={in_rust_test}`, `crypto_hex={has_crypto_hex}`), not real HIPAA PHI."
                    ),
                    excerpt=excerpt,
                    src_verified=True,
                )

    # 11. Self-minted JWT decode & client-side/informational token metadata decode
    checks_run.append("jwt_unverified_decode_grounding")
    is_jwt_claim = bool(
        "MISSING-CLAIM" in rule_up
        or "JWT" in rule_up
        or cwe_up in ("CWE-345", "CWE-347")
    )
    if not is_runtime_proven and is_jwt_claim and src_lines is not None:
        is_fp, r_code, r_expl = _analyze_jwt_unverified_decode(src_lines, int(line_number or 1), norm_path)
        if is_fp:
            return _reject(
                TRIAGE_VERDICT_REFUTED_FP,
                "informative_prevented",
                r_code,
                r_expl,
                excerpt=excerpt,
                src_verified=True,
            )

    # 12. Non-path string prefix `.startswith(...)` checks without filesystem sinks
    checks_run.append("non_path_string_startswith_check")
    if not is_runtime_proven and (cwe_up == "CWE-22" or "UNCANONICAL-PATH" in rule_up or "PATH" in rule_up) and src_lines is not None:
        is_fp, r_code, r_expl = _analyze_non_path_startswith(src_lines, int(line_number or 1), norm_path)
        if is_fp:
            return _reject(
                TRIAGE_VERDICT_REFUTED_FP,
                "informative_prevented",
                r_code,
                r_expl,
                excerpt=excerpt,
                src_verified=True,
            )

    # 13. Parameterized SQLAlchemy ORM `select()` / `.where()` query passed to `.execute(...)`
    checks_run.append("parameterized_orm_select_check")
    if (
        not is_runtime_proven
        and ("XFLOW" in rule_up or "MANTIS-0DAY-XFLOW" in rule_up or cwe_up in ("CWE-89", "CWE-668"))
        and src_lines is not None
    ):
        is_fp, r_code, r_expl = _analyze_parameterized_orm_select(src_lines, int(line_number or 1), norm_path)
        if is_fp:
            return _reject(
                TRIAGE_VERDICT_REFUTED_FP,
                "informative_prevented",
                r_code,
                r_expl,
                excerpt=excerpt,
                src_verified=True,
            )

    # 14. Fast-path `content_length` skip guard in logging middleware (zero allocation/read sinks)
    checks_run.append("content_length_skip_guard_check")
    if (
        not is_runtime_proven
        and ("UNBOUNDED-NUMERIC" in rule_up or "BOUNDS" in rule_up or cwe_up in ("CWE-1284", "CWE-400", "CWE-770"))
        and src_lines is not None
    ):
        is_fp, r_code, r_expl = _analyze_content_length_skip_guard(src_lines, int(line_number or 1), norm_path)
        if is_fp:
            return _reject(
                TRIAGE_VERDICT_REFUTED_FP,
                "informative_prevented",
                r_code,
                r_expl,
                excerpt=excerpt,
                src_verified=True,
            )

    # 15. Pydantic response model `extra = "allow"` with zero LLM/template sinks
    checks_run.append("pydantic_extra_allow_check")
    if (
        not is_runtime_proven
        and ("STRUCTURED-OUTPUT" in rule_up or "GRAMMAR-INJECTION" in rule_up)
        and src_lines is not None
    ):
        is_fp, r_code, r_expl = _analyze_pydantic_extra_allow_fp(src_lines, int(line_number or 1), norm_path)
        if is_fp:
            return _reject(
                TRIAGE_VERDICT_REFUTED_FP,
                "informative_prevented",
                r_code,
                r_expl,
                excerpt=excerpt,
                src_verified=True,
            )

    # 16. Kubernetes CSI Go driver error log mentioning missing `CAP_SYS_ADMIN` on storage ioctl EPERM/EACCES
    checks_run.append("csi_cap_sys_admin_log_check")
    if (
        not is_runtime_proven
        and ("SANDBOX-ESCAPE" in rule_up or "CAP_SYS_ADMIN" in title_low.upper())
        and src_lines is not None
    ):
        is_fp, r_code, r_expl = _analyze_csi_cap_sys_admin_log_fp(src_lines, int(line_number or 1), norm_path)
        if is_fp:
            return _reject(
                TRIAGE_VERDICT_REFUTED_FP,
                "informative_prevented",
                r_code,
                r_expl,
                excerpt=excerpt,
                src_verified=True,
            )

    # 17. Protocol RPC numeric opcode enum (`ApiKey == apiKeyApiVersions`) flagged as non-constant-time secret
    checks_run.append("protocol_opcode_apikey_check")
    if (
        not is_runtime_proven
        and ("NON-CT-SECRET" in rule_up or cwe_up == "CWE-208")
        and src_lines is not None
    ):
        is_fp, r_code, r_expl = _analyze_protocol_opcode_apikey_fp(src_lines, int(line_number or 1), norm_path)
        if is_fp:
            return _reject(
                TRIAGE_VERDICT_REFUTED_FP,
                "informative_prevented",
                r_code,
                r_expl,
                excerpt=excerpt,
                src_verified=True,
            )

    # 18. Read-only `@mcp.resource(...)` static documentation handler flagged by MANTIS desync heuristic
    checks_run.append("static_mcp_resource_doc_check")
    if (
        not is_runtime_proven
        and ("MANTIS-0DAY-DESYNC" in rule_up or "DESYNC" in rule_up)
        and src_lines is not None
    ):
        is_fp, r_code, r_expl = _analyze_static_mcp_resource_doc_fp(src_lines, int(line_number or 1), norm_path)
        if is_fp:
            return _reject(
                TRIAGE_VERDICT_REFUTED_FP,
                "informative_prevented",
                r_code,
                r_expl,
                excerpt=excerpt,
                src_verified=True,
            )

    # 19. Kubernetes CNI/CSI/DaemonSet infrastructure YAML or non-AI manifest flagged by Arxiv AI sandbox rules
    checks_run.append("k8s_infra_cni_manifest_check")
    if not is_runtime_proven and (
        "SANDBOX-ESCAPE" in rule_up
        or rule_up.startswith(("ARXIV-AI-02-", "ARXIV-AI_SEC-", "ARXIV-APP_CO-"))
    ):
        is_fp, r_code, r_expl = _analyze_k8s_infra_cni_manifest_fp(
            src_lines or [], int(line_number or 1), norm_path, rule_up
        )
        if is_fp:
            return _reject(
                TRIAGE_VERDICT_REFUTED_FP,
                "informative_prevented",
                r_code,
                r_expl,
                excerpt=excerpt,
                src_verified=src_verified,
            )

    # 20. Networking hardware MAC address (`eni`, `macAddr`) flagged as non-constant-time HMAC secret
    checks_run.append("network_mac_address_check")
    if (
        not is_runtime_proven
        and ("NON-CT-SECRET" in rule_up or cwe_up == "CWE-208")
        and src_lines is not None
    ):
        is_fp, r_code, r_expl = _analyze_network_mac_address_fp(src_lines, int(line_number or 1), norm_path)
        if is_fp:
            return _reject(
                TRIAGE_VERDICT_REFUTED_FP,
                "informative_prevented",
                r_code,
                r_expl,
                excerpt=excerpt,
                src_verified=True,
            )

    # 21. Rudra Rust post-init `set_len` & `*const Atomic*` pinned handle FPs
    checks_run.append("rudra_unsafe_rust_check")
    if not is_runtime_proven and ("RUDRA" in rule_up or "UNSAFE-RUST" in rule_up) and src_lines is not None:
        is_fp, r_code, r_expl = _analyze_rudra_unsafe_rust_fp(src_lines, int(line_number or 1), norm_path, title_low)
        if is_fp:
            return _reject(
                TRIAGE_VERDICT_REFUTED_FP,
                "informative_prevented",
                r_code,
                r_expl,
                excerpt=excerpt,
                src_verified=True,
            )

    # 22. Internal non-boundary `debug_assert!` & async Tokio/Go socket event-loops -> hardening_pr_only
    checks_run.append("debug_assert_and_async_io_loop_check")
    if (
        not is_runtime_proven
        and ("DEBUG-ASSERT" in rule_up or "UNBOUNDED-LOOP" in rule_up)
        and src_lines is not None
    ):
        is_hardening, r_code, r_expl = _analyze_debug_assert_or_async_io_loop_fp(
            src_lines, int(line_number or 1), norm_path, rule_up
        )
        if is_hardening:
            return _reject(
                TRIAGE_VERDICT_HARDENING_ONLY,
                "hardening_pr_only",
                r_code,
                r_expl,
                excerpt=excerpt,
                src_verified=True,
            )

    # 23. Generic C/C++/Rust crypto/TLS FFI static warnings (`s2n-tls`, `s2n-quic`, boringssl/openssl wrappers)
    #     lacking untrusted-input reachability across a network boundary -> hardening_pr_only
    checks_run.append("crypto_tls_ffi_non_boundary_check")
    if not is_runtime_proven:
        is_crypto_fp, r_code, r_expl = _analyze_crypto_tls_ffi_non_boundary(
            src_lines,
            int(line_number or 1),
            norm_path,
            rule_up,
            cwe_up,
            title_low,
            evidence,
            description,
        )
        if is_crypto_fp:
            return _reject(
                TRIAGE_VERDICT_HARDENING_ONLY,
                "hardening_pr_only",
                r_code,
                r_expl,
                excerpt=excerpt,
                src_verified=src_verified,
            )

    # 24. Out-of-scope bundled stdlib/gems or non-prod OSS repos when program metadata excludes them
    checks_run.append("program_asset_scope_and_bundled_gem_check")
    if not is_runtime_proven:
        eff_prog_meta = dict(program_meta or {})
        if program_handle and "handle" not in eff_prog_meta:
            eff_prog_meta["handle"] = program_handle
        if policy_text and "policy_text" not in eff_prog_meta:
            eff_prog_meta["policy_text"] = policy_text
        synth_finding = {
            "rule_id": rule_id,
            "title": title,
            "cwe": cwe,
            "scanner": scanner,
            "file_path": file_path,
            "description": description,
            "evidence": evidence,
            "program_handle": program_handle,
        }
        try:
            from engine.asset_scope_gate import AssetScopeGate

            bundled_hit = AssetScopeGate.check_bundled_gem_exclusion(synth_finding, eff_prog_meta)
            if bundled_hit is not None:
                return _reject(
                    TRIAGE_VERDICT_REFUTED_FP,
                    "informative_prevented",
                    "out_of_scope_bundled_gem_or_stdlib",
                    (
                        f"`{norm_path}` maps to excluded bundled gem/stdlib `{bundled_hit.get('matched_gem')}` "
                        f"under program `{program_handle}`."
                    ),
                    excerpt=excerpt,
                    src_verified=src_verified,
                )
            oss_hit = AssetScopeGate.check_oss_dev_framework_exclusion(synth_finding, eff_prog_meta)
            if oss_hit is not None:
                return _reject(
                    TRIAGE_VERDICT_REFUTED_FP,
                    "informative_prevented",
                    "out_of_scope_oss_dev_framework",
                    f"`{norm_path}` is an open-source dev/research framework outside production program scope (`{program_handle}`).",
                    excerpt=excerpt,
                    src_verified=src_verified,
                )
        except Exception:
            pass

        oos_assets = [str(x).strip().lower() for x in (eff_prog_meta.get("out_of_scope_assets") or eff_prog_meta.get("excluded_repos") or []) if str(x).strip()]
        repo_name_low = Path(repo_path).name.lower() if repo_path else ""
        if oos_assets and any(
            oos in low_path or (repo_name_low and oos.rstrip("/").endswith(repo_name_low))
            for oos in oos_assets
        ):
            return _reject(
                TRIAGE_VERDICT_REFUTED_FP,
                "informative_prevented",
                "out_of_scope_program_metadata_exclusion",
                f"`{norm_path}` is explicitly excluded by program metadata (`out_of_scope_assets`) for `{program_handle}`.",
                excerpt=excerpt,
                src_verified=src_verified,
            )

    # 25. Explicitly documented tradeoffs (`SECURITY.md` / threat model notes / inline disclaimers)
    checks_run.append("documented_security_tradeoff_check")
    if not is_runtime_proven:
        is_tradeoff, r_code, r_expl = _analyze_documented_security_tradeoff(
            repo_path=repo_path,
            src_lines=src_lines,
            line_number=int(line_number or 1),
            norm_path=norm_path,
            title=title,
            evidence=evidence,
            description=description,
        )
        if is_tradeoff:
            return _reject(
                TRIAGE_VERDICT_HARDENING_ONLY,
                "hardening_pr_only",
                r_code,
                r_expl,
                excerpt=excerpt,
                src_verified=src_verified,
            )

    # Passed all deterministic refutation checks!
    if is_runtime_proven and bool(submission_eligible):
        return DraftTriageResult(
            draft_id=draft_id,
            program_handle=program_handle,
            rule_id=rule_id,
            file_path=file_path,
            line_number=int(line_number or 1),
            verdict=TRIAGE_VERDICT_PASSED_COMPLETED,
            target_ticket_state="ready_to_submit",
            reason_code="triage_passed_completed_runtime_proven",
            explanation=(
                f"Passed all {len(checks_run)} deterministic source-grounded triage checks with "
                "PROVEN_RUNTIME evidence and zero submission-gate violations."
            ),
            evidence_excerpt=excerpt[:240],
            source_verified=src_verified,
            checks_run=checks_run,
        )

    return DraftTriageResult(
        draft_id=draft_id,
        program_handle=program_handle,
        rule_id=rule_id,
        file_path=file_path,
        line_number=int(line_number or 1),
        verdict=TRIAGE_VERDICT_PASSED_NEEDS_LIVE_POC,
        target_ticket_state="needs_live_poc",
        reason_code="triage_passed_needs_live_runtime_poc",
        explanation=(
            f"Passed all {len(checks_run)} deterministic triage checks as an actionable production "
            f"candidate (epistemic={ep_up}); requires Level 3 live runtime PoC before HackerOne submission."
        ),
        evidence_excerpt=excerpt[:240],
        source_verified=src_verified,
        checks_run=checks_run,
    )


def _extract_file_and_line_from_draft_obj(draft: Any) -> Tuple[str, int]:
    """Extracts the most specific relative/absolute file path and line number from a HackerOneReportDraft."""
    vuln_info = str(getattr(draft, "vulnerability_information", "") or "")
    m_asset = re.search(r"-\s+\*\*Asset / File\*\*:\s*`([^`]+?)(?::(\d+))?`", vuln_info)
    if m_asset:
        return m_asset.group(1).strip(), int(m_asset.group(2) or 1)
    asset = str(getattr(draft, "asset_identifier", "") or "").strip()
    m_col = re.match(r"^(.+?):(\d+)$", asset)
    if m_col:
        return m_col.group(1).strip(), int(m_col.group(2))
    return asset, 1


def triage_hackerone_draft(
    draft: Any,
    *,
    repo_path: Optional[Union[str, Path]] = None,
    search_repos: Sequence[Union[str, Path]] = (),
    ticket_store: Optional[Any] = None,
    archive_fp_markdown: bool = True,
    reports_dir: Union[str, Path] = "reports",
) -> DraftTriageResult:
    """
    Triages a `HackerOneReportDraft` object, updates its SQLite ticket state when refuted,
    and optionally archives confirmed FP Markdown drafts into `reports/hackerone/triaged_out/`
    (lossless — never deleted).
    """
    file_path, line_num = _extract_file_and_line_from_draft_obj(draft)
    res = triage_draft_candidate(
        draft_id=str(getattr(draft, "draft_id", "") or ""),
        program_handle=str(getattr(draft, "program_handle", "") or ""),
        rule_id=str(getattr(draft, "source_rule_id", "") or ""),
        title=str(getattr(draft, "title", "") or ""),
        cwe=str(getattr(draft, "weakness_cwe", "") or ""),
        scanner=str(getattr(draft, "source_scanner", "") or ""),
        file_path=file_path,
        line_number=line_num,
        epistemic_status=str(getattr(draft, "epistemic_status", "") or EpistemicStatus.UNRESOLVED.value),
        submission_eligible=bool(getattr(draft, "submission_eligible", False)),
        evidence=str(getattr(draft, "vulnerability_information", "") or "")[:1500],
        description=str(getattr(draft, "impact", "") or "")[:800],
        repo_path=repo_path,
        search_repos=search_repos,
        reports_dir=reports_dir,
    )
    if res.is_rejected:
        _apply_rejection_actions(
            res,
            markdown_path=str(getattr(draft, "markdown_path", "") or ""),
            ticket_store=ticket_store,
            archive_fp_markdown=archive_fp_markdown,
        )
    return res


def _apply_rejection_actions(
    res: DraftTriageResult,
    *,
    markdown_path: str = "",
    ticket_store: Optional[Any] = None,
    archive_fp_markdown: bool = True,
) -> None:
    """Losslessly transitions ticket state and archives refuted FP Markdown out of active drafts."""
    if ticket_store is not None and res.draft_id:
        try:
            if ticket_store.get_ticket(res.draft_id) is not None:
                ticket_store.transition_state(
                    res.draft_id,
                    res.target_ticket_state,
                    reason=f"auto_triage:{res.reason_code}: {res.explanation[:220]}",
                    actor="autonomous_triage",
                )
        except Exception:
            pass

    if archive_fp_markdown and markdown_path:
        src_md = Path(markdown_path)
        if src_md.is_file() and src_md.parent.name.lower() != "triaged_out":
            try:
                archive_dir = src_md.parent / "triaged_out"
                archive_dir.mkdir(parents=True, exist_ok=True)
                dest_md = archive_dir / src_md.name
                banner = (
                    f"> **[AUTO-TRIAGED OUT — DO NOT SUBMIT TO HACKERONE]**  \n"
                    f"> - **Verdict**: `{res.verdict}` (`ticket_state={res.target_ticket_state}`)  \n"
                    f"> - **Reason**: `{res.reason_code}`  \n"
                    f"> - **Source Verified**: `{res.source_verified}`  \n"
                    f"> - **Explanation**: {res.explanation}  \n"
                    f"> - **Triaged At**: `{res.triaged_at}`\n\n"
                )
                orig_text = src_md.read_text(encoding="utf-8", errors="replace")
                if "[AUTO-TRIAGED OUT — DO NOT SUBMIT TO HACKERONE]" not in orig_text:
                    dest_md.write_text(banner + orig_text, encoding="utf-8")
                else:
                    shutil.copy2(src_md, dest_md)
                src_md.unlink(missing_ok=True)
                res.archived_path = str(dest_md)
            except OSError:
                pass


def parse_markdown_draft_metadata(md_path: Union[str, Path]) -> Dict[str, Any]:
    """Parses structured header metadata from a local RFCHunt HackerOne Markdown draft."""
    p = Path(md_path)
    text = p.read_text(encoding="utf-8", errors="replace") if p.is_file() else ""
    title_m = re.search(r"(?m)^#\s+(.+)$", text)
    prog_m = re.search(r"-\s+\*\*HackerOne Program\*\*:\s*`([^`]+)`", text)
    cwe_m = re.search(r"-\s+\*\*Weakness\*\*:\s*`([^`]+)`", text)
    ep_m = re.search(r"-\s+\*\*Epistemic Status\*\*:\s*`([^`]+)`", text)
    gate_m = re.search(r"-\s+\*\*Zero-Violation Submission Gate\*\*:\s*`can_submit=(True|False)`", text)
    asset_file_m = re.search(r"-\s+\*\*Asset / File\*\*:\s*`([^`]+?)(?::(\d+))?`", text)
    asset_fallback_m = re.search(r"-\s+\*\*Asset\*\*:\s*`([^`]+?)(?::(\d+))?`", text)
    det_m = re.search(r"detected by\s*`([^`]+)`\s*/\s*`([^`]+)`", text)

    file_path = ""
    line_num = 1
    if asset_file_m:
        file_path = asset_file_m.group(1).strip()
        line_num = int(asset_file_m.group(2) or 1)
    elif asset_fallback_m:
        file_path = asset_fallback_m.group(1).strip()
        line_num = int(asset_fallback_m.group(2) or 1)

    prog_handle = prog_m.group(1).strip() if prog_m else ""
    # Reconstruct deterministic draft_id from filename suffix (`<program>_<rule>_<fp8>.md`) if present
    draft_id = ""
    fn_m = re.match(r"^([A-Za-z0-9_-]+)_([A-Za-z0-9_.-]+)_([0-9a-f]{8})\.md$", p.name, re.IGNORECASE)
    if fn_m and prog_handle:
        draft_id = f"H1-{prog_handle.upper()}-{fn_m.group(3).upper()}"

    return {
        "draft_id": draft_id,
        "program_handle": prog_handle,
        "title": title_m.group(1).strip() if title_m else p.stem,
        "cwe": cwe_m.group(1).strip() if cwe_m else "",
        "epistemic_status": ep_m.group(1).strip() if ep_m else EpistemicStatus.UNRESOLVED.value,
        "submission_eligible": bool(gate_m and gate_m.group(1) == "True"),
        "file_path": file_path,
        "line_number": line_num,
        "scanner": det_m.group(1).strip() if det_m else "",
        "rule_id": det_m.group(2).strip() if det_m else (fn_m.group(2) if fn_m else ""),
        "markdown_path": str(p),
        "is_autohunt_generated": bool(prog_m and det_m),
    }


def triage_existing_markdown_drafts(
    drafts_dir: Union[str, Path],
    *,
    program_handle: Optional[str] = None,
    search_repos: Sequence[Union[str, Path]] = (),
    ticket_store: Optional[Any] = None,
    archive_fp_markdown: bool = True,
    autohunt_generated_only: bool = True,
    reports_dir: Optional[Union[str, Path]] = None,
) -> Dict[str, Any]:
    """
    Scans and triages existing local Markdown drafts in `drafts_dir` (non-recursive; ignores
    `triaged_out/`). Refuted FPs are losslessly archived to `triaged_out/` and updated in SQLite.
    """
    root = Path(drafts_dir)
    eff_reports_dir: Union[str, Path] = (
        reports_dir
        if reports_dir is not None
        else (root.parent if root.name.lower() == "hackerone" else "reports")
    )
    if not root.is_dir():
        return {
            "status": "no_drafts_dir",
            "total_evaluated": 0,
            "passed_completed": 0,
            "passed_needs_live_poc": 0,
            "refuted_fp": 0,
            "hardening_only": 0,
            "results": [],
        }

    results: List[DraftTriageResult] = []
    prog_low = str(program_handle or "").strip().lower()
    for md_file in sorted(root.glob("*.md")):
        meta = parse_markdown_draft_metadata(md_file)
        if autohunt_generated_only and not meta["is_autohunt_generated"]:
            continue
        if prog_low and meta["program_handle"].lower() != prog_low:
            continue
        res = triage_draft_candidate(
            draft_id=meta["draft_id"],
            program_handle=meta["program_handle"],
            rule_id=meta["rule_id"],
            title=meta["title"],
            cwe=meta["cwe"],
            scanner=meta["scanner"],
            file_path=meta["file_path"],
            line_number=meta["line_number"],
            epistemic_status=meta["epistemic_status"],
            submission_eligible=meta["submission_eligible"],
            search_repos=search_repos,
            reports_dir=eff_reports_dir,
        )
        if res.is_rejected:
            _apply_rejection_actions(
                res,
                markdown_path=str(md_file),
                ticket_store=ticket_store,
                archive_fp_markdown=archive_fp_markdown,
            )
        results.append(res)

    return {
        "status": "completed",
        "total_evaluated": len(results),
        "passed_completed": sum(1 for r in results if r.verdict == TRIAGE_VERDICT_PASSED_COMPLETED),
        "passed_needs_live_poc": sum(1 for r in results if r.verdict == TRIAGE_VERDICT_PASSED_NEEDS_LIVE_POC),
        "refuted_fp": sum(1 for r in results if r.verdict == TRIAGE_VERDICT_REFUTED_FP),
        "hardening_only": sum(1 for r in results if r.verdict == TRIAGE_VERDICT_HARDENING_ONLY),
        "results": [r.to_dict() for r in results],
    }


def triage_stale_sql_tickets(
    ticket_store: Any,
    *,
    program_handle: Optional[str] = None,
    search_repos: Sequence[Union[str, Path]] = (),
    states: Sequence[str] = ("needs_live_poc", "draft_local"),
    limit: int = 100,
    reports_dir: Union[str, Path] = "reports",
) -> Dict[str, Any]:
    """
    Audits existing SQLite tickets in `states` against deterministic source/path triage rules
    (including test-fixture PHI false positives like `pool-2-1-0.txt` / `block-e5002df2.txt`)
    and transitions confirmed false positives to `informative_prevented` / `hardening_pr_only`.
    """
    if ticket_store is None:
        return {"status": "no_ticket_store", "evaluated": 0, "transitioned": 0}
    evaluated = 0
    transitioned = 0
    details: List[Dict[str, Any]] = []
    phi_fixture_rx = re.compile(
        r"(?:exposed\s+hipaa\s+phi|phi\s*\((?:pan|npi|ssn)\))",
        re.IGNORECASE,
    )
    fixture_file_rx = re.compile(
        r"(?:^|/)(?:generator[-_]tests?|tests?|fixtures?|testdata|pool-\d|block-[0-9a-f]{6,})",
        re.IGNORECASE,
    )
    for st in states:
        try:
            rows = ticket_store.list_tickets(program_handle=program_handle, state=st, limit=limit)
        except Exception:
            continue
        for row in rows:
            did = str(row.get("draft_id") or "").strip()
            if not did:
                continue
            evaluated += 1
            title = str(row.get("title") or "")
            asset = str(row.get("asset_identifier") or "")
            asset_path, asset_line = _split_asset_path_and_line(asset)
            md_path = str(row.get("local_markdown_path") or "")
            resolved_md = Path(md_path) if md_path else None
            if resolved_md is not None and not resolved_md.is_file():
                triaged_cand = resolved_md.parent / "triaged_out" / resolved_md.name
                if triaged_cand.is_file():
                    resolved_md = triaged_cand
            if resolved_md is not None and resolved_md.is_file():
                try:
                    md_meta = parse_markdown_draft_metadata(resolved_md)
                    if md_meta.get("file_path"):
                        asset_path = str(md_meta["file_path"])
                        asset_line = int(md_meta.get("line_number") or asset_line)
                except Exception:
                    pass
            asset_norm = asset_path.replace("\\", "/")
            rule_id = str(row.get("source_rule_id") or "")
            cwe = str(row.get("weakness_cwe") or "")
            scanner = str(row.get("source_scanner") or "")
            ep = str(row.get("epistemic_status") or EpistemicStatus.UNRESOLVED.value)
            # 1. Catch legacy test-fixture / blockchain-hash / crypto-hex PHI false-positive tickets
            if (
                str(ep).strip().upper() != EpistemicStatus.PROVEN_RUNTIME.value
                and phi_fixture_rx.search(title)
                and (
                    fixture_file_rx.search(asset_norm)
                    or asset_norm.lower().endswith((".txt", ".hex", ".clsp"))
                    or _PHI_CRYPTO_RUST_BASENAME_RX.search(asset_norm)
                )
            ):
                try:
                    ticket_store.transition_state(
                        did,
                        "informative_prevented",
                        reason="auto_triage:legacy_test_fixture_phi_fp",
                        actor="autonomous_triage",
                    )
                    transitioned += 1
                    details.append({"draft_id": did, "reason_code": "legacy_test_fixture_phi_fp"})
                except Exception:
                    pass
                continue
            # 2. Run standard source-grounded candidate triage
            res = triage_draft_candidate(
                draft_id=did,
                program_handle=str(row.get("program_handle") or ""),
                rule_id=rule_id,
                title=title,
                cwe=cwe,
                scanner=scanner,
                file_path=asset_path,
                line_number=asset_line,
                epistemic_status=ep,
                submission_eligible=False,
                search_repos=search_repos,
                reports_dir=reports_dir,
            )
            if res.is_rejected:
                try:
                    ticket_store.transition_state(
                        did,
                        res.target_ticket_state,
                        reason=f"auto_triage:{res.reason_code}",
                        actor="autonomous_triage",
                    )
                    transitioned += 1
                    details.append({"draft_id": did, "reason_code": res.reason_code})
                except Exception:
                    pass
    return {
        "status": "completed",
        "evaluated": evaluated,
        "transitioned": transitioned,
        "details": details,
    }


__all__ = [
    "DraftTriageResult",
    "TRIAGE_VERDICT_HARDENING_ONLY",
    "TRIAGE_VERDICT_PASSED_COMPLETED",
    "TRIAGE_VERDICT_PASSED_NEEDS_LIVE_POC",
    "TRIAGE_VERDICT_REFUTED_FP",
    "parse_markdown_draft_metadata",
    "triage_draft_candidate",
    "triage_existing_markdown_drafts",
    "triage_hackerone_draft",
    "triage_stale_sql_tickets",
]
