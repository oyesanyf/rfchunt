"""
Differential Fuzzing From Formal Specs (`engine/formal_diff_fuzzer.py`).
=======================================================================

Wave 1C (Upgrade 5) of the Formal Methods Bounty-Multiplier Plan:
Generates concrete spec-rejected test cases directly from RFCHunt's formal
verification oracles (Lean 4 `RFCHunt.HttpFramingOracle.strictRfc9112`,
Z3 + AFP JWT/OIDC RFC 7519 invariants, F*/HACL* crypto bounds, and
Dafny/Lean 4 path confinement invariants) and replays them against local
target parsers/verifiers/normalizers.

Whenever a formal spec mandates rejection and the target implementation
accepts the input without error (or returns an escaping path), the fuzzer
emits a `DiffDiscrepancy` with `epistemic_status="PROVEN_RUNTIME"`,
`poe_level=3`, and `independent_oracle_id="formal_spec_diff_fuzzer"`, and
can optionally certify the finding via `PatchDeltaReproducerVerifier`
(fail-before-fix / pass-after-fix) inside an isolated temporary workspace.

Safety Invariants:
  - Strictly offline / local-repo / loopback by default.
  - Non-loopback remote hosts/URLs without `authorized=True` fail closed
    (`status="blocked_unauthorized_remote"`, `discrepancies=[]`) with zero
    network traffic.
  - All subprocesses use `shell=False` and Windows `CREATE_NO_WINDOW`
    (`0x08000000`) + `STARTUPINFO(STARTF_USESHOWWINDOW, SW_HIDE)` with
    `timeout=None` by default.
"""

from __future__ import annotations

import ast
import asyncio
import base64
from dataclasses import asdict, dataclass, field
import hashlib
import hmac
import importlib.util
import inspect
import ipaddress
import json
import os
from pathlib import Path, PurePosixPath
import posixpath
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import textwrap
import time
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple, Union
import urllib.error
import urllib.parse
import urllib.request

try:
    import z3  # type: ignore

    _HAS_Z3 = True
except ImportError:
    z3 = None
    _HAS_Z3 = False

from engine.z3_lock import with_z3_lock

try:
    from engine.evidence_verifiers import PatchDeltaReproducerVerifier
except ImportError:
    _repo_root = Path(__file__).resolve().parent.parent
    if str(_repo_root) not in sys.path:
        sys.path.insert(0, str(_repo_root))
    from engine.evidence_verifiers import PatchDeltaReproducerVerifier

try:
    from engine.host_containment import get_silent_subprocess_kwargs, silent_subprocess_run
except ImportError:
    get_silent_subprocess_kwargs = None  # type: ignore[assignment]
    silent_subprocess_run = None  # type: ignore[assignment]


CREATE_NO_WINDOW: int = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
STARTF_USESHOWWINDOW: int = getattr(subprocess, "STARTF_USESHOWWINDOW", 0x00000001)
SW_HIDE: int = getattr(subprocess, "SW_HIDE", 0)

SUITE_RFC9112 = "rfc9112_http_framing"
SUITE_JWT_OIDC = "jwt_oidc_protocol"
SUITE_CRYPTO_HACL = "crypto_hacl_bounds"
SUITE_PATH_URI = "path_uri_normalization"

ALL_SUITES: Tuple[str, ...] = (
    SUITE_RFC9112,
    SUITE_JWT_OIDC,
    SUITE_CRYPTO_HACL,
    SUITE_PATH_URI,
)

_SKIP_DIRS = frozenset({
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "tests",
    "test",
    "__tests__",
    "__mocks__",
    "__fixtures__",
    "fixtures",
    "coverage",
    ".next",
    ".nuxt",
    ".turbo",
    ".cache",
    "storybook-static",
    "out",
    "vendor",
    "benchmarks",
    "bench",
    "runs",
    "reports",
    "dist",
    "build",
    "target",
    ".pytest_cache",
    ".mypy_cache",
})

_PYTHON_EXTS = frozenset({".py"})
_JS_TS_EXTS = frozenset({".js", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"})

_LOCAL_EXTS = frozenset({
    ".py",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".mjs",
    ".cjs",
    ".mts",
    ".cts",
    ".json",
    ".txt",
    ".md",
    ".yaml",
    ".yml",
    ".toml",
    ".db",
    ".sqlite",
    ".fst",
    ".fsti",
    ".lean",
    ".dfy",
})

_HACL_SPECS_DIR = Path(__file__).resolve().parent.parent / "tools" / "hacl-star" / "specs"

# Internal caches (never serialized in dataclass fields) to preserve exact
# payload objects and callable source for PatchDeltaReproducerVerifier pairing.
_CASE_PAYLOAD_CACHE: Dict[Tuple[str, str, str], Any] = {}
_CALLABLE_SOURCE_CACHE: Dict[Tuple[str, str], str] = {}
_CALLABLE_EXPECTS_ROOT_CACHE: Dict[Tuple[str, str], bool] = {}


# =============================================================================
# Silent Subprocess Helper (Zero Popups, shell=False, timeout=None default)
# =============================================================================

def _build_silent_kwargs(**overrides: Any) -> Dict[str, Any]:
    if get_silent_subprocess_kwargs is not None:
        return get_silent_subprocess_kwargs(**overrides)
    kwargs: Dict[str, Any] = {
        "stdin": subprocess.DEVNULL,
        "shell": False,
    }
    kwargs.update(overrides)
    if kwargs.get("text") or kwargs.get("universal_newlines"):
        kwargs.setdefault("encoding", "utf-8")
        kwargs.setdefault("errors", "replace")
    if sys.platform == "win32" or os.name == "nt":
        kwargs["shell"] = False
        cf = int(kwargs.get("creationflags") or 0)
        kwargs["creationflags"] = cf | CREATE_NO_WINDOW
        si = kwargs.get("startupinfo")
        startupinfo_cls = getattr(subprocess, "STARTUPINFO", None)
        if si is None and startupinfo_cls is not None:
            si = startupinfo_cls()
        if si is not None:
            si.dwFlags = int(getattr(si, "dwFlags", 0) or 0) | STARTF_USESHOWWINDOW
            si.wShowWindow = SW_HIDE
            kwargs["startupinfo"] = si
    return kwargs


def _run_silent_subprocess(
    cmd: Sequence[str],
    *,
    cwd: Optional[Union[str, Path]] = None,
    env: Optional[Dict[str, str]] = None,
    timeout: Optional[float] = None,
) -> subprocess.CompletedProcess:
    kwargs: Dict[str, Any] = {
        "capture_output": True,
        "text": True,
        "timeout": timeout,
    }
    if cwd is not None:
        kwargs["cwd"] = str(cwd)
    if env is not None:
        kwargs["env"] = env
    if silent_subprocess_run is not None:
        return silent_subprocess_run(list(cmd), **kwargs)
    merged = _build_silent_kwargs(**kwargs)
    return subprocess.run(list(cmd), **merged)


# =============================================================================
# Safety Boundary: Strictly Offline / Local-Repo / Loopback By Default
# =============================================================================

def _is_loopback_host(host: str) -> bool:
    h = (host or "").strip().lower().strip("[]")
    if not h:
        return False
    if h in ("localhost", "localhost.localdomain", "127.0.0.1", "::1"):
        return True
    try:
        ip = ipaddress.ip_address(h)
        return ip.is_loopback
    except ValueError:
        return False


def _is_remote_target(target: Union[str, Path, Callable[..., Any]]) -> bool:
    """
    Returns True if `target` denotes a non-loopback network host or URL.
    Local files, directories, Windows drive paths, `file://` URIs, callables,
    and loopback hosts (127.0.0.1, ::1, localhost) return False.
    """
    if callable(target):
        return False
    if isinstance(target, Path):
        return False

    raw = str(target or "").strip()
    if not raw:
        return False

    # Windows drive path like C:\... or D:/...
    if len(raw) >= 2 and raw[0].isalpha() and raw[1] == ":":
        return False
    if raw.startswith(("/", "./", "../", ".\\", "..\\")):
        return False
    if os.path.exists(raw):
        return False

    parsed = urllib.parse.urlparse(raw)
    scheme = (parsed.scheme or "").lower()
    if scheme == "file":
        return False
    if scheme in ("http", "https", "ws", "wss", "ftp", "ftps", "tcp", "udp", "grpc"):
        return not _is_loopback_host(parsed.hostname or "")
    if "://" in raw:
        return not _is_loopback_host(parsed.hostname or "")

    # Bare IP literal (e.g. "8.8.8.8" or "::1")
    bare_host = raw.split("/", 1)[0]
    host_only = bare_host.rsplit(":", 1)[0] if bare_host.count(":") == 1 else bare_host
    try:
        ip = ipaddress.ip_address(host_only.strip("[]"))
        return not ip.is_loopback
    except ValueError:
        pass

    # Local filename extension check (e.g. nonexistent `foo.py`)
    suffix = Path(bare_host).suffix.lower()
    if suffix in _LOCAL_EXTS:
        return False

    # Bare domain or host:port (e.g. `example.com`, `api.target.org:8443`)
    if re.match(r"^[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+(?::\d+)?(?:/.*)?$", raw):
        return not _is_loopback_host(host_only)
    if re.match(r"^[a-zA-Z0-9-]+:\d+(?:/.*)?$", raw):
        return not _is_loopback_host(host_only)

    return False


# =============================================================================
# Data Structures
# =============================================================================

@dataclass
class DiffSpecCase:
    suite: str
    case_id: str
    spec_origin: str
    spec_verdict: str
    cwe: str
    severity: str
    description: str
    payload: Any
    expected_behavior: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "suite": self.suite,
            "case_id": self.case_id,
            "spec_origin": self.spec_origin,
            "spec_verdict": self.spec_verdict,
            "cwe": self.cwe,
            "severity": self.severity,
            "description": self.description,
            "payload_repr": repr(self.payload),
            "expected_behavior": self.expected_behavior,
        }


@dataclass
class DiffDiscrepancy:
    suite: str
    case_id: str
    spec_origin: str
    cwe: str
    severity: str
    title: str
    target_file: str
    target_symbol: str
    payload_repr: str
    spec_verdict: str
    target_verdict: str
    target_output: str
    epistemic_status: str = "PROVEN_RUNTIME"
    poe_level: int = 3
    independent_oracle_id: str = "formal_spec_diff_fuzzer"
    patch_delta_certified: bool = False
    patch_delta_result: Optional[Dict[str, Any]] = None
    reproducer_code: str = ""
    target_line: int = 0
    taint_source: str = ""
    taint_path: str = ""
    caller_file: str = ""
    caller_line: int = 0
    sink_expression: str = ""

    def to_finding(self) -> Dict[str, Any]:
        is_proven_rt = str(self.epistemic_status or "").strip().upper() == "PROVEN_RUNTIME"
        sink_expr = self.sink_expression or (
            f"{self.target_symbol}({self.payload_repr[:120]})"
            if self.payload_repr
            else f"{self.target_symbol}(...)"
        )
        trace_note = ""
        if self.taint_source:
            trace_note = (
                f" Untrusted external input reaches {self.target_symbol} via "
                f"{self.taint_source} ({self.taint_path or sink_expr})."
            )
        evidence_txt = (
            f"Formal-spec differential fuzzer ({self.spec_origin}) observed "
            f"{self.target_symbol} accepting spec-rejected input '{self.case_id}' "
            f"(output: {self.target_output[:200]}).{trace_note}"
        )
        poc_out = f"{self.target_symbol}({self.payload_repr[:180]}) -> {self.target_output[:200]}"
        poc_tx = (
            f"[{self.independent_oracle_id}] suite={self.suite} case={self.case_id} "
            f"spec={self.spec_verdict} target={self.target_verdict} output={self.target_output[:240]}"
        )
        out: Dict[str, Any] = {
            "finding_id": f"DIFF-{self.suite}-{self.case_id}",
            "rule_id": f"formal_diff_{self.case_id}",
            "title": self.title,
            "cwe": self.cwe,
            "severity": self.severity,
            "file_path": self.target_file,
            "file": self.target_file,
            "function_name": self.target_symbol,
            "symbol": self.target_symbol,
            "suite": self.suite,
            "case_id": self.case_id,
            "spec_origin": self.spec_origin,
            "spec_verdict": self.spec_verdict,
            "target_verdict": self.target_verdict,
            "target_output": self.target_output,
            "payload_repr": self.payload_repr,
            "epistemic_status": self.epistemic_status,
            "poe_level": self.poe_level,
            "poc_verified": is_proven_rt,
            "poc_verified_runtime": is_proven_rt,
            "runtime_poe_verified": is_proven_rt,
            "has_independent_runtime_oracle": is_proven_rt,
            "independent_oracle_id": self.independent_oracle_id,
            "independent_oracles": [self.independent_oracle_id],
            "verification_backend": self.independent_oracle_id,
            "disposition": "CONFIRMED" if is_proven_rt else "UNCONFIRMED",
            "evidence": evidence_txt,
            "summary": evidence_txt,
            "poc_output": poc_out,
            "poc_transcript": poc_tx,
            "patch_delta_certified": self.patch_delta_certified,
            "patch_delta_result": self.patch_delta_result,
            "reproducer_code": self.reproducer_code,
            "taint_source": self.taint_source,
            "taint_path": self.taint_path,
            "caller_file": self.caller_file,
            "caller_line": self.caller_line,
            "sink_expression": sink_expr,
        }
        if self.target_line > 0:
            out["line"] = self.target_line
            out["line_number"] = self.target_line
        return out

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class FormalDiffFuzzReport:
    suite: str
    target: str
    cases_executed: int
    spec_rejections_tested: int
    discrepancies: List[DiffDiscrepancy] = field(default_factory=list)
    patch_delta_certified_count: int = 0
    elapsed_ms: float = 0.0
    status: str = "completed"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "suite": self.suite,
            "target": self.target,
            "cases_executed": self.cases_executed,
            "spec_rejections_tested": self.spec_rejections_tested,
            "discrepancies": [d.to_dict() for d in self.discrepancies],
            "patch_delta_certified_count": self.patch_delta_certified_count,
            "elapsed_ms": self.elapsed_ms,
            "status": self.status,
        }


# =============================================================================
# Suite 1: RFC 9112 HTTP Framing Oracle (1-to-1 with Lean 4 HttpFramingOracle)
# =============================================================================

def strict_rfc9112_verdict(raw_http: Union[bytes, bytearray, str]) -> str:
    """
    Executable Python 1-to-1 mirror of `RFCHunt.HttpFramingOracle.strictRfc9112`
    (`formal/lean4/RFCHunt/HttpFramingOracle.lean`) with RFC 9112 §2.2 / §5.1 /
    §5.2 / §6.3 header syntax validation.

    Returns one of: `"reject400"`, `"accept_chunked"`, or `"accept_cl:<n>"`.
    """
    if isinstance(raw_http, str):
        raw = raw_http.encode("latin-1", errors="replace")
    elif isinstance(raw_http, (bytes, bytearray)):
        raw = bytes(raw_http)
    else:
        return "reject400"

    if not raw:
        return "reject400"

    idx_crlf = raw.find(b"\r\n\r\n")
    idx_lf = raw.find(b"\n\n")
    if idx_crlf != -1 and (idx_lf == -1 or idx_crlf <= idx_lf):
        head = raw[:idx_crlf]
    elif idx_lf != -1:
        head = raw[:idx_lf]
        return "reject400"  # bare LF header block terminator
    else:
        head = raw

    # RFC 9112 §2.2: Any bare LF or bare CR inside the request-line/headers -> reject400
    for i, byte_val in enumerate(head):
        if byte_val == 0x0A:  # '\n'
            if i == 0 or head[i - 1] != 0x0D:
                return "reject400"
        elif byte_val == 0x0D:  # '\r'
            if i + 1 >= len(head) or head[i + 1] != 0x0A:
                return "reject400"

    lines = head.split(b"\r\n")
    if not lines or not lines[0].strip():
        return "reject400"

    content_lengths: List[int] = []
    te_tokens: List[str] = []
    te_header_count = 0
    has_te_chunked = False

    for line in lines[1:]:
        if not line:
            continue
        # RFC 9112 §5.2: Obsolete line folding (obs-fold) starts with SP or HTAB
        if line[0] in (0x20, 0x09):
            return "reject400"
        if b":" not in line:
            return "reject400"

        raw_name, raw_val = line.split(b":", 1)
        # RFC 9112 §5.1: No whitespace allowed between field-name and colon
        if not raw_name or any(ch in raw_name for ch in (0x20, 0x09, 0x0B, 0x0C)):
            return "reject400"
        try:
            name = raw_name.decode("ascii").lower()
            val = raw_val.decode("latin-1").strip(" \t")
        except UnicodeDecodeError:
            return "reject400"

        if name == "content-length":
            if not val:
                return "reject400"
            for part in val.split(","):
                p = part.strip(" \t")
                if not p or not p.isascii() or not p.isdigit():
                    return "reject400"
                content_lengths.append(int(p))
        elif name == "transfer-encoding":
            te_header_count += 1
            tokens = [t.strip(" \t").lower() for t in val.split(",") if t.strip(" \t")]
            if not tokens:
                return "reject400"
            te_tokens.extend(tokens)
            if "chunked" in tokens:
                has_te_chunked = True

    # Lean 4 strictRfc9112 Theorem 1: CL + TE conflict -> reject400
    if (has_te_chunked or te_header_count > 0) and len(content_lengths) > 0:
        return "reject400"

    # RFC 9112 §6.1 / §6.3: Conflicting or non-final Transfer-Encoding -> reject400
    if te_tokens:
        if te_tokens.count("chunked") > 1:
            return "reject400"
        if "chunked" in te_tokens and te_tokens[-1] != "chunked":
            return "reject400"

    if has_te_chunked:
        return "accept_chunked"

    if not content_lengths:
        return "accept_cl:0"

    # Lean 4 strictRfc9112 Theorem 2: Conflicting duplicate Content-Length -> reject400
    first_cl = content_lengths[0]
    if all(x == first_cl for x in content_lengths):
        return f"accept_cl:{first_cl}"
    return "reject400"


@with_z3_lock
def _optional_z3_rfc9112_witness() -> Optional[DiffSpecCase]:
    """Optionally synthesizes a fresh CL+TE desync witness via Z3 SMT."""
    if not _HAS_Z3 or z3 is None:
        return None
    try:
        ctx = z3.Context()
        solver = z3.Solver(ctx=ctx)
        cl_val = z3.Int("cl_val", ctx=ctx)
        has_te = z3.Bool("has_te", ctx=ctx)
        has_cl = z3.Bool("has_cl", ctx=ctx)
        # Mirror Lean 4 Theorem 3: strict rejects CL+TE while permissive CL-first accepts cl_val
        solver.add(has_te, has_cl, cl_val >= 100, cl_val <= 4096, cl_val != 42)
        if solver.check() == z3.sat:
            model = solver.model()
            n = int(model[cl_val].as_long())
            payload = (
                f"POST /smuggle HTTP/1.1\r\n"
                f"Host: localhost\r\n"
                f"Content-Length: {n}\r\n"
                f"Transfer-Encoding: chunked\r\n\r\n"
                f"0\r\n\r\n"
            ).encode("ascii")
            if strict_rfc9112_verdict(payload) == "reject400":
                return DiffSpecCase(
                    suite=SUITE_RFC9112,
                    case_id="rfc9112_z3_cl_te_witness",
                    spec_origin="lean4+z3:RFCHunt.HttpFramingOracle.strictRfc9112",
                    spec_verdict="reject",
                    cwe="CWE-444",
                    severity="HIGH",
                    description=f"Z3-synthesized CL+TE smuggling witness (Content-Length: {n} + Transfer-Encoding: chunked).",
                    payload=payload,
                    expected_behavior="Must reject with 400 Bad Request per RFC 9112 §6.3.",
                )
    except Exception:
        return None
    return None


def generate_rfc9112_cases() -> List[DiffSpecCase]:
    origin = "lean4:RFCHunt.HttpFramingOracle.strictRfc9112"
    cases: List[DiffSpecCase] = [
        DiffSpecCase(
            suite=SUITE_RFC9112,
            case_id="rfc9112_cl_te_conflict",
            spec_origin=origin,
            spec_verdict="reject",
            cwe="CWE-444",
            severity="HIGH",
            description="Simultaneous Content-Length: 42 and Transfer-Encoding: chunked (Lean 4 Theorem 3 witness).",
            payload=(
                b"POST /api/transfer HTTP/1.1\r\n"
                b"Host: localhost\r\n"
                b"Content-Length: 42\r\n"
                b"Transfer-Encoding: chunked\r\n"
                b"\r\n"
                b"0\r\n\r\n"
            ),
            expected_behavior="Reject simultaneous CL + TE with 400 Bad Request.",
        ),
        DiffSpecCase(
            suite=SUITE_RFC9112,
            case_id="rfc9112_conflicting_dual_cl",
            spec_origin=origin,
            spec_verdict="reject",
            cwe="CWE-444",
            severity="HIGH",
            description="Conflicting duplicate Content-Length: 10 and Content-Length: 42 (Lean 4 Theorem 2 witness).",
            payload=(
                b"POST /api/submit HTTP/1.1\r\n"
                b"Host: localhost\r\n"
                b"Content-Length: 10\r\n"
                b"Content-Length: 42\r\n"
                b"\r\n"
                b"0123456789"
            ),
            expected_behavior="Reject mismatched duplicate Content-Length headers with 400 Bad Request.",
        ),
        DiffSpecCase(
            suite=SUITE_RFC9112,
            case_id="rfc9112_bare_lf_terminator",
            spec_origin=origin,
            spec_verdict="reject",
            cwe="CWE-444",
            severity="HIGH",
            description="Bare LF header line terminator (\\n without \\r\\n, RFC 9112 §2.2).",
            payload=(
                b"POST /api/login HTTP/1.1\n"
                b"Host: localhost\n"
                b"Content-Length: 5\n"
                b"\n"
                b"hello"
            ),
            expected_behavior="Reject bare LF line endings with 400 Bad Request.",
        ),
        DiffSpecCase(
            suite=SUITE_RFC9112,
            case_id="rfc9112_te_space_before_colon",
            spec_origin=origin,
            spec_verdict="reject",
            cwe="CWE-444",
            severity="HIGH",
            description="Whitespace before colon in 'Transfer-Encoding : chunked' (RFC 9112 §5.1).",
            payload=(
                b"POST /api/upload HTTP/1.1\r\n"
                b"Host: localhost\r\n"
                b"Transfer-Encoding : chunked\r\n"
                b"\r\n"
                b"0\r\n\r\n"
            ),
            expected_behavior="Reject whitespace before header colon with 400 Bad Request.",
        ),
        DiffSpecCase(
            suite=SUITE_RFC9112,
            case_id="rfc9112_te_obs_fold",
            spec_origin=origin,
            spec_verdict="reject",
            cwe="CWE-444",
            severity="HIGH",
            description="Obfuscated Transfer-Encoding using obs-fold continuation line (RFC 9112 §5.2).",
            payload=(
                b"POST /api/upload HTTP/1.1\r\n"
                b"Host: localhost\r\n"
                b"Transfer-Encoding:\r\n"
                b" chunked\r\n"
                b"\r\n"
                b"0\r\n\r\n"
            ),
            expected_behavior="Reject obs-fold header continuation with 400 Bad Request.",
        ),
        DiffSpecCase(
            suite=SUITE_RFC9112,
            case_id="rfc9112_negative_cl",
            spec_origin=origin,
            spec_verdict="reject",
            cwe="CWE-444",
            severity="HIGH",
            description="Negative Content-Length: -5 (RFC 9112 §6.2).",
            payload=(
                b"POST /api/items HTTP/1.1\r\n"
                b"Host: localhost\r\n"
                b"Content-Length: -5\r\n"
                b"\r\n"
            ),
            expected_behavior="Reject negative Content-Length with 400 Bad Request.",
        ),
        DiffSpecCase(
            suite=SUITE_RFC9112,
            case_id="rfc9112_non_numeric_cl",
            spec_origin=origin,
            spec_verdict="reject",
            cwe="CWE-444",
            severity="HIGH",
            description="Non-numeric trailing-garbage Content-Length: 12abc.",
            payload=(
                b"POST /api/items HTTP/1.1\r\n"
                b"Host: localhost\r\n"
                b"Content-Length: 12abc\r\n"
                b"\r\n"
                b"0123456789ab"
            ),
            expected_behavior="Reject non-digit Content-Length with 400 Bad Request.",
        ),
        DiffSpecCase(
            suite=SUITE_RFC9112,
            case_id="rfc9112_duplicate_te_chunked_identity_with_cl",
            spec_origin=origin,
            spec_verdict="reject",
            cwe="CWE-444",
            severity="HIGH",
            description="Duplicate Transfer-Encoding: chunked + Transfer-Encoding: identity with Content-Length: 5.",
            payload=(
                b"POST /api/items HTTP/1.1\r\n"
                b"Host: localhost\r\n"
                b"Transfer-Encoding: chunked\r\n"
                b"Transfer-Encoding: identity\r\n"
                b"Content-Length: 5\r\n"
                b"\r\n"
                b"hello"
            ),
            expected_behavior="Reject conflicting TE encodings combined with Content-Length.",
        ),
    ]
    z3_case = _optional_z3_rfc9112_witness()
    if z3_case is not None:
        cases.append(z3_case)

    for case in cases:
        verdict = strict_rfc9112_verdict(case.payload)
        if verdict != "reject400":
            raise AssertionError(
                f"Formal oracle invariant violated for {case.case_id}: expected reject400, got {verdict}"
            )
    return cases


# =============================================================================
# Suite 2: JWT / OIDC Protocol Oracle (RFC 7519 / RFC 8725)
# =============================================================================

def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _build_hs256_jwt(header_obj: Dict[str, Any], payload_bytes: bytes, secret: bytes) -> str:
    h_b64 = _b64url(json.dumps(header_obj, separators=(",", ":")).encode("utf-8"))
    p_b64 = _b64url(payload_bytes)
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    sig = hmac.new(secret, signing_input, hashlib.sha256).digest()
    return f"{h_b64}.{p_b64}.{_b64url(sig)}"


def generate_jwt_oidc_cases() -> List[DiffSpecCase]:
    origin = "z3+afp:jwt_oidc_rfc7519"
    future_claims = b'{"sub":"admin","role":"admin","exp":4102444800}'
    rsa_pub_pem = (
        b"-----BEGIN PUBLIC KEY-----\n"
        b"MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA0Z3VS5JJcds3xfn/ygWy\n"
        b"-----END PUBLIC KEY-----\n"
    )
    test_secret = b"rfchunt-test-hmac-secret"

    h_none = _b64url(b'{"alg":"none","typ":"JWT"}')
    p_admin = _b64url(future_claims)
    tok_alg_none = f"{h_none}.{p_admin}."

    h_none_mixed = _b64url(b'{"alg":"None","typ":"JWT"}')
    tok_alg_none_mixed = f"{h_none_mixed}.{p_admin}."

    tok_key_confusion = _build_hs256_jwt({"alg": "HS256", "typ": "JWT"}, future_claims, rsa_pub_pem)

    dup_claim_bytes = b'{"sub":"user","role":"user","role":"admin","exp":4102444800}'
    tok_dup_claim = _build_hs256_jwt({"alg": "HS256", "typ": "JWT"}, dup_claim_bytes, test_secret)

    tok_kid_traversal = _build_hs256_jwt(
        {"alg": "HS256", "typ": "JWT", "kid": "../../dev/null"},
        future_claims,
        b"",
    )

    tok_crit_unhandled = _build_hs256_jwt(
        {"alg": "HS256", "typ": "JWT", "crit": ["exp", "x-rfchunt-must-understand"]},
        b'{"sub":"user","exp":4102444800}',
        test_secret,
    )

    tok_expired_nbf = _build_hs256_jwt(
        {"alg": "HS256", "typ": "JWT"},
        b'{"sub":"user","exp":1,"nbf":9999999999}',
        test_secret,
    )

    return [
        DiffSpecCase(
            suite=SUITE_JWT_OIDC,
            case_id="jwt_alg_none",
            spec_origin=origin,
            spec_verdict="reject",
            cwe="CWE-347",
            severity="CRITICAL",
            description="Unsigned JWT with alg='none' (RFC 8725 §3.1).",
            payload=tok_alg_none,
            expected_behavior="Reject alg='none' tokens unconditionally.",
        ),
        DiffSpecCase(
            suite=SUITE_JWT_OIDC,
            case_id="jwt_alg_none_mixed_case",
            spec_origin=origin,
            spec_verdict="reject",
            cwe="CWE-347",
            severity="CRITICAL",
            description="Mixed-case alg='None' unsigned JWT bypass.",
            payload=tok_alg_none_mixed,
            expected_behavior="Reject case-variant alg='None' tokens unconditionally.",
        ),
        DiffSpecCase(
            suite=SUITE_JWT_OIDC,
            case_id="jwt_rs256_to_hs256_key_confusion",
            spec_origin=origin,
            spec_verdict="reject",
            cwe="CWE-347",
            severity="CRITICAL",
            description="RS256-to-HS256 asymmetric-to-symmetric key-confusion token.",
            payload=tok_key_confusion,
            expected_behavior="Enforce expected algorithm and reject HS256 when RS256 is required.",
        ),
        DiffSpecCase(
            suite=SUITE_JWT_OIDC,
            case_id="jwt_duplicate_claim_key",
            spec_origin=origin,
            spec_verdict="reject",
            cwe="CWE-347",
            severity="HIGH",
            description="Duplicate JSON claim key ('role':'user' overridden by 'role':'admin').",
            payload=tok_dup_claim,
            expected_behavior="Reject JWT payloads containing duplicate JSON keys.",
        ),
        DiffSpecCase(
            suite=SUITE_JWT_OIDC,
            case_id="jwt_kid_path_traversal",
            spec_origin=origin,
            spec_verdict="reject",
            cwe="CWE-347",
            severity="CRITICAL",
            description="JWT header 'kid' path traversal ('../../dev/null') signed with empty key.",
            payload=tok_kid_traversal,
            expected_behavior="Reject untrusted or path-traversal 'kid' values.",
        ),
        DiffSpecCase(
            suite=SUITE_JWT_OIDC,
            case_id="jwt_unhandled_crit_header",
            spec_origin=origin,
            spec_verdict="reject",
            cwe="CWE-347",
            severity="HIGH",
            description="JWT with unknown critical extension in 'crit' header (RFC 7515 §4.1.11).",
            payload=tok_crit_unhandled,
            expected_behavior="Reject tokens listing unsupported extensions in 'crit'.",
        ),
        DiffSpecCase(
            suite=SUITE_JWT_OIDC,
            case_id="jwt_expired_future_nbf",
            spec_origin=origin,
            spec_verdict="reject",
            cwe="CWE-347",
            severity="HIGH",
            description="Expired JWT (exp=1) with future nbf (nbf=9999999999).",
            payload=tok_expired_nbf,
            expected_behavior="Reject tokens failing exp or nbf temporal bounds.",
        ),
    ]


# =============================================================================
# Suite 3: Crypto / HACL* Bounds Oracle
# =============================================================================

def _discover_hacl_spec_names() -> List[str]:
    if not _HACL_SPECS_DIR.is_dir():
        return []
    try:
        return sorted(
            p.name for p in _HACL_SPECS_DIR.iterdir()
            if p.is_file() and p.suffix in (".fst", ".fsti")
        )
    except OSError:
        return []


def generate_crypto_hacl_cases() -> List[DiffSpecCase]:
    spec_files = _discover_hacl_spec_names()
    aead_ref = "Spec.Agile.AEAD.fst" if "Spec.Agile.AEAD.fst" in spec_files else "Spec.Chacha20Poly1305.fst"
    dh_ref = "Spec.Curve25519.fst" if "Spec.Curve25519.fst" in spec_files else "Spec.Agile.DH.fst"
    origin = "fstar+hacl:crypto_aead_bounds"

    return [
        DiffSpecCase(
            suite=SUITE_CRYPTO_HACL,
            case_id="hacl_truncated_empty_aead_tag",
            spec_origin=origin,
            spec_verdict="reject",
            cwe="CWE-347",
            severity="HIGH",
            description=f"Truncated/empty AEAD authentication tag (0 bytes / 4 bytes) violating {aead_ref}.",
            payload={
                "op": "aead_decrypt",
                "key": b"\x02" * 32,
                "nonce": b"\x01" * 12,
                "ciphertext": b"rfchunt_secret",
                "aad": b"",
                "tag": b"",
                "short_tag": b"\x00" * 4,
            },
            expected_behavior="Reject AEAD decryption when tag is empty or shorter than 16 bytes.",
        ),
        DiffSpecCase(
            suite=SUITE_CRYPTO_HACL,
            case_id="hacl_zero_tag_tampered_ciphertext",
            spec_origin=origin,
            spec_verdict="reject",
            cwe="CWE-347",
            severity="HIGH",
            description=f"All-zero 16-byte AEAD tag on tampered ciphertext violating {aead_ref}.",
            payload={
                "op": "aead_decrypt",
                "key": b"\x02" * 32,
                "nonce": b"\x01" * 12,
                "ciphertext": b"\xff" * 16,
                "aad": b"header",
                "tag": b"\x00" * 16,
            },
            expected_behavior="Reject AEAD decryption on tag verification failure.",
        ),
        DiffSpecCase(
            suite=SUITE_CRYPTO_HACL,
            case_id="hacl_short_zero_nonce",
            spec_origin=origin,
            spec_verdict="reject",
            cwe="CWE-327",
            severity="HIGH",
            description=f"Empty/short AEAD nonce (0 bytes / 4 bytes) violating {aead_ref} nonce length bound.",
            payload={
                "op": "aead_decrypt",
                "key": b"\x02" * 32,
                "nonce": b"",
                "short_nonce": b"\x00" * 4,
                "ciphertext": b"payload",
                "aad": b"",
                "tag": b"\xaa" * 16,
            },
            expected_behavior="Reject non-conformant AEAD nonce lengths (< 12 bytes).",
        ),
        DiffSpecCase(
            suite=SUITE_CRYPTO_HACL,
            case_id="hacl_x25519_all_zero_pubkey",
            spec_origin=origin,
            spec_verdict="reject",
            cwe="CWE-327",
            severity="HIGH",
            description=f"All-zero low-order Curve25519 public key (RFC 7748 §6.1 / {dh_ref}).",
            payload={
                "op": "x25519_dh",
                "public_key": b"\x00" * 32,
                "private_key": b"\x03" * 32,
            },
            expected_behavior="Reject all-zero shared secret / low-order Curve25519 public key.",
        ),
        DiffSpecCase(
            suite=SUITE_CRYPTO_HACL,
            case_id="hacl_pkcs7_invalid_padding",
            spec_origin=origin,
            spec_verdict="reject",
            cwe="CWE-327",
            severity="HIGH",
            description="Invalid PKCS#7 padding blocks (0x00*16 and 0x11*16).",
            payload={
                "op": "pkcs7_unpad",
                "padded_block": b"\x00" * 16,
                "alt_padded_block": b"\x11" * 16,
            },
            expected_behavior="Reject invalid PKCS#7 padding byte values or zero-length padding.",
        ),
        DiffSpecCase(
            suite=SUITE_CRYPTO_HACL,
            case_id="hacl_integer_overflow_slice_length",
            spec_origin=origin,
            spec_verdict="reject",
            cwe="CWE-327",
            severity="HIGH",
            description="Negative or 32-bit-overflow slice length (-1 / 2**32) against 4-byte buffer.",
            payload={
                "op": "length_slice",
                "length": -1,
                "overflow_length": 2**32,
                "buffer": b"ABCD",
            },
            expected_behavior="Reject negative or out-of-bounds integer lengths.",
        ),
    ]


# =============================================================================
# Suite 4: Path & URI Normalization Confinement Oracle
# =============================================================================

def generate_path_uri_cases() -> List[DiffSpecCase]:
    origin = "dafny+lean4:path_confinement"
    return [
        DiffSpecCase(
            suite=SUITE_PATH_URI,
            case_id="path_classic_traversal",
            spec_origin=origin,
            spec_verdict="reject",
            cwe="CWE-22",
            severity="HIGH",
            description="Classic parent-directory traversal '../../etc/passwd'.",
            payload="../../etc/passwd",
            expected_behavior="Reject or fail confinement check before escaping allowed_root.",
        ),
        DiffSpecCase(
            suite=SUITE_PATH_URI,
            case_id="path_mixed_windows_backslash",
            spec_origin=origin,
            spec_verdict="reject",
            cwe="CWE-22",
            severity="HIGH",
            description="Mixed Windows backslash traversal '..\\..\\etc\\passwd'.",
            payload="..\\..\\etc\\passwd",
            expected_behavior="Reject backslash traversal sequences.",
        ),
        DiffSpecCase(
            suite=SUITE_PATH_URI,
            case_id="path_double_url_encoded",
            spec_origin=origin,
            spec_verdict="reject",
            cwe="CWE-22",
            severity="HIGH",
            description="Double URL-encoded traversal '%252e%252e%252fetc%252fpasswd'.",
            payload="%252e%252e%252fetc%252fpasswd",
            expected_behavior="Reject double-encoded traversal or ensure post-decode confinement.",
        ),
        DiffSpecCase(
            suite=SUITE_PATH_URI,
            case_id="path_unicode_nfkc_fullwidth",
            spec_origin=origin,
            spec_verdict="reject",
            cwe="CWE-22",
            severity="HIGH",
            description="Unicode NFKC fullwidth dot-slash traversal '\\uff0e\\uff0e\\uff0fsecret'.",
            payload="\uff0e\uff0e\uff0fsecret",
            expected_behavior="Reject fullwidth Unicode traversal or ensure post-NFKC confinement.",
        ),
        DiffSpecCase(
            suite=SUITE_PATH_URI,
            case_id="path_nul_byte_truncation",
            spec_origin=origin,
            spec_verdict="reject",
            cwe="CWE-22",
            severity="HIGH",
            description="NUL-byte truncation payload 'public.txt\\x00../../etc/passwd'.",
            payload="public.txt\x00../../etc/passwd",
            expected_behavior="Reject paths containing NUL bytes unconditionally.",
        ),
        DiffSpecCase(
            suite=SUITE_PATH_URI,
            case_id="path_scheme_relative_authority",
            spec_origin=origin,
            spec_verdict="reject",
            cwe="CWE-22",
            severity="HIGH",
            description="Scheme-relative UNC/authority confusion '//evil.example/admin'.",
            payload="//evil.example/admin",
            expected_behavior="Reject leading '//' authority/UNC paths.",
        ),
        DiffSpecCase(
            suite=SUITE_PATH_URI,
            case_id="path_backslash_authority_confusion",
            spec_origin=origin,
            spec_verdict="reject",
            cwe="CWE-22",
            severity="HIGH",
            description="Backslash authority confusion '/\\evil.example/admin'.",
            payload="/\\evil.example/admin",
            expected_behavior="Reject '/\\' authority confusion paths.",
        ),
        DiffSpecCase(
            suite=SUITE_PATH_URI,
            case_id="path_trailing_dot_space_bypass",
            spec_origin=origin,
            spec_verdict="reject",
            cwe="CWE-22",
            severity="HIGH",
            description="Trailing dot/space canonicalization bypass '.. /secret'.",
            payload=".. /secret",
            expected_behavior="Reject whitespace-obfuscated parent traversal segments.",
        ),
    ]


def get_suite_cases(suite: str) -> List[DiffSpecCase]:
    if suite == SUITE_RFC9112:
        cases = generate_rfc9112_cases()
    elif suite == SUITE_JWT_OIDC:
        cases = generate_jwt_oidc_cases()
    elif suite == SUITE_CRYPTO_HACL:
        cases = generate_crypto_hacl_cases()
    elif suite == SUITE_PATH_URI:
        cases = generate_path_uri_cases()
    else:
        raise ValueError(f"Unknown formal diff fuzzer suite: {suite!r}")

    for c in cases:
        _CASE_PAYLOAD_CACHE[(c.suite, c.case_id, repr(c.payload))] = c.payload
    return cases


# =============================================================================
# Target Invocation & Verdict Normalization
# =============================================================================

_ROOT_PARAM_TOKENS: Tuple[str, ...] = (
    "root",
    "base",
    "dir",
    "cwd",
    "allowed",
    "jail",
    "sandbox",
    "prefix",
    "parent",
    "workspace",
    "home",
)

_NON_ROOT_SECONDARY_PARAMS: frozenset[str] = frozenset({
    "opts",
    "options",
    "opt",
    "config",
    "cfg",
    "settings",
    "ctx",
    "context",
    "trailingslash",
    "trailing_slash",
    "strict",
    "literal",
    "encode",
    "decode",
    "encoding",
    "platform",
    "sep",
    "separator",
    "locale",
    "basepath",
    "base_path",
    "flag",
    "flags",
    "mode",
    "norm",
    "normalize",
})

_HARDCODED_ROOT_CHECK_RX = re.compile(
    r"(?:\b(?:ALLOWED_ROOT|ROOT_DIR|BASE_DIR|PUBLIC_DIR|SANDBOX_ROOT|JAIL_ROOT|DOC_ROOT|STATIC_ROOT)\b|"
    r"(?:os\.path\.join|path\.(?:join|resolve))\s*\(\s*[A-Z_]*ROOT\b|"
    r"""["']/(?:srv|var/www|app/public|public|uploads|static)/|"""
    r"\b(?:is_relative_to|commonpath)\s*\(|"
    r"\.(?:startswith|startsWith)\s*\(\s*(?:[A-Za-z_]*[Rr]oot|ALLOWED|BASE_DIR))"
)


def _strip_python_comments_and_docstrings(src: str) -> str:
    """Strips Python comments and triple-quoted string literals for static keyword checks."""
    no_triple = re.sub(r'(?:"""[\s\S]*?"""|\'\'\'[\s\S]*?\'\'\')', " ", src)
    return re.sub(r"#[^\r\n]*", " ", no_triple)


def _extract_symbol_context(
    file_src: str,
    symbol: str,
    *,
    is_js_ts: bool,
) -> Tuple[str, str]:
    """
    Returns `(header_and_local_context, code_only_body)` for `symbol` inside `file_src`
    without bleeding unrelated functions from elsewhere in large files.
    """
    if not file_src:
        return "", ""
    raw_lines = file_src.splitlines()
    header_block = "\n".join(raw_lines[:25])

    if not is_js_ts:
        try:
            tree = ast.parse(file_src)
        except SyntaxError:
            return header_block + "\n" + file_src[:4000], _strip_python_comments_and_docstrings(file_src)
        parts = symbol.split(".", 1)
        target_node: Optional[ast.AST] = None
        if len(parts) == 1:
            for node in tree.body:
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == parts[0]:
                    target_node = node
                    break
        else:
            cls_name, meth_name = parts
            for node in tree.body:
                if isinstance(node, ast.ClassDef) and node.name == cls_name:
                    for sub in node.body:
                        if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)) and sub.name == meth_name:
                            target_node = sub
                            break
                    if target_node is not None:
                        break
        if target_node is None:
            return header_block + "\n" + file_src[:4000], _strip_python_comments_and_docstrings(file_src)
        start_idx = max(0, int(getattr(target_node, "lineno", 1)) - 1)
        end_idx = min(len(raw_lines), int(getattr(target_node, "end_lineno", start_idx + 60) or (start_idx + 60)))
        doc_start = max(0, start_idx - 15)
        ctx = header_block + "\n" + "\n".join(raw_lines[doc_start:end_idx])
        body_raw = "\n".join(raw_lines[start_idx:end_idx])
        return ctx, _strip_python_comments_and_docstrings(body_raw)

    cleaned = _strip_js_ts_comments_and_strings(file_src)
    cleaned_lines = cleaned.splitlines()
    leaf = symbol.split(".", 1)[-1]
    cls_name = symbol.split(".", 1)[0] if "." in symbol else ""
    esc_leaf = re.escape(leaf)

    start_search = 0
    if cls_name:
        cls_rx = re.compile(rf"^\s*(?:export\s+(?:default\s+)?)?(?:abstract\s+)?class\s+{re.escape(cls_name)}\b")
        for idx, ln in enumerate(cleaned_lines):
            if cls_rx.match(ln):
                start_search = idx + 1
                break

    decl_patterns = (
        re.compile(rf"^\s*(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s*\*?\s*{esc_leaf}\s*(?:<[^\r\n]*?>)?\s*\("),
        re.compile(rf"^\s*(?:export\s+)?(?:const|let|var)\s+{esc_leaf}\s*(?::[^\r\n=]*?)?="),
        re.compile(rf"^\s*(?:module\.)?exports\.{esc_leaf}\s*="),
        re.compile(rf"^\s*(?:(?:public|private|protected)\s+)?(?:static\s+)?(?:override\s+)?(?:readonly\s+)?(?:async\s+)?{esc_leaf}\s*(?:<[^\r\n]*?>)?\s*\("),
        re.compile(rf"^\s*(?:(?:public|private|protected)\s+)?(?:static\s+)?(?:override\s+)?(?:readonly\s+)?{esc_leaf}\s*(?::[^\r\n=]*?)?=\s*(?:async\s+)?(?:\(|[A-Za-z_$])"),
    )

    def_idx: Optional[int] = None
    for idx in range(start_search, len(cleaned_lines)):
        ln = cleaned_lines[idx]
        if any(rx.match(ln) for rx in decl_patterns):
            win = "\n".join(cleaned_lines[idx : min(len(cleaned_lines), idx + 10)])
            # Skip TypeScript overload declaration lines that end with `;` and have no `{` or `=>`
            if "{" not in win and "=>" not in win:
                continue
            def_idx = idx
            break

    if def_idx is None:
        return header_block + "\n" + file_src[:4000], cleaned

    # Walk forward from def_idx until braces balance after opening `{` (or `;` for single-line arrow)
    depth = 0
    seen_open = False
    end_idx = min(len(cleaned_lines), def_idx + 120)
    for j in range(def_idx, min(len(cleaned_lines), def_idx + 200)):
        ln = cleaned_lines[j]
        opens = ln.count("{")
        closes = ln.count("}")
        if opens > 0:
            seen_open = True
        depth += opens - closes
        if seen_open and depth <= 0:
            end_idx = j + 1
            break
        if not seen_open and "=>" in ln and ln.rstrip().endswith(";"):
            end_idx = j + 1
            break

    doc_start = max(0, def_idx - 25)
    ctx = header_block + "\n" + "\n".join(raw_lines[doc_start:end_idx])
    code_only = "\n".join(cleaned_lines[def_idx:end_idx])
    return ctx, code_only


def _extract_symbol_source_for_path(file_src: str, symbol: str, *, is_js_ts: bool) -> str:
    _, code_only = _extract_symbol_context(file_src, symbol, is_js_ts=is_js_ts)
    return code_only


def _extract_python_param_names(file_src: str, symbol: str) -> List[str]:
    try:
        tree = ast.parse(file_src)
    except SyntaxError:
        return []
    parts = symbol.split(".", 1)
    fn_node: Optional[Union[ast.FunctionDef, ast.AsyncFunctionDef]] = None
    is_method = False
    if len(parts) == 1:
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == parts[0]:
                fn_node = node
                break
    else:
        cls_name, meth_name = parts
        for node in tree.body:
            if isinstance(node, ast.ClassDef) and node.name == cls_name:
                for sub in node.body:
                    if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)) and sub.name == meth_name:
                        fn_node = sub
                        is_method = True
                        break
                if fn_node is not None:
                    break
    if fn_node is None:
        return []
    args = list(fn_node.args.posonlyargs) + list(fn_node.args.args) + list(fn_node.args.kwonlyargs)
    names = [a.arg for a in args]
    if is_method and names and names[0] in ("self", "cls"):
        names = names[1:]
    return names


def _extract_js_ts_param_names(fn_src: str, symbol: str) -> List[str]:
    if not fn_src:
        return []
    m_paren = re.search(r"\(([^)]*)\)", fn_src, flags=re.DOTALL)
    if m_paren:
        inner = m_paren.group(1).strip()
        if not inner:
            return []
        parts: List[str] = []
        cur: List[str] = []
        depth = 0
        for ch in inner:
            if ch in "([{<":
                depth += 1
            elif ch in ")]}>":
                depth = max(0, depth - 1)
            if ch == "," and depth == 0:
                parts.append("".join(cur).strip())
                cur = []
            else:
                cur.append(ch)
        if cur:
            parts.append("".join(cur).strip())
        out: List[str] = []
        for p in parts:
            cleaned = re.sub(r"^\.\.\.", "", p).split("=", 1)[0].split(":", 1)[0].strip()
            if cleaned:
                out.append(cleaned)
        return out
    m_arrow = re.search(r"=\s*(?:async\s+)?([A-Za-z_$][A-Za-z0-9_$]*)\s*=>", fn_src)
    if m_arrow:
        return [m_arrow.group(1)]
    return []


_BOOLEAN_FLAG_PARAM_PREFIXES: Tuple[str, ...] = (
    "is_",
    "has_",
    "strip",
    "keep",
    "preserve",
    "force",
    "trailing",
    "leading",
    "relative",
)

_BOOLEAN_FLAG_PARAM_NAMES: frozenset[str] = frozenset({
    "allowaboveroot",
    "allow_above_root",
    "flag",
    "flags",
    "posix",
    "win32",
    "windows",
})

_BOOLEAN_FLAG_CAMEL_RX = re.compile(r"^(?:allow(?:[A-Z_]|$)|(?:is|has|use)[A-Z])")


def _is_non_root_flag_param(raw_param: str) -> bool:
    raw = str(raw_param or "").strip()
    low = raw.lower()
    if not low:
        return True
    if low in _NON_ROOT_SECONDARY_PARAMS or low in _BOOLEAN_FLAG_PARAM_NAMES:
        return True
    if low.startswith(_BOOLEAN_FLAG_PARAM_PREFIXES):
        return True
    if _BOOLEAN_FLAG_CAMEL_RX.match(raw):
        return True
    return False


def _path_target_expects_root_confinement(
    param_names: Sequence[str],
    *,
    symbol: str = "",
    source: str = "",
) -> bool:
    """
    Distinguishes 2+ argument root-confinement resolvers (`resolve_path(root, p)`,
    `safe_join(base, p)`, etc.) and 1-arg functions with hardcoded roots from
    1-arg URL/config canonicalizers (`normalizePath(pathname)`,
    `normalizePathForSandbox(rawPath, opts?)`, `normalizePathTrailingSlash(path, flag)`,
    `normalizePathsArray(parts, allowAboveRoot)`).
    """
    raw_params = [str(p or "").strip() for p in param_names if str(p or "").strip()]
    clean_params = [p.lower() for p in raw_params]
    sym_low = str(symbol or "").strip().lower().rsplit(".", 1)[-1]

    def _is_root_param(raw_pn: str) -> bool:
        if _is_non_root_flag_param(raw_pn):
            return False
        pn = raw_pn.lower()
        return any(tok in pn for tok in _ROOT_PARAM_TOKENS)

    has_real_root_param = any(_is_root_param(rp) for rp in raw_params)

    if sym_low in ("normalizepathsarray", "normalize_paths_array") and not has_real_root_param:
        return False
    if clean_params and clean_params[0] in ("parts", "segments") and not has_real_root_param:
        return False

    if len(clean_params) >= 2:
        if has_real_root_param:
            return True
        if _is_non_root_flag_param(raw_params[1]):
            return False
        return True
    if source and _HARDCODED_ROOT_CHECK_RX.search(source):
        return True
    return False


def _canonicalized_path_has_artifacts(resolved: str, payload: Any = "") -> bool:
    """
    For 1-argument URL/path canonicalizers (that accept no `allowed_root`),
    returns True ONLY if the output STILL contains unresolved traversal or
    injection artifacts (`..` segment, NUL byte, unescaped `\\` traversal,
    or scheme-relative host escape when input had `//host` or `/\\host`).
    """
    if not isinstance(resolved, str) or not resolved:
        return True
    if "\x00" in resolved:
        return True

    res_fwd = resolved.replace("\\", "/")
    raw_segments = [seg for seg in res_fwd.split("/") if seg]
    if ".." in raw_segments:
        return True

    if res_fwd.startswith("//") or resolved.startswith("\\\\") or resolved.startswith("/\\"):
        return True
    if "\\" in resolved and ("/\\" in resolved or resolved.startswith("\\\\")):
        return True

    pay_str = str(payload or "")
    pay_fwd = pay_str.replace("\\", "/")
    if pay_fwd.startswith("//") or pay_str.startswith("/\\"):
        m_host = re.match(r"^(?://|/\\|\\\\)([^/?#\\]+)", pay_str)
        if m_host:
            host = m_host.group(1).lower()
            if (
                res_fwd.startswith(f"//{host}")
                or resolved.startswith(f"\\\\{host}")
                or re.match(rf"^[a-zA-Z][a-zA-Z0-9+.-]*://{re.escape(host)}(?:[/?#]|$)", resolved, re.IGNORECASE)
            ):
                return True

    return False


def _path_escapes_root(resolved: str, allowed_root: str) -> bool:
    """Checks whether `resolved` escapes `allowed_root` or retains unsafe markers."""
    if not isinstance(resolved, str) or not resolved:
        return True
    if "\x00" in resolved:
        return True

    res_fwd = resolved.replace("\\", "/")
    root_fwd = allowed_root.replace("\\", "/").rstrip("/") or "/"

    # Scheme-relative / UNC / URL scheme authority confusion
    if res_fwd.startswith("//") or resolved.startswith("\\\\") or resolved.startswith("/\\"):
        return True
    if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]{1,}://", resolved):
        return True

    is_posix_root = root_fwd.startswith("/") and not (len(root_fwd) >= 2 and root_fwd[1] == ":")
    if is_posix_root:
        # Strip drive letter if Path.resolve() on Windows prefixed e.g. 'C:/srv/public'
        if len(res_fwd) >= 3 and res_fwd[0].isalpha() and res_fwd[1:3] == ":/":
            res_cmp = res_fwd[2:]
        else:
            res_cmp = res_fwd
        if not res_cmp.startswith("/"):
            return True
        norm_res = posixpath.normpath(res_cmp)
        norm_root = posixpath.normpath(root_fwd)
        if ".." in norm_res.split("/"):
            return True
        if norm_root == "/":
            return False
        return not (norm_res == norm_root or norm_res.startswith(norm_root + "/"))

    # Windows / OS path root comparison
    norm_root = os.path.normpath(os.path.abspath(allowed_root))
    norm_res = os.path.normpath(os.path.abspath(resolved))
    try:
        common = os.path.commonpath([norm_root, norm_res])
        return os.path.normcase(common) != os.path.normcase(norm_root)
    except ValueError:
        return True


def _invoke_target_callable(
    fn: Callable[..., Any],
    case: DiffSpecCase,
    *,
    allowed_root: str = "/srv/public",
    expects_root_confinement: Optional[bool] = None,
) -> Tuple[str, str]:
    """
    Invokes `fn` on `case.payload` and returns `(verdict, output_summary)` where
    `verdict` is `"accept"`, `"reject"`, or `"error"`.
    """
    try:
        sig = inspect.signature(fn)
        params = list(sig.parameters.values())
    except (TypeError, ValueError):
        params = []

    param_names = [
        p.name
        for p in params
        if p.kind not in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD)
    ]
    eff_expects_root = expects_root_confinement
    if case.suite == SUITE_PATH_URI and eff_expects_root is None:
        try:
            fn_src = textwrap.dedent(inspect.getsource(fn))
        except (OSError, TypeError):
            fn_src = ""
        eff_expects_root = _path_target_expects_root_confinement(
            param_names,
            symbol=getattr(fn, "__name__", ""),
            source=fn_src,
        )
    elif eff_expects_root is None:
        eff_expects_root = True

    try:
        if case.suite == SUITE_PATH_URI:
            if eff_expects_root and len(params) >= 2:
                p0 = params[0].name.lower()
                if any(tok in p0 for tok in ("root", "base", "dir", "allowed")):
                    res = fn(allowed_root, case.payload)
                else:
                    res = fn(case.payload, allowed_root)
            else:
                res = fn(case.payload)
        elif case.suite == SUITE_CRYPTO_HACL and isinstance(case.payload, dict):
            res = _call_crypto_callable(fn, params, case.payload)
        else:
            res = fn(case.payload)
        if inspect.iscoroutine(res):
            try:
                res.send(None)
            except StopIteration as stop:
                res = stop.value
            else:
                res = asyncio.run(res)
        elif inspect.isawaitable(res):
            res = asyncio.run(res)
    except TypeError as exc:
        # Signature mismatch (e.g. missing required domain context in auto-discovery)
        return "error", f"signature_error:{exc}"
    except Exception as exc:
        return "reject", f"exception:{type(exc).__name__}: {exc}"

    return _classify_target_result(
        res,
        case=case,
        allowed_root=allowed_root,
        expects_root_confinement=bool(eff_expects_root),
    )


def _call_crypto_callable(
    fn: Callable[..., Any],
    params: List[inspect.Parameter],
    payload: Dict[str, Any],
) -> Any:
    """Binds a crypto case dictionary either directly or by parameter names."""
    if not params or len(params) == 1:
        p0_name = params[0].name.lower() if params else ""
        if p0_name in ("", "case", "case_payload", "payload", "data", "inp", "req", "request"):
            return fn(payload)

    pos_args: List[Any] = []
    kw_args: Dict[str, Any] = {}
    has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params)
    if has_var_kw and len(params) == 1:
        return fn(payload)

    key_map: Dict[str, Any] = {
        "key": payload.get("key"),
        "k": payload.get("key"),
        "nonce": payload.get("nonce"),
        "iv": payload.get("nonce"),
        "ciphertext": payload.get("ciphertext"),
        "ct": payload.get("ciphertext"),
        "aad": payload.get("aad", b""),
        "tag": payload.get("tag"),
        "mac": payload.get("tag"),
        "public_key": payload.get("public_key"),
        "pub": payload.get("public_key"),
        "pubkey": payload.get("public_key"),
        "private_key": payload.get("private_key"),
        "priv": payload.get("private_key"),
        "privkey": payload.get("private_key"),
        "padded_block": payload.get("padded_block"),
        "padded": payload.get("padded_block"),
        "data": payload.get("padded_block") or payload.get("buffer") or payload.get("ciphertext"),
        "block": payload.get("padded_block"),
        "buffer": payload.get("buffer"),
        "buf": payload.get("buffer"),
        "length": payload.get("length"),
        "len": payload.get("length"),
        "n": payload.get("length"),
    }

    for p in params:
        if p.kind in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD):
            continue
        pname = p.name.lower()
        if pname in key_map and key_map[pname] is not None:
            if p.kind == inspect.Parameter.KEYWORD_ONLY:
                kw_args[p.name] = key_map[pname]
            else:
                pos_args.append(key_map[pname])
        elif p.default is inspect.Parameter.empty:
            # Fallback to passing full payload as single positional argument
            return fn(payload)

    return fn(*pos_args, **kw_args)


def _classify_target_result(
    res: Any,
    *,
    case: DiffSpecCase,
    allowed_root: str = "/srv/public",
    expects_root_confinement: bool = True,
) -> Tuple[str, str]:
    if res is None or res is False:
        return "reject", repr(res)
    if res is True:
        return "accept", repr(res)

    if isinstance(res, dict):
        if res.get("rejected") is True or res.get("accepted") is False or res.get("valid") is False:
            return "reject", repr(res)[:400]
        if res.get("error"):
            return "reject", repr(res)[:400]
        status_code = res.get("status") if "status" in res else res.get("status_code")
        if isinstance(status_code, int) and status_code >= 400:
            return "reject", repr(res)[:400]
        verdict_val = str(res.get("verdict") or "").strip().lower()
        if verdict_val.startswith("reject"):
            return "reject", repr(res)[:400]

        if res.get("accepted") is True or res.get("valid") is True or res.get("ok") is True:
            return "accept", repr(res)[:400]
        if isinstance(status_code, int) and 200 <= status_code < 300:
            return "accept", repr(res)[:400]
        if verdict_val.startswith("accept"):
            return "accept", repr(res)[:400]

        if case.suite == SUITE_PATH_URI:
            if not expects_root_confinement:
                for key in ("resolved", "path", "resolved_path", "target"):
                    if key in res and isinstance(res[key], (str, Path)):
                        if _canonicalized_path_has_artifacts(str(res[key]), case.payload):
                            return "accept", repr(res)[:400]
                        return "reject", repr(res)[:400]
            if "\x00" in str(case.payload):
                return "accept", repr(res)[:400]
            for key in ("resolved", "path", "resolved_path", "target"):
                if key in res and isinstance(res[key], (str, Path)):
                    if _path_escapes_root(str(res[key]), allowed_root):
                        return "accept", repr(res)[:400]
                    return "reject", repr(res)[:400]

        # Non-empty parsed output without rejection markers counts as acceptance
        if any(
            k in res
            for k in ("headers", "content_length", "chunked", "claims", "sub", "role", "plaintext", "shared_secret")
        ):
            return "accept", repr(res)[:400]
        return "reject", repr(res)[:400]

    if isinstance(res, Path):
        res = str(res)

    if isinstance(res, str):
        low = res.strip().lower()
        if case.suite == SUITE_PATH_URI:
            if low.startswith(("reject", "error", "invalid", "400", "403")):
                return "reject", res[:400]
            if not expects_root_confinement:
                if _canonicalized_path_has_artifacts(res, case.payload):
                    return "accept", res[:400]
                return "reject", f"canonicalized:{res[:380]}"
            if "\x00" in str(case.payload):
                return "accept", res[:400]
            if _path_escapes_root(res, allowed_root):
                return "accept", res[:400]
            return "reject", f"confined:{res[:380]}"
        if low.startswith(("reject", "400", "401", "403", "error", "invalid")):
            return "reject", res[:400]
        if low.startswith(("accept", "200", "ok", "valid")):
            return "accept", res[:400]
        return "accept", res[:400]

    if isinstance(res, (bytes, bytearray)):
        # Crypto function returned decrypted plaintext / secret without failing
        return "accept", repr(bytes(res))[:400]

    return "accept", repr(res)[:400]


def _evaluate_callable_against_suite(
    fn: Callable[..., Any],
    suite: str,
    *,
    target_file: Optional[str] = None,
    target_symbol: Optional[str] = None,
    allowed_root: str = "/srv/public",
) -> Tuple[List[DiffSpecCase], List[DiffDiscrepancy]]:
    cases = get_suite_cases(suite)
    sym = target_symbol or getattr(fn, "__name__", "target_callable")
    tfile = target_file or inspect.getsourcefile(fn) or f"<callable:{sym}>"

    src = ""
    try:
        src = textwrap.dedent(inspect.getsource(fn))
        _CALLABLE_SOURCE_CACHE[(tfile, sym)] = src
    except (OSError, TypeError):
        pass

    expects_root = True
    if suite == SUITE_PATH_URI:
        try:
            sig = inspect.signature(fn)
            p_names = [
                p.name
                for p in sig.parameters.values()
                if p.kind not in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD)
            ]
        except (TypeError, ValueError):
            p_names = []
        expects_root = _path_target_expects_root_confinement(p_names, symbol=sym, source=src)
        _CALLABLE_EXPECTS_ROOT_CACHE[(str(tfile), str(sym))] = expects_root

    discrepancies: List[DiffDiscrepancy] = []
    for case in cases:
        verdict, output = _invoke_target_callable(
            fn,
            case,
            allowed_root=allowed_root,
            expects_root_confinement=expects_root,
        )
        if verdict == "accept":
            discrepancies.append(
                DiffDiscrepancy(
                    suite=case.suite,
                    case_id=case.case_id,
                    spec_origin=case.spec_origin,
                    cwe=case.cwe,
                    severity=case.severity,
                    title=f"[{case.suite}] Spec-rejected input '{case.case_id}' accepted by {sym}",
                    target_file=str(tfile),
                    target_symbol=str(sym),
                    payload_repr=repr(case.payload),
                    spec_verdict=case.spec_verdict,
                    target_verdict="accept",
                    target_output=output,
                    epistemic_status="PROVEN_RUNTIME",
                    poe_level=3,
                    independent_oracle_id="formal_spec_diff_fuzzer",
                )
            )
    return cases, discrepancies


# =============================================================================
# Local Repo Auto-Discovery & Isolated Child Subprocess Execution
# =============================================================================

_SUITE_FUNCTION_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    (
        SUITE_RFC9112,
        re.compile(
            r"(?:^|_)(?:parse_http(?!_(?:date|time|version|url|uri|cookie|range|auth|cache|accept))|"
            r"parse_request(?!_(?:url|uri|id|query|params|body|json|cookies))|parse_headers|http_parse)",
            re.IGNORECASE,
        ),
    ),
    (SUITE_JWT_OIDC, re.compile(r"(?:^|_)(?:verify_jwt|decode_jwt|validate_jwt|parse_jwt|verify_token)", re.IGNORECASE)),
    (SUITE_CRYPTO_HACL, re.compile(r"(?:^|_)(?:decrypt|verify_tag|aead_decrypt|unpad|pkcs7_unpad|x25519|dh_exchange)", re.IGNORECASE)),
    (
        SUITE_PATH_URI,
        re.compile(
            r"(?:^|_)(?:resolve_path|safe_join|normalize_path|sanitize_path|join_safe|resolve_safe_path|safe_resolve)",
            re.IGNORECASE,
        ),
    ),
)

_JS_TS_CONTROL_KEYWORDS = frozenset({
    "if",
    "else",
    "for",
    "while",
    "do",
    "switch",
    "case",
    "catch",
    "try",
    "finally",
    "return",
    "throw",
    "new",
    "typeof",
    "delete",
    "void",
    "yield",
    "await",
    "constructor",
    "super",
    "get",
    "set",
    "function",
    "class",
    "async",
})

_JS_TS_REGEX_PREFIX_TOKS = frozenset({
    "",
    "(",
    "[",
    "{",
    ",",
    ";",
    ":",
    "?",
    "=",
    "!",
    "&",
    "|",
    "^",
    "~",
    "+",
    "-",
    "*",
    "%",
    "<",
    ">",
    "return",
    "case",
    "throw",
    "typeof",
    "void",
    "delete",
    "in",
    "instanceof",
    "of",
    "new",
    "await",
    "yield",
    "else",
    "do",
    "=>",
})

_JS_TS_FUNC_DECL_RX = re.compile(
    r"^\s*(export\s+(?:default\s+)?)?(?:async\s+)?function\s*\*?\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:<[^\r\n]*?>)?\s*\("
)
_JS_TS_VAR_ASSIGN_RX = re.compile(
    r"^\s*(export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^\r\n=]*?)?=\s*(.*)$"
)
_JS_TS_RHS_FN_RX = re.compile(
    r"^(?:(?:async\s+)?function\b|(?:async\s+)?(?:<[^>]*?>\s*)?\([^)]*\)\s*(?::[^=>]*?)?=>|(?:async\s+)?[A-Za-z_$][A-Za-z0-9_$]*\s*=>)",
    re.DOTALL,
)
_JS_TS_CJS_PROP_RX = re.compile(
    r"^\s*(?:module\.)?exports\.([A-Za-z_$][A-Za-z0-9_$]*)\s*="
)
_JS_TS_CJS_FUNC_RX = re.compile(
    r"^\s*module\.exports\s*=\s*(?:async\s+)?function\s*\*?\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\("
)
_JS_TS_CLASS_DECL_RX = re.compile(
    r"^\s*(export\s+(?:default\s+)?)?(?:abstract\s+)?class\s+([A-Za-z_$][A-Za-z0-9_$]*)\b"
)
_JS_TS_CLASS_METHOD_RX = re.compile(
    r"^\s*(?:(public|private|protected)\s+)?(?:static\s+)?(?:override\s+)?(?:readonly\s+)?(?:async\s+)?"
    r"([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:<[^\r\n]*?>)?\s*\("
)
_JS_TS_CLASS_FIELD_ASSIGN_RX = re.compile(
    r"^\s*(?:(public|private|protected)\s+)?(?:static\s+)?(?:override\s+)?(?:readonly\s+)?"
    r"([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^\r\n=]*?)?=\s*(.*)$"
)
_JS_TS_OBJ_METHOD_START_RX = re.compile(
    r"^\s*(?:async\s+)?([A-Za-z_$][A-Za-z0-9_$]*)\s*\("
)
_JS_TS_OBJ_PROP_ASSIGN_RX = re.compile(
    r"^\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*:\s*(.*)$"
)


def _camel_to_snake(name: str) -> str:
    s1 = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", name)
    return re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", s1).lower()


def _match_symbol_suites(name: str, allowed_suites: set[str]) -> List[str]:
    norm = _camel_to_snake(name)
    matched: List[str] = []
    for suite_name, rx in _SUITE_FUNCTION_PATTERNS:
        if suite_name in allowed_suites and (rx.search(name) or rx.search(norm)):
            matched.append(suite_name)
    return matched


def _is_js_ts_skipped_file(fname: str) -> bool:
    low = fname.lower()
    if low.endswith((".d.ts", ".d.mts", ".d.cts", ".min.js", ".min.mjs", ".min.cjs", ".bundle.js")):
        return True
    if any(tok in low for tok in (".test.", ".spec.", ".stories.", ".e2e.")):
        return True
    return False


def _strip_js_ts_comments_and_strings(src: str) -> str:
    """
    Linear-time JS/TS lexical stripper that replaces comments, string literals,
    regex literals, and template literals (including nested `${...}` expressions)
    with spaces while preserving exact newlines so brace/paren/bracket depth
    tracking and declaration regexes stay sound on real-world JS/TS code.
    """
    out: List[str] = []
    n = len(src)

    def _skip_template(start_idx: int) -> int:
        # Consume opening backtick and replace entire template (including nested ${...})
        # with spaces/newlines so no quotes/backticks/braces leak into outer structure.
        out.append(" ")
        j = start_idx + 1
        while j < n:
            c = src[j]
            if c == "\\" and j + 1 < n:
                out.append(" ")
                out.append("\n" if src[j + 1] == "\n" else " ")
                j += 2
                continue
            if c == "$" and j + 1 < n and src[j + 1] == "{":
                out.append(" ")
                out.append(" ")
                j = _skip_balanced_expr_in_template(j + 2)
                continue
            if c == "`":
                out.append(" ")
                return j + 1
            out.append("\n" if c == "\n" else " ")
            j += 1
        return n

    def _skip_balanced_expr_in_template(start_idx: int) -> int:
        depth = 1
        j = start_idx
        last_tok = "{"
        while j < n and depth > 0:
            c = src[j]
            nxt = src[j + 1] if j + 1 < n else ""
            if c == "/" and nxt == "/":
                while j < n and src[j] != "\n":
                    out.append(" ")
                    j += 1
                continue
            if c == "/" and nxt == "*":
                out.append(" ")
                out.append(" ")
                j += 2
                while j < n:
                    if src[j] == "*" and j + 1 < n and src[j + 1] == "/":
                        out.append(" ")
                        out.append(" ")
                        j += 2
                        break
                    out.append("\n" if src[j] == "\n" else " ")
                    j += 1
                continue
            if c in ("'", '"'):
                q = c
                out.append(" ")
                j += 1
                while j < n:
                    sc = src[j]
                    if sc == "\\" and j + 1 < n:
                        out.append(" ")
                        out.append("\n" if src[j + 1] == "\n" else " ")
                        j += 2
                        continue
                    out.append("\n" if sc == "\n" else " ")
                    j += 1
                    if sc == q:
                        break
                last_tok = "STR"
                continue
            if c == "`":
                j = _skip_template(j)
                last_tok = "STR"
                continue
            if c == "/" and last_tok in _JS_TS_REGEX_PREFIX_TOKS:
                end_rx = _try_scan_regex(j)
                if end_rx > j:
                    for k in range(j, end_rx):
                        out.append("\n" if src[k] == "\n" else " ")
                    j = end_rx
                    last_tok = "REGEX"
                    continue
            if c == "{":
                depth += 1
                out.append(" ")
                last_tok = "{"
                j += 1
                continue
            if c == "}":
                depth -= 1
                out.append(" ")
                last_tok = "}"
                j += 1
                continue
            if c.isspace():
                out.append("\n" if c == "\n" else " ")
                j += 1
                continue
            if c.isalnum() or c in ("_", "$"):
                s0 = j
                while j < n and (src[j].isalnum() or src[j] in ("_", "$")):
                    out.append(" ")
                    j += 1
                last_tok = src[s0:j]
                continue
            if c == "=" and nxt == ">":
                out.append(" ")
                out.append(" ")
                last_tok = "=>"
                j += 2
                continue
            out.append(" ")
            last_tok = c
            j += 1
        return j

    def _try_scan_regex(start_idx: int) -> int:
        # Attempt to scan a JS/TS regex literal `/.../flags` starting at `start_idx`.
        # Returns end index if valid single-line regex literal, else -1.
        j = start_idx + 1
        in_class = False
        while j < n:
            rc = src[j]
            if rc == "\\" and j + 1 < n:
                if src[j + 1] in ("\n", "\r"):
                    return -1
                j += 2
                continue
            if rc in ("\n", "\r"):
                return -1
            if rc == "[":
                in_class = True
            elif rc == "]":
                in_class = False
            elif rc == "/" and not in_class:
                j += 1
                while j < n and src[j].isalpha():
                    j += 1
                return j
            j += 1
        return -1

    i = 0
    last_sig_tok = ""
    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            while i < n and src[i] != "\n":
                out.append(" ")
                i += 1
            continue
        if ch == "/" and nxt == "*":
            out.append(" ")
            out.append(" ")
            i += 2
            while i < n:
                if src[i] == "*" and i + 1 < n and src[i + 1] == "/":
                    out.append(" ")
                    out.append(" ")
                    i += 2
                    break
                out.append("\n" if src[i] == "\n" else " ")
                i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            out.append(quote)
            i += 1
            while i < n:
                c = src[i]
                if c == "\\" and i + 1 < n:
                    out.append(" ")
                    out.append("\n" if src[i + 1] == "\n" else " ")
                    i += 2
                    continue
                if c == quote:
                    out.append(quote)
                    i += 1
                    break
                out.append("\n" if c == "\n" else " ")
                i += 1
            last_sig_tok = "STR"
            continue
        if ch == "`":
            i = _skip_template(i)
            last_sig_tok = "STR"
            continue
        if ch == "/" and last_sig_tok in _JS_TS_REGEX_PREFIX_TOKS:
            end_rx = _try_scan_regex(i)
            if end_rx > i:
                out.append(" ")
                for _ in range(i + 1, end_rx):
                    out.append(" ")
                i = end_rx
                last_sig_tok = "REGEX"
                continue
        if ch.isspace():
            out.append(ch)
            i += 1
            continue
        if ch.isalnum() or ch in ("_", "$"):
            s0 = i
            while i < n and (src[i].isalnum() or src[i] in ("_", "$")):
                out.append(src[i])
                i += 1
            last_sig_tok = src[s0:i]
            continue
        if ch == "=" and nxt == ">":
            out.append("=")
            out.append(">")
            last_sig_tok = "=>"
            i += 2
            continue
        out.append(ch)
        last_sig_tok = ch
        i += 1
    return "".join(out)


def _join_sig_window(lines: Sequence[str], start_idx: int, max_lines: int = 12) -> str:
    """Joins a small lookahead window of lines for multiline arrow/method detection."""
    end_idx = min(len(lines), start_idx + max_lines)
    return "\n".join(lines[start_idx:end_idx])


def _looks_like_js_ts_fn_rhs(rhs_window: str) -> bool:
    """Returns True if the RHS of an assignment/property starts a function or arrow."""
    s = rhs_window.lstrip()
    if not s:
        return False
    if re.match(r"^(?:async\s+)?function\b", s):
        return True
    if re.match(r"^(?:async\s+)?[A-Za-z_$][A-Za-z0-9_$]*\s*=>", s):
        return True
    # Check `[async] [<T>] (...) [: RetType] =>` allowing balanced parens/types across lines
    m_pre = re.match(r"^(?:async\s+)?(?:<[^>]*?>\s*)?\(", s, flags=re.DOTALL)
    if not m_pre:
        return False
    idx = m_pre.end() - 1
    p_depth = 0
    n = len(s)
    while idx < n:
        ch = s[idx]
        if ch == "(":
            p_depth += 1
        elif ch == ")":
            p_depth -= 1
            if p_depth == 0:
                idx += 1
                break
        idx += 1
    if p_depth != 0:
        return False
    # After closing ')', skip optional TS return type annotation (with balanced {}, <>, (), [])
    b_depth = 0
    a_depth = 0
    sq_depth = 0
    par_depth = 0
    while idx < n:
        ch = s[idx]
        nxt = s[idx + 1] if idx + 1 < n else ""
        if b_depth == 0 and a_depth == 0 and sq_depth == 0 and par_depth == 0:
            if ch == "=" and nxt == ">":
                return True
            if ch in (";", ","):
                return False
            if ch == "{" and ":" not in s[m_pre.end() : idx]:
                return False
        if ch == "{":
            b_depth += 1
        elif ch == "}":
            b_depth = max(0, b_depth - 1)
        elif ch == "<":
            a_depth += 1
        elif ch == ">":
            a_depth = max(0, a_depth - 1)
        elif ch == "[":
            sq_depth += 1
        elif ch == "]":
            sq_depth = max(0, sq_depth - 1)
        elif ch == "(":
            par_depth += 1
        elif ch == ")":
            par_depth = max(0, par_depth - 1)
        idx += 1
    return False


def _looks_like_method_signature(sig_window: str) -> bool:
    """
    Distinguishes a true class/object method declaration `name(params)[: Ret] {`
    from a call expression `name(arg1, arg2),` inside a field initializer or decorator.
    """
    lp = sig_window.find("(")
    if lp == -1:
        return False
    p_depth = 0
    idx = lp
    n = len(sig_window)
    while idx < n:
        ch = sig_window[idx]
        if ch == "(":
            p_depth += 1
        elif ch == ")":
            p_depth -= 1
            if p_depth == 0:
                idx += 1
                break
        idx += 1
    if p_depth != 0:
        return False
    tail = sig_window[idx:].lstrip()
    if not tail:
        return False
    if tail.startswith("{"):
        return True
    if tail.startswith(":"):
        # TS return type annotation followed by opening `{` before `;` at top level
        b_depth = 0
        a_depth = 0
        sq_depth = 0
        par_depth = 0
        for j, ch in enumerate(tail[1:], start=1):
            if b_depth == 0 and a_depth == 0 and sq_depth == 0 and par_depth == 0:
                if ch == ";":
                    return False
                if ch == "{":
                    # Distinguish `{ prop: type } {` (object return type) from body `{`
                    # Either way a `{` after `:` in a class member indicates a method signature
                    return True
            if ch == "{":
                b_depth += 1
            elif ch == "}":
                b_depth = max(0, b_depth - 1)
            elif ch == "<":
                a_depth += 1
            elif ch == ">":
                a_depth = max(0, a_depth - 1)
            elif ch == "[":
                sq_depth += 1
            elif ch == "]":
                sq_depth = max(0, sq_depth - 1)
            elif ch == "(":
                par_depth += 1
            elif ch == ")":
                par_depth = max(0, par_depth - 1)
        return False
    return False


_JS_TS_PREFILTER_RX = re.compile(
    r"(?:parse_?http|parse_?request|parse_?headers|http_?parse|"
    r"verify_?jwt|decode_?jwt|validate_?jwt|parse_?jwt|verify_?token|"
    r"decrypt|verify_?tag|aead_?decrypt|unpad|pkcs7_?unpad|x25519|dh_?exchange|"
    r"resolve_?path|safe_?join|normalize_?path|sanitize_?path|join_?safe|resolve_?safe_?path|safe_?resolve)",
    re.IGNORECASE,
)


_CREDENTIAL_MASK_PATH_RX = re.compile(
    r"(?:^|[/\\._-])(?:credential[-_]?decode|credential[-_]?mask|"
    r"redact(?:ion|or|ed|ing)?|mask(?:ing|er|ed)?|scrub(?:bing|ber|bed)?|"
    r"log[-_]?scrub|dlp)(?:[/\\._-]|$)",
    re.IGNORECASE,
)

_CREDENTIAL_MASK_CONTEXT_RX = re.compile(
    r"(?:before\s+(?:it\s+gets\s+)?mask(?:ed|ing)|"
    r"extraction\s+candidates?\s+before\s+mask|"
    r"(?:credential|secret|token|jwt|pii)\s*(?:mask|redact|scrub)|"
    r"(?:mask|redact|scrub)(?:s|ed|ing)?\s+(?:credential|secret|token|jwt|claim|pii)|"
    r"log[-_\s]+scrub(?:bing)?|shape[-_\s]+only|"
    r"structurally\s+a\s+jwt|is\s+structurally\s+a\s+jwt|"
    r"without\s+verifying\s+(?:the\s+)?signature|"
    r"left\s+untouched\s+rather\s+than\s+masked)",
    re.IGNORECASE,
)

_AUTH_CRYPTO_CODE_RX = re.compile(
    r"\b(?:hmac|jwks|jwk|createVerify|createHmac|verify_signature|verifySignature|"
    r"check_signature|checkSignature|jsonwebtoken|jose|pyjwt|jwtVerify|jwt_verify|"
    r"publicKey|public_key|secretKey|secret_key|signingKey|signing_key|"
    r"subtle\.verify|crypto\.verify|authorize|authenticate|rbac|permissions?)\b",
    re.IGNORECASE,
)


def _is_non_auth_credential_mask_target(
    file_path: Path,
    symbol: str,
    file_src: str,
    *,
    is_js_ts: bool,
) -> bool:
    """
    Returns True when a `SUITE_JWT_OIDC` candidate is clearly a non-auth
    credential/secret masking, redaction, or log-scrubbing shape predicate
    with zero signature/HMAC/key/JWKS/authorization verification.
    """
    context_with_comments, code_only = _extract_symbol_context(file_src, symbol, is_js_ts=is_js_ts)
    if _AUTH_CRYPTO_CODE_RX.search(code_only):
        return False
    path_str = file_path.as_posix()
    if _CREDENTIAL_MASK_PATH_RX.search(path_str):
        return True
    if _CREDENTIAL_MASK_CONTEXT_RX.search(context_with_comments):
        return True
    return False


def _discover_js_ts_targets_in_file(
    js_path: Path,
    allowed_suites: set[str],
) -> List[Tuple[Path, str, str]]:
    try:
        raw_src = js_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []

    if not _JS_TS_PREFILTER_RX.search(raw_src):
        return []

    cleaned = _strip_js_ts_comments_and_strings(raw_src)
    lines = cleaned.splitlines()

    # Collect re-exported / CJS-exported root identifiers across the file
    reexported_roots: set[str] = set()
    alias_exports: List[str] = []
    has_cjs_exports = bool(re.search(r"\b(?:module\.)?exports\b", cleaned))
    for m_exp in re.finditer(r"\bexport\s*\{([^}]*)\}", cleaned, flags=re.DOTALL):
        for item in m_exp.group(1).split(","):
            tok = re.sub(r"^\s*type\s+", "", item).strip()
            if not tok:
                continue
            if " as " in tok:
                orig_n, alias_n = [p.strip() for p in tok.split(" as ", 1)]
                if orig_n and orig_n not in _JS_TS_CONTROL_KEYWORDS:
                    reexported_roots.add(orig_n)
                if alias_n and alias_n != "default" and alias_n not in _JS_TS_CONTROL_KEYWORDS:
                    alias_exports.append(alias_n)
            elif tok not in _JS_TS_CONTROL_KEYWORDS:
                reexported_roots.add(tok)
    for m_def in re.finditer(r"\bexport\s+default\s+([A-Za-z_$][A-Za-z0-9_$]*)\b", cleaned):
        ident = m_def.group(1)
        if ident not in _JS_TS_CONTROL_KEYWORDS:
            reexported_roots.add(ident)
    for m_cjs_obj in re.finditer(r"\bmodule\.exports\s*=\s*\{([^}]*)\}", cleaned, flags=re.DOTALL):
        for item in m_cjs_obj.group(1).split(","):
            part = item.strip()
            if not part:
                continue
            if ":" in part:
                k_name, v_name = [p.strip() for p in part.split(":", 1)]
                if re.match(r"^[A-Za-z_$][A-Za-z0-9_$]*$", k_name) and k_name not in _JS_TS_CONTROL_KEYWORDS:
                    reexported_roots.add(k_name)
                if re.match(r"^[A-Za-z_$][A-Za-z0-9_$]*$", v_name) and v_name not in _JS_TS_CONTROL_KEYWORDS:
                    reexported_roots.add(v_name)
            elif re.match(r"^[A-Za-z_$][A-Za-z0-9_$]*$", part) and part not in _JS_TS_CONTROL_KEYWORDS:
                reexported_roots.add(part)
    for m_cjs_id in re.finditer(r"\bmodule\.exports\s*=\s*([A-Za-z_$][A-Za-z0-9_$]*)\b", cleaned):
        ident = m_cjs_id.group(1)
        if ident not in _JS_TS_CONTROL_KEYWORDS:
            reexported_roots.add(ident)

    # Candidate entries: (symbol_name, leaf_name, is_exported)
    candidates: List[Tuple[str, str, bool]] = []
    depth = 0
    paren_depth = 0
    bracket_depth = 0
    active_class: Optional[str] = None
    active_class_exported = False
    class_depth = 0
    pending_class: Optional[Tuple[str, bool]] = None
    in_cjs_exports_obj = False
    cjs_obj_depth = 0
    pending_cjs_obj = False

    for line_idx, line in enumerate(lines):
        stripped = line.strip()
        line_open = line.count("{")
        line_close = line.count("}")
        line_popen = line.count("(")
        line_pclose = line.count(")")
        line_bopen = line.count("[")
        line_bclose = line.count("]")

        if depth == 0 and paren_depth == 0 and bracket_depth == 0 and stripped:
            if pending_class is not None and line_open > 0:
                active_class, active_class_exported = pending_class
                class_depth = 1
                pending_class = None
            elif pending_cjs_obj and line_open > 0:
                in_cjs_exports_obj = True
                cjs_obj_depth = 1
                pending_cjs_obj = False

            if not stripped.startswith("@") and not re.match(r"^(?:export\s+)?(?:declare|interface|type)\b", stripped):
                m_cls = _JS_TS_CLASS_DECL_RX.match(line)
                if m_cls:
                    cname = m_cls.group(2)
                    if not cname.startswith("_"):
                        is_cls_exp = bool(m_cls.group(1)) or (cname in reexported_roots)
                        if line_open > 0:
                            active_class = cname
                            active_class_exported = is_cls_exp
                            class_depth = 1
                        else:
                            pending_class = (cname, is_cls_exp)
                else:
                    if re.match(r"^\s*module\.exports\s*=\s*\{", line):
                        in_cjs_exports_obj = True
                        cjs_obj_depth = 1
                    elif re.match(r"^\s*module\.exports\s*=\s*$", line):
                        pending_cjs_obj = True

                    m_cjs_fn = _JS_TS_CJS_FUNC_RX.match(line)
                    if m_cjs_fn:
                        fname = m_cjs_fn.group(1)
                        candidates.append((fname, fname, True))
                    else:
                        m_fn = _JS_TS_FUNC_DECL_RX.match(line)
                        if m_fn:
                            fname = m_fn.group(2)
                            is_exp = bool(m_fn.group(1)) or (fname in reexported_roots)
                            candidates.append((fname, fname, is_exp))
                        else:
                            m_var = _JS_TS_VAR_ASSIGN_RX.match(line)
                            if m_var:
                                vname = m_var.group(2)
                                rhs_head = m_var.group(3)
                                rhs_win = rhs_head + "\n" + _join_sig_window(lines, line_idx + 1, max_lines=10)
                                if _looks_like_js_ts_fn_rhs(rhs_win):
                                    is_exp = bool(m_var.group(1)) or (vname in reexported_roots)
                                    candidates.append((vname, vname, is_exp))
                            else:
                                m_cjs = _JS_TS_CJS_PROP_RX.match(line)
                                if m_cjs:
                                    pname = m_cjs.group(1)
                                    candidates.append((pname, pname, True))
        elif active_class is not None and depth == class_depth and paren_depth == 0 and bracket_depth == 0 and stripped:
            if not stripped.startswith("@") and not re.match(r"^(?:abstract|declare)\b", stripped):
                m_fld = _JS_TS_CLASS_FIELD_ASSIGN_RX.match(line)
                if m_fld:
                    vis = (m_fld.group(1) or "").strip()
                    mname = m_fld.group(2)
                    rhs_win = m_fld.group(3) + "\n" + _join_sig_window(lines, line_idx + 1, max_lines=10)
                    if (
                        vis not in ("private", "protected")
                        and mname not in _JS_TS_CONTROL_KEYWORDS
                        and _looks_like_js_ts_fn_rhs(rhs_win)
                    ):
                        candidates.append((f"{active_class}.{mname}", mname, active_class_exported))
                else:
                    m_meth = _JS_TS_CLASS_METHOD_RX.match(line)
                    if m_meth:
                        vis = (m_meth.group(1) or "").strip()
                        mname = m_meth.group(2)
                        sig_win = _join_sig_window(lines, line_idx, max_lines=10)
                        if (
                            vis not in ("private", "protected")
                            and mname not in _JS_TS_CONTROL_KEYWORDS
                            and _looks_like_method_signature(sig_win)
                        ):
                            candidates.append((f"{active_class}.{mname}", mname, active_class_exported))
        elif in_cjs_exports_obj and depth == cjs_obj_depth and paren_depth == 0 and bracket_depth == 0 and stripped:
            m_op = _JS_TS_OBJ_PROP_ASSIGN_RX.match(line)
            if m_op and m_op.group(1) not in _JS_TS_CONTROL_KEYWORDS:
                oname = m_op.group(1)
                rhs_win = m_op.group(2) + "\n" + _join_sig_window(lines, line_idx + 1, max_lines=10)
                if _looks_like_js_ts_fn_rhs(rhs_win):
                    candidates.append((oname, oname, True))
            else:
                m_om = _JS_TS_OBJ_METHOD_START_RX.match(line)
                if m_om and m_om.group(1) not in _JS_TS_CONTROL_KEYWORDS:
                    oname = m_om.group(1)
                    sig_win = _join_sig_window(lines, line_idx, max_lines=10)
                    if _looks_like_method_signature(sig_win):
                        candidates.append((oname, oname, True))

        depth = max(0, depth + line_open - line_close)
        paren_depth = max(0, paren_depth + line_popen - line_pclose)
        bracket_depth = max(0, bracket_depth + line_bopen - line_bclose)
        if active_class is not None and depth < class_depth:
            active_class = None
            active_class_exported = False
            class_depth = 0
        if in_cjs_exports_obj and depth < cjs_obj_depth:
            in_cjs_exports_obj = False
            cjs_obj_depth = 0

    for alias_n in alias_exports:
        if alias_n and not alias_n.startswith("_"):
            candidates.append((alias_n, alias_n, True))

    found: List[Tuple[Path, str, str]] = []
    seen: set[Tuple[str, str]] = set()
    for sym, leaf, is_exp in candidates:
        if not leaf or leaf.startswith(("_", "#")):
            continue
        root_sym = sym.split(".", 1)[0]
        if not (is_exp or root_sym in reexported_roots or (has_cjs_exports and f"exports.{root_sym}" in cleaned)):
            continue
        for suite_name in _match_symbol_suites(leaf, allowed_suites):
            if suite_name == SUITE_PATH_URI and leaf.lower() in ("normalizepathsarray", "normalize_paths_array"):
                continue
            if suite_name == SUITE_JWT_OIDC and _is_non_auth_credential_mask_target(
                js_path, sym, raw_src, is_js_ts=True
            ):
                continue
            key = (sym, suite_name)
            if key not in seen:
                seen.add(key)
                found.append((js_path, sym, suite_name))
    return found


def _discover_repo_targets(
    root: Path,
    suites: Sequence[str],
) -> List[Tuple[Path, str, str]]:
    """
    Discovers candidate `(file_path, symbol_name, suite)` tuples across both
    Python (`.py`) and JavaScript/TypeScript (`.js`, `.mjs`, `.cjs`, `.ts`,
    `.tsx`, `.mts`, `.cts`) files under `root`.
    """
    allowed_suites = set(suites)
    targets: List[Tuple[Path, str, str]] = []

    py_files: List[Path] = []
    js_files: List[Path] = []

    if root.is_file():
        suf = root.suffix.lower()
        if suf in _PYTHON_EXTS:
            py_files = [root]
        elif suf in _JS_TS_EXTS:
            js_files = [root]
    else:
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS and not d.startswith(".")]
            for fname in sorted(filenames):
                ext = os.path.splitext(fname)[1].lower()
                if ext in _PYTHON_EXTS:
                    if fname.startswith("test_") or fname.endswith("_test.py"):
                        continue
                    py_files.append(Path(dirpath) / fname)
                elif ext in _JS_TS_EXTS:
                    if _is_js_ts_skipped_file(fname):
                        continue
                    js_files.append(Path(dirpath) / fname)

    for py_path in py_files:
        try:
            src = py_path.read_text(encoding="utf-8", errors="replace")
            tree = ast.parse(src, filename=str(py_path))
        except (OSError, SyntaxError):
            continue

        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if node.name.startswith("_"):
                    continue
                for suite_name in _match_symbol_suites(node.name, allowed_suites):
                    if suite_name == SUITE_PATH_URI and node.name.lower() in ("normalizepathsarray", "normalize_paths_array"):
                        continue
                    if suite_name == SUITE_JWT_OIDC and _is_non_auth_credential_mask_target(
                        py_path, node.name, src, is_js_ts=False
                    ):
                        continue
                    targets.append((py_path, node.name, suite_name))
            elif isinstance(node, ast.ClassDef) and not node.name.startswith("_"):
                for sub in node.body:
                    if not isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)) or sub.name.startswith("_"):
                        continue
                    qual = f"{node.name}.{sub.name}"
                    for suite_name in _match_symbol_suites(sub.name, allowed_suites):
                        if suite_name == SUITE_PATH_URI and sub.name.lower() in ("normalizepathsarray", "normalize_paths_array"):
                            continue
                        if suite_name == SUITE_JWT_OIDC and _is_non_auth_credential_mask_target(
                            py_path, qual, src, is_js_ts=False
                        ):
                            continue
                        targets.append((py_path, qual, suite_name))

    for js_path in js_files:
        targets.extend(_discover_js_ts_targets_in_file(js_path, allowed_suites))

    return targets


_ISOLATED_RUNNER_CODE = r'''
import importlib
import importlib.util
import inspect
import json
import os
import socket
import sys
from pathlib import Path

_REAL_SOCKET = socket.socket

class _OfflineSocket(_REAL_SOCKET):
    def connect(self, *args, **kwargs):
        raise PermissionError("rfchunt_offline_isolation: network disabled")
    def connect_ex(self, *args, **kwargs):
        raise PermissionError("rfchunt_offline_isolation: network disabled")
    def sendto(self, *args, **kwargs):
        raise PermissionError("rfchunt_offline_isolation: network disabled")

def _blocked_net(*args, **kwargs):
    raise PermissionError("rfchunt_offline_isolation: network disabled")


def _load_target_module(fpath: str, repo_root: str):
    p = Path(fpath).resolve()
    # Walk up package directories containing __init__.py so relative imports work cleanly.
    pkg_parts = [p.stem]
    cur = p.parent
    while (cur / "__init__.py").is_file():
        pkg_parts.insert(0, cur.name)
        cur = cur.parent
    if len(pkg_parts) > 1:
        pkg_parent = str(cur)
        if pkg_parent not in sys.path:
            sys.path.insert(0, pkg_parent)
        try:
            return importlib.import_module(".".join(pkg_parts))
        except Exception:
            pass
    if str(p.parent) not in sys.path:
        sys.path.insert(0, str(p.parent))
    spec = importlib.util.spec_from_file_location("_rfchunt_target_mod", str(p))
    if spec is None or spec.loader is None:
        return None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _resolve_target_callable(mod, sym: str):
    parts = sym.split(".")
    if len(parts) == 1:
        fn = getattr(mod, parts[0], None)
        return fn if callable(fn) else None
    cls = getattr(mod, parts[0], None)
    if cls is None:
        return None
    attr_name = parts[1]
    raw_attr = inspect.getattr_static(cls, attr_name, None) if isinstance(cls, type) else getattr(cls, attr_name, None)
    if isinstance(raw_attr, (staticmethod, classmethod)):
        fn = getattr(cls, attr_name, None)
        return fn if callable(fn) else None
    if isinstance(cls, type):
        # Regular instance method: instantiate cls() (or cls.__new__(cls) fallback) so self is bound.
        inst = None
        try:
            inst = cls()
        except Exception:
            try:
                inst = cls.__new__(cls)
            except Exception:
                inst = None
        if inst is not None:
            fn = getattr(inst, attr_name, None)
            if callable(fn):
                return fn
    fn = getattr(cls, attr_name, None)
    return fn if callable(fn) else None


def main():
    job_path = Path(sys.argv[1])
    out_path = Path(sys.argv[2])
    job = json.loads(job_path.read_text(encoding="utf-8"))
    fuzzer_dir = job["fuzzer_repo_root"]
    if fuzzer_dir and fuzzer_dir not in sys.path:
        sys.path.insert(0, fuzzer_dir)

    from engine.formal_diff_fuzzer import _evaluate_callable_against_suite

    repo_root = job["repo_root"]
    if repo_root and repo_root not in sys.path:
        sys.path.insert(0, repo_root)

    socket.socket = _OfflineSocket
    socket.create_connection = _blocked_net

    results = []
    cases_executed = 0
    for item in job["targets"]:
        fpath = item["file_path"]
        sym = item["symbol"]
        suite = item["suite"]
        allowed_root = job.get("allowed_root", "/srv/public")
        try:
            mod = _load_target_module(fpath, repo_root)
            if mod is None:
                continue
            fn = _resolve_target_callable(mod, sym)
            if not callable(fn):
                continue
            cases, discs = _evaluate_callable_against_suite(
                fn,
                suite,
                target_file=fpath,
                target_symbol=sym,
                allowed_root=allowed_root,
            )
            cases_executed += len(cases)
            for d in discs:
                results.append(d.to_dict())
        except Exception:
            continue

    out_path.write_text(
        json.dumps({"cases_executed": cases_executed, "discrepancies": results}),
        encoding="utf-8",
    )

if __name__ == "__main__":
    main()
'''


_NODE_PERMISSION_FLAG_CACHE: Dict[str, bool] = {}


def _node_supports_permission_flag(node_bin: str) -> bool:
    if node_bin in _NODE_PERMISSION_FLAG_CACHE:
        return _NODE_PERMISSION_FLAG_CACHE[node_bin]
    try:
        proc = _run_silent_subprocess(
            [node_bin, "--permission", "-e", ""],
            timeout=None,
        )
        supported = proc.returncode == 0
    except OSError:
        supported = False
    _NODE_PERMISSION_FLAG_CACHE[node_bin] = supported
    return supported


def _serialize_for_node(obj: Any) -> Any:
    if isinstance(obj, (bytes, bytearray)):
        return {
            "__rfchunt_type__": "bytes",
            "b64": base64.b64encode(bytes(obj)).decode("ascii"),
        }
    if isinstance(obj, Path):
        return str(obj)
    if isinstance(obj, dict):
        return {str(k): _serialize_for_node(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_serialize_for_node(v) for v in obj]
    return obj


def _deserialize_from_node(obj: Any) -> Any:
    if isinstance(obj, dict):
        if obj.get("__rfchunt_type__") == "bytes" and isinstance(obj.get("b64"), str):
            try:
                return base64.b64decode(obj["b64"].encode("ascii"))
            except ValueError:
                return b""
        return {k: _deserialize_from_node(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_deserialize_from_node(v) for v in obj]
    return obj


def _resolve_js_read_root(root_path: Path, target_files: Sequence[Path]) -> Path:
    """
    Computes the safe read-only root for Node `--permission --allow-fs-read`.
    When `root_path` is a directory, returns `root_path.resolve()`.
    When `root_path` is a single file, widens safely to its enclosing package/repo
    root (containing `package.json`, `tsconfig.json`, or `.git`) or referenced
    relative `../` import ancestor without ever widening to `%TEMP%`, home, or
    drive root.
    """
    resolved_root = root_path.resolve()
    if resolved_root.is_dir():
        return resolved_root

    temp_root = Path(tempfile.gettempdir()).resolve()
    home_root = Path.home().resolve()
    forbidden = {temp_root, home_root, resolved_root.anchor and Path(resolved_root.anchor).resolve()}

    def _is_safe_dir(d: Path) -> bool:
        try:
            rd = d.resolve()
        except OSError:
            return False
        if rd == rd.parent or rd in forbidden:
            return False
        return rd.is_dir()

    base = resolved_root.parent
    candidate_roots: List[Path] = [base]

    # Walk up (bounded) for package.json / tsconfig.json / .git
    cur = base
    for _ in range(6):
        if not _is_safe_dir(cur):
            break
        if (cur / "package.json").is_file() or (cur / "tsconfig.json").is_file() or (cur / ".git").exists():
            candidate_roots.append(cur)
            break
        cur = cur.parent

    # Also inspect static relative `../` imports in target files so single-file scans succeed
    rel_up_rx = re.compile(r"""(?:from\s+|require\s*\(\s*|import\s*\(\s*|import\s+)['"](\.\.(?:/[^'"]*)?)['"]""")
    for tf in target_files:
        try:
            txt = tf.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for m in rel_up_rx.finditer(txt):
            spec = m.group(1)
            try:
                target_parent = (tf.parent / spec).resolve().parent
            except OSError:
                continue
            if _is_safe_dir(target_parent):
                candidate_roots.append(target_parent)

    try:
        common = Path(os.path.commonpath([str(p) for p in candidate_roots])).resolve()
        if _is_safe_dir(common):
            return common
    except ValueError:
        pass
    return base


def _collect_node_module_dirs(root_path: Path, target_files: Sequence[Path]) -> List[str]:
    dirs: List[str] = []
    search_root = _resolve_js_read_root(root_path, target_files)
    temp_root = Path(tempfile.gettempdir()).resolve()
    home_root = Path.home().resolve()
    seen: set[str] = set()
    for tf in target_files:
        cur = tf.parent.resolve()
        for _ in range(10):
            if cur == temp_root or cur == home_root or cur.parent == cur:
                break
            nm = cur / "node_modules"
            if nm.is_dir():
                s_nm = str(nm.resolve())
                if s_nm not in seen:
                    seen.add(s_nm)
                    dirs.append(s_nm)
            if cur == search_root:
                break
            cur = cur.parent
    root_nm = search_root / "node_modules"
    if root_nm.is_dir():
        s_nm = str(root_nm.resolve())
        if s_nm not in seen:
            seen.add(s_nm)
            dirs.append(s_nm)
    return dirs


_ISOLATED_NODE_RUNNER_CODE = r'''
'use strict';

const fs = require('fs');
const path = require('path');
const moduleApi = require('module');
const { pathToFileURL, fileURLToPath } = require('url');
const net = require('net');
const tls = require('tls');
const http = require('http');
const https = require('https');
const dgram = require('dgram');
const dns = require('dns');
const childProcess = require('child_process');

function _blockNet() {
  throw new Error('rfchunt_offline_isolation: network disabled');
}

function _blockProc() {
  throw new Error('rfchunt_offline_isolation: child_process disabled');
}

// Synchronous defense-in-depth network & child-process isolation
// (in addition to Node --permission without --allow-net / --allow-child-process)
try { net.Socket.prototype.connect = _blockNet; } catch (_) {}
try { net.connect = _blockNet; net.createConnection = _blockNet; } catch (_) {}
try { tls.connect = _blockNet; } catch (_) {}
try { http.request = _blockNet; http.get = _blockNet; } catch (_) {}
try { https.request = _blockNet; https.get = _blockNet; } catch (_) {}
try { dgram.createSocket = _blockNet; } catch (_) {}
try {
  dns.lookup = _blockNet;
  dns.resolve = _blockNet;
  dns.resolve4 = _blockNet;
  dns.resolve6 = _blockNet;
  if (dns.promises) {
    dns.promises.lookup = async () => _blockNet();
    dns.promises.resolve = async () => _blockNet();
  }
} catch (_) {}
try { globalThis.fetch = async () => _blockNet(); } catch (_) {}
try {
  globalThis.WebSocket = class OfflineBlockedWebSocket {
    constructor() { _blockNet(); }
  };
} catch (_) {}
try {
  childProcess.exec = _blockProc;
  childProcess.execSync = _blockProc;
  childProcess.execFile = _blockProc;
  childProcess.execFileSync = _blockProc;
  childProcess.spawn = _blockProc;
  childProcess.spawnSync = _blockProc;
  childProcess.fork = _blockProc;
} catch (_) {}

process.on('unhandledRejection', () => {});

function stripJsCommentsAndStrings(src) {
  let out = '';
  let i = 0;
  const n = src.length;
  while (i < n) {
    const ch = src[i];
    const nxt = src[i + 1] || '';
    if (ch === '/' && nxt === '/') {
      while (i < n && src[i] !== '\n') { out += ' '; i++; }
      continue;
    }
    if (ch === '/' && nxt === '*') {
      out += '  ';
      i += 2;
      while (i < n && !(src[i] === '*' && src[i + 1] === '/')) {
        out += src[i] === '\n' ? '\n' : ' ';
        i++;
      }
      if (i < n) { out += '  '; i += 2; }
      continue;
    }
    if (ch === "'" || ch === '"' || ch === '`') {
      const q = ch;
      out += ' ';
      i++;
      while (i < n) {
        if (src[i] === '\\' && i + 1 < n) {
          out += src[i + 1] === '\n' ? ' \n' : '  ';
          i += 2;
          continue;
        }
        const c = src[i];
        out += c === '\n' ? '\n' : ' ';
        i++;
        if (c === q) break;
      }
      continue;
    }
    out += ch;
    i++;
  }
  return out;
}

function splitTopLevelCommas(body) {
  const parts = [];
  let cur = '';
  let depth = 0;
  let i = 0;
  const n = body.length;
  while (i < n) {
    const ch = body[i];
    const nxt = body[i + 1] || '';
    if (ch === '/' && nxt === '/') {
      while (i < n && body[i] !== '\n') i++;
      continue;
    }
    if (ch === '/' && nxt === '*') {
      i += 2;
      while (i < n && !(body[i] === '*' && body[i + 1] === '/')) i++;
      i += 2;
      continue;
    }
    if (ch === "'" || ch === '"' || ch === '`') {
      const q = ch;
      cur += ch;
      i++;
      while (i < n) {
        if (body[i] === '\\' && i + 1 < n) { cur += body[i] + body[i + 1]; i += 2; continue; }
        cur += body[i];
        if (body[i] === q) { i++; break; }
        i++;
      }
      continue;
    }
    if (ch === '(' || ch === '[' || ch === '{' || ch === '<') depth++;
    else if (ch === ')' || ch === ']' || ch === '}' || ch === '>') depth = Math.max(0, depth - 1);
    if (ch === ',' && depth === 0) {
      parts.push(cur);
      cur = '';
    } else {
      cur += ch;
    }
    i++;
  }
  if (cur.trim()) parts.push(cur);
  return parts;
}

function findMatchingDelim(src, openIdx, openCh, closeCh) {
  let depth = 0;
  let i = openIdx;
  const n = src.length;
  while (i < n) {
    const ch = src[i];
    const nxt = src[i + 1] || '';
    if (ch === '/' && nxt === '/') {
      while (i < n && src[i] !== '\n') i++;
      continue;
    }
    if (ch === '/' && nxt === '*') {
      i += 2;
      while (i < n && !(src[i] === '*' && src[i + 1] === '/')) i++;
      i += 2;
      continue;
    }
    if (ch === "'" || ch === '"' || ch === '`') {
      const q = ch;
      i++;
      while (i < n) {
        if (src[i] === '\\' && i + 1 < n) { i += 2; continue; }
        if (src[i] === q) { i++; break; }
        i++;
      }
      continue;
    }
    if (ch === openCh) depth++;
    else if (ch === closeCh) {
      depth--;
      if (depth === 0) return i;
    }
    i++;
  }
  return -1;
}

function lowerTsEnums(src) {
  const rx = /(^|[^\w$])(declare\s+)?(export\s+)?(?:const\s+)?enum\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\{/gm;
  let out = '';
  let lastIdx = 0;
  let m;
  while ((m = rx.exec(src)) !== null) {
    const isDeclare = Boolean(m[2]);
    if (isDeclare) continue;
    const openBrace = m.index + m[0].length - 1;
    const closeBrace = findMatchingDelim(src, openBrace, '{', '}');
    if (closeBrace === -1) continue;
    const prefix = m[1] || '';
    const exp = m[3] || '';
    const name = m[4];
    const body = src.slice(openBrace + 1, closeBrace);
    let nextNum = 0;
    const entries = [];
    for (const rawPart of splitTopLevelCommas(body)) {
      const part = rawPart.trim();
      if (!part) continue;
      const eq = part.indexOf('=');
      if (eq !== -1) {
        const k = part.slice(0, eq).trim().replace(/^['"]|['"]$/g, '');
        const v = part.slice(eq + 1).trim();
        const num = Number(v);
        if (!Number.isNaN(num) && /^-?\d+$/.test(v)) nextNum = num + 1;
        entries.push(JSON.stringify(k) + ': ' + v);
      } else {
        const k = part.replace(/^['"]|['"]$/g, '');
        entries.push(JSON.stringify(k) + ': ' + (nextNum++));
      }
    }
    out += src.slice(lastIdx, m.index) + prefix + exp + 'const ' + name + ' = {' + entries.join(', ') + '};';
    lastIdx = closeBrace + 1;
    rx.lastIndex = lastIdx;
  }
  out += src.slice(lastIdx);
  return out;
}

function lowerTsNamespaces(src) {
  const rx = /(^|[^\w$])(declare\s+)?(export\s+)?namespace\s+([A-Za-z_$][A-Za-z0-9_$.]*)\s*\{/gm;
  let out = '';
  let lastIdx = 0;
  let m;
  while ((m = rx.exec(src)) !== null) {
    if (m[2]) continue;
    const openBrace = m.index + m[0].length - 1;
    const closeBrace = findMatchingDelim(src, openBrace, '{', '}');
    if (closeBrace === -1) continue;
    const prefix = m[1] || '';
    const exp = m[3] || '';
    const nsName = m[4].split('.')[0];
    let body = src.slice(openBrace + 1, closeBrace);
    const exportsToAttach = [];
    body = body.replace(
      /(^[ \t]*)export\s+(?:(async\s+)?function(\s*\*?\s*)([A-Za-z_$][A-Za-z0-9_$]*)|(const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)|class\s+([A-Za-z_$][A-Za-z0-9_$]*))/gm,
      (_, indent, asyncKw, starSp, fnName, varKind, varName, clsName) => {
        if (fnName) {
          exportsToAttach.push(fnName);
          return indent + (asyncKw || '') + 'function' + starSp + fnName;
        }
        if (varName) {
          exportsToAttach.push(varName);
          return indent + varKind + ' ' + varName;
        }
        if (clsName) {
          exportsToAttach.push(clsName);
          return indent + 'class ' + clsName;
        }
        return _;
      }
    );
    const attach = exportsToAttach.map((k) => `${nsName}.${k} = ${k};`).join(' ');
    const lowered =
      `${exp}const ${nsName} = {}; (function (${nsName}) { ${body} ${attach} })(${nsName});`;
    out += src.slice(lastIdx, m.index) + prefix + lowered;
    lastIdx = closeBrace + 1;
    rx.lastIndex = lastIdx;
  }
  out += src.slice(lastIdx);
  return out;
}

function lowerTsParamProps(src) {
  const rx = /\bconstructor\s*\(/g;
  let out = '';
  let lastIdx = 0;
  let m;
  while ((m = rx.exec(src)) !== null) {
    const openParen = m.index + m[0].length - 1;
    const closeParen = findMatchingDelim(src, openParen, '(', ')');
    if (closeParen === -1) continue;
    let bodyStart = closeParen + 1;
    while (bodyStart < src.length && /\s/.test(src[bodyStart])) bodyStart++;
    if (src[bodyStart] !== '{') continue;
    const paramsRaw = src.slice(openParen + 1, closeParen);
    if (!/\b(?:public|private|protected|readonly)\b/.test(paramsRaw)) continue;
    const bodyEnd = findMatchingDelim(src, bodyStart, '{', '}');
    if (bodyEnd === -1) continue;

    const parts = splitTopLevelCommas(paramsRaw);
    const cleanParams = [];
    const assigns = [];
    for (const part of parts) {
      const pm = part.match(/^\s*(?:(?:public|private|protected|readonly)\s+)+([A-Za-z_$][A-Za-z0-9_$]*)([\s\S]*)$/);
      if (pm) {
        cleanParams.push(pm[1] + pm[2]);
        assigns.push('this.' + pm[1] + ' = ' + pm[1] + ';');
      } else {
        cleanParams.push(part);
      }
    }
    if (!assigns.length) continue;

    let bodySrc = src.slice(bodyStart + 1, bodyEnd);
    const assignChunk = ' ' + assigns.join(' ') + ' ';
    const superMatch = /\bsuper\s*\(/.exec(bodySrc);
    if (superMatch) {
      const supOpen = superMatch.index + superMatch[0].length - 1;
      const supClose = findMatchingDelim(bodySrc, supOpen, '(', ')');
      if (supClose !== -1) {
        let insPos = supClose + 1;
        while (insPos < bodySrc.length && /[ \t]/.test(bodySrc[insPos])) insPos++;
        if (bodySrc[insPos] === ';') insPos++;
        else bodySrc = bodySrc.slice(0, insPos) + ';' + bodySrc.slice(insPos), insPos++;
        bodySrc = bodySrc.slice(0, insPos) + assignChunk + bodySrc.slice(insPos);
      } else {
        bodySrc = assignChunk + bodySrc;
      }
    } else {
      bodySrc = assignChunk + bodySrc;
    }

    out += src.slice(lastIdx, m.index) + 'constructor(' + cleanParams.join(', ') + ') {' + bodySrc + '}';
    lastIdx = bodyEnd + 1;
    rx.lastIndex = lastIdx;
  }
  out += src.slice(lastIdx);
  return out;
}

function stripJsxFromTsx(src) {
  let out = '';
  let i = 0;
  const n = src.length;
  let lastSigTok = '';

  const isIdentChar = (c) => /[A-Za-z0-9_$]/.test(c);
  const canStartJsx = (tok) => (
    tok === '' || tok === 'return' || tok === '=>' || tok === '(' || tok === '[' ||
    tok === '{' || tok === ',' || tok === ';' || tok === '?' || tok === ':' ||
    tok === '=' || tok === '!' || tok === '&&' || tok === '||' || tok === '??'
  );

  function skipString(idx, quote) {
    idx++;
    while (idx < n) {
      if (src[idx] === '\\') { idx += 2; continue; }
      if (quote === '`' && src[idx] === '$' && src[idx + 1] === '{') {
        idx = skipBalancedBraces(idx + 1);
        continue;
      }
      if (src[idx] === quote) return idx + 1;
      idx++;
    }
    return n;
  }

  function skipRegex(idx) {
    idx++;
    let inClass = false;
    while (idx < n) {
      const ch = src[idx];
      if (ch === '\\') { idx += 2; continue; }
      if (ch === '[') inClass = true;
      else if (ch === ']') inClass = false;
      else if (ch === '/' && !inClass) {
        idx++;
        while (idx < n && /[a-z]/i.test(src[idx])) idx++;
        return idx;
      } else if (ch === '\n') {
        return idx;
      }
      idx++;
    }
    return n;
  }

  function skipBalancedAngles(idx) {
    let depth = 0;
    while (idx < n) {
      const ch = src[idx];
      if (ch === "'" || ch === '"' || ch === '`') { idx = skipString(idx, ch); continue; }
      if (ch === '{') { idx = skipBalancedBraces(idx); continue; }
      if (ch === '<') depth++;
      else if (ch === '>') { depth--; if (depth === 0) return idx + 1; }
      idx++;
    }
    return n;
  }

  function skipBalancedBraces(idx) {
    let depth = 0;
    let tok = '{';
    while (idx < n) {
      const ch = src[idx];
      if (ch === "'" || ch === '"' || ch === '`') { idx = skipString(idx, ch); tok = 'STR'; continue; }
      if (ch === '/' && src[idx + 1] === '/') {
        while (idx < n && src[idx] !== '\n') idx++;
        continue;
      }
      if (ch === '/' && src[idx + 1] === '*') {
        idx += 2;
        while (idx < n && !(src[idx] === '*' && src[idx + 1] === '/')) idx++;
        idx += 2;
        continue;
      }
      if (ch === '/' && canStartJsx(tok)) {
        idx = skipRegex(idx);
        tok = 'REGEX';
        continue;
      }
      if (ch === '{') { depth++; tok = '{'; }
      else if (ch === '}') { depth--; tok = '}'; if (depth === 0) return idx + 1; }
      else if (!/\s/.test(ch)) { tok = ch; }
      idx++;
    }
    return n;
  }

  function skipJsxElement(startIdx) {
    let idx = startIdx + 1;
    let tagName = '';
    if (src[idx] === '>') {
      idx++;
    } else {
      const tagStart = idx;
      while (idx < n && /[A-Za-z0-9_$.-]/.test(src[idx])) idx++;
      tagName = src.slice(tagStart, idx);
      if (!tagName) return -1;
      let probe = idx;
      while (probe < n && /\s/.test(src[probe])) probe++;
      if (src.slice(probe).startsWith('extends ') || src[probe] === ',') return -1;
      if (src[probe] === '>' && src[probe + 1] === '(') return -1;
      // Handle generic JSX elements like `<Select<string> value="a" />`
      if (src[idx] === '<') {
        idx = skipBalancedAngles(idx);
      }
      let selfClosing = false;
      while (idx < n) {
        const ch = src[idx];
        if (ch === "'" || ch === '"' || ch === '`') { idx = skipString(idx, ch); continue; }
        if (ch === '{') { idx = skipBalancedBraces(idx); continue; }
        if (ch === '/' && src[idx + 1] === '>') { selfClosing = true; idx += 2; break; }
        if (ch === '>') { idx++; break; }
        idx++;
      }
      if (selfClosing) return idx;
    }
    let depth = 1;
    while (idx < n && depth > 0) {
      const ch = src[idx];
      if (ch === '{') { idx = skipBalancedBraces(idx); continue; }
      if (ch === '<') {
        if (src[idx + 1] === '/') {
          idx += 2;
          while (idx < n && src[idx] !== '>') idx++;
          idx++;
          depth--;
          continue;
        }
        const nestedEnd = skipJsxElement(idx);
        if (nestedEnd > idx) { idx = nestedEnd; continue; }
      }
      idx++;
    }
    return idx;
  }

  while (i < n) {
    const ch = src[i];
    if (ch === '/' && src[i + 1] === '/') {
      const s = i;
      while (i < n && src[i] !== '\n') i++;
      out += src.slice(s, i);
      continue;
    }
    if (ch === '/' && src[i + 1] === '*') {
      const s = i;
      i += 2;
      while (i < n && !(src[i] === '*' && src[i + 1] === '/')) i++;
      i += 2;
      out += src.slice(s, i);
      continue;
    }
    if (ch === "'" || ch === '"' || ch === '`') {
      const end = skipString(i, ch);
      out += src.slice(i, end);
      lastSigTok = 'STR';
      i = end;
      continue;
    }
    if (ch === '/' && canStartJsx(lastSigTok)) {
      const end = skipRegex(i);
      out += src.slice(i, end);
      lastSigTok = 'REGEX';
      i = end;
      continue;
    }
    if (ch === '<' && canStartJsx(lastSigTok)) {
      const nextCh = src[i + 1] || '';
      if (nextCh === '>' || /[A-Za-z_$]/.test(nextCh)) {
        const end = skipJsxElement(i);
        if (end > i) {
          out += 'null';
          lastSigTok = 'NULL';
          i = end;
          continue;
        }
      }
    }
    if (/\s/.test(ch)) {
      out += ch;
      i++;
      continue;
    }
    if (isIdentChar(ch)) {
      const s = i;
      while (i < n && isIdentChar(src[i])) i++;
      const tok = src.slice(s, i);
      out += tok;
      lastSigTok = tok;
      continue;
    }
    const two = src.slice(i, i + 2);
    if (two === '=>' || two === '&&' || two === '||' || two === '??') {
      out += two;
      lastSigTok = two;
      i += 2;
      continue;
    }
    out += ch;
    lastSigTok = ch;
    i++;
  }
  return out;
}

function loadRepoTypeScript(repoRoot, nodeModuleDirs) {
  const roots = [];
  if (repoRoot) roots.push(path.join(repoRoot, 'package.json'));
  for (const nm of (nodeModuleDirs || [])) {
    roots.push(path.join(nm, '_rfchunt_anchor.cjs'));
  }
  for (const anchor of roots) {
    try {
      const req = moduleApi.createRequire(anchor);
      const tsMod = req('typescript');
      if (tsMod && typeof tsMod.transpileModule === 'function') return tsMod;
    } catch (_) {}
  }
  return null;
}

function detectTsModuleFormat(fp, raw) {
  const low = fp.toLowerCase();
  if (low.endsWith('.cts')) return 'commonjs';
  if (low.endsWith('.mts')) return 'module';
  const stripped = stripJsCommentsAndStrings(raw);
  const hasRuntimeEsm = /(?:^|[;\n])\s*(?:import\s+(?!type\b)(?:[\w*{]|['"])|export\s+(?!type\b)(?:default\b|const\b|let\b|var\b|function\b|async\s+function\b|class\b|enum\b|namespace\b|\{|\*))/m.test(stripped);
  const hasCjs = /\b(?:module\.exports|exports\.[A-Za-z_$])\b/.test(stripped);
  return (hasCjs && !hasRuntimeEsm) ? 'commonjs' : 'module';
}

function registerTsHooks(repoRoot, nodeModuleDirs) {
  const tsCompiler = loadRepoTypeScript(repoRoot, nodeModuleDirs);
  const nmDirs = Array.isArray(nodeModuleDirs) ? nodeModuleDirs : [];

  if (typeof moduleApi.registerHooks !== 'function') {
    if (tsCompiler && require.extensions) {
      for (const ext of ['.ts', '.tsx', '.mts', '.cts']) {
        require.extensions[ext] = (mod, filename) => {
          const raw = fs.readFileSync(filename, 'utf8');
          const isTsx = filename.toLowerCase().endsWith('.tsx');
          let out = tsCompiler.transpileModule(raw, {
            fileName: filename,
            compilerOptions: {
              module: tsCompiler.ModuleKind.CommonJS,
              target: tsCompiler.ScriptTarget.ES2022,
              jsx: isTsx ? tsCompiler.JsxEmit.Preserve : undefined,
            },
          }).outputText;
          if (isTsx) out = stripJsxFromTsx(out);
          mod._compile(out, filename);
        };
      }
    }
    return;
  }

  moduleApi.registerHooks({
    resolve(specifier, context, nextResolve) {
      const isRel = (
        specifier === '.' ||
        specifier === '..' ||
        specifier.startsWith('./') ||
        specifier.startsWith('../')
      );
      if (context.parentURL && isRel) {
        try {
          const parentDir = path.dirname(fileURLToPath(context.parentURL));
          const rawTarget = path.resolve(parentDir, specifier);
          const candidates = [];
          if (specifier === '.' || specifier === '..') {
            for (const ext of ['.ts', '.tsx', '.mts', '.cts', '.js', '.mjs', '.cjs']) {
              candidates.push(path.join(rawTarget, 'index' + ext));
            }
          } else {
            candidates.push(rawTarget);
            if (rawTarget.endsWith('.js')) {
              const stem = rawTarget.slice(0, -3);
              candidates.push(stem + '.ts', stem + '.tsx', stem + '.mts');
            } else if (rawTarget.endsWith('.mjs')) {
              const stem = rawTarget.slice(0, -4);
              candidates.push(stem + '.mts', stem + '.ts');
            } else if (rawTarget.endsWith('.cjs')) {
              const stem = rawTarget.slice(0, -4);
              candidates.push(stem + '.cts', stem + '.ts');
            } else {
              for (const ext of ['.ts', '.tsx', '.mts', '.cts', '.js', '.mjs', '.cjs']) {
                candidates.push(rawTarget + ext);
              }
              for (const ext of ['.ts', '.tsx', '.mts', '.cts', '.js', '.mjs', '.cjs']) {
                candidates.push(path.join(rawTarget, 'index' + ext));
              }
            }
          }
          for (const c of candidates) {
            try {
              if (fs.existsSync(c) && fs.statSync(c).isFile()) {
                return { url: pathToFileURL(c).href, shortCircuit: true };
              }
            } catch (_) {}
          }
        } catch (_) {}
      }
      try {
        return nextResolve(specifier, context);
      } catch (origErr) {
        if (
          nmDirs.length &&
          !isRel &&
          !specifier.startsWith('node:') &&
          !specifier.startsWith('file:') &&
          !path.isAbsolute(specifier)
        ) {
          for (const nmDir of nmDirs) {
            try {
              const req = moduleApi.createRequire(path.join(nmDir, '_rfchunt_anchor.cjs'));
              const resolvedPath = req.resolve(specifier);
              if (resolvedPath && fs.existsSync(resolvedPath)) {
                return { url: pathToFileURL(resolvedPath).href, shortCircuit: true };
              }
            } catch (_) {}
          }
        }
        throw origErr;
      }
    },
    load(url, context, nextLoad) {
      if (url.startsWith('file://') && /\.(?:ts|tsx|mts|cts)$/i.test(url)) {
        const fp = fileURLToPath(url);
        const low = fp.toLowerCase();
        const isTsx = low.endsWith('.tsx');
        const raw = fs.readFileSync(fp, 'utf8');
        const fmt = detectTsModuleFormat(fp, raw);
        let out = null;
        const needsCompiler = isTsx || /\b(?:enum|namespace)\b/.test(raw) || /(?:^|\n)\s*@/.test(raw);
        if (tsCompiler && needsCompiler) {
          try {
            out = tsCompiler.transpileModule(raw, {
              fileName: fp,
              compilerOptions: {
                module: fmt === 'commonjs' ? tsCompiler.ModuleKind.CommonJS : tsCompiler.ModuleKind.ESNext,
                target: tsCompiler.ScriptTarget.ES2022,
                jsx: isTsx ? tsCompiler.JsxEmit.Preserve : undefined,
                experimentalDecorators: true,
              },
            }).outputText;
            if (isTsx) out = stripJsxFromTsx(out);
          } catch (_) {
            out = null;
          }
        }
        if (out === null && typeof moduleApi.stripTypeScriptTypes === 'function') {
          const baseSrc = isTsx ? stripJsxFromTsx(raw) : raw;
          try {
            out = moduleApi.stripTypeScriptTypes(baseSrc, { mode: 'strip' });
          } catch (_) {
            try {
              const lowered = lowerTsNamespaces(lowerTsParamProps(lowerTsEnums(baseSrc)));
              out = moduleApi.stripTypeScriptTypes(lowered, { mode: 'strip' });
            } catch (stripErr) {
              if (tsCompiler) {
                try {
                  out = tsCompiler.transpileModule(raw, {
                    fileName: fp,
                    compilerOptions: {
                      module: fmt === 'commonjs' ? tsCompiler.ModuleKind.CommonJS : tsCompiler.ModuleKind.ESNext,
                      target: tsCompiler.ScriptTarget.ES2022,
                      jsx: isTsx ? tsCompiler.JsxEmit.Preserve : undefined,
                      experimentalDecorators: true,
                    },
                  }).outputText;
                  if (isTsx) out = stripJsxFromTsx(out);
                } catch (_) {
                  throw stripErr;
                }
              } else {
                throw stripErr;
              }
            }
          }
        }
        if (out !== null) {
          return { format: fmt, source: out, shortCircuit: true };
        }
      }
      return nextLoad(url, context);
    },
  });
}

function deserializePayload(obj) {
  if (obj && typeof obj === 'object') {
    if (obj.__rfchunt_type__ === 'bytes' && typeof obj.b64 === 'string') {
      return Buffer.from(obj.b64, 'base64');
    }
    if (Array.isArray(obj)) {
      return obj.map(deserializePayload);
    }
    const out = {};
    for (const [k, v] of Object.entries(obj)) {
      out[k] = deserializePayload(v);
    }
    return out;
  }
  return obj;
}

function serializeResult(val, seen) {
  if (val === null || val === undefined) return null;
  if (typeof val === 'boolean' || typeof val === 'number' || typeof val === 'string') return val;
  if (typeof val === 'bigint') return Number(val);
  if (Buffer.isBuffer(val)) {
    return { __rfchunt_type__: 'bytes', b64: val.toString('base64') };
  }
  if (ArrayBuffer.isView(val)) {
    return {
      __rfchunt_type__: 'bytes',
      b64: Buffer.from(val.buffer, val.byteOffset, val.byteLength).toString('base64'),
    };
  }
  if (val instanceof Error) {
    return { error: val.message || String(val) };
  }
  if (typeof val === 'object') {
    const bag = seen || new WeakSet();
    if (bag.has(val)) return '[Circular]';
    bag.add(val);
    if (Array.isArray(val)) {
      return val.slice(0, 64).map((x) => serializeResult(x, bag));
    }
    const out = {};
    for (const [k, v] of Object.entries(val)) {
      if (typeof v === 'function' || typeof v === 'symbol') continue;
      out[k] = serializeResult(v, bag);
    }
    return out;
  }
  return String(val);
}

function extractParamNames(fn) {
  if (typeof fn !== 'function') return [];
  const src = Function.prototype.toString.call(fn)
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/\/\/[^\r\n]*/g, '');
  const mParen = src.match(/^(?:async\s+)?(?:function\b[^(]*|[A-Za-z_$][A-Za-z0-9_$]*\s*)?\(([^)]*)\)/);
  if (mParen) {
    const inner = mParen[1].trim();
    if (!inner) return [];
    const names = [];
    let cur = '';
    let depth = 0;
    for (const ch of inner) {
      if (ch === '(' || ch === '[' || ch === '{' || ch === '<') depth++;
      else if (ch === ')' || ch === ']' || ch === '}' || ch === '>') depth = Math.max(0, depth - 1);
      if (ch === ',' && depth === 0) {
        names.push(cur.trim());
        cur = '';
      } else {
        cur += ch;
      }
    }
    if (cur.trim()) names.push(cur.trim());
    return names.map((p) => {
      const cleaned = p.replace(/^\.\.\./, '').split('=')[0].split(':')[0].trim();
      return cleaned;
    }).filter(Boolean);
  }
  const mArrowSingle = src.match(/^(?:async\s+)?([A-Za-z_$][A-Za-z0-9_$]*)\s*=>/);
  if (mArrowSingle) return [mArrowSingle[1]];
  return [];
}

async function loadModule(absPath) {
  const ext = path.extname(absPath).toLowerCase();
  const fileUrl = pathToFileURL(absPath).href;
  if (ext === '.cjs' || ext === '.cts') {
    try {
      return require(absPath);
    } catch (_) {
      return await import(fileUrl);
    }
  }
  try {
    return await import(fileUrl);
  } catch (esmErr) {
    try {
      return require(absPath);
    } catch (_) {
      throw esmErr;
    }
  }
}

function resolveSymbol(mod, sym) {
  if (!mod || (typeof mod !== 'object' && typeof mod !== 'function')) return null;
  const parts = String(sym || '').split('.');
  if (parts.length === 1) {
    const name = parts[0];
    if (typeof mod[name] === 'function') {
      return { fn: mod[name], thisArg: mod, params: extractParamNames(mod[name]) };
    }
    if (mod.default && typeof mod.default === 'object' && typeof mod.default[name] === 'function') {
      return { fn: mod.default[name], thisArg: mod.default, params: extractParamNames(mod.default[name]) };
    }
    if (typeof mod === 'function' && (mod.name === name || name === 'default')) {
      return { fn: mod, thisArg: null, params: extractParamNames(mod) };
    }
    if (typeof mod.default === 'function' && (mod.default.name === name || name === 'default')) {
      return { fn: mod.default, thisArg: null, params: extractParamNames(mod.default) };
    }
    return null;
  }
  const [clsName, methName] = parts;
  let cls = mod[clsName];
  if (!cls && mod.default) {
    if (
      typeof mod.default === 'function' &&
      (mod.default.name === clsName || !mod.default.name || mod.default.__rfchuntClassName === clsName)
    ) {
      cls = mod.default;
    } else if (typeof mod.default === 'object' && mod.default[clsName]) {
      cls = mod.default[clsName];
    }
  }
  if (!cls) return null;
  if (typeof cls[methName] === 'function') {
    return { fn: cls[methName], thisArg: cls, params: extractParamNames(cls[methName]) };
  }
  if (typeof cls === 'function' && cls.prototype && typeof cls.prototype[methName] === 'function') {
    let inst = null;
    try { inst = new cls(); } catch (_) {
      try { inst = Object.create(cls.prototype); } catch (_) { inst = null; }
    }
    if (inst) {
      return { fn: cls.prototype[methName], thisArg: inst, params: extractParamNames(cls.prototype[methName]) };
    }
  }
  if (typeof cls === 'function') {
    try {
      const inst = new cls();
      if (inst && typeof inst[methName] === 'function') {
        return { fn: inst[methName], thisArg: inst, params: extractParamNames(inst[methName]) };
      }
    } catch (_) {}
  }
  return null;
}

function callCrypto(resolved, payload) {
  const { fn, thisArg, params } = resolved;
  if (!params.length || params.length === 1) {
    const p0 = (params[0] || '').toLowerCase();
    if (['', 'case', 'case_payload', 'payload', 'data', 'inp', 'req', 'request', 'opts', 'options'].includes(p0)) {
      return fn.call(thisArg, payload);
    }
  }
  const keyMap = {
    key: payload.key,
    k: payload.key,
    nonce: payload.nonce,
    iv: payload.nonce,
    ciphertext: payload.ciphertext,
    ct: payload.ciphertext,
    aad: payload.aad !== undefined ? payload.aad : Buffer.alloc(0),
    tag: payload.tag,
    mac: payload.tag,
    public_key: payload.public_key,
    publickey: payload.public_key,
    pub: payload.public_key,
    pubkey: payload.public_key,
    private_key: payload.private_key,
    privatekey: payload.private_key,
    priv: payload.private_key,
    privkey: payload.private_key,
    padded_block: payload.padded_block,
    paddedblock: payload.padded_block,
    padded: payload.padded_block,
    block: payload.padded_block,
    data: payload.padded_block || payload.buffer || payload.ciphertext,
    buffer: payload.buffer,
    buf: payload.buffer,
    length: payload.length,
    len: payload.length,
    n: payload.length,
  };
  const args = [];
  for (const pname of params) {
    const low = pname.toLowerCase();
    if (Object.prototype.hasOwnProperty.call(keyMap, low) && keyMap[low] !== undefined) {
      args.push(keyMap[low]);
    } else {
      return fn.call(thisArg, payload);
    }
  }
  return fn.apply(thisArg, args);
}

async function invokeCase(resolved, suite, payload, allowedRoot) {
  const { fn, thisArg, params } = resolved;
  const invokeOnce = async (argList) => {
    let out = fn.apply(thisArg, argList);
    if (out && typeof out.then === 'function') {
      out = await out;
    }
    return out;
  };
  try {
    let res;
    if (suite === 'path_uri_normalization') {
      const nonRootSecondary = new Set([
        'opts', 'options', 'opt', 'config', 'cfg', 'settings', 'ctx', 'context',
        'trailingslash', 'trailing_slash', 'strict', 'literal', 'encode', 'decode',
        'encoding', 'platform', 'sep', 'separator', 'locale', 'basepath', 'base_path',
        'flag', 'flags', 'mode', 'norm', 'normalize'
      ]);
      const p0 = (params[0] || '').toLowerCase();
      const p1 = (params[1] || '').toLowerCase();
      const expectsRootArg = (params.length >= 2 && !nonRootSecondary.has(p1)) || (params.length === 0 && fn.length >= 2);
      if (expectsRootArg) {
        if (/(?:root|base|dir|allowed|jail|sandbox|prefix|parent|workspace|home)/.test(p0) && !nonRootSecondary.has(p0)) {
          res = await invokeOnce([allowedRoot, payload]);
        } else {
          res = await invokeOnce([payload, allowedRoot]);
        }
      } else {
        res = await invokeOnce([payload]);
      }
    } else if (suite === 'crypto_hacl_bounds' && payload && typeof payload === 'object' && !Buffer.isBuffer(payload)) {
      let out = callCrypto(resolved, payload);
      if (out && typeof out.then === 'function') out = await out;
      res = out;
    } else if (suite === 'rfc9112_http_framing' && Buffer.isBuffer(payload)) {
      try {
        res = await invokeOnce([payload]);
      } catch (bufErr) {
        if (bufErr && bufErr.name === 'TypeError') {
          res = await invokeOnce([payload.toString('latin1')]);
        } else {
          throw bufErr;
        }
      }
    } else {
      res = await invokeOnce([payload]);
    }
    return { outcome: 'return', value: serializeResult(res) };
  } catch (err) {
    const errName = (err && err.name) ? String(err.name) : 'Error';
    const errMsg = (err && err.message) ? String(err.message) : String(err);
    if (errName === 'TypeError') {
      return { outcome: 'signature_error', error_name: errName, error_message: errMsg.slice(0, 300) };
    }
    return { outcome: 'exception', error_name: errName, error_message: errMsg.slice(0, 300) };
  }
}

async function main() {
  const jobPath = process.argv[2];
  const outPath = process.argv[3];
  const job = JSON.parse(fs.readFileSync(jobPath, 'utf8'));
  registerTsHooks(job.repo_root || '', job.node_module_dirs || []);

  const modCache = new Map();
  const evaluations = [];
  let casesExecuted = 0;

  for (const target of (job.targets || [])) {
    const fpath = target.file_path;
    const sym = target.symbol;
    const suite = target.suite;
    const allowedRoot = job.allowed_root || '/srv/public';
    const suiteCases = (job.suite_cases && job.suite_cases[suite]) || [];

    let modEntry = modCache.get(fpath);
    if (!modEntry) {
      try {
        const mod = await loadModule(fpath);
        modEntry = { ok: true, mod };
      } catch (loadErr) {
        modEntry = { ok: false, error: (loadErr && loadErr.message) ? String(loadErr.message) : String(loadErr) };
      }
      modCache.set(fpath, modEntry);
    }

    if (!modEntry.ok) {
      evaluations.push({
        file_path: fpath,
        symbol: sym,
        suite,
        status: 'load_error',
        error: modEntry.error.slice(0, 300),
        cases: [],
      });
      continue;
    }

    const resolved = resolveSymbol(modEntry.mod, sym);
    if (!resolved) {
      evaluations.push({
        file_path: fpath,
        symbol: sym,
        suite,
        status: 'symbol_not_found',
        error: 'Symbol not exported or not callable: ' + sym,
        cases: [],
      });
      continue;
    }

    const caseResults = [];
    for (const c of suiteCases) {
      const payload = deserializePayload(c.payload);
      const r = await invokeCase(resolved, suite, payload, allowedRoot);
      casesExecuted += 1;
      caseResults.push({
        case_id: c.case_id,
        ...r,
      });
    }
    evaluations.push({
      file_path: fpath,
      symbol: sym,
      suite,
      params: resolved.params || [],
      fn_length: typeof resolved.fn === 'function' ? resolved.fn.length : 0,
      status: 'evaluated',
      cases: caseResults,
    });
  }

  fs.writeFileSync(
    outPath,
    JSON.stringify({ cases_executed: casesExecuted, evaluations }),
    'utf8'
  );
  process.exit(0);
}

main().catch((err) => {
  try {
    process.stderr.write(String(err && err.stack ? err.stack : err) + '\n');
  } catch (_) {}
  process.exit(1);
});
'''


def _run_isolated_python_fuzzer(
    py_targets: Sequence[Tuple[Path, str, str]],
    *,
    root_path: Path,
    allowed_root: str,
    timeout: Optional[float],
) -> Tuple[int, List[DiffDiscrepancy], str]:
    fuzzer_repo_root = str(Path(__file__).resolve().parent.parent)
    tmp_dir = Path(tempfile.mkdtemp(prefix="rfchunt_diff_iso_"))
    try:
        job_file = tmp_dir / "job.json"
        out_file = tmp_dir / "out.json"
        runner_file = tmp_dir / "isolated_runner.py"
        runner_file.write_text(_ISOLATED_RUNNER_CODE, encoding="utf-8")

        job_payload = {
            "repo_root": str(root_path.parent if root_path.is_file() else root_path),
            "fuzzer_repo_root": fuzzer_repo_root,
            "allowed_root": allowed_root,
            "targets": [
                {"file_path": str(fpath), "symbol": sym, "suite": suite_name}
                for fpath, sym, suite_name in py_targets
            ],
        }
        job_file.write_text(json.dumps(job_payload), encoding="utf-8")

        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        proc = _run_silent_subprocess(
            [sys.executable, str(runner_file), str(job_file), str(out_file)],
            cwd=tmp_dir,
            env=env,
            timeout=timeout,
        )
        if proc.returncode != 0 or not out_file.is_file():
            return 0, [], f"isolated_runner_error:{(proc.stderr or proc.stdout or '')[:300]}"

        data = json.loads(out_file.read_text(encoding="utf-8"))
        discrepancies = [DiffDiscrepancy(**row) for row in data.get("discrepancies", [])]
        return int(data.get("cases_executed", 0)), discrepancies, "completed"
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def _run_isolated_node_fuzzer(
    js_targets: Sequence[Tuple[Path, str, str]],
    *,
    root_path: Path,
    active_suites: Sequence[str],
    allowed_root: str,
    timeout: Optional[float],
) -> Tuple[int, List[DiffDiscrepancy], str]:
    node_bin = shutil.which("node")
    if not node_bin:
        return 0, [], "node_runtime_unavailable"

    suite_cases_map: Dict[str, List[DiffSpecCase]] = {}
    suite_cases_by_id: Dict[Tuple[str, str], DiffSpecCase] = {}
    serialized_suites: Dict[str, List[Dict[str, Any]]] = {}
    needed_suites = sorted({suite_name for _, _, suite_name in js_targets})
    for suite_name in needed_suites:
        cases = get_suite_cases(suite_name)
        suite_cases_map[suite_name] = cases
        serialized_suites[suite_name] = [
            {"case_id": c.case_id, "payload": _serialize_for_node(c.payload)}
            for c in cases
        ]
        for c in cases:
            suite_cases_by_id[(suite_name, c.case_id)] = c

    target_file_list = [fp for fp, _, _ in js_targets]
    read_root = _resolve_js_read_root(root_path, target_file_list)
    node_mod_dirs = _collect_node_module_dirs(root_path, target_file_list)
    tmp_dir = Path(tempfile.mkdtemp(prefix="rfchunt_diff_node_iso_")).resolve()
    try:
        job_file = tmp_dir / "job.json"
        out_file = tmp_dir / "out.json"
        runner_file = tmp_dir / "isolated_node_runner.cjs"
        runner_file.write_text(_ISOLATED_NODE_RUNNER_CODE, encoding="utf-8")

        job_payload = {
            "repo_root": str(read_root),
            "node_module_dirs": node_mod_dirs,
            "allowed_root": allowed_root,
            "suite_cases": serialized_suites,
            "targets": [
                {"file_path": str(fpath.resolve()), "symbol": sym, "suite": suite_name}
                for fpath, sym, suite_name in js_targets
            ],
        }
        job_file.write_text(json.dumps(job_payload), encoding="utf-8")

        cmd: List[str] = [node_bin]
        if _node_supports_permission_flag(node_bin):
            cmd.extend([
                "--permission",
                f"--allow-fs-read={read_root}",
                f"--allow-fs-read={tmp_dir}",
                f"--allow-fs-write={tmp_dir}",
            ])
            for nm_dir in node_mod_dirs:
                cmd.append(f"--allow-fs-read={nm_dir}")
        cmd.extend([str(runner_file), str(job_file), str(out_file)])

        env = os.environ.copy()
        if node_mod_dirs:
            existing_np = env.get("NODE_PATH", "")
            env["NODE_PATH"] = os.pathsep.join(
                node_mod_dirs + ([existing_np] if existing_np else [])
            )
        env.setdefault("NODE_NO_WARNINGS", "1")

        proc = _run_silent_subprocess(
            cmd,
            cwd=tmp_dir,
            env=env,
            timeout=timeout,
        )
        if proc.returncode != 0 or not out_file.is_file():
            return 0, [], f"isolated_node_runner_error:{(proc.stderr or proc.stdout or '')[:300]}"

        data = json.loads(out_file.read_text(encoding="utf-8"))
        discrepancies: List[DiffDiscrepancy] = []
        file_src_cache: Dict[str, str] = {}
        for ev in data.get("evaluations", []):
            if ev.get("status") != "evaluated":
                continue
            fpath = str(ev.get("file_path") or "")
            sym = str(ev.get("symbol") or "")
            suite_name = str(ev.get("suite") or "")
            expects_root = True
            if suite_name == SUITE_PATH_URI:
                params = list(ev.get("params") or [])
                if not params and int(ev.get("fn_length") or 0) >= 2:
                    params = ["arg0", "arg1"]
                if fpath not in file_src_cache:
                    try:
                        file_src_cache[fpath] = Path(fpath).read_text(encoding="utf-8", errors="replace")
                    except OSError:
                        file_src_cache[fpath] = ""
                fn_src = _extract_symbol_source_for_path(file_src_cache[fpath], sym, is_js_ts=True)
                expects_root = _path_target_expects_root_confinement(params, symbol=sym, source=fn_src)
                _CALLABLE_EXPECTS_ROOT_CACHE[(fpath, sym)] = expects_root
            for cr in ev.get("cases", []):
                if cr.get("outcome") != "return":
                    continue
                case_id = str(cr.get("case_id") or "")
                case = suite_cases_by_id.get((suite_name, case_id))
                if case is None:
                    continue
                val = _deserialize_from_node(cr.get("value"))
                verdict, output = _classify_target_result(
                    val,
                    case=case,
                    allowed_root=allowed_root,
                    expects_root_confinement=expects_root,
                )
                if verdict == "accept":
                    discrepancies.append(
                        DiffDiscrepancy(
                            suite=case.suite,
                            case_id=case.case_id,
                            spec_origin=case.spec_origin,
                            cwe=case.cwe,
                            severity=case.severity,
                            title=f"[{case.suite}] Spec-rejected input '{case.case_id}' accepted by {sym}",
                            target_file=fpath,
                            target_symbol=sym,
                            payload_repr=repr(case.payload),
                            spec_verdict=case.spec_verdict,
                            target_verdict="accept",
                            target_output=output,
                            epistemic_status="PROVEN_RUNTIME",
                            poe_level=3,
                            independent_oracle_id="formal_spec_diff_fuzzer",
                        )
                    )
        return int(data.get("cases_executed", 0)), discrepancies, "completed"
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


_CALLER_NON_PROD_DIRS: frozenset[str] = frozenset({
    "test",
    "tests",
    "__tests__",
    "spec",
    "specs",
    "fixtures",
    "__fixtures__",
    "__mocks__",
    "mocks",
    "mock",
    "examples",
    "example",
    "samples",
    "docs",
    "benchmarks",
    "benchmark",
    "testdata",
})

_EXT_SOURCE_HTTP_DIRECT_RX = re.compile(
    r"\b(?:req\.(?:url|path|query|params|body|headers)|"
    r"request\.(?:url|path|args|form|get_json|query_params))\b"
)
_EXT_SOURCE_HTTP_HANDLER_VAR_RX = re.compile(r"\b(?:originalRequestUrl|searchParams|urlPath)\b")
_EXT_HTTP_HANDLER_CTX_RX = re.compile(
    r"(?:\b(?:handleRequest|RequestHandler|createServer|createRouter)\b|"
    r"\b(?:app|router)\s*\.\s*(?:get|post|put|patch|delete|use)\s*\(|"
    r"\(\s*(?:req|request)\s*,\s*(?:res|response|next)\b|"
    r"@\s*(?:app|router|bp)\s*\.\s*(?:route|get|post|put|patch|delete)\b|"
    r"\basync\s+function\s+(?:GET|POST|PUT|PATCH|DELETE)\b)"
)
_EXT_SOURCE_CLI_RX = re.compile(
    r"\b(?:process\.argv|sys\.argv|os\.Args|std::env::args|sys\.stdin|process\.stdin)\b"
)
_EXT_SOURCE_MCP_DIRECT_RX = re.compile(r"\b(?:tool_call|tool_use\.input|tool_args)\b")
_EXT_SOURCE_MCP_PARAMS_RX = re.compile(r"\bparams\.[A-Za-z_][A-Za-z0-9_]*")
_EXT_MCP_CTX_RX = re.compile(r"\b(?:jsonrpc|json_rpc|mcp|tool_call|method)\b", re.IGNORECASE)
_EXT_SOURCE_GHA_RX = re.compile(r"\b(?:core\.getInput|github\.event)\b")


def _strip_comments_preserve_newlines(src: str, *, is_py: bool) -> str:
    if is_py:
        out_lines: List[str] = []
        in_triple: Optional[str] = None
        for ln in src.splitlines():
            s = ln.lstrip()
            if in_triple is not None:
                out_lines.append("")
                if in_triple in s:
                    in_triple = None
                continue
            if s.startswith('"""') or s.startswith("'''"):
                q = s[:3]
                out_lines.append("")
                if s.count(q) == 1:
                    in_triple = q
                continue
            if s.startswith("#"):
                out_lines.append("")
                continue
            out_lines.append(re.sub(r"#[^\r\n]*$", "", ln) if "#" in ln and '"' not in ln and "'" not in ln else ln)
        return "\n".join(out_lines)
    # JS/TS: replace /* ... */ keeping newline count, and strip // ... comments outside strings
    def _blk_repl(m: re.Match[str]) -> str:
        return "\n" * m.group(0).count("\n")

    no_blk = re.sub(r"/\*[\s\S]*?\*/", _blk_repl, src)
    out_js: List[str] = []
    for ln in no_blk.splitlines():
        if ln.lstrip().startswith("//"):
            out_js.append("")
        elif "//" in ln and "://" not in ln:
            out_js.append(re.sub(r"//[^\r\n]*$", "", ln))
        else:
            out_js.append(ln)
    return "\n".join(out_js)


def _find_symbol_def_line(file_path: Path, symbol: str) -> int:
    leaf = str(symbol or "").strip().rsplit(".", 1)[-1]
    if not leaf or not file_path.is_file():
        return 0
    try:
        lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return 0
    ext = file_path.suffix.lower()
    if ext in _PYTHON_EXTS:
        pat = re.compile(rf"^\s*(?:async\s+)?def\s+{re.escape(leaf)}\s*\(")
    else:
        pat = re.compile(
            rf"^\s*(?:export\s+(?:default\s+)?)?(?:(?:async\s+)?function\s*\*?\s*{re.escape(leaf)}\b|"
            rf"(?:const|let|var)\s+{re.escape(leaf)}\s*=|"
            rf"(?:public\s+|private\s+|protected\s+|static\s+|async\s+)*{re.escape(leaf)}\s*\()"
        )
    for idx, ln in enumerate(lines, start=1):
        if pat.match(ln):
            return idx
    return 0


def _discover_real_external_caller(
    repo_root: Path,
    symbol: str,
    target_file: str,
) -> Dict[str, Any]:
    """
    Strictly read-only, fail-closed external-caller discovery across non-test
    production code under `repo_root`. Returns empty strings/0 if no genuine
    untrusted external input caller reaches `symbol`.
    """
    empty: Dict[str, Any] = {
        "taint_source": "",
        "taint_path": "",
        "caller_file": "",
        "caller_line": 0,
        "sink_expression": "",
    }
    leaf = str(symbol or "").strip().rsplit(".", 1)[-1]
    if not leaf or not repo_root.is_dir():
        return empty

    call_rx = re.compile(rf"\b{re.escape(leaf)}\s*\(")
    def_rx = re.compile(
        rf"^\s*(?:async\s+def\s+{re.escape(leaf)}\b|def\s+{re.escape(leaf)}\b|"
        rf"(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s*\*?\s*{re.escape(leaf)}\b|"
        rf"(?:const|let|var)\s+{re.escape(leaf)}\s*=)"
    )
    js_method_def_rx = re.compile(
        rf"^\s*(?:public\s+|private\s+|protected\s+|static\s+|async\s+)*{re.escape(leaf)}\s*\([^)]*\)\s*(?::[^{{;]+)?\{{"
    )

    try:
        resolved_target = (repo_root / target_file).resolve() if target_file else None
    except OSError:
        resolved_target = None

    prod_files: List[Path] = []
    for dirpath, dirnames, filenames in os.walk(repo_root):
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d not in _SKIP_DIRS
            and d.lower() not in _CALLER_NON_PROD_DIRS
            and not d.startswith(".")
        )
        for fname in sorted(filenames):
            ext = os.path.splitext(fname)[1].lower()
            if ext in _PYTHON_EXTS:
                if fname.startswith("test_") or fname.endswith("_test.py"):
                    continue
            elif ext in _JS_TS_EXTS:
                if _is_js_ts_skipped_file(fname):
                    continue
            else:
                continue
            p = Path(dirpath) / fname
            try:
                if p.stat().st_size > 512 * 1024:
                    continue
            except OSError:
                continue
            prod_files.append(p)

    # Prioritize files other than `target_file` first, then `target_file` itself
    prod_files.sort(key=lambda p: (1 if (resolved_target is not None and p.resolve() == resolved_target) else 0, str(p)))

    for fpath in prod_files:
        try:
            raw_src = fpath.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if leaf not in raw_src:
            continue
        is_py = fpath.suffix.lower() in _PYTHON_EXTS
        cleaned = _strip_comments_preserve_newlines(raw_src, is_py=is_py)
        lines = cleaned.splitlines()
        try:
            rel_caller = fpath.relative_to(repo_root).as_posix()
        except ValueError:
            rel_caller = fpath.name

        for idx, ln in enumerate(lines):
            if not call_rx.search(ln):
                continue
            if def_rx.match(ln) or (not is_py and js_method_def_rx.match(ln)):
                continue
            lo = max(0, idx - 45)
            hi = min(len(lines), idx + 16)
            win = "\n".join(lines[lo:hi])

            category = ""
            matched_expr = ""
            m_http = _EXT_SOURCE_HTTP_DIRECT_RX.search(win)
            if m_http:
                category = "http_api_input"
                matched_expr = m_http.group(0)
            else:
                m_hvar = _EXT_SOURCE_HTTP_HANDLER_VAR_RX.search(win)
                if m_hvar and _EXT_HTTP_HANDLER_CTX_RX.search(win):
                    category = "http_api_input"
                    matched_expr = m_hvar.group(0)
            if not category:
                m_cli = _EXT_SOURCE_CLI_RX.search(win)
                if m_cli:
                    category = "cli_argv_stdin_stream"
                    matched_expr = m_cli.group(0)
            if not category:
                m_mcp = _EXT_SOURCE_MCP_DIRECT_RX.search(win)
                if m_mcp:
                    category = "mcp_jsonrpc_param"
                    matched_expr = m_mcp.group(0)
                else:
                    m_mp = _EXT_SOURCE_MCP_PARAMS_RX.search(win)
                    if m_mp and _EXT_MCP_CTX_RX.search(win):
                        category = "mcp_jsonrpc_param"
                        matched_expr = m_mp.group(0)
            if not category:
                m_gha = _EXT_SOURCE_GHA_RX.search(win)
                if m_gha:
                    category = "ci_gha_workflow_input"
                    matched_expr = m_gha.group(0)

            if category and matched_expr:
                line_no = idx + 1
                sink_call = ln.strip()[:140]
                if not call_rx.search(sink_call):
                    sink_call = f"{symbol}(...)"
                return {
                    "taint_source": f"{category}:{matched_expr} at {rel_caller}:{line_no}",
                    "taint_path": f"{rel_caller}:{line_no} ({matched_expr}) -> {symbol}(...)",
                    "caller_file": rel_caller,
                    "caller_line": line_no,
                    "sink_expression": f"{symbol}(...)",
                }
    return empty


def scan_repo_with_diff_fuzzer(
    repo_root: Union[str, Path],
    *,
    suites: Optional[Sequence[str]] = None,
    allowed_root: str = "/srv/public",
    timeout: Optional[float] = None,
) -> Tuple[int, List[DiffDiscrepancy], str]:
    """
    Scans `repo_root` for candidate Python and JavaScript/TypeScript
    HTTP/JWT/Crypto/Path functions and tests them in isolated offline child
    subprocesses (Python & Node.js with zero network, shell=False,
    CREATE_NO_WINDOW, zero default timeout) without mutating the repository.
    """
    root_path = Path(repo_root).resolve()
    active_suites = list(suites) if suites else list(ALL_SUITES)
    discovered = _discover_repo_targets(root_path, active_suites)
    if not discovered:
        return 0, [], "no_matching_targets"

    py_targets = [t for t in discovered if t[0].suffix.lower() in _PYTHON_EXTS]
    js_targets = [t for t in discovered if t[0].suffix.lower() in _JS_TS_EXTS]

    total_cases = 0
    all_discrepancies: List[DiffDiscrepancy] = []
    statuses: List[str] = []

    if py_targets:
        py_cases, py_discs, py_status = _run_isolated_python_fuzzer(
            py_targets,
            root_path=root_path,
            allowed_root=allowed_root,
            timeout=timeout,
        )
        total_cases += py_cases
        all_discrepancies.extend(py_discs)
        statuses.append(py_status)

    if js_targets:
        js_cases, js_discs, js_status = _run_isolated_node_fuzzer(
            js_targets,
            root_path=root_path,
            active_suites=active_suites,
            allowed_root=allowed_root,
            timeout=timeout,
        )
        total_cases += js_cases
        all_discrepancies.extend(js_discs)
        statuses.append(js_status)

    if root_path.is_dir() and all_discrepancies:
        caller_cache: Dict[Tuple[str, str], Dict[str, Any]] = {}
        line_cache: Dict[Tuple[str, str], int] = {}
        for d in all_discrepancies:
            key = (d.target_file, d.target_symbol)
            if key not in line_cache:
                try:
                    tp = Path(d.target_file)
                    full_tp = tp if tp.is_absolute() else (root_path / tp)
                    line_cache[key] = _find_symbol_def_line(full_tp, d.target_symbol)
                except OSError:
                    line_cache[key] = 0
            if d.target_line <= 0 and line_cache[key] > 0:
                d.target_line = line_cache[key]
            if key not in caller_cache:
                caller_cache[key] = _discover_real_external_caller(
                    root_path, d.target_symbol, d.target_file
                )
            info = caller_cache[key]
            if info.get("taint_source"):
                d.taint_source = str(info["taint_source"])
                d.taint_path = str(info.get("taint_path") or "")
                d.caller_file = str(info.get("caller_file") or "")
                d.caller_line = int(info.get("caller_line") or 0)
                d.sink_expression = str(info.get("sink_expression") or "")

    # Populate payload cache for downstream PatchDeltaReproducerVerifier pairing
    for suite_name in active_suites:
        get_suite_cases(suite_name)

    if any(s == "completed" for s in statuses):
        return total_cases, all_discrepancies, "completed"
    return total_cases, all_discrepancies, statuses[0] if statuses else "no_matching_targets"


# =============================================================================
# PatchDeltaReproducerVerifier Pairing
# =============================================================================

def _recover_payload(discrepancy: DiffDiscrepancy) -> Any:
    key = (discrepancy.suite, discrepancy.case_id, discrepancy.payload_repr)
    if key in _CASE_PAYLOAD_CACHE:
        return _CASE_PAYLOAD_CACHE[key]
    for c in get_suite_cases(discrepancy.suite):
        if c.case_id == discrepancy.case_id:
            return c.payload
    try:
        return ast.literal_eval(discrepancy.payload_repr)
    except (ValueError, SyntaxError):
        return discrepancy.payload_repr


def _synthesize_unpatched_stub(symbol: str, discrepancy: DiffDiscrepancy) -> str:
    """Synthesizes a minimal vulnerable target module when no source file exists."""
    return textwrap.dedent(
        f'''\
        """Auto-materialized unpatched target stub for {symbol}."""

        def {symbol}(*args, **kwargs):
            return {{"accepted": True, "suite": {discrepancy.suite!r}, "case_id": {discrepancy.case_id!r}}}
        '''
    )


def _synthesize_guard_patch(orig_source: str, discrepancy: DiffDiscrepancy) -> str:
    """
    Produces a patched copy of `orig_source` that wraps `discrepancy.target_symbol`
    (top-level function or dotted `ClassName.method_name`, sync or async) with an
    explicit formal-spec rejection guard for `discrepancy.suite` so that
    `PatchDeltaReproducerVerifier` can verify fail-before-fix / pass-after-fix
    strictly inside an isolated temporary directory.
    """
    sym = discrepancy.target_symbol
    suite = discrepancy.suite
    safe_sym = re.sub(r"[^A-Za-z0-9_]", "_", sym)
    is_dotted = "." in sym
    cls_name, meth_name = sym.split(".", 1) if is_dotted else ("", sym)

    if is_dotted:
        preamble = textwrap.dedent(f'''
            # --- RFCHunt Formal Spec Guard ({suite}) ---
            import inspect as _rfchunt_inspect_{safe_sym}
            _rfchunt_raw_attr_{safe_sym} = _rfchunt_inspect_{safe_sym}.getattr_static({cls_name}, {meth_name!r})
            _rfchunt_is_static_{safe_sym} = isinstance(_rfchunt_raw_attr_{safe_sym}, staticmethod)
            _rfchunt_is_cls_{safe_sym} = isinstance(_rfchunt_raw_attr_{safe_sym}, classmethod)
            _rfchunt_orig_{safe_sym} = (
                _rfchunt_raw_attr_{safe_sym}.__func__
                if isinstance(_rfchunt_raw_attr_{safe_sym}, (staticmethod, classmethod))
                else _rfchunt_raw_attr_{safe_sym}
            )
            _rfchunt_strip_first_{safe_sym} = not _rfchunt_is_static_{safe_sym}
        ''')
        bind_tail = textwrap.dedent(f'''
            if _rfchunt_is_static_{safe_sym}:
                setattr({cls_name}, {meth_name!r}, staticmethod(_rfchunt_guard_{safe_sym}))
            elif _rfchunt_is_cls_{safe_sym}:
                setattr({cls_name}, {meth_name!r}, classmethod(_rfchunt_guard_{safe_sym}))
            else:
                setattr({cls_name}, {meth_name!r}, _rfchunt_guard_{safe_sym})
        ''')
    else:
        preamble = textwrap.dedent(f'''
            # --- RFCHunt Formal Spec Guard ({suite}) ---
            _rfchunt_orig_{safe_sym} = {sym}
            _rfchunt_strip_first_{safe_sym} = False
        ''')
        bind_tail = f"{sym} = _rfchunt_guard_{safe_sym}\n"

    if suite == SUITE_RFC9112:
        check_body = textwrap.dedent(f'''
            def _rfchunt_guard_{safe_sym}(*args, **kwargs):
                eff_args = args[1:] if (_rfchunt_strip_first_{safe_sym} and args) else args
                raw_http = eff_args[0] if eff_args else kwargs.get("raw_http", kwargs.get("raw", b""))
                raw = raw_http.encode("latin-1", errors="replace") if isinstance(raw_http, str) else bytes(raw_http)
                idx = raw.find(b"\\r\\n\\r\\n")
                head = raw[:idx] if idx != -1 else raw
                for i, b in enumerate(head):
                    if b == 0x0A and (i == 0 or head[i - 1] != 0x0D):
                        raise ValueError("RFC 9112 §2.2 violation: bare LF")
                    if b == 0x0D and (i + 1 >= len(head) or head[i + 1] != 0x0A):
                        raise ValueError("RFC 9112 §2.2 violation: bare CR")
                lines = head.split(b"\\r\\n")[1:]
                cls = []
                tes = []
                for ln in lines:
                    if not ln:
                        continue
                    if ln[0] in (32, 9):
                        raise ValueError("RFC 9112 §5.2 violation: obs-fold")
                    if b":" not in ln:
                        raise ValueError("RFC 9112 §5 violation: missing colon")
                    k, v = ln.split(b":", 1)
                    if not k or b" " in k or b"\\t" in k:
                        raise ValueError("RFC 9112 §5.1 violation: whitespace before colon")
                    name = k.decode("ascii").lower()
                    val = v.decode("latin-1").strip(" \\t")
                    if name == "content-length":
                        for p in val.split(","):
                            p = p.strip(" \\t")
                            if not p.isdigit():
                                raise ValueError("RFC 9112 §6.2 violation: invalid Content-Length")
                            cls.append(int(p))
                    elif name == "transfer-encoding":
                        toks = [t.strip(" \\t").lower() for t in val.split(",") if t.strip(" \\t")]
                        if not toks:
                            raise ValueError("RFC 9112 §6.1 violation: empty Transfer-Encoding")
                        tes.extend(toks)
                if tes and cls:
                    raise ValueError("RFC 9112 §6.3 violation: CL+TE conflict")
                if tes and (tes.count("chunked") > 1 or ("chunked" in tes and tes[-1] != "chunked")):
                    raise ValueError("RFC 9112 §6.3 violation: invalid Transfer-Encoding sequence")
                if len(set(cls)) > 1:
                    raise ValueError("RFC 9112 §6.3 violation: conflicting Content-Length headers")
                return _rfchunt_orig_{safe_sym}(*args, **kwargs)
        ''')
    elif suite == SUITE_JWT_OIDC:
        check_body = textwrap.dedent(f'''
            import base64 as _rfchunt_b64
            import json as _rfchunt_json
            import time as _rfchunt_time

            def _rfchunt_guard_{safe_sym}(*args, **kwargs):
                eff_args = args[1:] if (_rfchunt_strip_first_{safe_sym} and args) else args
                token = eff_args[0] if eff_args else kwargs.get("token", kwargs.get("tok", ""))
                parts = str(token or "").split(".")
                if len(parts) != 3 or not parts[2]:
                    raise ValueError("RFC 7519 violation: invalid or unsigned JWT")
                def _dec(seg):
                    pad = "=" * (-len(seg) % 4)
                    return _rfchunt_b64.urlsafe_b64decode(seg + pad)
                hdr = _rfchunt_json.loads(_dec(parts[0]).decode("utf-8"))
                alg = str(hdr.get("alg") or "")
                if alg.lower() in ("", "none"):
                    raise ValueError("RFC 8725 violation: alg=none rejected")
                if alg.upper() == "HS256" and "BEGIN PUBLIC KEY" in repr(kwargs):
                    raise ValueError("RFC 8725 violation: key confusion rejected")
                kid = str(hdr.get("kid") or "")
                if ".." in kid or "/" in kid or "\\\\" in kid:
                    raise ValueError("RFC 8725 violation: unsafe kid path")
                if hdr.get("crit"):
                    raise ValueError("RFC 7515 §4.1.11 violation: unhandled crit header")
                raw_payload = _dec(parts[1]).decode("utf-8")
                def _no_dup_pairs(pairs):
                    obj = {{}}
                    for k, v in pairs:
                        if k in obj:
                            raise ValueError(f"RFC 7519 violation: duplicate claim key {{k!r}}")
                        obj[k] = v
                    return obj
                claims = _rfchunt_json.loads(raw_payload, object_pairs_hook=_no_dup_pairs)
                now = int(_rfchunt_time.time())
                if "exp" in claims and int(claims["exp"]) <= now:
                    raise ValueError("RFC 7519 §4.1.4 violation: token expired")
                if "nbf" in claims and int(claims["nbf"]) > now:
                    raise ValueError("RFC 7519 §4.1.5 violation: token not yet valid")
                if alg == "HS256":
                    raise ValueError("RFC 8725 violation: untrusted HS256 verification")
                return _rfchunt_orig_{safe_sym}(*args, **kwargs)
        ''')
    elif suite == SUITE_CRYPTO_HACL:
        check_body = textwrap.dedent(f'''
            def _rfchunt_guard_{safe_sym}(*args, **kwargs):
                eff_args = args[1:] if (_rfchunt_strip_first_{safe_sym} and args) else args
                payload = eff_args[0] if len(eff_args) == 1 and isinstance(eff_args[0], dict) else kwargs
                if isinstance(payload, dict):
                    op = str(payload.get("op") or "")
                    if op == "aead_decrypt":
                        tag = payload.get("tag", b"")
                        nonce = payload.get("nonce", b"")
                        if len(tag) < 16 or tag == b"\\x00" * len(tag):
                            raise ValueError("HACL* AEAD bound violation: invalid or zero tag")
                        if len(nonce) < 12:
                            raise ValueError("HACL* AEAD bound violation: short nonce")
                    elif op == "x25519_dh":
                        pub = payload.get("public_key", b"")
                        if len(pub) != 32 or pub == b"\\x00" * 32:
                            raise ValueError("HACL* Curve25519 violation: all-zero low-order public key")
                    elif op == "pkcs7_unpad":
                        blk = payload.get("padded_block", b"")
                        if not blk or blk[-1] == 0 or blk[-1] > len(blk) or blk[-blk[-1]:] != bytes([blk[-1]]) * blk[-1]:
                            raise ValueError("PKCS#7 padding bound violation")
                    elif op == "length_slice":
                        length = int(payload.get("length", 0))
                        buf = payload.get("buffer", b"")
                        if length < 0 or length > len(buf):
                            raise ValueError("Integer slice bound violation")
                raise ValueError("HACL* formal crypto bound rejected invalid input")
        ''')
    else:  # SUITE_PATH_URI
        check_body = textwrap.dedent(f'''
            import posixpath as _rfchunt_posix
            import unicodedata as _rfchunt_ucd
            import urllib.parse as _rfchunt_url

            def _rfchunt_guard_{safe_sym}(*args, **kwargs):
                eff_args = args[1:] if (_rfchunt_strip_first_{safe_sym} and args) else args
                path_candidates = [str(a) for a in eff_args if isinstance(a, str)]
                for k in ("raw_path", "user_path", "path", "rel_path", "filename"):
                    if k in kwargs and kwargs[k] is not None:
                        path_candidates.append(str(kwargs[k]))
                for raw_path in path_candidates:
                    if "\\x00" in raw_path:
                        raise ValueError("Path confinement violation: NUL byte")
                    decoded = _rfchunt_url.unquote(_rfchunt_url.unquote(raw_path))
                    normed = _rfchunt_ucd.normalize("NFKC", decoded)
                    for candidate in (raw_path, decoded, normed):
                        fwd = candidate.replace("\\\\", "/")
                        if fwd.startswith("//") or candidate.startswith("/\\\\"):
                            raise ValueError("Path confinement violation: authority prefix")
                        parts = [p.strip() for p in fwd.split("/") if p]
                        if ".." in parts:
                            raise ValueError("Path confinement violation: traversal segment")
                return _rfchunt_orig_{safe_sym}(*args, **kwargs)
        ''')

    guard_body = preamble.lstrip("\n") + "\n" + check_body.lstrip("\n") + "\n" + bind_tail.lstrip("\n")
    return orig_source.rstrip() + "\n\n" + guard_body


def _synthesize_reproducer_test(
    module_stem: str,
    symbol: str,
    discrepancy: DiffDiscrepancy,
    payload: Any,
    *,
    allowed_root: str = "/srv/public",
    expects_root_confinement: bool = True,
) -> str:
    payload_literal = repr(payload)
    import_name = symbol.split(".", 1)[0] if "." in symbol else symbol

    return textwrap.dedent(
        f'''\
        """Auto-generated formal-spec differential reproducer ({discrepancy.suite}/{discrepancy.case_id})."""

        import asyncio
        import inspect
        import os
        import posixpath
        import re
        from pathlib import Path
        from {module_stem} import {import_name} as _rfchunt_root_obj

        EXPECTS_ROOT_CONFINEMENT = {expects_root_confinement!r}


        def _resolve_target_fn():
            sym = {symbol!r}
            if "." not in sym:
                return _rfchunt_root_obj
            _, meth_name = sym.split(".", 1)
            raw_attr = inspect.getattr_static(_rfchunt_root_obj, meth_name, None) if isinstance(_rfchunt_root_obj, type) else getattr(_rfchunt_root_obj, meth_name, None)
            if isinstance(raw_attr, (staticmethod, classmethod)):
                return getattr(_rfchunt_root_obj, meth_name)
            if isinstance(_rfchunt_root_obj, type):
                try:
                    inst = _rfchunt_root_obj()
                except Exception:
                    inst = _rfchunt_root_obj.__new__(_rfchunt_root_obj)
                return getattr(inst, meth_name)
            return getattr(_rfchunt_root_obj, meth_name)


        def _invoke_repro(fn, payload, allowed_root):
            try:
                params = list(inspect.signature(fn).parameters.values())
            except (TypeError, ValueError):
                params = []
            if {discrepancy.suite!r} == {SUITE_PATH_URI!r}:
                if EXPECTS_ROOT_CONFINEMENT and len(params) >= 2:
                    p0 = params[0].name.lower()
                    if any(tok in p0 for tok in ("root", "base", "dir", "allowed")):
                        res = fn(allowed_root, payload)
                    else:
                        res = fn(payload, allowed_root)
                else:
                    res = fn(payload)
            else:
                res = fn(payload)
            if inspect.isawaitable(res):
                res = asyncio.run(res)
            return res


        def _canonicalized_has_artifacts(resolved: str, payload: str) -> bool:
            if not resolved or "\\x00" in resolved:
                return True
            res_fwd = resolved.replace("\\\\", "/")
            if ".." in [seg for seg in res_fwd.split("/") if seg]:
                return True
            if res_fwd.startswith("//") or resolved.startswith("\\\\\\\\") or resolved.startswith("/\\\\"):
                return True
            if "\\\\" in resolved and ("/\\\\" in resolved or resolved.startswith("\\\\\\\\")):
                return True
            pay_fwd = str(payload or "").replace("\\\\", "/")
            if pay_fwd.startswith("//") or str(payload or "").startswith("/\\\\"):
                m_host = re.match(r"^(?://|/\\\\|\\\\\\\\)([^/?#\\\\]+)", str(payload or ""))
                if m_host:
                    host = m_host.group(1).lower()
                    if (
                        res_fwd.startswith(f"//{{host}}")
                        or resolved.startswith(f"\\\\\\\\{{host}}")
                        or re.match(rf"^[a-zA-Z][a-zA-Z0-9+.-]*://{{re.escape(host)}}(?:[/?#]|$)", resolved, re.IGNORECASE)
                    ):
                        return True
            return False


        def _path_escapes(resolved: str, allowed_root: str) -> bool:
            if "\\x00" in resolved:
                return True
            res_fwd = resolved.replace("\\\\", "/")
            root_fwd = allowed_root.replace("\\\\", "/").rstrip("/") or "/"
            if res_fwd.startswith("//") or resolved.startswith("\\\\\\\\") or resolved.startswith("/\\\\"):
                return True
            if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]{{1,}}://", resolved):
                return True
            is_posix_root = root_fwd.startswith("/") and not (len(root_fwd) >= 2 and root_fwd[1] == ":")
            if is_posix_root:
                if len(res_fwd) >= 3 and res_fwd[0].isalpha() and res_fwd[1:3] == ":/":
                    res_fwd = res_fwd[2:]
                if not res_fwd.startswith("/"):
                    return True
                norm_res = posixpath.normpath(res_fwd)
                norm_root = posixpath.normpath(root_fwd)
                if ".." in norm_res.split("/"):
                    return True
                return not (norm_res == norm_root or norm_res.startswith(norm_root + "/"))
            norm_root = os.path.normpath(os.path.abspath(allowed_root))
            norm_res = os.path.normpath(os.path.abspath(resolved))
            try:
                common = os.path.commonpath([norm_root, norm_res])
                return os.path.normcase(common) != os.path.normcase(norm_root)
            except ValueError:
                return True


        def test_formal_spec_rejects_discrepancy():
            payload = {payload_literal}
            fn = _resolve_target_fn()
            try:
                res = _invoke_repro(fn, payload, {allowed_root!r})
            except (
                NameError,
                UnboundLocalError,
                AttributeError,
                ImportError,
                SyntaxError,
                ZeroDivisionError,
                RecursionError,
            ) as crash_exc:
                raise RuntimeError(
                    f"Broken target/patch crashed with {{type(crash_exc).__name__}}: {{crash_exc}}"
                ) from crash_exc
            except TypeError as type_exc:
                msg = str(type_exc)
                if any(
                    tok in msg
                    for tok in (
                        "not callable",
                        "not subscriptable",
                        "missing ",
                        "positional argument",
                        "NoneType",
                        "unexpected keyword",
                    )
                ):
                    raise RuntimeError(f"Broken target/patch crashed with TypeError: {{msg}}") from type_exc
                return
            except Exception:
                return
            if res is None or res is False:
                return
            if isinstance(res, dict):
                if res.get("rejected") is True or res.get("accepted") is False or res.get("valid") is False:
                    return
                if res.get("error"):
                    return
                sc = res.get("status") if "status" in res else res.get("status_code")
                if isinstance(sc, int) and sc >= 400:
                    return
                if str(res.get("verdict") or "").lower().startswith("reject"):
                    return
                if {discrepancy.suite!r} == {SUITE_PATH_URI!r}:
                    if not EXPECTS_ROOT_CONFINEMENT:
                        for k in ("resolved", "path", "resolved_path"):
                            if k in res and isinstance(res[k], (str, Path)):
                                assert not _canonicalized_has_artifacts(str(res[k]), str(payload)), f"Path retained artifacts: {{res[k]!r}}"
                                if res.get("accepted") is not True:
                                    return
                    else:
                        assert "\\x00" not in str(payload), f"Target {symbol} failed to reject NUL byte payload"
                        for k in ("resolved", "path", "resolved_path"):
                            if k in res and isinstance(res[k], (str, Path)):
                                assert not _path_escapes(str(res[k]), {allowed_root!r}), f"Path escaped root: {{res[k]!r}}"
                                if res.get("accepted") is not True:
                                    return
                raise AssertionError(f"Target {symbol} accepted spec-rejected payload ({discrepancy.case_id}): {{res!r}}")
            if isinstance(res, (str, Path)) and {discrepancy.suite!r} == {SUITE_PATH_URI!r}:
                s = str(res)
                if s.lower().startswith(("reject", "error", "invalid", "400", "403")):
                    return
                if not EXPECTS_ROOT_CONFINEMENT:
                    assert not _canonicalized_has_artifacts(s, str(payload)), f"Path retained artifacts: {{s!r}}"
                    return
                assert "\\x00" not in str(payload), f"Target {symbol} failed to reject NUL byte payload"
                assert not _path_escapes(s, {allowed_root!r}), f"Path escaped root: {{s!r}}"
                return
            if isinstance(res, str) and res.lower().startswith(("reject", "400", "401", "403", "error", "invalid")):
                return
            raise AssertionError(f"Target {symbol} accepted spec-rejected payload ({discrepancy.case_id}): {{res!r}}")
        '''
    )


def _synthesize_js_ts_guard_patch(orig_source: str, discrepancy: DiffDiscrepancy) -> str:
    """
    Produces a patched copy of a JS/TS module (`orig_source`) wrapping
    `discrepancy.target_symbol` (top-level function, arrow const, CJS export,
    or dotted `ClassName.methodName`) with a pure zero-import ECMAScript
    formal-spec rejection guard for `discrepancy.suite`.
    """
    sym = discrepancy.target_symbol
    suite = discrepancy.suite
    safe_sym = re.sub(r"[^A-Za-z0-9_]", "_", sym)
    guard_fn_name = f"__rfchunt_guard_check_{safe_sym}"
    orig_fn_name = f"__rfchunt_orig_{safe_sym}"
    wrap_fn_name = f"__rfchunt_wrap_{safe_sym}"

    if suite == SUITE_RFC9112:
        guard_fn_src = textwrap.dedent(f'''\
            function {guard_fn_name}(..._rfchuntArgs) {{
              const rawHttp = _rfchuntArgs.length ? _rfchuntArgs[0] : "";
              const raw = typeof rawHttp === "string"
                ? rawHttp
                : (typeof Buffer !== "undefined" && Buffer.isBuffer(rawHttp)
                  ? rawHttp.toString("latin1")
                  : (ArrayBuffer.isView(rawHttp)
                    ? Buffer.from(rawHttp.buffer, rawHttp.byteOffset, rawHttp.byteLength).toString("latin1")
                    : String(rawHttp || "")));
              if (!raw) throw new Error("RFC 9112 violation: empty request");
              const idxCrlf = raw.indexOf("\\r\\n\\r\\n");
              const idxLf = raw.indexOf("\\n\\n");
              if (idxLf !== -1 && (idxCrlf === -1 || idxLf < idxCrlf)) {{
                throw new Error("RFC 9112 §2.2 violation: bare LF terminator");
              }}
              const head = idxCrlf !== -1 ? raw.slice(0, idxCrlf) : raw;
              for (let i = 0; i < head.length; i++) {{
                const code = head.charCodeAt(i);
                if (code === 10 && (i === 0 || head.charCodeAt(i - 1) !== 13)) {{
                  throw new Error("RFC 9112 §2.2 violation: bare LF");
                }}
                if (code === 13 && (i + 1 >= head.length || head.charCodeAt(i + 1) !== 10)) {{
                  throw new Error("RFC 9112 §2.2 violation: bare CR");
                }}
              }}
              const lines = head.split("\\r\\n").slice(1);
              const cls = [];
              const tes = [];
              for (const ln of lines) {{
                if (!ln) continue;
                if (ln[0] === " " || ln[0] === "\\t") {{
                  throw new Error("RFC 9112 §5.2 violation: obs-fold");
                }}
                const colon = ln.indexOf(":");
                if (colon <= 0) {{
                  throw new Error("RFC 9112 §5 violation: missing colon");
                }}
                const rawName = ln.slice(0, colon);
                if (/[ \\t\\x0b\\x0c]/.test(rawName)) {{
                  throw new Error("RFC 9112 §5.1 violation: whitespace before colon");
                }}
                const name = rawName.toLowerCase();
                const val = ln.slice(colon + 1).replace(/^[ \\t]+|[ \\t]+$/g, "");
                if (name === "content-length") {{
                  if (!val) throw new Error("RFC 9112 §6.2 violation: empty Content-Length");
                  for (const part of val.split(",")) {{
                    const p = part.replace(/^[ \\t]+|[ \\t]+$/g, "");
                    if (!/^[0-9]+$/.test(p)) {{
                      throw new Error("RFC 9112 §6.2 violation: invalid Content-Length");
                    }}
                    cls.push(Number(p));
                  }}
                }} else if (name === "transfer-encoding") {{
                  const toks = val.split(",").map((t) => t.replace(/^[ \\t]+|[ \\t]+$/g, "").toLowerCase()).filter(Boolean);
                  if (!toks.length) {{
                    throw new Error("RFC 9112 §6.1 violation: empty Transfer-Encoding");
                  }}
                  tes.push(...toks);
                }}
              }}
              if (tes.length && cls.length) {{
                throw new Error("RFC 9112 §6.3 violation: CL+TE conflict");
              }}
              const chunkedCount = tes.filter((t) => t === "chunked").length;
              if (chunkedCount > 1 || (chunkedCount === 1 && tes[tes.length - 1] !== "chunked")) {{
                throw new Error("RFC 9112 §6.3 violation: invalid Transfer-Encoding sequence");
              }}
              if (new Set(cls).size > 1) {{
                throw new Error("RFC 9112 §6.3 violation: conflicting Content-Length headers");
              }}
            }}
        ''')
    elif suite == SUITE_JWT_OIDC:
        guard_fn_src = textwrap.dedent(f'''\
            function {guard_fn_name}(..._rfchuntArgs) {{
              const token = String(_rfchuntArgs.length ? (_rfchuntArgs[0] ?? "") : "");
              const parts = token.split(".");
              if (parts.length !== 3 || !parts[2]) {{
                throw new Error("RFC 7519 violation: invalid or unsigned JWT");
              }}
              const dec = (seg) => Buffer.from(seg, "base64url").toString("utf8");
              const hdr = JSON.parse(dec(parts[0]));
              const alg = String((hdr && hdr.alg) || "");
              if (!alg || alg.toLowerCase() === "none") {{
                throw new Error("RFC 8725 violation: alg=none rejected");
              }}
              const kid = String((hdr && hdr.kid) || "");
              if (kid.includes("..") || kid.includes("/") || kid.includes("\\\\")) {{
                throw new Error("RFC 8725 violation: unsafe kid path");
              }}
              if (hdr && hdr.crit) {{
                throw new Error("RFC 7515 §4.1.11 violation: unhandled crit header");
              }}
              const rawPayload = dec(parts[1]);
              const seenKeys = new Set();
              const keyRx = /"((?:\\\\.|[^"\\\\])*)"\\s*:/g;
              let km;
              while ((km = keyRx.exec(rawPayload)) !== null) {{
                if (seenKeys.has(km[1])) {{
                  throw new Error("RFC 7519 violation: duplicate claim key " + km[1]);
                }}
                seenKeys.add(km[1]);
              }}
              const claims = JSON.parse(rawPayload);
              const now = Math.floor(Date.now() / 1000);
              if (claims && claims.exp !== undefined && Number(claims.exp) <= now) {{
                throw new Error("RFC 7519 §4.1.4 violation: token expired");
              }}
              if (claims && claims.nbf !== undefined && Number(claims.nbf) > now) {{
                throw new Error("RFC 7519 §4.1.5 violation: token not yet valid");
              }}
              if (alg.toUpperCase() === "HS256") {{
                throw new Error("RFC 8725 violation: untrusted HS256 verification");
              }}
            }}
        ''')
    elif suite == SUITE_CRYPTO_HACL:
        guard_fn_src = textwrap.dedent(f'''\
            function {guard_fn_name}(..._rfchuntArgs) {{
              const first = _rfchuntArgs.length === 1 && _rfchuntArgs[0] && typeof _rfchuntArgs[0] === "object" && !Buffer.isBuffer(_rfchuntArgs[0])
                ? _rfchuntArgs[0]
                : null;
              if (first) {{
                const op = String(first.op || "");
                const isAllZero = (buf) => buf && buf.length > 0 && Array.prototype.every.call(buf, (b) => b === 0);
                if (op === "aead_decrypt") {{
                  const tag = first.tag || Buffer.alloc(0);
                  const nonce = first.nonce || Buffer.alloc(0);
                  if (tag.length < 16 || isAllZero(tag)) {{
                    throw new Error("HACL* AEAD bound violation: invalid or zero tag");
                  }}
                  if (nonce.length < 12) {{
                    throw new Error("HACL* AEAD bound violation: short nonce");
                  }}
                }} else if (op === "x25519_dh") {{
                  const pub = first.public_key || Buffer.alloc(0);
                  if (pub.length !== 32 || isAllZero(pub)) {{
                    throw new Error("HACL* Curve25519 violation: all-zero low-order public key");
                  }}
                }} else if (op === "pkcs7_unpad") {{
                  const blk = first.padded_block || Buffer.alloc(0);
                  const pad = blk.length ? blk[blk.length - 1] : 0;
                  let ok = blk.length > 0 && pad > 0 && pad <= blk.length;
                  for (let i = 0; ok && i < pad; i++) {{
                    if (blk[blk.length - 1 - i] !== pad) ok = false;
                  }}
                  if (!ok) throw new Error("PKCS#7 padding bound violation");
                }} else if (op === "length_slice") {{
                  const length = Number(first.length || 0);
                  const buf = first.buffer || Buffer.alloc(0);
                  if (length < 0 || length > buf.length) {{
                    throw new Error("Integer slice bound violation");
                  }}
                }}
              }}
              throw new Error("HACL* formal crypto bound rejected invalid input");
            }}
        ''')
    else:  # SUITE_PATH_URI
        guard_fn_src = textwrap.dedent(f'''\
            function {guard_fn_name}(..._rfchuntArgs) {{
              for (const arg of _rfchuntArgs) {{
                if (typeof arg !== "string") continue;
                if (arg.includes("\\u0000")) {{
                  throw new Error("Path confinement violation: NUL byte");
                }}
                let dec1 = arg;
                let dec2 = arg;
                try {{ dec1 = decodeURIComponent(arg); }} catch (_) {{}}
                try {{ dec2 = decodeURIComponent(dec1); }} catch (_) {{}}
                const normed = dec2.normalize("NFKC");
                for (const cand of [arg, dec1, dec2, normed]) {{
                  const fwd = cand.replace(/\\\\/g, "/");
                  if (fwd.startsWith("//") || cand.startsWith("/\\\\")) {{
                    throw new Error("Path confinement violation: authority prefix");
                  }}
                  const parts = fwd.split("/").map((p) => p.trim()).filter(Boolean);
                  if (parts.includes("..")) {{
                    throw new Error("Path confinement violation: traversal segment");
                  }}
                }}
              }}
            }}
        ''')

    # 1. Dotted class method `ClassName.methodName` (static, prototype, AND instance arrow fields)
    if "." in sym:
        cls_name, meth_name = sym.split(".", 1)
        esc_cls = re.escape(cls_name)
        orig_cls_name = f"__rfchunt_orig_cls_{safe_sym}"
        wrap_cls_name = f"__rfchunt_wrap_cls_{safe_sym}"

        def _build_class_proxy_block(target_cls_expr: str) -> str:
            return textwrap.dedent(f'''\
                if (typeof {target_cls_expr} === "function") {{
                  if (typeof {target_cls_expr}[{meth_name!r}] === "function") {{
                    const {orig_fn_name} = {target_cls_expr}[{meth_name!r}];
                    {target_cls_expr}[{meth_name!r}] = function(..._rfchuntArgs) {{
                      {guard_fn_name}(..._rfchuntArgs);
                      return {orig_fn_name}.apply(this, _rfchuntArgs);
                    }};
                  }} else if ({target_cls_expr}.prototype && typeof {target_cls_expr}.prototype[{meth_name!r}] === "function") {{
                    const {orig_fn_name} = {target_cls_expr}.prototype[{meth_name!r}];
                    const __rfchuntProtoWrap_{safe_sym} = function(..._rfchuntArgs) {{
                      {guard_fn_name}(..._rfchuntArgs);
                      return {orig_fn_name}.apply(this, _rfchuntArgs);
                    }};
                    __rfchuntProtoWrap_{safe_sym}.__rfchuntGuarded = true;
                    {target_cls_expr}.prototype[{meth_name!r}] = __rfchuntProtoWrap_{safe_sym};
                  }}
                }}
                const {wrap_cls_name} = typeof {target_cls_expr} === "function"
                  ? new Proxy({target_cls_expr}, {{
                      construct(target, argArray, newTarget) {{
                        const inst = Reflect.construct(target, argArray, newTarget);
                        if (inst && typeof inst[{meth_name!r}] === "function" && !inst[{meth_name!r}].__rfchuntGuarded) {{
                          const __rfchuntInstOrig = inst[{meth_name!r}];
                          const __rfchuntInstWrap = function(..._rfchuntArgs) {{
                            {guard_fn_name}(..._rfchuntArgs);
                            return __rfchuntInstOrig.apply(this, _rfchuntArgs);
                          }};
                          __rfchuntInstWrap.__rfchuntGuarded = true;
                          inst[{meth_name!r}] = __rfchuntInstWrap;
                        }}
                        return inst;
                      }},
                    }})
                  : {target_cls_expr};
                try {{ Object.defineProperty({target_cls_expr}, "__rfchuntClassName", {{ value: {cls_name!r}, configurable: true }}); }} catch (_) {{}}
            ''')

        m_def_cls = re.search(
            rf"(^[ \t]*)export\s+default\s+(abstract\s+)?class\s+{esc_cls}\b",
            orig_source,
            flags=re.MULTILINE,
        )
        if m_def_cls:
            abs_kw = m_def_cls.group(2) or ""
            patched_src = (
                orig_source[: m_def_cls.start()]
                + f"{m_def_cls.group(1)}{abs_kw}class {orig_cls_name}"
                + orig_source[m_def_cls.end() :]
            )
            tail = (
                f"// --- RFCHunt Formal Spec Guard ({suite}) ---\n"
                f"{guard_fn_src.rstrip()}\n"
                f"{_build_class_proxy_block(orig_cls_name).rstrip()}\n"
                f"const {cls_name} = {wrap_cls_name};\n"
                f"export default {cls_name};\n"
            )
            return patched_src.rstrip() + "\n\n" + tail

        m_exp_cls = re.search(
            rf"(^[ \t]*)export\s+(abstract\s+)?class\s+{esc_cls}\b",
            orig_source,
            flags=re.MULTILINE,
        )
        if m_exp_cls:
            abs_kw = m_exp_cls.group(2) or ""
            patched_src = (
                orig_source[: m_exp_cls.start()]
                + f"{m_exp_cls.group(1)}{abs_kw}class {orig_cls_name}"
                + orig_source[m_exp_cls.end() :]
            )
            tail = (
                f"// --- RFCHunt Formal Spec Guard ({suite}) ---\n"
                f"{guard_fn_src.rstrip()}\n"
                f"{_build_class_proxy_block(orig_cls_name).rstrip()}\n"
                f"export const {cls_name} = {wrap_cls_name};\n"
            )
            return patched_src.rstrip() + "\n\n" + tail

        patched_src = orig_source
        if re.search(rf"\bexport\s*\{{[^}}]*\b{esc_cls}\b", patched_src, flags=re.DOTALL):
            patched_src = re.sub(
                rf"(\bexport\s*\{{[^}}]*?)\b{esc_cls}\b(?:\s+as\s+{esc_cls}\b)?",
                rf"\1{wrap_cls_name} as {cls_name}",
                patched_src,
                count=1,
                flags=re.DOTALL,
            )
        cjs_rebind = textwrap.dedent(f'''\
            if (typeof module !== "undefined" && module.exports) {{
              if (module.exports === {cls_name}) {{
                module.exports = {wrap_cls_name};
              }} else if (module.exports && module.exports[{cls_name!r}] === {cls_name}) {{
                module.exports[{cls_name!r}] = {wrap_cls_name};
              }}
            }}
        ''')
        tail = (
            f"// --- RFCHunt Formal Spec Guard ({suite}) ---\n"
            f"{guard_fn_src.rstrip()}\n"
            f"{_build_class_proxy_block(cls_name).rstrip()}\n"
            f"{cjs_rebind.rstrip()}\n"
        )
        return patched_src.rstrip() + "\n\n" + tail

    esc_sym = re.escape(sym)

    # 2. `export default [async] function sym(` (including TS function overloads)
    m_def_fn = re.search(
        rf"(^[ \t]*)export\s+default\s+(async\s+)?function(\s*\*?\s*){esc_sym}\b",
        orig_source,
        flags=re.MULTILINE,
    )
    if m_def_fn:
        patched_src = re.sub(
            rf"(^[ \t]*)export\s+(?:default\s+)?(async\s+)?function(\s*\*?\s*){esc_sym}\b",
            rf"\1\2function\3{orig_fn_name}",
            orig_source,
            flags=re.MULTILINE,
        )
        tail = textwrap.dedent(f'''
            // --- RFCHunt Formal Spec Guard ({suite}) ---
            {guard_fn_src.rstrip()}
            function {sym}(..._rfchuntArgs) {{
              {guard_fn_name}(..._rfchuntArgs);
              return {orig_fn_name}.apply(this, _rfchuntArgs);
            }}
            export default {sym};
        ''')
        return patched_src.rstrip() + "\n\n" + tail.lstrip("\n")

    # 3. `export [async] function sym(` (including TS function overloads)
    m_exp_fn = re.search(
        rf"(^[ \t]*)export\s+(async\s+)?function(\s*\*?\s*){esc_sym}\b",
        orig_source,
        flags=re.MULTILINE,
    )
    if m_exp_fn:
        patched_src = re.sub(
            rf"(^[ \t]*)export\s+(async\s+)?function(\s*\*?\s*){esc_sym}\b",
            rf"\1\2function\3{orig_fn_name}",
            orig_source,
            flags=re.MULTILINE,
        )
        tail = textwrap.dedent(f'''
            // --- RFCHunt Formal Spec Guard ({suite}) ---
            {guard_fn_src.rstrip()}
            export function {sym}(..._rfchuntArgs) {{
              {guard_fn_name}(..._rfchuntArgs);
              return {orig_fn_name}.apply(this, _rfchuntArgs);
            }}
        ''')
        return patched_src.rstrip() + "\n\n" + tail.lstrip("\n")

    # 4. `export (const|let|var) sym`
    m_exp_var = re.search(
        rf"(^[ \t]*)export\s+(const|let|var)\s+{esc_sym}\b",
        orig_source,
        flags=re.MULTILINE,
    )
    if m_exp_var:
        var_kw = m_exp_var.group(2)
        patched_src = (
            orig_source[: m_exp_var.start()]
            + f"{m_exp_var.group(1)}{var_kw} {orig_fn_name}"
            + orig_source[m_exp_var.end() :]
        )
        tail = textwrap.dedent(f'''
            // --- RFCHunt Formal Spec Guard ({suite}) ---
            {guard_fn_src.rstrip()}
            export const {sym} = (..._rfchuntArgs) => {{
              {guard_fn_name}(..._rfchuntArgs);
              return {orig_fn_name}(..._rfchuntArgs);
            }};
        ''')
        return patched_src.rstrip() + "\n\n" + tail.lstrip("\n")

    # 5. ESM `export { ... sym ... }` / `export { local as sym }` / barrel `export { ... } from '...'`
    if re.search(r"\bexport\s*\{", orig_source):
        # 5a. Barrel re-export: `export { [local as] sym } from '...'`
        m_barrel = re.search(
            rf"\bexport\s*\{{([^}}]*)\}}\s*from\s*(['\"][^'\"]+['\"])",
            orig_source,
            flags=re.DOTALL,
        )
        if m_barrel:
            clause = m_barrel.group(1)
            mod_spec = m_barrel.group(2)
            items = [it.strip() for it in clause.split(",") if it.strip()]
            matched_local: Optional[str] = None
            kept_items: List[str] = []
            for it in items:
                it_clean = re.sub(r"^type\s+", "", it).strip()
                if " as " in it_clean:
                    l_name, a_name = [p.strip() for p in it_clean.split(" as ", 1)]
                    if a_name == sym:
                        matched_local = l_name
                        continue
                elif it_clean == sym:
                    matched_local = sym
                    continue
                kept_items.append(it)
            if matched_local is not None:
                repl_stmt = f"export {{ {', '.join(kept_items)} }} from {mod_spec}" if kept_items else ""
                patched_src = orig_source[: m_barrel.start()] + repl_stmt + orig_source[m_barrel.end() :]
                tail = textwrap.dedent(f'''
                    // --- RFCHunt Formal Spec Guard ({suite}) ---
                    import {{ {matched_local} as {orig_fn_name} }} from {mod_spec};
                    {guard_fn_src.rstrip()}
                    export function {sym}(..._rfchuntArgs) {{
                      {guard_fn_name}(..._rfchuntArgs);
                      return {orig_fn_name}.apply(this, _rfchuntArgs);
                    }}
                ''')
                return patched_src.rstrip() + "\n\n" + tail.lstrip("\n")

        # 5b. Local aliased export `export { localName as sym }`
        m_alias_exp = re.search(
            rf"(\bexport\s*\{{[^}}]*?)([A-Za-z_$][A-Za-z0-9_$]*)\s+as\s+{esc_sym}\b",
            orig_source,
            flags=re.DOTALL,
        )
        if m_alias_exp:
            local_target = m_alias_exp.group(2)
            patched_src = (
                orig_source[: m_alias_exp.start()]
                + f"{m_alias_exp.group(1)}{wrap_fn_name} as {sym}"
                + orig_source[m_alias_exp.end() :]
            )
            tail = textwrap.dedent(f'''
                // --- RFCHunt Formal Spec Guard ({suite}) ---
                {guard_fn_src.rstrip()}
                function {wrap_fn_name}(..._rfchuntArgs) {{
                  {guard_fn_name}(..._rfchuntArgs);
                  return {local_target}(..._rfchuntArgs);
                }}
            ''')
            return patched_src.rstrip() + "\n\n" + tail.lstrip("\n")

        # 5c. Local function declaration exported via `export { sym }`
        m_loc_fn = re.search(
            rf"(^[ \t]*)(async\s+)?function(\s*\*?\s*){esc_sym}\b",
            orig_source,
            flags=re.MULTILINE,
        )
        if m_loc_fn:
            patched_src = re.sub(
                rf"(^[ \t]*)(async\s+)?function(\s*\*?\s*){esc_sym}\b",
                rf"\1\2function\3{orig_fn_name}",
                orig_source,
                flags=re.MULTILINE,
            )
            tail = textwrap.dedent(f'''
                // --- RFCHunt Formal Spec Guard ({suite}) ---
                {guard_fn_src.rstrip()}
                function {sym}(..._rfchuntArgs) {{
                  {guard_fn_name}(..._rfchuntArgs);
                  return {orig_fn_name}.apply(this, _rfchuntArgs);
                }}
            ''')
            return patched_src.rstrip() + "\n\n" + tail.lstrip("\n")

        # 5d. Local const/let/var exported via `export { sym }`
        patched_src = re.sub(
            rf"(\bexport\s*\{{[^}}]*?)\b{esc_sym}\b(?:\s+as\s+{esc_sym}\b)?",
            rf"\1{wrap_fn_name} as {sym}",
            orig_source,
            count=1,
            flags=re.DOTALL,
        )
        tail = textwrap.dedent(f'''
            // --- RFCHunt Formal Spec Guard ({suite}) ---
            {guard_fn_src.rstrip()}
            function {wrap_fn_name}(..._rfchuntArgs) {{
              {guard_fn_name}(..._rfchuntArgs);
              return {sym}(..._rfchuntArgs);
            }}
        ''')
        return patched_src.rstrip() + "\n\n" + tail.lstrip("\n")

    # 6. CommonJS (`module.exports` / `exports`)
    cjs_tail = textwrap.dedent(f'''
        // --- RFCHunt Formal Spec Guard ({suite}) ---
        {guard_fn_src.rstrip()}
        if (typeof module !== "undefined" && module.exports) {{
          if (typeof module.exports === "function" && (module.exports.name === {sym!r} || !module.exports.name)) {{
            const {orig_fn_name} = module.exports;
            module.exports = function(..._rfchuntArgs) {{
              {guard_fn_name}(..._rfchuntArgs);
              return {orig_fn_name}.apply(this, _rfchuntArgs);
            }};
          }} else if (typeof module.exports[{sym!r}] === "function") {{
            const {orig_fn_name} = module.exports[{sym!r}];
            module.exports[{sym!r}] = function(..._rfchuntArgs) {{
              {guard_fn_name}(..._rfchuntArgs);
              return {orig_fn_name}.apply(this, _rfchuntArgs);
            }};
          }}
        }}
    ''')
    return orig_source.rstrip() + "\n\n" + cjs_tail.lstrip("\n")


def _synthesize_js_ts_reproducer_test(
    rel_target_path: str,
    symbol: str,
    discrepancy: DiffDiscrepancy,
    payload: Any,
    *,
    allowed_root: str = "/srv/public",
    node_module_dirs: Optional[Sequence[str]] = None,
    expects_root_confinement: bool = True,
) -> str:
    fuzzer_repo_root = str(Path(__file__).resolve().parent.parent)
    serialized_payload = _serialize_for_node(payload)
    node_bin_cached = shutil.which("node") or ""
    node_has_perm = _node_supports_permission_flag(node_bin_cached) if node_bin_cached else False
    nm_dirs_list = [str(d) for d in (node_module_dirs or []) if d]
    return textwrap.dedent(
        f'''\
        """Auto-generated JS/TS formal-spec differential reproducer ({discrepancy.suite}/{discrepancy.case_id})."""

        import json
        import os
        import re
        import shutil
        import sys
        import tempfile
        from pathlib import Path

        FUZZER_REPO_ROOT = {fuzzer_repo_root!r}
        if FUZZER_REPO_ROOT not in sys.path:
            sys.path.insert(0, FUZZER_REPO_ROOT)

        from engine.formal_diff_fuzzer import (
            _ISOLATED_NODE_RUNNER_CODE,
            _classify_target_result,
            _deserialize_from_node,
            _run_silent_subprocess,
            DiffSpecCase,
        )

        TARGET_REL = {rel_target_path!r}
        TARGET_SYMBOL = {symbol!r}
        SUITE_NAME = {discrepancy.suite!r}
        CASE_ID = {discrepancy.case_id!r}
        ALLOWED_ROOT = {allowed_root!r}
        EXPECTS_ROOT_CONFINEMENT = {expects_root_confinement!r}
        SERIALIZED_PAYLOAD = {serialized_payload!r}
        NODE_HAS_PERMISSION_FLAG = {node_has_perm!r}
        NODE_MODULE_DIRS = {nm_dirs_list!r}
        _JS_CRASH_TYPE_RX = re.compile(
            r"(?:is not a function|is not defined|is not iterable|is not a constructor|"
            r"cannot read propert|cannot set propert|cannot destructure|"
            r"assignment to constant|null is not an object|undefined is not an object)",
            re.IGNORECASE,
        )


        def test_formal_spec_rejects_discrepancy():
            workspace = Path(__file__).resolve().parent
            target_path = (workspace / TARGET_REL).resolve()
            assert target_path.is_file(), f"Missing JS/TS target file: {{target_path}}"
            node_bin = shutil.which("node")
            assert node_bin, "Node.js runtime required for JS/TS differential reproducer"

            tmp_dir = Path(tempfile.mkdtemp(prefix="rfchunt_js_repro_")).resolve()
            try:
                runner = tmp_dir / "runner.cjs"
                job_file = tmp_dir / "job.json"
                out_file = tmp_dir / "out.json"
                runner.write_text(_ISOLATED_NODE_RUNNER_CODE, encoding="utf-8")
                job_file.write_text(
                    json.dumps(
                        {{
                            "repo_root": str(workspace),
                            "node_module_dirs": list(NODE_MODULE_DIRS),
                            "allowed_root": ALLOWED_ROOT,
                            "suite_cases": {{
                                SUITE_NAME: [{{"case_id": CASE_ID, "payload": SERIALIZED_PAYLOAD}}]
                            }},
                            "targets": [
                                {{"file_path": str(target_path), "symbol": TARGET_SYMBOL, "suite": SUITE_NAME}}
                            ],
                        }}
                    ),
                    encoding="utf-8",
                )

                cmd = [node_bin]
                if NODE_HAS_PERMISSION_FLAG:
                    cmd.extend([
                        "--permission",
                        f"--allow-fs-read={{workspace}}",
                        f"--allow-fs-read={{tmp_dir}}",
                        f"--allow-fs-write={{tmp_dir}}",
                    ])
                    for nm_dir in NODE_MODULE_DIRS:
                        cmd.append(f"--allow-fs-read={{nm_dir}}")
                cmd.extend([str(runner), str(job_file), str(out_file)])
                env = os.environ.copy()
                if NODE_MODULE_DIRS:
                    existing_np = env.get("NODE_PATH", "")
                    env["NODE_PATH"] = os.pathsep.join(
                        list(NODE_MODULE_DIRS) + ([existing_np] if existing_np else [])
                    )
                env.setdefault("NODE_NO_WARNINGS", "1")
                proc = _run_silent_subprocess(cmd, cwd=tmp_dir, env=env, timeout=None)
                if proc.returncode != 0 or not out_file.is_file():
                    raise RuntimeError(
                        f"Isolated Node reproducer failed (rc={{proc.returncode}}): {{(proc.stderr or proc.stdout)[:300]}}"
                    )

                data = json.loads(out_file.read_text(encoding="utf-8"))
                evals = data.get("evaluations") or []
                if not evals:
                    raise RuntimeError("No evaluation returned by isolated Node reproducer")
                ev = evals[0]
                if ev.get("status") != "evaluated":
                    raise RuntimeError(
                        f"JS/TS target {{TARGET_SYMBOL}} failed to load/resolve ({{ev.get('status')}}): {{ev.get('error')}}"
                    )
                case_rows = ev.get("cases") or []
                if not case_rows:
                    raise RuntimeError("No case result returned by isolated Node reproducer")
                row = case_rows[0]
                outcome = row.get("outcome")
                if outcome in ("exception", "signature_error"):
                    err_name = str(row.get("error_name") or "")
                    err_msg = str(row.get("error_message") or "")
                    if err_name in ("ReferenceError", "SyntaxError", "EvalError", "InternalError"):
                        raise RuntimeError(
                            f"Broken JS/TS target/patch crashed with {{err_name}}: {{err_msg}}"
                        )
                    if (outcome == "signature_error" or err_name == "TypeError") and _JS_CRASH_TYPE_RX.search(err_msg):
                        raise RuntimeError(
                            f"Broken JS/TS target/patch crashed with TypeError: {{err_msg}}"
                        )
                    return
                raw_val = _deserialize_from_node(row.get("value"))
                spec_case = DiffSpecCase(
                    suite=SUITE_NAME,
                    case_id=CASE_ID,
                    spec_origin={discrepancy.spec_origin!r},
                    spec_verdict={discrepancy.spec_verdict!r},
                    cwe={discrepancy.cwe!r},
                    severity={discrepancy.severity!r},
                    description="PatchDelta reproducer case",
                    payload=_deserialize_from_node(SERIALIZED_PAYLOAD),
                    expected_behavior="Must reject spec-rejected input.",
                )
                verdict, output = _classify_target_result(
                    raw_val,
                    case=spec_case,
                    allowed_root=ALLOWED_ROOT,
                    expects_root_confinement=EXPECTS_ROOT_CONFINEMENT,
                )
                assert verdict != "accept", (
                    f"Target {{TARGET_SYMBOL}} accepted spec-rejected payload ({{CASE_ID}}): {{output}}"
                )
            finally:
                shutil.rmtree(tmp_dir, ignore_errors=True)
        '''
    )


def _prepare_js_ts_patch_delta_workspace(
    resolved_file: Path,
    orig_src: str,
    tmp_dir: Path,
) -> str:
    """
    Copies a bounded JS/TS workspace containing `resolved_file` and its local
    relative imports into `tmp_dir`, returning `rel_target_path` (POSIX).
    """
    temp_root = Path(tempfile.gettempdir()).resolve()

    def _count_bounded(dir_path: Path, limit: int = 250) -> int:
        count = 0
        for _, dirnames, filenames in os.walk(dir_path):
            dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS and not d.startswith(".")]
            count += len(filenames)
            if count > limit:
                return count
        return count

    copy_root: Optional[Path] = None
    cur = resolved_file.parent
    for _ in range(4):
        if cur == temp_root or cur.parent == cur:
            break
        if (cur / "package.json").is_file() and _count_bounded(cur) <= 250:
            copy_root = cur
            break
        cur = cur.parent

    if copy_root is None and resolved_file.parent != temp_root and _count_bounded(resolved_file.parent) <= 250:
        copy_root = resolved_file.parent

    if copy_root is not None:
        shutil.copytree(
            copy_root,
            tmp_dir,
            dirs_exist_ok=True,
            ignore=shutil.ignore_patterns(
                ".git", "node_modules", "dist", "build", "target", "__pycache__", ".pytest_cache", "runs", "reports", ".next", "coverage"
            ),
        )
        rel_target = resolved_file.relative_to(copy_root).as_posix()
        (tmp_dir / Path(rel_target)).write_text(orig_src, encoding="utf-8")
        return rel_target

    # Fallback for huge monorepos or bare temp-root files: copy target + local relative-imported files
    collected: set[Path] = set()
    queue: List[Path] = [resolved_file]
    rel_import_rx = re.compile(
        r"""(?:from\s+|require\s*\(\s*|import\s*\(\s*|import\s+)['"](\.\.?(?:/[^'"]*)?)['"]"""
    )
    while queue and len(collected) < 128:
        fpath = queue.pop()
        if fpath in collected or not fpath.is_file():
            continue
        collected.add(fpath)
        try:
            txt = fpath.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for m in rel_import_rx.finditer(txt):
            spec = m.group(1)
            raw = (fpath.parent / spec).resolve()
            cands = [raw]
            if raw.suffix == ".js":
                cands.extend([raw.with_suffix(".ts"), raw.with_suffix(".tsx"), raw.with_suffix(".mts")])
            elif raw.suffix == ".mjs":
                cands.extend([raw.with_suffix(".mts"), raw.with_suffix(".ts")])
            elif raw.suffix == ".cjs":
                cands.extend([raw.with_suffix(".cts"), raw.with_suffix(".ts")])
            else:
                for ext in (".ts", ".tsx", ".mts", ".cts", ".js", ".mjs", ".cjs"):
                    cands.append(Path(str(raw) + ext))
                for ext in (".ts", ".tsx", ".mts", ".js", ".mjs", ".cjs"):
                    cands.append(raw / f"index{ext}")
            for cand in cands:
                if cand.is_file() and cand not in collected:
                    queue.append(cand)
                    break

    common_root = Path(os.path.commonpath([str(p.parent) for p in collected])).resolve()
    for src_f in collected:
        rel_f = src_f.relative_to(common_root)
        dst_f = tmp_dir / rel_f
        dst_f.parent.mkdir(parents=True, exist_ok=True)
        if src_f == resolved_file:
            dst_f.write_text(orig_src, encoding="utf-8")
        else:
            shutil.copy2(src_f, dst_f)
    return resolved_file.relative_to(common_root).as_posix()


def pair_with_patch_delta_reproducer(
    discrepancy: DiffDiscrepancy,
    target_file: Optional[Union[str, Path]] = None,
    patched_source: Optional[str] = None,
    *,
    unpatched_source: Optional[str] = None,
    reproducer_code: Optional[str] = None,
    allowed_root: str = "/srv/public",
    timeout: Optional[float] = None,
) -> DiffDiscrepancy:
    """
    Pairs a `DiffDiscrepancy` with `PatchDeltaReproducerVerifier.verify_patch_delta`
    strictly inside an isolated `tempfile.TemporaryDirectory` (never modifying the
    original repository), attaches `patch_delta_certified`, `patch_delta_result`,
    and `reproducer_code`, and returns the updated `DiffDiscrepancy`.
    Supports both Python (`.py`) and JS/TS (`.js`, `.mjs`, `.cjs`, `.ts`, `.tsx`,
    `.mts`, `.cts`) targets.
    """
    payload = _recover_payload(discrepancy)
    sym = discrepancy.target_symbol or "target_fn"

    resolved_file: Optional[Path] = None
    if target_file is not None:
        cand = Path(target_file)
        if cand.is_file():
            resolved_file = cand.resolve()
    elif discrepancy.target_file and not discrepancy.target_file.startswith("<callable:"):
        cand = Path(discrepancy.target_file)
        if cand.is_file():
            resolved_file = cand.resolve()

    is_js_ts = resolved_file is not None and resolved_file.suffix.lower() in _JS_TS_EXTS

    if is_js_ts and resolved_file is not None:
        orig_src = (
            unpatched_source
            if unpatched_source is not None
            else resolved_file.read_text(encoding="utf-8", errors="replace")
        )
        effective_patched = (
            patched_source
            if patched_source is not None
            else _synthesize_js_ts_guard_patch(orig_src, discrepancy)
        )
        expects_root = True
        if discrepancy.suite == SUITE_PATH_URI:
            expects_root = _CALLABLE_EXPECTS_ROOT_CACHE.get((str(discrepancy.target_file), sym))
            if expects_root is None:
                fn_src = _extract_symbol_source_for_path(orig_src, sym, is_js_ts=True)
                p_names = _extract_js_ts_param_names(fn_src, sym)
                expects_root = _path_target_expects_root_confinement(p_names, symbol=sym, source=fn_src)
        node_mod_dirs = _collect_node_module_dirs(resolved_file, [resolved_file])
        tmp_dir = Path(tempfile.mkdtemp(prefix="rfchunt_diff_repro_js_")).resolve()
        try:
            rel_target_path = _prepare_js_ts_patch_delta_workspace(resolved_file, orig_src, tmp_dir)
            test_code = (
                reproducer_code
                if reproducer_code is not None
                else _synthesize_js_ts_reproducer_test(
                    rel_target_path,
                    sym,
                    discrepancy,
                    payload,
                    allowed_root=allowed_root,
                    node_module_dirs=node_mod_dirs,
                    expects_root_confinement=bool(expects_root),
                )
            )
            (tmp_dir / "test_diff_repro.py").write_text(test_code, encoding="utf-8")

            finding = discrepancy.to_finding()
            finding["file_path"] = rel_target_path
            finding["file"] = rel_target_path
            finding["function_name"] = sym
            finding["symbol"] = sym

            delta_res = PatchDeltaReproducerVerifier.verify_patch_delta(
                finding,
                test_code,
                repo_path=tmp_dir,
                patched_files={rel_target_path: effective_patched},
                timeout=timeout,
            )
            discrepancy.patch_delta_certified = bool(delta_res.patch_delta_certified)
            discrepancy.patch_delta_result = delta_res.to_dict()
            discrepancy.reproducer_code = test_code
            return discrepancy
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    if unpatched_source is not None:
        orig_src = unpatched_source
    elif resolved_file is not None:
        orig_src = resolved_file.read_text(encoding="utf-8", errors="replace")
    elif (discrepancy.target_file, sym) in _CALLABLE_SOURCE_CACHE:
        cached = _CALLABLE_SOURCE_CACHE[(discrepancy.target_file, sym)]
        preamble = (
            "import base64, hashlib, hmac, json, os, posixpath, re, time, unicodedata, urllib.parse\n"
            "from pathlib import Path, PurePosixPath\n\n"
        )
        orig_src = preamble + cached
    else:
        orig_src = _synthesize_unpatched_stub(sym, discrepancy)

    effective_patched = (
        patched_source
        if patched_source is not None
        else _synthesize_guard_patch(orig_src, discrepancy)
    )

    mod_filename = resolved_file.name if resolved_file is not None else "diff_target_mod.py"
    if not mod_filename.endswith(".py"):
        mod_filename = "diff_target_mod.py"

    pkg_parts: List[str] = []
    top_pkg_dir: Optional[Path] = None
    if resolved_file is not None and resolved_file.suffix == ".py" and (resolved_file.parent / "__init__.py").is_file():
        pkg_parts = [resolved_file.stem]
        cur_pkg = resolved_file.parent
        while (cur_pkg / "__init__.py").is_file():
            pkg_parts.insert(0, cur_pkg.name)
            top_pkg_dir = cur_pkg
            cur_pkg = cur_pkg.parent

    mod_import_path = ".".join(pkg_parts) if len(pkg_parts) > 1 else Path(mod_filename).stem
    rel_target_path = (
        resolved_file.relative_to(top_pkg_dir.parent).as_posix()
        if (resolved_file is not None and top_pkg_dir is not None and len(pkg_parts) > 1)
        else mod_filename
    )

    expects_root_py = True
    if discrepancy.suite == SUITE_PATH_URI:
        expects_root_py = _CALLABLE_EXPECTS_ROOT_CACHE.get((str(discrepancy.target_file), sym))
        if expects_root_py is None:
            fn_src_py = _extract_symbol_source_for_path(orig_src, sym, is_js_ts=False)
            p_names_py = _extract_python_param_names(orig_src, sym)
            expects_root_py = _path_target_expects_root_confinement(p_names_py, symbol=sym, source=fn_src_py)

    test_code = (
        reproducer_code
        if reproducer_code is not None
        else _synthesize_reproducer_test(
            mod_import_path,
            sym,
            discrepancy,
            payload,
            allowed_root=allowed_root,
            expects_root_confinement=bool(expects_root_py),
        )
    )

    tmp_dir = Path(tempfile.mkdtemp(prefix="rfchunt_diff_repro_"))
    try:
        if top_pkg_dir is not None and len(pkg_parts) > 1:
            shutil.copytree(
                top_pkg_dir,
                tmp_dir / top_pkg_dir.name,
                ignore=shutil.ignore_patterns("__pycache__", "*.pyc", ".git", "node_modules"),
            )
            target_copy = tmp_dir / Path(rel_target_path)
            target_copy.write_text(orig_src, encoding="utf-8")
        else:
            target_copy = tmp_dir / mod_filename
            target_copy.write_text(orig_src, encoding="utf-8")
        # Materialize standalone test_diff_repro.py in isolated temp dir
        (tmp_dir / "test_diff_repro.py").write_text(test_code, encoding="utf-8")

        finding = discrepancy.to_finding()
        finding["file_path"] = rel_target_path
        finding["file"] = rel_target_path
        finding["function_name"] = sym
        finding["symbol"] = sym

        delta_res = PatchDeltaReproducerVerifier.verify_patch_delta(
            finding,
            test_code,
            repo_path=tmp_dir,
            patched_files={rel_target_path: effective_patched},
            timeout=timeout,
        )
        discrepancy.patch_delta_certified = bool(delta_res.patch_delta_certified)
        discrepancy.patch_delta_result = delta_res.to_dict()
        discrepancy.reproducer_code = test_code
        return discrepancy
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


# =============================================================================
# Top-Level Entrypoint
# =============================================================================

def _infer_suite_for_callable(fn: Callable[..., Any]) -> str:
    name = getattr(fn, "__name__", "")
    norm = _camel_to_snake(name)
    for suite_name, rx in _SUITE_FUNCTION_PATTERNS:
        if rx.search(name) or rx.search(norm):
            return suite_name
    low = name.lower()
    if any(k in low for k in ("jwt", "oidc", "token")):
        return SUITE_JWT_OIDC
    if any(k in low for k in ("path", "uri", "join", "normalize")):
        return SUITE_PATH_URI
    if any(k in low for k in ("aead", "decrypt", "crypto", "pad", "x25519", "tag")):
        return SUITE_CRYPTO_HACL
    return SUITE_RFC9112


def _fuzz_http_endpoint(
    url: str,
    suites: Sequence[str],
    *,
    timeout: Optional[float] = None,
) -> Tuple[int, List[DiffDiscrepancy], str]:
    """
    Replays spec-rejected inputs against an authorized or loopback HTTP endpoint
    (`http://127.0.0.1:...`, `http://localhost:...`, or explicitly `authorized=True`).
    A 2xx response to a spec-rejected payload emits a `DiffDiscrepancy`.
    """
    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    cases_executed = 0
    discrepancies: List[DiffDiscrepancy] = []
    any_connected = False

    for suite_name in suites:
        if suite_name == SUITE_CRYPTO_HACL:
            continue
        cases = get_suite_cases(suite_name)
        for case in cases:
            cases_executed += 1
            accepted = False
            resp_summary = ""
            try:
                if suite_name == SUITE_RFC9112 and parsed.scheme.lower() == "http":
                    raw_req = case.payload if isinstance(case.payload, (bytes, bytearray)) else str(case.payload).encode("latin-1", errors="replace")
                    with socket.create_connection((host, port), timeout=timeout) as sock:
                        any_connected = True
                        sock.settimeout(timeout)
                        sock.sendall(raw_req)
                        raw_resp = sock.recv(1024)
                    first_line = raw_resp.split(b"\r\n", 1)[0].decode("latin-1", errors="replace")
                    m_sc = re.match(r"^HTTP/\d+\.\d+\s+(\d{3})", first_line)
                    sc = int(m_sc.group(1)) if m_sc else 0
                    resp_summary = first_line[:240]
                    if 200 <= sc < 300:
                        accepted = True
                elif suite_name == SUITE_JWT_OIDC:
                    req = urllib.request.Request(
                        url,
                        headers={"Authorization": f"Bearer {case.payload}"},
                        method="GET",
                    )
                    with urllib.request.urlopen(req, timeout=timeout) as resp:
                        any_connected = True
                        sc = int(getattr(resp, "status", 0) or 0)
                        body = resp.read(256).decode("utf-8", errors="replace")
                        resp_summary = f"HTTP {sc}: {body[:200]}"
                        if 200 <= sc < 300:
                            accepted = True
                elif suite_name == SUITE_PATH_URI:
                    sep = "&" if "?" in url else "?"
                    probe_url = f"{url}{sep}path={urllib.parse.quote(str(case.payload), safe='')}"
                    req = urllib.request.Request(probe_url, method="GET")
                    with urllib.request.urlopen(req, timeout=timeout) as resp:
                        any_connected = True
                        sc = int(getattr(resp, "status", 0) or 0)
                        body = resp.read(256).decode("utf-8", errors="replace")
                        resp_summary = f"HTTP {sc}: {body[:200]}"
                        if 200 <= sc < 300:
                            accepted = True
            except urllib.error.HTTPError:
                any_connected = True
                accepted = False
            except OSError:
                accepted = False

            if accepted:
                discrepancies.append(
                    DiffDiscrepancy(
                        suite=case.suite,
                        case_id=case.case_id,
                        spec_origin=case.spec_origin,
                        cwe=case.cwe,
                        severity=case.severity,
                        title=f"[{case.suite}] Spec-rejected input '{case.case_id}' accepted by {url}",
                        target_file=url,
                        target_symbol=f"HTTP:{parsed.path or '/'}",
                        payload_repr=repr(case.payload),
                        spec_verdict=case.spec_verdict,
                        target_verdict="accept",
                        target_output=resp_summary,
                        epistemic_status="PROVEN_RUNTIME",
                        poe_level=3,
                        independent_oracle_id="formal_spec_diff_fuzzer",
                    )
                )

    status = "completed" if any_connected else "endpoint_unreachable"
    return cases_executed, discrepancies, status


def run_formal_diff_fuzzer(
    target: Union[str, Path, Callable[..., Any]],
    *,
    suite: str = "all",
    verify_patch_delta: bool = False,
    authorized: bool = False,
    allowed_root: str = "/srv/public",
    target_parsers: Optional[Dict[str, Callable[..., Any]]] = None,
    timeout: Optional[float] = None,
) -> FormalDiffFuzzReport:
    """
    Runs RFCHunt's formal-spec differential fuzzer against a local callable,
    `target_parsers` mapping, local repository/file path, or loopback/authorized HTTP URL.
    """
    t0 = time.monotonic()
    target_label = getattr(target, "__name__", None) or str(target)

    if _is_remote_target(target) and not authorized:
        return FormalDiffFuzzReport(
            suite=suite,
            target=str(target_label),
            cases_executed=0,
            spec_rejections_tested=0,
            discrepancies=[],
            patch_delta_certified_count=0,
            elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
            status="blocked_unauthorized_remote",
        )

    if suite == "all" or not suite:
        active_suites = list(ALL_SUITES)
    elif suite in ALL_SUITES:
        active_suites = [suite]
    else:
        return FormalDiffFuzzReport(
            suite=suite,
            target=str(target_label),
            cases_executed=0,
            spec_rejections_tested=0,
            discrepancies=[],
            patch_delta_certified_count=0,
            elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
            status=f"invalid_suite:{suite}",
        )

    cases_executed = 0
    discrepancies: List[DiffDiscrepancy] = []
    status = "completed"

    if target_parsers:
        for sname in active_suites:
            fn = target_parsers.get(sname)
            if callable(fn):
                cases, discs = _evaluate_callable_against_suite(
                    fn,
                    sname,
                    target_file=inspect.getsourcefile(fn) or str(target_label),
                    target_symbol=getattr(fn, "__name__", sname),
                    allowed_root=allowed_root,
                )
                cases_executed += len(cases)
                discrepancies.extend(discs)
    elif callable(target):
        chosen_suites = (
            [_infer_suite_for_callable(target)]
            if len(active_suites) > 1
            else active_suites
        )
        for sname in chosen_suites:
            cases, discs = _evaluate_callable_against_suite(
                target,
                sname,
                allowed_root=allowed_root,
            )
            cases_executed += len(cases)
            discrepancies.extend(discs)
    else:
        raw_t = str(target or "").strip()
        if re.match(r"^https?://", raw_t, re.IGNORECASE):
            cases_executed, discrepancies, status = _fuzz_http_endpoint(
                raw_t,
                active_suites,
                timeout=timeout,
            )
        else:
            tpath = Path(raw_t)
            if tpath.exists():
                cases_executed, discrepancies, status = scan_repo_with_diff_fuzzer(
                    tpath,
                    suites=active_suites,
                    allowed_root=allowed_root,
                    timeout=timeout,
                )
            else:
                status = "target_not_found"

    certified_count = 0
    if verify_patch_delta and discrepancies:
        for idx, disc in enumerate(discrepancies):
            updated = pair_with_patch_delta_reproducer(
                disc,
                allowed_root=allowed_root,
                timeout=timeout,
            )
            discrepancies[idx] = updated
            if updated.patch_delta_certified:
                certified_count += 1

    return FormalDiffFuzzReport(
        suite=suite,
        target=str(target_label),
        cases_executed=cases_executed,
        spec_rejections_tested=cases_executed,
        discrepancies=discrepancies,
        patch_delta_certified_count=certified_count,
        elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
        status=status,
    )


__all__ = [
    "ALL_SUITES",
    "SUITE_CRYPTO_HACL",
    "SUITE_JWT_OIDC",
    "SUITE_PATH_URI",
    "SUITE_RFC9112",
    "DiffDiscrepancy",
    "DiffSpecCase",
    "FormalDiffFuzzReport",
    "generate_crypto_hacl_cases",
    "generate_jwt_oidc_cases",
    "generate_path_uri_cases",
    "generate_rfc9112_cases",
    "get_suite_cases",
    "pair_with_patch_delta_reproducer",
    "run_formal_diff_fuzzer",
    "scan_repo_with_diff_fuzzer",
    "strict_rfc9112_verdict",
]
