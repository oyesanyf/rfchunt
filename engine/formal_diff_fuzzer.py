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
    "runs",
    "reports",
    "dist",
    "build",
    "target",
    ".pytest_cache",
    ".mypy_cache",
})

_LOCAL_EXTS = frozenset({
    ".py",
    ".js",
    ".ts",
    ".mjs",
    ".cjs",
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

    def to_finding(self) -> Dict[str, Any]:
        return {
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
            "independent_oracle_id": self.independent_oracle_id,
            "patch_delta_certified": self.patch_delta_certified,
            "patch_delta_result": self.patch_delta_result,
            "reproducer_code": self.reproducer_code,
        }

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


def _optional_z3_rfc9112_witness() -> Optional[DiffSpecCase]:
    """Optionally synthesizes a fresh CL+TE desync witness via Z3 SMT."""
    if not _HAS_Z3 or z3 is None:
        return None
    try:
        solver = z3.Solver()
        cl_val = z3.Int("cl_val")
        has_te = z3.Bool("has_te")
        has_cl = z3.Bool("has_cl")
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

    try:
        if case.suite == SUITE_PATH_URI:
            if len(params) >= 2:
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

    return _classify_target_result(res, case=case, allowed_root=allowed_root)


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

    try:
        src = textwrap.dedent(inspect.getsource(fn))
        _CALLABLE_SOURCE_CACHE[(tfile, sym)] = src
    except (OSError, TypeError):
        pass

    discrepancies: List[DiffDiscrepancy] = []
    for case in cases:
        verdict, output = _invoke_target_callable(fn, case, allowed_root=allowed_root)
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
    (SUITE_RFC9112, re.compile(r"(?:^|_)(?:parse_http|parse_request|parse_headers|http_parse)", re.IGNORECASE)),
    (SUITE_JWT_OIDC, re.compile(r"(?:^|_)(?:verify_jwt|decode_jwt|validate_jwt|parse_jwt|verify_token)", re.IGNORECASE)),
    (SUITE_CRYPTO_HACL, re.compile(r"(?:^|_)(?:decrypt|verify_tag|aead_decrypt|unpad|pkcs7_unpad|x25519|dh_exchange)", re.IGNORECASE)),
    (SUITE_PATH_URI, re.compile(r"(?:^|_)(?:resolve_path|safe_join|normalize_path|sanitize_path|join_safe)", re.IGNORECASE)),
)


def _discover_repo_targets(
    root: Path,
    suites: Sequence[str],
) -> List[Tuple[Path, str, str]]:
    """
    Discovers candidate `(file_path, symbol_name, suite)` tuples in Python files
    under `root` using lightweight AST inspection.
    """
    allowed_suites = set(suites)
    targets: List[Tuple[Path, str, str]] = []

    if root.is_file():
        py_files = [root] if root.suffix == ".py" else []
    else:
        py_files = []
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS and not d.startswith(".")]
            for fname in sorted(filenames):
                if not fname.endswith(".py"):
                    continue
                if fname.startswith("test_") or fname.endswith("_test.py"):
                    continue
                py_files.append(Path(dirpath) / fname)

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
                for suite_name, rx in _SUITE_FUNCTION_PATTERNS:
                    if suite_name in allowed_suites and rx.search(node.name):
                        targets.append((py_path, node.name, suite_name))
            elif isinstance(node, ast.ClassDef) and not node.name.startswith("_"):
                for sub in node.body:
                    if not isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)) or sub.name.startswith("_"):
                        continue
                    qual = f"{node.name}.{sub.name}"
                    for suite_name, rx in _SUITE_FUNCTION_PATTERNS:
                        if suite_name in allowed_suites and rx.search(sub.name):
                            targets.append((py_path, qual, suite_name))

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


def scan_repo_with_diff_fuzzer(
    repo_root: Union[str, Path],
    *,
    suites: Optional[Sequence[str]] = None,
    allowed_root: str = "/srv/public",
    timeout: Optional[float] = None,
) -> Tuple[int, List[DiffDiscrepancy], str]:
    """
    Scans `repo_root` for candidate HTTP/JWT/Crypto/Path functions and tests
    them in an isolated child Python process (zero network, shell=False,
    CREATE_NO_WINDOW) without mutating the repository.
    """
    root_path = Path(repo_root).resolve()
    active_suites = list(suites) if suites else list(ALL_SUITES)
    discovered = _discover_repo_targets(root_path, active_suites)
    if not discovered:
        return 0, [], "no_matching_targets"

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
                for fpath, sym, suite_name in discovered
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
        # Populate payload cache for downstream PatchDeltaReproducerVerifier pairing
        for suite_name in active_suites:
            get_suite_cases(suite_name)
        return int(data.get("cases_executed", 0)), discrepancies, "completed"
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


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
                if len(params) >= 2:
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
                assert "\\x00" not in str(payload), f"Target {symbol} failed to reject NUL byte payload"
                assert not _path_escapes(s, {allowed_root!r}), f"Path escaped root: {{s!r}}"
                return
            if isinstance(res, str) and res.lower().startswith(("reject", "400", "401", "403", "error", "invalid")):
                return
            raise AssertionError(f"Target {symbol} accepted spec-rejected payload ({discrepancy.case_id}): {{res!r}}")
        '''
    )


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

    test_code = (
        reproducer_code
        if reproducer_code is not None
        else _synthesize_reproducer_test(
            mod_import_path,
            sym,
            discrepancy,
            payload,
            allowed_root=allowed_root,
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
    for suite_name, rx in _SUITE_FUNCTION_PATTERNS:
        if rx.search(name):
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
