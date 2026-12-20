"""
Formal Witness Bridge (`engine/formal_witness_bridge.py`).
==========================================================

Translates static counterexamples and SMT/BMC models produced by formal
verifiers (Kani, CBMC, Dafny, Verus, F*/Z3, Lean 4, Rocq, Isabelle) into
typed concrete seed artifacts (`TypedCounterexampleSeed`) and runtime handoff
payloads for RFCHunt's runtime execution verifiers:
  - `ContainerPOEVerifier` / `BehavioralSandboxReproducer` (`container_vectors`)
  - `HypothesisVerifier` (`hypothesis_examples`)
  - `FastCheckVerifier` (`fast_check_examples`)
  - `cargo test` (`rust_test_code`)
  - HTTP / two-account HAR replay (`har_replay_requests`)

Enforces Theorem 15 (`witness_handoff_requires_runtime_replay_for_proven_runtime`):
a formal counterexample alone caps at `PROVEN_STATIC_INVARIANT`; promoting to
`PROVEN_RUNTIME` requires reproducing the extracted witness at runtime.
"""

from __future__ import annotations

import ast
import base64
from dataclasses import dataclass, field
import hashlib
import json
import re
import struct
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple


_ROLE_KEY_TOKENS = (
    "role",
    "tenant",
    "admin",
    "is_admin",
    "isadmin",
    "user",
    "actor",
    "subject",
    "owner",
    "org",
    "group",
    "privilege",
    "perm",
    "scope",
    "authz",
)
_URL_KEY_TOKENS = (
    "url",
    "uri",
    "host",
    "redirect",
    "callback",
    "endpoint",
    "target",
    "origin",
    "next",
    "return_to",
    "path",
)
_JWT_KEY_TOKENS = (
    "jwt",
    "alg",
    "kid",
    "sub",
    "exp",
    "nbf",
    "iss",
    "aud",
    "jti",
    "token",
    "claims",
    "bearer",
)
_HTTP_FRAME_RX = re.compile(r"\b(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+/\S*\s+HTTP/1\.[01]|HTTP/[12]\.\d")
_JWT_COMPACT_RX = re.compile(r"^[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*$")
_HEX_LITERAL_RX = re.compile(r"^(?:0x|#x)([0-9a-fA-F]+)$")
_BIN_LITERAL_RX = re.compile(r"^(?:0b|#b)([01]+)$")
_TYPED_INT_RX = re.compile(r"^(-?\d+)(?:_?(?:u8|u16|u32|u64|u128|usize|i8|i16|i32|i64|i128|isize))?$")
_HEX_TYPED_INT_RX = re.compile(r"^0x([0-9a-fA-F]+)(?:_?(?:u8|u16|u32|u64|u128|usize|i8|i16|i32|i64|i128|isize))?$")

_KANI_VEC_RX = re.compile(
    r"(?:kani::concrete_playback_run\s*\(\s*)?vec!\s*\[\s*([^\]]*?)\s*\]",
    re.DOTALL,
)
_CBMC_ASSIGN_RX = re.compile(
    r"(?:^|\s)([A-Za-z_][A-Za-z0-9_.:>\-\[\]]*)\s*=\s*([^\s(,;]+)\s*\((0x[0-9a-fA-F]+|[01]{4,})\)",
    re.MULTILINE,
)
_CBMC_TRACE_ASSIGN_RX = re.compile(
    r"Assignment\s+[^\n:]*:\s*([A-Za-z_][A-Za-z0-9_.:>\-\[\]]*)\s*=\s*(.+)$",
    re.MULTILINE,
)
_DAFNY_STATE_RX = re.compile(r"^(?:State\s+\d+|Counterexample(?:\s+for\b[^:]*)?)\s*:?\s*$", re.IGNORECASE)
_DAFNY_ASSIGN_RX = re.compile(
    r"^\s*(?:\(\s*([A-Za-z_][A-Za-z0-9_.$]*)\s*:\s*[^)]+\)|([A-Za-z_][A-Za-z0-9_.$]*))\s*(?::=|=)\s*(.+?)\s*;?\s*$"
)
_DAFNY_CHAR_SEQ_RX = re.compile(r"^\[\s*('(?:\\.|[^'])'(?:\s*,\s*'(?:\\.|[^'])')*)\s*\]$")
_VERUS_ASSIGN_RX = re.compile(
    r"^\s*(?:let\s+)?([A-Za-z_][A-Za-z0-9_.$]*)\s*(?:=|:)\s*(.+?)\s*,?\s*$"
)
_Z3_DEFINE_FUN_RX = re.compile(
    r"\(\s*define-fun\s+([^\s()]+)\s+\(\s*\)\s+(\(\s*_\s+BitVec\s+\d+\s*\)|Int|Bool|String)\s+((?:\([^()]*(?:\([^()]*\)[^()]*)*\)|\"(?:\\.|[^\"])*\"|[^\s()]+))\s*\)",
    re.DOTALL,
)
_LEAN_WITNESS_RX = re.compile(
    r"^\s*(?:witness|counterexample)\s*[:=]\s*(.+?)\s*$",
    re.IGNORECASE | re.MULTILINE,
)
_LEAN_ASSIGN_RX = re.compile(
    r"^\s*([A-Za-z_][A-Za-z0-9_']*)\s*:=\s*(.+?)\s*$",
    re.MULTILINE,
)


def _dedupe_preserve(items: Iterable[Any]) -> List[Any]:
    out: List[Any] = []
    seen: set[str] = set()
    for item in items:
        if isinstance(item, bool):
            key = f"bool:{item}"
        elif isinstance(item, int):
            key = f"int:{item}"
        elif isinstance(item, str):
            if not item:
                continue
            key = f"str:{item}"
        else:
            try:
                key = "json:" + json.dumps(item, sort_keys=True, separators=(",", ":"), default=str)
            except (TypeError, ValueError):
                key = f"repr:{item!r}"
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


def _is_printable_ascii(raw: bytes) -> bool:
    if not raw:
        return False
    return all((32 <= b <= 126) or b in (9, 10, 13) for b in raw)


def _decode_jwt_compact(token: str) -> Optional[Dict[str, Any]]:
    if not _JWT_COMPACT_RX.match(token):
        return None
    parts = token.split(".")
    decoded: Dict[str, Any] = {"token": token}
    for label, seg in (("header", parts[0]), ("claims", parts[1])):
        padded = seg + "=" * ((4 - len(seg) % 4) % 4)
        try:
            raw = base64.urlsafe_b64decode(padded.encode("ascii"))
            obj = json.loads(raw.decode("utf-8"))
            if isinstance(obj, dict):
                decoded[label] = obj
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
            continue
    return decoded


def _parse_scalar_literal(raw_val: str) -> Any:
    s = raw_val.strip().rstrip(",;")
    if not s:
        return ""
    if s.startswith("(- ") and s.endswith(")"):
        inner = s[3:-1].strip()
        if inner.isdigit():
            return -int(inner)
    if s.startswith("(_ bv") and s.endswith(")"):
        parts = s[5:-1].strip().split()
        if parts and parts[0].isdigit():
            return int(parts[0])
    low = s.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    m_hex = _HEX_LITERAL_RX.match(s)
    if m_hex:
        return int(m_hex.group(1), 16)
    m_bin = _BIN_LITERAL_RX.match(s)
    if m_bin:
        return int(m_bin.group(1), 2)
    m_tint = _TYPED_INT_RX.match(s)
    if m_tint:
        return int(m_tint.group(1))
    m_htint = _HEX_TYPED_INT_RX.match(s)
    if m_htint:
        return int(m_htint.group(1), 16)
    m_cseq = _DAFNY_CHAR_SEQ_RX.match(s)
    if m_cseq:
        chars = re.findall(r"'((?:\\.|[^'])*)'", m_cseq.group(1))
        out_chars: List[str] = []
        for ch in chars:
            try:
                out_chars.append(ast.literal_eval(f"'{ch}'"))
            except (SyntaxError, ValueError):
                out_chars.append(ch)
        return "".join(out_chars)
    if (s.startswith('"') and s.endswith('"')) or (s.startswith("'") and s.endswith("'")):
        try:
            val = ast.literal_eval(s)
            if isinstance(val, (str, int, bytes)):
                return val
        except (SyntaxError, ValueError):
            return s[1:-1]
    if (s.startswith("[") and s.endswith("]")) or (s.startswith("{") and s.endswith("}")):
        try:
            return json.loads(s)
        except json.JSONDecodeError:
            try:
                return ast.literal_eval(s)
            except (SyntaxError, ValueError):
                return s
    return s


@dataclass
class TypedCounterexampleSeed:
    """Canonical typed seed container extracted from static/formal counterexamples."""

    source_prover: str = ""
    int_seeds: List[int] = field(default_factory=list)
    byte_seeds: List[str] = field(default_factory=list)
    str_seeds: List[str] = field(default_factory=list)
    role_seeds: List[Dict[str, Any]] = field(default_factory=list)
    url_seeds: List[str] = field(default_factory=list)
    jwt_seeds: List[Dict[str, Any]] = field(default_factory=list)
    http_raw_seeds: List[str] = field(default_factory=list)
    param_map: Dict[str, Any] = field(default_factory=dict)
    witness_hash: str = ""

    def __post_init__(self) -> None:
        self.source_prover = str(self.source_prover or "").strip()
        self.int_seeds = _dedupe_preserve(
            int(v) for v in self.int_seeds if isinstance(v, int) and not isinstance(v, bool)
        )
        self.byte_seeds = _dedupe_preserve(str(v).lower().removeprefix("0x") for v in self.byte_seeds if str(v).strip())
        self.str_seeds = _dedupe_preserve(str(v) for v in self.str_seeds if str(v) != "")
        self.role_seeds = _dedupe_preserve(dict(v) for v in self.role_seeds if isinstance(v, Mapping))
        self.url_seeds = _dedupe_preserve(str(v).strip() for v in self.url_seeds if str(v).strip())
        self.jwt_seeds = _dedupe_preserve(dict(v) for v in self.jwt_seeds if isinstance(v, Mapping))
        self.http_raw_seeds = _dedupe_preserve(str(v) for v in self.http_raw_seeds if str(v).strip())
        if not isinstance(self.param_map, dict):
            self.param_map = dict(self.param_map or {})
        if not self.witness_hash:
            self.witness_hash = self.compute_hash()

    def has_any_seed(self) -> bool:
        return bool(
            self.int_seeds
            or self.byte_seeds
            or self.str_seeds
            or self.role_seeds
            or self.url_seeds
            or self.jwt_seeds
            or self.http_raw_seeds
            or self.param_map
        )

    def compute_hash(self) -> str:
        canonical = {
            "source_prover": self.source_prover,
            "int_seeds": list(self.int_seeds),
            "byte_seeds": list(self.byte_seeds),
            "str_seeds": list(self.str_seeds),
            "role_seeds": list(self.role_seeds),
            "url_seeds": list(self.url_seeds),
            "jwt_seeds": list(self.jwt_seeds),
            "http_raw_seeds": list(self.http_raw_seeds),
            "param_map": dict(self.param_map),
        }
        encoded = json.dumps(canonical, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()

    def to_dict(self) -> Dict[str, Any]:
        h = self.witness_hash or self.compute_hash()
        return {
            "source_prover": self.source_prover,
            "int_seeds": list(self.int_seeds),
            "byte_seeds": list(self.byte_seeds),
            "str_seeds": list(self.str_seeds),
            "role_seeds": list(self.role_seeds),
            "url_seeds": list(self.url_seeds),
            "jwt_seeds": list(self.jwt_seeds),
            "http_raw_seeds": list(self.http_raw_seeds),
            "param_map": dict(self.param_map),
            "witness_hash": h,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "TypedCounterexampleSeed":
        if not isinstance(data, Mapping):
            return cls()
        return cls(
            source_prover=str(data.get("source_prover") or ""),
            int_seeds=list(data.get("int_seeds") or []),
            byte_seeds=list(data.get("byte_seeds") or []),
            str_seeds=list(data.get("str_seeds") or []),
            role_seeds=list(data.get("role_seeds") or []),
            url_seeds=list(data.get("url_seeds") or []),
            jwt_seeds=list(data.get("jwt_seeds") or []),
            http_raw_seeds=list(data.get("http_raw_seeds") or []),
            param_map=dict(data.get("param_map") or {}),
            witness_hash=str(data.get("witness_hash") or ""),
        )


class _SeedAccumulator:
    """Mutable collector that categorizes typed values from provers and raw dicts."""

    def __init__(self, prover: str) -> None:
        self.prover = prover
        self.int_seeds: List[int] = []
        self.byte_seeds: List[str] = []
        self.str_seeds: List[str] = []
        self.role_seeds: List[Dict[str, Any]] = []
        self.url_seeds: List[str] = []
        self.jwt_seeds: List[Dict[str, Any]] = []
        self.http_raw_seeds: List[str] = []
        self.param_map: Dict[str, Any] = {}

    def record_bytes(self, raw: bytes, name: str = "") -> None:
        if not raw:
            return
        self.byte_seeds.append(raw.hex())
        if len(raw) == 4:
            self.int_seeds.append(struct.unpack("<I", raw)[0])
            signed32 = struct.unpack("<i", raw)[0]
            if signed32 < 0:
                self.int_seeds.append(signed32)
        elif len(raw) == 8:
            self.int_seeds.append(struct.unpack("<Q", raw)[0])
            signed64 = struct.unpack("<q", raw)[0]
            if signed64 < 0:
                self.int_seeds.append(signed64)
        if _is_printable_ascii(raw):
            decoded = raw.decode("ascii", errors="ignore")
            self.record_value(name, decoded, record_param=False)
        else:
            ascii_runs = re.findall(rb"[ -~]{3,}", raw)
            for run in ascii_runs:
                self.record_value(name, run.decode("ascii", errors="ignore"), record_param=False)

    def record_value(self, key: str, value: Any, *, record_param: bool = True) -> None:
        k_clean = str(key or "").strip()
        k_low = k_clean.lower()

        if record_param and k_clean:
            self.param_map[k_clean] = value

        if isinstance(value, (bytes, bytearray)):
            self.record_bytes(bytes(value), k_clean)
            return

        if isinstance(value, bool):
            if k_low and any(tok in k_low for tok in _ROLE_KEY_TOKENS):
                self.role_seeds.append({k_clean: value})
            return

        if isinstance(value, int):
            self.int_seeds.append(value)
            if k_low and any(tok in k_low for tok in _ROLE_KEY_TOKENS):
                self.role_seeds.append({k_clean: value})
            elif k_low and any(tok in k_low for tok in _JWT_KEY_TOKENS):
                self.jwt_seeds.append({k_clean: value})
            return

        if isinstance(value, str):
            s = value
            if not s:
                return
            self.str_seeds.append(s)
            if "HTTP/1." in s or _HTTP_FRAME_RX.search(s):
                self.http_raw_seeds.append(s)
            jwt_obj = _decode_jwt_compact(s.strip())
            if jwt_obj is not None:
                self.jwt_seeds.append(jwt_obj)
            if (
                s.strip().startswith(("http://", "https://", "ws://", "wss://", "file://", "//"))
                or (k_low and any(tok in k_low for tok in _URL_KEY_TOKENS))
            ):
                if s.strip():
                    self.url_seeds.append(s.strip())
            if k_low and any(tok in k_low for tok in _ROLE_KEY_TOKENS):
                self.role_seeds.append({k_clean: s})
            elif k_low and any(tok in k_low for tok in _JWT_KEY_TOKENS) and jwt_obj is None:
                self.jwt_seeds.append({k_clean: s})
            return

        if isinstance(value, list):
            if value and all(isinstance(el, int) and not isinstance(el, bool) and 0 <= el <= 255 for el in value):
                self.record_bytes(bytes(value), k_clean)
            else:
                for idx, el in enumerate(value):
                    self.record_value(f"{k_clean}[{idx}]" if k_clean else "", el, record_param=False)
            return

        if isinstance(value, Mapping):
            d_val = dict(value)
            if k_low and any(tok in k_low for tok in _ROLE_KEY_TOKENS):
                self.role_seeds.append(d_val)
            elif k_low and any(tok in k_low for tok in _JWT_KEY_TOKENS):
                self.jwt_seeds.append(d_val)
            elif any(str(sub_k).lower() in ("alg", "kid", "sub", "exp", "claims", "iss", "aud") for sub_k in d_val):
                self.jwt_seeds.append(d_val)
            elif any(str(sub_k).lower() in ("role", "tenant", "tenant_id", "is_admin", "user", "actor") for sub_k in d_val):
                self.role_seeds.append(d_val)
            for sub_k, sub_v in d_val.items():
                self.record_value(str(sub_k), sub_v, record_param=record_param)

    def build(self) -> TypedCounterexampleSeed:
        # Build combined role/jwt seeds when multiple scalar role/jwt fields were collected
        role_bundle: Dict[str, Any] = {}
        jwt_bundle: Dict[str, Any] = {}
        for k, v in self.param_map.items():
            kl = k.lower()
            if any(tok in kl for tok in _ROLE_KEY_TOKENS):
                role_bundle[k] = v
            if any(tok in kl for tok in _JWT_KEY_TOKENS):
                jwt_bundle[k] = v
        if len(role_bundle) > 1:
            self.role_seeds.insert(0, role_bundle)
        if len(jwt_bundle) > 1:
            self.jwt_seeds.insert(0, jwt_bundle)

        seed = TypedCounterexampleSeed(
            source_prover=self.prover,
            int_seeds=self.int_seeds,
            byte_seeds=self.byte_seeds,
            str_seeds=self.str_seeds,
            role_seeds=self.role_seeds,
            url_seeds=self.url_seeds,
            jwt_seeds=self.jwt_seeds,
            http_raw_seeds=self.http_raw_seeds,
            param_map=self.param_map,
        )
        seed.witness_hash = seed.compute_hash()
        return seed


def _parse_kani_cbmc(acc: _SeedAccumulator, text: str) -> None:
    for m in _KANI_VEC_RX.finditer(text):
        body = m.group(1).strip()
        if not body:
            continue
        tokens = [t.strip() for t in body.split(",") if t.strip()]
        parsed_nums: List[int] = []
        all_ints = True
        for tok in tokens:
            val = _parse_scalar_literal(tok)
            if isinstance(val, int) and not isinstance(val, bool):
                parsed_nums.append(val)
            else:
                all_ints = False
                acc.record_value("", val, record_param=False)
        if all_ints and parsed_nums:
            if all(0 <= n <= 255 for n in parsed_nums):
                acc.record_bytes(bytes(parsed_nums))
            else:
                for n in parsed_nums:
                    acc.int_seeds.append(n)

    for m in _CBMC_ASSIGN_RX.finditer(text):
        var_name, val_str, raw_repr = m.group(1), m.group(2), m.group(3)
        parsed = _parse_scalar_literal(val_str)
        acc.record_value(var_name, parsed)
        if raw_repr.startswith("0x"):
            hex_body = raw_repr[2:]
            if len(hex_body) % 2 == 1:
                hex_body = "0" + hex_body
            acc.byte_seeds.append(hex_body.lower())

    for m in _CBMC_TRACE_ASSIGN_RX.finditer(text):
        var_name, rhs = m.group(1), m.group(2).strip()
        rhs_clean = re.sub(r"\s*\([01\s]+\)\s*$", "", rhs).strip()
        acc.record_value(var_name, _parse_scalar_literal(rhs_clean))


def _parse_dafny(acc: _SeedAccumulator, text: str) -> None:
    in_state = False
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if _DAFNY_STATE_RX.match(stripped):
            in_state = True
            continue
        if stripped.lower().startswith("assume "):
            clause_body = stripped[7:].rstrip(";").strip()
            for conj in clause_body.split("&&"):
                part = conj.strip()
                if "==" in part:
                    lhs_s, rhs_s = [x.strip() for x in part.split("==", 1)]
                    if re.match(r"^[A-Za-z_][A-Za-z0-9_.$]*$", rhs_s) and not re.match(r"^(?:true|false)$", rhs_s, re.I):
                        acc.record_value(rhs_s, _parse_scalar_literal(lhs_s))
                    elif re.match(r"^[A-Za-z_][A-Za-z0-9_.$]*$", lhs_s) and not re.match(r"^(?:true|false)$", lhs_s, re.I):
                        acc.record_value(lhs_s, _parse_scalar_literal(rhs_s))
            continue
        m = _DAFNY_ASSIGN_RX.match(line)
        if m:
            var_name = (m.group(1) or m.group(2) or "").strip()
            rhs = m.group(3).strip()
            if var_name.startswith("_") and not in_state:
                continue
            if var_name in ("Error", "Warning", "Dafny", "Boogie"):
                continue
            val = _parse_scalar_literal(rhs)
            acc.record_value(var_name, val)


def _parse_verus(acc: _SeedAccumulator, text: str) -> None:
    # 1. Try JSON or JSON-lines (`verus --output-json`)
    for candidate in [text.strip(), *text.splitlines()]:
        c = candidate.strip()
        if not (c.startswith("{") and c.endswith("}")):
            continue
        try:
            obj = json.loads(c)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            for key in ("counterexample", "model", "variables", "bindings"):
                if key in obj and isinstance(obj[key], Mapping):
                    for vk, vv in obj[key].items():
                        acc.record_value(str(vk), vv)
            rendered = obj.get("rendered") or obj.get("message") or ""
            if isinstance(rendered, str) and rendered:
                _parse_verus_text(acc, rendered)

    # 2. Parse human-readable --expand-errors / assertion notes
    _parse_verus_text(acc, text)


def _parse_verus_text(acc: _SeedAccumulator, text: str) -> None:
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith(("{", "}", "//", "-->", "|")):
            continue
        m = _VERUS_ASSIGN_RX.match(s)
        if not m:
            continue
        var_name, rhs = m.group(1), m.group(2).strip()
        if var_name in ("error", "note", "help", "warning", "fn", "pub", "requires", "ensures"):
            continue
        acc.record_value(var_name, _parse_scalar_literal(rhs))


def _parse_fstar_z3(acc: _SeedAccumulator, text: str) -> None:
    for m in _Z3_DEFINE_FUN_RX.finditer(text):
        name, sort_str, raw_val = m.group(1).strip(), m.group(2).strip(), m.group(3).strip()
        val = _parse_scalar_literal(raw_val)
        if "BitVec" in sort_str:
            if raw_val.startswith("#x"):
                acc.byte_seeds.append(raw_val[2:].lower())
        acc.record_value(name, val)


def _parse_lean_rocq_isabelle(acc: _SeedAccumulator, text: str) -> None:
    for m in _LEAN_WITNESS_RX.finditer(text):
        rhs = m.group(1).strip()
        val = _parse_scalar_literal(rhs)
        acc.record_value("witness", val)
    for m in _LEAN_ASSIGN_RX.finditer(text):
        var_name, rhs = m.group(1).strip(), m.group(2).strip()
        if var_name in ("def", "theorem", "lemma", "structure", "where"):
            continue
        acc.record_value(var_name, _parse_scalar_literal(rhs))


def extract_typed_witness(
    prover: str,
    stdout: str = "",
    stderr: str = "",
    raw_witness: Optional[Dict[str, Any]] = None,
) -> TypedCounterexampleSeed:
    """
    Extracts typed concrete seeds from formal prover stdout/stderr and optional
    structured `raw_witness` dicts into a canonical `TypedCounterexampleSeed`.
    """
    prover_norm = str(prover or "").strip()
    prover_l = prover_norm.lower()
    acc = _SeedAccumulator(prover_norm)

    if isinstance(raw_witness, Mapping):
        for k, v in raw_witness.items():
            acc.record_value(str(k), v)

    combined = "\n".join(part for part in (stdout or "", stderr or "") if part)
    if combined.strip():
        if any(tok in prover_l for tok in ("kani", "cbmc")):
            _parse_kani_cbmc(acc, combined)
        elif "dafny" in prover_l or "boogie" in prover_l:
            _parse_dafny(acc, combined)
        elif "verus" in prover_l:
            _parse_verus(acc, combined)
        elif any(tok in prover_l for tok in ("fstar", "f*", "z3", "hacl")):
            _parse_fstar_z3(acc, combined)
        elif any(tok in prover_l for tok in ("lean", "rocq", "coq", "isabelle", "aeneas")):
            _parse_lean_rocq_isabelle(acc, combined)

        # Cross-cutting fallbacks (e.g. Z3 SMT output inside Dafny/Verus/F*, or Kani vec![...])
        if "(define-fun" in combined:
            _parse_fstar_z3(acc, combined)
        if "vec![" in combined:
            _parse_kani_cbmc(acc, combined)
        if "State 0" in combined or "State 1" in combined:
            _parse_dafny(acc, combined)

    return acc.build()


def merge_typed_seeds(seeds: Sequence[TypedCounterexampleSeed]) -> TypedCounterexampleSeed:
    """Losslessly merges multiple `TypedCounterexampleSeed` records into one canonical seed."""
    provers: List[str] = []
    int_seeds: List[int] = []
    byte_seeds: List[str] = []
    str_seeds: List[str] = []
    role_seeds: List[Dict[str, Any]] = []
    url_seeds: List[str] = []
    jwt_seeds: List[Dict[str, Any]] = []
    http_raw_seeds: List[str] = []
    param_map: Dict[str, Any] = {}

    for s in seeds:
        if not isinstance(s, TypedCounterexampleSeed):
            continue
        if s.source_prover:
            for part in s.source_prover.split("+"):
                p = part.strip()
                if p and p not in provers:
                    provers.append(p)
        int_seeds.extend(s.int_seeds)
        byte_seeds.extend(s.byte_seeds)
        str_seeds.extend(s.str_seeds)
        role_seeds.extend(s.role_seeds)
        url_seeds.extend(s.url_seeds)
        jwt_seeds.extend(s.jwt_seeds)
        http_raw_seeds.extend(s.http_raw_seeds)
        for k, v in s.param_map.items():
            if k not in param_map:
                param_map[k] = v

    merged = TypedCounterexampleSeed(
        source_prover="+".join(provers),
        int_seeds=int_seeds,
        byte_seeds=byte_seeds,
        str_seeds=str_seeds,
        role_seeds=role_seeds,
        url_seeds=url_seeds,
        jwt_seeds=jwt_seeds,
        http_raw_seeds=http_raw_seeds,
        param_map=param_map,
    )
    merged.witness_hash = merged.compute_hash()
    return merged


def _build_rust_test_code(seed: TypedCounterexampleSeed, finding: Optional[Dict[str, Any]]) -> str:
    fn_name = "target_under_test"
    if isinstance(finding, Mapping):
        raw_fn = str(finding.get("function_name") or finding.get("symbol") or "").strip()
        if raw_fn and re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", raw_fn):
            fn_name = raw_fn

    lines: List[str] = [
        f"// Auto-generated concrete playback reproducer (prover={seed.source_prover or 'formal'}, hash={seed.witness_hash[:12]})",
        "#[cfg(test)]",
        "mod rfchunt_formal_playback {",
        "    #[test]",
        f"    fn reproduce_{fn_name}_witness() {{",
    ]
    if seed.byte_seeds:
        for idx, hx in enumerate(seed.byte_seeds[:4]):
            pairs = [hx[i : i + 2] for i in range(0, len(hx), 2)]
            byte_list = ", ".join(f"0x{p}u8" for p in pairs if len(p) == 2)
            lines.append(f"        let concrete_bytes_{idx}: Vec<u8> = vec![{byte_list}];")
            lines.append(f"        assert!(!concrete_bytes_{idx}.is_empty());")
    if seed.int_seeds:
        for idx, iv in enumerate(seed.int_seeds[:6]):
            lines.append(f"        let concrete_int_{idx}: i128 = {iv};")
            lines.append(f"        let _ = concrete_int_{idx};")
    if seed.str_seeds:
        for idx, sv in enumerate(seed.str_seeds[:4]):
            escaped = json.dumps(sv)
            lines.append(f"        let concrete_str_{idx}: &str = {escaped};")
            lines.append(f"        let _ = concrete_str_{idx};")
    if seed.param_map:
        lines.append(f"        // Extracted witness bindings: {json.dumps(seed.param_map, sort_keys=True, default=str)}")
    lines.extend([
        f"        // Invoke `{fn_name}` with the concrete witness vectors above to verify runtime reproduction.",
        "    }",
        "}",
    ])
    return "\n".join(lines) + "\n"


def _parse_http_raw_to_request(raw_http: str, default_url: str = "") -> Dict[str, Any]:
    lines = raw_http.replace("\r\n", "\n").split("\n")
    method = "GET"
    path = "/"
    headers: Dict[str, str] = {}
    body = ""
    if lines:
        parts = lines[0].strip().split()
        if len(parts) >= 2 and parts[0].isalpha():
            method = parts[0].upper()
            path = parts[1]
    body_idx = None
    for idx, ln in enumerate(lines[1:], start=1):
        if ln == "":
            body_idx = idx + 1
            break
        if ":" in ln:
            hk, hv = ln.split(":", 1)
            headers[hk.strip()] = hv.strip()
    if body_idx is not None and body_idx < len(lines):
        body = "\n".join(lines[body_idx:])
    host = headers.get("Host") or headers.get("host") or ""
    if path.startswith(("http://", "https://")):
        url = path
    elif host:
        url = f"https://{host}{path if path.startswith('/') else '/' + path}"
    elif default_url:
        base = default_url.rstrip("/")
        url = f"{base}{path if path.startswith('/') else '/' + path}"
    else:
        url = path
    return {
        "method": method,
        "url": url,
        "headers": headers,
        "body": body,
        "raw_http": raw_http,
    }


def build_runtime_handoff_payloads(
    seed: TypedCounterexampleSeed,
    finding: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Converts a `TypedCounterexampleSeed` into concrete payloads ready for
    `ContainerPOEVerifier`, `BehavioralSandboxReproducer`, `HypothesisVerifier`,
    `FastCheckVerifier`, `cargo test`, and HTTP/HAR replay verifiers.
    """
    finding_d = dict(finding) if isinstance(finding, Mapping) else {}
    target_url = str(finding_d.get("url") or finding_d.get("endpoint") or "").strip()

    # 1. Container / Behavioral Sandbox vectors (prioritized + deduplicated)
    raw_vectors: List[Any] = []
    raw_vectors.extend(seed.http_raw_seeds)
    raw_vectors.extend(seed.url_seeds)
    raw_vectors.extend(seed.jwt_seeds)
    raw_vectors.extend(seed.role_seeds)
    raw_vectors.extend(seed.str_seeds)
    raw_vectors.extend(seed.int_seeds)
    raw_vectors.extend(f"0x{hx}" for hx in seed.byte_seeds)
    if seed.param_map:
        raw_vectors.append(dict(seed.param_map))
    container_vectors = _dedupe_preserve(raw_vectors)

    # 2. Hypothesis `@example(...)` argument strings / tuples
    hypothesis_examples: List[Any] = []
    valid_kw = {
        k: v
        for k, v in seed.param_map.items()
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", k)
    }
    if valid_kw:
        kw_str = ", ".join(f"{k}={v!r}" for k, v in valid_kw.items())
        hypothesis_examples.append(f"@example({kw_str})")
        hypothesis_examples.append(tuple(valid_kw.values()))
    for iv in seed.int_seeds[:8]:
        hypothesis_examples.append(f"@example({iv!r})")
    for sv in seed.str_seeds[:8]:
        hypothesis_examples.append(f"@example({sv!r})")
    for hx in seed.byte_seeds[:4]:
        try:
            b_val = bytes.fromhex(hx)
            hypothesis_examples.append(f"@example({b_val!r})")
        except ValueError:
            continue
    for rs in seed.role_seeds[:4]:
        hypothesis_examples.append(f"@example({rs!r})")
    hypothesis_examples = _dedupe_preserve(hypothesis_examples)

    # 3. Fast-check JSON-serializable examples
    fc_raw: List[Any] = []
    if seed.param_map:
        fc_raw.append(dict(seed.param_map))
    fc_raw.extend(seed.role_seeds)
    fc_raw.extend(seed.jwt_seeds)
    fc_raw.extend(seed.url_seeds)
    fc_raw.extend(seed.str_seeds)
    fc_raw.extend(seed.int_seeds)
    for hx in seed.byte_seeds:
        try:
            fc_raw.append(list(bytes.fromhex(hx)))
        except ValueError:
            continue
    fast_check_examples = _dedupe_preserve(fc_raw)

    # 4. Rust concrete playback test
    rust_test_code = _build_rust_test_code(seed, finding_d)

    # 5. HAR / HTTP replay requests
    har_replay_requests: List[Dict[str, Any]] = []
    for raw_http in seed.http_raw_seeds:
        har_replay_requests.append(_parse_http_raw_to_request(raw_http, default_url=target_url))
    for u in seed.url_seeds:
        har_replay_requests.append({
            "method": str(finding_d.get("http_method") or "GET").upper(),
            "url": u,
            "headers": {},
            "body": "",
        })
    for jwt in seed.jwt_seeds:
        tok = jwt.get("token") if isinstance(jwt, dict) else None
        req_headers = {"Authorization": f"Bearer {tok}"} if tok else {}
        har_replay_requests.append({
            "method": str(finding_d.get("http_method") or "GET").upper(),
            "url": target_url or (seed.url_seeds[0] if seed.url_seeds else "/"),
            "headers": req_headers,
            "jwt_claims": jwt,
            "body": "",
        })
    for role in seed.role_seeds:
        har_replay_requests.append({
            "method": str(finding_d.get("http_method") or "GET").upper(),
            "url": target_url or (seed.url_seeds[0] if seed.url_seeds else "/"),
            "headers": {"X-Role": str(role.get("role") or role.get("actor") or next(iter(role.values()), "guest"))},
            "role_context": dict(role),
            "body": "",
        })
    har_replay_requests = _dedupe_preserve(har_replay_requests)

    return {
        "witness_hash": seed.witness_hash or seed.compute_hash(),
        "source_prover": seed.source_prover,
        "container_vectors": container_vectors,
        "hypothesis_examples": hypothesis_examples,
        "fast_check_examples": fast_check_examples,
        "rust_test_code": rust_test_code,
        "har_replay_requests": har_replay_requests,
    }


__all__ = [
    "TypedCounterexampleSeed",
    "build_runtime_handoff_payloads",
    "extract_typed_witness",
    "merge_typed_seeds",
]
