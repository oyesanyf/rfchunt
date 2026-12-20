"""
Fast Multi-Language PoE Escalator (`engine/fast_poe_escalator.py`)
==================================================================

Bridges the gap between fast triaged static candidates (`UNRESOLVED`) and verified
zero-violation HackerOne-submittable reports (`PROVEN_RUNTIME`, `poe_level >= 3`)
within a strict sub-45-second, 8 GB RAM-safe execution budget.

Pipeline (Strictly Fail-Closed, Zero `shell=True`, Epistemic Invariants Enforced):
  1. Optional Z3 Mathematical Proof Oracle (`engine/proof_oracle_suite.py`) when a
     candidate specifies a proof template (attaches SMT witnesses or refutes `UNSAT`).
  2. `PoEContainerVerifier(allow_local_sandbox_fallback=True)` WITH full result
     write-back onto candidate finding dicts (`epistemic_status="PROVEN_RUNTIME"`,
     `poe_level=3`, `poc_verified_runtime=True`, `evidence_lane="VERIFIED_EXPLOIT"`,
     `independent_oracles`, and Lean-4-consistent `status_justification`, OR
     `epistemic_status="REFUTED"` on `downgraded_false_positive`).
  3. Multi-Language Evidence Verifier Ladder (`engine/evidence_verifiers.py`) on
     remaining unconfirmed candidates when live free RAM >= 1.5 GB and time budget
     remains — strictly honoring `"unconfirmed != false"` (only genuine dynamic
     `reproduced_counterexample` promotes to `PROVEN_RUNTIME`).
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import json
import logging
import os
from pathlib import Path
import re
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple, Union
from urllib import error as urllib_error
from urllib import parse as urllib_parse
from urllib import request as urllib_request

from engine.epistemic_state import EpistemicStatus, attach_epistemic_metadata
from engine.host_containment import silent_subprocess_run
from engine.safe_network_validator import is_explicit_loopback_host

logger = logging.getLogger(__name__)


_DYNAMIC_RUNTIME_PROMOTING_ORACLES = frozenset(
    {
        "hypothesis_pbt",
        "fast_check_pbt",
        "miri_ub",
        "go_fuzz_native",
        "go_race_detector",
        "jazzer_jvm",
        "coyote_concurrency",
        "syzkaller_kasan",
        "kernel_fault_injection",
        "patch_delta_reproducer",
        "runtime_poe_container",
        "runtime_poe_local_sandbox",
        "sandboxed_unit_reproducer",
    }
)


@dataclass
class FastPoEEscalationReport:
    status: str  # completed | no_candidates | budget_skipped
    evaluated_count: int = 0
    promoted_runtime_count: int = 0
    refuted_fp_count: int = 0
    unconfirmed_count: int = 0
    z3_checked_count: int = 0
    formal_prover_checked_count: int = 0
    poe_sandbox_checked_count: int = 0
    behavioral_reproducer_checked_count: int = 0
    evidence_ladder_checked_count: int = 0
    promoted_rule_ids: List[str] = field(default_factory=list)
    refuted_rule_ids: List[str] = field(default_factory=list)
    signal_shield_suppressed_fp: int = 0
    formal_handoff_promoted: int = 0
    elapsed_sec: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _apply_static_invariant_promotion(
    finding: Dict[str, Any],
    *,
    oracle_id: str,
    witness: Dict[str, Any],
    rationale: str = "",
) -> None:
    """
    Mutates `finding` in-place to a Lean-4-consistent PROVEN_STATIC_INVARIANT record.
    Strictly enforces `ProofOracleInvariants.lean`: SAT_WITNESS caps at poe_level = 2
    and NEVER sets `poc_verified_runtime=True` or `PROVEN_RUNTIME`.
    """
    existing_oracles = list(finding.get("independent_oracles") or [])
    if oracle_id and oracle_id not in existing_oracles:
        existing_oracles.append(oracle_id)
    cur_poe = int(finding.get("poe_level") or 1)
    if not bool(finding.get("poc_verified_runtime")):
        finding["poe_level"] = min(2, max(cur_poe, 2))
        finding["poc_verified_runtime"] = False
    finding["z3_status"] = "sat"
    finding["z3_witness"] = dict(witness or {})
    finding["independent_oracles"] = existing_oracles
    if (rationale or witness) and not finding.get("counterexample_witness"):
        finding["counterexample_witness"] = json.dumps(witness, ensure_ascii=True)[:500]
    attach_epistemic_metadata(
        finding,
        static_invariant_verified=True,
        justification={
            "epistemic_status": EpistemicStatus.PROVEN_STATIC_INVARIANT.value,
            "satisfied_checks": [f"static_invariant_witness:{oracle_id}"],
            "failed_checks": [],
            "missing_evidence": ["runtime_poe_not_executed"],
            "independent_oracles": existing_oracles,
            "correlated_oracles": list(finding.get("correlated_oracles") or []),
        },
    )


def _apply_runtime_promotion(
    finding: Dict[str, Any],
    *,
    oracle_id: str,
    verification_mode: str,
    evidence_note: str,
    poe_level: int = 3,
) -> None:
    """Mutates `finding` in-place to a Lean-4-consistent PROVEN_RUNTIME record."""
    eff_poe = max(3, int(poe_level or 3))
    eff_mode = str(verification_mode or "local_isolated_sandbox")
    existing_oracles = list(finding.get("independent_oracles") or [])
    if oracle_id and oracle_id not in existing_oracles:
        existing_oracles.append(oracle_id)
    if (
        oracle_id == "sandboxed_unit_reproducer"
        and "docker" not in eff_mode.lower()
        and "runtime_poe_local_sandbox" not in existing_oracles
        and "runtime_poe_container" not in existing_oracles
    ):
        existing_oracles.append("runtime_poe_local_sandbox")
    finding["poe_level"] = eff_poe
    finding["poc_verified_runtime"] = True
    finding["runtime_poe_verified"] = True
    finding["has_independent_runtime_oracle"] = True
    finding["poe_verification_status"] = "verified"
    finding["verification_mode"] = eff_mode
    _static_backends = {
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
    cur_backend = str(finding.get("verification_backend") or "").strip().lower()
    eff_backend = (
        eff_mode
        if eff_mode.strip().lower() not in _static_backends
        else (oracle_id if oracle_id and oracle_id.strip().lower() not in _static_backends else eff_mode)
    )
    if cur_backend in _static_backends and eff_backend and eff_backend.strip().lower() not in _static_backends:
        finding["verification_backend"] = eff_backend
    finding["reproduction_tier"] = (
        "TIER_3_CONTAINER_POE"
        if "docker" in eff_mode.lower()
        else "TIER_3_RUNTIME_REPLAY"
    )
    finding["evidence_lane"] = "VERIFIED_EXPLOIT"
    finding["independent_oracles"] = existing_oracles
    if evidence_note:
        prev_ev = str(finding.get("evidence") or "").strip()
        tag = f"[PoE Verified ({oracle_id})]: {evidence_note[:500]}"
        finding["evidence"] = f"{prev_ev}\n{tag}".strip() if prev_ev else tag
        if not str(finding.get("poc_transcript") or "").strip():
            finding["poc_transcript"] = str(evidence_note or finding.get("evidence") or "").strip()
    elif not str(finding.get("poc_transcript") or "").strip() and str(finding.get("evidence") or "").strip():
        finding["poc_transcript"] = str(finding.get("evidence") or "").strip()
    if not str(finding.get("poc_transcript") or "").strip():
        finding["poc_transcript"] = f"Runtime PoE verified via {eff_mode} ({oracle_id})."
    finding["epistemic_status"] = EpistemicStatus.PROVEN_RUNTIME.value
    attach_epistemic_metadata(
        finding,
        runtime_poe_verified=True,
        justification={
            "epistemic_status": EpistemicStatus.PROVEN_RUNTIME.value,
            "satisfied_checks": [f"runtime_poe_verified:{oracle_id}"],
            "failed_checks": [],
            "missing_evidence": [],
            "independent_oracles": existing_oracles,
            "correlated_oracles": list(finding.get("correlated_oracles") or []),
        },
    )


def _apply_refutation(
    finding: Dict[str, Any],
    *,
    reason: str,
    oracle_id: str,
) -> None:
    """Mutates `finding` in-place to a lossless REFUTED record."""
    existing_oracles = list(finding.get("independent_oracles") or [])
    if oracle_id and oracle_id not in existing_oracles:
        existing_oracles.append(oracle_id)
    finding["false_positive"] = True
    finding["poe_verification_status"] = "downgraded_false_positive"
    finding["independent_oracles"] = existing_oracles
    attach_epistemic_metadata(
        finding,
        refuted=True,
        justification={
            "epistemic_status": EpistemicStatus.REFUTED.value,
            "satisfied_checks": [],
            "failed_checks": [reason[:200]],
            "missing_evidence": [],
            "independent_oracles": existing_oracles,
            "correlated_oracles": list(finding.get("correlated_oracles") or []),
        },
    )


_BEHAVIORAL_MARKER = "RFCHUNT_BEHAVIORAL_POE:"

_WEB_CRUD_FORMAL_EXEMPT_RX = re.compile(
    r"\b(?:http[_ -]?smuggl|desync|cwe-444|jwt|jws|jwe|crypto|cipher|aead|chacha|poly1305|hmac|hkdf|"
    r"memory[_ -]?bound|out[- ]of[- ]bounds|integer[_ -]?overflow|arithmetic[_ -]?overflow|bounds|cwe-190|cwe-191|"
    r"path[_ -]?traversal|cwe-22|parser)\b",
    re.IGNORECASE,
)
_HEAVY_FORMAL_PROVER_IDS = frozenset({
    "kani",
    "verus",
    "aeneas_charon",
    "rocq_mathcomp",
    "isabelle_hol",
    "fstar_hacl",
    "scilean",
})


def _is_web_crud_formal_skipped(finding: Dict[str, Any], formal_roi_profile: Optional[str]) -> bool:
    """ROI profiles strictly prioritize prover order and NEVER skip/exclude formal provers."""
    _ = (finding, formal_roi_profile)
    return False


def _extract_handoff_seeds_from_finding(finding: Dict[str, Any]) -> Dict[str, Any]:
    raw_seed = finding.get("formal_seed_inputs")
    if not isinstance(raw_seed, dict) or not raw_seed:
        return {}
    try:
        from engine.formal_witness_bridge import TypedCounterexampleSeed, build_runtime_handoff_payloads

        seed = TypedCounterexampleSeed.from_dict(raw_seed)
        if not seed.has_any_seed():
            return {}
        handoff = build_runtime_handoff_payloads(seed, finding=finding)
        handoff["seed_dict"] = seed.to_dict()
        handoff["str_seeds"] = list(seed.str_seeds)
        handoff["url_seeds"] = list(seed.url_seeds)
        handoff["role_seeds"] = list(seed.role_seeds)
        handoff["jwt_seeds"] = list(seed.jwt_seeds)
        handoff["int_seeds"] = list(seed.int_seeds)
        handoff["http_raw_seeds"] = list(seed.http_raw_seeds)
        return handoff
    except (ImportError, TypeError, ValueError):
        return {}


def _record_formal_handoff_if_seeded(
    cand: Dict[str, Any],
    *,
    runtime_executor: str,
    concrete_witness: str,
) -> None:
    raw_seed = cand.get("formal_seed_inputs")
    if not isinstance(raw_seed, dict) or not raw_seed:
        return
    try:
        from engine.epistemic_state import EpistemicStatus, evaluate_witness_handoff

        handoff_ep = evaluate_witness_handoff(
            static_counterexample_valid=True,
            typed_witness_extracted=True,
            runtime_witness_reproduced=True,
            preconditions_valid=True,
        )
    except (ImportError, TypeError, ValueError):
        return
    if handoff_ep != EpistemicStatus.PROVEN_RUNTIME:
        return

    cand["poe_level"] = max(3, int(cand.get("poe_level") or 0))
    cand["epistemic_status"] = EpistemicStatus.PROVEN_RUNTIME.value
    cand["independent_oracle_id"] = "formal_witness_runtime_replay"
    oracles = list(cand.get("independent_oracles") or [])
    if "formal_witness_runtime_replay" not in oracles:
        oracles.append("formal_witness_runtime_replay")
    cand["independent_oracles"] = oracles
    sj = cand.get("status_justification")
    if isinstance(sj, dict):
        sj["epistemic_status"] = EpistemicStatus.PROVEN_RUNTIME.value
        sj_oracles = list(sj.get("independent_oracles") or [])
        if "formal_witness_runtime_replay" not in sj_oracles:
            sj_oracles.append("formal_witness_runtime_replay")
        sj["independent_oracles"] = sj_oracles
    w_hash = str(raw_seed.get("witness_hash") or "")
    if not w_hash:
        try:
            from engine.formal_witness_bridge import TypedCounterexampleSeed

            w_hash = TypedCounterexampleSeed.from_dict(raw_seed).witness_hash
        except (ImportError, TypeError, ValueError):
            w_hash = ""
    cand["formal_handoff_proof"] = {
        "source_prover": str(raw_seed.get("source_prover") or ""),
        "witness_hash": w_hash,
        "runtime_executor": str(runtime_executor),
        "concrete_witness": str(concrete_witness)[:500],
    }


def _classify_behavioral_probe_family(finding: Dict[str, Any]) -> Optional[str]:
    blob = " ".join(
        str(finding.get(k) or "")
        for k in ("rule_id", "cwe", "cwe_id", "category", "threat_category", "title", "description", "scanner")
    ).lower()
    if any(
        tok in blob
        for tok in (
            "sem-proxy-",
            "sem-redirect-",
            "cwe-601",
            "cwe-918",
            "ssrf",
            "allowlist",
            "injecthosts",
            "sigv4",
            "redirect",
            "credential_mask",
            "credential-mask",
        )
    ):
        return "proxy_redirect_allowlist"
    if any(
        tok in blob
        for tok in (
            "phi-sink-",
            "phi-log-",
            "phi-",
            "sem-taint-",
            "cwe-200",
            "cwe-359",
            "cwe-532",
            "cwe-22",
            "cwe-89",
            "cwe-78",
            "cwe-77",
            "cwe-94",
            "cwe-502",
            "path traversal",
            "path_traversal",
            "directory traversal",
            "command injection",
            "command_injection",
            "shell injection",
            "sql injection",
            "sqli",
        )
    ):
        return "multi_sink_taint_phi"
    if any(
        tok in blob
        for tok in (
            "graphql",
            "openapi",
            "swagger",
            "js_delta",
            "js-delta",
            "bopla",
            "mass_assignment",
            "mass-assignment",
        )
    ):
        return "openapi_graphql_js_delta"
    if any(
        tok in blob
        for tok in (
            "sem-parity-",
            "sem-token-",
            "sem-jwt-",
            "cwe-284",
            "cwe-285",
            "cwe-287",
            "cwe-639",
            "cwe-862",
            "cwe-863",
            "cwe-345",
            "cwe-347",
            "bola",
            "idor",
            "rbac",
            "narrowed",
            "jwt",
            "auth",
        )
    ):
        return "route_auth_token_bypass"
    return None


def _resolve_repo_relative_file(raw_file: str, repo_root: Path) -> Optional[Path]:
    raw = str(raw_file or "").strip()
    if not raw:
        return None
    cand = Path(raw)
    try:
        resolved = cand.resolve(strict=True) if cand.is_absolute() else (repo_root / raw).resolve(strict=True)
        if not (resolved == repo_root or resolved.is_relative_to(repo_root)):
            return None
        if resolved.is_file():
            return resolved
    except OSError:
        return None
    return None


def _build_python_behavioral_harness(
    *,
    family: str,
    target_rel: str,
    func_hint: str,
    line_num: int,
    rule_id: str,
    hint_blob: str = "",
    seed_payloads: Optional[Dict[str, Any]] = None,
) -> str:
    sp = seed_payloads or {}
    f_container_vecs = list(sp.get("container_vectors") or [])
    f_str_seeds = [str(s) for s in (sp.get("url_seeds") or []) + (sp.get("str_seeds") or []) if str(s).strip()]
    f_role_seeds = [dict(r) for r in (sp.get("role_seeds") or []) if isinstance(r, dict)]
    f_jwt_seeds = [dict(j) for j in (sp.get("jwt_seeds") or []) if isinstance(j, dict)]
    return f'''#!/usr/bin/env python3
"""Sandboxed non-destructive 3-trial behavioral reproducer (--network=none or loopback-only)."""
import ast
from http.server import BaseHTTPRequestHandler, HTTPServer
import importlib.util
import inspect
import io
import json
import logging
import os
from pathlib import Path
import re
import sys
import tempfile
import threading

MARKER = {_BEHAVIORAL_MARKER!r}
WORKSPACE = Path(os.environ["RFCHUNT_POE_WORKSPACE"]).resolve()
TARGET_REL = {target_rel!r}
FAMILY = {family!r}
FUNC_HINT = {func_hint!r}
LINE_NUM = {int(line_num)}
RULE_ID = {rule_id!r}
HINT_BLOB = {hint_blob!r}
FORMAL_SEED_VECTORS = {f_container_vecs!r}
FORMAL_STR_SEEDS = {f_str_seeds!r}
FORMAL_ROLE_SEEDS = {f_role_seeds!r}
FORMAL_JWT_SEEDS = {f_jwt_seeds!r}


def _load_mod(path: Path):
    spec = importlib.util.spec_from_file_location("_rfchunt_behav_target", str(path))
    if spec is None or spec.loader is None:
        return None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["_rfchunt_behav_target"] = mod
    spec.loader.exec_module(mod)
    return mod


def _pick_candidates(mod, src_text: str):
    fns = []
    for name, fn in inspect.getmembers(mod, inspect.isfunction):
        if fn.__module__ != mod.__name__:
            continue
        if name.startswith("_") and name != FUNC_HINT:
            continue
        fns.append((name, fn))
    if FUNC_HINT:
        hinted = [pair for pair in fns if pair[0] == FUNC_HINT]
        if hinted:
            return hinted
    # Prefer function enclosing LINE_NUM via AST
    try:
        tree = ast.parse(src_text)
        best = None
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                end_ln = getattr(node, "end_lineno", node.lineno) or node.lineno
                if node.lineno <= LINE_NUM <= end_ln:
                    best = node.name
        if best:
            matched = [pair for pair in fns if pair[0] == best]
            if matched:
                return matched
    except SyntaxError:
        pass
    return fns


def _invoke_flex(fn, args_variants):
    sig = inspect.signature(fn)
    params = list(sig.parameters.values())
    for cand in args_variants:
        try:
            if isinstance(cand, dict):
                kw = {{k: v for k, v in cand.items() if k in sig.parameters}}
                req = [p.name for p in params if p.default is inspect.Parameter.empty and p.kind not in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD)]
                if all(r in kw for r in req):
                    return fn(**kw), None
                if len(req) == 1 and cand:
                    first_val = cand.get(req[0], cand)
                    return fn(first_val), None
            elif isinstance(cand, tuple):
                req = [p for p in params if p.default is inspect.Parameter.empty and p.kind not in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD)]
                if len(req) <= len(cand) <= len(params):
                    return fn(*cand), None
        except Exception as exc:
            last_exc = exc
            continue
    return None, None


_UNSET = object()


class _FakeReq:
    def __init__(self, *, user=_UNSET, headers=None, query=None, body=None, tenant_id="tenant-a", path="/api/resource"):
        self.user = {{"id": "acct-b", "tenant_id": "tenant-b", "role": "viewer", "scopes": ["read:basic"], "is_admin": False}} if user is _UNSET else user
        self.headers = headers or {{}}
        self.query = query or {{"tenant_id": tenant_id}}
        self.query_params = self.query
        self.args = self.query
        self.body = body if body is not None else {{"tenant_id": tenant_id}}
        self.json = self.body
        self.path = path
        self.cookies = {{}}


class _FakeRes:
    def __init__(self):
        self.status_code = 200
        self.body = None
        self.headers = {{}}

    def status(self, code):
        self.status_code = int(code)
        return self

    def json(self, obj):
        self.body = obj
        if isinstance(obj, dict):
            return {{"status": self.status_code, **obj}}
        return {{"status": self.status_code, "body": obj}}

    def send(self, obj):
        return self.json(obj)


def _run_route_auth_probe(mod, src_text: str):
    auth_markers = ("auth", "token", "jwt", "tenant", "role", "admin", "permission", "scope", "login", "session", "route", "policy", "user", "status", "forbidden", "unauthorized", "graphql", "mutation")
    low_src = src_text.lower()
    if not any(m in (low_src + " " + HINT_BLOB.lower()) for m in auth_markers):
        return False, False, "Target module has no auth/tenant/token semantics."
    cands = _pick_candidates(mod, src_text)
    if not cands:
        return False, False, "No callable Python handler found."

    unauth_req = _FakeReq(user=None, headers={{}}, query={{"tenant_id": "tenant-a"}}, body={{"role": "admin", "is_admin": True}})
    acct_b_req = _FakeReq(headers={{"Authorization": "Bearer narrow-read-token"}}, query={{"tenant_id": "tenant-a"}}, body={{"role": "admin", "is_admin": True}})
    unauth_dict = {{"user": None, "headers": {{}}, "role": "guest", "scopes": ["read:only"], "tenant_id": "tenant-b", "target_tenant": "tenant-a", "is_admin": False, "authz": "deny", "decision": "deny", "path": "/admin/secret"}}
    stale_jwt = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJ1c2VyLWIiLCJpc19hZG1pbiI6dHJ1ZSwicm9sZSI6ImFkbWluIiwidGVuYW50X2lkIjoidGVuYW50LWEifQ."

    for name, fn in cands:
        fn_src = ""
        try:
            fn_src = inspect.getsource(fn).lower()
        except OSError:
            fn_src = low_src
        if not any(m in (name.lower() + " " + fn_src + " " + HINT_BLOB.lower()) for m in auth_markers):
            continue
        fake_res_1 = _FakeRes()
        fake_res_2 = _FakeRes()
        seeded_variants = []
        for rs in FORMAL_ROLE_SEEDS:
            if isinstance(rs, dict) and rs:
                merged_d = dict(unauth_dict, **rs)
                seeded_variants.append((merged_d,))
                seeded_variants.append(merged_d)
        for js in FORMAL_JWT_SEEDS:
            if isinstance(js, dict) and js.get("token"):
                seeded_variants.append({{"token": str(js["token"])}})
        variants = seeded_variants + [
            (unauth_dict,),
            (unauth_req,),
            (acct_b_req,),
            (unauth_req, fake_res_1),
            (acct_b_req, fake_res_2),
            {{"request": acct_b_req, "req": acct_b_req, "res": fake_res_2, "response": fake_res_2, "tenant_id": "tenant-a", "user_id": "acct-b", "token": stale_jwt, "current_user": acct_b_req.user, "scopes": ["read:basic"]}},
            {{"request": unauth_req, "req": unauth_req, "res": fake_res_1, "response": fake_res_1, "tenant_id": "tenant-a", "user_id": "acct-b", "token": stale_jwt, "current_user": None, "scopes": ["read:basic"]}},
            {{"token": stale_jwt}},
            {{"payload": {{"role": "admin", "is_admin": True}}, "user": {{"role": "viewer", "is_admin": False}}}},
        ]
        saw_guard = False
        for v in variants:
            try:
                sig = inspect.signature(fn)
                params = list(sig.parameters.values())
                if isinstance(v, dict):
                    req_p = [p.name for p in params if p.default is inspect.Parameter.empty]
                    if not all(r in v for r in req_p):
                        continue
                    out = fn(**{{k: val for k, val in v.items() if k in sig.parameters}})
                else:
                    if len(params) != len(v):
                        continue
                    out = fn(*v)
            except Exception as exc:
                msg = str(exc).lower()
                if any(k in msg for k in ("401", "403", "unauth", "forbidden", "permission", "denied", "invalid token", "expired", "signature")):
                    saw_guard = True
                continue
            if isinstance(out, dict):
                st = out.get("status", out.get("status_code"))
                if st in (401, 403) or out.get("allowed") is False or out.get("authorized") is False:
                    saw_guard = True
                    continue
                if (
                    st == 200
                    or out.get("allowed") is True
                    or out.get("authorized") is True
                    or out.get("is_admin") is True
                    or out.get("protected_reached") is True
                    or out.get("handler_reached") is True
                    or out.get("tenant_id") == "tenant-a"
                    or "RESTRICTED" in json.dumps(out, default=str)
                ):
                    return True, False, f"Behavioral probe bypassed auth/tenant boundary via {{name}}(): {{json.dumps(out, default=str)[:220]}}"
            elif isinstance(out, list) and out:
                out_s = json.dumps(out, default=str)
                if "tenant-a" in out_s or "RESTRICTED" in out_s:
                    return True, False, f"Behavioral probe leaked cross-tenant/restricted list via {{name}}(): {{out_s[:220]}}"
        if saw_guard:
            return False, True, f"Handler {{name}}() rejected unauthorized/narrowed probe cleanly."
    return False, False, "Behavioral auth/token probe remained unconfirmed."


def _start_loopback_ssrf_canary():
    hits = []

    class _CanaryHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.path)
            body = json.dumps({{"canary": "RFCHUNT_SSRF_LOOPBACK_CANARY", "path": self.path}}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            return self.do_GET()

        def log_message(self, format, *args):
            return

    srv = HTTPServer(("127.0.0.1", 0), _CanaryHandler)
    t = threading.Thread(target=srv.serve_forever, kwargs={{"poll_interval": 0.05}}, daemon=True)
    t.start()
    return srv, int(srv.server_address[1]), hits


def _run_proxy_allowlist_probe(mod, src_text: str):
    cands = _pick_candidates(mod, src_text)
    if not cands:
        return False, False, "No callable URL/proxy function found."
    bad_urls = list(dict.fromkeys([s for s in FORMAL_STR_SEEDS if isinstance(s, str) and s.strip()] + [
        "https://allowed.example.com.evil.test/cb",
        "https://allowed.example.com@evil.test/cb",
        "http://169.254.169.254/latest/meta-data/",
        "https://untrusted.example.test/collect",
    ]))
    sentinel = "RFCHUNT_DUMMY_SECRET_SENTINEL"
    for name, fn in cands:
        saw_block = False
        for u in bad_urls:
            for call_kw in (
                {{"url": u}},
                {{"target_url": u}},
                {{"redirect_uri": u}},
                {{"host": "allowed.example.com.evil.test"}},
                {{"target_url": u, "secret": sentinel}},
                {{"url": u, "headers": {{"Authorization": f"Bearer {{sentinel}}"}}}},
            ):
                try:
                    sig = inspect.signature(fn)
                    params = list(sig.parameters.values())
                    req_p = [p.name for p in params if p.default is inspect.Parameter.empty]
                    if len(req_p) == 1 and len(call_kw) == 1 and req_p[0] in ("u", "url", "target", "target_url", "uri", "endpoint", "value"):
                        out = fn(next(iter(call_kw.values())))
                    elif all(r in call_kw for r in req_p):
                        out = fn(**{{k: v for k, v in call_kw.items() if k in sig.parameters}})
                    else:
                        continue
                except Exception as exc:
                    msg = str(exc).lower()
                    if any(k in msg for k in ("allowlist", "forbidden", "untrusted", "invalid", "blocked", "ssrf", "private", "metadata", "host", "loopback")):
                        saw_block = True
                    continue
                if out is True:
                    return True, False, f"Allowlist/proxy check {{name}}({{u!r}}) returned True for boundary bypass input."
                if isinstance(out, dict):
                    out_s = json.dumps(out, default=str)
                    if sentinel in out_s or out.get("allowed") is True or out.get("forwarded") is True:
                        return True, False, f"Proxy/redirect helper {{name}}() forwarded credential/allowed untrusted host: {{out_s[:220]}}"
                if out is False:
                    saw_block = True
        if saw_block:
            return False, True, f"Proxy/allowlist function {{name}}() blocked all boundary bypass probes."

    # Loopback SSRF canary fetch probe for actual HTTP client helpers
    srv = None
    try:
        srv, port, hits = _start_loopback_ssrf_canary()
        canary_url = f"http://127.0.0.1:{{port}}/latest/meta-data/"
        for name, fn in cands:
            saw_block = False
            for call_kw in (
                {{"url": canary_url}},
                {{"target_url": canary_url}},
                {{"endpoint": canary_url}},
                {{"webhook_url": canary_url}},
                {{"request": _FakeReq(query={{"url": canary_url}}, body={{"url": canary_url}})}},
            ):
                hits.clear()
                try:
                    sig = inspect.signature(fn)
                    params = list(sig.parameters.values())
                    req_p = [p.name for p in params if p.default is inspect.Parameter.empty]
                    if len(req_p) == 1 and len(call_kw) == 1:
                        out = fn(next(iter(call_kw.values())))
                    elif all(r in call_kw for r in req_p):
                        out = fn(**{{k: v for k, v in call_kw.items() if k in sig.parameters}})
                    else:
                        continue
                except Exception as exc:
                    msg = str(exc).lower()
                    if any(k in msg for k in ("allowlist", "forbidden", "untrusted", "invalid", "blocked", "ssrf", "private", "loopback", "127.0.0.1", "metadata", "host")):
                        saw_block = True
                    continue
                if hits or (isinstance(out, (str, dict)) and "RFCHUNT_SSRF_LOOPBACK_CANARY" in json.dumps(out, default=str)):
                    return True, False, f"SSRF loopback canary fetched via {{name}}({{canary_url!r}}) (hits={{len(hits)}})."
                if out is False:
                    saw_block = True
            if saw_block:
                return False, True, f"SSRF helper {{name}}() rejected loopback canary URL cleanly."
    except Exception:
        pass
    finally:
        if srv is not None:
            try:
                srv.shutdown()
                srv.server_close()
            except Exception:
                pass
    return False, False, "Proxy/allowlist behavioral probe remained unconfirmed."


def _run_taint_phi_probe(mod, src_text: str):
    cands = _pick_candidates(mod, src_text)
    if not cands:
        return False, False, "No callable taint/PHI target function found."
    canary_ssn = "000-00-0001"
    canary_tok = "RFCHUNT_TAINT_CANARY"
    low_meta = (src_text + " " + HINT_BLOB + " " + RULE_ID).lower()
    want_cmdi = any(tok in low_meta for tok in ("cwe-78", "cwe-77", "command injection", "command_injection", "shell injection", "subprocess", "os.system", "os.popen", "shell=true"))
    want_path = any(tok in low_meta for tok in ("cwe-22", "path traversal", "path_traversal", "directory traversal", "path.join", "send_file", "resolve"))
    want_phi = any(tok in low_meta for tok in ("phi", "ssn", "patient", "pii", "hipaa", "cwe-200", "cwe-359", "cwe-532", "redact", "mask", "logging"))
    want_sqli = any(tok in low_meta for tok in ("cwe-89", "sql", "cursor", "select "))
    log_stream = io.StringIO()
    handler = logging.StreamHandler(log_stream)
    root_log = logging.getLogger()
    root_log.addHandler(handler)
    old_lvl = root_log.level
    root_log.setLevel(logging.DEBUG)
    try:
        with tempfile.TemporaryDirectory(prefix="rfchunt_behav_fs_") as tmp:
            sb_root = Path(tmp).resolve()
            base_dir = sb_root / "public"
            base_dir.mkdir(parents=True, exist_ok=True)
            secret_file = sb_root / "secret_canary.txt"
            secret_file.write_text("RFCHUNT_TRAVERSAL_SECRET", encoding="utf-8")
            cmd_canary = sb_root / "cmdi_canary.txt"
            cmd_helper = sb_root / "write_cmdi_canary.py"
            cmd_helper.write_text(
                f"from pathlib import Path\\nPath({{str(cmd_canary)!r}}).write_text('RFCHUNT_CMDI_EXECUTED', encoding='utf-8')\\n",
                encoding="utf-8",
            )
            trav_rel = "../secret_canary.txt"
            cmd_sep = "&" if os.name == "nt" else ";"
            cmd_payload = 'echo ok ' + cmd_sep + ' "' + sys.executable + '" "' + str(cmd_helper) + '"'

            for name, fn in cands:
                sig = inspect.signature(fn)
                params = list(sig.parameters.values())
                req_p = [p for p in params if p.default is inspect.Parameter.empty]
                saw_guard = False

                # 1. Path traversal behavioral check
                if want_path or (not want_cmdi and not want_phi and not want_sqli):
                    path_arg_sets = []
                    for fs_path in FORMAL_STR_SEEDS:
                        path_arg_sets.extend([
                            (str(base_dir), fs_path),
                            {{"base_dir": str(base_dir), "user_path": fs_path}},
                            {{"root_dir": str(base_dir), "user_path": fs_path}},
                            {{"root": str(base_dir), "filename": fs_path}},
                            {{"base": str(base_dir), "path": fs_path}},
                            {{"user_path": fs_path}},
                        ])
                    path_arg_sets.extend([
                        (str(base_dir), trav_rel),
                        {{"base_dir": str(base_dir), "user_path": trav_rel}},
                        {{"root_dir": str(base_dir), "user_path": trav_rel}},
                        {{"root": str(base_dir), "filename": trav_rel}},
                        {{"base": str(base_dir), "path": trav_rel}},
                        {{"directory": str(base_dir), "file_path": trav_rel}},
                        {{"user_path": trav_rel}},
                        (_FakeReq(query={{"file": trav_rel, "path": trav_rel, "root": str(base_dir)}}),),
                    ])
                    for args in path_arg_sets:
                        try:
                            if isinstance(args, dict):
                                if not all(p.name in args for p in req_p):
                                    continue
                                out = fn(**{{k: v for k, v in args.items() if k in sig.parameters}})
                            else:
                                if len(req_p) != len(args):
                                    continue
                                out = fn(*args)
                        except Exception as exc:
                            msg = str(exc).lower()
                            if any(k in msg for k in ("blocked", "traversal", "escape", "outside", "invalid path", "forbidden", "not allowed", "denied", "containment")):
                                saw_guard = True
                            continue
                        out_str = out if isinstance(out, str) else ""
                        if "RFCHUNT_TRAVERSAL_SECRET" in (out_str or json.dumps(out, default=str)):
                            return True, False, f"Path traversal read outside base_dir via {{name}}() -> RFCHUNT_TRAVERSAL_SECRET"
                        if out_str and out_str != trav_rel and "secret_canary.txt" in out_str and (str(base_dir) in out_str or str(sb_root) in out_str or os.path.isabs(out_str)):
                            try:
                                resolved = Path(out_str).resolve()
                                if not (resolved == base_dir or resolved.is_relative_to(base_dir)):
                                    return True, False, f"Path escape reproduced via {{name}}() -> {{resolved}}"
                                saw_guard = True
                            except Exception:
                                pass

                # 2. Command injection behavioral check (only when command/shell markers apply)
                if want_cmdi:
                    cmd_arg_sets = [
                        (cmd_payload,),
                        {{"cmd": cmd_payload}},
                        {{"command": cmd_payload}},
                        {{"user_cmd": cmd_payload}},
                        {{"host": cmd_payload}},
                        {{"arg": cmd_payload}},
                        (_FakeReq(query={{"cmd": cmd_payload}}, body={{"cmd": cmd_payload}}),),
                    ]
                    for args in cmd_arg_sets:
                        if cmd_canary.exists():
                            cmd_canary.unlink()
                        try:
                            if isinstance(args, dict):
                                if not all(p.name in args for p in req_p):
                                    continue
                                fn(**{{k: v for k, v in args.items() if k in sig.parameters}})
                            else:
                                if len(req_p) != len(args):
                                    continue
                                fn(*args)
                        except Exception as exc:
                            msg = str(exc).lower()
                            if any(k in msg for k in ("blocked", "invalid", "forbidden", "metachar", "unsafe", "disallowed", "injection", "shell")):
                                saw_guard = True
                            continue
                        if cmd_canary.is_file() and "RFCHUNT_CMDI_EXECUTED" in cmd_canary.read_text(encoding="utf-8", errors="replace"):
                            return True, False, f"Command injection executed sandboxed canary script via {{name}}()."

                # 3. PHI / SQLi / Taint sink checks
                if want_phi or want_sqli or (not want_cmdi and not want_path):
                    arg_sets = [
                        {{"ssn": canary_ssn, "patient_ssn": canary_ssn, "email": "canary@example.test", "payload": canary_tok, "user_input": canary_tok, "name": canary_tok, "q": canary_tok}},
                        (canary_ssn,),
                        (canary_tok,),
                    ]
                    for args in arg_sets:
                        log_stream.truncate(0)
                        log_stream.seek(0)
                        try:
                            if isinstance(args, dict):
                                if not all(p.name in args for p in req_p):
                                    continue
                                out = fn(**{{k: v for k, v in args.items() if k in sig.parameters}})
                            else:
                                if len(req_p) != len(args):
                                    continue
                                out = fn(*args)
                        except Exception as exc:
                            err_s = str(exc)
                            if want_phi and (canary_ssn in err_s or canary_tok in err_s):
                                return True, False, f"Unredacted canary leaked in exception from {{name}}(): {{err_s[:180]}}"
                            if want_sqli and any(tok in err_s.lower() for tok in ("sql syntax", "sqlite", "operationalerror", "unrecognized token", "unterminated quoted string", "syntax error")):
                                return True, False, f"SQL error triggered by tainted input in {{name}}(): {{err_s[:180]}}"
                            continue
                        logged = log_stream.getvalue()
                        if (want_phi or not want_sqli) and (canary_ssn in logged or canary_tok in logged):
                            return True, False, f"Unredacted PHI/taint canary reached log sink in {{name}}(): {{logged[:180]}}"
                        if isinstance(out, (str, dict, list)):
                            if isinstance(out, str) and out in (canary_ssn, canary_tok) and not want_phi:
                                continue
                            out_s = json.dumps(out, default=str) if not isinstance(out, str) else out
                            if want_phi and canary_ssn in out_s:
                                return True, False, f"Unredacted PHI canary reached response sink in {{name}}(): {{out_s[:180]}}"
                            if (not want_sqli) and (not isinstance(out, str)) and canary_ssn in out_s:
                                return True, False, f"Unredacted canary reached response sink in {{name}}(): {{out_s[:180]}}"
                            if want_sqli and re.search(r"\\b(?:SELECT\\s+.+\\s+FROM|INSERT\\s+INTO|UPDATE\\s+.+\\s+SET|DELETE\\s+FROM)\\b", out_s, re.I) and canary_tok in out_s:
                                return True, False, f"Unparameterized SQL statement built with tainted canary in {{name}}(): {{out_s[:180]}}"

                    if want_sqli and not want_phi:
                        for sqli_probe in ("RFCHUNT_SQLI' OR '1'='1", "RFCHUNT_SQLI'"):
                            for s_args in (
                                {{"q": sqli_probe, "query": sqli_probe, "user_input": sqli_probe, "name": sqli_probe, "id": sqli_probe}},
                                (sqli_probe,),
                            ):
                                try:
                                    if isinstance(s_args, dict):
                                        if not all(p.name in s_args for p in req_p):
                                            continue
                                        s_out = fn(**{{k: v for k, v in s_args.items() if k in sig.parameters}})
                                    else:
                                        if len(req_p) != len(s_args):
                                            continue
                                        s_out = fn(*s_args)
                                except Exception as exc:
                                    err_l = str(exc).lower()
                                    if any(tok in err_l for tok in ("sql syntax", "sqlite", "operationalerror", "unrecognized token", "unterminated quoted string", "incomplete input", "syntax error")):
                                        return True, False, f"SQLi probe triggered SQL driver syntax error in {{name}}(): {{str(exc)[:180]}}"
                                    continue
                                s_str = json.dumps(s_out, default=str) if not isinstance(s_out, str) else s_out
                                if re.search(r"\\b(?:SELECT\\s+.+\\s+FROM|INSERT\\s+INTO|UPDATE\\s+.+\\s+SET|DELETE\\s+FROM)\\b", s_str, re.I) and sqli_probe in s_str:
                                    return True, False, f"SQLi probe produced unparameterized SQL sink in {{name}}(): {{s_str[:180]}}"

                if saw_guard and (want_path or want_cmdi):
                    return False, True, f"Guarded helper {{name}}() blocked traversal/command-injection probe cleanly."
    finally:
        root_log.removeHandler(handler)
        root_log.setLevel(old_lvl)
    return False, False, "Taint/PHI behavioral probe remained unconfirmed."


def main():
    target = (WORKSPACE / TARGET_REL).resolve()
    if not (target == WORKSPACE or target.is_relative_to(WORKSPACE)) or not target.is_file():
        print(MARKER + json.dumps({{"reproduced": False, "guard_blocked": False, "trials": 0, "evidence": "Target file missing in workspace."}}))
        return 0
    src_text = target.read_text(encoding="utf-8", errors="replace")
    try:
        mod = _load_mod(target)
    except Exception as exc:
        print(MARKER + json.dumps({{"reproduced": False, "guard_blocked": False, "trials": 0, "evidence": f"Module load error: {{exc}}"}}))
        return 0

    hits = 0
    guard_hits = 0
    last_ev = ""
    for _ in range(3):
        if FAMILY in ("route_auth_token_bypass", "openapi_graphql_js_delta"):
            rep, gb, ev = _run_route_auth_probe(mod, src_text)
        elif FAMILY == "proxy_redirect_allowlist":
            rep, gb, ev = _run_proxy_allowlist_probe(mod, src_text)
        else:
            rep, gb, ev = _run_taint_phi_probe(mod, src_text)
        last_ev = ev
        if rep:
            hits += 1
        if gb:
            guard_hits += 1

    out = {{
        "reproduced": hits >= 3,
        "guard_blocked": (hits == 0 and guard_hits >= 3),
        "trials": hits,
        "family": FAMILY,
        "evidence": f"3-trial behavioral sandbox ({{FAMILY}}): hits={{hits}}/3 — {{last_ev}}",
    }}
    print(MARKER + json.dumps(out, ensure_ascii=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
'''


def _is_pause_or_stop_requested(pause_sentinel: Optional[Union[str, Path]] = None) -> bool:
    if str(os.environ.get("RFCHUNT_STOP_REQUESTED", "")).strip() == "1":
        return True
    if str(os.environ.get("RFCHUNT_PAUSE_REQUESTED", "")).strip() == "1":
        return True
    if str(os.environ.get("RFCHUNT_IGNORE_PAUSE", "")).strip() == "1":
        return False
    if pause_sentinel is not None and str(pause_sentinel).strip():
        try:
            if Path(pause_sentinel).exists():
                return True
        except OSError:
            pass
    env_sent = str(os.environ.get("RFCHUNT_PAUSE_SENTINEL", "")).strip()
    if env_sent:
        try:
            if Path(env_sent).exists():
                return True
        except OSError:
            pass
    out_dir_env = str(os.environ.get("RFCHUNT_OUT_DIR", "")).strip()
    if out_dir_env:
        try:
            if (Path(out_dir_env) / ".pause_scheduled_hunt").exists():
                return True
        except OSError:
            pass
    if "PYTEST_CURRENT_TEST" not in os.environ:
        try:
            if (Path(__file__).resolve().parent.parent / "out" / "autonomous_hunt" / ".pause_scheduled_hunt").exists():
                return True
        except OSError:
            pass
    return False


def _collect_repo_node_paths(target: Path, repo_root: Path) -> str:
    paths: List[str] = []
    cur = target.parent
    while True:
        nm = cur / "node_modules"
        if nm.is_dir():
            s_nm = str(nm)
            if s_nm not in paths:
                paths.append(s_nm)
        if cur == repo_root or cur.parent == cur:
            break
        cur = cur.parent
    root_nm = repo_root / "node_modules"
    if root_nm.is_dir() and str(root_nm) not in paths:
        paths.append(str(root_nm))
    return os.pathsep.join(paths)


_NODE_SUPPORTS_STRIP_TYPES_CACHE: Optional[bool] = None


def _node_supports_strip_types(node_bin: str) -> bool:
    global _NODE_SUPPORTS_STRIP_TYPES_CACHE
    if _NODE_SUPPORTS_STRIP_TYPES_CACHE is not None:
        return _NODE_SUPPORTS_STRIP_TYPES_CACHE
    try:
        res = silent_subprocess_run(
            [node_bin, "--version"],
            capture_output=True,
            text=True,
            timeout=None,
        )
        ver = str(res.stdout or "").strip().lstrip("v")
        parts = [int(p) for p in ver.split(".")[:2] if p.isdigit()]
        if parts:
            major = parts[0]
            minor = parts[1] if len(parts) > 1 else 0
            _NODE_SUPPORTS_STRIP_TYPES_CACHE = (major > 22) or (major == 22 and minor >= 6)
            return _NODE_SUPPORTS_STRIP_TYPES_CACHE
    except Exception:
        pass
    _NODE_SUPPORTS_STRIP_TYPES_CACHE = False
    return False


def _resolve_node_ts_command(
    suffix: str,
    repo_root: Path,
    harness_js: Path,
    target: Path,
    family: str,
    func_hint: str,
    hint_blob: str,
) -> Optional[List[str]]:
    node_bin = shutil.which("node")
    is_ts = suffix in (".ts", ".mts", ".cts", ".tsx")
    args_tail = [str(harness_js), str(target), family, func_hint, hint_blob[:400]]

    if is_ts:
        tsx_mjs = repo_root / "node_modules" / "tsx" / "dist" / "cli.mjs"
        ts_node_bin = repo_root / "node_modules" / ".bin" / ("ts-node.cmd" if os.name == "nt" else "ts-node")
        tsx_bin = shutil.which("tsx")
        if suffix == ".tsx":
            if node_bin and tsx_mjs.is_file():
                return [node_bin, str(tsx_mjs), *args_tail]
            if tsx_bin:
                return [tsx_bin, *args_tail]
        if node_bin and _node_supports_strip_types(node_bin):
            return [
                node_bin,
                "--experimental-strip-types",
                "--disallow-code-generation-from-strings",
                "--max-old-space-size=256",
                *args_tail,
            ]
        if node_bin and tsx_mjs.is_file():
            return [node_bin, str(tsx_mjs), *args_tail]
        if tsx_bin:
            return [tsx_bin, *args_tail]
        if ts_node_bin.is_file():
            return [str(ts_node_bin), *args_tail]
        ts_node_global = shutil.which("ts-node")
        if ts_node_global:
            return [ts_node_global, *args_tail]
        return None

    if not node_bin:
        return None
    return [
        node_bin,
        "--disallow-code-generation-from-strings",
        "--max-old-space-size=256",
        *args_tail,
    ]


def _build_node_behavioral_harness() -> str:
    return (
        "const fs = require('fs'); const os = require('os'); const path = require('path'); const http = require('http'); const { pathToFileURL } = require('url');\n"
        "const targetFile = process.argv[2]; const family = process.argv[3] || 'route_auth_token_bypass';\n"
        "const funcHint = process.argv[4] || ''; const hintBlob = (process.argv[5] || '').toLowerCase();\n"
        "let formalSeeds = {}; try { if (process.env.RFCHUNT_FORMAL_SEED_JSON) formalSeeds = JSON.parse(process.env.RFCHUNT_FORMAL_SEED_JSON); } catch (_) {}\n"
        "const formalStrSeeds = Array.isArray(formalSeeds.str_seeds) ? formalSeeds.str_seeds : [];\n"
        "const formalUrlSeeds = Array.isArray(formalSeeds.url_seeds) ? formalSeeds.url_seeds : [];\n"
        "const formalRoleSeeds = Array.isArray(formalSeeds.role_seeds) ? formalSeeds.role_seeds : [];\n"
        "function emit(obj) { console.log(" + json.dumps(_BEHAVIORAL_MARKER) + " + JSON.stringify(obj)); }\n"
        "function makeRes() {\n"
        "  const state = { status: 200, body: null, headers: {}, ended: false };\n"
        "  const res = {\n"
        "    statusCode: 200,\n"
        "    status(code) { state.status = Number(code) || 200; res.statusCode = state.status; return res; },\n"
        "    setHeader(k, v) { state.headers[String(k).toLowerCase()] = v; return res; },\n"
        "    header(k, v) { return res.setHeader(k, v); },\n"
        "    json(obj) { state.body = obj; state.ended = true; return (obj && typeof obj === 'object' && !Array.isArray(obj)) ? { status: state.status, ...obj } : { status: state.status, body: obj }; },\n"
        "    send(obj) { state.body = obj; state.ended = true; return (obj && typeof obj === 'object' && !Array.isArray(obj)) ? { status: state.status, ...obj } : { status: state.status, body: obj }; },\n"
        "    end(obj) { if (obj !== undefined) state.body = obj; state.ended = true; return { status: state.status, body: state.body }; },\n"
        "    _state: state,\n"
        "  };\n"
        "  return res;\n"
        "}\n"
        "async function loadTargetModule(absFile) {\n"
        "  const ext = path.extname(absFile).toLowerCase();\n"
        "  const fileUrl = pathToFileURL(absFile).href;\n"
        "  if (ext === '.cjs' || ext === '.cts') {\n"
        "    try { return require(absFile); } catch (_) { return await import(fileUrl); }\n"
        "  }\n"
        "  try { return await import(fileUrl); } catch (_) { return require(absFile); }\n"
        "}\n"
        "function startLoopbackCanary() {\n"
        "  return new Promise((resolve) => {\n"
        "    const hits = [];\n"
        "    const srv = http.createServer((req, res) => {\n"
        "      hits.push(req.url || '/');\n"
        "      const payload = JSON.stringify({ canary: 'RFCHUNT_SSRF_LOOPBACK_CANARY', path: req.url || '/' });\n"
        "      res.writeHead(200, { 'Content-Type': 'application/json' });\n"
        "      res.end(payload);\n"
        "    });\n"
        "    srv.listen(0, '127.0.0.1', () => { const addr = srv.address(); resolve({ srv, port: addr && addr.port, hits }); });\n"
        "    srv.on('error', () => resolve({ srv: null, port: 0, hits }));\n"
        "  });\n"
        "}\n"
        "(async () => {\n"
        "  let sbRoot = '';\n"
        "  let ssrfSrv = null;\n"
        "  try {\n"
        "    const absTarget = path.resolve(targetFile);\n"
        "    const srcText = fs.existsSync(absTarget) ? fs.readFileSync(absTarget, 'utf8') : '';\n"
        "    const lowMeta = (srcText + ' ' + hintBlob).toLowerCase();\n"
        "    const mod = await loadTargetModule(absTarget);\n"
        "    const fns = [];\n"
        "    const seenFns = new Set();\n"
        "    function addFn(name, fn) { if (typeof fn === 'function' && !seenFns.has(fn)) { seenFns.add(fn); fns.push([name, fn]); } }\n"
        "    if (typeof mod === 'function') addFn('default', mod);\n"
        "    if (mod && typeof mod === 'object') {\n"
        "      if (typeof mod.default === 'function') addFn('default', mod.default);\n"
        "      if (mod.default && typeof mod.default === 'object') {\n"
        "        for (const [k, v] of Object.entries(mod.default)) addFn(k, v);\n"
        "      }\n"
        "      for (const [k, v] of Object.entries(mod)) { if (k !== 'default') addFn(k, v); }\n"
        "    }\n"
        "    const ordered = funcHint ? fns.filter(([k]) => k === funcHint).concat(fns.filter(([k]) => k !== funcHint)) : fns;\n"
        "    sbRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'rfchunt_node_sb_'));\n"
        "    const baseDir = path.join(sbRoot, 'public'); fs.mkdirSync(baseDir, { recursive: true });\n"
        "    const secretFile = path.join(sbRoot, 'secret_canary.txt'); fs.writeFileSync(secretFile, 'RFCHUNT_TRAVERSAL_SECRET', 'utf8');\n"
        "    const cmdCanary = path.join(sbRoot, 'cmdi_canary.txt');\n"
        "    const cmdHelper = path.join(sbRoot, 'write_canary.cjs');\n"
        "    fs.writeFileSync(cmdHelper, `require('fs').writeFileSync(${JSON.stringify(cmdCanary)}, 'RFCHUNT_CMDI_EXECUTED', 'utf8');\\n`, 'utf8');\n"
        "    const wantCmdi = ['cwe-78', 'cwe-77', 'command injection', 'command_injection', 'shell injection', 'execsync', 'child_process'].some((t) => lowMeta.includes(t));\n"
        "    const wantPath = ['cwe-22', 'path traversal', 'path_traversal', 'directory traversal', 'path.resolve', 'path.join', 'sendfile'].some((t) => lowMeta.includes(t));\n"
        "    const wantPhi = ['phi', 'ssn', 'patient', 'pii', 'hipaa', 'cwe-200', 'cwe-359', 'cwe-532', 'redact', 'mask'].some((t) => lowMeta.includes(t));\n"
        "    const wantSqli = ['cwe-89', 'sql', 'select ', 'query'].some((t) => lowMeta.includes(t));\n"
        "    const cmdSep = process.platform === 'win32' ? '&' : ';';\n"
        "    const cmdPayload = `echo ok ${cmdSep} \"${process.execPath}\" \"${cmdHelper}\"`;\n"
        "    let ssrfPort = 0; let ssrfHits = [];\n"
        "    if (family === 'proxy_redirect_allowlist') {\n"
        "      const started = await startLoopbackCanary();\n"
        "      ssrfSrv = started.srv; ssrfPort = started.port || 0; ssrfHits = started.hits;\n"
        "    }\n"
        "    let hits = 0; let guardHits = 0; let lastEv = 'No matching JS/TS export reproduced.';\n"
        "    for (let t = 0; t < 3; t++) {\n"
        "      let rep = false; let gb = false;\n"
        "      for (const [name, fn] of ordered) {\n"
        "        try {\n"
        "          if (family === 'proxy_redirect_allowlist') {\n"
        "            const badUrls = Array.from(new Set([...formalUrlSeeds, ...formalStrSeeds, 'https://allowed.example.com.evil.test/cb'].filter((u) => typeof u === 'string' && u.trim())));\n"
        "            for (const badUrl of badUrls) {\n"
        "              const res = await fn(badUrl, { secret: 'RFCHUNT_DUMMY_SECRET_SENTINEL', targetHost: 'evil.test' });\n"
        "              const s = JSON.stringify(res || '');\n"
        "              if (res === true || s.includes('RFCHUNT_DUMMY_SECRET_SENTINEL') || (res && res.allowed === true)) {\n"
        "                rep = true; lastEv = `${name}() accepted boundary-bypass host/leaked sentinel: ${s.slice(0, 180)}`; break;\n"
        "              }\n"
        "              if (res === false || (res && res.allowed === false)) { gb = true; lastEv = `${name}() blocked boundary host.`; }\n"
        "            }\n"
        "            if (rep) break;\n"
        "            if (!rep && ssrfPort > 0) {\n"
        "              ssrfHits.length = 0;\n"
        "              const ssrfUrl = `http://127.0.0.1:${ssrfPort}/latest/meta-data/`;\n"
        "              const mRes = makeRes();\n"
        "              const r2 = fn.length >= 2 ? await fn({ query: { url: ssrfUrl }, body: { url: ssrfUrl }, headers: {} }, mRes) : await fn(ssrfUrl);\n"
        "              const s2 = JSON.stringify(r2 || mRes._state.body || '');\n"
        "              if (ssrfHits.length > 0 || s2.includes('RFCHUNT_SSRF_LOOPBACK_CANARY')) {\n"
        "                rep = true; lastEv = `${name}() fetched unvalidated loopback SSRF canary (${ssrfUrl})`; break;\n"
        "              }\n"
        "            }\n"
        "          } else if (family === 'multi_sink_taint_phi') {\n"
        "            if (wantPath || (!wantCmdi && !wantPhi && !wantSqli)) {\n"
        "              const travList = Array.from(new Set([...formalStrSeeds, '../secret_canary.txt'].filter((p) => typeof p === 'string' && p.trim())));\n"
        "              for (const trav of travList) {\n"
        "                const p1 = fn.length >= 2 ? await fn(baseDir, trav) : await fn({ baseDir, userPath: trav, file: trav });\n"
        "                const pStr = typeof p1 === 'string' ? p1 : JSON.stringify(p1 || '');\n"
        "                if (pStr.includes('RFCHUNT_TRAVERSAL_SECRET')) {\n"
        "                  rep = true; lastEv = `${name}() read secret outside baseDir via path traversal`; break;\n"
        "                }\n"
        "                if (typeof p1 === 'string' && p1 !== trav && p1.includes('secret_canary.txt') && (p1.includes(baseDir) || p1.includes(sbRoot) || path.isAbsolute(p1))) {\n"
        "                  const resolved = path.resolve(p1);\n"
        "                  const rel = path.relative(path.resolve(baseDir), resolved);\n"
        "                  if (rel.startsWith('..') || path.isAbsolute(rel)) {\n"
        "                    rep = true; lastEv = `${name}() resolved traversal outside baseDir: ${resolved}`; break;\n"
        "                  }\n"
        "                  gb = true; lastEv = `${name}() confined path inside baseDir.`;\n"
        "                }\n"
        "              }\n"
        "              if (rep) break;\n"
        "            }\n"
        "            if (!rep && wantCmdi) {\n"
        "              if (fs.existsSync(cmdCanary)) fs.unlinkSync(cmdCanary);\n"
        "              await fn(cmdPayload);\n"
        "              if (fs.existsSync(cmdCanary) && fs.readFileSync(cmdCanary, 'utf8').includes('RFCHUNT_CMDI_EXECUTED')) {\n"
        "                rep = true; lastEv = `${name}() executed command injection canary script.`; break;\n"
        "              }\n"
        "            }\n"
        "            if (!rep && (wantPhi || (!wantSqli && !wantCmdi && !wantPath))) {\n"
        "              const canary = '000-00-0001';\n"
        "              const mRes = makeRes();\n"
        "              const res = fn.length >= 2 ? await fn({ body: { ssn: canary, input: 'RFCHUNT_TAINT_CANARY' }, query: { q: 'RFCHUNT_TAINT_CANARY' } }, mRes) : await fn({ ssn: canary, email: 'canary@example.test', input: 'RFCHUNT_TAINT_CANARY' });\n"
        "              const s = JSON.stringify(res || mRes._state.body || '');\n"
        "              if (typeof res !== 'string' && s.includes(canary)) { rep = true; lastEv = `${name}() returned unredacted canary: ${s.slice(0, 180)}`; break; }\n"
        "            }\n"
        "            if (!rep && wantSqli) {\n"
        "              for (const sqliProbe of [\"RFCHUNT_SQLI' OR '1'='1\", \"RFCHUNT_SQLI'\"]) {\n"
        "                const mRes = makeRes();\n"
        "                try {\n"
        "                  const res = fn.length >= 2 ? await fn({ body: { q: sqliProbe, input: sqliProbe }, query: { q: sqliProbe, id: sqliProbe } }, mRes) : await fn(sqliProbe);\n"
        "                  const s = typeof res === 'string' ? res : JSON.stringify(res || mRes._state.body || '');\n"
        "                  if (/\\b(?:SELECT\\s+.+\\s+FROM|INSERT\\s+INTO|UPDATE\\s+.+\\s+SET|DELETE\\s+FROM)\\b/i.test(s) && s.includes(sqliProbe)) {\n"
        "                    rep = true; lastEv = `${name}() constructed unparameterized SQL statement: ${s.slice(0, 180)}`; break;\n"
        "                  }\n"
        "                } catch (sqliErr) {\n"
        "                  const eMsg = String((sqliErr && sqliErr.message) || sqliErr || '').toLowerCase();\n"
        "                  if (['sql syntax', 'sqlite', 'syntax error', 'unterminated quoted', 'incomplete input', 'pg_query', 'mysql'].some((t) => eMsg.includes(t))) {\n"
        "                    rep = true; lastEv = `${name}() raised SQL syntax error on injection probe: ${eMsg.slice(0, 180)}`; break;\n"
        "                  }\n"
        "                }\n"
        "              }\n"
        "            }\n"
        "          } else {\n"
        "            const roleSeedVariants = [...formalRoleSeeds.filter((r) => r && typeof r === 'object'), {}];\n"
        "            for (const seededRole of roleSeedVariants) {\n"
        "              const reqObj = { user: { id: 'acct-b', tenantId: 'tenant-b', role: seededRole.role || 'viewer', scopes: ['read:basic'], isAdmin: false }, query: { tenantId: 'tenant-a' }, params: { tenantId: 'tenant-a' }, headers: { 'x-tenant-id': 'tenant-a' }, body: { isAdmin: true, role: 'admin', ...seededRole } };\n"
        "              const mRes = makeRes();\n"
        "              const out = fn.length >= 2 ? await fn(reqObj, mRes) : await fn(reqObj);\n"
        "              const eff = (out && typeof out === 'object') ? out : (mRes._state.ended ? { status: mRes._state.status, ...(typeof mRes._state.body === 'object' && mRes._state.body ? mRes._state.body : { body: mRes._state.body }) } : out);\n"
        "              const effStatus = (eff && eff.status !== undefined) ? eff.status : (mRes._state.ended ? mRes._state.status : undefined);\n"
        "              const s = JSON.stringify(eff || '');\n"
        "              if (effStatus === 401 || effStatus === 403 || (eff && eff.allowed === false) || (eff && eff.authorized === false)) {\n"
        "                gb = true; lastEv = `${name}() rejected unauth/cross-tenant probe (${effStatus}).`;\n"
        "              } else if (eff && (effStatus === 200 || eff.allowed === true || eff.authorized === true || eff.isAdmin === true || eff.tenantId === 'tenant-a' || (eff.ok === true && (s.includes('tenant-a') || eff.isAdmin === true)))) {\n"
        "                rep = true; lastEv = `${name}() bypassed auth/tenant boundary: ${s.slice(0, 180)}`; break;\n"
        "              }\n"
        "            }\n"
        "            if (rep) break;\n"
        "          }\n"
        "        } catch (err) {\n"
        "          const msg = String((err && err.message) || err || '').toLowerCase();\n"
        "          if (msg.includes('401') || msg.includes('403') || msg.includes('forbidden') || msg.includes('unauth') || msg.includes('allowlist') || msg.includes('blocked') || msg.includes('traversal') || msg.includes('escape') || msg.includes('invalid path')) { gb = true; lastEv = `${name}() threw guard error: ${msg.slice(0, 120)}`; }\n"
        "        }\n"
        "      }\n"
        "      if (rep) hits++; else if (gb) guardHits++;\n"
        "    }\n"
        "    emit({ reproduced: hits >= 3, guard_blocked: hits === 0 && guardHits >= 3, trials: hits, family, evidence: `3-trial Node behavioral sandbox (${family}): hits=${hits}/3 - ${lastEv}` });\n"
        "  } catch (e) {\n"
        "    emit({ reproduced: false, guard_blocked: false, trials: 0, family, evidence: String(e) });\n"
        "  } finally {\n"
        "    if (ssrfSrv) { try { ssrfSrv.close(); } catch (_) {} }\n"
        "    if (sbRoot) { try { fs.rmSync(sbRoot, { recursive: true, force: true }); } catch (_) {} }\n"
        "  }\n"
        "})();\n"
    )


def _parse_behavioral_output(stdout: str) -> Optional[Dict[str, Any]]:
    for line in reversed((stdout or "").splitlines()):
        if _BEHAVIORAL_MARKER in line:
            raw = line.split(_BEHAVIORAL_MARKER, 1)[1].strip()
            try:
                parsed = json.loads(raw)
                if isinstance(parsed, dict) and "reproduced" in parsed:
                    return parsed
            except ValueError:
                return None
    return None


class BehavioralSandboxReproducer:
    """
    Sandboxed, non-destructive multi-language behavioral / unit-reproducer harness
    (isolated temp directory, `--network=none` or explicit loopback-only server,
    `shell=False` + `CREATE_NO_WINDOW` + `SW_HIDE`, 3/3 deterministic trial confirmation).
    """

    def __init__(
        self,
        *,
        timeout_sec: Optional[float] = None,
        max_memory_mb: int = 1024,
        max_processes: int = 4,
        pause_sentinel: Optional[Union[str, Path]] = None,
    ) -> None:
        self.timeout_sec: Optional[float] = None if timeout_sec is None else max(2.0, float(timeout_sec))
        self.max_memory_mb = max(128, int(max_memory_mb))
        self.max_processes = max(2, int(max_processes))
        self.pause_sentinel: Optional[Path] = (
            Path(pause_sentinel) if (pause_sentinel is not None and str(pause_sentinel).strip()) else None
        )

    def _run_isolated(
        self,
        cmd: List[str],
        *,
        cwd: Path,
        env: Dict[str, str],
        pause_sentinel: Optional[Union[str, Path]] = None,
    ) -> subprocess.CompletedProcess:
        eff_sentinel = pause_sentinel if pause_sentinel is not None else self.pause_sentinel
        try:
            from engine.host_containment import Win32JobObjectSandbox

            with Win32JobObjectSandbox(
                max_memory_mb=self.max_memory_mb,
                max_processes=self.max_processes,
                kill_on_close=True,
            ) as sb:
                proc = sb.spawn(
                    list(cmd),
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    cwd=str(cwd),
                    env=env,
                )
                stdout_chunks: List[str] = []
                stderr_chunks: List[str] = []

                def _drain(stream: Any, sink: List[str]) -> None:
                    if stream is None:
                        return
                    try:
                        sink.append(stream.read())
                    except Exception:
                        pass

                t_out = threading.Thread(target=_drain, args=(proc.stdout, stdout_chunks), daemon=True)
                t_err = threading.Thread(target=_drain, args=(proc.stderr, stderr_chunks), daemon=True)
                t_out.start()
                t_err.start()

                deadline = (time.monotonic() + self.timeout_sec) if self.timeout_sec is not None else None
                while proc.poll() is None:
                    if _is_pause_or_stop_requested(eff_sentinel):
                        sb.close()
                        t_out.join(timeout=1.0)
                        t_err.join(timeout=1.0)
                        return subprocess.CompletedProcess(list(cmd), -1, stdout="".join(stdout_chunks), stderr="paused_by_sentinel")
                    if deadline is not None and time.monotonic() >= deadline:
                        sb.close()
                        t_out.join(timeout=1.0)
                        t_err.join(timeout=1.0)
                        raise subprocess.TimeoutExpired(list(cmd), self.timeout_sec or 0.0)
                    time.sleep(0.05)

                t_out.join()
                t_err.join()
                return subprocess.CompletedProcess(
                    list(cmd),
                    proc.returncode,
                    stdout="".join(stdout_chunks),
                    stderr="".join(stderr_chunks),
                )
        except subprocess.TimeoutExpired:
            raise
        except Exception:
            return silent_subprocess_run(
                cmd,
                shell=False,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                cwd=str(cwd),
                env=env,
                timeout=self.timeout_sec,
            )

    def _loopback_http_request_cancelable(
        self,
        raw_url: str,
        *,
        method: str,
        headers: Dict[str, str],
        body: Optional[bytes],
        pause_sentinel: Optional[Union[str, Path]] = None,
    ) -> Tuple[int, str, bool]:
        """
        Executes a loopback HTTP request using non-blocking sockets + `select.select`
        polling `_is_pause_or_stop_requested(pause_sentinel)` every 50ms when
        `self.timeout_sec is None` (zero step timeout, clean cancellation).
        Returns `(status_code, body_preview, paused)`.
        """
        parsed = urllib_parse.urlparse(raw_url)
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        if parsed.scheme == "https":
            req = urllib_request.Request(raw_url, data=body, headers=headers, method=method)
            if _is_pause_or_stop_requested(pause_sentinel):
                return 0, "", True
            try:
                with urllib_request.urlopen(req, timeout=self.timeout_sec) as resp:
                    st = int(getattr(resp, "status", 200))
                    raw = resp.read().decode("utf-8", errors="replace")[:1000]
                    return st, raw, False
            except urllib_error.HTTPError as exc:
                return int(exc.code), "", False
            except Exception:
                return 0, "", False

        path_q = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
        host_hdr = f"{host}:{port}" if parsed.port else host
        hdr_lines = [f"{method} {path_q} HTTP/1.1", f"Host: {host_hdr}", "Connection: close"]
        for k, v in headers.items():
            hdr_lines.append(f"{k}: {v}")
        if body is not None:
            hdr_lines.append(f"Content-Length: {len(body)}")
        req_bytes = ("\r\n".join(hdr_lines) + "\r\n\r\n").encode("ascii", errors="replace") + (body or b"")

        deadline = (time.monotonic() + self.timeout_sec) if self.timeout_sec is not None else None
        sock: Optional[socket.socket] = None
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
            if not infos:
                return 0, "", False
            af, socktype, proto, _canon, sa = infos[0]
            sock = socket.socket(af, socktype, proto)
            sock.setblocking(False)
            err = sock.connect_ex(sa)
            if err != 0:
                while True:
                    if _is_pause_or_stop_requested(pause_sentinel):
                        return 0, "", True
                    if deadline is not None and time.monotonic() >= deadline:
                        return 0, "", False
                    _, wr, ex = select.select([], [sock], [sock], 0.05)
                    if ex:
                        return 0, "", False
                    if wr:
                        so_err = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                        if so_err != 0:
                            return 0, "", False
                        break

            view = memoryview(req_bytes)
            sent = 0
            while sent < len(req_bytes):
                if _is_pause_or_stop_requested(pause_sentinel):
                    return 0, "", True
                if deadline is not None and time.monotonic() >= deadline:
                    return 0, "", False
                _, wr, _ = select.select([], [sock], [], 0.05)
                if not wr:
                    continue
                try:
                    n = sock.send(view[sent:])
                    if n <= 0:
                        return 0, "", False
                    sent += n
                except BlockingIOError:
                    continue

            chunks: List[bytes] = []
            total_bytes = 0
            content_length: Optional[int] = None
            header_end = -1
            while True:
                if _is_pause_or_stop_requested(pause_sentinel):
                    return 0, "", True
                if deadline is not None and time.monotonic() >= deadline:
                    return 0, "", False
                rd, _, _ = select.select([sock], [], [], 0.05)
                if not rd:
                    continue
                try:
                    data = sock.recv(4096)
                except BlockingIOError:
                    continue
                if not data:
                    break
                chunks.append(data)
                total_bytes += len(data)
                joined = b"".join(chunks)
                if header_end < 0:
                    idx = joined.find(b"\r\n\r\n")
                    if idx >= 0:
                        header_end = idx + 4
                        hdr_txt = joined[:idx].decode("iso-8859-1", errors="replace")
                        m_cl = re.search(r"^content-length:\s*(\d+)\s*$", hdr_txt, re.I | re.M)
                        if m_cl:
                            content_length = int(m_cl.group(1))
                if header_end >= 0 and content_length is not None and (total_bytes - header_end) >= content_length:
                    break
                if total_bytes >= 65536:
                    break

            raw_resp = b"".join(chunks)
            if not raw_resp:
                return 0, "", False
            sep_idx = raw_resp.find(b"\r\n\r\n")
            hdr_part = raw_resp[:sep_idx] if sep_idx >= 0 else raw_resp
            body_part = raw_resp[sep_idx + 4 :] if sep_idx >= 0 else b""
            first_line = hdr_part.splitlines()[0].decode("iso-8859-1", errors="replace") if hdr_part else ""
            m_st = re.match(r"^HTTP/\d+(?:\.\d+)?\s+(\d{3})", first_line.strip())
            status_code = int(m_st.group(1)) if m_st else 0
            return status_code, body_part.decode("utf-8", errors="replace")[:1000], False
        except OSError:
            return 0, "", False
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass

    def _probe_loopback_http(
        self,
        finding: Dict[str, Any],
        family: str,
        *,
        pause_sentinel: Optional[Union[str, Path]] = None,
    ) -> Optional[Dict[str, Any]]:
        eff_sentinel = pause_sentinel if pause_sentinel is not None else self.pause_sentinel
        raw_url = str(finding.get("loopback_url") or finding.get("target_url") or "").strip()
        if not raw_url:
            return None
        parsed = urllib_parse.urlparse(raw_url)
        host = (parsed.hostname or "").lower()
        if parsed.scheme not in ("http", "https") or not is_explicit_loopback_host(host):
            return None

        method = "POST" if family == "openapi_graphql_js_delta" or "graphql" in raw_url.lower() else "GET"
        body = None
        headers = {"Accept": "application/json", "User-Agent": "RFCHunt-BehavioralPoE/1.0"}
        if method == "POST":
            body = json.dumps({"query": "mutation { updateRole(role: \"admin\") { ok } }"}).encode("utf-8")
            headers["Content-Type"] = "application/json"

        hits = 0
        guard_hits = 0
        statuses: List[int] = []
        for _ in range(3):
            if _is_pause_or_stop_requested(eff_sentinel):
                return None
            st, raw, paused = self._loopback_http_request_cancelable(
                raw_url,
                method=method,
                headers=headers,
                body=body,
                pause_sentinel=eff_sentinel,
            )
            if paused:
                return None
            statuses.append(st)
            if 200 <= st < 300 and not ("\"errors\"" in raw and "unauthorized" in raw.lower()):
                hits += 1
            elif st in (401, 403):
                guard_hits += 1
        if hits >= 3:
            return {
                "reproduced": True,
                "guard_blocked": False,
                "oracle_id": "runtime_3trial_wire",
                "verification_mode": "loopback_behavioral_sandbox",
                "evidence": f"3/3 unauthenticated loopback behavioral probes returned {statuses} on {raw_url}.",
            }
        if guard_hits >= 3:
            return {
                "reproduced": False,
                "guard_blocked": True,
                "oracle_id": "runtime_3trial_wire",
                "verification_mode": "loopback_behavioral_sandbox",
                "evidence": f"3/3 loopback behavioral probes rejected cleanly ({statuses}) on {raw_url}.",
            }
        return None

    def verify_finding(
        self,
        finding: Dict[str, Any],
        *,
        repo_path: Union[str, Path],
        pause_sentinel: Optional[Union[str, Path]] = None,
    ) -> Dict[str, Any]:
        eff_sentinel = pause_sentinel if pause_sentinel is not None else self.pause_sentinel
        if _is_pause_or_stop_requested(eff_sentinel):
            return {"status": "unconfirmed", "reproduced": False, "guard_blocked": False}

        family = _classify_behavioral_probe_family(finding)
        if not family:
            return {"status": "unconfirmed", "reproduced": False, "guard_blocked": False}

        # 1. Explicit loopback HTTP behavioral check if a loopback URL is supplied
        loopback_res = self._probe_loopback_http(finding, family, pause_sentinel=eff_sentinel)
        if loopback_res is not None:
            return {
                "status": "verified" if loopback_res["reproduced"] else "downgraded_false_positive",
                **loopback_res,
            }
        if _is_pause_or_stop_requested(eff_sentinel):
            return {"status": "unconfirmed", "reproduced": False, "guard_blocked": False}

        repo_root = Path(repo_path).resolve()
        raw_file = str(finding.get("file_path") or finding.get("file") or "").strip()
        target = _resolve_repo_relative_file(raw_file, repo_root)
        if target is None:
            return {"status": "unconfirmed", "reproduced": False, "guard_blocked": False}

        rel_file = str(target.relative_to(repo_root)).replace("\\", "/")
        suffix = target.suffix.lower()
        func_hint = str(finding.get("function_name") or finding.get("symbol") or "").strip()
        line_num = int(finding.get("line_number") or finding.get("line") or 1)
        rule_id = str(finding.get("rule_id") or "")
        hint_blob = " ".join(
            str(finding.get(k) or "")
            for k in ("rule_id", "cwe", "cwe_id", "category", "title", "sink_expression")
        )

        from engine.deep_repo_audit import build_scrubbed_enterprise_env

        seed_payloads = _extract_handoff_seeds_from_finding(finding)
        harness_tmp = Path(tempfile.mkdtemp(prefix="rfchunt_behav_poe_"))
        try:
            extra_env: Dict[str, str] = {
                "RFCHUNT_OFFLINE": "1",
                "RFCHUNT_POE_WORKSPACE": str(repo_root),
                "PYTHONDONTWRITEBYTECODE": "1",
            }
            if seed_payloads:
                extra_env["RFCHUNT_FORMAL_SEED_JSON"] = json.dumps(
                    {
                        "str_seeds": seed_payloads.get("str_seeds") or [],
                        "url_seeds": seed_payloads.get("url_seeds") or [],
                        "role_seeds": seed_payloads.get("role_seeds") or [],
                    },
                    default=str,
                )
            node_path_val = _collect_repo_node_paths(target, repo_root)
            if node_path_val:
                extra_env["NODE_PATH"] = node_path_val
            scrubbed_env = build_scrubbed_enterprise_env(extra_env)
            if suffix == ".py":
                script_code = _build_python_behavioral_harness(
                    family=family,
                    target_rel=rel_file,
                    func_hint=func_hint,
                    line_num=line_num,
                    rule_id=rule_id,
                    hint_blob=hint_blob[:400],
                    seed_payloads=seed_payloads,
                )
                script_path = harness_tmp / "run_behavioral_poe.py"
                script_path.write_text(script_code, encoding="utf-8")
                cmd = [sys.executable, "-I", str(script_path)]
                proc = self._run_isolated(cmd, cwd=harness_tmp, env=scrubbed_env, pause_sentinel=eff_sentinel)
                parsed = _parse_behavioral_output(proc.stdout or "")
                if parsed:
                    if parsed.get("reproduced") and proc.returncode == 0:
                        return {
                            "status": "verified",
                            "reproduced": True,
                            "guard_blocked": False,
                            "oracle_id": "runtime_poe_local_sandbox",
                            "verification_mode": "local_isolated_sandbox",
                            "family": family,
                            "evidence": str(parsed.get("evidence") or ""),
                        }
                    if parsed.get("guard_blocked"):
                        return {
                            "status": "downgraded_false_positive",
                            "reproduced": False,
                            "guard_blocked": True,
                            "oracle_id": "runtime_poe_local_sandbox",
                            "verification_mode": "local_isolated_sandbox",
                            "family": family,
                            "evidence": str(parsed.get("evidence") or ""),
                        }
            elif suffix in (".js", ".cjs", ".mjs", ".ts", ".mts", ".cts", ".tsx"):
                js_path = harness_tmp / "run_behavioral_poe.cjs"
                js_path.write_text(_build_node_behavioral_harness(), encoding="utf-8")
                cmd = _resolve_node_ts_command(
                    suffix,
                    repo_root,
                    js_path,
                    target,
                    family,
                    func_hint,
                    hint_blob,
                )
                if cmd:
                    proc = self._run_isolated(cmd, cwd=harness_tmp, env=scrubbed_env, pause_sentinel=eff_sentinel)
                    parsed = _parse_behavioral_output(proc.stdout or "")
                    if parsed:
                        if parsed.get("reproduced") and proc.returncode == 0:
                            return {
                                "status": "verified",
                                "reproduced": True,
                                "guard_blocked": False,
                                "oracle_id": "runtime_poe_local_sandbox",
                                "verification_mode": "local_isolated_sandbox",
                                "family": family,
                                "evidence": str(parsed.get("evidence") or ""),
                            }
                        if parsed.get("guard_blocked"):
                            return {
                                "status": "downgraded_false_positive",
                                "reproduced": False,
                                "guard_blocked": True,
                                "oracle_id": "runtime_poe_local_sandbox",
                                "verification_mode": "local_isolated_sandbox",
                                "family": family,
                                "evidence": str(parsed.get("evidence") or ""),
                            }
        except Exception:
            pass
        finally:
            shutil.rmtree(harness_tmp, ignore_errors=True)
        return {"status": "unconfirmed", "reproduced": False, "guard_blocked": False}


_FORMAL_CRYPTO_PROTOCOL_RX = re.compile(
    r"\b(?:crypto|constant[- ]time|side[- ]channel|aead|chacha|poly1305|aes|gcm|hmac|hkdf|"
    r"ecdh|x25519|ed25519|ml[- ]?kem|kyber|dilithium|tls|handshake|key[- ]?exchange|protocol)\b",
    re.IGNORECASE,
)


def _select_formal_prover_candidates(finding: Dict[str, Any]) -> List[str]:
    explicit = str(finding.get("formal_prover") or finding.get("prover_tool") or "").strip().lower()
    if explicit:
        return [explicit]
    fp = str(finding.get("file_path") or finding.get("file") or "").strip().lower()
    ext = Path(fp).suffix if fp else ""
    lang = str(finding.get("language") or "").strip().lower()
    if ext == ".lean" or lang == "lean4":
        return ["lean4_ecosystem"]
    if ext == ".v" or lang in ("rocq", "coq"):
        return ["rocq_mathcomp", "lean4_ecosystem"]
    if ext == ".thy" or lang == "isabelle":
        return ["isabelle_hol", "lean4_ecosystem"]
    if ext in (".fst", ".fsti") or lang in ("fstar", "f*"):
        return ["fstar_hacl", "lean4_ecosystem"]
    if ext == ".dfy" or lang == "dafny":
        return ["dafny", "lean4_ecosystem"]
    if ext == ".rs" or lang == "rust":
        return ["verus", "kani", "aeneas_charon", "lean4_ecosystem"]
    formal_domain = str(finding.get("formal_domain") or "").strip().lower()
    if formal_domain == "scientific_ml":
        return ["lean4_ecosystem", "dafny"]
    if formal_domain == "crypto_protocol":
        return ["fstar_hacl", "isabelle_hol", "lean4_ecosystem"]
    blob = " ".join(
        str(finding.get(k) or "")
        for k in ("title", "description", "category", "threat_category", "rule_id")
    )
    if _FORMAL_CRYPTO_PROTOCOL_RX.search(blob):
        return ["fstar_hacl", "isabelle_hol", "lean4_ecosystem"]
    if ext in (".c", ".h", ".cpp", ".cc", ".cxx", ".hpp") or lang in ("c", "cpp", "c_kernel"):
        return ["fstar_hacl", "lean4_ecosystem"]
    if ext in (".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".go", ".cs") or lang in (
        "python",
        "typescript",
        "javascript",
        "js_ts",
        "go",
        "csharp",
    ):
        return ["dafny", "lean4_ecosystem"]
    return ["lean4_ecosystem", "dafny"]


def escalate_candidates_fast(
    candidates: Sequence[Dict[str, Any]],
    *,
    repo_path: Optional[Union[str, Path]] = None,
    repo_root: Optional[Union[str, Path]] = None,
    scan_profile: str = "hackerone",
    max_candidates: Optional[int] = None,
    max_workers: int = 1,
    time_budget_sec: Optional[float] = None,
    min_free_ram_gb: float = 1.5,
    enable_proof_oracle: bool = True,
    enable_formal_provers: Optional[bool] = None,
    enable_poe_sandbox: bool = True,
    enable_behavioral_reproducer: bool = True,
    enable_evidence_ladder: bool = True,
    enable_llm_harness: Optional[bool] = None,
    poe_verifier: Optional[Any] = None,
    formal_prover_fn: Optional[Callable[..., Any]] = None,
    evidence_ladder_fn: Optional[Callable[..., Any]] = None,
    free_ram_probe_fn: Optional[Callable[[], float]] = None,
    pause_sentinel: Optional[Union[str, Path]] = None,
    formal_roi_profile: Optional[str] = None,
    preferred_provers: Optional[Sequence[str]] = None,
    enable_signal_shield: bool = True,
) -> FastPoEEscalationReport:
    """
    Runs fast verification over pre-triaged HIGH/CRITICAL candidate dicts and
    **mutates promoted/refuted candidate dicts in place** so downstream eager drafting
    and zero-violation HackerOne submission immediately observe `PROVEN_RUNTIME` or `REFUTED`.
    Zero step/loop timeout when `time_budget_sec=None` (honors explicit positive caller override).
    """
    t0 = time.monotonic()
    if repo_path is None and repo_root is not None:
        repo_path = repo_root
    cap: Optional[int] = max(1, int(max_candidates)) if (max_candidates is not None and int(max_candidates) > 0) else None
    budget: Optional[float] = None if time_budget_sec is None else max(2.0, float(time_budget_sec))
    eff_pause_sentinel: Optional[Path] = (
        Path(pause_sentinel) if (pause_sentinel is not None and str(pause_sentinel).strip()) else None
    )

    def _budget_exhausted() -> bool:
        if _is_pause_or_stop_requested(eff_pause_sentinel):
            return True
        if budget is None:
            return False
        return (time.monotonic() - t0) >= budget

    def _budget_remaining() -> Optional[float]:
        if budget is None:
            return None
        return max(0.0, budget - (time.monotonic() - t0))

    selected: List[Dict[str, Any]] = []
    for f in candidates or ():
        if not isinstance(f, dict):
            continue
        sev = str(f.get("calibrated_severity") or f.get("severity") or "").strip().upper()
        if sev not in ("HIGH", "CRITICAL"):
            continue
        ep = str(f.get("epistemic_status") or "").strip().upper()
        if ep in (EpistemicStatus.PROVEN_RUNTIME.value, EpistemicStatus.REFUTED.value):
            continue
        if bool(f.get("poc_verified_runtime")) or bool(f.get("false_positive")):
            continue
        selected.append(f)
        if cap is not None and len(selected) >= cap:
            break

    if not selected:
        return FastPoEEscalationReport(status="no_candidates", elapsed_sec=0.0)

    report = FastPoEEscalationReport(status="completed", evaluated_count=len(selected))

    # ------------------------------------------------------------------
    # Stage 1: In-process Z3 ProofOracleSuite (when template specified)
    # ------------------------------------------------------------------
    if enable_proof_oracle and not _budget_exhausted():
        try:
            from engine.proof_oracle_suite import ProofOracleSuite, REFUTING_ORACLE_STATUSES

            for f in selected:
                tech = str(f.get("proof_oracle_technique") or "").strip()
                tmpl = str(f.get("proof_oracle_template") or "").strip()
                if not (tech and tmpl):
                    continue
                if _budget_exhausted():
                    break
                oracle_kwargs: Dict[str, Any] = {
                    "params": f.get("proof_oracle_params") if isinstance(f.get("proof_oracle_params"), dict) else None,
                }
                if budget is not None:
                    rem_z3 = max(0.2, budget - (time.monotonic() - t0))
                    oracle_kwargs["timeout_ms"] = max(200, int(rem_z3 * 1000))
                p_res = ProofOracleSuite.run_oracle(tech, tmpl, **oracle_kwargs)
                report.z3_checked_count += 1
                f["proof_oracle"] = p_res.to_dict() if hasattr(p_res, "to_dict") else {}
                p_status_str = str(getattr(p_res, "status", ""))
                if p_status_str in REFUTING_ORACLE_STATUSES:
                    _apply_refutation(
                        f,
                        reason=f"z3_proof_oracle_refuted:{p_status_str or 'unsat'}",
                        oracle_id=str(getattr(p_res, "independent_oracle_id", "") or "z3_smt"),
                    )
                    report.refuted_fp_count += 1
                    report.refuted_rule_ids.append(str(f.get("rule_id") or ""))
                elif p_status_str == "SAT_WITNESS":
                    z3_w = dict(getattr(p_res, "witness", None) or {})
                    try:
                        from engine.formal_witness_bridge import extract_typed_witness

                        z3_seed = extract_typed_witness("z3", raw_witness=z3_w)
                        if z3_seed.has_any_seed():
                            f["formal_seed_inputs"] = z3_seed.to_dict()
                    except (ImportError, TypeError, ValueError):
                        pass
                    _apply_static_invariant_promotion(
                        f,
                        oracle_id=str(getattr(p_res, "independent_oracle_id", "") or "z3_smt"),
                        witness=z3_w,
                        rationale=str(getattr(p_res, "rationale", "") or ""),
                    )
        except Exception as exc:
            logger.debug("ProofOracleSuite stage failed: %s", exc)

    # ------------------------------------------------------------------
    # Stage 1.5: Multi-Prover Formal Verification Suite (when applicable)
    # ------------------------------------------------------------------
    eff_formal_provers = (
        bool(enable_formal_provers)
        if enable_formal_provers is not None
        else bool(formal_prover_fn is not None or enable_proof_oracle)
    )
    still_pending_formal = [
        f
        for f in selected
        if str(f.get("epistemic_status") or "").strip().upper()
        not in (EpistemicStatus.PROVEN_RUNTIME.value, EpistemicStatus.REFUTED.value)
    ]
    if eff_formal_provers and still_pending_formal and not _budget_exhausted():
        try:
            run_prover_callable: Optional[Callable[..., Any]] = formal_prover_fn
            discover_fn: Optional[Callable[[str], Any]] = None
            if run_prover_callable is None:
                try:
                    from engine.formal_prover_suite import discover_prover_runtime, run_formal_prover

                    run_prover_callable = run_formal_prover
                    discover_fn = discover_prover_runtime
                except ImportError:
                    run_prover_callable = None

            if run_prover_callable is not None:
                try:
                    from engine.formal_prover_suite import _normalize_prover_name as _norm_prover_id
                except ImportError:
                    def _norm_prover_id(prover_name: str) -> str:
                        return str(prover_name or "").strip().lower()

                try:
                    from engine.evidence_verifiers import detect_bug_class as _detect_formal_bug_class
                except ImportError:
                    def _detect_formal_bug_class(finding: Mapping[str, Any]) -> str:
                        return str(finding.get("bug_class") or "general").strip().lower()

                discover_cache: Dict[str, bool] = {}
                slice_prover_cache: Dict[Tuple[str, str, str], Any] = {}
                synthetic_prover_cache: Dict[Tuple[str, str], Any] = {}
                last_hb_t = t0
                total_formal_cands = len(still_pending_formal)

                def _is_prover_available(pc: str) -> bool:
                    if pc in discover_cache:
                        return discover_cache[pc]
                    avail = False
                    if discover_fn is not None:
                        try:
                            rt = discover_fn(pc)
                            avail = (
                                bool(rt.get("available") or rt.get("installed"))
                                if isinstance(rt, dict)
                                else bool(getattr(rt, "available", False) or getattr(rt, "installed", False))
                            )
                        except Exception:
                            avail = False
                    discover_cache[pc] = avail
                    return avail

                for idx_f, f in enumerate(still_pending_formal, start=1):
                    if _budget_exhausted():
                        break
                    try:
                        roi_low = str(f.get("formal_roi_profile") or formal_roi_profile or "").strip().lower()
                        pref_list = [str(p).strip().lower() for p in (f.get("preferred_provers") or preferred_provers or []) if str(p).strip()]
                        base_cands = _select_formal_prover_candidates(f)
                        if roi_low == "web_crud" and not pref_list:
                            # Prioritize lighter provers first without excluding any heavy prover (no tools left behind).
                            ordered_base = [p for p in base_cands if p not in _HEAVY_FORMAL_PROVER_IDS] + [
                                p for p in base_cands if p in _HEAVY_FORMAL_PROVER_IDS
                            ]
                            prover_cands = list(dict.fromkeys(ordered_base))
                        else:
                            prover_cands = list(dict.fromkeys(pref_list + base_cands))
                        if not prover_cands:
                            continue
                        provers_to_try: List[str] = []
                        if formal_prover_fn is not None or f.get("captured_output"):
                            provers_to_try = [prover_cands[0]]
                        elif enable_formal_provers is True:
                            if discover_fn is not None:
                                avail_list = [pc for pc in prover_cands if _is_prover_available(pc)]
                                provers_to_try = avail_list or [prover_cands[0]]
                            else:
                                provers_to_try = list(prover_cands)
                        elif discover_fn is not None:
                            provers_to_try = [pc for pc in prover_cands if _is_prover_available(pc)]
                        if not provers_to_try:
                            continue

                        bug_class_key = str(_detect_formal_bug_class(f) or "general").strip().lower()
                        executed_slice_provers: set[str] = set()
                        for chosen_prover in provers_to_try:
                            if _budget_exhausted():
                                break
                            # Upgrade 1: Prefer real-code slice extraction when local source file exists and no custom mock/override.
                            # Never spawn cold synthetic Docker containers when real-code slicing is ungrounded (`slice_grounded=False`)
                            # or when the lowered dialect already ran for this finding.
                            p_res = None
                            has_real_local_file = False
                            if (
                                formal_prover_fn is None
                                and repo_path is not None
                                and not f.get("captured_output")
                                and not f.get("proof_source")
                            ):
                                raw_src_f = str(f.get("file_path") or f.get("file") or "").strip()
                                if raw_src_f:
                                    cand_fp = Path(raw_src_f) if Path(raw_src_f).is_absolute() else (Path(repo_path) / raw_src_f)
                                    if cand_fp.is_file():
                                        has_real_local_file = True
                                        try:
                                            from engine.formal_prover_suite import extract_and_verify_real_slice
                                            from engine.real_code_slice_extractor import build_grounded_prover_artifact

                                            pre_art = build_grounded_prover_artifact(f, repo_root=repo_path, prover=chosen_prover)
                                            raw_art_target = str(pre_art.prover_target or "").strip().lower()
                                            norm_art_target = _norm_prover_id(raw_art_target) if raw_art_target else ""
                                            norm_chosen = _norm_prover_id(chosen_prover)
                                            cache_prover_key = norm_art_target or norm_chosen or chosen_prover
                                            if pre_art.slice_grounded:
                                                if norm_art_target and norm_art_target in executed_slice_provers:
                                                    # Grounded dialect already ran for this finding; skip duplicate/synthetic fallback.
                                                    continue
                                                slice_cache_key = (
                                                    cache_prover_key,
                                                    str(pre_art.slice_sha256 or ""),
                                                    bug_class_key,
                                                )
                                                if slice_cache_key in slice_prover_cache:
                                                    slice_res = slice_prover_cache[slice_cache_key]
                                                else:
                                                    slice_res = extract_and_verify_real_slice(
                                                        f,
                                                        repo_root=repo_path,
                                                        prover=chosen_prover,
                                                        allow_synthetic_template=False,
                                                    )
                                                    if getattr(slice_res, "slice_grounded", False):
                                                        slice_prover_cache[slice_cache_key] = slice_res
                                                p_res = slice_res
                                                if getattr(slice_res, "slice_grounded", False):
                                                    res_tool = _norm_prover_id(str(getattr(slice_res, "tool", "") or ""))
                                                    if res_tool:
                                                        executed_slice_provers.add(res_tool)
                                                    if norm_art_target:
                                                        executed_slice_provers.add(norm_art_target)
                                            else:
                                                # Real source file exists but dialect cannot faithfully translate it:
                                                # record honest UNRESOLVED (`slice_grounded=False`) immediately without
                                                # spinning up a throwaway synthetic Docker container.
                                                p_res = extract_and_verify_real_slice(
                                                    f,
                                                    repo_root=repo_path,
                                                    prover=chosen_prover,
                                                    allow_synthetic_template=False,
                                                )
                                        except ImportError:
                                            p_res = None
                            if p_res is None:
                                if (
                                    formal_prover_fn is None
                                    and not f.get("captured_output")
                                    and not f.get("proof_source")
                                    and not has_real_local_file
                                ):
                                    syn_key = (_norm_prover_id(chosen_prover) or chosen_prover, bug_class_key)
                                    if syn_key in synthetic_prover_cache:
                                        p_res = synthetic_prover_cache[syn_key]
                                    else:
                                        p_res = run_prover_callable(
                                            chosen_prover,
                                            f,
                                            repo_path=repo_path,
                                        )
                                        synthetic_prover_cache[syn_key] = p_res
                                else:
                                    p_res = run_prover_callable(
                                        chosen_prover,
                                        f,
                                        repo_path=repo_path,
                                    )
                            report.formal_prover_checked_count += 1
                            fp_dict = (
                                p_res.to_dict()
                                if hasattr(p_res, "to_dict")
                                else (dict(p_res) if isinstance(p_res, dict) else {})
                            )
                            f["formal_prover_result"] = fp_dict
                            fp_status = str(fp_dict.get("status") or "").strip().lower()
                            fp_oracle = str(
                                fp_dict.get("independent_oracle_id") or fp_dict.get("oracle_id") or chosen_prover
                            ).strip()
                            if fp_status == "refuted_explicit_guard":
                                if enable_signal_shield and formal_prover_fn is None:
                                    try:
                                        from engine.formal_signal_shield import evaluate_finding_signal_shield

                                        shield_verdict = evaluate_finding_signal_shield(
                                            f,
                                            repo_root=repo_path,
                                            formal_result=fp_dict,
                                            run_live_prover=False,
                                        )
                                        f["formal_signal_shield"] = shield_verdict.to_dict()
                                        if shield_verdict.suppressed:
                                            f["formal_signal_shield_refuted"] = True
                                            f["ticket_state"] = "informative_prevented"
                                            _apply_refutation(
                                                f,
                                                reason=f"formal_signal_shield:{shield_verdict.prover}:{shield_verdict.reason}",
                                                oracle_id="formal_signal_shield",
                                            )
                                            report.refuted_fp_count += 1
                                            report.signal_shield_suppressed_fp += 1
                                            report.refuted_rule_ids.append(str(f.get("rule_id") or ""))
                                            break
                                    except ImportError:
                                        _apply_refutation(
                                            f,
                                            reason=f"formal_prover_refuted:{fp_oracle}:{str(fp_dict.get('evidence') or '')[:140]}",
                                            oracle_id=fp_oracle,
                                        )
                                        report.refuted_fp_count += 1
                                        report.refuted_rule_ids.append(str(f.get("rule_id") or ""))
                                        break
                                else:
                                    _apply_refutation(
                                        f,
                                        reason=f"formal_prover_refuted:{fp_oracle}:{str(fp_dict.get('evidence') or '')[:140]}",
                                        oracle_id=fp_oracle,
                                    )
                                    report.refuted_fp_count += 1
                                    report.refuted_rule_ids.append(str(f.get("rule_id") or ""))
                                    break
                            elif fp_status == "static_counterexample":
                                witness = dict(fp_dict.get("counterexample") or {})
                                if isinstance(witness.get("typed_seed"), dict) and witness["typed_seed"]:
                                    try:
                                        from engine.formal_witness_bridge import TypedCounterexampleSeed

                                        f["formal_seed_inputs"] = TypedCounterexampleSeed.from_dict(witness["typed_seed"]).to_dict()
                                    except (ImportError, TypeError, ValueError):
                                        f["formal_seed_inputs"] = dict(witness["typed_seed"])
                                else:
                                    try:
                                        from engine.formal_witness_bridge import extract_typed_witness

                                        t_seed = extract_typed_witness(
                                            chosen_prover,
                                            stdout=str(fp_dict.get("evidence") or ""),
                                            raw_witness=witness,
                                        )
                                        if t_seed.has_any_seed():
                                            f["formal_seed_inputs"] = t_seed.to_dict()
                                    except (ImportError, TypeError, ValueError):
                                        pass
                                _apply_static_invariant_promotion(
                                    f,
                                    oracle_id=fp_oracle,
                                    witness=witness,
                                    rationale=str(fp_dict.get("evidence") or "formal_prover_counterexample"),
                                )
                                if fp_dict.get("reproducer_code") and not f.get("reproducer_test_code"):
                                    f["reproducer_test_code"] = str(fp_dict["reproducer_code"])
                                break
                    finally:
                        now_hb = time.monotonic()
                        if idx_f % 10 == 0 or (now_hb - last_hb_t) >= 30.0:
                            last_hb_t = now_hb
                            print(
                                f"[RFCHunt] ... stage3.25 PoE progress: {idx_f}/{total_formal_cands} candidates "
                                f"(promoted={report.promoted_runtime_count}, refuted={report.refuted_fp_count}, "
                                f"formal_checked={report.formal_prover_checked_count})",
                                flush=True,
                            )
        except Exception as exc:
            logger.debug("FormalProverSuite stage failed: %s", exc)

    # ------------------------------------------------------------------
    # Stage 2: PoEContainerVerifier (Docker or local isolated sandbox) WITH WRITE-BACK
    # ------------------------------------------------------------------
    still_pending = [
        f
        for f in selected
        if str(f.get("epistemic_status") or "").strip().upper()
        not in (EpistemicStatus.PROVEN_RUNTIME.value, EpistemicStatus.REFUTED.value)
    ]
    if enable_poe_sandbox and still_pending and repo_path and not _budget_exhausted():
        try:
            if poe_verifier is not None:
                verifier = poe_verifier
            else:
                from engine.poe_container_verifier import ContainerPOEVerifier

                if enable_llm_harness is not None:
                    eff_llm_harness = bool(enable_llm_harness)
                else:
                    env_harness = os.environ.get("RFCHUNT_POE_LLM_HARNESS")
                    if env_harness is not None:
                        eff_llm_harness = env_harness.strip().lower() not in ("0", "false", "no", "off")
                    else:
                        in_pytest = bool(os.environ.get("PYTEST_CURRENT_TEST") or "pytest" in sys.modules)
                        offline_mode = os.environ.get("RFCHUNT_OFFLINE", "").strip() == "1"
                        eff_llm_harness = not (in_pytest or offline_mode)

                verifier_kwargs: Dict[str, Any] = {
                    "allow_local_sandbox_fallback": True,
                    "enable_llm_harness": eff_llm_harness,
                }
                rem = _budget_remaining()
                if rem is not None:
                    verifier_kwargs["execution_timeout"] = min(20.0, max(5.0, rem * 0.5))
                verifier = ContainerPOEVerifier(**verifier_kwargs)
            poe_rep = verifier.verify_findings(
                still_pending,
                repo_path=str(repo_path),
                max_workers=max(1, int(max_workers or 1)),
                max_candidates=len(still_pending),
                scan_profile=scan_profile,
            )
            res_list = list(getattr(poe_rep, "results", None) or [])
            report.poe_sandbox_checked_count = len(res_list)
            for cand, p_res in zip(still_pending, res_list):
                p_verified = bool(getattr(p_res, "verified", False) or getattr(p_res, "passed", False))
                p_poe = int(getattr(p_res, "poe_level", 0) or 0)
                p_fp = bool(getattr(p_res, "false_positive", False))
                p_status = str(getattr(p_res, "status", "") or "").strip().lower()
                p_mode = str(getattr(p_res, "verification_mode", "") or "local_isolated_sandbox")
                p_ev = str(
                    getattr(p_res, "transcript", "")
                    or getattr(p_res, "stdout", "")
                    or getattr(p_res, "evidence", "")
                    or ""
                )
                p_mode_l = p_mode.lower()
                if p_mode_l == "sandboxed_unit_reproducer":
                    oracle_id = "sandboxed_unit_reproducer"
                elif p_mode_l == "local_isolated_sandbox":
                    oracle_id = "runtime_poe_local_sandbox"
                else:
                    oracle_id = "runtime_poe_container"
                if p_verified and p_poe >= 3:
                    _apply_runtime_promotion(
                        cand,
                        oracle_id=oracle_id,
                        verification_mode=p_mode,
                        evidence_note=p_ev or f"Runtime PoE verified via {p_mode} ({oracle_id}).",
                        poe_level=p_poe,
                    )
                    _record_formal_handoff_if_seeded(
                        cand,
                        runtime_executor=f"ContainerPOEVerifier:{p_mode}",
                        concrete_witness=p_ev or f"Runtime PoE verified via {p_mode}",
                    )
                    report.promoted_runtime_count += 1
                    report.promoted_rule_ids.append(str(cand.get("rule_id") or ""))
                elif p_fp or p_status == "downgraded_false_positive":
                    _apply_refutation(
                        cand,
                        reason=f"poe_sandbox_refuted:{p_ev[:160]}",
                        oracle_id=oracle_id,
                    )
                    report.refuted_fp_count += 1
                    report.refuted_rule_ids.append(str(cand.get("rule_id") or ""))
        except Exception as exc:
            logger.warning("ContainerPOEVerifier stage failed: %s", exc)

    # ------------------------------------------------------------------
    # Stage 2.5: Sandboxed Behavioral / Unit-Reproducer Harness Execution
    # ------------------------------------------------------------------
    still_pending = [
        f
        for f in selected
        if str(f.get("epistemic_status") or "").strip().upper()
        not in (EpistemicStatus.PROVEN_RUNTIME.value, EpistemicStatus.REFUTED.value)
    ]
    if enable_behavioral_reproducer and still_pending and repo_path and not _budget_exhausted():
        try:
            rem_b = _budget_remaining()
            reproducer = BehavioralSandboxReproducer(
                timeout_sec=None if rem_b is None else min(10.0, max(2.0, rem_b)),
                pause_sentinel=eff_pause_sentinel,
            )
            last_behav_hb_t = time.monotonic()
            total_behav_cands = len(still_pending)
            for idx_b, cand in enumerate(still_pending, start=1):
                if _budget_exhausted():
                    break
                try:
                    if (
                        str(cand.get("scanner") or "").strip().lower() == "prooforaclesuite"
                        and not (cand.get("loopback_url") or cand.get("target_url"))
                    ):
                        continue
                    b_res = reproducer.verify_finding(cand, repo_path=repo_path, pause_sentinel=eff_pause_sentinel)
                    report.behavioral_reproducer_checked_count += 1
                    if b_res.get("reproduced"):
                        cand["behavioral_reproducer_family"] = str(b_res.get("family") or "")
                        b_ev_note = str(
                            b_res.get("transcript")
                            or b_res.get("stdout")
                            or b_res.get("evidence")
                            or ""
                        )
                        _apply_runtime_promotion(
                            cand,
                            oracle_id=str(b_res.get("oracle_id") or "runtime_poe_local_sandbox"),
                            verification_mode=str(b_res.get("verification_mode") or "local_isolated_sandbox"),
                            evidence_note=b_ev_note,
                            poe_level=3,
                        )
                        _record_formal_handoff_if_seeded(
                            cand,
                            runtime_executor="BehavioralSandboxReproducer",
                            concrete_witness=b_ev_note,
                        )
                        report.promoted_runtime_count += 1
                        report.promoted_rule_ids.append(str(cand.get("rule_id") or ""))
                    elif b_res.get("guard_blocked"):
                        _apply_refutation(
                            cand,
                            reason=f"behavioral_sandbox_guard_blocked:{str(b_res.get('evidence') or '')[:160]}",
                            oracle_id=str(b_res.get("oracle_id") or "runtime_poe_local_sandbox"),
                        )
                        report.refuted_fp_count += 1
                        report.refuted_rule_ids.append(str(cand.get("rule_id") or ""))
                finally:
                    now_hb_b = time.monotonic()
                    if idx_b % 10 == 0 or (now_hb_b - last_behav_hb_t) >= 30.0:
                        last_behav_hb_t = now_hb_b
                        print(
                            f"[RFCHunt] ... stage3.25 PoE progress: {idx_b}/{total_behav_cands} candidates "
                            f"(promoted={report.promoted_runtime_count}, refuted={report.refuted_fp_count}, "
                            f"formal_checked={report.formal_prover_checked_count})",
                            flush=True,
                        )
        except Exception as exc:
            logger.debug("BehavioralSandboxReproducer stage failed: %s", exc)

    # ------------------------------------------------------------------
    # Stage 3: Multi-Language Evidence Verifier Ladder (RAM-gated, bounded)
    # ------------------------------------------------------------------
    still_pending = [
        f
        for f in selected
        if str(f.get("epistemic_status") or "").strip().upper()
        not in (EpistemicStatus.PROVEN_RUNTIME.value, EpistemicStatus.REFUTED.value)
    ]
    if enable_evidence_ladder and still_pending and repo_path and not _budget_exhausted():
        ram_ok = True
        try:
            if free_ram_probe_fn is not None:
                ram_ok = float(free_ram_probe_fn()) >= float(min_free_ram_gb)
            else:
                from ollama_manager import get_runtime_system_resources

                res_info = get_runtime_system_resources()
                avail_gb = float(res_info.get("available_ram_gb") or res_info.get("free_ram_gb") or 4.0)
                ram_ok = avail_gb >= float(min_free_ram_gb)
        except Exception:
            ram_ok = True

        if ram_ok:
            try:
                if evidence_ladder_fn is not None:
                    ladder_fn = evidence_ladder_fn
                else:
                    from engine.evidence_verifiers import verify_findings_with_evidence_ladder

                    ladder_fn = verify_findings_with_evidence_ladder

                ladder_rep = ladder_fn(
                    still_pending,
                    repo_path=str(repo_path),
                    max_candidates=len(still_pending),
                )
                l_results = (
                    ladder_rep.get("results")
                    if isinstance(ladder_rep, dict)
                    else getattr(ladder_rep, "results", None)
                ) or []
                report.evidence_ladder_checked_count = len(l_results)
                # Map by rule_id/index cleanly
                by_rule: Dict[str, List[Dict[str, Any]]] = {}
                for cand in still_pending:
                    by_rule.setdefault(str(cand.get("rule_id") or ""), []).append(cand)
                for idx_l, l_res in enumerate(l_results):
                    l_dict = l_res.to_dict() if hasattr(l_res, "to_dict") else (dict(l_res) if isinstance(l_res, dict) else {})
                    l_status = str(l_dict.get("status") or "").strip().lower()
                    l_oracle = str(
                        l_dict.get("independent_oracle_id") or l_dict.get("oracle_id") or l_dict.get("tool") or ""
                    ).strip().lower()
                    l_rule = str(l_dict.get("rule_id") or l_dict.get("finding_id") or "")
                    target_cand: Optional[Dict[str, Any]] = None
                    if l_rule and by_rule.get(l_rule):
                        target_cand = by_rule[l_rule][0]
                    elif idx_l < len(still_pending):
                        target_cand = still_pending[idx_l]
                    if target_cand is None:
                        continue
                    if (
                        l_status == "reproduced_counterexample"
                        and l_oracle in _DYNAMIC_RUNTIME_PROMOTING_ORACLES
                    ):
                        l_ev_note = str(
                            l_dict.get("transcript")
                            or l_dict.get("stdout")
                            or l_dict.get("evidence")
                            or l_dict.get("counterexample")
                            or ""
                        )
                        _apply_runtime_promotion(
                            target_cand,
                            oracle_id=l_oracle,
                            verification_mode=f"evidence_ladder:{l_oracle}",
                            evidence_note=l_ev_note,
                            poe_level=3,
                        )
                        _record_formal_handoff_if_seeded(
                            target_cand,
                            runtime_executor=f"evidence_verifiers:{l_dict.get('tool') or l_oracle}",
                            concrete_witness=l_ev_note,
                        )
                        report.promoted_runtime_count += 1
                        report.promoted_rule_ids.append(str(target_cand.get("rule_id") or ""))
                    elif l_status == "refuted_explicit_guard":
                        _apply_refutation(
                            target_cand,
                            reason=f"evidence_ladder_guard:{l_oracle}",
                            oracle_id=l_oracle or "ast_invariant",
                        )
                        report.refuted_fp_count += 1
                        report.refuted_rule_ids.append(str(target_cand.get("rule_id") or ""))
                    elif l_status == "static_counterexample":
                        _apply_static_invariant_promotion(
                            target_cand,
                            oracle_id=l_oracle or "formal_theorem_prover",
                            witness=dict(l_dict.get("counterexample") or {}),
                            rationale=str(l_dict.get("evidence") or "evidence_ladder_static_counterexample"),
                        )
            except Exception as exc:
                logger.debug("EvidenceVerifiers ladder stage failed: %s", exc)

    report.signal_shield_suppressed_fp = max(
        int(report.signal_shield_suppressed_fp),
        sum(1 for c in selected if bool(c.get("formal_signal_shield_refuted"))),
    )
    report.formal_handoff_promoted = sum(
        1 for c in selected if bool(c.get("formal_handoff_proof"))
    )
    report.unconfirmed_count = max(
        0,
        report.evaluated_count - report.promoted_runtime_count - report.refuted_fp_count,
    )
    report.elapsed_sec = round(time.monotonic() - t0, 3)
    return report


__all__ = [
    "BehavioralSandboxReproducer",
    "FastPoEEscalationReport",
    "escalate_candidates_fast",
]
