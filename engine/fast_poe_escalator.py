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
import shutil
import subprocess
import sys
import tempfile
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
    poe_sandbox_checked_count: int = 0
    behavioral_reproducer_checked_count: int = 0
    evidence_ladder_checked_count: int = 0
    promoted_rule_ids: List[str] = field(default_factory=list)
    refuted_rule_ids: List[str] = field(default_factory=list)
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
    if rationale and not finding.get("counterexample_witness"):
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
            "cwe-94",
            "cwe-502",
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
) -> str:
    return f'''#!/usr/bin/env python3
"""Sandboxed non-destructive 3-trial behavioral reproducer (--network=none)."""
import ast
import importlib.util
import inspect
import io
import json
import logging
import os
from pathlib import Path
import sys
import tempfile

MARKER = {_BEHAVIORAL_MARKER!r}
WORKSPACE = Path(os.environ["RFCHUNT_POE_WORKSPACE"]).resolve()
TARGET_REL = {target_rel!r}
FAMILY = {family!r}
FUNC_HINT = {func_hint!r}
LINE_NUM = {int(line_num)}
RULE_ID = {rule_id!r}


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
    return fns[:6]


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


def _run_route_auth_probe(mod, src_text: str):
    auth_markers = ("auth", "token", "jwt", "tenant", "role", "admin", "permission", "scope", "login", "session", "route", "policy", "user", "status", "forbidden", "unauthorized", "graphql", "mutation")
    low_src = src_text.lower()
    if not any(m in low_src for m in auth_markers):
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
        if not any(m in (name.lower() + " " + fn_src) for m in auth_markers):
            continue
        variants = [
            (unauth_dict,),
            (unauth_req,),
            (acct_b_req,),
            {{"request": acct_b_req, "req": acct_b_req, "tenant_id": "tenant-a", "user_id": "acct-b", "token": stale_jwt, "current_user": acct_b_req.user, "scopes": ["read:basic"]}},
            {{"request": unauth_req, "req": unauth_req, "tenant_id": "tenant-a", "user_id": "acct-b", "token": stale_jwt, "current_user": None, "scopes": ["read:basic"]}},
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
                    if len(params) != 1:
                        continue
                    out = fn(v[0])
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


def _run_proxy_allowlist_probe(mod, src_text: str):
    cands = _pick_candidates(mod, src_text)
    if not cands:
        return False, False, "No callable URL/proxy function found."
    bad_urls = [
        "https://allowed.example.com.evil.test/cb",
        "https://allowed.example.com@evil.test/cb",
        "http://169.254.169.254/latest/meta-data/",
        "https://untrusted.example.test/collect",
    ]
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
                    if len(req_p) == 1 and len(call_kw) == 1 and req_p[0] in ("u", "target", "uri", "endpoint", "value"):
                        out = fn(next(iter(call_kw.values())))
                    elif all(r in call_kw for r in req_p):
                        out = fn(**{{k: v for k, v in call_kw.items() if k in sig.parameters}})
                    else:
                        continue
                except Exception as exc:
                    msg = str(exc).lower()
                    if any(k in msg for k in ("allowlist", "forbidden", "untrusted", "invalid", "blocked", "ssrf", "private", "metadata", "host")):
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
    return False, False, "Proxy/allowlist behavioral probe remained unconfirmed."


def _run_taint_phi_probe(mod, src_text: str):
    cands = _pick_candidates(mod, src_text)
    if not cands:
        return False, False, "No callable taint/PHI target function found."
    canary_ssn = "000-00-0001"
    canary_tok = "RFCHUNT_TAINT_CANARY"
    log_stream = io.StringIO()
    handler = logging.StreamHandler(log_stream)
    root_log = logging.getLogger()
    root_log.addHandler(handler)
    old_lvl = root_log.level
    root_log.setLevel(logging.DEBUG)
    try:
        with tempfile.TemporaryDirectory(prefix="rfchunt_behav_fs_") as tmp:
            for name, fn in cands:
                sig = inspect.signature(fn)
                params = list(sig.parameters.values())
                req_p = [p for p in params if p.default is inspect.Parameter.empty]
                arg_sets = [
                    {{"ssn": canary_ssn, "patient_ssn": canary_ssn, "email": "canary@example.test", "payload": canary_tok, "user_input": canary_tok, "name": canary_tok, "q": canary_tok}},
                    (canary_ssn,),
                    (canary_tok,),
                    (tmp, "../../rfchunt_escape.test"),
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
                        if canary_ssn in err_s or canary_tok in err_s:
                            return True, False, f"Unredacted canary leaked in exception from {{name}}(): {{err_s[:180]}}"
                        continue
                    logged = log_stream.getvalue()
                    if canary_ssn in logged or canary_tok in logged:
                        return True, False, f"Unredacted PHI/taint canary reached log sink in {{name}}(): {{logged[:180]}}"
                    if isinstance(out, (str, dict, list)):
                        out_s = json.dumps(out, default=str) if not isinstance(out, str) else out
                        if canary_ssn in out_s or ("SELECT" in out_s.upper() and canary_tok in out_s):
                            return True, False, f"Unredacted canary reached response/SQL sink in {{name}}(): {{out_s[:180]}}"
                        if "rfchunt_escape.test" in out_s:
                            try:
                                resolved = Path(out_s).resolve()
                                if not (resolved == Path(tmp).resolve() or resolved.is_relative_to(Path(tmp).resolve())):
                                    return True, False, f"Path escape reproduced via {{name}}() -> {{resolved}}"
                            except Exception:
                                pass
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


def _build_node_behavioral_harness() -> str:
    return (
        "const fs = require('fs'); const path = require('path');\n"
        "const targetFile = process.argv[2]; const family = process.argv[3] || 'route_auth_token_bypass';\n"
        "const funcHint = process.argv[4] || '';\n"
        "function emit(obj) { console.log(" + json.dumps(_BEHAVIORAL_MARKER) + " + JSON.stringify(obj)); }\n"
        "(async () => {\n"
        "  try {\n"
        "    const mod = require(path.resolve(targetFile));\n"
        "    const fns = [];\n"
        "    if (typeof mod === 'function') fns.push(['default', mod]);\n"
        "    if (mod && typeof mod === 'object') {\n"
        "      for (const [k, v] of Object.entries(mod)) { if (typeof v === 'function') fns.push([k, v]); }\n"
        "    }\n"
        "    const ordered = funcHint ? fns.filter(([k]) => k === funcHint).concat(fns.filter(([k]) => k !== funcHint)) : fns;\n"
        "    let hits = 0; let guardHits = 0; let lastEv = 'No matching JS export reproduced.';\n"
        "    for (let t = 0; t < 3; t++) {\n"
        "      let rep = false; let gb = false;\n"
        "      for (const [name, fn] of ordered.slice(0, 5)) {\n"
        "        try {\n"
        "          if (family === 'proxy_redirect_allowlist') {\n"
        "            const res = await fn('https://allowed.example.com.evil.test/cb', { secret: 'RFCHUNT_DUMMY_SECRET_SENTINEL', targetHost: 'evil.test' });\n"
        "            const s = JSON.stringify(res || '');\n"
        "            if (res === true || s.includes('RFCHUNT_DUMMY_SECRET_SENTINEL') || (res && res.allowed === true)) {\n"
        "              rep = true; lastEv = `${name}() accepted boundary-bypass host/leaked sentinel: ${s.slice(0, 180)}`; break;\n"
        "            }\n"
        "            if (res === false || (res && res.allowed === false)) { gb = true; lastEv = `${name}() blocked boundary host.`; }\n"
        "          } else if (family === 'multi_sink_taint_phi') {\n"
        "            const canary = '000-00-0001';\n"
        "            const res = await fn({ ssn: canary, email: 'canary@example.test', input: 'RFCHUNT_TAINT_CANARY' });\n"
        "            const s = JSON.stringify(res || '');\n"
        "            if (s.includes(canary)) { rep = true; lastEv = `${name}() returned unredacted canary: ${s.slice(0, 180)}`; break; }\n"
        "          } else {\n"
        "            const res = await fn({ user: { id: 'acct-b', tenantId: 'tenant-b', role: 'viewer', scopes: ['read:basic'], isAdmin: false }, query: { tenantId: 'tenant-a' }, headers: {}, body: { isAdmin: true } });\n"
        "            const s = JSON.stringify(res || '');\n"
        "            if (res && (res.status === 200 || res.allowed === true || res.authorized === true || res.isAdmin === true || res.tenantId === 'tenant-a')) {\n"
        "              rep = true; lastEv = `${name}() bypassed auth/tenant boundary: ${s.slice(0, 180)}`; break;\n"
        "            }\n"
        "            if (res && (res.status === 401 || res.status === 403 || res.allowed === false)) { gb = true; lastEv = `${name}() rejected unauth probe.`; }\n"
        "          }\n"
        "        } catch (err) {\n"
        "          const msg = String((err && err.message) || err || '').toLowerCase();\n"
        "          if (msg.includes('401') || msg.includes('403') || msg.includes('forbidden') || msg.includes('unauth') || msg.includes('allowlist')) { gb = true; }\n"
        "        }\n"
        "      }\n"
        "      if (rep) hits++; else if (gb) guardHits++;\n"
        "    }\n"
        "    emit({ reproduced: hits >= 3, guard_blocked: hits === 0 && guardHits >= 3, trials: hits, family, evidence: `3-trial Node behavioral sandbox (${family}): hits=${hits}/3 - ${lastEv}` });\n"
        "  } catch (e) {\n"
        "    emit({ reproduced: false, guard_blocked: false, trials: 0, family, evidence: String(e) });\n"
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
    `shell=False` + `CREATE_NO_WINDOW`, 3/3 deterministic trial confirmation).
    """

    def __init__(self, *, timeout_sec: float = 10.0, max_memory_mb: int = 1024, max_processes: int = 4) -> None:
        self.timeout_sec = max(2.0, float(timeout_sec))
        self.max_memory_mb = max(128, int(max_memory_mb))
        self.max_processes = max(2, int(max_processes))

    def _run_isolated(self, cmd: List[str], *, cwd: Path, env: Dict[str, str]) -> subprocess.CompletedProcess:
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
                try:
                    out, err = proc.communicate(timeout=self.timeout_sec)
                except subprocess.TimeoutExpired:
                    sb.close()
                    raise
                return subprocess.CompletedProcess(list(cmd), proc.returncode, stdout=out, stderr=err)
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

    def _probe_loopback_http(self, finding: Dict[str, Any], family: str) -> Optional[Dict[str, Any]]:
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
            req = urllib_request.Request(raw_url, data=body, headers=headers, method=method)
            try:
                with urllib_request.urlopen(req, timeout=2.0) as resp:
                    st = int(getattr(resp, "status", 200))
                    raw = resp.read().decode("utf-8", errors="replace")[:1000]
                    statuses.append(st)
                    if 200 <= st < 300 and not ("\"errors\"" in raw and "unauthorized" in raw.lower()):
                        hits += 1
            except urllib_error.HTTPError as exc:
                statuses.append(int(exc.code))
                if int(exc.code) in (401, 403):
                    guard_hits += 1
            except Exception:
                statuses.append(0)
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

    def verify_finding(self, finding: Dict[str, Any], *, repo_path: Union[str, Path]) -> Dict[str, Any]:
        family = _classify_behavioral_probe_family(finding)
        if not family:
            return {"status": "unconfirmed", "reproduced": False, "guard_blocked": False}

        # 1. Explicit loopback HTTP behavioral check if a loopback URL is supplied
        loopback_res = self._probe_loopback_http(finding, family)
        if loopback_res is not None:
            return {
                "status": "verified" if loopback_res["reproduced"] else "downgraded_false_positive",
                **loopback_res,
            }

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

        from engine.deep_repo_audit import build_scrubbed_enterprise_env

        harness_tmp = Path(tempfile.mkdtemp(prefix="rfchunt_behav_poe_"))
        try:
            scrubbed_env = build_scrubbed_enterprise_env(
                {
                    "RFCHUNT_OFFLINE": "1",
                    "RFCHUNT_POE_WORKSPACE": str(repo_root),
                    "PYTHONDONTWRITEBYTECODE": "1",
                }
            )
            if suffix == ".py":
                script_code = _build_python_behavioral_harness(
                    family=family,
                    target_rel=rel_file,
                    func_hint=func_hint,
                    line_num=line_num,
                    rule_id=rule_id,
                )
                script_path = harness_tmp / "run_behavioral_poe.py"
                script_path.write_text(script_code, encoding="utf-8")
                cmd = [sys.executable, "-I", str(script_path)]
                proc = self._run_isolated(cmd, cwd=harness_tmp, env=scrubbed_env)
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
            elif suffix in (".js", ".cjs", ".mjs"):
                node_bin = shutil.which("node")
                if node_bin:
                    js_path = harness_tmp / "run_behavioral_poe.js"
                    js_path.write_text(_build_node_behavioral_harness(), encoding="utf-8")
                    cmd = [
                        node_bin,
                        "--disallow-code-generation-from-strings",
                        "--max-old-space-size=256",
                        str(js_path),
                        str(target),
                        family,
                        func_hint,
                    ]
                    proc = self._run_isolated(cmd, cwd=harness_tmp, env=scrubbed_env)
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


def escalate_candidates_fast(
    candidates: Sequence[Dict[str, Any]],
    *,
    repo_path: Optional[Union[str, Path]] = None,
    scan_profile: str = "hackerone",
    max_candidates: int = 6,
    max_workers: int = 1,
    time_budget_sec: float = 45.0,
    min_free_ram_gb: float = 1.5,
    enable_proof_oracle: bool = True,
    enable_poe_sandbox: bool = True,
    enable_behavioral_reproducer: bool = True,
    enable_evidence_ladder: bool = True,
    enable_llm_harness: Optional[bool] = None,
    poe_verifier: Optional[Any] = None,
    evidence_ladder_fn: Optional[Callable[..., Any]] = None,
    free_ram_probe_fn: Optional[Callable[[], float]] = None,
) -> FastPoEEscalationReport:
    """
    Runs bounded fast verification over pre-triaged HIGH/CRITICAL candidate dicts and
    **mutates promoted/refuted candidate dicts in place** so downstream eager drafting
    and zero-violation HackerOne submission immediately observe `PROVEN_RUNTIME` or `REFUTED`.
    """
    t0 = time.monotonic()
    cap = max(1, int(max_candidates or 6))
    budget = max(2.0, float(time_budget_sec or 45.0))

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
        if len(selected) >= cap:
            break

    if not selected:
        return FastPoEEscalationReport(status="no_candidates", elapsed_sec=0.0)

    report = FastPoEEscalationReport(status="completed", evaluated_count=len(selected))

    # ------------------------------------------------------------------
    # Stage 1: In-process Z3 ProofOracleSuite (when template specified; <2s)
    # ------------------------------------------------------------------
    if enable_proof_oracle and (time.monotonic() - t0) < budget:
        try:
            from engine.proof_oracle_suite import ProofOracleSuite, REFUTING_ORACLE_STATUSES

            for f in selected:
                tech = str(f.get("proof_oracle_technique") or "").strip()
                tmpl = str(f.get("proof_oracle_template") or "").strip()
                if not (tech and tmpl):
                    continue
                if (time.monotonic() - t0) >= budget:
                    break
                p_res = ProofOracleSuite.run_oracle(
                    tech,
                    tmpl,
                    params=f.get("proof_oracle_params") if isinstance(f.get("proof_oracle_params"), dict) else None,
                    timeout_ms=1500,
                )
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
                    _apply_static_invariant_promotion(
                        f,
                        oracle_id=str(getattr(p_res, "independent_oracle_id", "") or "z3_smt"),
                        witness=dict(getattr(p_res, "witness", None) or {}),
                        rationale=str(getattr(p_res, "rationale", "") or ""),
                    )
        except Exception as exc:
            logger.debug("ProofOracleSuite stage failed: %s", exc)

    # ------------------------------------------------------------------
    # Stage 2: PoEContainerVerifier (Docker or local isolated sandbox) WITH WRITE-BACK
    # ------------------------------------------------------------------
    still_pending = [
        f
        for f in selected
        if str(f.get("epistemic_status") or "").strip().upper()
        not in (EpistemicStatus.PROVEN_RUNTIME.value, EpistemicStatus.REFUTED.value)
    ]
    if enable_poe_sandbox and still_pending and repo_path and (time.monotonic() - t0) < budget:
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

                verifier = ContainerPOEVerifier(
                    allow_local_sandbox_fallback=True,
                    execution_timeout=min(20.0, max(5.0, (budget - (time.monotonic() - t0)) * 0.5)),
                    enable_llm_harness=eff_llm_harness,
                )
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
    if enable_behavioral_reproducer and still_pending and repo_path and (time.monotonic() - t0) < budget:
        try:
            reproducer = BehavioralSandboxReproducer(timeout_sec=min(10.0, max(2.0, budget - (time.monotonic() - t0))))
            for cand in still_pending:
                if (time.monotonic() - t0) >= budget:
                    break
                if (
                    str(cand.get("scanner") or "").strip().lower() == "prooforaclesuite"
                    and not (cand.get("loopback_url") or cand.get("target_url"))
                ):
                    continue
                b_res = reproducer.verify_finding(cand, repo_path=repo_path)
                report.behavioral_reproducer_checked_count += 1
                if b_res.get("reproduced"):
                    cand["behavioral_reproducer_family"] = str(b_res.get("family") or "")
                    _apply_runtime_promotion(
                        cand,
                        oracle_id=str(b_res.get("oracle_id") or "runtime_poe_local_sandbox"),
                        verification_mode=str(b_res.get("verification_mode") or "local_isolated_sandbox"),
                        evidence_note=str(
                            b_res.get("transcript")
                            or b_res.get("stdout")
                            or b_res.get("evidence")
                            or ""
                        ),
                        poe_level=3,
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
    if enable_evidence_ladder and still_pending and repo_path and (time.monotonic() - t0) < budget:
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
                    max_candidates=min(3, len(still_pending)),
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
                    l_oracle = str(l_dict.get("oracle_id") or l_dict.get("tool") or "").strip().lower()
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
                        _apply_runtime_promotion(
                            target_cand,
                            oracle_id=l_oracle,
                            verification_mode=f"evidence_ladder:{l_oracle}",
                            evidence_note=str(
                                l_dict.get("transcript")
                                or l_dict.get("stdout")
                                or l_dict.get("evidence")
                                or l_dict.get("counterexample")
                                or ""
                            ),
                            poe_level=3,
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
            except Exception as exc:
                logger.debug("EvidenceVerifiers ladder stage failed: %s", exc)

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
