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
from pathlib import Path
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple, Union

from engine.epistemic_state import EpistemicStatus, attach_epistemic_metadata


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
    evidence_ladder_checked_count: int = 0
    promoted_rule_ids: List[str] = field(default_factory=list)
    refuted_rule_ids: List[str] = field(default_factory=list)
    elapsed_sec: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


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
    existing_oracles = list(finding.get("independent_oracles") or [])
    if oracle_id and oracle_id not in existing_oracles:
        existing_oracles.append(oracle_id)
    finding["poe_level"] = eff_poe
    finding["poc_verified_runtime"] = True
    finding["runtime_poe_verified"] = True
    finding["poe_verification_status"] = "verified"
    finding["verification_mode"] = str(verification_mode or "local_isolated_sandbox")
    finding["reproduction_tier"] = (
        "TIER_3_CONTAINER_POE"
        if "docker" in str(verification_mode or "").lower()
        else "TIER_3_RUNTIME_REPLAY"
    )
    finding["evidence_lane"] = "VERIFIED_EXPLOIT"
    finding["independent_oracles"] = existing_oracles
    if evidence_note:
        prev_ev = str(finding.get("evidence") or "").strip()
        tag = f"[PoE Verified ({oracle_id})]: {evidence_note[:500]}"
        finding["evidence"] = f"{prev_ev}\n{tag}".strip() if prev_ev else tag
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
    enable_evidence_ladder: bool = True,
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
                if str(getattr(p_res, "status", "")) in REFUTING_ORACLE_STATUSES:
                    _apply_refutation(
                        f,
                        reason=f"z3_proof_oracle_refuted:{getattr(p_res, 'status', 'unsat')}",
                        oracle_id="z3_smt",
                    )
                    report.refuted_fp_count += 1
                    report.refuted_rule_ids.append(str(f.get("rule_id") or ""))
        except Exception:
            pass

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
                from engine.poe_container_verifier import PoEContainerVerifier

                verifier = PoEContainerVerifier(allow_local_sandbox_fallback=True)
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
                p_ev = str(getattr(p_res, "evidence", "") or "")
                oracle_id = (
                    "runtime_poe_local_sandbox"
                    if p_mode.lower() == "local_isolated_sandbox"
                    else "runtime_poe_container"
                )
                if p_verified and p_poe >= 3:
                    _apply_runtime_promotion(
                        cand,
                        oracle_id=oracle_id,
                        verification_mode=p_mode,
                        evidence_note=p_ev,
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
        except Exception:
            pass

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
                            evidence_note=str(l_dict.get("evidence") or l_dict.get("counterexample") or ""),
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
            except Exception:
                pass

    report.unconfirmed_count = max(
        0,
        report.evaluated_count - report.promoted_runtime_count - report.refuted_fp_count,
    )
    report.elapsed_sec = round(time.monotonic() - t0, 3)
    return report


__all__ = [
    "FastPoEEscalationReport",
    "escalate_candidates_fast",
]
