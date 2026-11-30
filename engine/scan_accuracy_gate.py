"""
Universal Lossless Scan Accuracy Gate (`engine/scan_accuracy_gate.py`).
=======================================================================

Applies RFCHunt's four precision accuracy gates to EVERY general security scan
(not just cash bounty scoring) inside `EnsembleConsensusEngine` and
`DeepRepoAuditEngine`, while strictly preserving **Zero-Skip Lossless Accounting**
(`dropped_count == 0` — zero findings are ever deleted or silently dropped):

  1. Gate 1 — Threat-Model & Trust-Boundary Verification (`DynamicStrideThreatEngine`):
     Evaluates each finding against target README/SECURITY.md trusted-client
     disclaimers, monorepo package disclaimers, local CLI self-execution, and
     developer-config/CLI-argument dependencies.
  2. Gate 2 — 4-Tier Evidence Standard Classification (`EvidenceStandardGate`):
     Labels every finding's empirical evidence tier (`LEVEL_1_STATIC_ANALYSIS` ->
     `LEVEL_4_ON_DEVICE_HARDWARE`) against its target category (`kernel_oem_hardware`,
     `cloud_web_api`, `wasm_sandbox_runtime`, `language_library_gem`).
  3. Gate 3 — Asset Maintenance, Deprecation & Unamplified DoS Filter (`AssetScopeGate`):
     Evaluates target repo maintenance/deprecation notices (once per scan root)
     and flags localized unamplified DoS findings separately from exploitable flaws.
  4. Gate 4 — Mathematical Proof Oracle Integration (`ProofOracleSuite` / Z3 5.4.1):
     Honors any attached `proof_oracle` verdict AND runs fast, deterministic
     in-process Z3 non-interference / refutation checks when a finding clearly
     matches a same-trust-level config pattern — monotonically refuting
     `UNSAT_REFUTED`, `NON_INTERFERING`, and `DY_BLOCKED_BY_LAYER` claims to
     `epistemic_status = "REFUTED"`.

Lossless Precision Tiers emitted on every finding (`scan_accuracy_gate`):
  - `HIGH_ACCURACY_VERIFIED`: Runtime/hardware evidence meets standard AND crosses trust boundary.
  - `ACTIONABLE_NEEDS_RUNTIME_PROOF`: Crosses trust boundary (no disclaimer/DoS/proof refutation),
    but currently static/mock only — requires Level 3/4 runtime PoE before external escalation.
  - `HARDENING_OR_NON_BOUNDARY`: Same-trust-level config, trusted-client disclaimer, deprecated
    asset, or unamplified DoS — accurate as a defense-in-depth hardening note, NOT an exploitable vuln.
  - `REFUTED_INACCURATE`: Disproved by AST dominating sanitizer, Z3 `UNSAT`, `NON_INTERFERING`,
    or Dolev–Yao `DY_BLOCKED_BY_LAYER`. Remains recorded with `epistemic_status = "REFUTED"`.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import os
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from engine.asset_scope_gate import AssetScopeGate, AssetScopeVerdict
from engine.epistemic_state import EpistemicStatus, attach_epistemic_metadata
from engine.evidence_standard_gate import EvidenceStandardGate, EvidenceStandardVerdict
from engine.parser_sink_gate import (
    ParserSinkVerdict,
    ParserSpecVsSinkGate,
    VERDICT_DOWNSTREAM_MITIGATED,
    VERDICT_NO_CAPABILITY_DELTA,
    VERDICT_NOT_APPLICABLE,
    VERDICT_SPEC_NO_SINK,
)
from engine.proof_oracle_suite import (
    ProofOracleSuite,
    REFUTING_ORACLE_STATUSES,
    STATUS_NON_INTERFERING,
)
from engine.stride_engine import DynamicStrideThreatEngine, StrideBoundaryVerdict


TIER_HIGH_ACCURACY_VERIFIED = "HIGH_ACCURACY_VERIFIED"
TIER_ACTIONABLE_NEEDS_RUNTIME_PROOF = "ACTIONABLE_NEEDS_RUNTIME_PROOF"
TIER_HARDENING_OR_NON_BOUNDARY = "HARDENING_OR_NON_BOUNDARY"
TIER_REFUTED_INACCURATE = "REFUTED_INACCURATE"


@dataclass
class ScanAccuracyResult:
    accuracy_tier: str
    crosses_trust_boundary: bool
    evidence_standard_met: bool
    asset_actively_maintained: bool
    dos_filtered: bool
    proof_oracle_status: str
    parser_sink_verdict: str = VERDICT_NOT_APPLICABLE
    accuracy_flags: List[str] = field(default_factory=list)
    recommended_action: str = "verify_runtime"
    rationale: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class ScanAccuracyGate:
    """
    Universal lossless accuracy verifier applied across all RFCHunt scan modes
    (general ensemble scans, deep repo audits, MCP scans, and bounty pipelines).
    """

    @classmethod
    def evaluate_finding(
        cls,
        finding: Dict[str, Any],
        *,
        stride_model: Optional[Dict[str, Any]] = None,
        asset_verdict: Optional[AssetScopeVerdict] = None,
        program_meta: Optional[Dict[str, Any]] = None,
        policy_text: str = "",
    ) -> Dict[str, Any]:
        """
        Evaluates all 4 accuracy gates on a single finding and returns a lossless
        enriched copy (never drops or deletes the finding).
        """
        item = dict(finding)
        flags: List[str] = []
        rationale_bits: List[str] = []

        # ------------------------------------------------------------------
        # Gate 1: Threat-Model & Trust-Boundary Verification (STRIDE)
        # ------------------------------------------------------------------
        stride_v: StrideBoundaryVerdict = DynamicStrideThreatEngine.evaluate_finding_against_threat_model(
            item,
            stride_model,
            policy_text=policy_text,
        )
        crosses_boundary = bool(stride_v.crosses_trust_boundary)
        if not crosses_boundary:
            flags.append(f"trust_boundary:{stride_v.verdict.lower()}")
            rationale_bits.append(stride_v.rationale)

        # ------------------------------------------------------------------
        # Gate 2: 4-Tier Program/Target Evidence Standard Classification
        # ------------------------------------------------------------------
        ev_v: EvidenceStandardVerdict = EvidenceStandardGate.evaluate(item, program_meta)
        if not ev_v.is_eligible:
            flags.append(
                f"evidence_gap:has_L{int(ev_v.finding_evidence_level)}_needs_L{int(ev_v.required_evidence_level)}"
            )

        # ------------------------------------------------------------------
        # Gate 3: Asset Maintenance / Deprecation, Bundled Gems & DoS Check
        # ------------------------------------------------------------------
        actively_maintained = True
        asset_in_scope = True
        if asset_verdict is not None:
            actively_maintained = bool(asset_verdict.actively_maintained)
            asset_in_scope = bool(asset_verdict.in_scope)
            if not asset_in_scope or not actively_maintained:
                flags.append(f"asset:{asset_verdict.verdict.lower()}")
                rationale_bits.append(asset_verdict.rationale)

        scope_eval = AssetScopeGate.evaluate_finding_scope_and_dos(
            item,
            program_meta,
            policy_text=policy_text,
        )
        scope_verdict_code = str(scope_eval.get("verdict") or "QUALIFIED_SCOPE")
        dos_filtered = not bool(scope_eval.get("is_eligible", True))
        bundled_gem_blocked = scope_verdict_code == "OUT_OF_SCOPE_BUNDLED_GEM"
        oss_dev_blocked = scope_verdict_code == "OUT_OF_SCOPE_OSS_DEV_FRAMEWORK"
        if bundled_gem_blocked:
            matched_gem = str(scope_eval.get("matched_gem") or "unknown")
            flags.append(f"scope:bundled_gem_out_of_scope:{matched_gem}")
            item["upstream_advisory_url"] = str(scope_eval.get("upstream_advisory_url") or "")
            rationale_bits.append(str(scope_eval.get("rationale") or ""))
        elif oss_dev_blocked:
            flags.append("scope:oss_dev_framework_not_prod_infra")
            rationale_bits.append(str(scope_eval.get("rationale") or ""))
        elif dos_filtered:
            flags.append("scope:unamplified_dos")
            rationale_bits.append(str(scope_eval.get("rationale") or ""))

        # ------------------------------------------------------------------
        # Gate 4: Mathematical Proof Oracle (Honor attached OR auto-check
        #         2-copy non-interference on developer-config/CLI claims AND
        #         Android SELinux `app_neverallows.te` on NETLINK_GENERIC drivers)
        # ------------------------------------------------------------------
        po_dict = item.get("proof_oracle") if isinstance(item.get("proof_oracle"), dict) else {}
        po_status = str(item.get("proof_oracle_status") or po_dict.get("status") or "").strip().upper()
        if not po_status and stride_v.verdict == "DOCUMENTED_AS_DESIGNED" and "developer configuration" in stride_v.na_risk_disclaimer.lower():
            ni = ProofOracleSuite.verify_non_interference("caller_trusted_config_only")
            item = ni.apply_to_finding(item)
            po_dict = item.get("proof_oracle") or {}
            po_status = ni.status

        if not po_status and ev_v.target_category == "kernel_oem_hardware":
            nl_blob = " ".join([
                str(item.get("title") or ""),
                str(item.get("description") or ""),
                str(item.get("file_path") or ""),
            ]).lower()
            is_android_genl = any(
                tok in nl_blob for tok in ("netlink", "genl_", "oplus_frk_nl", "dns_hook", "genetlink")
            )
            if is_android_genl and not bool(item.get("selinux_unprivileged_verified")) and not bool(item.get("has_verified_binder_bridge")):
                dy_nl = ProofOracleSuite.verify_dolev_yao_protocol(
                    "android_selinux_netlink_reachability",
                    params={
                        "selinux_enforcing": True,
                        "uses_netlink_generic": True,
                        "driver_requires_cap_net_admin": False,
                        "has_verified_binder_bridge": False,
                        "attacker_is_untrusted_app": True,
                    },
                )
                item = dy_nl.apply_to_finding(item)
                po_dict = item.get("proof_oracle") or {}
                po_status = dy_nl.status

        if po_status in REFUTING_ORACLE_STATUSES:
            flags.append(f"proof_oracle:{po_status.lower()}")
            rationale_bits.append(str(po_dict.get("rationale") or f"Refuted by mathematical proof oracle ({po_status})."))
        elif po_status == "SAT_WITNESS":
            flags.append("proof_oracle:sat_witness_present")

        # ------------------------------------------------------------------
        # Gate 5: RFC/ABNF Parser-Lenience vs. Exploitable Downstream Sink
        #         (Precedent: HackerOne Ruby #4246031 URI.parse / MailTo)
        # ------------------------------------------------------------------
        ps_v: ParserSinkVerdict = ParserSpecVsSinkGate.evaluate(item, program_meta)
        parser_hardening_blocked = False
        if ps_v.verdict != VERDICT_NOT_APPLICABLE:
            flags.append(f"parser_sink:{ps_v.verdict.lower()}")
            if ps_v.verdict == VERDICT_DOWNSTREAM_MITIGATED:
                if not po_status:
                    dy_ps = ProofOracleSuite.verify_dolev_yao_protocol(
                        "parser_downstream_sink_reachability",
                        params={
                            "parser_preserves_ctl": True,
                            "has_downstream_sink": True,
                            "downstream_sink_sanitizes_ctl": True,
                            "grants_capability_beyond_api_design": ps_v.grants_capability_beyond_api_design,
                            "sink_crosses_trust_boundary": True,
                        },
                    )
                    item = dy_ps.apply_to_finding(item)
                    po_dict = item.get("proof_oracle") or {}
                    po_status = dy_ps.status
                    if po_status in REFUTING_ORACLE_STATUSES:
                        flags.append(f"proof_oracle:{po_status.lower()}")
                rationale_bits.append(ps_v.rationale)
            elif ps_v.verdict in (VERDICT_SPEC_NO_SINK, VERDICT_NO_CAPABILITY_DELTA):
                parser_hardening_blocked = True
                rationale_bits.append(ps_v.rationale)

        # Refresh epistemic metadata cleanly (preserves monotonic REFUTED & hard LLM cap)
        item = attach_epistemic_metadata(item)
        ep_status = str(item.get("epistemic_status") or EpistemicStatus.UNRESOLVED.value).upper()

        # ------------------------------------------------------------------
        # Synthesize Unified Lossless Accuracy Tier
        # ------------------------------------------------------------------
        if ep_status == EpistemicStatus.REFUTED.value or po_status in REFUTING_ORACLE_STATUSES:
            tier = TIER_REFUTED_INACCURATE
            rec_action = "github_hardening_pr" if po_status == STATUS_NON_INTERFERING else "refuted_do_not_escalate"
        elif bundled_gem_blocked or (asset_verdict is not None and asset_verdict.verdict == "ASSET_BUNDLED_GEM_OUT_OF_SCOPE"):
            tier = TIER_HARDENING_OR_NON_BOUNDARY
            rec_action = "upstream_github_security_advisory"
        elif not crosses_boundary or not actively_maintained or not asset_in_scope or dos_filtered or parser_hardening_blocked:
            tier = TIER_HARDENING_OR_NON_BOUNDARY
            rec_action = "github_hardening_pr"
        elif ev_v.is_eligible and ep_status == EpistemicStatus.PROVEN_RUNTIME.value:
            tier = TIER_HIGH_ACCURACY_VERIFIED
            rec_action = "verified_actionable"
        else:
            tier = TIER_ACTIONABLE_NEEDS_RUNTIME_PROOF
            rec_action = ev_v.recommended_route.lower()

        if not rationale_bits:
            rationale_bits.append(ev_v.rationale)

        gate_res = ScanAccuracyResult(
            accuracy_tier=tier,
            crosses_trust_boundary=crosses_boundary,
            evidence_standard_met=bool(ev_v.is_eligible),
            asset_actively_maintained=actively_maintained,
            dos_filtered=dos_filtered,
            proof_oracle_status=po_status or "NOT_RUN",
            parser_sink_verdict=ps_v.verdict,
            accuracy_flags=flags,
            recommended_action=rec_action,
            rationale="; ".join(b for b in rationale_bits if b)[:500],
        )

        item["scan_accuracy_gate"] = gate_res.to_dict()
        item["accuracy_tier"] = tier
        item["stride_boundary_verdict"] = stride_v.verdict
        item["evidence_standard_verdict"] = ev_v.to_dict()
        item["parser_sink_verdict"] = ps_v.to_dict()
        return item

    @classmethod
    def apply_to_findings(
        cls,
        findings: Sequence[Dict[str, Any]],
        *,
        target_root: Optional[str] = None,
        program_meta: Optional[Dict[str, Any]] = None,
        policy_text: str = "",
    ) -> Dict[str, Any]:
        """
        Losslessly evaluates all findings from any RFCHunt scan.
        Guarantees `len(out_findings) == len(findings)` (`dropped_count == 0`).
        """
        stride_model: Optional[Dict[str, Any]] = None
        asset_verdict: Optional[AssetScopeVerdict] = None

        if target_root and os.path.isdir(str(target_root)):
            try:
                tm_spec = DynamicStrideThreatEngine.extract_target_threat_model_spec(
                    str(target_root),
                    policy_text=policy_text,
                )
                stride_model = {"target_threat_model_spec": tm_spec.to_dict()}
            except Exception:
                stride_model = None
            try:
                asset_verdict = AssetScopeGate.evaluate_asset(
                    Path(target_root),
                    program_meta=program_meta,
                )
            except Exception:
                asset_verdict = None

        evaluated: List[Dict[str, Any]] = []
        tier_counts = {
            TIER_HIGH_ACCURACY_VERIFIED: 0,
            TIER_ACTIONABLE_NEEDS_RUNTIME_PROOF: 0,
            TIER_HARDENING_OR_NON_BOUNDARY: 0,
            TIER_REFUTED_INACCURATE: 0,
        }

        parser_spec_hardening_cnt = 0
        for f in findings:
            enriched = cls.evaluate_finding(
                f,
                stride_model=stride_model,
                asset_verdict=asset_verdict,
                program_meta=program_meta,
                policy_text=policy_text,
            )
            evaluated.append(enriched)
            t = str(enriched.get("accuracy_tier") or TIER_ACTIONABLE_NEEDS_RUNTIME_PROOF)
            tier_counts[t] = tier_counts.get(t, 0) + 1
            ps_code = str((enriched.get("parser_sink_verdict") or {}).get("verdict") or "")
            if ps_code in (VERDICT_SPEC_NO_SINK, VERDICT_NO_CAPABILITY_DELTA):
                parser_spec_hardening_cnt += 1

        total = len(evaluated)
        actionable_cnt = tier_counts[TIER_HIGH_ACCURACY_VERIFIED] + tier_counts[TIER_ACTIONABLE_NEEDS_RUNTIME_PROOF]
        noise_filtered_cnt = tier_counts[TIER_HARDENING_OR_NON_BOUNDARY] + tier_counts[TIER_REFUTED_INACCURATE]

        return {
            "findings": evaluated,
            "summary": {
                "total_evaluated": total,
                "dropped_count": 0,  # Hard zero-skip invariant
                "tier_counts": tier_counts,
                "actionable_count": actionable_cnt,
                "non_boundary_or_refuted_count": noise_filtered_cnt,
                "parser_spec_hardening_count": parser_spec_hardening_cnt,
                "asset_scope_verdict": asset_verdict.to_dict() if asset_verdict else None,
            },
        }


__all__ = [
    "ScanAccuracyGate",
    "ScanAccuracyResult",
    "TIER_ACTIONABLE_NEEDS_RUNTIME_PROOF",
    "TIER_HARDENING_OR_NON_BOUNDARY",
    "TIER_HIGH_ACCURACY_VERIFIED",
    "TIER_REFUTED_INACCURATE",
]
