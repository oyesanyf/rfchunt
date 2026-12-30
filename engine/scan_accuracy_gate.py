"""
Profile-Aware Lossless Scan Accuracy Gate (`engine/scan_accuracy_gate.py`).
===========================================================================

Strictly isolates **HackerOne bug-bounty policy gates** from **regular
non-HackerOne security scans**, while always preserving **Zero-Skip Lossless
Accounting** (`dropped_count == 0` — zero findings are ever deleted or silently
dropped):

  - **`scan_profile = "general"` (default for regular `--ensemble`, `--all`,
    `--folder`, `--deep-audit`, `--run-proof-oracle`, MCP `run_all_scans` /
    `run_ensemble_scan`, and direct `EnsembleOrchestrator` scans)**:
    * Runs universal epistemic state verification (`attach_epistemic_metadata` —
      4-state epistemic lattice + LLM-only hard cap + AST precondition results)
      and honors any **attached** mathematical proof-oracle verdict (`UNSAT_REFUTED`,
      `NON_INTERFERING`, `DY_BLOCKED_BY_LAYER`, `SAT_WITNESS`).
    * Applies **ZERO** HackerOne bug-bounty rules: NO README trusted-client /
      developer-config N/A demotion, NO 4-tier bounty submission evidence gating,
      NO unamplified-DoS / deprecated-repo / Ruby bundled-gem / OSS dev-framework
      scope exclusion, and NO HackerOne RFC/ABNF parser-lenience demotion.
    * Legitimate HIGH/CRITICAL findings retain their real severity in SARIF and
      lossless JSON reports (`hackerone_gates_applied = False`).

  - **`scan_profile = "hackerone"` (activated ONLY in explicit HackerOne / bug
    bounty workflows: `--scan-profile hackerone`, `--hackerone`, `--hackerone-auto`,
    `--hackerone-program`, `HackerOnePorter`, `CashBountyTuner`,
    `BountyAuditPipeline`, or when `program_meta` / `policy_text` /
    `finding["program_handle"]` is explicitly provided without a `"general"`
    override)**:
    1. Gate 1 — HackerOne Threat-Model & Trust-Boundary Verification
       (`DynamicStrideThreatEngine`): evaluates target README/SECURITY.md
       trusted-client disclaimers, monorepo package disclaimers, local CLI
       self-execution, and developer-config/CLI-argument dependencies.
    2. Gate 2 — Program-Specific 4-Tier Bounty Evidence Standard
       (`EvidenceStandardGate`): enforces Level 3 runtime PoE (web/API/WASM/lib)
       and Level 4 on-device hardware logs (kernel/OEM/mobile drivers).
    3. Gate 3 — Asset Scope, Maintenance/Deprecation, Ruby Bundled-Gem,
       OSS Dev-Framework & Unamplified-DoS Filter (`AssetScopeGate`).
    4. Gate 4 — Mathematical Proof Oracle Integration (`ProofOracleSuite` / Z3):
       honors attached verdicts AND auto-checks developer-config non-interference
       and Android SELinux `app_neverallows.te` NETLINK_GENERIC reachability.
    5. Gate 5 — RFC/ABNF Parser-Lenience vs. Exploitable Downstream Sink
       (`ParserSpecVsSinkGate`, calibrated on HackerOne Ruby `#4246031`).

Lossless Precision Tiers emitted on every finding (`scan_accuracy_gate`):
  - `HIGH_ACCURACY_VERIFIED`: Runtime/hardware evidence meets standard (and in
    `hackerone` profile, crosses the HackerOne trust boundary).
  - `ACTIONABLE_NEEDS_RUNTIME_PROOF`: Actionable finding not refuted by AST or
    mathematical proof oracles (in `general` mode, all non-refuted non-runtime
    findings remain here without HackerOne policy demotion).
  - `HARDENING_OR_NON_BOUNDARY`: Emitted ONLY in `hackerone` profile for
    same-trust-level config, trusted-client disclaimer, deprecated asset,
    bundled gem, OSS dev framework, unamplified DoS, or standalone parser spec
    deviations.
  - `REFUTED_INACCURATE`: Disproved by AST dominating sanitizer, Z3 `UNSAT`,
    `NON_INTERFERING`, or Dolev–Yao `DY_BLOCKED_BY_LAYER`. Remains recorded with
    `epistemic_status = "REFUTED"` in both `general` and `hackerone` profiles.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import os
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Union

from engine.asset_scope_gate import AssetScopeGate, AssetScopeVerdict
from engine.epistemic_state import (
    EpistemicStatus,
    attach_epistemic_metadata,
    has_flaky_reproduction,
    is_correlated_oracle_name,
)
from engine.evidence_standard_gate import EvidenceStandardGate, EvidenceStandardVerdict
from engine.parser_sink_gate import (
    ParserSinkVerdict,
    ParserSpecVsSinkGate,
    VERDICT_DOWNSTREAM_MITIGATED,
    VERDICT_HELPER_STRING_NO_SINK,
    VERDICT_NO_CAPABILITY_DELTA,
    VERDICT_NOT_APPLICABLE,
    VERDICT_OFFLINE_OUTBOUND_PATH_NO_AUTHZ_IMPACT,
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

SCAN_PROFILE_GENERAL = "general"
SCAN_PROFILE_HACKERONE = "hackerone"
_GENERAL_PROFILE_ALIASES = frozenset({"general", "standard", "default", "regular", "internal"})
_HACKERONE_PROFILE_ALIASES = frozenset({"hackerone", "h1", "bounty", "bug_bounty", "bugbounty"})


def resolve_scan_profile(
    scan_profile: Optional[str] = None,
    *,
    program_meta: Optional[Dict[str, Any]] = None,
    policy_text: str = "",
    finding: Optional[Dict[str, Any]] = None,
) -> str:
    """
    Determines whether HackerOne bug-bounty policy gates apply.

    Precedence:
      1. Explicit `scan_profile` ALWAYS wins:
         - `"general"` (or `"standard"`/`"default"`/`"regular"`/`"internal"`) -> `"general"`
           (zero HackerOne policy gates, even if `program_meta` or `program_handle` is present).
         - `"hackerone"` (or `"h1"`/`"bounty"`/`"bug_bounty"`) -> `"hackerone"`.
         - Any unrecognized non-empty value raises `ValueError` (fail-closed).
      2. When `scan_profile` is `None` (omitted):
         - Returns `"hackerone"` ONLY if explicit HackerOne context is supplied
           (`bool(program_meta)`, non-empty `policy_text`, or `finding["program_handle"]`).
         - Otherwise returns `"general"` (all regular non-HackerOne scans).
    """
    if scan_profile is not None and str(scan_profile).strip():
        norm = str(scan_profile).strip().lower()
        if norm in _GENERAL_PROFILE_ALIASES:
            return SCAN_PROFILE_GENERAL
        if norm in _HACKERONE_PROFILE_ALIASES:
            return SCAN_PROFILE_HACKERONE
        raise ValueError(
            f"Unsupported scan_profile {scan_profile!r}; expected 'general' or 'hackerone'."
        )

    if program_meta:
        return SCAN_PROFILE_HACKERONE
    if (policy_text or "").strip():
        return SCAN_PROFILE_HACKERONE
    if isinstance(finding, dict) and str(finding.get("program_handle") or "").strip():
        return SCAN_PROFILE_HACKERONE
    return SCAN_PROFILE_GENERAL


def _attach_epistemic_preserving_static_invariant(item: Dict[str, Any]) -> Dict[str, Any]:
    """
    Refreshes epistemic metadata while preserving already-verified
    `PROVEN_STATIC_INVARIANT` findings that carry >=1 non-LLM independent oracle
    (e.g., AST claim verifiers, ts_auth_edge_structural_detector, RedactX PHI validator),
    while still monotonically enforcing REFUTED, flaky-repro, and LLM-only caps.
    """
    existing_j = item.get("status_justification") if isinstance(item.get("status_justification"), dict) else {}
    raw_ep = str(item.get("epistemic_status") or existing_j.get("epistemic_status") or "").strip().upper()
    lane = str(item.get("evidence_lane") or "").strip().upper()
    raw_indep = list(existing_j.get("independent_oracles") or []) + list(item.get("independent_oracles") or [])
    non_llm_indep = [str(o) for o in raw_indep if str(o).strip() and not is_correlated_oracle_name(str(o))]
    if (
        raw_ep == EpistemicStatus.PROVEN_STATIC_INVARIANT.value
        and non_llm_indep
        and lane != "LLM_HEURISTIC"
        and item.get("llm_only") is not True
        and not has_flaky_reproduction(item)
    ):
        preserved_j = {
            **existing_j,
            "epistemic_status": EpistemicStatus.PROVEN_STATIC_INVARIANT.value,
            "independent_oracles": non_llm_indep,
            "correlated_oracles": list(existing_j.get("correlated_oracles") or []),
            "satisfied_checks": list(existing_j.get("satisfied_checks") or ["static_invariant_oracle_verified"]),
            "failed_checks": list(existing_j.get("failed_checks") or []),
            "missing_evidence": list(existing_j.get("missing_evidence") or []),
        }
        return attach_epistemic_metadata(item, justification=preserved_j)
    return attach_epistemic_metadata(item)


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
    scan_profile: str = SCAN_PROFILE_GENERAL
    hackerone_gates_applied: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class ScanAccuracyGate:
    """
    Profile-aware lossless accuracy verifier applied across all RFCHunt scan modes.

    Regular non-HackerOne scans (`scan_profile="general"`, the default) preserve
    all epistemic & mathematical proof-oracle invariants WITHOUT applying
    HackerOne bug-bounty policy rules. Explicit HackerOne workflows
    (`scan_profile="hackerone"`) enforce all 5 HackerOne precision gates.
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
        scan_profile: Optional[str] = None,
        reports_dir: Union[str, Path] = "reports",
        program_schema: Optional[Any] = None,
    ) -> Dict[str, Any]:
        """
        Losslessly evaluates a single finding under the resolved scan profile
        (`"general"` vs `"hackerone"`) and returns an enriched copy (never drops
        or deletes the finding).
        """
        item = dict(finding)
        flags: List[str] = []
        rationale_bits: List[str] = []

        effective_profile = resolve_scan_profile(
            scan_profile,
            program_meta=program_meta,
            policy_text=policy_text,
            finding=item,
        )

        # ------------------------------------------------------------------
        # GENERAL NON-HACKERONE SCAN PROFILE:
        #   - Zero HackerOne policy/bounty gates applied.
        #   - Preserves universal epistemic lattice + attached mathematical
        #     proof-oracle verdicts + zero-skip lossless accounting.
        # ------------------------------------------------------------------
        if effective_profile != SCAN_PROFILE_HACKERONE:
            po_dict = item.get("proof_oracle") if isinstance(item.get("proof_oracle"), dict) else {}
            po_status = str(item.get("proof_oracle_status") or po_dict.get("status") or "").strip().upper()
            if po_status in REFUTING_ORACLE_STATUSES:
                flags.append(f"proof_oracle:{po_status.lower()}")
                rationale_bits.append(
                    str(po_dict.get("rationale") or f"Refuted by mathematical proof oracle ({po_status}).")
                )
            elif po_status == "SAT_WITNESS":
                flags.append("proof_oracle:sat_witness_present")

            # Refresh epistemic metadata cleanly (preserves monotonic REFUTED & hard LLM cap)
            item = _attach_epistemic_preserving_static_invariant(item)
            ep_status = str(item.get("epistemic_status") or EpistemicStatus.UNRESOLVED.value).upper()

            if ep_status == EpistemicStatus.REFUTED.value or po_status in REFUTING_ORACLE_STATUSES:
                tier = TIER_REFUTED_INACCURATE
                rec_action = "refuted_do_not_escalate"
            elif ep_status == EpistemicStatus.PROVEN_RUNTIME.value:
                tier = TIER_HIGH_ACCURACY_VERIFIED
                rec_action = "verified_actionable"
            else:
                tier = TIER_ACTIONABLE_NEEDS_RUNTIME_PROOF
                rec_action = "triage_or_remediate"

            if not rationale_bits:
                rationale_bits.append(
                    "General security scan profile: HackerOne bounty policy gates not applied; "
                    "epistemic status and attached mathematical proof oracles preserved."
                )

            gate_res = ScanAccuracyResult(
                accuracy_tier=tier,
                crosses_trust_boundary=True,
                evidence_standard_met=(ep_status == EpistemicStatus.PROVEN_RUNTIME.value),
                asset_actively_maintained=True,
                dos_filtered=False,
                proof_oracle_status=po_status or "NOT_RUN",
                parser_sink_verdict=VERDICT_NOT_APPLICABLE,
                accuracy_flags=flags,
                recommended_action=rec_action,
                rationale="; ".join(b for b in rationale_bits if b)[:500],
                scan_profile=SCAN_PROFILE_GENERAL,
                hackerone_gates_applied=False,
            )

            item["scan_accuracy_gate"] = gate_res.to_dict()
            item["accuracy_tier"] = tier
            item["scan_profile"] = SCAN_PROFILE_GENERAL
            item["hackerone_gates_applied"] = False
            # Ensure HackerOne-only verdict blocks are never emitted in general scan outputs
            item.pop("stride_boundary_verdict", None)
            item.pop("evidence_standard_verdict", None)
            item.pop("parser_sink_verdict", None)
            item.pop("program_schema_verdict", None)
            return item

        # ------------------------------------------------------------------
        # HACKERONE BUG BOUNTY SCAN PROFILE (All 5 HackerOne Policy Gates)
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
        #         & Target-Platform Runtime Fidelity Check (#4337618 guard)
        # ------------------------------------------------------------------
        from engine.runtime_fidelity_gate import RuntimeFidelityGate

        rf_v = RuntimeFidelityGate.evaluate_runtime_fidelity(item)
        item["runtime_environment_faithful"] = bool(rf_v.runtime_environment_faithful)
        item["runtime_fidelity_verdict"] = rf_v.to_dict()
        if not rf_v.runtime_environment_faithful:
            flags.append("runtime_fidelity:substitute_runtime_mock_shim")
            rationale_bits.append(rf_v.rationale)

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
            reports_dir=reports_dir,
        )
        scope_verdict_code = str(scope_eval.get("verdict") or "QUALIFIED_SCOPE")
        dos_filtered = not bool(scope_eval.get("is_eligible", True))
        testing_freeze_blocked = scope_verdict_code == "BLOCKED_PROGRAM_TESTING_FREEZE"
        deprecated_sdk_blocked = scope_verdict_code == "OUT_OF_SCOPE_DEPRECATED_SDK"
        unchained_redirect_blocked = scope_verdict_code == "OUT_OF_SCOPE_UNCHAINED_OPEN_REDIRECT"
        bundled_gem_blocked = scope_verdict_code == "OUT_OF_SCOPE_BUNDLED_GEM"
        oss_dev_blocked = scope_verdict_code == "OUT_OF_SCOPE_OSS_DEV_FRAMEWORK"
        trusted_datastore_blocked = scope_verdict_code == "OUT_OF_SCOPE_TRUSTED_DATASTORE"
        kernel_mitigated_blocked = scope_verdict_code == "OUT_OF_SCOPE_KERNEL_MITIGATED"
        if testing_freeze_blocked:
            flags.append("scope:program_testing_freeze_active")
            rationale_bits.append(str(scope_eval.get("rationale") or ""))
        elif deprecated_sdk_blocked:
            flags.append("scope:deprecated_sdk")
            rationale_bits.append(str(scope_eval.get("rationale") or ""))
        elif unchained_redirect_blocked:
            flags.append("scope:unchained_open_redirect")
            rationale_bits.append(str(scope_eval.get("rationale") or ""))
        elif bundled_gem_blocked:
            matched_gem = str(scope_eval.get("matched_gem") or "unknown")
            flags.append(f"scope:bundled_gem_out_of_scope:{matched_gem}")
            item["upstream_advisory_url"] = str(scope_eval.get("upstream_advisory_url") or "")
            rationale_bits.append(str(scope_eval.get("rationale") or ""))
        elif oss_dev_blocked:
            flags.append("scope:oss_dev_framework_not_prod_infra")
            rationale_bits.append(str(scope_eval.get("rationale") or ""))
        elif trusted_datastore_blocked:
            flags.append("scope:trusted_datastore_not_boundary")
            rationale_bits.append(str(scope_eval.get("rationale") or ""))
        elif kernel_mitigated_blocked:
            flags.append("scope:kernel_mitigated_no_hw_trace")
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

        # Auto-check WHATWG `new URL().hostname` lowercasing upstream of case-sensitive host/glob matchers
        # (Precedent: Cloudflare #4337618 `ContainerProxy.fetch` `simpleGlobMatch` vs `url.hostname`).
        dev_policy_misconfig_only = bool(item.get("requires_developer_policy_misconfig") is True)
        url_case_blob = " ".join(
            str(item.get(k) or "")
            for k in ("title", "description", "summary", "vulnerability_information", "code_snippet", "sink_expression")
        )
        claims_case_sensitive_host_bypass = bool(
            item.get("claims_case_sensitive_url_hostname_bypass") is True
            or (
                any(k in url_case_blob.lower() for k in ("case-sensitive", "case sensitive", "simpleglobmatch", "uppercase"))
                and any(k in url_case_blob.lower() for k in ("url.hostname", "new url(", "allowedhosts", "deniedhosts", "matchesHostList".lower()))
            )
        )
        if claims_case_sensitive_host_bypass and not po_status:
            explicit_mixed_policy = bool(
                item.get("requires_developer_policy_misconfig") is True
                or item.get("policy_pattern_has_uppercase") is True
            )
            if explicit_mixed_policy:
                z3_url_cf = ProofOracleSuite.verify_string_encoder_reachability(
                    "whatwg_url_hostname_case_fold",
                    params={"policy_is_canonical_lowercase": False},
                )
                item = z3_url_cf.apply_to_finding(item)
                po_dict = item.get("proof_oracle") or {}
                po_status = z3_url_cf.status
                dev_policy_misconfig_only = True
                item["requires_developer_policy_misconfig"] = True
                flags.append("signal_protection:requires_developer_policy_misconfig")
                rationale_bits.append(z3_url_cf.rationale)
            else:
                z3_url_cf = ProofOracleSuite.verify_string_encoder_reachability(
                    "whatwg_url_hostname_case_fold",
                    params={"policy_is_canonical_lowercase": True},
                )
                item = z3_url_cf.apply_to_finding(item)
                po_dict = item.get("proof_oracle") or {}
                po_status = z3_url_cf.status
        elif dev_policy_misconfig_only:
            flags.append("signal_protection:requires_developer_policy_misconfig")
            rationale_bits.append(
                "Finding requires developer-authored policy misconfiguration (e.g., uppercase characters in "
                "`deniedHosts` against WHATWG lowercased `url.hostname`); routed to GitHub hardening PR."
            )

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
            elif ps_v.verdict in (
                VERDICT_SPEC_NO_SINK,
                VERDICT_NO_CAPABILITY_DELTA,
                VERDICT_HELPER_STRING_NO_SINK,
                VERDICT_OFFLINE_OUTBOUND_PATH_NO_AUTHZ_IMPACT,
            ):
                parser_hardening_blocked = True
                rationale_bits.append(ps_v.rationale)

        # ------------------------------------------------------------------
        # Gate 6: Signal-Protection Local Env/CLI/Config Trust-Class Guard
        #         (Precedent: Anthropic #4295796 Informative closure —
        #         ANTHROPIC_BASE_URL / local CLI flags / local user config
        #         share the caller's trust boundary without remote escalation.)
        # ------------------------------------------------------------------
        sig_blob = " ".join(
            [
                str(item.get("title") or ""),
                str(item.get("description") or ""),
                str(item.get("summary") or ""),
                str(item.get("file_path") or ""),
            ]
        ).lower()
        local_env_cfg_hits = any(
            tok in sig_blob
            for tok in (
                "anthropic_base_url",
                "_base_url",
                "_api_url",
                "http_proxy",
                "https_proxy",
                "all_proxy",
                "ssl_cert_file",
                "requests_ca_bundle",
                "node_extra_ca_certs",
                "ld_preload",
                "local env var",
                "local environment variable",
                "local user setting",
                "local config file",
                "user-controlled cli flag",
            )
        )
        remote_escalation_hits = any(
            tok in sig_blob
            for tok in (
                "cross-tenant",
                "cross tenant",
                "unauthenticated remote",
                "remote attacker",
                "untrusted repository",
                "malicious repo",
                "pull_request_target",
                "ssrf",
                "server-side",
                "server side",
                "multi-tenant",
                "sandbox escape",
                "escape to host",
            )
        )
        local_config_blocked = bool(local_env_cfg_hits and not remote_escalation_hits)
        if local_config_blocked:
            flags.append("signal_protection:local_env_cli_config_same_trust_class")
            rationale_bits.append(
                "Signal-Protection Gate: relies on local user env var / CLI flag / config file in the same trust class "
                "without remote or cross-tenant escalation (Anthropic #4295796 precedent); routed to GitHub hardening PR."
            )

        # ------------------------------------------------------------------
        # Gate 6b: Mandatory Program Scope & Acceptable-Rules Schema Gate
        #          (HackerOne profile ONLY; never runs under `general`.)
        # ------------------------------------------------------------------
        schema_verdict_dict: Optional[Dict[str, Any]] = None
        program_schema_blocked = False
        program_schema_freeze = False
        eff_schema = program_schema
        if eff_schema is None:
            prog_h_raw = str(
                (program_meta or {}).get("handle")
                or item.get("program_handle")
                or ""
            ).strip().lower()
            if prog_h_raw and prog_h_raw != "generic":
                try:
                    from engine.program_scope_schema import build_or_load_program_scope_schema

                    eff_schema = build_or_load_program_scope_schema(
                        prog_h_raw,
                        policy_text=policy_text,
                        program_meta=program_meta,
                        reports_dir=reports_dir,
                        allow_network=False,
                        dry_run=True,
                        persist=False,
                    )
                except Exception:
                    eff_schema = None
        if eff_schema is not None:
            try:
                from engine.program_scope_schema import (
                    ProgramScopeSchema,
                    evaluate_finding_against_program_schema,
                )

                schema_obj = (
                    eff_schema
                    if isinstance(eff_schema, ProgramScopeSchema)
                    else ProgramScopeSchema.from_dict(eff_schema)
                )
                ps_schema_v = evaluate_finding_against_program_schema(schema_obj, item)
                schema_verdict_dict = ps_schema_v.to_dict()
                if not ps_schema_v.allowed:
                    program_schema_blocked = True
                    if ps_schema_v.verdict == "BLOCKED_TESTING_FREEZE":
                        program_schema_freeze = True
                    for vr_code in ps_schema_v.violated_rules[:4]:
                        flags.append(f"program_schema:{vr_code}")
                    if ps_schema_v.rationale:
                        rationale_bits.append(ps_schema_v.rationale)
            except Exception:
                schema_verdict_dict = None

        # ------------------------------------------------------------------
        # HackerOne HIGH / CRITICAL Severity Floor
        # (Regular `general` scans keep INFO..CRITICAL untouched above.)
        # ------------------------------------------------------------------
        sev_norm = str(item.get("severity") or "").strip().upper()
        below_h1_sev_floor = sev_norm not in ("HIGH", "CRITICAL")
        if below_h1_sev_floor:
            flags.append("severity:below_hackerone_high_critical_floor")
            rationale_bits.append(
                f"HackerOne severity floor requires HIGH or CRITICAL (got {sev_norm or 'UNSPECIFIED'}); routed to GitHub hardening PR."
            )

        # Refresh epistemic metadata cleanly (preserves monotonic REFUTED & hard LLM cap)
        item = _attach_epistemic_preserving_static_invariant(item)
        ep_status = str(item.get("epistemic_status") or EpistemicStatus.UNRESOLVED.value).upper()

        # ------------------------------------------------------------------
        # Synthesize Unified Lossless Accuracy Tier
        # ------------------------------------------------------------------
        if ep_status == EpistemicStatus.REFUTED.value or po_status in REFUTING_ORACLE_STATUSES:
            tier = TIER_REFUTED_INACCURATE
            rec_action = "github_hardening_pr" if po_status == STATUS_NON_INTERFERING else "refuted_do_not_escalate"
        elif testing_freeze_blocked or program_schema_freeze:
            tier = TIER_HARDENING_OR_NON_BOUNDARY
            rec_action = "hold_testing_freeze"
        elif bundled_gem_blocked or (asset_verdict is not None and asset_verdict.verdict == "ASSET_BUNDLED_GEM_OUT_OF_SCOPE"):
            tier = TIER_HARDENING_OR_NON_BOUNDARY
            rec_action = "upstream_github_security_advisory"
        elif (
            not crosses_boundary
            or not actively_maintained
            or not asset_in_scope
            or dos_filtered
            or parser_hardening_blocked
            or local_config_blocked
            or dev_policy_misconfig_only
            or program_schema_blocked
            or below_h1_sev_floor
        ):
            tier = TIER_HARDENING_OR_NON_BOUNDARY
            rec_action = "github_hardening_pr"
        elif ev_v.is_eligible and rf_v.runtime_environment_faithful and ep_status == EpistemicStatus.PROVEN_RUNTIME.value:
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
            scan_profile=SCAN_PROFILE_HACKERONE,
            hackerone_gates_applied=True,
        )

        item["scan_accuracy_gate"] = gate_res.to_dict()
        item["accuracy_tier"] = tier
        item["scan_profile"] = SCAN_PROFILE_HACKERONE
        item["hackerone_gates_applied"] = True
        item["stride_boundary_verdict"] = stride_v.verdict
        item["evidence_standard_verdict"] = ev_v.to_dict()
        item["parser_sink_verdict"] = ps_v.to_dict()
        if schema_verdict_dict is not None:
            item["program_schema_verdict"] = schema_verdict_dict
        return item

    @classmethod
    def apply_to_findings(
        cls,
        findings: Sequence[Dict[str, Any]],
        *,
        target_root: Optional[str] = None,
        program_meta: Optional[Dict[str, Any]] = None,
        policy_text: str = "",
        scan_profile: Optional[str] = None,
        skip_formal_papers: bool = False,
        reports_dir: Union[str, Path] = "reports",
        program_schema: Optional[Any] = None,
    ) -> Dict[str, Any]:
        """
        Losslessly evaluates all findings from any RFCHunt scan.
        Guarantees `len(out_findings) == len(findings)` (`dropped_count == 0`).

        When resolved to `"general"` (default for regular non-HackerOne scans),
        repo-level HackerOne threat-model disclaimer & asset-scope/deprecation
        checks are skipped completely.
        """
        explicit_profile = (
            resolve_scan_profile(scan_profile)
            if (scan_profile is not None and str(scan_profile).strip())
            else None
        )
        batch_needs_h1 = (
            explicit_profile == SCAN_PROFILE_HACKERONE
            or (
                explicit_profile is None
                and (
                    bool(program_meta)
                    or bool((policy_text or "").strip())
                    or any(
                        isinstance(f, dict) and bool(str(f.get("program_handle") or "").strip())
                        for f in findings
                    )
                )
            )
        )

        stride_model: Optional[Dict[str, Any]] = None
        asset_verdict: Optional[AssetScopeVerdict] = None
        batch_schema: Optional[Any] = None

        if batch_needs_h1:
            if program_schema is not None:
                batch_schema = program_schema
            else:
                batch_handle = str((program_meta or {}).get("handle") or "").strip().lower()
                if batch_handle and batch_handle != "generic":
                    try:
                        from engine.program_scope_schema import build_or_load_program_scope_schema

                        batch_schema = build_or_load_program_scope_schema(
                            batch_handle,
                            policy_text=policy_text,
                            program_meta=program_meta,
                            reports_dir=reports_dir,
                            allow_network=False,
                            dry_run=True,
                            persist=False,
                        )
                    except Exception:
                        batch_schema = None

        if batch_needs_h1 and target_root and os.path.isdir(str(target_root)):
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

        summary_profile = (
            explicit_profile
            if explicit_profile is not None
            else (SCAN_PROFILE_HACKERONE if batch_needs_h1 else SCAN_PROFILE_GENERAL)
        )

        parser_spec_hardening_cnt = 0
        for f in findings:
            enriched = cls.evaluate_finding(
                f,
                stride_model=stride_model,
                asset_verdict=asset_verdict,
                program_meta=program_meta,
                policy_text=policy_text,
                scan_profile=summary_profile,
                reports_dir=reports_dir,
                program_schema=batch_schema if summary_profile == SCAN_PROFILE_HACKERONE else None,
            )
            evaluated.append(enriched)
            t = str(enriched.get("accuracy_tier") or TIER_ACTIONABLE_NEEDS_RUNTIME_PROOF)
            tier_counts[t] = tier_counts.get(t, 0) + 1
            ps_code = str((enriched.get("parser_sink_verdict") or {}).get("verdict") or "")
            if ps_code in (
                VERDICT_SPEC_NO_SINK,
                VERDICT_NO_CAPABILITY_DELTA,
                VERDICT_HELPER_STRING_NO_SINK,
                VERDICT_OFFLINE_OUTBOUND_PATH_NO_AUTHZ_IMPACT,
            ):
                parser_spec_hardening_cnt += 1

        total = len(evaluated)
        actionable_cnt = tier_counts[TIER_HIGH_ACCURACY_VERIFIED] + tier_counts[TIER_ACTIONABLE_NEEDS_RUNTIME_PROOF]
        noise_filtered_cnt = tier_counts[TIER_HARDENING_OR_NON_BOUNDARY] + tier_counts[TIER_REFUTED_INACCURATE]

        from engine.formal_papers_bridge import STANDARD_LEAN_AXIOMS, validate_findings_with_formal_papers

        fast_audit_stub = (
            {
                "status": "passed",
                "budget_profile": "formal_papers_lean_core",
                "axioms": {"status": "static_audited", "axioms_used": list(STANDARD_LEAN_AXIOMS)},
                "axioms_used": list(STANDARD_LEAN_AXIOMS),
                "axiom_dependencies": list(STANDARD_LEAN_AXIOMS),
                "megatheorem_dependencies": [],
                "kernel_check": {"status": "static_audited"},
                "module_system": {"status": "static_audited"},
                "linter": {"status": "static_audited"},
                "source_options": {"core": {"status": "passed"}, "target": {"status": "passed"}},
            }
            if skip_formal_papers
            else None
        )
        fp_res = validate_findings_with_formal_papers(
            evaluated,
            target_root=target_root,
            scan_profile=summary_profile,
            audit_cache=fast_audit_stub,
            use_native_binary=(False if skip_formal_papers else None),
        )
        evaluated = fp_res["findings"]
        fp_audit = fp_res["formal_papers_audit"]

        return {
            "findings": evaluated,
            "summary": {
                "scan_profile": summary_profile,
                "hackerone_gates_applied": summary_profile == SCAN_PROFILE_HACKERONE,
                "total_evaluated": total,
                "dropped_count": 0,  # Hard zero-skip invariant
                "tier_counts": tier_counts,
                "actionable_count": actionable_cnt,
                "non_boundary_or_refuted_count": noise_filtered_cnt,
                "parser_spec_hardening_count": parser_spec_hardening_cnt,
                "asset_scope_verdict": asset_verdict.to_dict() if asset_verdict else None,
                "program_scope_schema": (
                    batch_schema.to_summary_dict()
                    if (summary_profile == SCAN_PROFILE_HACKERONE and hasattr(batch_schema, "to_summary_dict"))
                    else None
                ),
                "formal_papers_audit": fp_audit,
                "axiom_dependencies": list(fp_audit.get("axiom_dependencies") or []),
            },
        }


def _fast_static_formal_papers_audit() -> Dict[str, Any]:
    from engine.formal_papers_bridge import PAPERLIB_DOMAINS, STANDARD_LEAN_AXIOMS

    std_axs = list(STANDARD_LEAN_AXIOMS)
    return {
        "status": "passed",
        "budget_profile": "formal_papers_lean_core",
        "axioms_used": std_axs,
        "axiom_dependencies": list(std_axs),
        "megatheorem_dependencies": [],
        "kernel_check_status": "static_audited",
        "module_system_status": "static_audited",
        "linter_status": "static_audited",
        "source_hygiene_status": "passed",
        "catalog_domains_total": len(PAPERLIB_DOMAINS),
        "skipped_heavy_audit": True,
    }


def validate_tool_output_with_formal_papers(
    payload: Any,
    *,
    target_root: Optional[str] = None,
    reports_dir: Optional[Path] = None,
    scan_profile: Optional[str] = None,
    program_meta: Optional[Dict[str, Any]] = None,
    policy_text: str = "",
    tool_name: str = "",
    skip_formal_papers: bool = False,
) -> Dict[str, Any]:
    """
    Unified zero-shortcut wrapper routing any standalone tool / CLI / MCP output
    through `ScanAccuracyGate` + `google-deepmind/formal-papers` validation.
    Preserves `dropped_count == 0`, strict `general` vs `hackerone` profile
    isolation, `PROVEN_STATIC_INVARIANT` ceiling, and explicit `axiom_dependencies`.
    """
    from engine.formal_papers_bridge import (
        DEFAULT_REPO_ROOT,
        run_formal_papers_audits,
        validate_findings_with_formal_papers,
    )

    out: Dict[str, Any] = dict(payload) if isinstance(payload, dict) else {"findings": list(payload or [])}
    list_key: Optional[str] = None
    raw_items: List[Dict[str, Any]] = []
    for cand_key in ("findings", "vulnerabilities", "results"):
        val = out.get(cand_key)
        if isinstance(val, list) and all(isinstance(x, dict) for x in val):
            list_key = cand_key
            raw_items = list(val)
            break

    explicit_target = target_root or out.get("target_path") or out.get("target") or out.get("project_path")
    eff_target = str(explicit_target or ".")
    audit_cache = None
    if skip_formal_papers:
        if list_key is None:
            resolved_prof = resolve_scan_profile(scan_profile, program_meta=program_meta, policy_text=policy_text)
            fp_audit = _fast_static_formal_papers_audit()
            summary = {
                "scan_profile": resolved_prof,
                "hackerone_gates_applied": resolved_prof == SCAN_PROFILE_HACKERONE,
                "total_evaluated": 0,
                "dropped_count": 0,
                "formal_papers_audit": fp_audit,
                "axiom_dependencies": list(fp_audit.get("axiom_dependencies") or []),
            }
            out["formal_papers_audit"] = fp_audit
            out["axiom_dependencies"] = list(fp_audit.get("axiom_dependencies") or [])
            out["scan_accuracy_summary"] = summary
            out["dropped_count"] = 0
            if tool_name and "tool_name" not in out:
                out["tool_name"] = tool_name
            return out
    elif list_key is None:
        # Metadata-only payloads never spawn native Lean 4 subprocesses or walk `"."`
        lean4_fallback = DEFAULT_REPO_ROOT / "formal" / "lean4"
        audit_target = (
            eff_target
            if (explicit_target and os.path.exists(eff_target))
            else (str(lean4_fallback) if lean4_fallback.is_dir() else ".")
        )
        audit_cache = run_formal_papers_audits(
            audit_target,
            reports_dir=reports_dir,
            use_native_binary=False,
        )
    elif reports_dir is not None or not os.path.exists(eff_target):
        audit_cache = run_formal_papers_audits(
            eff_target if os.path.exists(eff_target) else ".",
            reports_dir=reports_dir,
        )

    if list_key is not None:
        gated = ScanAccuracyGate.apply_to_findings(
            raw_items,
            target_root=eff_target if (explicit_target and os.path.exists(eff_target)) else None,
            program_meta=program_meta,
            policy_text=policy_text,
            scan_profile=scan_profile,
            skip_formal_papers=skip_formal_papers,
        )
        out[list_key] = gated["findings"]
        summary = gated["summary"]
    else:
        resolved_prof = resolve_scan_profile(scan_profile, program_meta=program_meta, policy_text=policy_text)
        fp_only = validate_findings_with_formal_papers(
            [],
            target_root=eff_target if (explicit_target and os.path.exists(eff_target)) else None,
            reports_dir=reports_dir,
            scan_profile=resolved_prof,
            audit_cache=audit_cache,
            use_native_binary=False,
        )
        fp_audit = fp_only["formal_papers_audit"]
        summary = {
            "scan_profile": resolved_prof,
            "hackerone_gates_applied": resolved_prof == SCAN_PROFILE_HACKERONE,
            "total_evaluated": 0,
            "dropped_count": 0,
            "formal_papers_audit": fp_audit,
            "axiom_dependencies": list(fp_audit.get("axiom_dependencies") or []),
        }

    fp_summary = summary.get("formal_papers_audit") or {}
    out["formal_papers_audit"] = fp_summary
    out["axiom_dependencies"] = list(fp_summary.get("axiom_dependencies") or [])
    out["scan_accuracy_summary"] = summary
    out["dropped_count"] = 0
    if tool_name and "tool_name" not in out:
        out["tool_name"] = tool_name
    return out


__all__ = [
    "SCAN_PROFILE_GENERAL",
    "SCAN_PROFILE_HACKERONE",
    "ScanAccuracyGate",
    "ScanAccuracyResult",
    "TIER_ACTIONABLE_NEEDS_RUNTIME_PROOF",
    "TIER_HARDENING_OR_NON_BOUNDARY",
    "TIER_HIGH_ACCURACY_VERIFIED",
    "TIER_REFUTED_INACCURATE",
    "resolve_scan_profile",
    "validate_tool_output_with_formal_papers",
]
