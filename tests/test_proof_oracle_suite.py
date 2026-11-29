"""tests/test_proof_oracle_suite.py"""
from pathlib import Path
import re

from benchmarks.runtime_poes.verify_staged_with_proof_oracles import run_staged_vercel_proof_pipeline
from engine.cash_bounty_tuner import score_finding_cash_ev
from engine.ensemble_orchestrator import RESOURCE_BUDGET_PROFILES, evaluate_resource_budget
from engine.epistemic_state import EpistemicStatus, derive_epistemic_status
from engine.proof_oracle_suite import (
    ProofOracleSuite,
    STATUS_DY_BLOCKED_BY_LAYER,
    STATUS_NON_INTERFERING,
    STATUS_SAT_WITNESS,
    STATUS_UNSAT_REFUTED,
)
from mcp_server import TerminatorMCPServer


def test_technique1_smt_string_encoder_sat_and_unsat():
    # Vulnerable host-only wildcard accepts non-HTTP(S) scheme
    vuln = ProofOracleSuite.verify_string_encoder_reachability(
        "url_scheme_wildcard_bypass",
        params={"domain_suffix": ".my-site.com", "checks_http_scheme": False},
    )
    assert vuln.status == STATUS_SAT_WITNESS
    assert vuln.witness["scheme"] not in ("http", "https")
    assert vuln.witness["host"].endswith(".my-site.com")

    # Patched wildcard guard restricts to http/https -> UNSAT
    patched = ProofOracleSuite.verify_string_encoder_reachability(
        "url_scheme_wildcard_bypass",
        params={"domain_suffix": ".my-site.com", "checks_http_scheme": True},
    )
    assert patched.status == STATUS_UNSAT_REFUTED
    assert patched.is_refuted is True

    # RFC 5801 gs2_saslname_encode blocks comma injection -> UNSAT
    sasl_safe = ProofOracleSuite.verify_string_encoder_reachability(
        "sasl_gs2_encode",
        params={"encoder_applied": True, "sink_target": ","},
    )
    assert sasl_safe.status == STATUS_UNSAT_REFUTED

    # Percent-decode after guard -> SAT witness; guard after decode -> UNSAT
    dec_vuln = ProofOracleSuite.verify_string_encoder_reachability(
        "percent_decode_split", params={"decodes_after_guard": True}
    )
    dec_safe = ProofOracleSuite.verify_string_encoder_reachability(
        "percent_decode_split", params={"decodes_after_guard": False}
    )
    assert dec_vuln.status == STATUS_SAT_WITNESS
    assert ".." in dec_vuln.witness["decoded_path"]
    assert dec_safe.status == STATUS_UNSAT_REFUTED


def test_technique2_temporal_bmc_oauth_bft_and_toctou():
    # OAuth RFC 8707 empty resource fail-open (`token.ts`) vs fail-closed (`device-code.ts`)
    oauth_vuln = ProofOracleSuite.verify_temporal_state_machine(
        "oauth_rfc8707_resource_narrowing",
        params={"collapse_empty_to_undefined": True, "skip_subset_check_if_undefined": True},
    )
    oauth_safe = ProofOracleSuite.verify_temporal_state_machine(
        "oauth_rfc8707_resource_narrowing",
        params={"collapse_empty_to_undefined": False, "skip_subset_check_if_undefined": False},
    )
    assert oauth_vuln.status == STATUS_SAT_WITNESS
    assert oauth_vuln.witness["t2_token_issued_admin_resource"] is True
    assert oauth_vuln.witness["t0_user_consented_admin_resource"] is False
    assert oauth_safe.status == STATUS_UNSAT_REFUTED

    # BFT consensus undecided WAL halt vs safe
    bft_vuln = ProofOracleSuite.verify_temporal_state_machine(
        "bft_consensus_round_safety",
        params={"allow_undecided_wal_entry": True, "enforce_lock_rule": True},
    )
    bft_safe = ProofOracleSuite.verify_temporal_state_machine(
        "bft_consensus_round_safety",
        params={"allow_undecided_wal_entry": False, "enforce_lock_rule": True},
    )
    assert bft_vuln.status == STATUS_SAT_WITNESS
    assert bft_safe.status == STATUS_UNSAT_REFUTED

    # TOCTOU unpinned vs pinned dirfd
    assert ProofOracleSuite.verify_temporal_state_machine("toctou_check_use_window", params={"fd_pinned": False}).status == STATUS_SAT_WITNESS
    assert ProofOracleSuite.verify_temporal_state_machine("toctou_check_use_window", params={"fd_pinned": True}).status == STATUS_UNSAT_REFUTED


def test_technique3_relational_non_interference_separates_trust_boundaries():
    # True cross-boundary interference (`userEnvMap` overriding tenant scope)
    wf_vuln = ProofOracleSuite.verify_non_interference(
        "workflow_user_env_override",
        params={"untrusted_influences_sink": True, "sanitizer_strips_privileged_keys": False},
    )
    assert wf_vuln.status == STATUS_SAT_WITNESS
    assert wf_vuln.witness["security_sink_run1"] != wf_vuln.witness["security_sink_run2"]

    # Same-trust-level non-bug (caller-supplied SDK baseURL / CLI config) -> NON_INTERFERING
    sdk_cfg = ProofOracleSuite.verify_non_interference("caller_trusted_config_only")
    assert sdk_cfg.status == STATUS_NON_INTERFERING
    assert sdk_cfg.is_refuted is True

    # SafeBuffer byte mutation vs cleared html_safe?
    assert ProofOracleSuite.verify_non_interference("safe_buffer_byte_mutation", params={"mutation_clears_html_safe": False}).status == STATUS_SAT_WITNESS
    assert ProofOracleSuite.verify_non_interference("safe_buffer_byte_mutation", params={"mutation_clears_html_safe": True}).status == STATUS_NON_INTERFERING

    # Confidentiality leak vs constant output
    assert ProofOracleSuite.verify_non_interference("confidentiality_secret_leak", params={"secret_leaks_to_output": True}).status == STATUS_SAT_WITNESS
    assert ProofOracleSuite.verify_non_interference("confidentiality_secret_leak", params={"secret_leaks_to_output": False}).status == STATUS_NON_INTERFERING


def test_technique4_differential_equivalence_sat_and_unsat():
    dup_vuln = ProofOracleSuite.verify_differential_equivalence(
        "duplicate_query_param_first_vs_last", params={"reject_duplicate_keys": False}
    )
    dup_safe = ProofOracleSuite.verify_differential_equivalence(
        "duplicate_query_param_first_vs_last", params={"reject_duplicate_keys": True}
    )
    assert dup_vuln.status == STATUS_SAT_WITNESS
    assert dup_vuln.witness["interpret_a"] != dup_vuln.witness["interpret_b"]
    assert dup_safe.status == STATUS_UNSAT_REFUTED

    ows_vuln = ProofOracleSuite.verify_differential_equivalence(
        "http_connection_ows_split", params={"uses_rfc9110_strip": False}
    )
    ows_safe = ProofOracleSuite.verify_differential_equivalence(
        "http_connection_ows_split", params={"uses_rfc9110_strip": True}
    )
    assert ows_vuln.status == STATUS_SAT_WITNESS
    assert ows_vuln.witness["connection_header"] == "close,x-internal-auth"
    assert ows_safe.status == STATUS_UNSAT_REFUTED

    cdn_vuln = ProofOracleSuite.verify_differential_equivalence(
        "cdn_wildcard_vs_origin_guard", params={"cdn_normalizes_before_match": False}
    )
    cdn_safe = ProofOracleSuite.verify_differential_equivalence(
        "cdn_wildcard_vs_origin_guard", params={"cdn_normalizes_before_match": True}
    )
    assert cdn_vuln.status == STATUS_SAT_WITNESS
    assert cdn_safe.status == STATUS_UNSAT_REFUTED


def test_technique5_bitvec_bounds_and_level4_hardware_cap():
    overrun = ProofOracleSuite.verify_memory_bounds_aliasing(
        "c_buffer_concat_overrun", params={"dst_cap": 256, "max_a": 255, "max_b": 64, "bounds_checked": False}
    )
    assert overrun.status == STATUS_SAT_WITNESS
    assert overrun.witness["overflow_bytes"] > 0

    overrun_safe = ProofOracleSuite.verify_memory_bounds_aliasing(
        "c_buffer_concat_overrun", params={"dst_cap": 256, "bounds_checked": True}
    )
    assert overrun_safe.status == STATUS_UNSAT_REFUTED

    wasi_wrap = ProofOracleSuite.verify_memory_bounds_aliasing(
        "wasi_alloc_mul_wraparound", params={"elem_size": 16, "checked_mul": False}
    )
    assert wasi_wrap.status == STATUS_SAT_WITNESS
    assert wasi_wrap.witness["actual_64bit_bytes"] > wasi_wrap.witness["limit_bytes"]
    assert ProofOracleSuite.verify_memory_bounds_aliasing("wasi_alloc_mul_wraparound", params={"checked_mul": True}).status == STATUS_UNSAT_REFUTED

    uninit = ProofOracleSuite.verify_memory_bounds_aliasing(
        "slice_uninit_or_overlap", params={"struct_size": 32, "initialized_bytes": 21, "zero_initialized": False}
    )
    assert uninit.status == STATUS_SAT_WITNESS
    assert uninit.witness["leaked_bytes_per_event"] == 11
    assert ProofOracleSuite.verify_memory_bounds_aliasing("slice_uninit_or_overlap", params={"zero_initialized": True}).status == STATUS_UNSAT_REFUTED

    # Critical invariant: even with a Z3 BitVec SAT witness, an OPPO kernel bug
    # lacking Level 4 physical hardware logs is STILL blocked from bounty queue!
    kernel_finding = overrun.apply_to_finding({
        "title": "Oplus io_metrics Kernel Driver (procfs.c): BSS Overrun",
        "file_path": "drivers/misc/oplus/io_metrics/procfs.c",
        "program_handle": "oppo_bbp",
        "severity": "HIGH",
    })
    ev = score_finding_cash_ev(
        kernel_finding,
        program_meta={"handle": "oppo_bbp", "min_evidence_standard": 4, "offers_bounties": True},
        dry_run=True,
    )
    assert ev.recommended_route == "GITHUB_HARDENING_PR"
    assert ev.target_ticket_state == "hardening_pr_only"


def test_technique6_dolev_yao_and_epistemic_bounty_integration():
    # Expo cookie-in-redirect bypasses HttpOnly -> SAT
    dy_expo = ProofOracleSuite.verify_dolev_yao_protocol(
        "auth_redirect_channel_model",
        params={"tls_enabled": True, "tls_hostname_verified": True, "appends_cookie_to_redirect_url": True, "redirect_origin_validated": False},
    )
    assert dy_expo.status == STATUS_SAT_WITNESS
    assert dy_expo.witness["dy_steals_cookie_via_redirect_url"] is True

    # Outer layers active (TLS + hostname verified + origin checked) -> DY_BLOCKED_BY_LAYER
    dy_blocked = ProofOracleSuite.verify_dolev_yao_protocol(
        "auth_redirect_channel_model",
        params={"tls_enabled": True, "tls_hostname_verified": True, "appends_cookie_to_redirect_url": False, "redirect_origin_validated": True},
    )
    assert dy_blocked.status == STATUS_DY_BLOCKED_BY_LAYER

    # Monotonic refutation in epistemic_state even with 3 unanimous LLM votes!
    f_blocked = dy_blocked.apply_to_finding({
        "title": "Claimed MITM token theft over verified TLS",
        "corroborated_by_models": ["gemma4", "qwen2.5", "llama3.1"],
    })
    ep_blocked = derive_epistemic_status(f_blocked)
    assert ep_blocked["epistemic_status"] == EpistemicStatus.REFUTED.value
    assert "proof_oracle_dolev_yao_blocked_by_outer_layer" in ep_blocked["failed_checks"]

    # Non-interference forces REFUTED in epistemic_state and GITHUB_HARDENING_PR / informative_prevented in tuner
    ni_res = ProofOracleSuite.verify_non_interference("caller_trusted_config_only")
    f_ni = ni_res.apply_to_finding({
        "title": "SDK baseURL option redirects API calls when caller sets malicious baseURL",
        "file_path": "src/client.ts",
        "severity": "HIGH",
    })
    assert derive_epistemic_status(f_ni)["epistemic_status"] == EpistemicStatus.REFUTED.value
    tuner_ni = score_finding_cash_ev(f_ni, program_meta={"handle": "vercel", "offers_bounties": True}, dry_run=True)
    assert tuner_ni.p_valid == 0.0
    assert tuner_ni.recommended_route == "GITHUB_HARDENING_PR"
    assert tuner_ni.target_ticket_state == "informative_prevented"

    # SAT witness alone NEVER reaches PROVEN_RUNTIME (caps at PROVEN_STATIC_INVARIANT)
    f_sat = dy_expo.apply_to_finding({
        "title": "Expo cookie exfiltration via custom scheme",
        "file_path": "packages/expo/src/index.ts",
    })
    ep_sat = derive_epistemic_status(f_sat)
    assert ep_sat["epistemic_status"] == EpistemicStatus.PROVEN_STATIC_INVARIANT.value


def test_dynamic_resource_profiles_mcp_tool_and_lean4_spec():
    # Dynamic resource gating (never statically excluded)
    for prof in ("kani", "cbmc", "proverif"):
        assert prof in RESOURCE_BUDGET_PROFILES
        budget_high = evaluate_resource_budget(
            prof,
            resources={"total_ram_gb": 16.0, "free_ram_gb": 8.0, "cpu_count": 8, "free_disk_gb": 50.0, "docker_daemon": True},
        )
        assert budget_high["eligible"] is True

    # MCP server exposes and executes `run_mathematical_proof_oracle`
    server = TerminatorMCPServer()
    tool_names = {t["name"] for t in server._get_tool_definitions()}
    assert "run_mathematical_proof_oracle" in tool_names
    res = server._execute_tool(
        "run_mathematical_proof_oracle",
        {"technique": "non_interference", "template": "caller_trusted_config_only"},
    )
    assert res["status"] == "completed"
    assert res["result"]["status"] == STATUS_NON_INTERFERING

    # Lean 4 specification exists with zero sorry/admit and all 8 theorems
    lean_path = Path("formal/lean4/ProofOracleInvariants.lean")
    assert lean_path.is_file()
    txt = lean_path.read_text(encoding="utf-8")
    assert not re.search(r"\b(sorry|admit)\b", re.sub(r"/-.*?-/", "", txt, flags=re.S))
    assert len(re.findall(r"^\s*theorem\s+", txt, flags=re.M)) >= 11


def test_staged_vercel_z3_to_node_v24_pipeline():
    summary = run_staged_vercel_proof_pipeline(trials=3)
    assert summary["cases_total"] == 4
    assert summary["cases_all_passed"] == 4
