"""
Integration tests for Milestone M2b (R9): Lean 4 + `lake` Machine-Checked Draft Quality Gates.
"""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess
from unittest.mock import patch

import pytest

import engine.lean_formal_verifier as lfv
from engine.lean_formal_verifier import (
    audit_lean_file,
    build_draft_gate_facts,
    verify_draft_quality_with_lean4,
    verify_lean_workspace,
)


def _lean_dir() -> Path:
    return Path(__file__).resolve().parent.parent / "formal" / "lean4"


def _find_lake() -> str | None:
    exe_ext = ".exe" if os.name == "nt" else ""
    elan_lake = Path.home() / ".elan" / "bin" / f"lake{exe_ext}"
    if elan_lake.is_file():
        return str(elan_lake)
    return shutil.which("lake")


def _valid_static_formal_candidate() -> dict:
    return {
        "matched_structured_scope": True,
        "eligible_for_submission": True,
        "explicitly_out_of_scope": False,
        "verification_kind": "staticFormal",
        "claimed_poe_level": 2,
        "claims_proven_runtime": False,
        "is_doc_or_markdown": False,
        "is_docstring_or_comment": False,
        "proof_oracle_refuted": False,
        "is_hardcoded_url_parameterized_fp": False,
        "has_multi_engine_corroboration": True,
        "has_z3_sat_witness": True,
        "has_runtime_boundary_test": False,
        "auto_submit_forbidden": True,
        "submission_allowed": False,
        "requires_archive": True,
        "archive_present": True,
        "archive_referenced_in_body": True,
        "is_duplicate_intent": False,
    }


def _valid_runtime_exploit_candidate() -> dict:
    return {
        "matched_structured_scope": True,
        "eligible_for_submission": True,
        "explicitly_out_of_scope": False,
        "verification_kind": "runtimeExploit",
        "claimed_poe_level": 3,
        "claims_proven_runtime": True,
        "epistemic_status": "PROVEN_RUNTIME",
        "is_doc_or_markdown": False,
        "is_docstring_or_comment": False,
        "proof_oracle_refuted": False,
        "is_hardcoded_url_parameterized_fp": False,
        "has_multi_engine_corroboration": True,
        "has_z3_sat_witness": True,
        "has_runtime_boundary_test": True,
        "poc_verified_runtime": True,
        "has_independent_runtime_oracle": True,
        "verification_backend": "docker",
        "poc_transcript": "HTTP/1.1 200 OK\nuid=0(root)\nPASS: runtime exploit reproduced",
        "taint_path": "req.body.cmd -> subprocess.run(cmd, shell=True)",
        "vulnerable_mechanism": "command_injection",
        "sink_expression": "subprocess.run(cmd, shell=True)",
        "auto_submit_forbidden": True,
        "submission_allowed": False,
        "requires_archive": True,
        "archive_present": True,
        "archive_referenced_in_body": True,
        "is_duplicate_intent": False,
    }


def test_draft_quality_gate_lean_audit_and_lake_build():
    lean_dir = _lean_dir()
    gate_file = lean_dir / "DraftQualityGate.lean"
    assert gate_file.is_file()

    audit = audit_lean_file(gate_file)
    assert audit.has_sorry is False
    assert audit.has_custom_axiom is False
    assert audit.clean_proofs is True
    assert set(audit.theorems) >= {
        "draft_gate_sound",
        "static_ast_cannot_claim_runtime",
        "draft_gate_requires_hitl",
        "draft_gate_blocks_noise_and_oos",
        "static_ast_multi_engine_alone_rejected",
        "hardcoded_constant_rejected",
        "raw_escalation_narrative_rejected",
        "missing_untrusted_taint_rejected",
        "missing_reproduced_runtime_poc_rejected",
        "draft_gate_requires_r3_taint_and_runtime_poc",
    }

    lake_bin = _find_lake()
    if not lake_bin:
        pytest.skip("lake binary not installed")

    kwargs = {
        "cwd": str(lean_dir),
        "capture_output": True,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
        "timeout": 120,
        "shell": False,
        "stdin": subprocess.DEVNULL,
    }
    if os.name == "nt":
        kwargs["creationflags"] = lfv.CREATE_NO_WINDOW

    proc = subprocess.run([lake_bin, "build", "DraftQualityGate"], **kwargs)
    assert proc.returncode == 0, f"lake build DraftQualityGate failed:\n{proc.stdout}\n{proc.stderr}"
    assert "warning:" not in (proc.stdout + proc.stderr).lower()

    # Verify formal-papers checks pass on DraftQualityGate
    for subcmd in (
        ["exe", "runLinter", "DraftQualityGate"],
        ["exe", "axioms", "--module", "DraftQualityGate"],
        ["exe", "module-system", "--module", "DraftQualityGate"],
        ["exe", "kernel-check", "--forbid-new-axioms", "--module", "DraftQualityGate"],
    ):
        chk = subprocess.run([lake_bin, *subcmd], **kwargs)
        assert chk.returncode == 0, f"lake {' '.join(subcmd)} failed:\n{chk.stdout}\n{chk.stderr}"

    ws = verify_lean_workspace(lean_dir)
    assert ws.status == "machine_checked"
    assert ws.machine_checked is True


def test_lean4_kernel_approves_valid_corroborated_drafts():
    if not _find_lake():
        pytest.skip("lake binary not installed")

    lean_dir = _lean_dir()
    rt_cand = _valid_runtime_exploit_candidate()
    res_rt = verify_draft_quality_with_lean4(rt_cand, lean_dir=lean_dir)
    assert res_rt["passed"] is True
    assert res_rt["kernel_checked"] is True
    assert res_rt["theorem"] == "DraftQualityGate.draft_gate_sound"
    assert res_rt["reasons"] == []
    assert res_rt["lake_version"]
    assert res_rt["elapsed_ms"] >= 0.0
    assert res_rt["facts"]["has_untrusted_taint_reachability"] is True
    assert res_rt["facts"]["has_reproduced_runtime_poc"] is True

    # Also verify structured attacker_entry_point + trust_boundary + sink_expression taint path
    struct_cand = _valid_runtime_exploit_candidate()
    struct_cand.pop("taint_path")
    struct_cand["attacker_entry_point"] = "core.getInput('target')"
    struct_cand["trust_boundary"] = "GitHub Actions untrusted workflow input -> shell"
    struct_cand["sink_expression"] = "exec(target)"
    res_struct = verify_draft_quality_with_lean4(struct_cand, lean_dir=lean_dir)
    assert res_struct["passed"] is True
    assert res_struct["kernel_checked"] is True
    assert res_struct["reasons"] == []

    # Under R3, staticFormal without reproduced runtime PoC & untrusted taint is rejected
    res_sf = verify_draft_quality_with_lean4(_valid_static_formal_candidate(), lean_dir=lean_dir)
    assert res_sf["passed"] is False
    assert res_sf["kernel_checked"] is True
    assert "missing_reproduced_runtime_poc" in res_sf["reasons"]


@pytest.mark.parametrize(
    ("name", "overrides", "expected_reason"),
    [
        (
            "ast_only_claims_proven_runtime_and_poe3",
            {
                "verification_kind": "staticAst",
                "claims_proven_runtime": True,
                "claimed_poe_level": 3,
            },
            "static_claim_marked_proven_runtime",
        ),
        (
            "ast_only_raw_overclaim_508128_style",
            {
                "verification_kind": None,
                "verification_method": "static_local_check",
                "epistemic_status": "PROVEN_RUNTIME",
                "evidence_lane": "VERIFIED_EXPLOIT",
                "claimed_poe_level": 3,
                "claims_proven_runtime": None,
            },
            "static_claim_poe_level_exceeds_2",
        ),
        (
            "missing_structured_scope",
            {"matched_structured_scope": False},
            "unmatched_structured_scope",
        ),
        (
            "ineligible_for_submission",
            {"eligible_for_submission": False},
            "ineligible_for_submission",
        ),
        (
            "explicitly_out_of_scope",
            {"explicitly_out_of_scope": True},
            "explicitly_out_of_scope",
        ),
        (
            "readme_markdown_noise",
            {"is_doc_or_markdown": True},
            "noise_doc_or_markdown",
        ),
        (
            "readme_path_auto_detected",
            {"is_doc_or_markdown": None, "file_path": "README.md"},
            "noise_doc_or_markdown",
        ),
        (
            "docstring_or_comment_noise",
            {"is_docstring_or_comment": True},
            "noise_docstring_or_comment",
        ),
        (
            "hardcoded_url_parameterized_fp",
            {"is_hardcoded_url_parameterized_fp": True},
            "hardcoded_url_parameterized_fp",
        ),
        (
            "z3_proof_oracle_refuted",
            {"proof_oracle_refuted": True},
            "proof_oracle_refuted",
        ),
        (
            "duplicate_intent",
            {"is_duplicate_intent": True},
            "duplicate_intent",
        ),
        (
            "missing_archive_present",
            {"archive_present": False},
            "missing_verification_archive",
        ),
        (
            "missing_archive_body_reference",
            {"archive_referenced_in_body": False},
            "verification_archive_not_referenced_in_body",
        ),
        (
            "hitl_submission_allowed_true",
            {"submission_allowed": True},
            "hitl_submission_allowed_forbidden",
        ),
        (
            "hitl_auto_submit_not_forbidden",
            {"auto_submit_forbidden": False},
            "hitl_auto_submit_not_forbidden",
        ),
        (
            "hardcoded_constant_sink_rejected",
            {"uses_hardcoded_constant_only": True},
            "hardcoded_constant_sink",
        ),
        (
            "raw_escalation_narrative_rejected",
            {"is_raw_escalation_narrative": True},
            "raw_escalation_narrative",
        ),
        (
            "missing_untrusted_taint_reachability",
            {"taint_path": "", "has_untrusted_taint_reachability": False},
            "missing_untrusted_taint_reachability",
        ),
        (
            "missing_reproduced_runtime_poc",
            {
                "poc_verified_runtime": False,
                "has_independent_runtime_oracle": False,
                "has_runtime_boundary_test": False,
                "verification_backend": "static_local_check",
                "has_reproduced_runtime_poc": False,
            },
            "missing_reproduced_runtime_poc",
        ),
        (
            "z3_and_deep_audit_without_runtime_poc",
            {
                "verification_kind": "staticFormal",
                "claimed_poe_level": 2,
                "claims_proven_runtime": False,
                "epistemic_status": "PROVEN_STATIC_INVARIANT",
                "has_runtime_boundary_test": False,
                "poc_verified_runtime": False,
                "has_independent_runtime_oracle": False,
                "has_z3_sat_witness": True,
                "has_deep_audit_evidence": True,
                "verification_backend": "z3_static_only",
            },
            "missing_reproduced_runtime_poc",
        ),
    ],
)
def test_lean4_kernel_rejects_invalid_and_508128_style_drafts(
    name: str,
    overrides: dict,
    expected_reason: str,
):
    if not _find_lake():
        pytest.skip("lake binary not installed")

    cand = _valid_runtime_exploit_candidate()
    cand.update(overrides)
    res = verify_draft_quality_with_lean4(cand, lean_dir=_lean_dir())
    assert res["passed"] is False, f"{name} unexpectedly passed: {res}"
    assert res["kernel_checked"] is True, f"{name} was not kernel-evaluated: {res}"
    assert expected_reason in res["reasons"], f"{name} missing {expected_reason} in {res['reasons']}"


def test_build_draft_gate_facts_fail_closed_defaults():
    facts = build_draft_gate_facts({})
    assert facts["matched_structured_scope"] is False
    assert facts["eligible_for_submission"] is False
    assert facts["auto_submit_forbidden"] is False
    assert facts["submission_allowed"] is True
    assert facts["requires_archive"] is True
    assert facts["archive_present"] is False
    assert facts["archive_referenced_in_body"] is False
    assert facts["verification_kind"] == "staticAst"
    assert facts["has_untrusted_taint_reachability"] is False
    assert facts["uses_hardcoded_constant_only"] is False
    assert facts["is_raw_escalation_narrative"] is False
    assert facts["has_reproduced_runtime_poc"] is False


def test_draft_only_hitl_enforced_aliasing():
    aliased = build_draft_gate_facts({"draft_only_hitl_enforced": True})
    assert aliased["auto_submit_forbidden"] is True
    assert aliased["submission_allowed"] is False

    # Missing submission_allowed without draft_only_hitl_enforced stays fail-closed True
    missing_sub = build_draft_gate_facts({"auto_submit_forbidden": True})
    assert missing_sub["auto_submit_forbidden"] is True
    assert missing_sub["submission_allowed"] is True

    # Explicit submission_allowed=True still overrides draft_only_hitl_enforced
    explicit_sub = build_draft_gate_facts(
        {"draft_only_hitl_enforced": True, "submission_allowed": True}
    )
    assert explicit_sub["submission_allowed"] is True

    if _find_lake():
        cand = _valid_runtime_exploit_candidate()
        cand.pop("auto_submit_forbidden")
        cand.pop("submission_allowed")
        cand["draft_only_hitl_enforced"] = True
        res = verify_draft_quality_with_lean4(cand, lean_dir=_lean_dir())
        assert res["passed"] is True
        assert res["kernel_checked"] is True
        assert res["reasons"] == []


def test_verify_draft_quality_fails_closed_when_lake_missing():
    with patch.object(lfv, "_resolve_lake_binary", return_value=None):
        res = verify_draft_quality_with_lean4(_valid_runtime_exploit_candidate(), lean_dir=_lean_dir())
    assert res["passed"] is False
    assert res["kernel_checked"] is False
    assert "lean4_lake_unavailable" in res["reasons"]


def test_lean4_rejects_static_ast_with_multi_engine_only_and_deep_audit_without_runtime_poc():
    if not _find_lake():
        pytest.skip("lake binary not installed")

    lean_dir = _lean_dir()
    static_multi = _valid_runtime_exploit_candidate()
    static_multi["verification_kind"] = "staticAst"
    static_multi["claimed_poe_level"] = 1
    static_multi["claims_proven_runtime"] = False
    static_multi["epistemic_status"] = "PROVEN_STATIC_INVARIANT"
    static_multi["has_multi_engine_corroboration"] = True
    static_multi["has_z3_sat_witness"] = False
    static_multi["has_runtime_boundary_test"] = False
    static_multi["has_deep_audit_evidence"] = False
    static_multi["poc_verified_runtime"] = False
    static_multi["has_independent_runtime_oracle"] = False
    static_multi["verification_backend"] = "static_local_check"
    res_rej = verify_draft_quality_with_lean4(static_multi, lean_dir=lean_dir)
    assert res_rej["passed"] is False
    assert res_rej["kernel_checked"] is True
    assert "static_only_missing_runtime_or_formal_proof" in res_rej["reasons"]
    assert "missing_reproduced_runtime_poc" in res_rej["reasons"]

    # Deep audit (and even Z3) without reproduced runtime PoC MUST be rejected under R3
    deep_cand = dict(static_multi)
    deep_cand["has_deep_audit_evidence"] = True
    deep_cand["has_z3_sat_witness"] = True
    res_deep = verify_draft_quality_with_lean4(deep_cand, lean_dir=lean_dir)
    assert res_deep["passed"] is False
    assert res_deep["kernel_checked"] is True
    assert "missing_reproduced_runtime_poc" in res_deep["reasons"]

    # Deep audit WITH untrusted taint + reproduced runtime PoC passes
    deep_rt_cand = _valid_runtime_exploit_candidate()
    deep_rt_cand["has_deep_audit_evidence"] = True
    res_deep_rt = verify_draft_quality_with_lean4(deep_rt_cand, lean_dir=lean_dir)
    assert res_deep_rt["passed"] is True
    assert res_deep_rt["kernel_checked"] is True
    assert res_deep_rt["reasons"] == []

    # Wrapper engines must NOT count toward has_multi_engine_corroboration
    facts_wrap = build_draft_gate_facts(
        {"detected_by": ["mantis_scan_all", "run_ensemble_scan", "artex_run_attack_chain"]}
    )
    assert facts_wrap["has_multi_engine_corroboration"] is False

    facts_indep = build_draft_gate_facts({"detected_by": ["mantis_scan_all", "bandit", "semgrep"]})
    assert facts_indep["has_multi_engine_corroboration"] is True

