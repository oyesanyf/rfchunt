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
    res = verify_draft_quality_with_lean4(_valid_static_formal_candidate(), lean_dir=lean_dir)
    assert res["passed"] is True
    assert res["kernel_checked"] is True
    assert res["theorem"] == "DraftQualityGate.draft_gate_sound"
    assert res["reasons"] == []
    assert res["lake_version"]
    assert res["elapsed_ms"] >= 0.0

    # Also verify a genuine runtimeExploit draft (poe_level=3 with runtime boundary test)
    rt_cand = _valid_static_formal_candidate()
    rt_cand["verification_kind"] = "runtimeExploit"
    rt_cand["claimed_poe_level"] = 3
    rt_cand["claims_proven_runtime"] = True
    rt_cand["has_runtime_boundary_test"] = True
    res_rt = verify_draft_quality_with_lean4(rt_cand, lean_dir=lean_dir)
    assert res_rt["passed"] is True
    assert res_rt["kernel_checked"] is True
    assert res_rt["reasons"] == []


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
    ],
)
def test_lean4_kernel_rejects_invalid_and_508128_style_drafts(
    name: str,
    overrides: dict,
    expected_reason: str,
):
    if not _find_lake():
        pytest.skip("lake binary not installed")

    cand = _valid_static_formal_candidate()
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
        cand = _valid_static_formal_candidate()
        cand.pop("auto_submit_forbidden")
        cand.pop("submission_allowed")
        cand["draft_only_hitl_enforced"] = True
        res = verify_draft_quality_with_lean4(cand, lean_dir=_lean_dir())
        assert res["passed"] is True
        assert res["kernel_checked"] is True
        assert res["reasons"] == []


def test_verify_draft_quality_fails_closed_when_lake_missing():
    with patch.object(lfv, "_resolve_lake_binary", return_value=None):
        res = verify_draft_quality_with_lean4(_valid_static_formal_candidate(), lean_dir=_lean_dir())
    assert res["passed"] is False
    assert res["kernel_checked"] is False
    assert "lean4_lake_unavailable" in res["reasons"]
