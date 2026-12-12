"""Offline verification tests for Lean 4 non-negating ensemble, MCP Lean 4 parity, and Signal-Protection Gates."""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import tempfile

import pytest

from engine.ai_infra_guard_auditor import audit_ai_infra_with_formal_papers
from engine.ensemble_orchestrator import (
    EngineFinding,
    EnsembleConsensusEngine,
    EnsembleConsensusVoter,
    evaluate_vendor_threat_model,
)
from engine.gmail_h1_rl_ingester import _FAILURE_TAXONOMY_RULES
from engine.scan_accuracy_gate import (
    SCAN_PROFILE_GENERAL,
    SCAN_PROFILE_HACKERONE,
    TIER_HARDENING_OR_NON_BOUNDARY,
    ScanAccuracyGate,
)
from mcp_server import TerminatorMCPServer

REPO_ROOT = Path(__file__).resolve().parent.parent
CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)


def _find_lean_binary() -> Path | None:
    candidates = [
        Path.home() / ".elan" / "bin" / "lean.exe",
        Path.home() / ".elan" / "bin" / "lean",
        REPO_ROOT / "tools" / "lean4" / "lean-4.36.0-windows" / "bin" / "lean.exe",
    ]
    for cand in candidates:
        if cand.is_file():
            return cand
    return None


def test_lean4_meet_semilattice_non_negation_theorems_typecheck() -> None:
    lean_file = REPO_ROOT / "formal" / "lean4" / "MeetSemilatticeInvariants.lean"
    src = lean_file.read_text(encoding="utf-8")
    assert "sorry" not in src
    assert "theorem single_tool_refuted_never_negates_active" in src
    assert "theorem ensemble_fold_never_negates" in src

    lean_bin = _find_lean_binary()
    if lean_bin is None:
        pytest.skip("Lean 4 binary not present in test environment")

    proc = subprocess.run(
        [str(lean_bin), str(lean_file)],
        cwd=str(REPO_ROOT / "formal" / "lean4"),
        capture_output=True,
        text=True,
        timeout=60,
        shell=False,
        creationflags=CREATE_NO_WINDOW if os.name == "nt" else 0,
    )
    assert proc.returncode == 0, f"lean.exe failed:\nSTDOUT: {proc.stdout}\nSTDERR: {proc.stderr}"


def test_ensemble_consensus_engine_single_tool_refutation_never_negates() -> None:
    raw_findings = [
        {
            "scanner": "semantic_boundaries",
            "file_path": "internal/controller/clientreg.go",
            "line_number": 104,
            "cwe": "CWE-22",
            "rule_id": "SEM-TAINT-SSRF-013",
            "severity": "HIGH",
            "title": "Unescaped ClientId URL path injection",
            "epistemic_status": "PROVEN_STATIC_INVARIANT",
            "evidence_lane": "DETERMINISTIC_STATIC",
        },
        {
            "scanner": "llm_heuristic_tool",
            "file_path": "internal/controller/clientreg.go",
            "line_number": 106,
            "cwe": "CWE-22",
            "rule_id": "LLM-CHECK-001",
            "severity": "LOW",
            "title": "Unconfirmed sibling check",
            "epistemic_status": "REFUTED",
            "evidence_lane": "REFUTED",
        },
    ]
    fused = EnsembleConsensusEngine.correlate_lossless(raw_findings, target_root=".")
    assert fused["zero_findings_dropped"] is True
    assert fused["accounting_proof"]["dropped_count"] == 0
    assert len(fused["all_findings"]) == 2
    assert len(fused["consensus_clusters"]) == 1
    cluster = fused["consensus_clusters"][0]
    nnp = cluster["non_negation_proof"]
    assert nnp["negated_count"] == 0
    assert nnp["dropped_count"] == 0
    assert nnp["strongest_epistemic_status"] != "REFUTED"
    assert nnp["strongest_epistemic_status"] in ("UNRESOLVED", "PROVEN_STATIC_INVARIANT")
    assert nnp["active_scanners"] == ["semantic_boundaries"]
    assert nnp["refuted_scanners"] == ["llm_heuristic_tool"]
    assert nnp["lean_theorem"] == "RFCHunt.Lattice.ensemble_fold_never_negates"


def test_ensemble_consensus_voter_dissent_never_negates_confirmed_tool() -> None:
    tool_a = EngineFinding(
        engine="ai_infra_guard",
        title="Cross-tenant auth bypass in API handler",
        file_path="app/auth.py",
        line=42,
        cwe="CWE-863",
        severity="HIGH",
        confidence=0.88,
        summary="Remote attacker bypasses tenant authorization check on server-side endpoint.",
        deterministic=True,
        confirmed=True,
    )
    tool_b_dissent = EngineFinding(
        engine="atlas_llm",
        title="No issue observed",
        file_path="app/auth.py",
        line=44,
        cwe="CWE-863",
        severity="LOW",
        confidence=0.10,
        summary="LLM could not confirm statically.",
        deterministic=False,
        confirmed=False,
    )

    voter = EnsembleConsensusVoter(program="ibm", quorum=2)
    solo = voter.fuse([tool_a])
    combined = voter.fuse([tool_a, tool_b_dissent])

    assert len(solo) == 1
    assert len(combined) == 1
    c_solo = solo[0]
    c_comb = combined[0]

    # Tool B's dissent must NEVER negate, lower confidence, degrade severity, or demote disposition.
    assert c_comb.ensemble_confidence >= c_solo.ensemble_confidence
    assert c_comb.severity == c_solo.severity == "HIGH"
    assert c_comb.disposition == c_solo.disposition
    assert c_comb.llm_dissent_ignored is True
    assert c_comb.non_negation_proof["negated_count"] == 0
    assert c_comb.non_negation_proof["dropped_count"] == 0
    assert c_comb.non_negation_proof["active_engines"] == ["ai_infra_guard"]
    assert c_comb.non_negation_proof["dissenting_engines"] == ["atlas_llm"]
    assert c_comb.non_negation_proof["lean_theorem"] == "RFCHunt.Lattice.single_tool_refuted_never_negates_active"


def test_signal_protection_blocks_local_env_config_only_in_hackerone_profile() -> None:
    local_env_finding = {
        "title": "anthropic-cli: ant auth logout --all sends OAuth tokens to ANTHROPIC_BASE_URL",
        "description": "When local user sets ANTHROPIC_BASE_URL env var or CLI flag, logout sends saved tokens there.",
        "file_path": "src/auth/logout.ts",
        "severity": "HIGH",
        "epistemic_status": "PROVEN_STATIC_INVARIANT",
    }

    # 1. HackerOne profile MUST route local env/CLI/config findings to hardening PR (losslessly, dropped_count=0)
    h1_res = ScanAccuracyGate.apply_to_findings([dict(local_env_finding)], scan_profile=SCAN_PROFILE_HACKERONE)
    assert h1_res["summary"]["dropped_count"] == 0
    h1_item = h1_res["findings"][0]
    assert h1_item["accuracy_tier"] == TIER_HARDENING_OR_NON_BOUNDARY
    assert "signal_protection:local_env_cli_config_same_trust_class" in h1_item["scan_accuracy_gate"]["accuracy_flags"]

    # 2. General profile MUST preserve finding untouched without HackerOne Signal-guard demotions
    gen_res = ScanAccuracyGate.apply_to_findings([dict(local_env_finding)], scan_profile=SCAN_PROFILE_GENERAL)
    assert gen_res["summary"]["dropped_count"] == 0
    gen_item = gen_res["findings"][0]
    assert gen_item["hackerone_gates_applied"] is False
    assert "signal_protection:local_env_cli_config_same_trust_class" not in gen_item["scan_accuracy_gate"]["accuracy_flags"]

    # 3. Vendor threat-model gate catches Anthropic #4295796 pattern & private-program exclusions
    v_local = evaluate_vendor_threat_model(
        title=local_env_finding["title"],
        summary=local_env_finding["description"],
        file_path=local_env_finding["file_path"],
        program="anthropic",
    )
    assert v_local.passed is False
    assert "SIGNAL_GUARD_LOCAL_ENV_CLI_CONFIG_TRUST_CLASS" in v_local.matched_rules

    v_remote = evaluate_vendor_threat_model(
        title="IBM/ibm-iam-operator: Cross-tenant OIDC client hijack via SSRF path injection",
        summary="Remote cross-tenant namespace CR reaches privileged server-side endpoint.",
        file_path="internal/controller/oidc.security/clientreg.go",
        program="ibm",
    )
    assert v_remote.passed is True

    v_bbpos = evaluate_vendor_threat_model(
        title="CSRF on WiseManager portal settings",
        summary="Cross-site request forgery in WiseManager portal.",
        file_path="portal.wisemanager.com",
        program="bbpos_limited",
    )
    assert v_bbpos.passed is False
    assert "BBPOS_WISEMANAGER_CSRF_OUT_OF_SCOPE" in v_bbpos.matched_rules

    v_transmit = evaluate_vendor_threat_model(
        title="Admin roles/permissions bypass in console",
        summary="Admin permission scope issue.",
        file_path="portal.idsec-stg.com",
        program="transmit_security",
    )
    assert v_transmit.passed is False
    assert "TRANSMIT_SECURITY_ADMIN_RBAC_OUT_OF_SCOPE" in v_transmit.matched_rules

    # 4. Gmail H1 RL taxonomy recognizes Anthropic #4295796 local-config closure language
    taxonomy_map = dict(_FAILURE_TAXONOMY_RULES)
    assert "local_env_cli_config_same_trust_class" in taxonomy_map
    assert taxonomy_map["local_env_cli_config_same_trust_class"].search(
        "ANTHROPIC_BASE_URL is a local user setting in the same trust class as CLI flags and config files."
    )


def test_new_mcp_handlers_and_standalone_ai_infra_guard_attach_formal_papers(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RFCHUNT_OFFLINE", "1")
    srv = TerminatorMCPServer()

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmpdir:
        r_ratchet = srv._execute_tool(
            "autoresearch_detector_ratchet",
            {"dry_run": True, "output_dir": str(Path(tmpdir) / "ar")},
        )
        assert isinstance(r_ratchet, dict)
        assert "formal_papers_audit" in r_ratchet

        r_js = srv._execute_tool(
            "monitor_js_bundle_delta",
            {"folder": tmpdir, "output_dir": tmpdir, "workspace_root": tmpdir},
        )
        assert isinstance(r_js, dict)
        assert "formal_papers_audit" in r_js

        r_bola = srv._execute_tool("run_post_auth_bola_diff", {})
        assert isinstance(r_bola, dict)
        assert "formal_papers_audit" in r_bola

        r_gql = srv._execute_tool(
            "audit_openapi_graphql_schema",
            {"schema_text": "type Query { ping: String }"},
        )
        assert isinstance(r_gql, dict)
        assert "formal_papers_audit" in r_gql

        r_mt = srv._execute_tool(
            "run_money_toolkit_stage",
            {"output_dir": tmpdir, "workspace_root": tmpdir},
        )
        assert isinstance(r_mt, dict)
        assert "formal_papers_audit" in r_mt

        ai_res = audit_ai_infra_with_formal_papers(tmpdir)
        assert ai_res["dropped_count"] == 0
        assert "formal_papers_audit" in ai_res
