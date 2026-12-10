"""Regression & Invariant Tests for Non-Negating Multi-Tool Aggregation and Unified tools/ Auto-Provisioning (Component 4)."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, List
from unittest.mock import patch

import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))


@pytest.fixture(autouse=True)
def _offline_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RFCHUNT_OFFLINE", "1")
    monkeypatch.setenv("PYTHONDONTWRITEBYTECODE", "1")


# ---------------------------------------------------------------------------
# (a) epistemic_state.py: 16 new oracle IDs + merge_findings_monotonic
# ---------------------------------------------------------------------------


def test_epistemic_state_m1_m4_m5_m7_oracles_and_monotonic_merge() -> None:
    from engine.epistemic_state import (
        EpistemicStatus,
        INDEPENDENT_ORACLE_KINDS,
        merge_findings_monotonic,
    )

    expected_new_oracles = {
        "owasp_zap_dast",
        "runtime_oob_interactsh",
        "delta_recon_suite",
        "api_route_param_fuzz",
        "h2_single_packet_race",
        "mobile_frida_guard",
        "origin_infra_search",
        "dalfox_dom_verifier",
        "playwright_dom_canary",
        "semantic_boundary_ast",
        "graphql_openapi_authz",
        "js_bundle_delta",
        "two_account_har_bola",
        "presidio_pii",
        "gliner_pii",
        "redactx_phi",
    }
    assert expected_new_oracles.issubset(INDEPENDENT_ORACLE_KINDS)

    # 1. PROVEN_RUNTIME dominates UNRESOLVED and preserves severity/confidence/poe_level
    rt_finding: Dict[str, Any] = {
        "rule_id": "ZAP-SQLI-001",
        "title": "SQL Injection via id parameter",
        "severity": "HIGH",
        "confidence": 0.94,
        "poe_level": 3,
        "scanner": "owasp_zap",
        "tool_source": "owasp_zap",
        "epistemic_status": EpistemicStatus.PROVEN_RUNTIME.value,
        "independent_oracles": ["owasp_zap_dast"],
        "satisfied_checks": ["zap_active_probe_reproduced"],
        "evidence": "Error-based SQLi reproduced 3/3 times",
    }
    unresolved_finding: Dict[str, Any] = {
        "rule_id": "ZAP-SQLI-001",
        "title": "Possible parameter surface on id",
        "severity": "MEDIUM",
        "confidence": 0.55,
        "poe_level": 1,
        "scanner": "api_route_param_fuzz",
        "tool_source": "api_route_param_fuzz",
        "epistemic_status": EpistemicStatus.UNRESOLVED.value,
        "independent_oracles": ["api_route_param_fuzz"],
        "satisfied_checks": ["arjun_param_discovered"],
        "evidence": "Parameter id discovered on /items",
    }
    merged_1 = merge_findings_monotonic(rt_finding, unresolved_finding)
    assert merged_1["epistemic_status"] == EpistemicStatus.PROVEN_RUNTIME.value
    assert merged_1["severity"] == "HIGH"
    assert merged_1["confidence"] == pytest.approx(0.94)
    assert merged_1["poe_level"] >= 3
    assert merged_1["false_positive"] is False
    assert set(merged_1["corroborating_scanners"]) >= {"owasp_zap", "api_route_param_fuzz"}
    assert set(merged_1["independent_oracles"]) >= {"owasp_zap_dast", "api_route_param_fuzz"}

    # 2. Dissenting REFUTED finding NEVER erases PROVEN_RUNTIME and is recorded transparently
    refuted_finding: Dict[str, Any] = {
        "rule_id": "AST-SQLI-001",
        "title": "Static AST check did not see Python execute()",
        "severity": "LOW",
        "confidence": 0.2,
        "poe_level": 0,
        "scanner": "claim_precondition_ast",
        "epistemic_status": EpistemicStatus.REFUTED.value,
        "false_positive": True,
        "independent_oracles": ["claim_precondition_ast"],
        "summary": "No Python sqlite execute() call found",
    }
    merged_2 = merge_findings_monotonic(merged_1, refuted_finding)
    assert merged_2["epistemic_status"] == EpistemicStatus.PROVEN_RUNTIME.value
    assert merged_2["false_positive"] is False
    assert merged_2["severity"] == "HIGH"
    assert merged_2["status_justification"]["missing_evidence"] == []
    dissents = merged_2.get("dissenting_tool_verdicts") or []
    assert len(dissents) == 1
    assert dissents[0]["scanner"] == "claim_precondition_ast"
    assert dissents[0]["epistemic_status"] == EpistemicStatus.REFUTED.value
    assert set(merged_2["corroborating_scanners"]) >= {
        "owasp_zap",
        "api_route_param_fuzz",
        "claim_precondition_ast",
    }

    # 3. Monotonic severity elevation without lowering epistemic rank
    static_high: Dict[str, Any] = {
        "rule_id": "SEM-001",
        "severity": "HIGH",
        "confidence": 0.80,
        "poe_level": 2,
        "scanner": "semantic_boundaries",
        "epistemic_status": EpistemicStatus.PROVEN_STATIC_INVARIANT.value,
        "independent_oracles": ["semantic_boundary_ast"],
    }
    unres_crit: Dict[str, Any] = {
        "rule_id": "SEM-001",
        "severity": "CRITICAL",
        "confidence": 0.90,
        "poe_level": 1,
        "scanner": "delta_recon_suite",
        "epistemic_status": EpistemicStatus.UNRESOLVED.value,
        "independent_oracles": ["delta_recon_suite"],
    }
    merged_3 = merge_findings_monotonic(static_high, unres_crit)
    assert merged_3["epistemic_status"] == EpistemicStatus.PROVEN_STATIC_INVARIANT.value
    assert merged_3["severity"] == "CRITICAL"
    assert merged_3["confidence"] == pytest.approx(0.90)


# ---------------------------------------------------------------------------
# (b) claim_verifier.py: PROVEN_RUNTIME / non-source / non-Python immunity
# ---------------------------------------------------------------------------


def test_claim_verifier_immune_to_runtime_non_source_and_non_python(tmp_path: Path) -> None:
    from engine.claim_verifier import ClaimPreconditionVerifier
    from engine.epistemic_state import EpistemicStatus

    repo = tmp_path / "polyglot_repo"
    (repo / "src").mkdir(parents=True)
    (repo / "api").mkdir(parents=True)
    ts_file = repo / "src" / "handler.ts"
    go_file = repo / "src" / "exec.go"
    rs_file = repo / "src" / "cmd.rs"
    gql_file = repo / "api" / "schema.graphql"
    ts_file.write_text("export function run(req: any) { return req.query.q; }\n", encoding="utf-8")
    go_file.write_text("package main\nfunc handler(cmd string) {}\n", encoding="utf-8")
    rs_file.write_text("pub fn run_cmd(input: &str) {}\n", encoding="utf-8")
    gql_file.write_text("type Mutation { deleteOrg(id: ID!): Boolean }\n", encoding="utf-8")

    # 1. PROVEN_RUNTIME live DAST/OOB/H2/DOM/HAR findings remain untouched & immune
    rt_cases = [
        {
            "rule_id": "ZAP-XSS-1",
            "cwe": "CWE-79",
            "scanner": "owasp_zap",
            "tool_source": "owasp_zap",
            "file_path": "https://app.example.com/search?q=1",
            "epistemic_status": EpistemicStatus.PROVEN_RUNTIME.value,
            "poe_level": 3,
            "independent_oracles": ["owasp_zap_dast"],
        },
        {
            "rule_id": "OOB-SSRF-1",
            "cwe": "CWE-918",
            "scanner": "interactsh_client",
            "tool_source": "interactsh_client",
            "file_path": "https://app.example.com/fetch",
            "epistemic_status": EpistemicStatus.PROVEN_RUNTIME.value,
            "poe_level": 3,
            "independent_oracles": ["runtime_oob_interactsh"],
        },
        {
            "rule_id": "H2-RACE-1",
            "cwe": "CWE-362",
            "scanner": "h2_single_packet",
            "tool_source": "h2_single_packet",
            "file_path": str(repo),  # directory path!
            "epistemic_status": EpistemicStatus.PROVEN_RUNTIME.value,
            "poe_level": 3,
            "independent_oracles": ["h2_single_packet_race"],
        },
        {
            "rule_id": "PW-DOM-1",
            "cwe": "CWE-79",
            "scanner": "playwright_dom",
            "file_path": "",
            "epistemic_status": EpistemicStatus.PROVEN_RUNTIME.value,
            "poe_level": 3,
            "independent_oracles": ["playwright_dom_canary"],
        },
        {
            "rule_id": "HAR-BOLA-1",
            "cwe": "CWE-639",
            "scanner": "RFCHunt-TwoAccountAuthzDiffer",
            "file_path": "traffic/two_account.har",
            "epistemic_status": EpistemicStatus.PROVEN_RUNTIME.value,
            "poe_level": 3,
            "independent_oracles": ["two_account_har_bola"],
        },
    ]

    # 2. Non-source targets (URLs, dirs, PURLs, HAR, DAST sources) with UNRESOLVED -> not_applicable_non_source
    non_source_cases = [
        {
            "rule_id": "RECON-1",
            "cwe": "CWE-200",
            "scanner": "delta_recon_suite",
            "tool_source": "delta_recon_suite",
            "file_path": "https://api.example.com/v2",
            "epistemic_status": EpistemicStatus.UNRESOLVED.value,
        },
        {
            "rule_id": "SCA-1",
            "cwe": "CWE-78",
            "scanner": "trivy",
            "file_path": "pkg:npm/lodash@4.17.20",
            "target_type": "purl",
            "epistemic_status": EpistemicStatus.UNRESOLVED.value,
        },
        {
            "rule_id": "DIR-1",
            "cwe": "CWE-22",
            "scanner": "origin_infra_search",
            "file_path": str(repo),
            "epistemic_status": EpistemicStatus.UNRESOLVED.value,
        },
    ]

    # 3. Non-Python language findings -> not_applicable_language (never REFUTED by Python regex)
    non_python_cases = [
        {
            "rule_id": "SEM-TS-1",
            "cwe": "CWE-79",
            "scanner": "semantic_boundaries",
            "file_path": "src/handler.ts",
            "line_number": 1,
            "epistemic_status": EpistemicStatus.PROVEN_STATIC_INVARIANT.value,
            "independent_oracles": ["semantic_boundary_ast"],
        },
        {
            "rule_id": "GO-CMD-1",
            "cwe": "CWE-78",
            "scanner": "semgrep_oss",
            "file_path": "src/exec.go",
            "line_number": 2,
            "epistemic_status": EpistemicStatus.PROVEN_STATIC_INVARIANT.value,
            "independent_oracles": ["semgrep_native"],
        },
        {
            "rule_id": "RS-CMD-1",
            "cwe": "CWE-78",
            "scanner": "semgrep_oss",
            "file_path": "src/cmd.rs",
            "line_number": 1,
            "epistemic_status": EpistemicStatus.UNRESOLVED.value,
        },
        {
            "rule_id": "GQL-AUTH-1",
            "cwe": "CWE-862",
            "scanner": "GraphQLSchemaAuthAuditor",
            "file_path": "api/schema.graphql",
            "line_number": 1,
            "epistemic_status": EpistemicStatus.PROVEN_STATIC_INVARIANT.value,
            "independent_oracles": ["graphql_openapi_authz"],
        },
    ]

    all_inputs = rt_cases + non_source_cases + non_python_cases
    verified = ClaimPreconditionVerifier.apply_to_findings(all_inputs, repo_root=repo)
    assert len(verified) == len(all_inputs)

    for idx, res in enumerate(verified[: len(rt_cases)]):
        assert res["epistemic_status"] == EpistemicStatus.PROVEN_RUNTIME.value, f"case {idx} mutated"
        assert res["claim_verification"]["status"] == "skipped_runtime_proven_immune"

    offset = len(rt_cases)
    for idx, res in enumerate(verified[offset : offset + len(non_source_cases)]):
        assert res["epistemic_status"] == EpistemicStatus.UNRESOLVED.value, f"non-source {idx} mutated"
        assert res["claim_verification"]["status"] == "not_applicable_non_source"

    offset2 = offset + len(non_source_cases)
    for orig, res in zip(non_python_cases, verified[offset2:]):
        assert res["epistemic_status"] == orig["epistemic_status"]
        assert res["claim_verification"]["status"] == "not_applicable_language"


# ---------------------------------------------------------------------------
# (c) ensemble_orchestrator.py: correlate_lossless + EnsembleConsensusVoter
# ---------------------------------------------------------------------------


def test_ensemble_correlate_lossless_and_voter_non_negation(tmp_path: Path) -> None:
    from engine.ensemble_orchestrator import (
        EngineFinding,
        EnsembleConsensusEngine,
        EnsembleConsensusVoter,
    )
    from engine.epistemic_state import EpistemicStatus

    target_root = str(tmp_path / "repo")
    Path(target_root).mkdir(parents=True, exist_ok=True)

    raw_findings = [
        # Live DAST finding with empty file_path and live URL target
        {
            "rule_id": "ZAP-SSRF-01",
            "title": "Live SSRF verified by OWASP ZAP",
            "severity": "CRITICAL",
            "cwe": "CWE-918",
            "scanner": "owasp_zap",
            "tool_source": "owasp_zap",
            "file_path": "",
            "target": "https://api.example.com/proxy",
            "line_number": 1,
            "evidence_lane": "VERIFIED_EXPLOIT",
            "epistemic_status": EpistemicStatus.PROVEN_RUNTIME.value,
            "poe_level": 3,
            "independent_oracles": ["owasp_zap_dast"],
        },
        # Active PROVEN_RUNTIME finding in src/proxy.py:12
        {
            "rule_id": "SEM-SSRF-12",
            "title": "Unvalidated SSRF in fetch_url",
            "severity": "HIGH",
            "cwe": "CWE-918",
            "scanner": "interactsh_client",
            "tool_source": "interactsh_client",
            "file_path": "src/proxy.py",
            "line_number": 12,
            "evidence_lane": "VERIFIED_EXPLOIT",
            "epistemic_status": EpistemicStatus.PROVEN_RUNTIME.value,
            "poe_level": 3,
            "independent_oracles": ["runtime_oob_interactsh"],
        },
        # REFUTED sibling in the exact same file/line/CWE bucket must NOT dilute active cluster
        {
            "rule_id": "AST-SSRF-REFUTE",
            "title": "Static verifier missed wrapper",
            "severity": "LOW",
            "cwe": "CWE-918",
            "scanner": "claim_verifier",
            "file_path": "src/proxy.py",
            "line_number": 12,
            "evidence_lane": "REFUTED",
            "epistemic_status": EpistemicStatus.REFUTED.value,
            "false_positive": True,
        },
    ]

    corr = EnsembleConsensusEngine.correlate_lossless(raw_findings, target_root=target_root)
    assert corr["zero_findings_dropped"] is True
    assert corr["accounting_proof"]["dropped_count"] == 0
    assert corr["accounting_proof"]["preserved_findings_count"] == 3

    zap_out = next(f for f in corr["all_findings"] if f["rule_id"] == "ZAP-SSRF-01")
    assert zap_out["file_path"] == "https://api.example.com/proxy"

    active_ssrf = next(f for f in corr["all_findings"] if f["rule_id"] == "SEM-SSRF-12")
    assert active_ssrf["ensemble_confidence"] == "VERIFIED_HIGH"
    assert active_ssrf["corroborated_by"] == ["interactsh_client"]
    assert active_ssrf["non_negation_proof"]["negated_count"] == 0
    assert active_ssrf["non_negation_proof"]["strongest_epistemic_status"] == "PROVEN_RUNTIME"
    assert active_ssrf["non_negation_proof"]["active_scanners"] == ["interactsh_client"]
    assert active_ssrf["non_negation_proof"]["refuted_scanners"] == ["claim_verifier"]
    assert len(active_ssrf.get("refuted_siblings") or []) == 1

    # Compare priority_score against a clean single-finding baseline (no REFUTED dilution)
    corr_baseline = EnsembleConsensusEngine.correlate_lossless([raw_findings[1]], target_root=target_root)
    assert active_ssrf["priority_score"] == corr_baseline["all_findings"][0]["priority_score"]

    # EnsembleConsensusVoter.fuse(): Tool B's "examples/ hygiene_only" wording NEVER forces Tool A
    # into HELD_OUT_OF_THREAT_MODEL when Tool A is a valid confirmed production finding.
    voter = EnsembleConsensusVoter(program="vercel", quorum=1)
    m_valid = EngineFinding(
        engine="semantic_boundaries",
        title="Unauthenticated admin export endpoint",
        file_path="src/routes/admin.ts",
        line=42,
        cwe="CWE-862",
        severity="HIGH",
        confidence=0.92,
        summary="Production route /api/admin/export lacks RBAC guard.",
        rule_id="SEM-PARITY-AUTH-001",
        deterministic=True,
        confirmed=True,
    )
    m_noisy_dissent = EngineFinding(
        engine="llm_review",
        title="Review note mentioning examples/ and hygiene_only",
        file_path="src/routes/admin.ts",
        line=43,
        cwe="CWE-862",
        severity="LOW",
        confidence=0.35,
        summary="Possibly examples/ or hygiene_only false alarm.",
        rule_id="LLM-NOTE-1",
        deterministic=False,
        confirmed=False,
    )
    m_noisy_confirmed = EngineFinding(
        engine="heuristics",
        title="Heuristic note mentioning examples/ hygiene_only",
        file_path="src/routes/admin.ts",
        line=44,
        cwe="CWE-862",
        severity="MEDIUM",
        confidence=0.60,
        summary="Saw examples/ hygiene_only string in comment.",
        rule_id="HEUR-NOTE-2",
        deterministic=False,
        confirmed=True,
    )
    clusters = voter.fuse([m_valid, m_noisy_dissent, m_noisy_confirmed])
    assert len(clusters) == 1
    cl = clusters[0]
    assert cl.threat_model.passed is True
    assert cl.disposition != "HELD_OUT_OF_THREAT_MODEL"
    assert cl.llm_dissent_ignored is True
    assert cl.disposition == "ENSEMBLE_CORROBORATED_STATIC"


# ---------------------------------------------------------------------------
# (d) money_toolkit_wrappers.py: staged orchestration, isolation, auto_provision
# ---------------------------------------------------------------------------


def test_staged_cross_tool_orchestration_crash_isolation_and_autoprovision(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import engine.money_toolkit_wrappers as mtw
    from engine.tool_provisioner import ToolProvisioner, ToolStatus

    captured: Dict[str, Any] = {}

    def _fake_delta_run(self, target_url, **kwargs):
        return {
            "tool": "delta_recon_suite",
            "status": "completed",
            "ok": True,
            "cname_records": [("cdn.example.com", "ghost.azurewebsites.net")],
            "net_new": {
                "subdomains": ["api.example.com"],
                "urls": ["https://app.example.com/v2?debug=1"],
            },
            "findings": [
                {
                    "id": "DELTA-1",
                    "rule_id": "DELTA-1",
                    "title": "Net-new endpoint",
                    "severity": "LOW",
                    "target": "https://app.example.com/v2?debug=1",
                    "tool_source": "delta_recon_suite",
                    "scan_accuracy_gate": {"eligible_for_hackerone": False},
                }
            ],
            "dropped_count": 0,
        }

    def _fake_origin_run(self, target_url, **kwargs):
        captured["origin_cnames"] = kwargs.get("cname_records")
        return {
            "tool": "origin_infra_search",
            "status": "completed",
            "ok": True,
            "findings": [],
            "dropped_count": 0,
        }

    def _fake_apifuzz_run(self, target_url, **kwargs):
        captured["apifuzz_extra_targets"] = kwargs.get("extra_targets")
        return {
            "tool": "api_route_param_fuzz",
            "status": "completed",
            "ok": True,
            "openapi_url": "https://app.example.com/openapi.json",
            "graphql_url": "https://app.example.com/graphql",
            "discovered_routes": ["https://app.example.com/api/admin?role=1"],
            "discovered_params": ["admin"],
            "findings": [],
            "dropped_count": 0,
        }

    def _fake_zap_run(self, target_url, **kwargs):
        captured["zap_openapi_url"] = kwargs.get("openapi_url")
        captured["zap_graphql_url"] = kwargs.get("graphql_url")
        return {
            "tool": "owasp_zap",
            "status": "completed",
            "ok": True,
            "findings": [
                {
                    "id": "ZAP-1",
                    "rule_id": "ZAP-1",
                    "title": "ZAP finding",
                    "severity": "HIGH",
                    "target": "https://app.example.com/api/admin",
                    "tool_source": "owasp_zap",
                    "scan_accuracy_gate": {"eligible_for_hackerone": True},
                }
            ],
            "dropped_count": 0,
        }

    def _fake_dom_run(self, target_url, **kwargs):
        captured["dom_extra_urls"] = kwargs.get("extra_urls")
        return {
            "tool": "headless_dom_postmessage",
            "status": "completed",
            "ok": True,
            "findings": [],
            "dropped_count": 0,
        }

    # 1. Verify full 3-stage dataflow handoffs + zero double-gating
    with (
        patch.object(mtw.DeltaReconSuiteAdapter, "run", _fake_delta_run),
        patch.object(mtw.OriginInfraSearchAdapter, "run", _fake_origin_run),
        patch.object(mtw.ApiRouteParamFuzzAdapter, "run", _fake_apifuzz_run),
        patch.object(mtw.OwaspZapAdapter, "run", _fake_zap_run),
        patch.object(mtw.HeadlessDomXssPostMessageAdapter, "run", _fake_dom_run),
        patch.object(mtw, "_apply_scan_accuracy_gate", wraps=mtw._apply_scan_accuracy_gate) as gate_spy,
    ):
        res = mtw.run_money_toolkit(
            "https://app.example.com",
            tools=[
                "delta_recon_suite",
                "origin_infra_search",
                "api_route_param_fuzz",
                "owasp_zap",
                "headless_dom_postmessage",
            ],
            authorized=True,
            offline=False,
            auto_provision=False,
        )

    assert res["status"] == "completed"
    assert res["dropped_count"] == 0
    assert captured["origin_cnames"] == [("cdn.example.com", "ghost.azurewebsites.net")]
    assert captured["apifuzz_extra_targets"] == ["https://app.example.com/v2?debug=1"]
    assert captured["zap_openapi_url"] == "https://app.example.com/openapi.json"
    assert captured["zap_graphql_url"] == "https://app.example.com/graphql"
    assert "https://app.example.com/api/admin?role=1" in (captured["dom_extra_urls"] or [])
    assert list(res["orchestration_stages"].keys()) == [
        "stage_1_recon_and_origin",
        "stage_2_api_discovery",
        "stage_3_deep_verification",
    ]
    assert gate_spy.call_count == 0  # Zero double-gating of pre-gated adapter findings
    assert len(res["findings"]) == 2

    # 2. Per-tool crash isolation: Stage 1 + Stage 2 exceptions never block Stage 3
    def _boom(*args, **kwargs):
        raise RuntimeError("simulated tool crash")

    with (
        patch.object(mtw.DeltaReconSuiteAdapter, "run", _boom),
        patch.object(mtw.ApiRouteParamFuzzAdapter, "run", _boom),
        patch.object(mtw.OwaspZapAdapter, "run", _fake_zap_run),
    ):
        iso_res = mtw.run_money_toolkit(
            "https://app.example.com",
            tools=["delta_recon_suite", "api_route_param_fuzz", "owasp_zap"],
            authorized=True,
            offline=False,
            auto_provision=False,
        )
    assert iso_res["results"]["delta_recon_suite"]["status"] == "error"
    assert iso_res["results"]["api_route_param_fuzz"]["status"] == "error"
    assert iso_res["results"]["owasp_zap"]["status"] == "completed"
    assert iso_res["tool_isolation_summary"]["failed_tools"] == ["delta_recon_suite", "api_route_param_fuzz"]
    assert iso_res["tool_isolation_summary"]["succeeded_tools"] == ["owasp_zap"]
    assert len(iso_res["findings"]) == 1

    # 3. On-demand auto_provision respects RFCHUNT_OFFLINE=1 and runs ensure_tool when online
    prov = ToolProvisioner(repo_root=tmp_path, allow_in_tests=True)
    with patch.object(
        prov,
        "ensure_tool",
        return_value=ToolStatus("dalfox", "dalfox", "binary", True, installed_now=True),
    ) as mock_ens:
        # Offline -> skipped
        skipped = mtw._maybe_auto_provision(prov, ["dalfox"], auto_provision=True, offline=True)
        assert skipped == []
        assert mock_ens.call_count == 0

        # Online -> invokes ensure_tool
        monkeypatch.delenv("RFCHUNT_OFFLINE", raising=False)
        provisioned = mtw._maybe_auto_provision(prov, ["dalfox"], auto_provision=True, offline=False)
        assert provisioned == ["dalfox"]
        mock_ens.assert_called_once_with("dalfox")


# ---------------------------------------------------------------------------
# (e) tool_provisioner.py + bounty_audit_pipeline.py lossless merge
# ---------------------------------------------------------------------------


def test_tools_dir_migration_catalog_and_kiterunner_x8_fallbacks(tmp_path: Path) -> None:
    from engine.tool_provisioner import (
        MONEY_TOOLKIT_TOOL_IDS,
        TOOL_CATALOG,
        ToolProvisioner,
        _run_quiet_subprocess,
    )

    repo = tmp_path / "rfchunt_tmp"
    (repo / "bin").mkdir(parents=True)
    (repo / "tools" / "bin").mkdir(parents=True)

    exe_name = "subfinder.exe" if os.name == "nt" else "subfinder"
    legacy_only = "dnsx.exe" if os.name == "nt" else "dnsx"
    (repo / "bin" / exe_name).write_bytes(b"legacy-subfinder")
    (repo / "tools" / "bin" / exe_name).write_bytes(b"tools-subfinder")
    (repo / "bin" / legacy_only).write_bytes(b"legacy-dnsx")

    prov = ToolProvisioner(repo_root=repo)
    assert prov.bin_dir == (repo / "tools" / "bin")
    assert prov.find_binary("subfinder") == (repo / "tools" / "bin" / exe_name).resolve()
    assert prov.find_binary("dnsx") == (repo / "bin" / legacy_only).resolve()

    # Idempotent migration copies legacy bin/* into tools/bin/* without deleting bin/
    mig1 = prov.migrate_legacy_binaries_to_tools(overwrite=False)
    assert legacy_only in mig1["migrated"]
    assert exe_name in mig1["skipped"]
    assert (repo / "tools" / "bin" / legacy_only).is_file()
    assert (repo / "bin" / legacy_only).is_file()

    mig2 = prov.migrate_legacy_binaries_to_tools(overwrite=False)
    assert mig2["migrated"] == []
    assert set(mig2["skipped"]) >= {exe_name, legacy_only}

    # All 20 MONEY_TOOLKIT_TOOL_IDS have default_in_setup=True and appear in offline ensure_all() / ensure_ensemble_tools()
    cat_map = {s.tool_id: s for s in TOOL_CATALOG}
    for tid in MONEY_TOOLKIT_TOOL_IDS:
        assert tid in cat_map, f"{tid} missing from TOOL_CATALOG"
        assert cat_map[tid].default_in_setup is True, f"{tid} must have default_in_setup=True"

    all_res = prov.ensure_all(include_docker=False, include_models=False)
    assert all_res["offline_or_test_skipped"] is True
    for tid in MONEY_TOOLKIT_TOOL_IDS:
        assert tid in all_res["tools"]

    ens_res = prov.ensure_ensemble_tools(include_models=False, include_docker=False)
    assert ens_res["offline_or_test_skipped"] is True
    for tid in MONEY_TOOLKIT_TOOL_IDS:
        assert tid in ens_res["tools"]

    # Mocked kiterunner Go-build fallback targets tools/bin/kr(.exe)
    prov_online = ToolProvisioner(repo_root=repo, allow_in_tests=True)
    kr_out_name = "kr.exe" if os.name == "nt" else "kr"

    class _Proc:
        def __init__(self, rc: int = 0, stdout: str = "", stderr: str = "") -> None:
            self.returncode = rc
            self.stdout = stdout
            self.stderr = stderr

    recorded_cmds: List[List[str]] = []

    def _fake_kr_subproc(argv, **kwargs):
        recorded_cmds.append([str(a) for a in argv])
        if len(argv) >= 2 and argv[1] == "clone":
            dst = Path(argv[-1])
            dst.mkdir(parents=True, exist_ok=True)
            (dst / "go.mod").write_text("module github.com/assetnote/kiterunner\n", encoding="utf-8")
        elif len(argv) >= 3 and argv[1] == "build":
            out_idx = list(argv).index("-o") + 1
            out_p = Path(argv[out_idx])
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_bytes(b"kr-binary")
        return _Proc(0)

    with (
        patch.object(prov_online, "_install_github_release_binary", side_effect=FileNotFoundError("no win asset")),
        patch.object(prov_online, "_install_go_tool", return_value=None),
        patch.object(prov_online, "_find_go_binary", return_value="go"),
        patch("engine.tool_provisioner.shutil.which", side_effect=lambda b: "git" if b == "git" else None),
        patch("engine.tool_provisioner._run_quiet_subprocess", side_effect=_fake_kr_subproc),
    ):
        kr_st = prov_online._install_kiterunner()
    assert kr_st.installed is True
    assert kr_st.method == "go_build_src"
    assert Path(kr_st.path_or_source) == repo / "tools" / "bin" / kr_out_name
    assert any("build" in c and "./cmd/kiterunner" in c for c in recorded_cmds)

    # Mocked x8 Cargo git fallback targets tools/bin/x8(.exe)
    x8_name = "x8.exe" if os.name == "nt" else "x8"
    cargo_cmds: List[List[str]] = []

    def _fake_x8_subproc(argv, **kwargs):
        cargo_cmds.append([str(a) for a in argv])
        if "--git" in argv:
            cargo_bin_dir = repo / "tools" / "cargo" / "bin"
            cargo_bin_dir.mkdir(parents=True, exist_ok=True)
            (cargo_bin_dir / x8_name).write_bytes(b"x8-binary")
            return _Proc(0)
        return _Proc(1, stderr="not on crates.io")

    with (
        patch.object(prov_online, "_install_github_release_binary", side_effect=FileNotFoundError("no win asset")),
        patch("engine.tool_provisioner.shutil.which", side_effect=lambda b: "cargo" if b == "cargo" else None),
        patch("engine.tool_provisioner._run_quiet_subprocess", side_effect=_fake_x8_subproc),
    ):
        x8_st = prov_online._install_x8()
    assert x8_st.installed is True
    assert x8_st.method == "cargo_install"
    assert Path(x8_st.path_or_source) == repo / "tools" / "bin" / x8_name
    assert any("--git" in c and "https://github.com/Sh1Yo/x8.git" in c for c in cargo_cmds)


def test_bounty_audit_pipeline_lossless_monotonic_merge(tmp_path: Path) -> None:
    from engine.bounty_audit_pipeline import _collect_generalized_bounty_findings
    from engine.epistemic_state import EpistemicStatus

    repo = tmp_path / "bounty_repo"
    repo.mkdir()
    dup_a = {
        "rule_id": "SEM-AUTH-001",
        "title": "Missing auth check",
        "severity": "HIGH",
        "file_path": "src/app.py",
        "line_number": 10,
        "scanner": "semantic_boundaries",
        "epistemic_status": EpistemicStatus.PROVEN_STATIC_INVARIANT.value,
        "independent_oracles": ["semantic_boundary_ast"],
        "evidence": "ast check failed",
    }
    dup_b = {
        "rule_id": "SEM-AUTH-001",
        "title": "Missing auth check confirmed via runtime",
        "severity": "CRITICAL",
        "file_path": "src/app.py",
        "line_number": 10,
        "scanner": "owasp_zap",
        "epistemic_status": EpistemicStatus.PROVEN_RUNTIME.value,
        "poe_level": 3,
        "independent_oracles": ["owasp_zap_dast"],
        "evidence": "3/3 runtime bypass",
    }

    with (
        patch("engine.bounty_audit_pipeline.scan_repository_ts_auth_edge", return_value=[dup_a]),
        patch(
            "engine.semantic_boundary_detectors.scan_repository_semantic_boundaries",
            return_value={"findings": [dup_b]},
        ),
    ):
        findings, _stats = _collect_generalized_bounty_findings(
            repo,
            scan_profile="hackerone",
            enable_phi_scan=False,
        )

    matched = [f for f in findings if f.get("rule_id") == "SEM-AUTH-001"]
    assert len(matched) == 1
    m = matched[0]
    assert m["epistemic_status"] == EpistemicStatus.PROVEN_RUNTIME.value
    assert m["severity"] == "CRITICAL"
    assert set(m["corroborating_scanners"]) >= {"semantic_boundaries", "owasp_zap"}
    assert set(m["independent_oracles"]) >= {"semantic_boundary_ast", "owasp_zap_dast"}


def test_gate2_shard_regressions_non_source_pins_zap_and_money_adapter(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import importlib.metadata as importlib_metadata
    from engine.claim_verifier import ClaimPreconditionVerifier
    from engine.ensemble_orchestrator import MoneyToolkitAdapter
    from engine.epistemic_state import EpistemicStatus, attach_epistemic_metadata
    from engine.money_toolkit_wrappers import OwaspZapAdapter
    from engine.tool_provisioner import MONEY_TOOLKIT_TOOL_IDS, ToolProvisioner

    # 1. ClaimPreconditionVerifier + attach_epistemic_metadata preserve live/DAST/non-source checkers
    repo = tmp_path / "repo"
    repo.mkdir()
    checker_findings = [
        {
            "rule_id": "CLOUD-DANGLING-01",
            "title": "Dangling CNAME record",
            "scanner": "CloudDanglingAssetChecker",
            "file_path": "cdn.example.com",
            "epistemic_status": EpistemicStatus.UNRESOLVED.value,
        },
        {
            "rule_id": "STATEFUL-BIZ-01",
            "title": "GraphQL state transition bypass",
            "scanner": "StatefulBusinessLogicProber",
            "file_path": "/graphql",
            "epistemic_status": EpistemicStatus.UNRESOLVED.value,
        },
        {
            "rule_id": "JS-BUNDLE-01",
            "title": "Hidden admin route in JS bundle",
            "scanner": "JSBundleDeltaMonitor",
            "file_path": "dist/main.bundle.js#chunk-01",
            "epistemic_status": EpistemicStatus.UNRESOLVED.value,
        },
        {
            "rule_id": "API-JWT-01",
            "title": "JWT alg=none accepted",
            "engine": "api_jwt_sdjwt",
            "file_path": "/oauth/token",
            "z3_status": "sat",
            "z3_witness": "alg=none accepted",
            "epistemic_status": EpistemicStatus.PROVEN_STATIC_INVARIANT.value,
        },
    ]
    enriched = [attach_epistemic_metadata(dict(f)) for f in checker_findings]
    assert "graphql_openapi_authz" in enriched[3]["status_justification"]["independent_oracles"]
    assert enriched[3]["epistemic_status"] == EpistemicStatus.PROVEN_STATIC_INVARIANT.value

    verified = ClaimPreconditionVerifier.apply_to_findings(enriched, repo_root=repo)
    assert len(verified) == len(checker_findings)
    for idx, item in enumerate(verified):
        assert item["epistemic_status"] != EpistemicStatus.REFUTED.value, f"item {idx} wrongly refuted"
        assert item["claim_verification"]["status"] == "not_applicable_non_source"

    # 2. ToolProvisioner._build_pin_constraint_file() always returns a valid constraints file with mcp==1.30.0
    prov = ToolProvisioner(repo_root=tmp_path)
    monkeypatch.setattr(
        importlib_metadata,
        "version",
        lambda pkg: (_ for _ in ()).throw(importlib_metadata.PackageNotFoundError(pkg)),
    )
    c_path = prov._build_pin_constraint_file()
    try:
        assert c_path is not None and c_path.is_file()
        c_txt = c_path.read_text(encoding="utf-8")
        assert "mcp==1.30.0" in c_txt
        assert "opentelemetry-api>=1.45.2" in c_txt
    finally:
        if c_path is not None:
            c_path.unlink(missing_ok=True)

    # 3. OwaspZapAdapter offline vs plan_only behavior
    zap = OwaspZapAdapter(repo_root=tmp_path)
    zap_offline = zap.run("https://example.com", authorized=True, offline=True)
    assert zap_offline["status"] == "skipped:offline"
    assert zap_offline["dropped_count"] == 0

    zap_plan = zap.run(
        "https://example.com",
        authorized=True,
        approach="plan_only",
        offline=True,
        out_dir=tmp_path / "zap_plan",
    )
    assert zap_plan["status"] == "plan_only"
    assert zap_plan["dropped_count"] == 0
    assert Path(zap_plan["plan_path"]).is_file()

    # 4. MoneyToolkitAdapter.run() preserves orchestration_stages as a dict & MONEY_TOOLKIT_TOOL_IDS imports cleanly
    assert len(MONEY_TOOLKIT_TOOL_IDS) == 20
    mt_res = MoneyToolkitAdapter.run(
        str(repo),
        host="https://example.com",
        tools=["interactsh_client", "origin_infra"],
        authorized=True,
        reports_dir=tmp_path / "reports",
    )
    assert isinstance(mt_res["orchestration_stages"], dict)
    assert "stage_1_recon_and_origin" in mt_res["orchestration_stages"]
    assert "stage_3_deep_verification" in mt_res["orchestration_stages"]
