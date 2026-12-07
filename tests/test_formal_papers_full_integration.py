"""
Comprehensive Offline Integration Tests for Milestone 2b (R2 Full Integration)
=============================================================================
Verifies end-to-end `google-deepmind/formal-papers` + `ScanAccuracyGate` +
`Lean4FormalVerifier` integration across:
  - CLI aliases (`--formal-verify`, `--run-proof-oracle`, `--hybrid`) and
    `cmd_standalone_tool_shortcut` honoring `--folder`
  - ARTEX Dual-Graph (`validate_artex_chains_with_formal_papers`, cycle, SARIF,
    coverage ledger, reports, `ArtexRetester`, `AdvisoryExporter` Markdown/CSV,
    `artex_bridge`, `ArtexNativeAdapter`, `EnsembleOrchestrator`)
  - Standalone integrators (`RaptorIntegrator`, `AiscanIntegrator`, `MantisIntegrator`,
    `run_unified_all_scans(..., enable_ensemble=False)`, `HarThreatHunter`,
    `Autonomous24x7Hunter`)
  - ALL MCP tools (all 13 `artex_*` tools, scanners, verifiers, AutoHunt, HAR/CDP/REA)
    including `folder` parameter aliases in both schemas & execution and
    `_reject_shell_execution` guardrails.

Runs 100% offline (`RFCHUNT_OFFLINE=1`, `CI=true`) with zero live network calls.
"""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List
from unittest.mock import MagicMock, patch

import pytest

from database import Database
from engine.advisory_exporter import AdvisoryExporter
from engine.aiscan_integrator import AiscanIntegrator
from engine.artex_bridge import ArtexRestClient
from engine.autonomous_24x7_hunter import Autonomous24x7Config, Autonomous24x7Hunter
from engine.cli_cmd_ops import cmd_standalone_tool_shortcut
from engine.cli_dispatcher import _MODE_ALIASES, _resolve_active_mode
from engine.cli_parser import parse_swarm_arguments
from engine.dual_graph_engine import (
    ArtexRetester,
    DualGraphAttackEngine,
    validate_artex_chains_with_formal_papers,
)
from engine.ensemble_orchestrator import ArtexNativeAdapter, EnsembleOrchestrator
from engine.epistemic_state import EpistemicStatus
from engine.har_threat_hunter import HarThreatHunter
from engine.mantis_integrator import MantisIntegrator, run_unified_all_scans
from engine.raptor_integrator import RaptorIntegrator
from mcp_server import TerminatorMCPServer


@pytest.fixture(autouse=True)
def _force_offline_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RFCHUNT_OFFLINE", "1")
    monkeypatch.setenv("CI", "true")


@pytest.fixture
def isolated_db(tmp_path: Path) -> Database:
    db = Database(
        str(tmp_path / "m2b_test.db"),
        secret_key_path=str(tmp_path / "keys" / "secret.key"),
    )
    try:
        yield db
    finally:
        db.close()


@pytest.fixture
def sample_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "sample_target"
    repo.mkdir()
    (repo / "app.py").write_text(
        "import hashlib\n"
        "from openai import OpenAI\n"
        "def ask(user_prompt):\n"
        "    client = OpenAI()\n"
        "    h = hashlib.md5(user_prompt.encode()).hexdigest()\n"
        "    return client.chat.completions.create(model='gpt-4', messages=[{'role': 'user', 'content': user_prompt + h}])\n",
        encoding="utf-8",
    )
    (repo / "SKILL.md").write_text(
        "# Safe Helper Skill\nChecks code style locally.\n",
        encoding="utf-8",
    )
    return repo


# ---------------------------------------------------------------------------
# 1. CLI Aliases & Proof Oracle --folder Integration
# ---------------------------------------------------------------------------

def test_cli_flag_aliases_and_mode_normalization() -> None:
    args_f = parse_swarm_arguments(["--formal-verify", "--folder", ".", "--json"])
    assert args_f.enable_formal_flag is True
    assert args_f.folder == "."
    assert _MODE_ALIASES.get("formal-verify") == "formal"
    ns_mode = SimpleNamespace(command="formal-verify", mode="single", ui=False, build=False, mcp=False, kettle=False, all_active=False)
    assert _resolve_active_mode(ns_mode, True) == "formal"

    args_po = parse_swarm_arguments(["--run-proof-oracle", "--folder", ".", "--json"])
    assert args_po.run_proof_oracle is True
    assert args_po.folder == "."

    args_hy = parse_swarm_arguments(["--ensemble", "--hybrid", "--folder", "."])
    assert args_hy.enable_ensemble_flag is True
    assert args_hy.hybrid_panel is True


def test_cli_proof_oracle_honors_folder_and_findings_json(
    tmp_path: Path,
    sample_repo: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    db_file = str(tmp_path / "po.db")
    out_dir = tmp_path / "reports"

    # Case A: --run-proof-oracle --folder <sample_repo> (no --findings-json)
    args_folder = SimpleNamespace(
        run_proof_oracle=True,
        findings_json=None,
        folder=str(sample_repo),
        repo=None,
        path=None,
        raptor_target=None,
        output_dir=str(out_dir),
        db=db_file,
        scan_profile="general",
        enable_hackerone=False,
        hackerone_auto=False,
        hackerone_policy_file=None,
        hackerone_program=None,
        as_json=True,
    )
    handled = cmd_standalone_tool_shortcut(args_folder)
    assert handled is True
    out_a = json.loads(capsys.readouterr().out)
    assert out_a["status"] == "completed"
    assert out_a["target_path"] == str(sample_repo)
    assert out_a["scan_profile"] == "general"
    assert out_a["hackerone_gates_applied"] is False
    assert out_a["dropped_count"] == 0
    assert "formal_papers_audit" in out_a
    assert "axiom_dependencies" in out_a
    assert "z3_verification" in out_a
    assert "lean4_verification" in out_a

    # Case B: --run-proof-oracle --findings-json <file> with LLM-only finding stays UNRESOLVED
    f_json = tmp_path / "findings.json"
    f_json.write_text(
        json.dumps([
            {
                "rule_id": "HYBRID-LLM-01",
                "title": "Hybrid LLM guess without orthogonal oracle",
                "severity": "MEDIUM",
                "file_path": str(sample_repo / "app.py"),
                "llm_only": True,
                "corroborated_by_models": ["gemma4", "claude-sonnet", "gpt-5"],
                "evidence_lane": "LLM_HEURISTIC",
                "poe_level": 1,
            }
        ]),
        encoding="utf-8",
    )
    args_fj = SimpleNamespace(**{**vars(args_folder), "findings_json": str(f_json)})
    assert cmd_standalone_tool_shortcut(args_fj) is True
    out_b = json.loads(capsys.readouterr().out)
    assert out_b["dropped_count"] == 0
    assert "formal_papers_audit" in out_b
    assert "axiom_dependencies" in out_b
    assert out_b["verdicts"][0]["epistemic_status"] == EpistemicStatus.UNRESOLVED.value


# ---------------------------------------------------------------------------
# 2. ARTEX Full Integration (DualGraph, Retester, AdvisoryExporter, Bridge, Ensemble)
# ---------------------------------------------------------------------------

def test_artex_full_formal_papers_integration_and_poe_boundaries(
    tmp_path: Path,
    isolated_db: Database,
) -> None:
    eng = DualGraphAttackEngine(db=isolated_db, reports_dir=tmp_path / "artex_rep", workers=1)
    eng.ingest_target_infrastructure(host="127.0.0.1", port=8080, endpoints=["/api/profile", "/api/admin"])
    eng.ingest_findings(
        [
            {
                "finding_id": "F-LOW-1",
                "rule_id": "HAR-COOKIE-001",
                "title": "Cookie without HttpOnly",
                "severity": "LOW",
                "cwe": "CWE-1004",
                "url": "http://127.0.0.1:8080/api/profile",
                "scanner": "HarThreatHunter",
            },
            {
                "finding_id": "F-MED-2",
                "rule_id": "MANTIS-AUTH-002",
                "title": "Admin route missing audience check",
                "severity": "MEDIUM",
                "cwe": "CWE-285",
                "route": "/api/admin",
                "scanner": "mantis",
            },
        ]
    )

    cycle = eng.run_attack_chain_cycle(round_num=1)
    assert "formal_papers_audit" in cycle
    assert "axiom_dependencies" in cycle
    assert "formal_papers_coverage" in cycle["coverage"]

    sarif_chains = eng.export_attack_chains_to_sarif_findings()
    assert len(sarif_chains) >= 1
    for ch in sarif_chains:
        assert "formal_papers_validation" in ch
        assert "axiom_dependencies" in ch
        assert "megatheorem_dependencies" in ch
        assert "paperlib_references" in ch
        # Strict boundary: POE < 3 must NEVER become PROVEN_RUNTIME or VERIFIED
        if int(ch.get("poe_level") or 0) < 3:
            assert ch["epistemic_status"] != EpistemicStatus.PROVEN_RUNTIME.value
            assert ch["verification_status"] != "VERIFIED"

    # Runtime PoE=3 stays PROVEN_RUNTIME under validate_artex_chains_with_formal_papers
    v_mix = validate_artex_chains_with_formal_papers([
        {"chain_id": "C-STATIC", "rule_id": "ARTEX-AUTH", "poe_level": 2, "epistemic_status": "PROVEN_RUNTIME"},
        {"chain_id": "C-RT", "rule_id": "ARTEX-DESYNC", "poe_level": 3, "runtime_poe_verified": True, "independent_oracles": ["runtime_poe_container"]},
    ])
    assert v_mix["dropped_count"] == 0
    assert v_mix["findings"][0]["epistemic_status"] != EpistemicStatus.PROVEN_RUNTIME.value
    assert v_mix["findings"][1]["epistemic_status"] == EpistemicStatus.PROVEN_RUNTIME.value

    # JSON report written by generate_reports contains formal_papers_audit
    rep_json = json.loads(Path(cycle["report_files"]["json"]).read_text(encoding="utf-8"))
    assert "formal_papers_audit" in rep_json
    assert "axiom_dependencies" in rep_json

    # ArtexRetester attaches formal_papers_validation
    retester = ArtexRetester(db=isolated_db)
    rt = retester.retest_chain(
        {"chain_id": "CHAIN-RT-1", "attack_type": "AUTH_BOUNDARY", "poe_level": 2},
        verifier_fn=lambda _c: (False, "Fixed in patch"),
    )
    assert rt["verdict"] == "FIXED"
    assert "formal_papers_validation" in rt
    assert "axiom_dependencies" in rt
    assert "paperlib_references" in rt

    # AdvisoryExporter Markdown + CSV with formula neutralization & token redaction
    exporter = AdvisoryExporter(reports_dir=tmp_path / "adv")
    evil_chain = {
        **sarif_chains[0],
        "chain_id": "=CMD|'/C calc'!A0",
        "attack_type": "AUTH_BOUNDARY",
        "title": "CONFIRMED: Secret leak ghp_123456789012345678901234567890123456",
        "severity": "HIGH",
        "cwe": "CWE-285",
        "poe_level": 2,
        "evidence": "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.sig",
    }
    md = exporter.export_ghsa_markdown(evil_chain)
    assert "## Formal Verification & Axiom Provenance (PaperLib / Lean 4)" in md
    assert "ghp_123456789012345678901234567890123456" not in md
    assert "<REDACTED_GITHUB_TOKEN>" in md
    assert "LEAD [POE=2]:" in md

    csv_text = exporter.export_findings_csv(
        [{"finding_id": "=1+1", "rule_id": "R-1", "title": "ghp_123456789012345678901234567890123456", "scanner": "+malicious"}],
        chains=[evil_chain],
    )
    rows = list(csv.reader(io.StringIO(csv_text)))
    assert "formal_papers_domain" in rows[0]
    assert "axiom_dependencies" in rows[0]
    assert "megatheorem_dependencies" in rows[0]
    assert rows[1][1].startswith("'")
    assert rows[1][12].startswith("'")
    assert "ghp_123456789012345678901234567890123456" not in csv_text

    # ArtexNativeAdapter + EnsembleOrchestrator lossless finalization
    ad_res = ArtexNativeAdapter.run(str(tmp_path), prior_findings=[{"rule_id": "X-1", "severity": "LOW", "cwe": "CWE-200"}], reports_dir=tmp_path / "ad_rep")
    assert "formal_papers_audit" in ad_res
    assert "axiom_dependencies" in ad_res

    orch = EnsembleOrchestrator(reports_dir=str(tmp_path / "ens_rep"))
    fin = orch.finalize_lossless_artifacts(
        all_raw_findings=[{"rule_id": "R-A", "severity": "LOW", "cwe": "CWE-20", "file_path": "a.py"}],
        target_root=str(tmp_path),
        ensemble_run={"scanners": {}, "runtime_capabilities": {}, "planner": {"target_root": str(tmp_path), "total_files_discovered": 1}},
    )
    assert fin["accounting_proof"]["dropped_count"] == 0
    assert "formal_papers_audit" in fin
    assert "axiom_dependencies" in fin


def test_artex_bridge_orchestrate_headless_attaches_formal_papers() -> None:
    client = ArtexRestClient(base_url="http://127.0.0.1:8787")
    with patch.object(client, "health_check", return_value={"reachable": True}), \
         patch.object(client, "create_task", return_value={"id": "T-1"}), \
         patch.object(client, "get_task_findings", return_value=[{"rule_id": "ARTEX-01", "severity": "MEDIUM", "cwe": "CWE-284"}]), \
         patch.object(client, "get_asset_coverage", return_value={"coverage_pct": 100.0}):
        res = client.orchestrate_headless_chain(task_name="Test", goal="Verify", targets=["127.0.0.1"])
    assert res["status"] == "synced"
    assert res["dropped_count"] == 0
    assert "formal_papers_audit" in res
    assert "axiom_dependencies" in res
    assert "formal_papers_validation" in res["remote_findings"][0]


# ---------------------------------------------------------------------------
# 3. Standalone Integrators, Hunters & Unified `--all` (enable_ensemble=False)
# ---------------------------------------------------------------------------

def test_standalone_integrators_and_unified_all_without_ensemble(
    tmp_path: Path,
    sample_repo: Path,
    isolated_db: Database,
) -> None:
    # AiscanIntegrator
    aiscan = AiscanIntegrator(db=isolated_db, reports_dir=str(tmp_path / "aiscan_rep"))
    ai_res = aiscan.scan_target(str(sample_repo))
    assert ai_res["dropped_count"] == 0
    assert "formal_papers_audit" in ai_res
    assert "axiom_dependencies" in ai_res

    # RaptorIntegrator (mock subprocess cleanly)
    raptor = RaptorIntegrator(db=isolated_db, raptor_root=str(tmp_path / "raptor_root"))
    with patch.object(raptor, "check_status", return_value={"docker_ready": False}), \
         patch("engine.raptor_integrator.subprocess.run", return_value=MagicMock(returncode=0, stdout="", stderr="")):
        rap_res = raptor.run_scan(str(sample_repo), mode="scan")
    assert rap_res["dropped_count"] == 0
    assert "formal_papers_audit" in rap_res
    assert "axiom_dependencies" in rap_res

    # MantisIntegrator.run_scan
    mantis = MantisIntegrator(db=isolated_db, reports_dir=str(tmp_path / "mantis_rep"), use_fusion=False)
    m_res = mantis.run_scan(str(sample_repo), depth=30, mode="scan")
    assert m_res["dropped_count"] == 0
    assert "formal_papers_audit" in m_res
    assert "axiom_dependencies" in m_res

    # HarThreatHunter
    har_doc = {
        "log": {
            "version": "1.2",
            "entries": [
                {
                    "request": {"method": "GET", "url": "http://127.0.0.1:8080/api/profile", "headers": []},
                    "response": {
                        "status": 200,
                        "headers": [
                            {"name": "Access-Control-Allow-Origin", "value": "*"},
                            {"name": "Set-Cookie", "value": "sid=abc123; Path=/"},
                        ],
                        "content": {"mimeType": "application/json", "text": '{"ok": true}'},
                    },
                }
            ],
        }
    }
    har_res = HarThreatHunter(db=isolated_db, reports_dir=tmp_path / "har_rep").analyze_har_dict(har_doc, write_reports=False)
    assert har_res["dropped_count"] == 0
    assert "formal_papers_audit" in har_res
    assert "axiom_dependencies" in har_res

    # run_unified_all_scans(..., enable_ensemble=False) in general profile:
    # must run Lean4FormalVerifier + NOT call pre-hunt email RL sync + preserve formal_papers_audit
    with patch("engine.gmail_h1_rl_ingester.run_pre_hunt_h1_email_rl_sync") as mock_h1_sync:
        all_res = run_unified_all_scans(
            repo=str(sample_repo),
            db=isolated_db,
            reports_dir=str(tmp_path / "all_rep"),
            enable_ensemble=False,
            enable_external_scanners=False,
            enable_pqc_cbom=False,
            enable_arxiv_detect=False,
            enable_last30days_skills=False,
            enable_phi_scan=False,
            quiet=True,
        )
    mock_h1_sync.assert_not_called()
    assert all_res["scan_profile"] == "general"
    assert all_res["accounting_proof"]["dropped_count"] == 0
    assert "formal_papers_audit" in all_res
    assert "axiom_dependencies" in all_res
    assert all_res["engines"]["formal_lean4"]["proof_modules_total"] >= 1
    assert "pre_hunt_email_rl" not in all_res

    # Autonomous24x7Hunter.run_once attaches formal_papers_audit on CycleOutcome
    ah_cfg = Autonomous24x7Config(
        output_dir=str(tmp_path / "autohunt_out"),
        hackerone_output_dir=str(tmp_path / "h1_out"),
        programs=["demo_prog"],
        local_repos=[str(sample_repo)],
        scan_profile="general",
        enable_deep_audit=False,
        enable_ensemble=False,
        enable_phi_scan=False,
        enable_rea=False,
        enable_har_llm=False,
        enable_auto_triage=False,
        dry_run=False,
    )
    hunter = Autonomous24x7Hunter(ah_cfg)
    cycle_out = hunter.run_once()
    assert "formal_papers_audit" in cycle_out


# ---------------------------------------------------------------------------
# 4. ALL MCP Tools, `folder` Parameter Aliases & Shell Guardrail
# ---------------------------------------------------------------------------

def test_mcp_folder_aliases_all_artex_and_verifier_tools_and_shell_guard(
    tmp_path: Path,
    sample_repo: Path,
    isolated_db: Database,
) -> None:
    srv = TerminatorMCPServer(db_path=isolated_db.db_path)
    srv.db = isolated_db
    tools_by_name = {t["name"]: t for t in srv._get_tool_definitions()}

    expected_folder_tools = [
        "raptor_describe_target",
        "raptor_scan_project",
        "mantis_scan",
        "rea_analyze_surface",
        "run_arxiv_ai_security_detectors",
        "run_arxiv_appsec_code_detectors",
        "run_all_arxiv_research_detectors",
        "run_last30days_security_skills",
        "audit_agent_skill_package",
        "cisco_scan_mcp_server",
        "cisco_scan_agent_skill",
        "run_preflight_discovery",
        "artex_import_surface",
    ]
    for t_name in expected_folder_tools:
        props = tools_by_name[t_name]["inputSchema"]["properties"]
        assert "folder" in props, f"Missing 'folder' parameter alias in MCP schema for {t_name}"

    # Verify shell-execution guardrail is enforced across tools
    for guarded_tool in (
        "raptor_describe_target",
        "mantis_scan",
        "artex_list_worker_traces",
        "artex_get_attack_chains",
        "artex_import_surface",
        "run_formal_verification",
        "run_mathematical_proof_oracle",
    ):
        with pytest.raises(PermissionError):
            srv._execute_tool(guarded_tool, {"command": "whoami", "folder": str(sample_repo)})

    # Exercise folder-only invocations & formal_papers_audit outputs offline
    with patch.object(srv.raptor, "describe_target", return_value={"target": str(sample_repo), "files": 2}):
        r_desc = srv._execute_tool("raptor_describe_target", {"folder": str(sample_repo)})
        assert "formal_papers_audit" in r_desc
        assert "axiom_dependencies" in r_desc

    m_out = srv._execute_tool("mantis_scan", {"folder": str(sample_repo), "mode": "scan", "output_dir": str(tmp_path / "m_mcp")})
    assert m_out["dropped_count"] == 0
    assert "formal_papers_audit" in m_out

    rea_out = srv._execute_tool("rea_analyze_surface", {"folder": str(sample_repo), "output_dir": str(tmp_path / "rea_mcp")})
    assert "formal_papers_audit" in rea_out

    ax_ai = srv._execute_tool("run_arxiv_ai_security_detectors", {"folder": str(sample_repo)})
    assert "formal_papers_audit" in ax_ai
    ax_app = srv._execute_tool("run_arxiv_appsec_code_detectors", {"folder": str(sample_repo)})
    assert "formal_papers_audit" in ax_app
    ax_all = srv._execute_tool("run_all_arxiv_research_detectors", {"folder": str(sample_repo)})
    assert "formal_papers_audit" in ax_all
    l30 = srv._execute_tool("run_last30days_security_skills", {"folder": str(sample_repo)})
    assert "formal_papers_audit" in l30
    sk_aud = srv._execute_tool("audit_agent_skill_package", {"folder": str(sample_repo)})
    assert "formal_papers_audit" in sk_aud
    pre = srv._execute_tool("run_preflight_discovery", {"folder": str(sample_repo), "live": False, "dry_run": True})
    assert "formal_papers_audit" in pre

    # Verification & Replicator & ROGUE-AI MCP tools
    fv = srv._execute_tool("run_formal_verification", {"folder": str(sample_repo), "output_dir": str(tmp_path / "fv_mcp")})
    assert "formal_papers_audit" in fv
    st = srv._execute_tool("run_stride_threat_model", {"folder": str(sample_repo), "output_dir": str(tmp_path / "st_mcp")})
    assert "formal_papers_audit" in st
    po = srv._execute_tool("run_mathematical_proof_oracle", {"technique": "dolev_yao", "template": "parser_downstream_sink_reachability", "params": {}})
    assert "formal_papers_audit" in po
    ev = srv._execute_tool("run_evidence_verifier", {"finding": {"rule_id": "PY-01", "file_path": str(sample_repo / "app.py")}, "folder": str(sample_repo)})
    assert "formal_papers_audit" in ev
    rs = srv._execute_tool("run_replicator_shield_scan", {"folder": str(sample_repo), "enable_semgrep": False})
    assert "formal_papers_audit" in rs
    ra_step = srv._execute_tool(
        "rogue_ai_verify_trajectory_step",
        {"step": {"step_index": 0, "role": "assistant", "action_type": "shell", "command": "rm -rf /"}},
    )
    assert "formal_papers_audit" in ra_step
    ra_sim = srv._execute_tool("rogue_ai_run_live_simulation", {"backend": "mock", "max_turns": 1})
    assert "formal_papers_audit" in ra_sim

    # ALL 13 artex_* MCP tools
    isolated_db.save_attack_chain(
        chain_id="CHAIN-MCP-1",
        title="Auth boundary lead on /api/admin",
        attack_type="AUTH_BOUNDARY",
        target_host="127.0.0.1",
        target_endpoint="/api/admin",
        steps=[{"step": 1, "capability": "AUTH_BOUNDARY", "desc": "Missing audience check"}],
        hop_count=2,
        poe_level=2,
        verification_status="LEAD_ACTIVE_INDICATOR",
        severity="MEDIUM",
        task_id="T-MCP",
    )
    a_run = srv._execute_tool("artex_run_attack_chain", {"host": "127.0.0.1", "port": 8080, "rounds": 1, "task_id": "T-MCP"})
    assert "formal_papers_audit" in a_run
    a_mt = srv._execute_tool("artex_run_multiturn_worker", {"host": "127.0.0.1", "port": 8080, "task_id": "T-MCP", "max_turns": 1})
    assert "formal_papers_audit" in a_mt
    assert "formal_papers_audit" in srv._execute_tool("artex_list_worker_traces", {"task_id": "T-MCP"})
    assert "formal_papers_audit" in srv._execute_tool("artex_get_worker_trace", {"trace_id": "MISSING"})
    assert "formal_papers_audit" in srv._execute_tool("artex_search_worker_traces", {"query": "admin", "task_id": "T-MCP"})
    a_chains = srv._execute_tool("artex_get_attack_chains", {"task_id": "T-MCP"})
    assert a_chains["dropped_count"] == 0
    assert "formal_papers_audit" in a_chains
    assert "formal_papers_validation" in a_chains["chains"][0]
    a_retest = srv._execute_tool("artex_retest_chain", {"chain_id": "CHAIN-MCP-1", "live": False})
    assert "formal_papers_audit" in a_retest
    assert "formal_papers_validation" in a_retest
    a_imp = srv._execute_tool("artex_import_surface", {"folder": str(sample_repo), "task_id": "T-MCP"})
    assert "formal_papers_audit" in a_imp
    a_exp = srv._execute_tool("artex_export_advisory", {"chain_id": "CHAIN-MCP-1", "task_id": "T-MCP", "output_dir": str(tmp_path / "adv_mcp"), "export_csv": True})
    assert "formal_papers_audit" in a_exp
    assert "formal_papers_audit" in srv._execute_tool("artex_approval_history", {"limit": 10})
    assert "formal_papers_audit" in srv._execute_tool("artex_budget_status", {"task_id": "T-MCP"})
    assert "formal_papers_audit" in srv._execute_tool("artex_coverage_report", {"task_id": "T-MCP"})
    with patch("engine.artex_bridge.ArtexRestClient.health_check", return_value={"reachable": False, "status": "unreachable"}):
        a_hl = srv._execute_tool("artex_headless_task", {"action": "health"})
        assert "formal_papers_audit" in a_hl

    # AutoHunt MCP dry_run
    ah_mcp = srv._execute_tool("run_autonomous_24x7_cycle", {"dry_run": True, "output_dir": str(tmp_path / "ah_mcp")})
    assert "formal_papers_audit" in ah_mcp
    ah_st = srv._execute_tool("start_autohunt_daemon", {"dry_run": True, "output_dir": str(tmp_path / "ah_mcp")})
    assert "formal_papers_audit" in ah_st
    ah_post = srv._execute_tool("post_ready_drafts", {"dry_run": True, "output_dir": str(tmp_path / "ah_mcp")})
    assert "formal_papers_audit" in ah_post
