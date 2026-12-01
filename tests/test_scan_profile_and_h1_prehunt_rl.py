"""
Comprehensive Regression Suite for:
  - R1: Strict `general` vs `hackerone` Scan Profile Gate Separation
  - Follow-up: HackerOne-only HIGH/CRITICAL Severity Floor (with lossless `general` preservation)
  - R2: Mandatory Read-Only Pre-Hunt HackerOne Email Rule & RL Ingestion

(`tests/test_scan_profile_and_h1_prehunt_rl.py`)
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List
import urllib.request

import pytest

from engine.bounty_audit_pipeline import run_reusable_bounty_audit
from engine.cash_bounty_tuner import rank_submission_queue, score_finding_cash_ev
from engine.cli_cmd_ops import cmd_hackerone, cmd_standalone_tool_shortcut
from engine.cli_cmd_scanners import _resolve_cli_scan_profile, cmd_all, cmd_deep_audit, cmd_ensemble
from engine.ensemble_orchestrator import EnsembleOrchestrator
from engine.epistemic_state import EpistemicStatus
from engine.gmail_h1_rl_ingester import (
    GmailHackerOneRLFeedbackEngine,
    run_pre_hunt_h1_email_rl_sync,
)
from engine.hackerone_porter import (
    HackerOneApiClient,
    HackerOneAutonomousRunner,
    HackerOneCampaign,
    HackerOnePorter,
    HackerOneTicketStore,
    build_hackerone_report_draft,
    filter_eligible_findings,
)
from engine.mantis_integrator import run_unified_all_scans
from engine.mission_control_server import MissionControlOrchestrator, MissionControlServer
from engine.openpipe_art_bridge import compute_verifiable_rl_reward
from engine.parser_sink_gate import VERDICT_NO_CAPABILITY_DELTA
from engine.proof_oracle_suite import ProofOracleSuite, STATUS_DY_BLOCKED_BY_LAYER, STATUS_SAT_WITNESS
from engine.scan_accuracy_gate import (
    ScanAccuracyGate,
    TIER_ACTIONABLE_NEEDS_RUNTIME_PROOF,
    TIER_HARDENING_OR_NON_BOUNDARY,
    TIER_HIGH_ACCURACY_VERIFIED,
    TIER_REFUTED_INACCURATE,
)
from engine.stride_engine import DynamicStrideThreatEngine
from mcp_server import TerminatorMCPServer
from rfc_hunt_swarm import parse_swarm_arguments


# ---------------------------------------------------------------------------
# 1. All 7 HackerOne Gate Families Skipped in `general` vs Enforced in `hackerone`
# ---------------------------------------------------------------------------


def test_all_seven_hackerone_gates_skipped_in_general_and_enforced_in_hackerone(tmp_path: Path) -> None:
    """
    Proves all 7 HackerOne gate families are skipped in `general` mode (preserving
    `dropped_count == 0`, 4-state epistemic lattice, and attached Z3/AST oracles)
    and strictly enforced in `hackerone` mode (also with `dropped_count == 0`).
    """
    # Repo with BOTH deprecation notice (WEBrick) and trusted-client disclaimer (dRuby)
    repo = tmp_path / "mixed_legacy_repo"
    repo.mkdir()
    (repo / "README.md").write_text(
        "# LegacyComponent\n"
        "> Notice: This repository is deprecated and no longer maintained.\n"
        "This library is for trusted clients only; never expose to untrusted networks.\n",
        encoding="utf-8",
    )
    (repo / "src").mkdir()
    (repo / "src" / "server.rb").write_text("def handle(req); req; end\n", encoding="utf-8")

    # 1. Unamplified DoS (AssetScopeGate)
    f_dos = {
        "rule_id": "H1-GATE-DOS",
        "title": "Unhandled exception crash on empty header",
        "description": "Causes uncaught exception and process termination.",
        "severity": "HIGH",
        "cwe": "CWE-400",
        "file_path": str(repo / "src" / "server.rb"),
        "line_number": 1,
        "poe_level": 1,
    }
    # 2. Ruby bundled gem (net-smtp)
    f_gem = {
        "rule_id": "H1-GATE-GEM",
        "title": "Net::SMTP#tlsconnect Omits Hostname Verification for Caller-Supplied SSLContext",
        "description": "Missing post_connection_check in lib/net/smtp.rb allows MITM.",
        "file_path": "lib/net/smtp.rb",
        "line_number": 584,
        "severity": "HIGH",
        "cwe": "CWE-297",
        "poe_level": 3,
        "poc_verified_runtime": 1,
        "runtime_poe_verified": True,
        "epistemic_status": EpistemicStatus.PROVEN_RUNTIME.value,
        "independent_oracles": ["runtime_poe_container"],
    }
    # 3. OSS dev framework (TapeAgents)
    f_oss = {
        "rule_id": "H1-GATE-OSS",
        "title": "ServiceNow/TapeAgents: Unsafe pickle.loads IPC Over /tmp Sockets",
        "description": "Open-source developer framework local /tmp socket deserialization.",
        "file_path": "tapeagents/remote_environment.py",
        "line_number": 42,
        "severity": "HIGH",
        "cwe": "CWE-502",
        "poe_level": 3,
        "poc_verified_runtime": 1,
        "runtime_poe_verified": True,
        "epistemic_status": EpistemicStatus.PROVEN_RUNTIME.value,
        "independent_oracles": ["runtime_poe_container"],
    }
    # 4 & 5. Deprecated repo (WEBrick) + trusted-client / non-boundary STRIDE disclaimer (dRuby)
    f_deprecated_trusted = {
        "rule_id": "H1-GATE-DEPR-TRUSTED",
        "title": "Missing TLS hostname verification in LegacyComponent",
        "file_path": str(repo / "src" / "server.rb"),
        "line_number": 1,
        "severity": "HIGH",
        "cwe": "CWE-297",
        "poe_level": 1,
    }
    # 6. RFC parser-vs-sink downgrade (URI.parse / to_mailtext)
    f_parser = {
        "rule_id": "H1-GATE-PARSER",
        "title": "RFC 3986 / RFC 6068 URI::MailTo Preserves Raw CR/LF in URI.parse",
        "description": "URI.parse preserves raw CR/LF and URI::MailTo#to_mailtext outputs injected headers.",
        "file_path": "lib/uri/mailto.rb",
        "line_number": 148,
        "severity": "HIGH",
        "cwe": "CWE-93",
        "poe_level": 3,
        "epistemic_status": EpistemicStatus.PROVEN_RUNTIME.value,
        "runtime_poe_verified": True,
        "verification_attempts": 3,
        "successful_reproductions": 3,
        "reproducibility_rate": 1.0,
        "independent_oracles": ["runtime_poe_container"],
    }
    # 7. Level 4 OEM / Android SELinux hardware rule (oppo_bbp / frk_netlink.c)
    f_oem_nl = {
        "rule_id": "H1-GATE-OEM-NL",
        "title": "frk_netlink.c — sk_buff Leak DoS & client_pid Hijack on oplus_frk_nl",
        "file_path": "kernel/framework_stability/oplus_stability_helper/frk_netlink.c",
        "description": "Generic Netlink family oplus_frk_nl omits GENL_ADMIN_PERM.",
        "severity": "HIGH",
        "poe_level": 1,
    }
    # Universal epistemic & attached Z3/AST proof-oracle controls (must hold in BOTH profiles!)
    z3_sat = ProofOracleSuite.verify_dolev_yao_protocol(
        "parser_downstream_sink_reachability",
        params={
            "parser_preserves_ctl": True,
            "has_downstream_sink": True,
            "downstream_sink_sanitizes_ctl": False,
            "grants_capability_beyond_api_design": True,
            "sink_crosses_trust_boundary": True,
        },
    )
    f_sat = z3_sat.apply_to_finding({
        "rule_id": "ORACLE-SAT-01",
        "title": "Unescaped downstream SMTP socket injection",
        "severity": "HIGH",
        "cwe": "CWE-93",
        "file_path": str(repo / "src" / "server.rb"),
        "line_number": 1,
        "poe_level": 2,
        "independent_oracles": ["z3_dolev_yao_oracle"],
    })
    dy_refuted = ProofOracleSuite.verify_dolev_yao_protocol(
        "auth_redirect_channel_model",
        params={"tls_enabled": True, "tls_hostname_verified": True},
    )
    f_refuted = dy_refuted.apply_to_finding({
        "rule_id": "ORACLE-REFUTED-01",
        "title": "Claimed MITM session sniff over verified TLS",
        "severity": "HIGH",
        "cwe": "CWE-319",
        "file_path": str(repo / "src" / "server.rb"),
        "line_number": 1,
    })

    batch = [f_dos, f_gem, f_oss, f_deprecated_trusted, f_parser, f_oem_nl, f_sat, f_refuted]

    # (A) GENERAL PROFILE: zero HackerOne gates applied, 4-state lattice & attached oracles preserved
    out_gen = ScanAccuracyGate.apply_to_findings(batch, target_root=str(repo), scan_profile="general")
    assert out_gen["summary"]["scan_profile"] == "general"
    assert out_gen["summary"]["hackerone_gates_applied"] is False
    assert out_gen["summary"]["dropped_count"] == 0
    assert len(out_gen["findings"]) == len(batch)

    by_gen = {f["rule_id"]: f for f in out_gen["findings"]}
    for rid in ("H1-GATE-DOS", "H1-GATE-GEM", "H1-GATE-OSS", "H1-GATE-DEPR-TRUSTED", "H1-GATE-PARSER", "H1-GATE-OEM-NL"):
        fg = by_gen[rid]
        assert fg["scan_profile"] == "general"
        assert fg["hackerone_gates_applied"] is False
        assert fg["accuracy_tier"] != TIER_HARDENING_OR_NON_BOUNDARY
        assert "stride_boundary_verdict" not in fg
        assert "evidence_standard_verdict" not in fg
        assert "parser_sink_verdict" not in fg

    # Runtime-proven findings remain HIGH_ACCURACY_VERIFIED in general mode
    assert by_gen["H1-GATE-GEM"]["accuracy_tier"] == TIER_HIGH_ACCURACY_VERIFIED
    assert by_gen["H1-GATE-OSS"]["accuracy_tier"] == TIER_HIGH_ACCURACY_VERIFIED
    assert by_gen["H1-GATE-PARSER"]["accuracy_tier"] == TIER_HIGH_ACCURACY_VERIFIED
    # Attached Z3 SAT witness & Dolev-Yao refutation preserved in general mode
    assert by_gen["ORACLE-SAT-01"]["proof_oracle_status"] == STATUS_SAT_WITNESS
    assert "proof_oracle:sat_witness_present" in by_gen["ORACLE-SAT-01"]["scan_accuracy_gate"]["accuracy_flags"]
    assert by_gen["ORACLE-SAT-01"]["epistemic_status"] == EpistemicStatus.PROVEN_STATIC_INVARIANT.value
    assert by_gen["ORACLE-REFUTED-01"]["accuracy_tier"] == TIER_REFUTED_INACCURATE
    assert by_gen["ORACLE-REFUTED-01"]["epistemic_status"] == EpistemicStatus.REFUTED.value
    # Unproven static items keep UNRESOLVED in general mode
    assert by_gen["H1-GATE-DOS"]["epistemic_status"] == EpistemicStatus.UNRESOLVED.value

    # (B) HACKERONE PROFILE: all 7 gate families strictly enforced, dropped_count == 0
    ruby_meta = {"handle": "ruby", "offers_bounties": True}
    out_h1_ruby = ScanAccuracyGate.apply_to_findings(
        [f_dos, f_gem, f_deprecated_trusted, f_parser],
        target_root=str(repo),
        program_meta=ruby_meta,
        scan_profile="hackerone",
    )
    assert out_h1_ruby["summary"]["scan_profile"] == "hackerone"
    assert out_h1_ruby["summary"]["hackerone_gates_applied"] is True
    assert out_h1_ruby["summary"]["dropped_count"] == 0
    by_h1_r = {f["rule_id"]: f for f in out_h1_ruby["findings"]}
    assert by_h1_r["H1-GATE-DOS"]["accuracy_tier"] == TIER_HARDENING_OR_NON_BOUNDARY
    assert by_h1_r["H1-GATE-DOS"]["scan_accuracy_gate"]["dos_filtered"] is True
    assert by_h1_r["H1-GATE-GEM"]["accuracy_tier"] == TIER_HARDENING_OR_NON_BOUNDARY
    assert by_h1_r["H1-GATE-GEM"]["scan_accuracy_gate"]["recommended_action"] == "upstream_github_security_advisory"
    assert by_h1_r["H1-GATE-DEPR-TRUSTED"]["accuracy_tier"] == TIER_HARDENING_OR_NON_BOUNDARY
    assert by_h1_r["H1-GATE-DEPR-TRUSTED"]["scan_accuracy_gate"]["crosses_trust_boundary"] is False
    assert by_h1_r["H1-GATE-DEPR-TRUSTED"]["scan_accuracy_gate"]["asset_actively_maintained"] is False
    assert by_h1_r["H1-GATE-PARSER"]["accuracy_tier"] == TIER_HARDENING_OR_NON_BOUNDARY
    assert by_h1_r["H1-GATE-PARSER"]["parser_sink_verdict"]["verdict"] == VERDICT_NO_CAPABILITY_DELTA

    # OSS dev framework enforced under enterprise program_meta
    out_h1_oss = ScanAccuracyGate.apply_to_findings(
        [f_oss],
        program_meta={"handle": "servicenow-disclosure", "offers_bounties": True},
        scan_profile="hackerone",
    )
    assert out_h1_oss["summary"]["dropped_count"] == 0
    assert out_h1_oss["findings"][0]["accuracy_tier"] == TIER_HARDENING_OR_NON_BOUNDARY
    assert "scope:oss_dev_framework_not_prod_infra" in out_h1_oss["findings"][0]["scan_accuracy_gate"]["accuracy_flags"]

    # Level 4 OEM / Android SELinux NETLINK_GENERIC enforced under oppo_bbp / hackerone
    out_h1_oem = ScanAccuracyGate.apply_to_findings(
        [f_oem_nl],
        program_meta={"handle": "oppo_bbp", "min_evidence_standard": 4, "offers_bounties": True},
        scan_profile="hackerone",
    )
    assert out_h1_oem["summary"]["dropped_count"] == 0
    oem_f = out_h1_oem["findings"][0]
    assert oem_f["hackerone_gates_applied"] is True
    assert oem_f["evidence_standard_verdict"]["required_evidence_level"] == 4
    assert oem_f["evidence_standard_verdict"]["is_eligible"] is False
    assert oem_f["proof_oracle_status"] == STATUS_DY_BLOCKED_BY_LAYER
    assert oem_f["accuracy_tier"] == TIER_REFUTED_INACCURATE


# ---------------------------------------------------------------------------
# 2. Mixed-Batch Consistency
# ---------------------------------------------------------------------------


def test_mixed_batch_partial_program_handle_consistency() -> None:
    f_no_handle = {
        "rule_id": "MIX-1",
        "title": "Unhandled exception crash on empty header",
        "severity": "HIGH",
        "cwe": "CWE-400",
        "file_path": "src/a.rb",
    }
    f_with_handle = {
        "rule_id": "MIX-2",
        "title": "Net::SMTP#tlsconnect omits hostname check",
        "severity": "HIGH",
        "cwe": "CWE-297",
        "file_path": "lib/net/smtp.rb",
        "program_handle": "ruby",
    }

    # Omitted scan_profile with partial program_handle -> BOTH evaluate consistently under hackerone
    out_h1 = ScanAccuracyGate.apply_to_findings([dict(f_no_handle), dict(f_with_handle)])
    assert out_h1["summary"]["scan_profile"] == "hackerone"
    assert out_h1["summary"]["hackerone_gates_applied"] is True
    assert all(f["scan_profile"] == "hackerone" and f["hackerone_gates_applied"] is True for f in out_h1["findings"])
    assert out_h1["findings"][0]["accuracy_tier"] == TIER_HARDENING_OR_NON_BOUNDARY

    # Explicit scan_profile="general" overrides partial program_handle across entire batch
    out_gen = ScanAccuracyGate.apply_to_findings([dict(f_no_handle), dict(f_with_handle)], scan_profile="general")
    assert out_gen["summary"]["scan_profile"] == "general"
    assert out_gen["summary"]["hackerone_gates_applied"] is False
    assert all(f["scan_profile"] == "general" and f["hackerone_gates_applied"] is False for f in out_gen["findings"])
    assert out_gen["findings"][0]["accuracy_tier"] == TIER_ACTIONABLE_NEEDS_RUNTIME_PROOF


# ---------------------------------------------------------------------------
# 3. End-to-End Entrypoints & Defaults
# ---------------------------------------------------------------------------


def test_cli_parser_and_entrypoint_defaults_general_vs_hackerone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # 3a. CLI parser defaults
    args_gen = parse_swarm_arguments(["--all", "--folder", str(tmp_path)])
    assert args_gen.scan_profile is None
    assert args_gen.hackerone_min_severity == "high"
    prof_gen, pm_gen, pol_gen = _resolve_cli_scan_profile(args_gen)
    assert prof_gen == "general"
    assert pm_gen is None
    assert pol_gen == ""

    args_h1 = parse_swarm_arguments(["--hackerone", "--hackerone-program", "ruby"])
    prof_h1, pm_h1, _ = _resolve_cli_scan_profile(args_h1)
    assert prof_h1 == "hackerone"
    assert pm_h1 == {"handle": "ruby"}

    # 3b. --run-proof-oracle honors general vs hackerone + program_handle isolation
    findings_file = tmp_path / "findings.json"
    findings_file.write_text(
        json.dumps([
            {
                "rule_id": "ORACLE-DOS-1",
                "title": "Unhandled exception crash on empty header",
                "severity": "HIGH",
                "cwe": "CWE-400",
                "file_path": "src/server.py",
                "program_handle": "ruby",
            }
        ]),
        encoding="utf-8",
    )
    # Without --scan-profile hackerone and without --hackerone-program, wait: finding has program_handle="ruby",
    # so explicit `--scan-profile general` forces general, and `--scan-profile hackerone` enforces hackerone.
    args_po_gen = parse_swarm_arguments([
        "--proof-oracle",
        "--findings-json",
        str(findings_file),
        "--scan-profile",
        "general",
        "--db",
        str(tmp_path / "po.db"),
    ])
    assert cmd_standalone_tool_shortcut(args_po_gen) is True
    po_gen_out = json.loads(capsys.readouterr().out)
    assert po_gen_out["scan_profile"] == "general"
    assert po_gen_out["hackerone_gates_applied"] is False
    assert po_gen_out["verdicts"][0]["accuracy_tier"] == TIER_ACTIONABLE_NEEDS_RUNTIME_PROOF

    args_po_h1 = parse_swarm_arguments([
        "--proof-oracle",
        "--findings-json",
        str(findings_file),
        "--scan-profile",
        "hackerone",
        "--hackerone-program",
        "ruby",
        "--db",
        str(tmp_path / "po.db"),
    ])
    assert cmd_standalone_tool_shortcut(args_po_h1) is True
    po_h1_out = json.loads(capsys.readouterr().out)
    assert po_h1_out["scan_profile"] == "hackerone"
    assert po_h1_out["hackerone_gates_applied"] is True
    assert po_h1_out["verdicts"][0]["accuracy_tier"] == TIER_HARDENING_OR_NON_BOUNDARY

    # 3c. cmd_all & cmd_ensemble & cmd_deep_audit wire scan_profile="general" by default and NEVER call RL sync
    rl_calls: List[str] = []
    monkeypatch.setattr(
        "engine.gmail_h1_rl_ingester.run_pre_hunt_h1_email_rl_sync",
        lambda **kw: rl_calls.append("called") or {"status": "mocked"},
    )
    monkeypatch.setattr(
        "engine.gmail_h1_rl_ingester.GmailHackerOneRLFeedbackEngine.sync_and_export",
        lambda *a, **kw: rl_calls.append("engine_called") or {"status": "mocked"},
    )

    captured_all: Dict[str, Any] = {}
    monkeypatch.setattr(
        "engine.mantis_integrator.run_unified_all_scans",
        lambda **kw: captured_all.update(kw) or {
            "target_path": str(tmp_path),
            "scan_profile": kw.get("scan_profile", "general"),
            "hackerone_gates_applied": kw.get("scan_profile") == "hackerone",
            "elapsed_sec": 0.1,
            "fusion_enabled": True,
            "fusion_models": [],
            "total_aggregated_findings": 0,
            "severity_counts": {},
            "engines": {},
            "findings": [],
        },
    )
    args_cmd_all = parse_swarm_arguments(["--all", "--folder", str(tmp_path), "--json", "--output-dir", str(tmp_path / "out_all")])
    cmd_all(args_cmd_all)
    capsys.readouterr()
    assert captured_all["scan_profile"] == "general"
    assert rl_calls == []

    captured_ens: Dict[str, Any] = {}
    monkeypatch.setattr(
        EnsembleOrchestrator,
        "run_standalone",
        lambda self, target_path, **kw: captured_ens.update(kw) or {
            "target_path": target_path,
            "scan_profile": kw.get("scan_profile", "general"),
            "hackerone_gates_applied": kw.get("scan_profile") == "hackerone",
            "scan_accuracy_summary": {"dropped_count": 0},
            "all_findings": [],
            "findings": [],
            "total_findings": 0,
            "zero_findings_dropped": True,
            "accounting_proof": {"dropped_count": 0},
            "tools": {},
            "report_files": {},
        },
    )
    args_cmd_ens = parse_swarm_arguments(["--ensemble", "--folder", str(tmp_path), "--json", "--output-dir", str(tmp_path / "out_ens")])
    cmd_ensemble(args_cmd_ens)
    capsys.readouterr()
    assert captured_ens["scan_profile"] == "general"
    assert rl_calls == []

    # cmd_deep_audit default general vs hackerone
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "README.md").write_text("Deprecated and for trusted clients only.\n", encoding="utf-8")
    fake_report = SimpleNamespace(
        to_dict=lambda: {
            "repo_path": str(tmp_path),
            "findings": [
                {
                    "rule_id": "DA-1",
                    "title": "Missing TLS check",
                    "severity": "MEDIUM",
                    "cwe": "CWE-297",
                    "file_path": str(tmp_path / "app.py"),
                    "line_number": 1,
                }
            ],
            "total_findings": 1,
            "live_proxy_fuzz": {},
            "trust_boundary_review": {},
            "coverage_fuzz": {},
            "report_markdown_path": "",
            "elapsed_sec": 0.01,
        },
        findings=[],
    )
    monkeypatch.setattr("engine.deep_repo_audit.run_deep_repo_audit", lambda *a, **kw: fake_report)
    args_da_gen = parse_swarm_arguments([
        "--deep-audit", "--folder", str(tmp_path), "--json", "--output-dir", str(tmp_path / "da_gen"), "--db", str(tmp_path / "da.db")
    ])
    cmd_deep_audit(args_da_gen)
    da_gen_out = json.loads(capsys.readouterr().out)
    assert da_gen_out["scan_profile"] == "general"
    assert da_gen_out["hackerone_gates_applied"] is False
    assert da_gen_out["findings"][0]["accuracy_tier"] == TIER_ACTIONABLE_NEEDS_RUNTIME_PROOF
    assert rl_calls == []

    args_da_h1 = parse_swarm_arguments([
        "--deep-audit", "--folder", str(tmp_path), "--scan-profile", "hackerone", "--json", "--output-dir", str(tmp_path / "da_h1"), "--db", str(tmp_path / "da.db")
    ])
    cmd_deep_audit(args_da_h1)
    da_h1_out = json.loads(capsys.readouterr().out)
    assert da_h1_out["scan_profile"] == "hackerone"
    assert da_h1_out["hackerone_gates_applied"] is True
    assert da_h1_out["findings"][0]["accuracy_tier"] == TIER_HARDENING_OR_NON_BOUNDARY
    assert rl_calls == ["called"]


def test_mcp_server_scan_profile_schemas_defaults_and_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    srv = TerminatorMCPServer(db_path=str(tmp_path / "mcp.db"))
    try:
        tools = {t["name"]: t for t in srv._get_tool_definitions()}

        for tname in ("run_all_scans", "mantis_scan_all", "run_ensemble_scan"):
            props = tools[tname]["inputSchema"]["properties"]
            assert "scan_profile" in props
            assert props["scan_profile"]["default"] == "general"
            assert props["scan_profile"]["enum"] == ["general", "hackerone"]

        # Invalid scan_profile fails closed via ValueError
        with pytest.raises(ValueError, match="Unsupported scan_profile"):
            srv._execute_tool("run_all_scans", {"repo": str(tmp_path), "scan_profile": "invalid_mode"})
        with pytest.raises(ValueError, match="Unsupported scan_profile"):
            srv._execute_tool("run_ensemble_scan", {"repo": str(tmp_path), "scan_profile": "bad_profile"})

        # Default omitted scan_profile -> "general"; explicit "hackerone" -> "hackerone"
        calls_unified: List[Dict[str, Any]] = []
        monkeypatch.setattr(
            "engine.mantis_integrator.run_unified_all_scans",
            lambda **kw: calls_unified.append(kw) or {"status": "ok", "scan_profile": kw["scan_profile"]},
        )
        calls_ens: List[Dict[str, Any]] = []
        monkeypatch.setattr(
            EnsembleOrchestrator,
            "run_standalone",
            lambda self, target_path, **kw: calls_ens.append(kw) or {"status": "ok", "scan_profile": kw["scan_profile"]},
        )

        r_all_def = srv._execute_tool("run_all_scans", {"repo": str(tmp_path)})
        assert r_all_def["scan_profile"] == "general"
        r_mantis_def = srv._execute_tool("mantis_scan_all", {"repo": str(tmp_path)})
        assert r_mantis_def["scan_profile"] == "general"
        r_ens_def = srv._execute_tool("run_ensemble_scan", {"repo": str(tmp_path)})
        assert r_ens_def["scan_profile"] == "general"

        r_all_h1 = srv._execute_tool("run_all_scans", {"repo": str(tmp_path), "scan_profile": "hackerone"})
        assert r_all_h1["scan_profile"] == "hackerone"
        r_ens_h1 = srv._execute_tool("run_ensemble_scan", {"repo": str(tmp_path), "scan_profile": "hackerone"})
        assert r_ens_h1["scan_profile"] == "hackerone"
    finally:
        srv.db.close()


def test_stride_unified_sarif_openpipe_and_mission_control_defaults(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 3d. DynamicStrideThreatEngine.analyze_repository
    repo = tmp_path / "stride_repo"
    repo.mkdir()
    (repo / "README.md").write_text("# Demo\nFor trusted clients only.\n", encoding="utf-8")
    (repo / "app.py").write_text("def handle(): pass\n", encoding="utf-8")
    f_sample = [{"rule_id": "S-1", "title": "Missing TLS check", "file_path": str(repo / "app.py"), "severity": "HIGH"}]

    st_gen = DynamicStrideThreatEngine.analyze_repository(str(repo), findings=f_sample)
    assert st_gen["scan_profile"] == "general"
    assert st_gen["hackerone_gates_applied"] is False
    assert st_gen["finding_boundary_verdicts"] == []
    assert len(st_gen["threat_scenarios"]) >= 1

    st_h1 = DynamicStrideThreatEngine.analyze_repository(str(repo), findings=f_sample, scan_profile="hackerone")
    assert st_h1["scan_profile"] == "hackerone"
    assert st_h1["hackerone_gates_applied"] is True
    assert len(st_h1["finding_boundary_verdicts"]) == 1

    # 3e. openpipe_art_bridge.compute_verifiable_rl_reward does NOT penalize general findings as HackerOne non-boundary
    r_gen = compute_verifiable_rl_reward({
        "epistemic_status": EpistemicStatus.PROVEN_RUNTIME.value,
        "accuracy_tier": TIER_HIGH_ACCURACY_VERIFIED,
        "scan_profile": "general",
        "hackerone_gates_applied": False,
        "parser_sink_verdict": {"verdict": VERDICT_NO_CAPABILITY_DELTA},
        "stride_boundary_verdict": "DOCUMENTED_AS_DESIGNED",
        "verification_attempts": 3,
        "successful_reproductions": 3,
        "reproducibility_rate": 1.0,
    })
    assert r_gen.metrics["parser_or_non_boundary_overclaim"] == 0.0
    assert r_gen.total_reward > 0.0

    r_h1 = compute_verifiable_rl_reward({
        "epistemic_status": EpistemicStatus.PROVEN_RUNTIME.value,
        "accuracy_tier": TIER_HARDENING_OR_NON_BOUNDARY,
        "scan_profile": "hackerone",
        "hackerone_gates_applied": True,
        "parser_sink_verdict": {"verdict": VERDICT_NO_CAPABILITY_DELTA},
        "poe_level": 3,
    })
    assert r_h1.metrics["parser_or_non_boundary_overclaim"] == 1.0
    assert r_h1.total_reward < 0.0

    # 3f. MissionControlServer defaults (#h1-sev-select="high", /api/tasks scan_profile="general")
    seen_task_kwargs: List[Dict[str, Any]] = []
    orch = MissionControlOrchestrator(
        reports_root=str(tmp_path / "mc_reports"),
        db_path=str(tmp_path / "mc.db"),
        scan_runner=lambda **kw: seen_task_kwargs.append(kw) or {
            "verified_exploits": [],
            "deterministic_static_findings": [],
            "speculative_hypotheses": [],
            "severity_counts": {},
            "speculative_severity_counts": {},
            "merkle_audit": {"status": "none", "total_leaves": 0},
            "defensive_intelligence": {"status": "none", "rules_published": 0},
            "report_files": {},
        },
    )
    srv = MissionControlServer(host="127.0.0.1", port=0, orchestrator=orch)
    host, port = srv.start_background()
    base = f"http://{host}:{port}"
    hdr = {"X-RFCHunt-Token": srv.session_token, "Content-Type": "application/json"}
    try:
        with urllib.request.urlopen(f"{base}/", timeout=5.0) as r_html:
            html_txt = r_html.read().decode("utf-8")
            assert '<option value="high" selected>Min Severity: High</option>' in html_txt

        req = urllib.request.Request(
            f"{base}/api/tasks",
            data=json.dumps({"target": str(tmp_path), "mode": "repo_all"}).encode("utf-8"),
            headers=hdr,
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            task_obj = json.loads(resp.read().decode("utf-8"))["task"]
            assert task_obj["scan_profile"] == "general"
    finally:
        srv.stop()


# ---------------------------------------------------------------------------
# 4. Severity Floor Isolation & run_unified_all_scans (enable_ensemble=False)
# ---------------------------------------------------------------------------


def test_general_preserves_all_five_severities_and_h1_enforces_high_critical_floor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "sev_repo"
    repo.mkdir()
    target_py = repo / "app.py"
    target_py.write_text("def f():\n    return 1\n", encoding="utf-8")

    five_findings = [
        {
            "rule_id": f"SEV-{sev}",
            "title": f"Finding at {sev}",
            "severity": sev,
            "cwe": "CWE-287",
            "file_path": str(target_py),
            "line_number": 1,
            "evidence": f"concrete evidence for {sev}",
            "epistemic_status": EpistemicStatus.PROVEN_STATIC_INVARIANT.value,
            "independent_oracles": ["ast_invariant"],
            "evidence_lane": "DETERMINISTIC_STATIC",
            "poe_level": 2,
        }
        for sev in ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")
    ]

    # 4a. ScanAccuracyGate & EnsembleOrchestrator in `general` preserve ALL 5 severities
    orch = EnsembleOrchestrator(reports_dir=tmp_path / "ens_all_sevs")
    fin = orch.finalize_lossless_artifacts(
        all_raw_findings=[dict(f) for f in five_findings],
        target_root=str(repo),
        ensemble_run={"scanners": {}, "planner": {"target_root": str(repo), "total_files_discovered": 1}},
        enable_cloudflare_audit=False,
        enable_compliance_map=False,
        scan_profile="general",
    )
    assert fin["accounting_proof"]["dropped_count"] == 0
    assert {f["severity"] for f in fin["all_findings"]} == {"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"}
    assert all(f["accuracy_tier"] == TIER_ACTIONABLE_NEEDS_RUNTIME_PROOF for f in fin["all_findings"])

    # 4b. run_unified_all_scans with enable_ensemble=False STILL emits scan_profile & hackerone_gates_applied
    #     and preserves all 5 severities in `general`
    class _StubMantis:
        fusion_models = ["stub-model"]
        def run_scan(self, *a, **kw):
            return {"findings": [dict(f) for f in five_findings], "total_findings": len(five_findings), "reproduced_count": 0}

    monkeypatch.setattr("engine.mantis_integrator.MantisIntegrator", lambda *a, **kw: _StubMantis())
    monkeypatch.setattr("engine.aiscan_integrator.AiscanIntegrator.scan_target", lambda *a, **kw: {"findings": [], "total_findings": 0})
    monkeypatch.setattr("engine.mantis_integrator._run_cross_platform_raptor_fallback", lambda *a, **kw: {"findings": [], "total_findings": 0, "mode": "static"})

    rl_sync_calls: List[str] = []
    monkeypatch.setattr(
        "engine.gmail_h1_rl_ingester.run_pre_hunt_h1_email_rl_sync",
        lambda **kw: rl_sync_calls.append("sync") or {"status": "skipped_offline", "read_only": True, "priors": {}},
    )

    u_gen = run_unified_all_scans(
        repo=str(repo),
        reports_dir=str(tmp_path / "unified_gen"),
        enable_ensemble=False,
        enable_external_scanners=False,
        enable_preflight=False,
        enable_droid_llm_hunter=False,
        enable_phi_scan=False,
        enable_rea=False,
        enable_h2_desync=False,
        enable_verification_inversion=False,
        enable_arxiv_detect=False,
        enable_last30days_skills=False,
        quiet=True,
    )
    assert u_gen["scan_profile"] == "general"
    assert u_gen["hackerone_gates_applied"] is False
    assert u_gen["scan_accuracy_summary"]["dropped_count"] == 0
    assert {f["severity"] for f in u_gen["findings"]} == {"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"}
    assert rl_sync_calls == []
    comb_sarif = json.loads((tmp_path / "unified_gen" / "combined_report.sarif").read_text(encoding="utf-8"))
    sarif_props = [r["properties"] for r in comb_sarif["runs"][0]["results"]]
    assert len(sarif_props) == 5
    assert all(p["scan_profile"] == "general" and p["hackerone_gates_applied"] is False for p in sarif_props)

    # 4c. HackerOne profile & BountyAuditPipeline ONLY allow HIGH/CRITICAL for HackerOne while keeping ledgers lossless
    u_h1 = run_unified_all_scans(
        repo=str(repo),
        reports_dir=str(tmp_path / "unified_h1"),
        enable_ensemble=False,
        enable_external_scanners=False,
        enable_preflight=False,
        enable_droid_llm_hunter=False,
        enable_phi_scan=False,
        enable_rea=False,
        enable_h2_desync=False,
        enable_verification_inversion=False,
        enable_arxiv_detect=False,
        enable_last30days_skills=False,
        scan_profile="hackerone",
        program_meta={"handle": "example-bounty", "offers_bounties": True},
        quiet=True,
    )
    assert u_h1["scan_profile"] == "hackerone"
    assert u_h1["hackerone_gates_applied"] is True
    assert u_h1["scan_accuracy_summary"]["dropped_count"] == 0
    assert len(rl_sync_calls) == 1  # invoked once before scan
    by_sev_h1 = {f["severity"]: f for f in u_h1["findings"]}
    for low_sev in ("INFO", "LOW", "MEDIUM"):
        assert by_sev_h1[low_sev]["accuracy_tier"] == TIER_HARDENING_OR_NON_BOUNDARY
        assert "severity:below_hackerone_high_critical_floor" in by_sev_h1[low_sev]["scan_accuracy_gate"]["accuracy_flags"]

    # BountyAuditPipeline routes < HIGH to hardening_pr_only and writes drafts ONLY for HIGH/CRITICAL
    pipe_db = tmp_path / "pipe.db"
    pipe_drafts = tmp_path / "pipe_drafts"
    pipe_res = run_reusable_bounty_audit(
        repo,
        github_repo="org/sev-repo",
        program_handle="vercel",
        db_path=pipe_db,
        output_dir=pipe_drafts,
        findings_override=five_findings,
        write_drafts=True,
        persist_sqlite=True,
    )
    assert pipe_res["findings_count"] == 5
    assert len(pipe_res["drafts_written"]) == 2  # HIGH + CRITICAL only
    el_map = {e["finding"]["severity"]: e["hackerone_eligible"] for e in pipe_res["evaluated_findings"]}
    assert el_map == {"INFO": False, "LOW": False, "MEDIUM": False, "HIGH": True, "CRITICAL": True}
    store = HackerOneTicketStore(str(pipe_db))
    assert len(store.list_tickets(state="hardening_pr_only")) == 3
    assert len(store.list_tickets(state="held_cool_off")) == 2


# ---------------------------------------------------------------------------
# 5. Pre-Hunt HackerOne Email Rule & RL Ingestion (R2)
# ---------------------------------------------------------------------------


def test_pre_hunt_email_rl_sync_ordering_offline_unconfigured_error_and_dry_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 5a. dry_run=True performs zero network calls and zero disk writes
    dry_dir = tmp_path / "dry_rl"
    dry_res = run_pre_hunt_h1_email_rl_sync(reports_dir=dry_dir, dry_run=True)
    assert dry_res["status"] == "dry_run_skipped"
    assert dry_res["side_effects"] == {"network_packets_sent": 0, "filesystem_mutations": 0}
    assert not (dry_dir / "rl_calibration" / "gmail_h1_rl_state.json").exists()

    # 5b. RFCHUNT_OFFLINE=1 degrades gracefully to skipped_offline
    monkeypatch.setenv("RFCHUNT_OFFLINE", "1")
    off_res = run_pre_hunt_h1_email_rl_sync(reports_dir=tmp_path / "off_rl", dry_run=False)
    assert off_res["status"] == "skipped_offline"

    # 5c. Missing credentials (offline=False) -> standalone_unconfigured, non-fatal
    monkeypatch.delenv("RFCHUNT_OFFLINE", raising=False)
    monkeypatch.delenv("RFCHUNT_IMAP_USER", raising=False)
    monkeypatch.delenv("RFCHUNT_IMAP_PASSWORD", raising=False)
    monkeypatch.setattr(
        "engine.gmail_h1_rl_ingester.get_available_email_rl_backends",
        lambda **kw: {"backends": {"imap": {"ready": False}, "gmail_api": {"ready": False}, "gmail_cli_plugin": {"ready": False}}},
    )
    unconf_res = run_pre_hunt_h1_email_rl_sync(reports_dir=tmp_path / "unconf_rl", dry_run=False, offline=False)
    assert unconf_res["status"] == "error"
    assert unconf_res["source_mode"] == "standalone_unconfigured"

    # 5d. Raised transport exception -> non-fatal error_non_fatal
    monkeypatch.setattr(
        GmailHackerOneRLFeedbackEngine,
        "sync_and_export",
        lambda *a, **kw: (_ for _ in ()).throw(RuntimeError("imap socket reset")),
    )
    err_res = run_pre_hunt_h1_email_rl_sync(reports_dir=tmp_path / "err_rl", dry_run=False, offline=False)
    assert err_res["status"] == "error_non_fatal"
    assert "imap socket reset" in (err_res.get("error") or "")


def test_pre_hunt_rl_priors_consumption_and_ticket_backfill(tmp_path: Path) -> None:
    # Seed a SQLite ticket with remote_report_id="#4243840" and verify backfill transitions it cleanly
    db_path = tmp_path / "h1_tickets.db"
    store = HackerOneTicketStore(db_path=db_path)
    camp = HackerOneCampaign(
        handle="ruby",
        name="Ruby",
        url="https://hackerone.com/ruby",
        submit_url="https://hackerone.com/ruby/reports/new",
    )
    draft = build_hackerone_report_draft(
        {
            "rule_id": "SMTP-TLS-1",
            "title": "Net::SMTP tlsconnect",
            "severity": "HIGH",
            "file_path": "lib/net/smtp.rb",
            "line_number": 10,
            "evidence": "missing check",
        },
        camp,
    )
    store.upsert_draft(draft, state="submitted")
    store.transition_state(draft.draft_id, "submitted", remote_report_id="#4243840", reason="manual")

    eng = GmailHackerOneRLFeedbackEngine(reports_dir=tmp_path)
    sync_out = eng.sync_and_export(
        messages_override=[
            {
                "id": "m_backfill_1",
                "threadId": "t_backfill_1",
                "from": "hsbt (via HackerOne) <no-reply@hackerone.com>",
                "subject": "[ruby] #4243840: Net::SMTP#tlsconnect",
                "body": "hsbt closed your report #4243840 as N/A. net-smtp is a bundled gem outside the scope.",
            }
        ],
        offline=True,
        ticket_store_db_path=db_path,
    )
    assert sync_out["tickets_backfilled"] == 1
    updated_tk = store.get_ticket(draft.draft_id)
    assert updated_tk is not None and updated_tk["state"] == "not_applicable"
    assert any("Gmail H1" in h["reason"] for h in updated_tk["history"])

    # CashBountyTuner consumes dream_rsi_weight_adjustments priors
    priors = {
        "available": True,
        "dream_rsi_weight_adjustments": {"verified_runtime_boost": 1.10},
    }
    f_rt = {
        "rule_id": "RL-BOOST-1",
        "title": "Cross-tenant OAuth token leak",
        "severity": "HIGH",
        "cwe": "CWE-287",
        "file_path": "src/auth/oauth.py",
        "poe_level": 3,
        "epistemic_status": "PROVEN_RUNTIME",
        "runtime_poe_verified": True,
    }
    ev_no_rl = score_finding_cash_ev(
        f_rt,
        program_meta={"handle": "common_codes", "offers_bounties": True, "avg_bounty_low_usd": 1000, "avg_bounty_high_usd": 2000},
        dry_run=True,
        rl_priors={"available": False, "dream_rsi_weight_adjustments": {}},
    )
    ev_with_rl = score_finding_cash_ev(
        f_rt,
        program_meta={"handle": "common_codes", "offers_bounties": True, "avg_bounty_low_usd": 1000, "avg_bounty_high_usd": 2000},
        dry_run=True,
        rl_priors=priors,
    )
    assert ev_with_rl.rl_prior_adjustment["applied"] is True
    assert ev_with_rl.rl_prior_adjustment["multiplier"] == 1.1
    assert ev_with_rl.p_valid > ev_no_rl.p_valid


def test_pre_hunt_rl_runs_before_scan_on_all_hackerone_entrypoints_and_never_on_general(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    events: List[str] = []

    def _mock_sync(**kw):
        events.append(f"rl_sync:dry={kw.get('dry_run')}")
        return {
            "status": "completed",
            "read_only": True,
            "priors": {"available": True, "dream_rsi_weight_adjustments": {"verified_runtime_boost": 1.05}},
            "dream_rsi_weight_adjustments": {"verified_runtime_boost": 1.05},
        }

    monkeypatch.setattr("engine.gmail_h1_rl_ingester.run_pre_hunt_h1_email_rl_sync", _mock_sync)

    # 1. HackerOnePorter.port_findings invokes pre-hunt RL sync BEFORE filtering/porting
    porter = HackerOnePorter(output_dir=str(tmp_path / "porter"))
    porter.port_findings([], program_handle="example-bounty", dry_run=False)
    assert events[-1] == "rl_sync:dry=False"

    # 2. HackerOneAutonomousRunner invokes pre-hunt RL sync ONCE BEFORE unified scan
    events.clear()
    (tmp_path / "repo").mkdir()
    (tmp_path / "repo" / "a.py").write_text("x = 1\n", encoding="utf-8")
    monkeypatch.setattr(
        "engine.mantis_integrator.run_unified_all_scans",
        lambda **kw: events.append(f"unified_scan:{kw.get('scan_profile')}:skip={kw.get('_skip_pre_hunt_rl_sync')}") or {
            "verified_exploits": [],
            "deterministic_static_findings": [],
            "engines": {},
        },
    )
    runner = HackerOneAutonomousRunner(output_dir=str(tmp_path / "auto"))
    runner.run_campaign_workflow(
        program_handle="example-bounty",
        local_repo_path=str(tmp_path / "repo"),
        policy_text_override="Automated testing allowed.",
        researcher_username="alice_h1",
        dry_run=False,
    )
    assert events[0] == "rl_sync:dry=False"
    assert events[1] == "unified_scan:hackerone:skip=True"

    # 3. EnsembleOrchestrator.run_standalone: invokes RL sync on hackerone, NEVER on general
    events.clear()
    monkeypatch.setattr(
        EnsembleOrchestrator,
        "run_free_scanners",
        lambda self, tp, **kw: events.append(f"free_scanners:{kw.get('scan_profile')}") or {
            "target_path": str(tp),
            "findings": [],
            "scanners": {},
            "planner": {"target_root": str(tp), "total_files_discovered": 0},
        },
    )
    orch = EnsembleOrchestrator(reports_dir=tmp_path / "ens_rl")
    orch.run_standalone(str(tmp_path / "repo"), scan_profile="general")
    assert events == ["free_scanners:general"]  # ZERO rl_sync!

    events.clear()
    orch.run_standalone(str(tmp_path / "repo"), scan_profile="hackerone")
    assert events == ["rl_sync:dry=False", "free_scanners:hackerone"]  # RL sync BEFORE scanning!

    # 4. MCP run_ensemble_scan: NEVER calls rl_sync on general, calls rl_sync BEFORE scanning on hackerone
    events.clear()
    srv = TerminatorMCPServer(db_path=str(tmp_path / "mcp_rl.db"))
    srv._execute_tool("run_ensemble_scan", {"repo": str(tmp_path / "repo"), "output_dir": str(tmp_path / "mcp_out_gen")})
    assert events == ["free_scanners:general"]

    events.clear()
    srv._execute_tool("run_ensemble_scan", {"repo": str(tmp_path / "repo"), "output_dir": str(tmp_path / "mcp_out_h1"), "scan_profile": "hackerone"})
    assert events == ["rl_sync:dry=False", "free_scanners:hackerone"]

    # 5. CLI --hackerone and --hackerone --hackerone-auto invoke pre-hunt RL sync
    events.clear()
    args_h1_cli = parse_swarm_arguments([
        "--hackerone", "--hackerone-program", "example-bounty", "--output-dir", str(tmp_path / "cli_h1")
    ])
    cmd_hackerone(args_h1_cli, findings_override=[], return_dict_only=True)
    assert events == ["rl_sync:dry=False"]

    events.clear()
    args_h1_auto_cli = parse_swarm_arguments([
        "--hackerone", "--hackerone-auto", "--hackerone-program", "example-bounty",
        "--folder", str(tmp_path / "repo"), "--output-dir", str(tmp_path / "cli_h1_auto"),
    ])
    cmd_hackerone(args_h1_auto_cli, return_dict_only=True)
    assert events[0] == "rl_sync:dry=False"
    assert events[1] == "unified_scan:hackerone:skip=True"
