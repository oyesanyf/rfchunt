"""Regression tests for runtime POE==3 local sandbox fallback, cmd_all pipeline
ordering & bucket re-sync, offline-vs-pytest guard split, Windows Docker binary
auto-discovery, polyglot DeepRepoAudit (Electron/TS & PHP), simulator/test-cert
classification + candidate ranking, and HackerOneAutonomousRunner parity.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
from types import SimpleNamespace
from typing import Any, Dict, List

import pytest

from engine.deep_repo_audit import run_live_proxy_fuzz, run_trust_boundary_review
from engine.epistemic_state import EpistemicStatus, attach_epistemic_metadata
from engine.evidence_verifiers import (
    is_non_production_or_simulator_path,
    rank_candidates_for_runtime_verification,
    verify_findings_with_evidence_ladder,
)
from engine.fuzz_bridge import FuzzBridgeConfig, LLMFuzzBridge
from engine.hackerone_porter import (
    HackerOneAutonomousRunner,
    check_hackerone_signal_exclusions,
)
from engine.poc_generator import _is_test_fixture_path
from engine.poe_container_verifier import ContainerPOEVerifier, _safe_worker_cap
from engine.sandbox_invariant_runner import SandboxInvariantRunner


def test_windows_docker_auto_discovery_across_all_three_engines(monkeypatch):
    fake_win_docker = r"C:\Users\alice\AppData\Local\Programs\DockerDesktop\resources\bin\docker.exe"
    monkeypatch.setattr("shutil.which", lambda name: None)
    monkeypatch.setattr("engine.docker_wsl_doctor.find_docker_binary", lambda: fake_win_docker)

    assert ContainerPOEVerifier().resolve_docker_bin() == fake_win_docker
    assert LLMFuzzBridge(config=FuzzBridgeConfig())._resolve_docker_binary() == fake_win_docker
    assert SandboxInvariantRunner().resolve_docker_bin() == fake_win_docker


def test_local_sandbox_fallback_promotes_dynamic_and_caps_static_honestly(tmp_path):
    """
    When Docker is unavailable and `allow_local_sandbox_fallback=True`:
      1. Genuine dynamic Python path escape reproduces 3/3 times -> PROVEN_RUNTIME (poe_level==3, VERIFIED_EXPLOIT).
      2. Pure static AST fail-open match caps strictly at PROVEN_STATIC_INVARIANT (poe_level==2, verified=False)
         and is STILL blocked by the strict HackerOne PROVEN_RUNTIME gate.
      3. Explicitly guarded path helper is refuted (downgraded_false_positive -> REFUTED).
    """
    repo = tmp_path / "app_repo"
    repo.mkdir()
    (repo / "vuln_paths.py").write_text(
        "import os\n"
        "def resolve_sandbox_path(root_dir, user_path):\n"
        "    return os.path.join(root_dir, user_path)\n",
        encoding="utf-8",
    )
    (repo / "safe_paths.py").write_text(
        "from pathlib import Path\n"
        "def resolve_sandbox_path(root_dir, user_path):\n"
        "    root = Path(root_dir).resolve()\n"
        "    if '..' in str(user_path) or str(user_path).startswith('/'):\n"
        "        raise ValueError('blocked')\n"
        "    cand = (root / user_path).resolve()\n"
        "    if not (cand == root or cand.is_relative_to(root)):\n"
        "        raise ValueError('blocked')\n"
        "    return str(cand)\n",
        encoding="utf-8",
    )
    (repo / "fail_open_policy.py").write_text(
        "def check_policy(req):\n"
        "    try:\n"
        "        raise RuntimeError('boom')\n"
        "    except Exception:\n"
        "        return True\n",
        encoding="utf-8",
    )

    findings: List[Dict[str, Any]] = [
        attach_epistemic_metadata(
            {
                "finding_id": "F-DYN-PATH",
                "rule_id": "TB-PATH-UNCONFINED",
                "title": "Sandbox path traversal escape in vuln_paths.py",
                "severity": "HIGH",
                "cwe": "CWE-22",
                "file_path": "vuln_paths.py",
                "function_name": "resolve_sandbox_path",
                "poe_level": 1,
                "evidence_lane": "DETERMINISTIC_STATIC",
            }
        ),
        attach_epistemic_metadata(
            {
                "finding_id": "F-STATIC-ONLY",
                "rule_id": "TB-FAIL-OPEN-POLICY",
                "title": "Fail-open policy denial in fail_open_policy.py",
                "severity": "HIGH",
                "cwe": "CWE-636",
                "file_path": "fail_open_policy.py",
                "poe_level": 1,
                "evidence_lane": "DETERMINISTIC_STATIC",
            }
        ),
        attach_epistemic_metadata(
            {
                "finding_id": "F-SAFE-PATH",
                "rule_id": "TB-PATH-UNCONFINED",
                "title": "Suspected path traversal in safe_paths.py",
                "severity": "HIGH",
                "cwe": "CWE-22",
                "file_path": "safe_paths.py",
                "function_name": "resolve_sandbox_path",
                "poe_level": 1,
                "evidence_lane": "DETERMINISTIC_STATIC",
            }
        ),
    ]

    verifier = ContainerPOEVerifier(
        docker_bin="__nonexistent_docker_bin__",
        allow_local_sandbox_fallback=True,
    )
    batch = verifier.verify_findings(findings, repo_path=repo, max_candidates=10)
    assert batch.status == "completed_local_sandbox"
    assert batch.provenance["execution_backend"] == "local_isolated_sandbox"
    assert batch.verified_poe3_count == 1
    assert batch.downgraded_false_positive_count == 1

    updated = ContainerPOEVerifier.apply_verifications_to_findings(
        findings,
        batch.results,
        drop_false_positives=False,
    )
    by_id = {f["finding_id"]: f for f in updated}

    # 1. Real dynamic path escape -> PROVEN_RUNTIME + VERIFIED_EXPLOIT + 3/3 trials
    dyn = by_id["F-DYN-PATH"]
    assert dyn["epistemic_status"] == EpistemicStatus.PROVEN_RUNTIME.value
    assert dyn["poe_level"] == 3
    assert dyn["evidence_lane"] == "VERIFIED_EXPLOIT"
    assert dyn["verification_attempts"] == 3
    assert dyn["successful_reproductions"] == 3
    assert dyn["reproducibility_rate"] == 1.0
    assert "runtime_poe_local_sandbox" in dyn["status_justification"]["independent_oracles"]
    assert dyn["status_justification"]["missing_evidence"] == []

    # 2. Static-only fail-open AST match -> strictly PROVEN_STATIC_INVARIANT (NOT PROVEN_RUNTIME!)
    stat = by_id["F-STATIC-ONLY"]
    assert stat["poe_verification_status"] == "verified_static_invariant"
    assert stat["epistemic_status"] == EpistemicStatus.PROVEN_STATIC_INVARIANT.value
    assert stat["poe_level"] == 2
    assert stat["evidence_lane"] != "VERIFIED_EXPLOIT"

    # 3. Safe guarded path -> REFUTED
    safe = by_id["F-SAFE-PATH"]
    assert safe["epistemic_status"] == EpistemicStatus.REFUTED.value
    assert safe["false_positive"] is True
    assert safe["evidence_lane"] == "REFUTED"


def test_simulator_and_test_certs_deprioritized_and_filtered_losslessly(tmp_path):
    """
    `chia/simulator/ssl_certs_test.py` must be classified as non-production fixture,
    ranked AFTER real production trust-boundary code, rejected by HackerOne signal filter,
    and NEVER silently dropped from the scan ledger (dropped_count == 0).
    """
    sim_path = "chia/simulator/ssl_certs_12345.py"
    prod_path = "chia/rpc/path_guard.py"

    assert is_non_production_or_simulator_path(sim_path, scan_profile="hackerone") is True
    assert is_non_production_or_simulator_path(sim_path, scan_profile="general") is False
    assert _is_test_fixture_path(sim_path, scan_profile="hackerone") is True
    assert _is_test_fixture_path(sim_path, scan_profile="general") is False
    assert is_non_production_or_simulator_path(prod_path, scan_profile="hackerone") is False

    h1_excl = check_hackerone_signal_exclusions(
        {
            "rule_id": "SECRET-PRIVATE-KEY",
            "title": "Hardcoded private key in simulator certs",
            "file_path": sim_path,
            "severity": "CRITICAL",
        }
    )
    assert h1_excl == "rejected_h1_non_qualifying_test_or_fixture_path"

    repo = tmp_path / "sim_vs_prod"
    (repo / "chia" / "simulator").mkdir(parents=True)
    (repo / "chia" / "rpc").mkdir(parents=True)
    (repo / "chia" / "simulator" / "ssl_certs_12345.py").write_text("CERT = 'dummy'\n", encoding="utf-8")
    (repo / "chia" / "rpc" / "path_guard.py").write_text(
        "import os\n"
        "def resolve_path(root, user_path):\n"
        "    return os.path.join(root, user_path)\n",
        encoding="utf-8",
    )

    findings = [
        {
            "finding_id": "SIM-CRIT",
            "rule_id": "HARDCODED-CERT",
            "title": "Simulator SSL private key",
            "severity": "CRITICAL",
            "file_path": sim_path,
            "poe_level": 1,
        },
        {
            "finding_id": "PROD-HIGH",
            "rule_id": "TB-PATH-UNCONFINED",
            "title": "Production path traversal in rpc/path_guard.py",
            "severity": "HIGH",
            "cwe": "CWE-22",
            "file_path": prod_path,
            "function_name": "resolve_path",
            "poe_level": 1,
        },
    ]

    # Regular pentest (general) ranks strictly by severity (CRITICAL simulator stays #1)
    assert rank_candidates_for_runtime_verification(findings, scan_profile="general") == [0, 1]
    # HackerOne mode ranks real production trust-boundary code ahead of simulator fixtures!
    assert rank_candidates_for_runtime_verification(findings, scan_profile="hackerone") == [1, 0]

    # With max_candidates=1 under hackerone profile, ONLY production path is verified; simulator is deferred losslessly
    verifier = ContainerPOEVerifier(
        docker_bin="__nonexistent_docker_bin__",
        allow_local_sandbox_fallback=True,
    )
    batch = verifier.verify_findings(findings, repo_path=repo, max_candidates=1, scan_profile="hackerone")
    assert batch.verified_poe3_count == 1
    assert len(batch.results) == 2
    assert batch.results[1].status == "verified"
    assert batch.results[0].status == "skipped_budget_limit"


def test_polyglot_deep_repo_audit_electron_ts_and_php_and_proxy_clarity(tmp_path):
    """
    Verifies DeepRepoAudit reviews TypeScript/Electron (Chia Desktop style) and PHP
    (Matomo style) trust-boundary files (`files_reviewed > 0`) and distinguishes
    non-proxy repos clearly in `run_live_proxy_fuzz`.
    """
    repo = tmp_path / "polyglot_repo"
    (repo / "electron").mkdir(parents=True)
    (repo / "plugins" / "CoreAdmin").mkdir(parents=True)
    (repo / "simulator").mkdir(parents=True)

    (repo / "electron" / "preload.ts").write_text(
        "import { BrowserWindow, shell } from 'electron';\n"
        "export function createWin(targetUrl: string) {\n"
        "  const w = new BrowserWindow({ webPreferences: { contextIsolation: false, nodeIntegration: true } });\n"
        "  shell.openExternal(targetUrl);\n"
        "  return w;\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "plugins" / "CoreAdmin" / "Controller.php").write_text(
        "<?php\n"
        "function handleImport() {\n"
        "  $obj = unserialize($_POST['payload']);\n"
        "  $q = 'SELECT * FROM users WHERE id = ' . $_GET['id'];\n"
        "  return [$obj, $q];\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "simulator" / "auth_proxy.py").write_text(
        "import requests\n"
        "def fetch(u):\n"
        "    return requests.get(u, verify=False)\n",
        encoding="utf-8",
    )

    # Under HackerOne profile, simulator/ files are filtered out so bug bounty stays on production boundaries
    tb_h1 = run_trust_boundary_review(repo, scan_profile="hackerone")
    assert tb_h1["files_reviewed"] >= 2
    rule_ids = {f["rule_id"] for f in tb_h1["findings"]}
    assert "TB-ELECTRON-WEAK-ISOLATION" in rule_ids
    assert "TB-ELECTRON-OPEN-EXTERNAL-SCHEME" in rule_ids
    assert "TB-PHP-SUPERGLOBAL-DANGEROUS-SINK" in rule_ids
    assert "TB-PHP-SUPERGLOBAL-SQL-CONCAT" in rule_ids
    assert not any("auth_proxy.py" in str(f.get("file_path") or "") for f in tb_h1["findings"])

    # Under regular pentest (general profile), simulator/ files ARE still reviewed!
    tb_gen = run_trust_boundary_review(repo, scan_profile="general")
    assert tb_gen["files_reviewed"] >= tb_h1["files_reviewed"] + 1
    assert any("auth_proxy.py" in str(f.get("file_path") or "") for f in tb_gen["findings"])

    proxy_res_h1 = run_live_proxy_fuzz(repo, scan_profile="hackerone")
    assert proxy_res_h1["status"] == "skipped_no_live_proxy"
    assert proxy_res_h1["proxy_surface_detected"] is False
    assert proxy_res_h1["applicability"] == "not_applicable_non_proxy_repo"

    # Under regular pentest (general profile), simulator/auth_proxy.py IS recognized as a proxy surface
    proxy_res_gen = run_live_proxy_fuzz(repo, scan_profile="general")
    assert proxy_res_gen["status"] == "skipped_no_live_proxy"
    assert proxy_res_gen["proxy_surface_detected"] is True
    assert proxy_res_gen["applicability"] == "proxy_repo_needs_target"


def test_offline_guard_allows_local_poe_and_evidence_verifiers_outside_pytest(tmp_path, monkeypatch):
    """
    When `RFCHUNT_OFFLINE=1` is set OUTSIDE pytest (simulated by removing `PYTEST_CURRENT_TEST`),
    `_run_all_aixcc_extensions` runs local `poe_verifier` + `evidence_verifiers` + `fuzz_bridge`
    offline harness preparation instead of returning `skipped_offline_or_test_guard`, and
    re-syncs `res["verified_exploits"]` so `cmd_hackerone` receives promoted findings.
    """
    from engine.cli_cmd_scanners import _run_all_aixcc_extensions

    repo = tmp_path / "offline_repo"
    repo.mkdir()
    (repo / "path_util.py").write_text(
        "import os\n"
        "def resolve_path(root, rel):\n"
        "    return os.path.join(root, rel)\n",
        encoding="utf-8",
    )

    monkeypatch.setenv("RFCHUNT_OFFLINE", "1")
    monkeypatch.delenv("PYTEST_CURRENT_TEST", raising=False)
    monkeypatch.setattr("engine.poe_container_verifier.ContainerPOEVerifier.resolve_docker_bin", lambda self: None)

    initial_finding = attach_epistemic_metadata(
        {
            "finding_id": "OFF-1",
            "rule_id": "TB-PATH-UNCONFINED",
            "title": "Sandbox path escape in path_util.py",
            "severity": "HIGH",
            "cwe": "CWE-22",
            "file_path": "path_util.py",
            "function_name": "resolve_path",
            "poe_level": 1,
            "evidence_lane": "DETERMINISTIC_STATIC",
        }
    )
    res: Dict[str, Any] = {
        "findings": [dict(initial_finding)],
        "all_findings": [dict(initial_finding)],
        "verified_exploits": [],
        "deterministic_static_findings": [dict(initial_finding)],
        "engines": {},
    }
    captured_h1_findings: List[Dict[str, Any]] = []

    def _fake_cmd_h1(args_ns, findings_override=None, return_dict_only=False):
        captured_h1_findings.extend(findings_override or [])
        return {"status": "ok", "received": len(findings_override or [])}

    monkeypatch.setattr("engine.cli_cmd_scanners._resolve_swarm_attr", lambda name, default: _fake_cmd_h1 if name == "cmd_hackerone" else default)

    args = SimpleNamespace(
        no_call_graph_slice=True,
        fuzz_bridge=False,
        no_fuzz_bridge=False,
        fuzz_dry_run=True,
        fuzz_languages=None,
        fuzz_timeout=15.0,
        fuzz_max_time=5,
        fuzz_cpp_backend="afl++",
        docker_parser_matrix=False,
        no_docker_parser_matrix=True,
        sandbox_invariants=False,
        no_sandbox_invariants=True,
        poe_verify=False,
        no_poe_verify=False,
        poe_local_fallback=True,
        max_verify_candidates=10,
        drop_unverified_fp=False,
        verify_evidence=False,
        no_verify_evidence=False,
        verifier_tools=None,
        refresh_novelty_corpus=[],
        novelty_threshold=0.72,
        enable_hackerone=True,
    )

    _run_all_aixcc_extensions(
        args,
        res,
        repo=str(repo),
        path=None,
        host=None,
        port=None,
        use_tls=None,
        reports_dir=str(tmp_path / "reports"),
        db=None,
        task_id="offline-test",
        approval_mode="policy",
        as_json=True,
    )

    assert res["engines"]["poe_verifier"]["status"] == "completed_local_sandbox"
    assert res["engines"]["evidence_verifiers"]["status"] == "completed"
    assert res["engines"]["fuzz_bridge"]["status"] != "skipped_offline_or_test_guard"
    # Bucket re-sync worked: finding moved into verified_exploits & cmd_hackerone received PROVEN_RUNTIME!
    assert len(res["verified_exploits"]) == 1
    assert res["verified_exploits"][0]["epistemic_status"] == EpistemicStatus.PROVEN_RUNTIME.value
    assert res["accounting_proof"]["dropped_count"] == 0
    assert len(captured_h1_findings) == 1
    assert captured_h1_findings[0]["epistemic_status"] == EpistemicStatus.PROVEN_RUNTIME.value
    assert captured_h1_findings[0]["poe_level"] == 3


def test_cmd_all_stage_order_deep_audit_then_poe_then_hackerone_saves_zero_violation_draft(
    tmp_path,
    monkeypatch,
    capsys,
):
    """
    End-to-end `cmd_all --hackerone --poe-verify`:
      1. `run_deep_repo_audit` executes BEFORE `poe_verifier` and `cmd_hackerone` (`trust_files > 0`).
      2. Real runtime-reproducible path-escape bug is promoted to `PROVEN_RUNTIME` (`poe_level == 3`).
      3. `cmd_hackerone` receives the freshly synced `PROVEN_RUNTIME` finding and saves a
         zero-violation HackerOne draft!
    """
    import engine.mantis_integrator as mi
    from rfc_hunt_swarm import main_swarm

    repo = tmp_path / "e2e_h1_repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "path_sandbox.py").write_text(
        "import os\n"
        "def resolve_sandbox_path(root_dir, user_path):\n"
        "    return os.path.join(root_dir, user_path)\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "reports"
    out_dir.mkdir()
    db_file = tmp_path / "e2e.db"
    policy_file = tmp_path / "policy.txt"
    policy_file.write_text("Scope: src/path_sandbox.py. Automated local analysis permitted.\n", encoding="utf-8")

    stage_order: List[str] = []

    from engine.deep_repo_audit import run_deep_repo_audit as _real_deep_audit
    from engine.poe_container_verifier import ContainerPOEVerifier as _RealPOE

    def _traced_deep_audit(*a, **kw):
        stage_order.append("deep_repo_audit")
        return _real_deep_audit(*a, **kw)

    _orig_verify_findings = _RealPOE.verify_findings

    def _traced_poe_verify(self, *a, **kw):
        stage_order.append("poe_verifier")
        return _orig_verify_findings(self, *a, **kw)

    monkeypatch.setattr("engine.deep_repo_audit.run_deep_repo_audit", _traced_deep_audit)
    monkeypatch.setattr(_RealPOE, "verify_findings", _traced_poe_verify)
    monkeypatch.setattr(_RealPOE, "resolve_docker_bin", lambda self: None)

    seed_finding = attach_epistemic_metadata(
        {
            "finding_id": "E2E-PATH-1",
            "rule_id": "TB-PATH-UNCONFINED",
            "title": "Unconfined sandbox path join allows directory traversal in src/path_sandbox.py",
            "description": "User-controlled path escapes sandbox root via os.path.join without confinement check.",
            "severity": "HIGH",
            "cwe": "CWE-22",
            "file_path": "src/path_sandbox.py",
            "function_name": "resolve_sandbox_path",
            "poe_level": 1,
            "evidence_lane": "DETERMINISTIC_STATIC",
            "scanner": "Mantis-SAST",
        }
    )

    def _fake_unified(**kw):
        stage_order.append("unified_scan")
        return {
            "target_path": str(repo),
            "total_aggregated_findings": 1,
            "findings": [dict(seed_finding)],
            "all_findings": [dict(seed_finding)],
            "verified_exploits": [],
            "deterministic_static_findings": [dict(seed_finding)],
            "chains": [],
            "engines": {},
            "report_files": {},
        }

    monkeypatch.setattr(mi, "run_unified_all_scans", _fake_unified)

    main_swarm(
        [
            "--all",
            "--repo",
            str(repo),
            "--output-dir",
            str(out_dir),
            "--db",
            str(db_file),
            "--scan-profile",
            "hackerone",
            "--poe-verify",
            "--verify-evidence",
            "--no-call-graph-slice",
            "--no-fuzz-bridge",
            "--no-sandbox-invariants",
            "--hackerone",
            "--hackerone-program",
            "demo-bounty",
            "--hackerone-policy-file",
            str(policy_file),
            "--json",
        ]
    )
    payload = json.loads(capsys.readouterr().out)

    assert stage_order[:3] == ["unified_scan", "deep_repo_audit", "poe_verifier"]
    assert payload["engines"]["deep_audit"]["trust_boundary_review"]["files_reviewed"] >= 1
    assert payload["engines"]["poe_verifier"]["status"] == "completed_local_sandbox"
    assert payload["verified_exploits_count"] >= 1
    assert payload["accounting_proof"]["dropped_count"] == 0

    h1_out = payload["engines"]["hackerone_porter"]
    assert h1_out["eligible_drafts_count"] >= 1
    assert h1_out["local_drafts_saved"] >= 1
    assert h1_out["zero_violation_drafts_count"] >= 1
    assert len(h1_out["drafts"]) >= 1
    assert h1_out["drafts"][0]["epistemic_status"] == EpistemicStatus.PROVEN_RUNTIME.value
    assert h1_out["drafts"][0]["poe_level"] >= 3


def test_hackerone_autonomous_runner_runs_dynamic_verification_and_saves_draft(tmp_path, monkeypatch):
    """
    `HackerOneAutonomousRunner.run_campaign_workflow()` must audit at depth=100, run
    DeepRepoAudit + local POE==3 verification, and produce a zero-violation draft when
    a real runtime-reproducible bug is present.
    """
    repo = tmp_path / "auto_h1_repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "path_sandbox.py").write_text(
        "import os\n"
        "def resolve_sandbox_path(root_dir, user_path):\n"
        "    return os.path.join(root_dir, user_path)\n",
        encoding="utf-8",
    )

    seen_depths: List[int] = []
    seed_finding = attach_epistemic_metadata(
        {
            "finding_id": "AUTO-PATH-1",
            "rule_id": "TB-PATH-UNCONFINED",
            "title": "Unconfined sandbox path join allows directory traversal in src/path_sandbox.py",
            "description": "Untrusted path escapes sandbox root via os.path.join.",
            "severity": "HIGH",
            "cwe": "CWE-22",
            "file_path": "src/path_sandbox.py",
            "function_name": "resolve_sandbox_path",
            "poe_level": 1,
            "evidence_lane": "DETERMINISTIC_STATIC",
            "scanner": "Mantis-SAST",
        }
    )

    def _fake_unified(**kw):
        seen_depths.append(int(kw.get("depth") or 0))
        return {
            "verified_exploits": [],
            "deterministic_static_findings": [dict(seed_finding)],
            "findings": [dict(seed_finding)],
            "engines": {},
        }

    monkeypatch.setattr("engine.mantis_integrator.run_unified_all_scans", _fake_unified)
    monkeypatch.setattr(ContainerPOEVerifier, "resolve_docker_bin", lambda self: None)

    runner = HackerOneAutonomousRunner(output_dir=str(tmp_path / "h1_out"))
    res = runner.run_campaign_workflow(
        program_handle="demo-auto-bounty",
        local_repo_path=str(repo),
        policy_text_override="Scope: src/path_sandbox.py. Local code audit permitted.",
        researcher_username="tester",
        dry_run=False,
    )

    assert seen_depths == [100]
    prog_res = res["program_results"][0]
    audit_act = prog_res["audit_actions"][0]
    assert audit_act["deep_audit_trust_files"] >= 1
    assert audit_act["poe_status"] == "completed_local_sandbox"
    assert audit_act["poe_verified_count"] >= 1
    assert audit_act["proven_runtime_count"] >= 1
    assert prog_res["port_result"]["eligible_drafts_count"] >= 1
    assert prog_res["port_result"]["local_drafts_saved"] >= 1
    assert prog_res["port_result"]["zero_violation_drafts_count"] >= 1
    assert len(prog_res["port_result"]["drafts"]) >= 1


def test_eight_gb_ram_clamps_poe_workers_to_one(monkeypatch):
    monkeypatch.setattr(
        "ollama_manager.get_runtime_system_resources",
        lambda: {"ram_total_gb": 7.89, "ram_available_gb": 3.2},
    )
    assert _safe_worker_cap(4, 10) == 1

    monkeypatch.setattr(
        "ollama_manager.get_runtime_system_resources",
        lambda: {"ram_total_gb": 32.0, "ram_available_gb": 20.0},
    )
    assert _safe_worker_cap(4, 10) == 4
