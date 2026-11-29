"""
Regression & Integration Suite for Android Studio SDK Bridge & Conditional Droid-LLM-Hunter
============================================================================================

Verifies:
  1. Zero-Registry / zero-global-PATH discovery of Android Studio, bundled JBR Java 21,
     Android SDK (`adb`, `apkanalyzer`, `apksigner`, `sdkmanager`, `emulator`), and portable
     `jadx`/`apktool`/`droid-llm-hunter`.
  2. Strict ADB package validation & `--authorized` gating.
  3. Conditional activation gate (zero overhead on non-Android repos; deterministic manifest
     and `network_security_config.xml` audit + safe `dlh.py` invocation on Android targets).
  4. Dynamic 8 GB RAM resource gating (`droid_llm_hunter` eligible with `max_workers=1`;
     `android_emulator` gated on `< 11.5 GB` RAM, eligible on `16 GB`).
  5. Lean 4 epistemic hard cap & zero-skip lossless accounting (`dropped_count == 0`) across
     `DroidLLMHunterBridge`, `EnsembleOrchestrator`, SARIF 2.1.0, and `run_unified_all_scans`.
  6. End-to-end wiring across `--all`, `--proxy` (`ProxySwitchAdvisor` Android track),
     `--ensemble`, `ToolProvisioner`, `PreflightDiscoveryEngine`, CLI parser, and MCP tools.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
from typing import Any, Dict, List
from unittest import mock

import pytest

from engine.android_studio_bridge import (
    AndroidToolchainStatus,
    build_android_subprocess_env,
    detect_android_target_surface,
    discover_android_studio_toolchain,
    pull_package_apk,
    setup_adb_reverse_proxy,
    validate_android_package_name,
)
from engine.droid_llm_hunter_bridge import (
    DroidLLMHunterBridge,
    normalize_dlh_finding,
)
from engine.ensemble_orchestrator import (
    EnsembleOrchestrator,
    IntelligentEnsemblePlanner,
    RuntimeCapabilityProbe,
    evaluate_resource_budget,
)
from engine.epistemic_state import EpistemicStatus
from engine.preflight_discovery import PreflightDiscoveryEngine
from engine.proxy_auto_switcher import evaluate_proxy_switch
from engine.tool_provisioner import TOOL_CATALOG, ToolProvisioner


def _create_mock_android_repo(root: Path) -> Path:
    app_dir = root / "app" / "src" / "main"
    res_xml = app_dir / "res" / "xml"
    res_xml.mkdir(parents=True, exist_ok=True)
    (app_dir / "AndroidManifest.xml").write_text(
        """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="de.eudi.wallet.test">
    <application
        android:debuggable="true"
        android:allowBackup="true"
        android:usesCleartextTraffic="true"
        android:networkSecurityConfig="@xml/network_security_config">
        <activity
            android:name=".DeepLinkActivity"
            android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.VIEW" />
                <data android:scheme="eudi-openid4vp" />
            </intent-filter>
        </activity>
    </application>
</manifest>
""",
        encoding="utf-8",
    )
    (res_xml / "network_security_config.xml").write_text(
        """<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
    <base-config cleartextTrafficPermitted="true">
        <trust-anchors>
            <certificates src="system" />
            <certificates src="user" />
        </trust-anchors>
    </base-config>
</network-security-config>
""",
        encoding="utf-8",
    )
    (root / "app" / "build.gradle").write_text(
        """plugins {
    id 'com.android.application'
}
android {
    compileSdk 35
    defaultConfig {
        applicationId "de.eudi.wallet.test"
        buildConfigField "String", "API_BASE_URL", '"https://wallet-backend.example.test/v1/wpb"'
    }
}
""",
        encoding="utf-8",
    )
    return root


def _create_mock_android_studio_layout(tmp_path: Path) -> Dict[str, Path]:
    studio_dir = tmp_path / "Android Studio"
    jbr_bin = studio_dir / "jbr" / "bin"
    jbr_bin.mkdir(parents=True, exist_ok=True)
    java_name = "java.exe" if os.name == "nt" else "java"
    (jbr_bin / java_name).write_text("", encoding="utf-8")

    sdk_dir = tmp_path / "AndroidSdk"
    (sdk_dir / "platform-tools").mkdir(parents=True, exist_ok=True)
    (sdk_dir / "emulator").mkdir(parents=True, exist_ok=True)
    (sdk_dir / "cmdline-tools" / "latest" / "bin").mkdir(parents=True, exist_ok=True)
    (sdk_dir / "build-tools" / "35.0.0").mkdir(parents=True, exist_ok=True)

    exe = ".exe" if os.name == "nt" else ""
    bat = ".bat" if os.name == "nt" else ""
    (sdk_dir / "platform-tools" / f"adb{exe}").write_text("", encoding="utf-8")
    (sdk_dir / "emulator" / f"emulator{exe}").write_text("", encoding="utf-8")
    (sdk_dir / "cmdline-tools" / "latest" / "bin" / f"sdkmanager{bat}").write_text("", encoding="utf-8")
    (sdk_dir / "cmdline-tools" / "latest" / "bin" / f"avdmanager{bat}").write_text("", encoding="utf-8")
    (sdk_dir / "cmdline-tools" / "latest" / "bin" / f"apkanalyzer{bat}").write_text("", encoding="utf-8")
    (sdk_dir / "build-tools" / "35.0.0" / f"apksigner{bat}").write_text("", encoding="utf-8")
    (sdk_dir / "build-tools" / "35.0.0" / f"aapt2{exe}").write_text("", encoding="utf-8")

    repo_root = tmp_path / "fake_rfchunt"
    (repo_root / "tools" / "jadx" / "bin").mkdir(parents=True, exist_ok=True)
    (repo_root / "tools" / "apktool").mkdir(parents=True, exist_ok=True)
    (repo_root / "tools" / "droid-llm-hunter").mkdir(parents=True, exist_ok=True)
    (repo_root / "tools" / "jadx" / "bin" / f"jadx{bat}").write_text("", encoding="utf-8")
    (repo_root / "tools" / "apktool" / f"apktool{bat}").write_text("", encoding="utf-8")
    (repo_root / "tools" / "apktool" / "apktool.jar").write_bytes(b"PK\x03\x04")
    (repo_root / "tools" / "droid-llm-hunter" / "dlh.py").write_text("# mock dlh\n", encoding="utf-8")

    return {
        "studio_dir": studio_dir,
        "sdk_dir": sdk_dir,
        "repo_root": repo_root,
    }


def test_android_studio_and_sdk_discovery_zero_registry_mutation(tmp_path: Path) -> None:
    layout = _create_mock_android_studio_layout(tmp_path)
    orig_path = os.environ.get("PATH", "")
    orig_java_home = os.environ.get("JAVA_HOME")
    orig_android_home = os.environ.get("ANDROID_HOME")

    tc = discover_android_studio_toolchain(
        repo_root=layout["repo_root"],
        extra_studio_dirs=[layout["studio_dir"]],
        extra_sdk_dirs=[layout["sdk_dir"]],
    )
    assert tc.has_android_studio is True
    assert tc.has_java is True
    assert tc.has_adb is True
    assert tc.has_decompilers is True
    assert tc.has_dlh is True
    assert "jbr" in tc.java_home.lower()
    assert Path(tc.adb_exe).is_file()
    assert Path(tc.apkanalyzer_exe).is_file()
    assert Path(tc.apksigner_exe).is_file()
    assert Path(tc.emulator_exe).is_file()
    assert Path(tc.jadx_exe).is_file()
    assert Path(tc.apktool_jar).is_file()
    assert Path(tc.dlh_script).is_file()

    # Build child-process env without touching global os.environ
    child_env = build_android_subprocess_env(tc)
    assert child_env["JAVA_HOME"] == tc.java_home
    assert child_env["ANDROID_HOME"] == tc.sdk_root
    assert child_env["ANDROID_SDK_ROOT"] == tc.sdk_root
    assert str(Path(tc.java_exe).parent) in child_env["PATH"]
    assert str(Path(tc.adb_exe).parent) in child_env["PATH"]

    # Process environment MUST remain completely unmutated
    assert os.environ.get("PATH", "") == orig_path
    assert os.environ.get("JAVA_HOME") == orig_java_home
    assert os.environ.get("ANDROID_HOME") == orig_android_home


def test_adb_package_validation_and_authorization_guards(tmp_path: Path) -> None:
    assert validate_android_package_name("de.eudi.wallet.test") == "de.eudi.wallet.test"
    for bad in ("", "singleword", "com.app;rm -rf /", "com.app && whoami", "../evil.pkg"):
        with pytest.raises(ValueError):
            validate_android_package_name(bad)

    with pytest.raises(PermissionError):
        pull_package_apk("de.eudi.wallet.test", tmp_path, authorized=False)

    with pytest.raises(PermissionError):
        setup_adb_reverse_proxy(8080, authorized=False)

    with pytest.raises(ValueError):
        setup_adb_reverse_proxy(99999, authorized=True)


def test_droid_llm_hunter_skips_cleanly_on_non_android_repo(tmp_path: Path) -> None:
    py_repo = tmp_path / "plain_python_service"
    py_repo.mkdir()
    (py_repo / "app.py").write_text("def hello():\n    return 'world'\n", encoding="utf-8")

    with mock.patch("engine.droid_llm_hunter_bridge.subprocess.run") as mocked_run:
        res = DroidLLMHunterBridge().run_conditional_scan(py_repo, offline=True, auto_install=False)
        assert res["status"] == "skipped_no_android_surface"
        assert res["conditional_triggered"] is False
        assert res["total_findings"] == 0
        assert res["findings"] == []
        mocked_run.assert_not_called()


def test_droid_llm_hunter_manifest_and_nsc_static_audit(tmp_path: Path) -> None:
    android_repo = _create_mock_android_repo(tmp_path / "eudi_android")
    surface = detect_android_target_surface(android_repo)
    assert surface["has_android_surface"] is True
    assert bool(surface["manifest_paths"]) is True
    assert surface["has_android_gradle"] is True
    assert "eudi-openid4vp" in surface["custom_uri_schemes"]
    assert any("wallet-backend.example.test" in u for u in surface["api_base_urls"])

    res = DroidLLMHunterBridge().run_conditional_scan(
        android_repo,
        offline=True,
        auto_install=False,
        resources_override={"total_ram_gb": 7.89, "free_ram_gb": 1.8, "cpu_count": 4, "free_disk_gb": 20.0},
    )
    assert res["conditional_triggered"] is True
    assert res["status"] == "completed_static_manifest_only"
    assert res["max_workers"] == 1
    assert res["filter_mode"] == "static_only"

    rule_ids = {f["rule_id"] for f in res["findings"]}
    assert "DLH-MANIFEST-DEBUGGABLE" in rule_ids
    assert "DLH-MANIFEST-CLEARTEXT" in rule_ids
    assert "DLH-MANIFEST-EXPORTED-UNPROTECTED" in rule_ids
    assert "DLH-NSC-CLEARTEXT-PERMITTED" in rule_ids
    assert "DLH-NSC-TRUSTS-USER-CA" in rule_ids

    for f in res["findings"]:
        assert f["poe_level"] <= 2
        assert f["epistemic_status"] != EpistemicStatus.PROVEN_RUNTIME.value
        assert "dlh_sast_android" in (f.get("status_justification") or {}).get("independent_oracles", [])

    assert res["proxy_hints"]["cleartext_permitted"] is True
    assert res["proxy_hints"]["trusts_user_ca"] is True


def test_droid_llm_hunter_cli_invocation_clamps_workers_and_enforces_epistemic_hard_cap(tmp_path: Path) -> None:
    layout = _create_mock_android_studio_layout(tmp_path)
    apk_file = tmp_path / "sample_wallet.apk"
    apk_file.write_bytes(b"PK\x03\x04dummy-apk")

    captured: Dict[str, Any] = {}

    def _fake_subprocess_run(argv: List[str], **kwargs: Any) -> subprocess.CompletedProcess:
        captured["argv"] = list(argv)
        captured["shell"] = kwargs.get("shell")
        captured["env"] = dict(kwargs.get("env") or {})
        cfg_path = Path(captured["env"]["DLH_CONFIG_PATH"])
        captured["yaml_text"] = cfg_path.read_text(encoding="utf-8")
        out_idx = argv.index("--output") + 1
        Path(argv[out_idx]).write_text(
            json.dumps(
                {
                    "findings": [
                        {
                            "rule": "llm_insecure_oauth_redirect",
                            "title": "LLM Claimed OAuth Token Theft",
                            "severity": "critical",
                            "cwe": "CWE-601",
                            "file": "com/example/OAuthHandler.java",
                            "line": 42,
                            "llm_verified": True,
                            "poe_level": 3,
                            "evidence_lane": "VERIFIED_EXPLOIT",
                            "description": "LLM heuristic detected unvalidated redirect URI.",
                        },
                        {
                            "rule": "cleartext_traffic",
                            "title": "Cleartext Traffic Enabled",
                            "severity": "high",
                            "cwe": "CWE-319",
                            "file": "AndroidManifest.xml",
                            "line": 8,
                            "source": "static_rule",
                            "description": "Deterministic manifest rule.",
                        },
                    ]
                }
            ),
            encoding="utf-8",
        )
        return subprocess.CompletedProcess(argv, 0, stdout="ok", stderr="")

    bridge = DroidLLMHunterBridge(
        repo_root=layout["repo_root"],
        extra_studio_dirs=[layout["studio_dir"]],
        extra_sdk_dirs=[layout["sdk_dir"]],
    )
    with mock.patch("engine.droid_llm_hunter_bridge.subprocess.run", side_effect=_fake_subprocess_run):
        res = bridge.run_conditional_scan(
            apk_path=apk_file,
            offline=True,
            auto_install=False,
            resources_override={"total_ram_gb": 7.89, "free_ram_gb": 1.8, "cpu_count": 4, "free_disk_gb": 20.0},
        )

    assert res["status"] == "completed"
    assert captured["shell"] is False
    assert "max_workers: 1" in captured["yaml_text"]
    assert "summary_workers: 1" in captured["yaml_text"]
    assert "filter_mode: static_only" in captured["yaml_text"]
    assert captured["env"]["JAVA_HOME"] != ""

    # Lean 4 epistemic hard cap: LLM-only finding MUST stay UNRESOLVED and poe_level <= 2
    llm_f = next(f for f in res["findings"] if "OAUTH" in f["rule_id"].upper())
    assert llm_f["epistemic_status"] == EpistemicStatus.UNRESOLVED.value
    assert llm_f["poe_level"] <= 2
    assert llm_f["evidence_lane"] == "LLM_HEURISTIC"
    assert "llm_droid_llm_hunter" in llm_f["status_justification"]["correlated_oracles"]
    assert llm_f["status_justification"]["independent_oracles"] == []

    # Direct normalizer check for hostile overclaiming LLM payload
    overclaim = normalize_dlh_finding(
        {"rule": "ai_guess_rce", "severity": "critical", "poe_level": 3, "evidence_lane": "VERIFIED_EXPLOIT"}
    )
    assert overclaim["epistemic_status"] == EpistemicStatus.UNRESOLVED.value
    assert overclaim["poe_level"] <= 2
    assert overclaim["evidence_lane"] == "LLM_HEURISTIC"


def test_8gb_ram_resource_gating_dlh_vs_android_emulator() -> None:
    laptop_8gb = {"total_ram_gb": 7.89, "free_ram_gb": 1.0, "cpu_count": 4, "free_disk_gb": 20.0}
    tiny_4gb = {"total_ram_gb": 4.0, "free_ram_gb": 0.3, "cpu_count": 2, "free_disk_gb": 5.0}
    workstation_16gb = {"total_ram_gb": 16.0, "free_ram_gb": 8.0, "cpu_count": 8, "free_disk_gb": 50.0}

    dlh_8gb = evaluate_resource_budget("droid_llm_hunter", resources=laptop_8gb)
    dlh_tiny = evaluate_resource_budget("droid_llm_hunter", resources=tiny_4gb)
    emu_8gb = evaluate_resource_budget("android_emulator", resources=laptop_8gb)
    emu_16gb = evaluate_resource_budget("android_emulator", resources=workstation_16gb)

    assert dlh_8gb["eligible"] is True
    assert dlh_tiny["eligible"] is False
    assert emu_8gb["eligible"] is False
    assert any("insufficient_total_ram" in r for r in emu_8gb["reasons"])
    assert emu_16gb["eligible"] is True


def test_ensemble_orchestrator_conditional_dlh_and_zero_skip_lossless(tmp_path: Path) -> None:
    stable_8gb = {
        "total_ram_gb": 7.89,
        "free_ram_gb": 1.8,
        "free_vram_mb": 0.0,
        "cpu_count": 4,
        "free_disk_gb": 20.0,
    }
    with mock.patch("ollama_manager.get_runtime_system_resources", return_value=stable_8gb):
        caps = RuntimeCapabilityProbe.probe()
        # 1. Non-Android repo: conditional skip
        non_android = tmp_path / "py_only"
        non_android.mkdir()
        (non_android / "main.py").write_text("print('hi')\n", encoding="utf-8")
        plan_non = IntelligentEnsemblePlanner.build_plan(str(non_android), caps)
        dlh_non = next(s for s in plan_non["scheduled_scanners"] if s["tool_id"] == "droid_llm_hunter")
        assert dlh_non["enabled"] is False
        assert dlh_non["reason"] == "conditional_no_android_surface"

        # 2. Android repo: conditional enable + zero-skip lossless accounting
        android_repo = _create_mock_android_repo(tmp_path / "android_app")
        plan_and = IntelligentEnsemblePlanner.build_plan(str(android_repo), caps)
        dlh_and = next(s for s in plan_and["scheduled_scanners"] if s["tool_id"] == "droid_llm_hunter")
        assert dlh_and["enabled"] is True

        out_dir = tmp_path / "reports"
        orch = EnsembleOrchestrator(reports_dir=str(out_dir))
        res = orch.run_standalone(
            str(android_repo),
            requested_tools=["droid_llm_hunter"],
            offline=True,
            auto_install=False,
            use_native_binaries=False,
        )
        assert res["accounting_proof"]["dropped_count"] == 0
        assert res["scanners"]["droid_llm_hunter"]["conditional_triggered"] is True
        assert res["scanners"]["droid_llm_hunter"]["total_findings"] >= 3
        for f in res["all_findings"]:
            assert f["epistemic_status"] != EpistemicStatus.PROVEN_RUNTIME.value
            assert int(f["poe_level"]) <= 2

        # Explicitly verify SARIF output preserves zero-skip count & epistemic invariants
        sarif_path = Path(res["report_files"]["ensemble_sarif"])
        assert sarif_path.is_file()
        sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
        sarif_results = sarif["runs"][0]["results"]
        assert len(sarif_results) == len(res["all_findings"])
        assert all(r["properties"]["epistemic_status"] != "PROVEN_RUNTIME" for r in sarif_results)


def test_proxy_auto_switcher_android_mobile_track_and_kernel_negative_guard(tmp_path: Path) -> None:
    android_repo = _create_mock_android_repo(tmp_path / "android_wallet")

    # 1. Local Android repo (no host, no adb-reverse flag): advises proxy track without spinning live MITM
    dec_local = evaluate_proxy_switch(repo_path=android_repo, offline=True)
    assert dec_local.should_switch_to_proxy is True
    assert dec_local.proxy_mode == "embedded_mitm_proxy"
    assert dec_local.activate_embedded_mitm_proxy is False
    assert "android_mobile_app_api_surface" in dec_local.trigger_signals
    assert "--embedded-proxy" in dec_local.recommended_cli_flags
    assert "--android-adb-reverse" in dec_local.recommended_cli_flags
    assert "--droid-llm-hunter" in dec_local.recommended_cli_flags

    # 2. Authorized ADB reverse on Android target -> activates MITM + ADB reverse
    dec_adb = evaluate_proxy_switch(
        repo_path=android_repo,
        android_adb_reverse=True,
        authorized=True,
        offline=True,
    )
    assert dec_adb.activate_embedded_mitm_proxy is True
    assert dec_adb.activate_android_adb_reverse is True

    # 3. Safe Harbor / automated scan ban -> fails closed
    dec_ban = evaluate_proxy_switch(
        repo_path=android_repo,
        android_adb_reverse=True,
        authorized=True,
        automated_scanning_prohibited=True,
    )
    assert dec_ban.should_switch_to_proxy is False
    assert dec_ban.proxy_mode == "none"
    assert dec_ban.activate_embedded_mitm_proxy is False
    assert dec_ban.activate_android_adb_reverse is False

    # 4. Pure kernel C Netlink driver repo -> stays proxy_mode="none"
    kernel_repo = tmp_path / "kernel_netlink"
    kernel_repo.mkdir()
    (kernel_repo / "netlink_drv.c").write_text("int nl_rcv_msg(void *skb) { return 0; }\n", encoding="utf-8")
    dec_kern = evaluate_proxy_switch(repo_path=kernel_repo, offline=True)
    assert dec_kern.should_switch_to_proxy is False
    assert dec_kern.proxy_mode == "none"


def test_tool_provisioner_registers_android_and_dlh_catalog() -> None:
    spec_map = {spec.tool_id: spec for spec in TOOL_CATALOG}
    for tid in ("android_studio_sdk", "jadx", "apktool", "droid_llm_hunter"):
        assert tid in spec_map
        assert spec_map[tid].required_for_core is False

    prov = ToolProvisioner()
    for tid in ("android_studio_sdk", "jadx", "apktool", "droid_llm_hunter"):
        st = prov.check_tool_status(tid)
        assert st.tool_id == tid
        assert isinstance(st.installed, bool)


def test_cli_flags_preflight_unified_all_and_mcp_server_wiring(tmp_path: Path) -> None:
    import rfc_hunt_swarm
    from engine.mantis_integrator import run_unified_all_scans
    from mcp_server import TerminatorMCPServer

    # 1. CLI flags parse cleanly
    parser = rfc_hunt_swarm.build_swarm_parser()
    parsed = parser.parse_args(
        [
            "--all",
            "--folder",
            str(tmp_path),
            "--droid-llm-hunter",
            "--apk",
            "wallet.apk",
            "--android-package",
            "de.eudi.wallet.test",
            "--android-adb-reverse",
        ]
    )
    assert parsed.enable_droid_llm_hunter is True
    assert parsed.apk_path == "wallet.apk"
    assert parsed.android_package == "de.eudi.wallet.test"
    assert parsed.android_adb_reverse is True

    parsed_no = parser.parse_args(["--ensemble", "--no-droid-llm-hunter"])
    assert parsed_no.enable_droid_llm_hunter is False
    assert "droid_llm_hunter" in rfc_hunt_swarm._collect_ensemble_disabled_tools(parsed_no)

    # 2. PreflightDiscoveryEngine reports conditional Android / DLH status
    android_repo = _create_mock_android_repo(tmp_path / "pf_android")
    pf = PreflightDiscoveryEngine().run(target_path=str(android_repo), live=False, dry_run=True)
    dlh_pf = pf["recommended_scanner_plan"]["droid_llm_hunter_conditional"]
    assert dlh_pf["has_android_surface"] is True
    assert "Android Studio / Conditional `Droid-LLM-Hunter`" in pf["checklist_markdown"]

    # 3. Unified --all scan conditionally triggers on Android repo and skips on non-Android repo
    non_android = tmp_path / "plain_repo"
    non_android.mkdir()
    (non_android / "util.py").write_text("x = 1\n", encoding="utf-8")
    all_non = run_unified_all_scans(
        repo=str(non_android),
        reports_dir=str(tmp_path / "rep_non"),
        enable_preflight=False,
        enable_ensemble=False,
        enable_arxiv_detect=False,
        enable_last30days_skills=False,
        enable_rea=False,
        enable_verification_inversion=False,
        mantis_mode="quick",
    )
    assert all_non["engines"]["droid_llm_hunter"]["status"] == "skipped_no_android_surface"
    assert all_non["engines"]["droid_llm_hunter"]["conditional_triggered"] is False

    all_and = run_unified_all_scans(
        repo=str(android_repo),
        reports_dir=str(tmp_path / "rep_and"),
        enable_preflight=False,
        enable_ensemble=False,
        enable_arxiv_detect=False,
        enable_last30days_skills=False,
        enable_rea=False,
        enable_verification_inversion=False,
        mantis_mode="quick",
    )
    assert all_and["engines"]["droid_llm_hunter"]["conditional_triggered"] is True
    assert all_and["engines"]["droid_llm_hunter"]["total_findings"] >= 3
    assert any(f.get("scanner") == "DroidLLMHunter" for f in all_and["findings"])

    # 4. MCP server exposes & handles android_studio_status + run_droid_llm_hunter_scan
    with TerminatorMCPServer(db_path=str(tmp_path / "mcp_test.db")) as srv:
        tool_names = {t["name"] for t in srv._get_tool_definitions()}
        assert "android_studio_status" in tool_names
        assert "run_droid_llm_hunter_scan" in tool_names

        st_res = srv._execute_tool("android_studio_status", {"include_adb_devices": False})
        assert "toolchain" in st_res
        assert "droid_llm_hunter" in st_res["resource_budgets"]
        assert "android_emulator" in st_res["resource_budgets"]

        scan_res = srv._execute_tool("run_droid_llm_hunter_scan", {"folder": str(android_repo), "offline": True})
        assert scan_res["conditional_triggered"] is True
        assert scan_res["total_findings"] >= 3

        with pytest.raises(PermissionError):
            srv._execute_tool("run_droid_llm_hunter_scan", {"folder": str(android_repo), "shell": True})
