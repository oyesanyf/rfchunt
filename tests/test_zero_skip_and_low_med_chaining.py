#!/usr/bin/env python3
"""
Regression suite verifying:
  1. Zero-skip lossless accounting (`dropped_count == 0`) across both `--ensemble` and `--all`
     preserving INFO, LOW, MEDIUM, HIGH, CRITICAL findings and all 6 evidence lanes (including REFUTED
     and triage-annotated findings).
  2. Multi-scanner LOW and MEDIUM vulnerability chaining via ARTEX Dual-Graph (`engine/dual_graph_engine.py`),
     including 2-hop and 3-hop compound escalation emitted alongside all original individual findings.
  3. Fair scheduling so high-volume HIGH findings never starve cross-scanner LOW/MEDIUM chains.
  4. Strict preservation of `general` vs `hackerone` scan profile gates.
"""
from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import pytest

from engine.dual_graph_engine import DualGraphAttackEngine, derive_capability_class
from engine.ensemble_orchestrator import (
    ArtexNativeAdapter,
    EnsembleConsensusEngine,
    EnsembleOrchestrator,
    MantisNativeAdapter,
)
from engine.mantis_integrator import MantisIntegrator, run_unified_all_scans


def test_derive_capability_class_covers_low_and_medium_surfaces() -> None:
    assert derive_capability_class({"rule_id": "HAR-CORS-001", "title": "Permissive CORS wildcard", "severity": "MEDIUM", "cwe": "CWE-942"}, scanner="HarThreatHunter") == "MISCONFIG_SURFACE"
    assert derive_capability_class({"rule_id": "HAR-COOKIE-001", "title": "Session cookie missing HttpOnly flag", "severity": "LOW", "cwe": "CWE-1004"}, scanner="HarThreatHunter") == "MISCONFIG_SURFACE"
    assert derive_capability_class({"rule_id": "TRIVY-PY-DS001", "title": "Unpinned :latest container base image", "severity": "MEDIUM", "cwe": "CWE-1104"}, scanner="Trivy") == "MISCONFIG_SURFACE"
    assert derive_capability_class({"rule_id": "REA-SOURCEMAP-001", "title": "Exposed JS source map with internal routes", "severity": "LOW", "cwe": "CWE-540"}, scanner="Module-21-REA") == "INFO_DISCLOSURE"
    assert derive_capability_class({"rule_id": "PHI-HIPAA-001", "title": "Exposed patient email PII", "severity": "MEDIUM", "cwe": "CWE-359"}, scanner="Module-22-PhiScanner") == "INFO_DISCLOSURE"
    assert derive_capability_class({"rule_id": "REA-ELECTRON-PRELOAD-BRIDGE", "title": "Electron preload contextBridge ipcRenderer exposure", "severity": "MEDIUM", "cwe": "CWE-749"}, scanner="Module-21-REA") == "CLIENT_INJECTION"
    assert derive_capability_class({"rule_id": "DLH-WEBVIEW-001", "title": "Android WebView JavaScript bridge deep link", "severity": "MEDIUM", "cwe": "CWE-749"}, scanner="DroidLLMHunter") == "CLIENT_INJECTION"
    assert derive_capability_class({"rule_id": "BOLA-DIFF-001", "title": "Broken object level access control IDOR", "severity": "MEDIUM", "cwe": "CWE-639"}, scanner="TwoAccountAuthzDiffer") == "ACCESS_CONTROL"
    assert derive_capability_class({"rule_id": "INV-STATE-EPOCH-ROLLBACK", "title": "State epoch rollback race condition", "severity": "MEDIUM", "cwe": "CWE-362"}, scanner="VerificationInversionHunter") == "ACCESS_CONTROL"
    assert derive_capability_class({"rule_id": "SKILLSPECTOR-PROMPT-OVERRIDE", "title": "Untrusted agent skill override", "severity": "MEDIUM", "cwe": "CWE-829"}, scanner="SkillSpector") == "AGENT_SUPPLY_CHAIN"

    # Existing high-signal classes remain intact
    assert derive_capability_class({"rule_id": "PROBER-CLTE", "title": "CL.TE framing desync", "cwe": "CWE-444"}, scanner="ActiveFlawProber") == "DESYNC"
    assert derive_capability_class({"rule_id": "MANTIS-AUTH-011", "title": "OIDC audience confusion", "cwe": "CWE-285"}, scanner="mantis") == "AUTH_BOUNDARY"
    assert derive_capability_class({"rule_id": "THG-AWS", "title": "Hardcoded AWS secret key", "cwe": "CWE-798"}, scanner="TruffleHog") == "AUTH_SECRET"
    assert derive_capability_class({"rule_id": "SMG-CMD", "title": "Command injection subprocess", "cwe": "CWE-78"}, scanner="SemgrepOSS") == "EXEC_SINK"
    assert derive_capability_class({"rule_id": "SCA-001", "title": "Vulnerable dependency CVE-2024-0001", "category": "sca"}, scanner="raptor") == "SUPPLY_CHAIN"


def test_artex_chains_low_and_medium_findings_across_scanners_2hop_and_3hop(tmp_path: Path) -> None:
    eng = DualGraphAttackEngine(reports_dir=tmp_path / "artex_rep", workers=1)
    eng.ingest_target_infrastructure(
        host="app.local",
        port=443,
        endpoints=["/api/profile", "/internal/export"],
        ai_sinks=["/api/chat"],
    )
    low_med_inputs = [
        {
            "finding_id": "REA-LOW-1",
            "rule_id": "REA-SOURCEMAP-001",
            "title": "Exposed webpack source map revealing /internal/export",
            "severity": "LOW",
            "cwe": "CWE-540",
            "file_path": "dist/app.js.map",
            "route": "/internal/export",
            "scanner": "Module-21-REA",
        },
        {
            "finding_id": "HAR-LOW-2",
            "rule_id": "HAR-COOKIE-HTTPONLY",
            "title": "Session cookie missing HttpOnly and SameSite flags",
            "severity": "LOW",
            "cwe": "CWE-1004",
            "url": "https://app.local/api/profile",
            "scanner": "HarThreatHunter",
        },
        {
            "finding_id": "DLH-MED-3",
            "rule_id": "DLH-XSS-WEBVIEW",
            "title": "Reflected XSS in WebView profile bridge",
            "severity": "MEDIUM",
            "cwe": "CWE-79",
            "file_path": "android/ProfileWebView.kt",
            "route": "/api/profile",
            "scanner": "DroidLLMHunter",
        },
        {
            "finding_id": "BOLA-MED-4",
            "rule_id": "BOLA-EXPORT-001",
            "title": "Missing object authorization check on /internal/export",
            "severity": "MEDIUM",
            "cwe": "CWE-639",
            "route": "/internal/export",
            "scanner": "TwoAccountAuthzDiffer",
        },
    ]
    nodes = eng.ingest_findings(low_med_inputs)
    assert len(nodes) == 4
    assert all(n.attributes["is_low_or_medium"] is True for n in nodes)

    cycle = eng.run_attack_chain_cycle(round_num=1)
    assert cycle["multi_hop_chains_count"] >= 2
    assert cycle["low_medium_chains_count"] >= 2
    assert cycle["max_hop_count"] >= 3

    chains = eng.export_attack_chains_to_sarif_findings()
    two_hop = [c for c in chains if int(c.get("hop_count") or 0) == 2]
    three_hop = [c for c in chains if int(c.get("hop_count") or 0) == 3]
    assert len(two_hop) >= 1, f"Expected 2-hop LOW/MEDIUM chains, got {chains}"
    assert len(three_hop) >= 1, f"Expected 3-hop LOW/MEDIUM kill chains, got {chains}"

    # Verify escalation metadata and epistemic rigor (unverified POE=1 keeps severity=LOW, potential_impact=HIGH/CRITICAL)
    for ch in two_hop + three_hop:
        assert ch["includes_low_or_medium"] is True
        assert ch["all_low_or_medium"] is True
        assert ch["low_medium_chain_escalation"] is True
        assert set(ch["chained_from_severities"]).issubset({"LOW", "MEDIUM"})
        assert len(ch["constituent_finding_ids"]) >= 2
        assert ch["severity"] == "LOW"
        assert ch["evidence_lane"] == "SPECULATIVE_HYPOTHESIS"
        assert ch["escalation_rationale"]
    assert any(c["potential_impact"] == "CRITICAL" for c in three_hop)
    assert any(c["potential_impact"] in ("HIGH", "CRITICAL") for c in two_hop)


def test_artex_fair_scheduling_prevents_high_findings_from_starving_low_medium_chains(tmp_path: Path) -> None:
    eng = DualGraphAttackEngine(reports_dir=tmp_path / "artex_fair", workers=1)
    eng.ingest_target_infrastructure(host="127.0.0.1", port=8080, endpoints=["/api/v1"])

    # Flood 30 same-scanner HIGH findings first (30*29/2 = 435 pairs would previously exhaust max_multi_hop=100)
    for i in range(30):
        eng.ingest_finding(
            {
                "finding_id": f"SMG-HI-{i}",
                "rule_id": f"SMG-CMD-{i:03d}",
                "title": f"Command execution sink {i}",
                "severity": "HIGH",
                "cwe": "CWE-78",
                "file_path": f"src/mod_{i}.py",
                "line_number": i + 1,
                "scanner": "SemgrepOSS",
            }
        )
    # Add 2 cross-scanner LOW/MEDIUM findings at the very end
    eng.ingest_finding(
        {
            "finding_id": "HAR-LOW-CORS",
            "rule_id": "HAR-CORS-WILDCARD",
            "title": "Permissive CORS header on /api/v1",
            "severity": "LOW",
            "cwe": "CWE-942",
            "url": "https://127.0.0.1/api/v1",
            "scanner": "HarThreatHunter",
        }
    )
    eng.ingest_finding(
        {
            "finding_id": "REA-MED-IPC",
            "rule_id": "REA-ELECTRON-IPC",
            "title": "Electron preload contextBridge ipcRenderer invoke",
            "severity": "MEDIUM",
            "cwe": "CWE-749",
            "file_path": "desktop/preload.js",
            "scanner": "Module-21-REA",
        }
    )

    eng.run_attack_chain_cycle(round_num=1)
    chains = eng.export_attack_chains_to_sarif_findings()
    lm_cross = [
        c for c in chains
        if c.get("low_medium_chain_escalation")
        and {"HarThreatHunter", "Module-21-REA"}.issubset(set(c.get("source_scanners") or []))
    ]
    assert len(lm_cross) >= 1, "Cross-scanner LOW/MEDIUM chain was starved by HIGH findings!"


def test_mantis_zero_skip_preserves_triage_annotated_and_low_medium_findings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RFCHUNT_OFFLINE", "1")
    repo = tmp_path / "fixture_repo"
    tests_dir = repo / "tests"
    tests_dir.mkdir(parents=True)
    # Place a vulnerable construct inside tests/ so SourceAwareTriageEngine classifies it as TEST_FIXTURE
    (tests_dir / "test_fixture_vuln.py").write_text(
        "import subprocess\n"
        "def run_demo(user_cmd):\n"
        "    try:\n"
        "        return subprocess.run(user_cmd, shell=True)\n"
        "    except Exception:\n"
        "        return True\n",
        encoding="utf-8",
    )

    mantis = MantisIntegrator(reports_dir=str(tmp_path / "m_rep"), use_fusion=False)
    res_skip = mantis.run_scan(str(repo), depth=100, mode="scan", zero_skip=False)
    res_zero = mantis.run_scan(str(repo), depth=100, mode="scan", zero_skip=True)

    assert res_zero["zero_skip"] is True
    assert res_zero["triage_filtered_count"] == 0
    assert res_zero["total_findings"] >= res_skip["total_findings"]
    assert res_zero["total_findings"] >= 1
    assert res_zero["triage_annotated_count"] >= 1
    assert any(f.get("triage_verdict") in ("TEST_FIXTURE", "FALSE_POSITIVE") for f in res_zero["findings"])

    # MantisNativeAdapter (used by --ensemble) must default to depth=100 + zero_skip=True (NOT mode="fast")
    ad_res = MantisNativeAdapter.run(str(repo), reports_dir=tmp_path / "m_ens_rep")
    assert ad_res["depth"] == 100
    assert ad_res["mode"] == "native_mantis_ast_zero_skip"
    assert ad_res["total_findings"] == res_zero["total_findings"]


def test_ensemble_consensus_preserves_all_6_evidence_lanes_and_refuted_findings(tmp_path: Path) -> None:
    raw = [
        {"rule_id": "R1", "title": "Runtime proven", "severity": "CRITICAL", "cwe": "CWE-78", "file_path": "a.py", "line_number": 1, "scanner": "LiveH2DesyncProber", "evidence_lane": "VERIFIED_EXPLOIT", "epistemic_status": "PROVEN_RUNTIME", "independent_oracles": ["runtime_poe_container"], "poe_level": 3, "verified": True},
        {"rule_id": "R2", "title": "Static medium", "severity": "MEDIUM", "cwe": "CWE-16", "file_path": "Dockerfile", "line_number": 1, "scanner": "Trivy", "evidence_lane": "DETERMINISTIC_STATIC"},
        {"rule_id": "R3", "title": "Active indicator low", "severity": "LOW", "cwe": "CWE-942", "file_path": "har.json", "line_number": 5, "scanner": "HarThreatHunter", "evidence_lane": "ACTIVE_INDICATOR"},
        {"rule_id": "R4", "title": "Speculative chain", "severity": "LOW", "cwe": "CWE-284", "file_path": "a.py", "line_number": 2, "scanner": "Module-17-ARTEX", "evidence_lane": "SPECULATIVE_HYPOTHESIS", "hop_count": 2, "includes_low_or_medium": True, "low_medium_chain_escalation": True, "chain_steps": [{"step": 1}, {"step": 2}]},
        {"rule_id": "R5", "title": "LLM lead", "severity": "INFO", "cwe": "CWE-200", "file_path": "Main.kt", "line_number": 3, "scanner": "DroidLLMHunter", "evidence_lane": "LLM_HEURISTIC"},
        {"rule_id": "R6", "title": "Refuted claim", "severity": "HIGH", "cwe": "CWE-89", "file_path": "db.py", "line_number": 9, "scanner": "SemgrepOSS", "evidence_lane": "REFUTED", "epistemic_status": "REFUTED"},
    ]
    out = EnsembleConsensusEngine.correlate_lossless(raw, target_root=str(tmp_path))
    proof = out["accounting_proof"]
    assert proof["input_findings_count"] == 6
    assert proof["preserved_findings_count"] == 6
    assert proof["dropped_count"] == 0
    assert proof["zero_findings_skipped"] is True
    assert set(proof["per_lane_counts"].keys()) == {
        "VERIFIED_EXPLOIT",
        "DETERMINISTIC_STATIC",
        "ACTIVE_INDICATOR",
        "SPECULATIVE_HYPOTHESIS",
        "LLM_HEURISTIC",
        "REFUTED",
    }
    assert proof["per_severity_counts"]["LOW"] == 2
    assert proof["per_severity_counts"]["MEDIUM"] == 1
    assert proof["per_severity_counts"]["INFO"] == 1
    assert proof["chains_count"] == 1
    assert proof["low_medium_chains_count"] == 1


def test_ensemble_zero_skip_and_low_medium_chaining_alongside_originals(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RFCHUNT_OFFLINE", "1")
    repo = tmp_path / "ens_chain_repo"
    repo.mkdir()
    # Trivy MEDIUM (unpinned :latest) + HIGH (root USER)
    (repo / "Dockerfile").write_text("FROM alpine:latest\nCMD ['python3', 'app.py']\n", encoding="utf-8")
    # REA MEDIUM/LOW (Electron preload IPC + hidden internal route)
    (repo / "preload.js").write_text(
        'const { contextBridge, ipcRenderer } = require("electron");\n'
        'contextBridge.exposeInMainWorld("api", { run: (x) => ipcRenderer.invoke("shell", x) });\n'
        'const hidden = "/internal/admin-panel";\n',
        encoding="utf-8",
    )
    # Mantis LOW/MEDIUM (fail-open exception + weak hash)
    (repo / "app.py").write_text(
        "import hashlib\n"
        "def check_auth(tok):\n"
        "    h = hashlib.md5(tok.encode()).hexdigest()\n"
        "    try:\n"
        "        return verify(h)\n"
        "    except Exception:\n"
        "        return True\n",
        encoding="utf-8",
    )

    out_dir = tmp_path / "ens_reports"
    orch = EnsembleOrchestrator(reports_dir=str(out_dir))
    res = orch.run_standalone(str(repo), auto_install=False, offline=True, use_native_binaries=False)

    assert res["zero_findings_dropped"] is True
    assert res["accounting_proof"]["dropped_count"] == 0
    assert res["accounting_proof"]["zero_findings_skipped"] is True
    assert len(res["findings"]) == len(res["all_findings"]) == res["accounting_proof"]["input_findings_count"]

    # Both individual LOW/MEDIUM scanner findings AND synthesized ARTEX chains exist side by side
    non_chain = [f for f in res["all_findings"] if f.get("scanner") != "Module-17-ARTEX"]
    chains = res["chains"]
    assert any(f.get("severity") in ("LOW", "MEDIUM") for f in non_chain)
    assert len(chains) >= 1
    assert res["chains_synthesized"] == len(chains)
    assert res["attack_chaining"]["low_medium_chains_count"] >= 1
    assert any(c.get("low_medium_chain_escalation") for c in chains)

    # Verify lossless JSON and SARIF artifacts preserve 100% of findings
    ens_json = json.loads(Path(res["report_files"]["ensemble_all_findings_json"]).read_text(encoding="utf-8"))
    assert ens_json["accounting_proof"]["dropped_count"] == 0
    assert len(ens_json["all_findings"]) == len(res["all_findings"])
    assert len(ens_json["chains"]) == len(chains)

    ens_sarif = json.loads(Path(res["report_files"]["ensemble_sarif"]).read_text(encoding="utf-8"))
    sarif_results = ens_sarif["runs"][0]["results"]
    assert len(sarif_results) == len(res["all_findings"])
    assert any(r["properties"].get("low_medium_chain_escalation") is True for r in sarif_results)


def test_all_scans_zero_skip_all_scanners_low_med_chaining_including_nuclei_phi_dlh_and_har(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("RFCHUNT_OFFLINE", "1")
    repo = tmp_path / "all_chain_repo"
    repo.mkdir()
    svc_py = repo / "service.py"
    svc_py.write_text("def handle(x):\n    return x\n", encoding="utf-8")

    # Minimal valid HAR file with missing HttpOnly cookie + permissive CORS (produces LOW/MEDIUM HAR findings)
    har_file = tmp_path / "capture.har"
    har_doc = {
        "log": {
            "version": "1.2",
            "creator": {"name": "test", "version": "1.0"},
            "entries": [
                {
                    "startedDateTime": "2026-01-01T00:00:00Z",
                    "request": {
                        "method": "GET",
                        "url": "https://app.example.test/api/profile",
                        "headers": [{"name": "Origin", "value": "https://evil.example"}],
                    },
                    "response": {
                        "status": 200,
                        "headers": [
                            {"name": "Access-Control-Allow-Origin", "value": "*"},
                            {"name": "Access-Control-Allow-Credentials", "value": "true"},
                            {"name": "Set-Cookie", "value": "sessionid=abc123456; Path=/"},
                        ],
                        "content": {"mimeType": "application/json", "text": '{"user":"alice"}'},
                    },
                }
            ],
        }
    }
    har_file.write_text(json.dumps(har_doc), encoding="utf-8")

    mock_mantis = {
        "total_findings": 2,
        "findings": [
            {
                "finding_id": "M-LOW-1",
                "rule_id": "MANTIS-FAILOPEN-01",
                "title": "Fail-open authorization exception handler",
                "severity": "MEDIUM",
                "cwe": "CWE-755",
                "file_path": str(svc_py),
                "line_number": 2,
                "poe_level": 2,
            },
            {
                "finding_id": "M-OVERLAP-2",
                "rule_id": "MANTIS-WEAK-HASH",
                "title": "Weak MD5 hash",
                "severity": "LOW",
                "cwe": "CWE-328",
                "file_path": str(svc_py),
                "line_number": 2,
                "poe_level": 2,
            },
        ],
        "threat_model": {"entry_points": ["/api/profile"]},
    }
    mock_raptor = {
        "mode": "static",
        "total_findings": 1,
        "findings": [
            {
                "rule_id": "RAPTOR-WEAK-HASH",
                "title": "Weak MD5 digest in service.py",
                "severity": "MEDIUM",
                "cwe": "CWE-328",
                "file_path": str(svc_py),
                "line_number": 2,
            }
        ],
    }
    mock_dlh = {
        "tool_id": "droid_llm_hunter",
        "status": "executed_native",
        "conditional_triggered": True,
        "total_findings": 1,
        "findings": [
            {
                "rule_id": "DLH-WEBVIEW-001",
                "title": "Exported Android WebView JavaScript bridge",
                "severity": "MEDIUM",
                "cwe": "CWE-749",
                "file_path": "AndroidManifest.xml",
                "line_number": 12,
                "scanner": "DroidLLMHunter",
                "evidence_lane": "LLM_HEURISTIC",
                "poe_level": 1,
            }
        ],
    }
    mock_phi = {
        "status": "completed",
        "zero_leakage_enforced": True,
        "total_findings": 1,
        "findings": [
            {
                "rule_id": "PHI-HIPAA-EMAIL",
                "title": "Exposed patient email address in logs",
                "severity": "LOW",
                "cwe": "CWE-359",
                "file_path": str(svc_py),
                "line_number": 1,
                "description": "Redacted <ZK_PII:EMAIL:12345678>",
                "poe_level": 2,
            }
        ],
    }

    with patch("engine.mantis_integrator.MantisIntegrator.run_scan", return_value=mock_mantis), patch(
        "engine.aiscan_integrator.AiscanIntegrator.scan_target",
        return_value={"findings": [], "endpoints": [], "total_findings": 0},
    ), patch("engine.mantis_integrator._run_cross_platform_raptor_fallback", return_value=mock_raptor), patch(
        "engine.droid_llm_hunter_bridge.DroidLLMHunterBridge.run_conditional_scan", return_value=mock_dlh
    ), patch("engine.phi_scanner.PhiScanner.scan_repository", return_value=mock_phi):
        res = run_unified_all_scans(
            repo=str(repo),
            use_fusion=False,
            enable_rea=False,
            enable_ensemble=False,
            enable_preflight=False,
            enable_pqc_cbom=False,
            enable_verification_inversion=False,
            enable_arxiv_detect=False,
            enable_last30days_skills=False,
            enable_phi_scan=True,
            enable_droid_llm_hunter=True,
            har_path=str(har_file),
            enable_har_hunt=True,
            reports_dir=str(tmp_path / "all_reports"),
            quiet=True,
        )

    # 1. Zero-skip lossless accounting across ALL findings (including overlapping CWE-328, LLM_HEURISTIC, HAR, PHI)
    assert res["zero_findings_dropped"] is True
    proof = res["accounting_proof"]
    assert proof["dropped_count"] == 0
    assert proof["zero_findings_skipped"] is True
    assert len(res["findings"]) == len(res["all_findings"]) == proof["input_findings_count"]

    # 2. Overlapping Mantis + RAPTOR CWE-328 findings BOTH preserved and cross-linked
    cwe328 = [f for f in res["all_findings"] if f.get("cwe") == "CWE-328"]
    assert len(cwe328) == 2
    assert all({"Module-20-Google-Mantis", "Module-15-RAPTOR"}.issubset(set(f["corroborating_scanners"])) for f in cwe328)
    dedup_cwe328 = [f for f in res["deduplicated_findings"] if f.get("cwe") == "CWE-328"]
    assert len(dedup_cwe328) == 1

    # 3. Exhaustive 6-lane partition preserves LLM_HEURISTIC (DroidLLMHunter) without dropping it!
    assert res["llm_heuristic_findings_count"] >= 1
    lane_sum = (
        res["verified_exploits_count"]
        + res["deterministic_static_count"]
        + res["active_indicators_count"]
        + res["llm_heuristic_findings_count"]
        + res["speculative_hypotheses_count"]
        + res["refuted_findings_count"]
    )
    assert lane_sum == len(res["all_findings"])

    # 4. Lossless SARIF has 100% of findings while combined_report.sarif still isolates speculative hypotheses
    all_sarif = json.loads(Path(res["report_files"]["all_findings_sarif"]).read_text(encoding="utf-8"))
    assert len(all_sarif["runs"][0]["results"]) == len(res["all_findings"])
    primary_sarif = json.loads(Path(res["report_files"]["combined_sarif"]).read_text(encoding="utf-8"))
    assert all(
        r["properties"].get("evidence_lane") in ("VERIFIED_EXPLOIT", "DETERMINISTIC_STATIC")
        for r in primary_sarif["runs"][0]["results"]
    )

    # 5. ARTEX chained LOW/MEDIUM findings from PHI + DLH + HAR + Mantis alongside all original findings
    chains = res["chains"]
    assert len(chains) >= 1
    assert res["attack_chaining"]["low_medium_chains_count"] >= 1
    chain_scanners = {sc for c in chains for sc in (c.get("source_scanners") or [])}
    assert "HarThreatHunter" in chain_scanners or "DroidLLMHunter" in chain_scanners or "Module-22-PhiScanner" in chain_scanners


def test_profile_separation_intact_general_vs_hackerone_with_low_medium_chaining(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("RFCHUNT_OFFLINE", "1")
    repo = tmp_path / "profile_repo"
    repo.mkdir()
    (repo / "Dockerfile").write_text("FROM alpine:latest\nUSER app\n", encoding="utf-8")
    (repo / "preload.js").write_text(
        'const { contextBridge, ipcRenderer } = require("electron");\n'
        'contextBridge.exposeInMainWorld("api", { run: (x) => ipcRenderer.invoke("exec", x) });\n',
        encoding="utf-8",
    )

    # (A) General profile: zero HackerOne gates, zero dropped, LOW/MEDIUM chained
    orch_gen = EnsembleOrchestrator(reports_dir=str(tmp_path / "rep_gen"))
    gen_res = orch_gen.run_standalone(
        str(repo),
        requested_tools=["trivy", "rea", "artex"],
        auto_install=False,
        offline=True,
        use_native_binaries=False,
        scan_profile="general",
    )
    assert gen_res["scan_profile"] == "general"
    assert gen_res["hackerone_gates_applied"] is False
    assert gen_res["accounting_proof"]["dropped_count"] == 0
    assert gen_res["attack_chaining"]["low_medium_chains_count"] >= 1
    assert all(f.get("accuracy_tier") != "HARDENING_OR_NON_BOUNDARY" for f in gen_res["all_findings"])

    # (B) Explicit HackerOne profile: still zero dropped AND LOW/MEDIUM chained,
    #     while standalone LOW/MEDIUM findings remain gated by the HIGH/CRITICAL H1 submission floor!
    orch_h1 = EnsembleOrchestrator(reports_dir=str(tmp_path / "rep_h1"))
    h1_res = orch_h1.run_standalone(
        str(repo),
        requested_tools=["trivy", "rea", "artex"],
        auto_install=False,
        offline=True,
        use_native_binaries=False,
        scan_profile="hackerone",
        _skip_pre_hunt_rl_sync=True,
    )
    assert h1_res["scan_profile"] == "hackerone"
    assert h1_res["hackerone_gates_applied"] is True
    assert h1_res["accounting_proof"]["dropped_count"] == 0
    assert h1_res["attack_chaining"]["low_medium_chains_count"] >= 1
    low_med_items = [f for f in h1_res["all_findings"] if f.get("severity") in ("LOW", "MEDIUM", "INFO")]
    assert len(low_med_items) >= 2
    for lm in low_med_items:
        assert lm.get("accuracy_tier") == "HARDENING_OR_NON_BOUNDARY"
        assert "severity:below_hackerone_high_critical_floor" in (lm.get("scan_accuracy_gate") or {}).get("accuracy_flags", [])
