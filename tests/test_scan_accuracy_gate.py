"""tests/test_scan_accuracy_gate.py"""
import json
from pathlib import Path

from engine.ensemble_orchestrator import EnsembleOrchestrator
from engine.epistemic_state import EpistemicStatus
from engine.proof_oracle_suite import ProofOracleSuite
from engine.scan_accuracy_gate import (
    ScanAccuracyGate,
    TIER_ACTIONABLE_NEEDS_RUNTIME_PROOF,
    TIER_HARDENING_OR_NON_BOUNDARY,
    TIER_HIGH_ACCURACY_VERIFIED,
    TIER_REFUTED_INACCURATE,
)


def test_scan_accuracy_gate_classifies_all_four_tiers_losslessly(tmp_path: Path):
    # Clean active repo (no deprecation / trusted-client disclaimer)
    repo = tmp_path / "webapp"
    repo.mkdir()
    (repo / "README.md").write_text("# WebApp\nPublic internet-facing API.\n", encoding="utf-8")

    # 1. Verified runtime finding crossing external boundary -> HIGH_ACCURACY_VERIFIED
    f_verified = {
        "rule_id": "AUTH-001",
        "title": "Unauthenticated remote cross-tenant JWT bypass",
        "severity": "HIGH",
        "cwe": "CWE-287",
        "file_path": str(repo / "api" / "auth.ts"),
        "poe_level": 3,
        "poc_verified_runtime": 1,
        "runtime_poe_verified": True,
        "epistemic_status": EpistemicStatus.PROVEN_RUNTIME.value,
        "poc_output": "HTTP/1.1 200 OK\r\n{\"tenant\":\"victim\"}",
        "independent_oracles": ["runtime_poe_container"],
    }

    # 2. Real boundary violation with static trace only -> ACTIONABLE_NEEDS_RUNTIME_PROOF
    f_static = {
        "rule_id": "OAUTH-002",
        "title": "Remote OAuth callback redirect bypass",
        "severity": "HIGH",
        "cwe": "CWE-601",
        "file_path": str(repo / "api" / "oauth.ts"),
        "poe_level": 1,
        "poc_verified_runtime": 0,
    }

    # 3. Unamplified local crash / DoS -> HARDENING_OR_NON_BOUNDARY
    f_dos = {
        "rule_id": "DOS-003",
        "title": "Unhandled exception crash on empty header",
        "severity": "MEDIUM",
        "cwe": "CWE-400",
        "file_path": str(repo / "api" / "parser.ts"),
        "poe_level": 1,
    }

    # 4. Attacker must control developer config -> Z3 NON_INTERFERING -> REFUTED_INACCURATE
    f_dev_cfg = {
        "rule_id": "CFG-004",
        "title": "SSRF when relying on trusted developer configuration baseURL",
        "description": "Attacker must control developer config to inject arbitrary baseURL.",
        "severity": "HIGH",
        "cwe": "CWE-918",
        "file_path": str(repo / "sdk" / "client.ts"),
        "poe_level": 1,
    }

    # 5. Claim blocked by outer TLS layer (Dolev-Yao) -> REFUTED_INACCURATE
    dy_blocked = ProofOracleSuite.verify_dolev_yao_protocol(
        "auth_redirect_channel_model",
        params={"tls_enabled": True, "tls_hostname_verified": True},
    )
    f_dy = dy_blocked.apply_to_finding({
        "rule_id": "NET-005",
        "title": "Claimed MITM session sniff over verified TLS",
        "severity": "HIGH",
        "cwe": "CWE-319",
        "file_path": str(repo / "api" / "tls.ts"),
    })

    raw = [f_verified, f_static, f_dos, f_dev_cfg, f_dy]
    out = ScanAccuracyGate.apply_to_findings(raw, target_root=str(repo))

    # Zero-skip lossless accounting invariant
    assert out["summary"]["dropped_count"] == 0
    assert out["summary"]["total_evaluated"] == len(raw)
    assert len(out["findings"]) == len(raw)

    by_id = {f["rule_id"]: f for f in out["findings"]}
    assert by_id["AUTH-001"]["accuracy_tier"] == TIER_HIGH_ACCURACY_VERIFIED
    assert by_id["OAUTH-002"]["accuracy_tier"] == TIER_ACTIONABLE_NEEDS_RUNTIME_PROOF
    assert by_id["DOS-003"]["accuracy_tier"] == TIER_HARDENING_OR_NON_BOUNDARY
    assert by_id["CFG-004"]["accuracy_tier"] == TIER_REFUTED_INACCURATE
    assert by_id["CFG-004"]["epistemic_status"] == EpistemicStatus.REFUTED.value
    assert by_id["NET-005"]["accuracy_tier"] == TIER_REFUTED_INACCURATE
    assert by_id["NET-005"]["epistemic_status"] == EpistemicStatus.REFUTED.value


def test_trusted_client_and_deprecated_repo_demoted_in_general_ensemble_scan(tmp_path: Path):
    # Simulates a general scan on a deprecated / trusted-client-only repo (e.g., WEBrick/dRuby)
    repo = tmp_path / "legacy_rpc"
    repo.mkdir()
    (repo / "README.md").write_text(
        "# LegacyRPC\nThis package is deprecated and is for trusted clients only.\n",
        encoding="utf-8",
    )
    src_file = repo / "server.py"
    src_file.write_text("def handle(req):\n    return req\n", encoding="utf-8")

    reports_dir = tmp_path / "reports"
    orch = EnsembleOrchestrator(reports_dir=reports_dir)
    raw = [
        {
            "rule_id": "RPC-001",
            "title": "Missing TLS hostname verification in LegacyRPC",
            "severity": "HIGH",
            "cwe": "CWE-297",
            "file_path": str(src_file),
            "line_number": 1,
            "scanner": "semgrep_native",
            "poe_level": 1,
        }
    ]
    res = orch.finalize_lossless_artifacts(
        all_raw_findings=raw,
        target_root=str(repo),
        ensemble_run={"scanners": {}, "planner": {"target_root": str(repo), "total_files_discovered": 1}},
        enable_cloudflare_audit=False,
        enable_compliance_map=False,
    )

    # Zero findings dropped, but cleanly classified as HARDENING_OR_NON_BOUNDARY + SARIF level="note"
    assert res["zero_findings_dropped"] is True
    assert res["scan_accuracy_summary"]["dropped_count"] == 0
    assert len(res["all_findings"]) == 1
    assert res["all_findings"][0]["accuracy_tier"] == TIER_HARDENING_OR_NON_BOUNDARY

    sarif = json.loads(Path(res["report_files"]["ensemble_sarif"]).read_text(encoding="utf-8"))
    sarif_res = sarif["runs"][0]["results"][0]
    assert sarif_res["level"] == "note"
    assert sarif_res["properties"]["accuracy_tier"] == TIER_HARDENING_OR_NON_BOUNDARY
    assert sarif_res["properties"]["scan_accuracy_gate"]["crosses_trust_boundary"] is False
