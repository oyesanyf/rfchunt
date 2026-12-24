"""
Tests for `--hackerone` / `--hackone` Campaign Finder & HITL Computer-Use Report Porter.
"""

from __future__ import annotations

import json
from pathlib import Path
import time
import urllib.request

import pytest

from engine.hackerone_porter import (
    HackerOneApiClient,
    HackerOneAutonomousRunner,
    HackerOneCampaign,
    HackerOneComputerUsePorter,
    HackerOnePolicyRules,
    HackerOnePorter,
    build_hackerone_report_draft,
    check_hackerone_signal_exclusions,
    detect_antibot_challenge,
    detect_cool_off_notice,
    evaluate_hackerone_submission_violations,
    filter_eligible_findings,
    is_safe_save_draft_button_label,
    is_safe_submit_report_button_label,
    parse_hackerone_program_policy,
    validate_hackerone_handle,
    validate_hackerone_url,
    validate_source_repo_url,
)
from engine.mission_control_server import MissionControlOrchestrator, MissionControlServer
from rfc_hunt_swarm import parse_swarm_arguments


def test_hackerone_cli_flags_and_alias_parsed() -> None:
    args_full = parse_swarm_arguments(
        [
            "--hackerone",
            "--hackerone-program",
            "anthropic-vdp",
            "--hackerone-query",
            "anthropic",
            "--hackerone-browser",
            "--hackerone-api",
            "--hackerone-bounties-only",
            "--hackerone-min-severity",
            "high",
            "--hackerone-max-reports",
            "3",
        ]
    )
    assert args_full.enable_hackerone is True
    assert args_full.hackerone_program == "anthropic-vdp"
    assert args_full.hackerone_query == "anthropic"
    assert args_full.hackerone_browser is True
    assert args_full.hackerone_api is True
    assert args_full.hackerone_bounties_only is True
    assert args_full.hackerone_min_severity == "high"
    assert args_full.hackerone_max_reports == 3

    args_alias = parse_swarm_arguments(["--hackone", "--hackone-program", "github", "--hackone-browser"])
    assert args_alias.enable_hackerone is True
    assert args_alias.hackerone_program == "github"
    assert args_alias.hackerone_browser is True


def test_hackerone_handle_and_url_strict_pinning() -> None:
    assert validate_hackerone_handle("Anthropic-VDP") == "anthropic-vdp"
    with pytest.raises(ValueError):
        validate_hackerone_handle("../evil/path")
    with pytest.raises(ValueError):
        validate_hackerone_handle("bad handle with spaces")

    assert validate_hackerone_url("https://hackerone.com/anthropic-vdp/reports/new").startswith("https://hackerone.com/")
    assert validate_hackerone_url("https://api.hackerone.com/v1/hackers/programs").startswith("https://api.hackerone.com/")
    with pytest.raises(PermissionError):
        validate_hackerone_url("http://hackerone.com/anthropic-vdp")
    with pytest.raises(PermissionError):
        validate_hackerone_url("https://evil.example.com/hackerone.com")


def test_anti_slop_gate_rejects_speculative_lane3_and_duplicates_and_redacts_secrets(tmp_path: Path) -> None:
    sample_findings = [
        {
            "rule_id": "ARTEX-CHAIN-001",
            "title": "LEAD [POE=1]: Speculative multi-hop chain",
            "severity": "CRITICAL",
            "evidence_lane": "SPECULATIVE_HYPOTHESIS",
            "scanner": "Module-17-ARTEX",
            "file_path": "network-target",
            "line_number": 1,
            "poe_level": 1,
            "description": "Speculative correlation",
        },
        {
            "rule_id": "INV-REFINE-TLS-SNIFF-OPAQUE-BYPASS",
            "title": "TLS ClientHello sniffer rejects outer record version 0x0304",
            "severity": "HIGH",
            "evidence_lane": "VERIFIED_EXPLOIT",
            "epistemic_status": "PROVEN_RUNTIME",
            "independent_oracles": ["linux_poc_runner", "claim_precondition_ast"],
            "scanner": "VerificationInversionHunter",
            "cwe": "CWE-436",
            "file_path": "src/sandbox/tls-terminate-proxy.ts",
            "line_number": 100,
            "poe_level": 3,
            "poc_verified_runtime": True,
            "verification_backend": "linux_poc_runner",
            "poc_transcript": "exit_code=0 stdout='TLS_0304_TUNNEL_BYPASS_VERIFIED'",
            "taint_path": "req.body['clientHello'] -> looksLikeClientHello(buf) -> opaque TCP tunnel bypass",
            "attacker_entry_point": "untrusted remote ClientHello bytes req.body['clientHello']",
            "trust_boundary": "untrusted TLS ClientHello -> tls-terminate-proxy allowlist",
            "sink_expression": "looksLikeClientHello(buf) -> createOpaqueTunnel(socket)",
            "evidence": "buf[2]! <= 0x03 with leaked token Bearer secret_token_1234567890",
            "counterexample_trace": [
                "1. Send ClientHello with 16 03 04",
                "2. looksLikeClientHello returns false",
                "3. Proxy falls back to opaque TCP tunnel",
            ],
            "violated_invariant_formula": "forall buf: (buf[0]==0x16 && buf[1]==0x03) => isTLS(buf)",
            "remediation": "Accept any 0x03XX outer legacy_record_version.",
        },
        {
            "rule_id": "LOW-INFO-001",
            "title": "Minor low issue",
            "severity": "LOW",
            "evidence_lane": "DETERMINISTIC_STATIC",
            "scanner": "RAPTOR",
            "file_path": "src/foo.ts",
            "line_number": 5,
            "poe_level": 1,
            "evidence": "low signal",
        },
    ]

    porter = HackerOnePorter(output_dir=str(tmp_path / "h1"))
    res = porter.port_findings(
        sample_findings,
        program_handle="anthropic-vdp",
        min_severity="medium",
        max_reports=5,
    )
    assert res["anti_slop_gate_enforced"] is True
    assert res["final_submit_requires_hitl"] is True
    assert res["eligible_drafts_count"] == 1
    assert res["rejected_findings_count"] == 2
    rejected_reasons = {r["reason"] for r in res["rejected"]}
    assert "rejected_speculative_hypothesis_lane3" in rejected_reasons

    draft = res["drafts"][0]
    assert draft["program_handle"] == "anthropic-vdp"
    assert draft["submit_url"] == "https://hackerone.com/anthropic-vdp/reports/new"
    assert draft["weakness_cwe"] == "CWE-436"
    assert draft["severity_rating"] == "high"
    # Secret token must be redacted
    assert "secret_token_1234567890" not in draft["vulnerability_information"]
    assert "Bearer <REDACTED>" in draft["vulnerability_information"]
    assert Path(draft["markdown_path"]).is_file()
    assert Path(res["bundle_path"]).is_file()

    # Duplicate ledger protection: once submitted, re-running rejects duplicate
    d_obj = build_hackerone_report_draft(
        sample_findings[1],
        HackerOneCampaign(
            handle="anthropic-vdp",
            name="Anthropic VDP",
            url="https://hackerone.com/anthropic-vdp",
            submit_url="https://hackerone.com/anthropic-vdp/reports/new",
        ),
    )
    porter._save_ledger_record(d_obj, delivery_mode="manual_browser_hitl")
    res_dup = porter.port_findings(sample_findings, program_handle="anthropic-vdp", min_severity="medium")
    assert res_dup["eligible_drafts_count"] == 0
    assert any(r["reason"] == "duplicate_in_submission_ledger" for r in res_dup["rejected"])


def test_api_submission_fails_closed_without_hitl_approval_and_browser_fallback_is_safe(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    client = HackerOneApiClient(username="researcher", api_token="tok_example_123")
    camp = HackerOneCampaign(
        handle="anthropic-vdp",
        name="Anthropic VDP",
        url="https://hackerone.com/anthropic-vdp",
        submit_url="https://hackerone.com/anthropic-vdp/reports/new",
    )
    draft = build_hackerone_report_draft(
        {
            "rule_id": "INV-REFINE-TLS-SNIFF-OPAQUE-BYPASS",
            "title": "TLS sniffer bypass",
            "severity": "HIGH",
            "evidence_lane": "VERIFIED_EXPLOIT",
            "epistemic_status": "PROVEN_RUNTIME",
            "independent_oracles": ["linux_poc_runner", "claim_precondition_ast"],
            "poe_level": 3,
            "poc_verified_runtime": True,
            "verification_backend": "linux_poc_runner",
            "poc_transcript": "exit_code=0 stdout='TLS_BYPASS_VERIFIED'",
            "taint_path": "req.body['clientHello'] -> looksLikeClientHello(buf) -> opaque tunnel",
            "attacker_entry_point": "untrusted remote ClientHello bytes req.body['clientHello']",
            "trust_boundary": "untrusted TLS ClientHello -> tls-terminate-proxy",
            "sink_expression": "looksLikeClientHello(buf)",
            "cwe": "CWE-436",
            "file_path": "src/sandbox/tls-terminate-proxy.ts",
            "line_number": 100,
            "evidence": "buf[2]! <= 0x03",
        },
        camp,
    )
    with pytest.raises(PermissionError):
        client.submit_report_api(draft, hitl_approved=False)

    # Browser porter gracefully falls back when playwright is unavailable and NEVER auto-submits
    monkeypatch.setattr(HackerOneComputerUsePorter, "_is_playwright_available", staticmethod(lambda: False))
    porter = HackerOnePorter(output_dir=str(tmp_path / "h1_browser"))
    res = porter.port_findings(
        [
            {
                "rule_id": "INV-REFINE-TLS-SNIFF-OPAQUE-BYPASS",
                "title": "TLS sniffer bypass",
                "severity": "HIGH",
                "evidence_lane": "VERIFIED_EXPLOIT",
                "epistemic_status": "PROVEN_RUNTIME",
                "independent_oracles": ["linux_poc_runner", "claim_precondition_ast"],
                "poe_level": 3,
                "poc_verified_runtime": True,
                "verification_backend": "linux_poc_runner",
                "poc_transcript": "exit_code=0 stdout='TLS_BYPASS_VERIFIED'",
                "taint_path": "req.body['clientHello'] -> looksLikeClientHello(buf) -> opaque tunnel",
                "attacker_entry_point": "untrusted remote ClientHello bytes req.body['clientHello']",
                "trust_boundary": "untrusted TLS ClientHello -> tls-terminate-proxy",
                "sink_expression": "looksLikeClientHello(buf)",
                "cwe": "CWE-436",
                "file_path": "src/sandbox/tls-terminate-proxy.ts",
                "line_number": 100,
                "evidence": "buf[2]! <= 0x03",
            }
        ],
        program_handle="anthropic-vdp",
        use_browser=True,
    )
    assert res["browser_session"]["status"] == "playwright_not_installed_fallback_bundle_ready"
    assert res["browser_session"]["final_submit_blocked_for_hitl"] is True


def test_mission_control_hackerone_preview_endpoint(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RFCHUNT_OFFLINE", "1")

    def _runner(**kwargs):
        return {
            "verified_exploits": [
                {
                    "rule_id": "INV-ALG-MISSING-SHELL-STARTUP-DENY",
                    "severity": "HIGH",
                    "evidence_lane": "VERIFIED_EXPLOIT",
                    "epistemic_status": "PROVEN_RUNTIME",
                    "scanner": "VerificationInversionHunter",
                    "cwe": "CWE-732",
                    "file_path": "src/sandbox/sandbox-utils.ts",
                    "line_number": 21,
                    "title": "Missing .zshenv in DANGEROUS_FILES",
                    "evidence": "DANGEROUS_FILES = ['.zshrc', '.bashrc']",
                    "poe_level": 3,
                    "poc_verified_runtime": True,
                    "verification_backend": "linux_poc_runner",
                    "poc_transcript": "exit_code=0 stdout='ZSHENV_SANDBOX_ESCAPE_VERIFIED'",
                    "taint_path": "req.body['files'][0].path -> writeSandboxFile() -> .zshenv startup execution",
                    "attacker_entry_point": "HTTP body req.body['files']",
                    "trust_boundary": "untrusted workspace write -> sandbox startup file allowlist",
                    "sink_expression": "writeSandboxFile(req.body['files'][0])",
                }
            ],
            "deterministic_static_findings": [],
            "speculative_hypotheses": [
                {
                    "rule_id": "ARTEX-CHAIN-001",
                    "severity": "LOW",
                    "evidence_lane": "SPECULATIVE_HYPOTHESIS",
                    "scanner": "Module-17-ARTEX",
                    "file_path": "network-target",
                    "line_number": 1,
                    "title": "Speculative lead",
                    "poe_level": 1,
                }
            ],
            "severity_counts": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 1, "LOW": 0, "INFO": 0},
            "speculative_severity_counts": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 1, "INFO": 0},
            "merkle_audit": {"status": "no_live_differential_wire_findings", "total_leaves": 0},
            "defensive_intelligence": {"status": "skipped_no_verified_wire_exploits", "rules_published": 0},
            "report_files": {},
        }

    orch = MissionControlOrchestrator(reports_root=str(tmp_path / "mc"), db_path=str(tmp_path / "mc.db"), scan_runner=_runner)
    srv = MissionControlServer(host="127.0.0.1", port=0, orchestrator=orch)
    host, port = srv.start_background()
    base = f"http://{host}:{port}"
    tok_hdr = {"X-RFCHunt-Token": srv.session_token, "Content-Type": "application/json"}
    try:
        req = urllib.request.Request(
            f"{base}/api/tasks",
            data=json.dumps({"target": str(tmp_path), "mode": "repo_all"}).encode("utf-8"),
            headers=tok_hdr,
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            tid = json.loads(resp.read().decode("utf-8"))["task"]["task_id"]
        for _ in range(40):
            with urllib.request.urlopen(f"{base}/api/tasks/{tid}", timeout=5.0) as r2:
                if json.loads(r2.read().decode("utf-8"))["task"]["status"] == "completed":
                    break
            time.sleep(0.05)

        h1_req = urllib.request.Request(
            f"{base}/api/hackerone/preview",
            data=json.dumps({"program_handle": "anthropic-vdp"}).encode("utf-8"),
            headers=tok_hdr,
            method="POST",
        )
        with urllib.request.urlopen(h1_req, timeout=5.0) as h1_resp:
            assert h1_resp.status == 200
            body = json.loads(h1_resp.read().decode("utf-8"))
            assert body["min_severity_enforced"] == "high"
            assert body["eligible_drafts_count"] == 1
            assert body["rejected_findings_count"] == 1
            assert body["drafts"][0]["source_rule_id"] == "INV-ALG-MISSING-SHELL-STARTUP-DENY"

        # Verify Mission Control /api/phi/scan zero-leakage endpoint
        phi_req = urllib.request.Request(
            f"{base}/api/phi/scan",
            data=json.dumps({"text": "Patient John Doe SSN 123-45-6789 NPI 1234567893"}).encode("utf-8"),
            headers=tok_hdr,
            method="POST",
        )
        with urllib.request.urlopen(phi_req, timeout=5.0) as phi_resp:
            assert phi_resp.status == 200
            phi_body = json.loads(phi_resp.read().decode("utf-8"))
            assert phi_body["total_findings"] >= 2
            assert "123-45-6789" not in phi_body["scrubbed_preview"]
            assert phi_body["quarantine_proof"]["zero_leakage_verified"] is True
    finally:
        srv.stop()


def test_hackerone_roe_three_tier_policy_parser_and_safe_harbor() -> None:
    # Tier 1: Explicitly Prohibited (e.g. Agoda) -> blocks live scanning to preserve Safe Harbor
    agoda_rules = parse_hackerone_program_policy(
        "agoda",
        "Agoda explicitly prohibits performing automated security testing or scanning against production.",
        structured_scopes=[
            {"attributes": {"asset_identifier": "www.agoda.com", "asset_type": "URL", "eligible_for_submission": True}},
            {"attributes": {"asset_identifier": "oauth.thirdparty.com", "asset_type": "URL", "eligible_for_submission": False}},
        ],
        researcher_username="alice_h1",
    )
    assert agoda_rules.automation_tier == "explicitly_prohibited"
    assert agoda_rules.automated_scanning_prohibited is True
    assert agoda_rules.max_rps == 0.0
    assert agoda_rules.safe_harbor_status == "blocked_to_preserve_safe_harbor"
    assert agoda_rules.no_out_of_scope_redirects is True
    assert "oauth.thirdparty.com" in agoda_rules.out_of_scope_assets

    # Tier 2: Permitted with Rate Limits & Attribution Header + AI Disclosure
    policy_tier2 = (
        "Automated testing is allowed up to 5 requests per second. "
        "You must include header X-HackerOne: <username> on all traffic. "
        "Please disclose any use of AI or automated tools in your report. "
        "Open-source repo: https://github.com/example-org/example-proxy"
    )
    tier2_ok = parse_hackerone_program_policy(
        "example-bounty",
        policy_tier2,
        researcher_username="alice_h1",
    )
    assert tier2_ok.automation_tier == "permitted_with_limits_and_attribution"
    assert tier2_ok.automated_scanning_prohibited is False
    assert tier2_ok.max_rps == 5.0
    assert "X-HackerOne: alice_h1" in tier2_ok.required_headers
    assert tier2_ok.missing_attribution_username is False
    assert tier2_ok.ai_disclosure_required is True
    assert "https://github.com/example-org/example-proxy" in tier2_ok.in_scope_repos

    # Tier 2 fail-closed when required attribution username is missing
    tier2_missing = parse_hackerone_program_policy("example-bounty", policy_tier2, researcher_username="")
    assert tier2_missing.missing_attribution_username is True
    assert tier2_missing.safe_harbor_status == "missing_researcher_attribution_username"

    # Untrusted source repo host must fail closed
    with pytest.raises(PermissionError):
        validate_source_repo_url("http://evil.local/org/repo")


def test_hackerone_autonomous_runner_enforces_roe_redacts_phi_and_supports_dry_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("RFCHUNT_OFFLINE", "1")
    repo = tmp_path / "in_scope_repo"
    repo.mkdir()
    (repo / "billing.py").write_text(
        'PATIENT_DATA = {"patient": "Eva Lin", "ssn": "623-45-6789", "npi": "1234567893"}\n',
        encoding="utf-8",
    )

    runner = HackerOneAutonomousRunner(output_dir=str(tmp_path / "h1_auto"))

    # 1. Dry-run verifies RoE parsing & Safe Harbor block with zero filesystem writes
    dry_res = runner.run_campaign_workflow(
        program_handle="agoda",
        local_repo_path=str(repo),
        policy_text_override="Do not use automated scanners. Disclose any use of AI tools.",
        researcher_username="alice_h1",
        enable_phi_scan=True,
        dry_run=True,
    )
    assert dry_res["dry_run"] is True
    assert dry_res["safe_harbor_roe_enforced"] is True
    roe_dry = dry_res["program_results"][0]["roe_compliance"]
    assert roe_dry["automated_scanning_prohibited"] is True
    assert roe_dry["live_scan_policy_decision"] == "BLOCKED_BY_ROE_EXPLICITLY_PROHIBITED_SAFE_HARBOR"
    assert not (tmp_path / "h1_auto" / "hackerone_autonomous_summary.json").exists()

    # 2. Live read-only local audit + --phi + draft export with zero PHI leakage + AI disclosure
    live_res = runner.run_campaign_workflow(
        program_handle="clinic-vdp",
        local_repo_path=str(repo),
        policy_text_override="Cap automated traffic at 2 requests per second with X-HackerOne: <username>. Disclose use of AI tools.",
        researcher_username="alice_h1",
        enable_phi_scan=True,
        dry_run=False,
    )
    assert live_res["status"] == "autonomous_workflow_completed"
    assert live_res["min_severity_enforced"] == "high"
    pr = live_res["program_results"][0]
    assert pr["roe_compliance"]["max_rps"] == 2.0
    assert "X-HackerOne: alice_h1" in pr["roe_compliance"]["required_headers"]
    port_r = pr["port_result"]
    assert port_r["min_severity_enforced"] == "high"
    # R3: hardcoded PATIENT_DATA constant in billing.py has no untrusted taint or runtime PoC -> blocked
    assert port_r["eligible_drafts_count"] == 0
    assert port_r["rejected_findings_count"] >= 1
    assert Path(live_res["summary_path"]).is_file()

    # Verified R3 exploit containing raw SSN/NPI in evidence -> staged with AI disclosure & zero PHI leakage
    redacted_port = runner.porter.port_findings(
        [
            {
                "rule_id": "PHI-API-LEAK-001",
                "title": "Unauthenticated billing endpoint leaks patient SSN and NPI",
                "severity": "HIGH",
                "cwe": "CWE-359",
                "scanner": "PHIComplianceScanner",
                "independent_oracles": ["linux_poc_runner", "phi_dlp_scanner"],
                "evidence_lane": "VERIFIED_EXPLOIT",
                "epistemic_status": "PROVEN_RUNTIME",
                "poe_level": 3,
                "poc_verified_runtime": True,
                "verification_backend": "linux_poc_runner",
                "poc_transcript": "exit_code=0 stdout='HTTP 200 leaked ssn=623-45-6789 npi=1234567893'",
                "taint_path": "req.query['patient_id'] -> export_billing(req) -> HTTP 200 JSON",
                "attacker_entry_point": "HTTP query req.query['patient_id']",
                "trust_boundary": "unauthenticated HTTP request -> billing PHI response",
                "sink_expression": "jsonify(db.lookup_patient(req.query['patient_id']))",
                "file_path": "billing.py",
                "line_number": 1,
                "evidence": "Response body contained ssn=623-45-6789 npi=1234567893",
            }
        ],
        program_handle="clinic-vdp",
        policy_text_override="Cap automated traffic at 2 requests per second with X-HackerOne: <username>. Disclose use of AI tools.",
        researcher_username="alice_h1",
        include_ai_disclosure=True,
        _skip_pre_hunt_rl_sync=True,
    )
    assert redacted_port["eligible_drafts_count"] == 1
    first_draft = redacted_port["drafts"][0]
    assert first_draft["ai_disclosure_included"] is True
    # Zero raw SSN/NPI leakage in HackerOne draft!
    assert "623-45-6789" not in first_draft["vulnerability_information"]
    assert "1234567893" not in first_draft["vulnerability_information"]


def test_cool_off_draft_only_lock_blocks_all_submissions_even_with_hitl(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # CLI flags for cool-off / draft-only + site draft saving
    args = parse_swarm_arguments(
        [
            "--hackerone",
            "--hackerone-program",
            "example-bounty",
            "--hackerone-cool-off",
            "--hackerone-save-site-draft",
        ]
    )
    assert args.hackerone_cool_off is True
    assert args.hackerone_save_site_draft is True
    assert args.hackerone_signal_filter is True

    args_alias = parse_swarm_arguments(["--hackone", "--hackerone-draft-only", "--no-hackerone-signal-filter"])
    assert args_alias.hackerone_cool_off is True
    assert args_alias.hackerone_signal_filter is False

    finding = {
        "rule_id": "INV-AUTHZ-BYPASS-01",
        "title": "Tenant authorization bypass in policy evaluator",
        "severity": "HIGH",
        "evidence_lane": "VERIFIED_EXPLOIT",
        "epistemic_status": "PROVEN_RUNTIME",
        "independent_oracles": ["ast_invariant", "z3_smt", "linux_poc_runner"],
        "scanner": "VerificationInversionHunter",
        "cwe": "CWE-863",
        "file_path": "src/auth/policy.py",
        "line_number": 42,
        "poe_level": 3,
        "poc_verified_runtime": True,
        "verification_backend": "linux_poc_runner",
        "poc_transcript": "exit_code=0 stdout='TENANT_AUTHZ_BYPASS_REPRODUCED'",
        "taint_path": "req.headers['X-Tenant-Role'] -> evaluate_policy(req) -> admin route granted",
        "attacker_entry_point": "HTTP header req.headers['X-Tenant-Role']",
        "trust_boundary": "viewer tenant token -> admin authorization policy",
        "sink_expression": "evaluate_policy(req.headers['X-Tenant-Role'])",
        "evidence": "Z3 counterexample + runtime PoC: role=viewer bypasses admin check",
    }

    camp = HackerOneCampaign(
        handle="example-bounty",
        name="Example Bounty",
        url="https://hackerone.com/example-bounty",
        submit_url="https://hackerone.com/example-bounty/reports/new",
    )
    draft = build_hackerone_report_draft(finding, camp, cool_off_mode=True)
    client = HackerOneApiClient(username="researcher", api_token="tok_example_123")

    # Even with hitl_approved=True, cool-off mode MUST fail closed
    with pytest.raises(PermissionError, match="cool-off"):
        client.submit_report_api(draft, hitl_approved=True, cool_off_mode=True)

    # Dry-run must report blocked_by_cool_off_draft_only_mode
    dry_api = client.submit_report_api(draft, hitl_approved=True, cool_off_mode=True, dry_run=True)
    assert dry_api["status"] == "blocked_by_cool_off_draft_only_mode"
    assert dry_api["submitted"] is False

    # Environment variable lock RFCHUNT_HACKERONE_COOL_OFF=1 also blocks submission unconditionally
    monkeypatch.setenv("RFCHUNT_HACKERONE_COOL_OFF", "1")
    draft_plain = build_hackerone_report_draft(finding, camp, cool_off_mode=False)
    with pytest.raises(PermissionError, match="cool-off"):
        client.submit_report_api(draft_plain, hitl_approved=True)

    porter = HackerOnePorter(output_dir=str(tmp_path / "h1_cooloff"))
    with pytest.raises(PermissionError, match="cool-off"):
        porter.port_findings([finding], program_handle="example-bounty", submit_api=True, hitl_approved=True)

    # Local draft save succeeds cleanly under cool-off and tags Markdown banner
    res = porter.port_findings([finding], program_handle="example-bounty", cool_off_mode=True)
    assert res["cool_off_mode"] is True
    assert res["draft_only_enforced"] is True
    assert res["local_drafts_saved"] == 1
    md_text = Path(res["drafts"][0]["markdown_path"]).read_text(encoding="utf-8")
    assert "DRAFT ONLY — COOL-OFF ACTIVE" in md_text
    assert "PROVEN_RUNTIME" in md_text


def test_four_state_epistemic_gate_rejects_refuted_unresolved_and_llm_only() -> None:
    findings = [
        {
            "rule_id": "REFUTED-01",
            "title": "Sanitized SQL query",
            "severity": "CRITICAL",
            "evidence_lane": "DETERMINISTIC_STATIC",
            "epistemic_status": "REFUTED",
            "scanner": "ClaimPreconditionVerifier",
            "file_path": "src/db/query.py",
            "line_number": 10,
            "evidence": "parameterized query",
        },
        {
            "rule_id": "UNRESOLVED-01",
            "title": "Unverified SSRF candidate",
            "severity": "HIGH",
            "evidence_lane": "DETERMINISTIC_STATIC",
            "epistemic_status": "UNRESOLVED",
            "scanner": "RAPTOR",
            "file_path": "src/net/fetch.py",
            "line_number": 25,
            "evidence": "docker unavailable",
        },
        {
            "rule_id": "LLM-CONSENSUS-01",
            "title": "3-LLM unanimous RCE claim without independent oracle",
            "severity": "CRITICAL",
            "evidence_lane": "VERIFIED_EXPLOIT",
            "epistemic_status": "PROVEN_RUNTIME",  # spoofed label with only correlated LLM voters
            "scanner": "ModelFusion",
            "corroborated_by_models": ["gemma4", "qwen3", "llama3"],
            "file_path": "src/app.py",
            "line_number": 12,
            "poe_level": 3,
            "evidence": "All 3 LLMs agreed",
        },
        {
            "rule_id": "Z3-UNSAT-01",
            "title": "Disproved integer underflow",
            "severity": "HIGH",
            "evidence_lane": "DETERMINISTIC_STATIC",
            "scanner": "VerificationInversionHunter",
            "z3_status": "unsat",
            "file_path": "src/math/bounds.py",
            "line_number": 55,
            "evidence": "unsat",
        },
        {
            "rule_id": "PROVEN-RT-01",
            "title": "Command injection verified in isolated container",
            "severity": "CRITICAL",
            "evidence_lane": "VERIFIED_EXPLOIT",
            "epistemic_status": "PROVEN_RUNTIME",
            "independent_oracles": ["runtime_poe_container", "claim_precondition_ast"],
            "scanner": "PoEContainerVerifier",
            "cwe": "CWE-78",
            "file_path": "src/exec/runner.py",
            "line_number": 88,
            "poe_level": 3,
            "runtime_poe_verified": True,
            "poc_verified_runtime": True,
            "verification_backend": "linux_poc_runner",
            "poc_transcript": "exit_code=0 stdout='RFCHUNT_POE_OK'",
            "taint_path": "req.body['cmd'] -> run_command(cmd) -> subprocess shell=True",
            "attacker_entry_point": "HTTP body req.body['cmd']",
            "trust_boundary": "untrusted API payload -> OS subprocess shell",
            "sink_expression": "subprocess.run(req.body['cmd'], shell=True)",
            "evidence": "Isolated container PoE marker RFCHUNT_POE_OK observed",
        },
    ]

    eligible, rejected = filter_eligible_findings(findings, program_handle="example-bounty", min_severity="medium")
    assert [f["rule_id"] for f in eligible] == ["PROVEN-RT-01"]
    assert eligible[0]["epistemic_status"] == "PROVEN_RUNTIME"

    reasons = {r["rule_id"]: r["reason"] for r in rejected}
    assert reasons["REFUTED-01"] == "rejected_epistemic_refuted"
    assert reasons["UNRESOLVED-01"] == "rejected_epistemic_unresolved"
    assert reasons["LLM-CONSENSUS-01"] == "rejected_epistemic_llm_only_no_independent_oracle"
    assert reasons["Z3-UNSAT-01"] == "rejected_epistemic_refuted"


def test_hackerone_signal_and_safe_harbor_exclusion_filter() -> None:
    policy = parse_hackerone_program_policy(
        "example-bounty",
        "Non-qualifying vulnerabilities: graphql introspection, swagger exposure, and missing CSP.",
    )
    assert "graphql introspection" in policy.excluded_vuln_classes

    findings = [
        {
            "rule_id": "HDR-01",
            "title": "Missing Content-Security-Policy security header",
            "severity": "HIGH",
            "evidence_lane": "DETERMINISTIC_STATIC",
            "scanner": "Semgrep",
            "file_path": "src/http/middleware.py",
            "line_number": 14,
            "evidence": "No CSP header configured",
        },
        {
            "rule_id": "DOS-01",
            "title": "Regular Expression DoS (ReDoS) in email parser",
            "severity": "HIGH",
            "evidence_lane": "VERIFIED_EXPLOIT",
            "epistemic_status": "PROVEN_RUNTIME",
            "independent_oracles": ["runtime_poe_container"],
            "scanner": "PoEContainerVerifier",
            "file_path": "src/util/email.py",
            "line_number": 30,
            "poe_level": 3,
            "runtime_poe_verified": True,
            "evidence": "Backtracking latency spike",
        },
        {
            "rule_id": "TEST-FIX-01",
            "title": "Hardcoded SQL string in unit test fixture",
            "severity": "HIGH",
            "evidence_lane": "DETERMINISTIC_STATIC",
            "scanner": "Semgrep",
            "file_path": "tests/fixtures/mock_db.py",
            "line_number": 9,
            "evidence": "SELECT * FROM users WHERE id=" + "'1'",
        },
        {
            "rule_id": "GQL-01",
            "title": "GraphQL introspection enabled on public endpoint",
            "severity": "HIGH",
            "evidence_lane": "DETERMINISTIC_STATIC",
            "scanner": "Semgrep",
            "file_path": "src/api/schema.py",
            "line_number": 11,
            "evidence": "introspection=True",
        },
        {
            "rule_id": "OR-CHAIN-01",
            "title": "Open redirect chained to OAuth token theft",
            "severity": "HIGH",
            "evidence_lane": "VERIFIED_EXPLOIT",
            "epistemic_status": "PROVEN_RUNTIME",
            "independent_oracles": ["runtime_poe_container"],
            "scanner": "PoEContainerVerifier",
            "file_path": "src/oauth/callback.py",
            "line_number": 77,
            "poe_level": 3,
            "runtime_poe_verified": True,
            "poc_verified_runtime": True,
            "verification_backend": "linux_poc_runner",
            "poc_transcript": "exit_code=0 stdout='OAUTH_TOKEN_EXFILTRATED'",
            "taint_path": "req.query['redirect_uri'] -> oauth_callback(req) -> redirect with access_token",
            "attacker_entry_point": "HTTP query req.query['redirect_uri']",
            "trust_boundary": "untrusted OAuth redirect_uri -> token leak redirect",
            "sink_expression": "redirect(f\"{req.query['redirect_uri']}#access_token={tok}\")",
            "evidence": "OAuth access_token leaked to attacker redirect_uri in 3/3 trials",
        },
    ]

    eligible, rejected = filter_eligible_findings(
        findings,
        program_handle="example-bounty",
        policy_rules=policy,
        min_severity="medium",
    )
    # Only the PROVEN_RUNTIME chained exploit passes; DoS is blocked EVEN at PoE=3!
    assert [f["rule_id"] for f in eligible] == ["OR-CHAIN-01"]
    reasons = {r["rule_id"]: r["reason"] for r in rejected}
    assert reasons["HDR-01"] == "rejected_h1_non_qualifying_missing_security_headers"
    assert reasons["DOS-01"] == "rejected_h1_safe_harbor_excluded_dos_ddos_resource_exhaustion"
    assert reasons["TEST-FIX-01"] == "rejected_h1_non_qualifying_test_or_fixture_path"
    assert reasons["GQL-01"].startswith("rejected_h1_program_policy_excluded_graphql_introspection")


def test_site_draft_button_guard_cool_off_banner_detection_and_dry_run_plan(tmp_path: Path) -> None:
    # Strict button label validation: ONLY explicit Save Draft, NEVER Submit
    assert is_safe_save_draft_button_label("Save draft") is True
    assert is_safe_save_draft_button_label("Save as draft") is True
    assert is_safe_save_draft_button_label("Submit report") is False
    assert is_safe_save_draft_button_label("Save draft and submit") is False
    assert is_safe_save_draft_button_label("Publish") is False
    assert is_safe_save_draft_button_label("") is False

    # Cool-off banner detector
    assert detect_cool_off_notice("You are currently in a cool-off period until Dec 5.") is not None
    assert detect_cool_off_notice("Submission limit reached for this program.") is not None
    assert detect_cool_off_notice("Welcome to HackerOne report form.") is None

    # Dual local + on-site draft dry-run plan guarantees submission_hard_blocked
    porter = HackerOnePorter(output_dir=str(tmp_path / "h1_site_draft"))
    finding = {
        "rule_id": "INV-PATH-TRAVERSAL-01",
        "title": "Path traversal in artifact extractor",
        "severity": "HIGH",
        "evidence_lane": "DETERMINISTIC_STATIC",
        "epistemic_status": "PROVEN_STATIC_INVARIANT",
        "independent_oracles": ["claim_precondition_ast"],
        "scanner": "ClaimPreconditionVerifier",
        "cwe": "CWE-22",
        "file_path": "src/archive/extract.py",
        "line_number": 31,
        "evidence": "os.path.join(base_dir, member.name) without realpath prefix check",
    }
    res = porter.port_findings(
        [finding],
        program_handle="example-bounty",
        cool_off_mode=True,
        save_draft_on_site=True,
        dry_run=True,
    )
    assert res["cool_off_mode"] is True
    assert res["save_draft_on_site"] is True
    assert res["browser_session"]["site_draft_action"] == "fill_and_save_draft_only_never_submit"
    assert res["browser_session"]["submission_hard_blocked"] is True
    assert res["browser_session"]["final_submit_blocked_for_hitl"] is True


def test_site_draft_mocked_playwright_saves_both_locally_and_on_site_never_submits(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Verifies local Markdown+JSON save AND clicking ONLY 'Save draft' (never 'Submit report')."""
    clicked_buttons: list[str] = []
    filled_values: dict[str, str] = {}

    class _FakeLocator:
        def __init__(self, selector: str, page_mode: str = "normal") -> None:
            self.selector = selector
            self.page_mode = page_mode

        @property
        def first(self) -> "_FakeLocator":
            return self

        def count(self) -> int:
            if self.page_mode == "cool_off_blocked":
                return 1 if self.selector == "body" else 0
            if self.selector in (
                "body",
                'input[name*="title"]',
                'textarea[name*="vulnerability_information"]',
                'textarea[name*="impact"]',
                'button:has-text("Save draft")',
            ):
                return 1
            return 0

        def inner_text(self) -> str:
            if self.selector == "body":
                if self.page_mode == "cool_off_blocked":
                    return "You are currently in a cool-off period and cannot submit new reports right now."
                return "Submit a vulnerability report — You may Save draft while in cool-off period."
            if "Save draft" in self.selector:
                return "Save draft"
            return ""

        def get_attribute(self, name: str) -> str:
            return ""

        def fill(self, value: str) -> None:
            filled_values[self.selector] = value

        def click(self) -> None:
            clicked_buttons.append(self.inner_text())

    class _FakePage:
        def __init__(self, mode: str) -> None:
            self.mode = mode
            self.urls: list[str] = []

        def goto(self, url: str, **kwargs) -> None:
            self.urls.append(url)

        def wait_for_timeout(self, ms: int) -> None:
            pass

        def locator(self, selector: str) -> _FakeLocator:
            return _FakeLocator(selector, page_mode=self.mode)

    class _FakeContext:
        def __init__(self, mode: str) -> None:
            self.page = _FakePage(mode)

        def new_page(self) -> _FakePage:
            return self.page

        def close(self) -> None:
            pass

    class _FakeBrowser:
        def __init__(self, mode: str) -> None:
            self.mode = mode

        def new_context(self) -> _FakeContext:
            return _FakeContext(self.mode)

        def close(self) -> None:
            pass

    class _FakePlaywrightCM:
        def __init__(self, mode: str) -> None:
            self.mode = mode

        def __enter__(self):
            class _P:
                def __init__(inner_self) -> None:
                    class _Chromium:
                        def launch(c_self, headless: bool = False):
                            assert headless is False  # Always visible HITL window
                            return _FakeBrowser(self.mode)

                    inner_self.chromium = _Chromium()

            return _P()

        def __exit__(self, exc_type, exc, tb):
            return False

    import sys
    import types

    def _install_fake_playwright(mode: str) -> None:
        fake_sync_api = types.ModuleType("playwright.sync_api")
        fake_sync_api.sync_playwright = lambda: _FakePlaywrightCM(mode)  # type: ignore[attr-defined]
        fake_pkg = types.ModuleType("playwright")
        fake_pkg.sync_api = fake_sync_api  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, "playwright", fake_pkg)
        monkeypatch.setitem(sys.modules, "playwright.sync_api", fake_sync_api)
        monkeypatch.setattr(HackerOneComputerUsePorter, "_is_playwright_available", staticmethod(lambda: True))

    finding = {
        "rule_id": "INV-SSRF-01",
        "title": "SSRF metadata bypass in webhook fetcher",
        "severity": "HIGH",
        "evidence_lane": "VERIFIED_EXPLOIT",
        "epistemic_status": "PROVEN_RUNTIME",
        "independent_oracles": ["claim_precondition_ast", "linux_poc_runner"],
        "scanner": "ClaimPreconditionVerifier",
        "cwe": "CWE-918",
        "file_path": "src/webhooks/fetch.py",
        "line_number": 44,
        "poe_level": 3,
        "poc_verified_runtime": True,
        "verification_backend": "linux_poc_runner",
        "poc_transcript": "exit_code=0 stdout='169.254.169.254 metadata fetched'",
        "taint_path": "req.body['webhook_url'] -> fetch_webhook(url) -> requests.get(url)",
        "attacker_entry_point": "HTTP body req.body['webhook_url']",
        "trust_boundary": "untrusted webhook URL -> internal metadata fetch",
        "sink_expression": "requests.get(req.body['webhook_url'])",
        "evidence": "requests.get(user_url) with no RFC1918/metadata block",
    }

    # Case 1: Normal /reports/new form with Save draft button -> saves locally AND clicks Save draft (never Submit)
    _install_fake_playwright("normal")
    porter = HackerOnePorter(output_dir=str(tmp_path / "h1_both"))
    res = porter.port_findings(
        [finding],
        program_handle="example-bounty",
        cool_off_mode=True,
        save_draft_on_site=True,
        wait_for_human_fn=lambda prompt: "",
    )
    assert res["local_drafts_saved"] == 1
    assert res["site_drafts_saved"] == 1
    assert Path(res["drafts"][0]["markdown_path"]).is_file()
    assert Path(res["bundle_path"]).is_file()
    assert clicked_buttons == ["Save draft"]
    assert res["browser_session"]["status"] == "hitl_browser_site_drafts_saved"
    assert res["browser_session"]["filled_drafts"][0]["auto_submitted"] is False
    assert res["browser_session"]["filled_drafts"][0]["site_draft_saved"] is True
    assert res["browser_session"]["submission_hard_blocked"] is True

    # Case 2: Site blocks /reports/new completely during cool-off -> preserves local draft cleanly, zero clicks
    clicked_buttons.clear()
    _install_fake_playwright("cool_off_blocked")
    porter2 = HackerOnePorter(output_dir=str(tmp_path / "h1_blocked"))
    res2 = porter2.port_findings(
        [finding],
        program_handle="example-bounty",
        cool_off_mode=True,
        save_draft_on_site=True,
        wait_for_human_fn=lambda prompt: "",
    )
    assert res2["local_drafts_saved"] == 1
    assert res2["site_drafts_saved"] == 0
    assert Path(res2["drafts"][0]["markdown_path"]).is_file()
    assert clicked_buttons == []
    assert res2["browser_session"]["status"] == "hitl_browser_blocked_by_cool_off_local_preserved"
    assert res2["browser_session"]["filled_drafts"][0]["site_draft_status"] == (
        "blocked_by_site_cool_off_banner_local_draft_preserved"
    )


def test_hackerone_high_critical_floor_blocks_medium_low_info(tmp_path: Path) -> None:
    """
    Strictly verifies the HackerOne HIGH/CRITICAL severity floor:
    INFO, LOW, and MEDIUM findings MUST be blocked from HackerOne filtering, porting,
    and API submission (even when callers request `min_severity='low'` or `'medium'`).
    """
    findings = [
        {
            "rule_id": "SEV-INFO-01",
            "title": "Informational config note",
            "severity": "INFO",
            "evidence_lane": "DETERMINISTIC_STATIC",
            "epistemic_status": "PROVEN_STATIC_INVARIANT",
            "independent_oracles": ["claim_precondition_ast"],
            "cwe": "CWE-200",
            "file_path": "src/config.py",
            "line_number": 10,
            "evidence": "debug flag logged",
        },
        {
            "rule_id": "SEV-LOW-01",
            "title": "Low severity timing variance",
            "severity": "LOW",
            "evidence_lane": "DETERMINISTIC_STATIC",
            "epistemic_status": "PROVEN_STATIC_INVARIANT",
            "independent_oracles": ["claim_precondition_ast"],
            "cwe": "CWE-208",
            "file_path": "src/auth/compare.py",
            "line_number": 22,
            "evidence": "non-constant string equality",
        },
        {
            "rule_id": "SEV-MED-01",
            "title": "Medium severity SSRF candidate",
            "severity": "MEDIUM",
            "evidence_lane": "VERIFIED_EXPLOIT",
            "epistemic_status": "PROVEN_RUNTIME",
            "independent_oracles": ["runtime_poe_container"],
            "cwe": "CWE-918",
            "file_path": "src/net/fetch.py",
            "line_number": 30,
            "poe_level": 3,
            "runtime_poe_verified": True,
            "poc_verified_runtime": True,
            "verification_backend": "linux_poc_runner",
            "poc_transcript": "exit_code=0 stdout='HTTP_200_SSRF_VERIFIED'",
            "taint_path": "req.query['url'] -> fetch(url) -> requests.get(url)",
            "attacker_entry_point": "HTTP query req.query['url']",
            "trust_boundary": "untrusted URL -> outbound HTTP request",
            "sink_expression": "requests.get(req.query['url'])",
            "evidence": "HTTP 200 SSRF verified",
        },
        {
            "rule_id": "SEV-HIGH-01",
            "title": "High severity cross-tenant auth bypass",
            "severity": "HIGH",
            "evidence_lane": "VERIFIED_EXPLOIT",
            "epistemic_status": "PROVEN_RUNTIME",
            "independent_oracles": ["runtime_poe_container"],
            "cwe": "CWE-287",
            "file_path": "src/auth/jwt.py",
            "line_number": 45,
            "poe_level": 3,
            "runtime_poe_verified": True,
            "poc_verified_runtime": True,
            "verification_backend": "linux_poc_runner",
            "poc_transcript": "exit_code=0 stdout='CROSS_TENANT_ADMIN_VERIFIED'",
            "taint_path": "req.headers['Authorization'] -> verify_jwt(tok) -> admin session",
            "attacker_entry_point": "HTTP header req.headers['Authorization']",
            "trust_boundary": "untrusted JWT -> tenant admin boundary",
            "sink_expression": "verify_jwt(req.headers['Authorization'])",
            "evidence": "Cross-tenant admin access verified",
        },
        {
            "rule_id": "SEV-CRIT-01",
            "title": "Critical remote code execution",
            "severity": "CRITICAL",
            "evidence_lane": "VERIFIED_EXPLOIT",
            "epistemic_status": "PROVEN_RUNTIME",
            "independent_oracles": ["runtime_poe_container"],
            "cwe": "CWE-78",
            "file_path": "src/exec/run.py",
            "line_number": 80,
            "poe_level": 3,
            "runtime_poe_verified": True,
            "poc_verified_runtime": True,
            "verification_backend": "linux_poc_runner",
            "poc_transcript": "exit_code=0 stdout='RCE_MARKER_OBSERVED'",
            "taint_path": "req.body['cmd'] -> run_cmd(cmd) -> subprocess shell=True",
            "attacker_entry_point": "HTTP body req.body['cmd']",
            "trust_boundary": "untrusted payload -> OS shell execution",
            "sink_expression": "subprocess.run(req.body['cmd'], shell=True)",
            "evidence": "RCE marker observed in container",
        },
    ]

    # Even if caller explicitly passes min_severity="low", floor clamps to "high"
    eligible, rejected = filter_eligible_findings(findings, program_handle="example-bounty", min_severity="low")
    assert {f["rule_id"] for f in eligible} == {"SEV-HIGH-01", "SEV-CRIT-01"}
    rej_map = {r["rule_id"]: r["reason"] for r in rejected}
    assert rej_map["SEV-INFO-01"] == "below_min_severity(info<high)"
    assert rej_map["SEV-LOW-01"] == "below_min_severity(low<high)"
    assert rej_map["SEV-MED-01"] == "below_min_severity(medium<high)"

    # HackerOnePorter.port_findings enforces min_severity_enforced == "high"
    porter = HackerOnePorter(output_dir=str(tmp_path / "h1_floor"))
    port_res = porter.port_findings(findings, program_handle="example-bounty", min_severity="medium", dry_run=True)
    assert port_res["min_severity_enforced"] == "high"
    assert port_res["eligible_drafts_count"] == 2
    assert {d["source_rule_id"] for d in port_res["drafts"]} == {"SEV-HIGH-01", "SEV-CRIT-01"}

    # HackerOneApiClient.submit_report_api rejects < HIGH drafts in both dry_run and live mode
    camp = HackerOneCampaign(
        handle="example-bounty",
        name="Example Bounty",
        url="https://hackerone.com/example-bounty",
        submit_url="https://hackerone.com/example-bounty/reports/new",
    )
    med_draft = build_hackerone_report_draft(findings[2], camp)
    client = HackerOneApiClient(username="researcher", api_token="tok_example_123")
    dry_blk = client.submit_report_api(med_draft, hitl_approved=True, dry_run=True)
    assert dry_blk["submitted"] is False
    assert dry_blk["status"] == "blocked_below_hackerone_high_critical_floor"
    with pytest.raises(PermissionError, match="HIGH or CRITICAL"):
        client.submit_report_api(med_draft, hitl_approved=True, dry_run=False)


def test_zero_violation_submission_gate_button_guards_and_cli_flag() -> None:
    # CLI opt-in flag & alias parsed cleanly
    args_clean = parse_swarm_arguments(["--hackerone", "--hackerone-submit-on-clean"])
    assert args_clean.hackerone_submit_on_clean is True
    args_alias = parse_swarm_arguments(["--hackerone", "--hackerone-submit-if-clean"])
    assert args_alias.hackerone_submit_on_clean is True

    # Strict Submit button label validator
    assert is_safe_submit_report_button_label("Submit report") is True
    assert is_safe_submit_report_button_label("Submit") is True
    assert is_safe_submit_report_button_label("Send report") is True
    assert is_safe_submit_report_button_label("Save draft") is False
    assert is_safe_submit_report_button_label("Delete draft") is False
    assert is_safe_submit_report_button_label("Cancel") is False
    assert is_safe_submit_report_button_label("") is False

    # Anti-bot / CAPTCHA detector
    assert detect_antibot_challenge("Please verify you are human via Cloudflare Turnstile.") is not None
    assert detect_antibot_challenge("Standard HackerOne report submission form.") is None

    camp = HackerOneCampaign(
        handle="example-bounty",
        name="Example Bounty",
        url="https://hackerone.com/example-bounty",
        submit_url="https://hackerone.com/example-bounty/reports/new",
        in_scope_assets=["https://github.com/example/core"],
    )
    clean_finding = {
        "rule_id": "INV-AUTHZ-BYPASS-01",
        "title": "Cross-tenant authorization bypass in session handler",
        "severity": "HIGH",
        "evidence_lane": "VERIFIED_EXPLOIT",
        "epistemic_status": "PROVEN_RUNTIME",
        "independent_oracles": ["runtime_poe_container"],
        "cwe": "CWE-287",
        "file_path": "src/auth/session.ts",
        "line_number": 52,
        "poe_level": 3,
        "runtime_poe_verified": True,
        "evidence": "Observed cross-tenant token acceptance in isolated local runtime test.",
    }
    clean_draft = build_hackerone_report_draft(clean_finding, camp, cool_off_mode=False)
    clean_draft.poc_verified_runtime = True
    clean_draft.stride_boundary_verdict = "CASH_GRADE_BOUNDARY_VIOLATION"
    clean_draft.recommended_route = "hackerone_submit"

    gate_ok = evaluate_hackerone_submission_violations(clean_draft, cool_off_mode=False)
    assert gate_ok.can_submit is True
    assert gate_ok.violation_count == 0
    assert gate_ok.violations == []

    # Static Level 1 only (no runtime PoC) MUST produce violation
    static_draft = build_hackerone_report_draft(
        {
            **clean_finding,
            "evidence_lane": "DETERMINISTIC_STATIC",
            "epistemic_status": "PROVEN_STATIC_INVARIANT",
            "poe_level": 1,
            "runtime_poe_verified": False,
        },
        camp,
        cool_off_mode=False,
    )
    gate_static = evaluate_hackerone_submission_violations(static_draft, cool_off_mode=False)
    assert gate_static.can_submit is False
    assert any(v["code"] == "missing_live_runtime_poc" for v in gate_static.violations)

    # Cool-off, anti-bot challenge, RoE AI disclosure missing, duplicate, and OEM Level 4 missing all block
    rules_ai = HackerOnePolicyRules(
        program_handle="example-bounty",
        automation_tier="in_scope_only_no_redirect_escape",
        automated_scanning_prohibited=False,
        ai_disclosure_required=True,
    )
    gate_multi = evaluate_hackerone_submission_violations(
        clean_draft,
        cool_off_mode=True,
        antibot_notice="Turnstile challenge",
        policy_rules=rules_ai,
        submitted_fingerprints=[clean_draft.fingerprint],
    )
    codes = {v["code"] for v in gate_multi.violations}
    assert {"cool_off_active", "antibot_challenge_detected", "roe_ai_disclosure_missing", "already_submitted_fingerprint"} <= codes

    # OEM mobile driver program without physical Level 4 hardware logs is blocked
    oem_camp = HackerOneCampaign(
        handle="oppo_bbp",
        name="OPPO BBP",
        url="https://hackerone.com/oppo_bbp",
        submit_url="https://hackerone.com/oppo_bbp/reports/new",
    )
    oem_draft = build_hackerone_report_draft(
        {**clean_finding, "file_path": "drivers/gpu/msm/kgsl.c"},
        oem_camp,
        cool_off_mode=False,
    )
    oem_draft.poc_verified_runtime = True
    gate_oem = evaluate_hackerone_submission_violations(oem_draft, cool_off_mode=False)
    assert gate_oem.can_submit is False
    assert any(v["code"] == "oem_hardware_level4_missing" for v in gate_oem.violations)

    # Ruby bundled gem RL violation rule blocks
    ruby_camp = HackerOneCampaign(
        handle="ruby",
        name="Ruby",
        url="https://hackerone.com/ruby",
        submit_url="https://hackerone.com/ruby/reports/new",
    )
    ruby_draft = build_hackerone_report_draft(
        {**clean_finding, "title": "Parser issue in net-imap bundled gem"},
        ruby_camp,
        cool_off_mode=False,
    )
    ruby_draft.poc_verified_runtime = True
    gate_ruby = evaluate_hackerone_submission_violations(ruby_draft, cool_off_mode=False)
    assert gate_ruby.can_submit is False
    assert any(v["code"] == "gmail_h1_rl_violation_rule" for v in gate_ruby.violations)


def test_browser_submit_button_clicks_only_on_zero_violations_and_blocks_otherwise(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Verifies browser Submit button is clicked ONLY when 0 violations exist and button is present."""
    clicked_buttons: list[str] = []

    class _FakeLocator:
        def __init__(self, selector: str, mode: str) -> None:
            self.selector = selector
            self.mode = mode

        @property
        def first(self) -> "_FakeLocator":
            return self

        def count(self) -> int:
            if self.selector in (
                "body",
                'input[name*="title"]',
                'textarea[name*="vulnerability_information"]',
                'textarea[name*="impact"]',
                'button:has-text("Submit report")',
                'button:has-text("Save draft")',
            ):
                return 1
            return 0

        def inner_text(self) -> str:
            if self.selector == "body":
                if self.mode == "captcha":
                    return "Please verify you are human to continue."
                return "Submit a vulnerability report"
            if "Submit report" in self.selector:
                return "Submit report"
            if "Save draft" in self.selector:
                return "Save draft"
            return ""

        def get_attribute(self, name: str) -> str:
            return ""

        def is_disabled(self) -> bool:
            return self.mode == "disabled_submit" and "Submit report" in self.selector

        def fill(self, value: str) -> None:
            pass

        def click(self) -> None:
            clicked_buttons.append(self.inner_text())

    class _FakePage:
        def __init__(self, mode: str) -> None:
            self.mode = mode
            self.url = "https://hackerone.com/example-bounty/reports/9988776"

        def goto(self, url: str, **kwargs) -> None:
            self.url = url

        def wait_for_timeout(self, ms: int) -> None:
            if clicked_buttons and clicked_buttons[-1] == "Submit report":
                self.url = "https://hackerone.com/reports/9988776"

        def locator(self, selector: str) -> _FakeLocator:
            return _FakeLocator(selector, self.mode)

    class _FakeContext:
        def __init__(self, mode: str) -> None:
            self.page = _FakePage(mode)

        def new_page(self) -> _FakePage:
            return self.page

        def close(self) -> None:
            pass

    class _FakeBrowser:
        def __init__(self, mode: str) -> None:
            self.mode = mode

        def new_context(self) -> _FakeContext:
            return _FakeContext(self.mode)

        def close(self) -> None:
            pass

    class _FakePlaywrightCM:
        def __init__(self, mode: str) -> None:
            self.mode = mode

        def __enter__(self):
            class _P:
                def __init__(inner_self) -> None:
                    class _Chromium:
                        def launch(c_self, headless: bool = False):
                            assert headless is False
                            return _FakeBrowser(self.mode)

                    inner_self.chromium = _Chromium()

            return _P()

        def __exit__(self, exc_type, exc, tb):
            return False

    import sys
    import types

    def _install_fake_pw(mode: str) -> None:
        fake_sync_api = types.ModuleType("playwright.sync_api")
        fake_sync_api.sync_playwright = lambda: _FakePlaywrightCM(mode)  # type: ignore[attr-defined]
        fake_pkg = types.ModuleType("playwright")
        fake_pkg.sync_api = fake_sync_api  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, "playwright", fake_pkg)
        monkeypatch.setitem(sys.modules, "playwright.sync_api", fake_sync_api)
        monkeypatch.setattr(HackerOneComputerUsePorter, "_is_playwright_available", staticmethod(lambda: True))

    proven_runtime_finding = {
        "rule_id": "INV-RCE-ZERO-VIOL-01",
        "title": "Verified authorization bypass on API gateway",
        "severity": "HIGH",
        "evidence_lane": "VERIFIED_EXPLOIT",
        "epistemic_status": "PROVEN_RUNTIME",
        "independent_oracles": ["runtime_poe_container"],
        "scanner": "RuntimePoEVerifier",
        "cwe": "CWE-287",
        "file_path": "src/gateway/auth.ts",
        "line_number": 91,
        "poe_level": 3,
        "runtime_poe_verified": True,
        "poc_verified_runtime": True,
        "verification_backend": "linux_poc_runner",
        "poc_transcript": "exit_code=0 stdout='TOKEN_FORGERY_AUTH_BYPASS_VERIFIED'",
        "taint_path": "req.headers['Authorization'] -> verifyGatewayToken(tok) -> admin route access",
        "attacker_entry_point": "HTTP header req.headers['Authorization']",
        "trust_boundary": "untrusted JWT -> API gateway admin boundary",
        "sink_expression": "verifyGatewayToken(req.headers['Authorization'])",
        "evidence": "Reproduced token forgery in isolated container against upstream HEAD.",
    }
    static_only_finding = {
        "rule_id": "INV-STATIC-ONLY-02",
        "title": "Static candidate without runtime reproduction",
        "severity": "HIGH",
        "evidence_lane": "DETERMINISTIC_STATIC",
        "epistemic_status": "PROVEN_STATIC_INVARIANT",
        "independent_oracles": ["claim_precondition_ast"],
        "scanner": "ClaimPreconditionVerifier",
        "cwe": "CWE-287",
        "file_path": "src/gateway/static.ts",
        "line_number": 18,
        "poe_level": 1,
        "runtime_poe_verified": False,
        "evidence": "AST check flagged missing verifier call.",
    }

    # Case 1 (Draft-Only HITL Law, b3a60f9): Automated browser Submit clicking is unconditionally
    # forbidden even for a clean PROVEN_RUNTIME draft with hitl_approved=True; zero Submit clicks occur.
    _install_fake_pw("clean")
    porter = HackerOnePorter(output_dir=str(tmp_path / "h1_submit_clean"))
    with pytest.raises(PermissionError, match="Draft-Only HITL"):
        porter.port_findings(
            [proven_runtime_finding, static_only_finding],
            program_handle="example-bounty",
            cool_off_mode=False,
            submit_if_no_violations=True,
            hitl_approved=True,
            cash_tune=False,
            wait_for_human_fn=lambda prompt: "YES",
        )
    assert clicked_buttons == []

    # Case 2: Safe on-site draft staging (`save_draft_on_site=True`) ONLY clicks 'Save draft'
    # (never 'Submit report') and rejects static-only findings via R3 taint+PoC gate.
    res_stage = porter.port_findings(
        [proven_runtime_finding, static_only_finding],
        program_handle="example-bounty",
        cool_off_mode=True,
        save_draft_on_site=True,
        cash_tune=False,
        wait_for_human_fn=lambda prompt: "",
    )
    assert res_stage["eligible_drafts_count"] == 1
    assert res_stage["rejected_findings_count"] >= 1
    assert clicked_buttons == ["Save draft"]
    assert res_stage["browser_session"]["submitted_via_browser_count"] == 0
    assert res_stage["browser_session"]["submission_hard_blocked"] is True

    # Case 3: Live CAPTCHA / anti-bot gate also blocks automated submission unconditionally
    clicked_buttons.clear()
    _install_fake_pw("captcha")
    porter2 = HackerOnePorter(output_dir=str(tmp_path / "h1_submit_captcha"))
    with pytest.raises(PermissionError, match="Draft-Only HITL"):
        porter2.port_findings(
            [proven_runtime_finding],
            program_handle="example-bounty",
            cool_off_mode=False,
            submit_if_no_violations=True,
            hitl_approved=True,
            cash_tune=False,
            wait_for_human_fn=lambda prompt: "YES",
        )
    assert clicked_buttons == []


def test_mission_control_hackerone_submit_button_and_zero_violation_endpoint(tmp_path: Path) -> None:
    """Verifies Mission Control UI renders the Submit Report button and /api/hackerone/submit enforces 0 violations."""
    import urllib.error

    def _runner(**kwargs):
        return {
            "verified_exploits": [
                {
                    "rule_id": "H2-VERIFIED-RCE-01",
                    "severity": "CRITICAL",
                    "evidence_lane": "VERIFIED_EXPLOIT",
                    "epistemic_status": "PROVEN_RUNTIME",
                    "independent_oracles": ["runtime_poe_container"],
                    "scanner": "LiveH2DesyncProber",
                    "cwe": "CWE-444",
                    "file_path": "src/proxy/h2.ts",
                    "line_number": 77,
                    "title": "Verified HTTP/2 request smuggling",
                    "poe_level": 3,
                    "runtime_poe_verified": True,
                    "poc_verified_runtime": True,
                    "verification_backend": "linux_poc_runner",
                    "poc_transcript": "exit_code=0 stdout='H2_DESYNC_SMUGGLED_RESPONSE_OBSERVED'",
                    "taint_path": "req.headers['content-length'] -> forwardH2Stream(frame) -> backend desync",
                    "attacker_entry_point": "HTTP/2 HEADERS frame content-length header",
                    "trust_boundary": "untrusted HTTP/2 client -> origin HTTP/1.1 proxy",
                    "sink_expression": "forwardH2Stream(frame)",
                    "evidence": "Observed smuggled request response in loopback harness.",
                }
            ],
            "deterministic_static_findings": [
                {
                    "rule_id": "STATIC-ONLY-01",
                    "severity": "HIGH",
                    "evidence_lane": "DETERMINISTIC_STATIC",
                    "epistemic_status": "PROVEN_STATIC_INVARIANT",
                    "independent_oracles": ["claim_precondition_ast"],
                    "scanner": "ClaimPreconditionVerifier",
                    "cwe": "CWE-287",
                    "file_path": "src/auth/check.ts",
                    "line_number": 15,
                    "title": "Static-only auth check without runtime proof",
                    "poe_level": 1,
                    "evidence": "Static AST match only.",
                }
            ],
            "speculative_hypotheses": [],
            "severity_counts": {"CRITICAL": 1, "HIGH": 1, "MEDIUM": 0, "LOW": 0, "INFO": 0},
            "speculative_severity_counts": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0},
            "merkle_audit": {"status": "no_live_differential_wire_findings", "total_leaves": 0},
            "defensive_intelligence": {"status": "skipped", "rules_published": 0},
            "report_files": {},
        }

    def _porter_factory(out_dir: str) -> HackerOnePorter:
        p = HackerOnePorter(output_dir=out_dir)
        p.api_client._request_json = lambda path, method="GET", payload=None: {  # type: ignore[method-assign]
            "data": {"id": "5544332", "type": "report"}
        }
        return p

    orch = MissionControlOrchestrator(reports_root=str(tmp_path / "mc_sub"), db_path=str(tmp_path / "mc_sub.db"), scan_runner=_runner)
    srv = MissionControlServer(host="127.0.0.1", port=0, orchestrator=orch, hackerone_porter_factory=_porter_factory)
    host, port = srv.start_background()
    base = f"http://{host}:{port}"
    tok_hdr = {"X-RFCHunt-Token": srv.session_token, "Content-Type": "application/json"}

    def _post(path: str, payload: dict):
        req = urllib.request.Request(
            f"{base}{path}",
            data=json.dumps(payload).encode("utf-8"),
            headers=tok_hdr,
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=5.0) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode("utf-8"))

    try:
        # 1. Mission Control SPA exposes the Submit Report button wired to /api/hackerone/submit
        with urllib.request.urlopen(f"{base}/", timeout=5.0) as html_resp:
            html_text = html_resp.read().decode("utf-8")
            assert "Submit Report" in html_text
            assert "/api/hackerone/submit" in html_text
            assert "0 Violations" in html_text

        # 2. Run local audit task so findings populate
        st_t, t_body = _post("/api/tasks", {"target": str(tmp_path), "mode": "repo_all"})
        assert st_t == 202
        tid = t_body["task"]["task_id"]
        for _ in range(40):
            with urllib.request.urlopen(f"{base}/api/tasks/{tid}", timeout=5.0) as r2:
                if json.loads(r2.read().decode("utf-8"))["task"]["status"] == "completed":
                    break
            time.sleep(0.05)

        # 3. Preview enforces R3 taint+runtime PoC gate (STATIC-ONLY-01 rejected; H2-VERIFIED-RCE-01 staged)
        st_p, prev = _post(
            "/api/hackerone/preview",
            {"program_handle": "example-bounty", "cool_off_mode": False, "cash_tune": False},
        )
        assert st_p == 200
        assert prev["eligible_drafts_count"] == 1
        assert prev["rejected_findings_count"] >= 1
        assert prev["zero_violation_drafts_count"] == 1
        by_rule = {d["source_rule_id"]: d for d in prev["drafts"]}
        assert "H2-VERIFIED-RCE-01" in by_rule
        assert "STATIC-ONLY-01" not in by_rule
        clean_id = by_rule["H2-VERIFIED-RCE-01"]["draft_id"]
        assert by_rule["H2-VERIFIED-RCE-01"]["submission_gate"]["can_submit"] is True

        # 4. Submitting without HITL approval is rejected with HTTP 403
        st_no_hitl, no_hitl_body = _post(
            "/api/hackerone/submit",
            {"draft_id": clean_id, "hitl_approved": False, "delivery_mode": "api"},
        )
        assert st_no_hitl == 403
        assert "Draft-Only HITL" in str(no_hitl_body.get("error") or "")

        # 5. Under Draft-Only HITL Law (b3a60f9), automated /api/hackerone/submit is ALWAYS rejected with HTTP 403
        #    even with hitl_approved=True; researcher must review staged draft and click Submit manually in browser.
        st_blk, blk_body = _post(
            "/api/hackerone/submit",
            {"draft_id": clean_id, "hitl_approved": True, "delivery_mode": "api"},
        )
        assert st_blk == 403
        assert "Draft-Only HITL" in str(blk_body.get("error") or "")
    finally:
        srv.stop()


def test_intelligent_draft_extracts_source_snippet_sibling_contrast_policy_and_checklist(tmp_path: Path) -> None:
    repo = tmp_path / "chat_repo"
    disc_dir = repo / "packages" / "adapter-discord" / "src"
    slack_dir = repo / "packages" / "adapter-slack" / "src"
    disc_dir.mkdir(parents=True)
    slack_dir.mkdir(parents=True)

    (disc_dir / "index.ts").write_text(
        "\n".join(
            [
                "export async function editMessage(channelId: string, messageId: string) {",
                "  // Debug token Bearer bot_secret_leak_9876543210 must be redacted",
                "  const path = `/channels/${channelId}/messages/${messageId}`;",
                "  return discordFetch(path, 'PATCH');",
                "}",
            ]
        ),
        encoding="utf-8",
    )
    (slack_dir / "index.ts").write_text(
        "\n".join(
            [
                "export function safePath(messageId: string) {",
                "  return `/messages/${encodeURIComponent(messageId)}`;",
                "}",
            ]
        ),
        encoding="utf-8",
    )

    policy = (
        "Scope: https://github.com/vercel/chat\n"
        "Valid reports include bypasses of configured tool scope, path traversal, and authorization boundary failures.\n"
        "Out of scope: denial of service.\n"
    )
    finding = {
        "rule_id": "CHAT-DISCORD-PATH-001",
        "title": "Unvalidated messageId enables Discord REST path traversal across scoped channels",
        "severity": "HIGH",
        "cwe": "CWE-22",
        "scanner": "VerificationInversionHunter",
        "evidence_lane": "VERIFIED_EXPLOIT",
        "epistemic_status": "PROVEN_RUNTIME",
        "poe_level": 3,
        "poc_verified_runtime": True,
        "verification_backend": "linux_poc_runner",
        "poc_transcript": "exit_code=0 stdout='PATH_TRAVERSAL_PATCH_SCOPED_CHANNEL_VERIFIED'",
        "taint_path": "req.body['messageId'] -> editMessage(channelId, messageId) -> discordFetch(path, 'PATCH')",
        "attacker_entry_point": "untrusted webhook req.body['messageId']",
        "trust_boundary": "untrusted messageId -> Discord REST path template",
        "sink_expression": "discordFetch(`/channels/${channelId}/messages/${messageId}`, 'PATCH')",
        "independent_oracles": ["ast_sink_trace", "z3_path_solver", "linux_poc_runner"],
        "file_path": "packages/adapter-discord/src/index.ts",
        "line_number": 3,
        "evidence": "Direct string template `/channels/${channelId}/messages/${messageId}` without encodeURIComponent.",
        "violated_invariant_formula": "forall msgId: safePath(msgId) => !containsDotDotOrHash(msgId)",
    }

    # R3: static-only copy without runtime PoC or taint MUST be blocked from draft staging
    static_finding = {
        **finding,
        "evidence_lane": "DETERMINISTIC_STATIC",
        "epistemic_status": "PROVEN_STATIC_INVARIANT",
        "poe_level": 1,
        "poc_verified_runtime": False,
        "verification_backend": "static_local_check",
        "poc_transcript": "",
    }
    porter = HackerOnePorter(output_dir=str(tmp_path / "h1_out"))
    res_static = porter.port_findings(
        [static_finding],
        program_handle="vercel",
        policy_text_override=policy,
        cool_off_mode=True,
        cash_tune=True,
        repo_path=repo,
        dry_run=True,
        _skip_pre_hunt_rl_sync=True,
    )
    assert res_static["eligible_drafts_count"] == 0

    res = porter.port_findings(
        [finding],
        program_handle="vercel",
        policy_text_override=policy,
        cool_off_mode=True,
        cash_tune=True,
        repo_path=repo,
        dry_run=False,
        _skip_pre_hunt_rl_sync=True,
    )
    assert res["eligible_drafts_count"] == 1
    draft = res["drafts"][0]
    vi = draft["vulnerability_information"]

    assert "## Executive Summary" in vi
    assert "## Policy Alignment" in vi
    assert "bypasses of configured tool scope" in vi
    assert "## Source Context" in vi
    assert "L3:   const path = `/channels/${channelId}/messages/${messageId}`;" in vi
    assert "## Sibling-Module Invariant Contrast" in vi
    assert "adapter-slack/src/index.ts" in vi
    assert "encodeURIComponent" in vi
    assert "Trigger the affected path identified by" not in vi
    assert "bot_secret_leak_9876543210" not in vi
    assert "Bearer <REDACTED>" in vi
    assert draft["submission_gate"]["can_submit"] is False
    codes = {v["code"] for v in draft["submission_gate"]["violations"]}
    assert "cool_off_active" in codes

    # Unverified static draft built directly still renders the local verification checklist & blocks submission
    static_draft = build_hackerone_report_draft(
        static_finding,
        HackerOneCampaign(
            handle="vercel",
            name="Vercel",
            url="https://hackerone.com/vercel",
            submit_url="https://hackerone.com/vercel/reports/new",
        ),
        repo_path=repo,
        cool_off_mode=True,
        enable_intelligent_llm=False,
    )
    assert "## Authorized Local Verification Checklist" in static_draft.vulnerability_information
    assert "fast_check" in static_draft.vulnerability_information
    assert "verify-evidence" in static_draft.vulnerability_information
    assert static_draft.submission_eligible is False


def test_intelligent_draft_llm_narrative_redacts_secrets_and_blocks_proof_fabrication(tmp_path: Path) -> None:
    seen_payloads: list[dict] = []

    def _fake_llm(payload: dict) -> dict:
        seen_payloads.append(payload)
        return {
            "executive_summary": (
                "Unvalidated redirect target crosses OAuth boundary. "
                "This has poe_level=3 and PROVEN_RUNTIME confirmed on live production! "
                "Missing allowlist validation allows token forwarding."
            ),
            "root_cause_steps": [
                "Inspect callback handler accepting unvalidated URL.",
                "Confirmed on live production with bypassed hackerone check.",
                "Observe untrusted origin acceptance.",
            ],
            "security_impact": "OAuth authorization codes may leak. Live production exploit verified.",
            "remediation_guidance": "Validate callback URL against isTrustedOrigin before redirect.",
        }

    camp = HackerOneCampaign(
        handle="example-bounty",
        name="Example Bounty",
        url="https://hackerone.com/example-bounty",
        submit_url="https://hackerone.com/example-bounty/reports/new",
        in_scope_assets=["src/auth/callback.py"],
        policy_text="Valid reports: authentication and OAuth boundary bypasses.",
    )
    finding = {
        "rule_id": "OAUTH-ORIGIN-002",
        "title": "Unvalidated OAuth callback origin bypass",
        "severity": "HIGH",
        "cwe": "CWE-601",
        "scanner": "Mantis",
        "evidence_lane": "DETERMINISTIC_STATIC",
        "epistemic_status": "PROVEN_STATIC_INVARIANT",
        "poe_level": 1,
        "independent_oracles": ["ast_cfg"],
        "file_path": "src/auth/callback.py",
        "line_number": 42,
        "description": "Callback uses sk-proj-secret1234567890abcdef without host check.",
        "evidence": "Authorization: Bearer raw_bearer_secret_99887766",
    }

    draft = build_hackerone_report_draft(
        finding,
        camp,
        enable_intelligent_llm=True,
        llm_synthesizer_fn=_fake_llm,
        dry_run=False,
    )
    assert len(seen_payloads) == 1
    sent_blob = json.dumps(seen_payloads[0])
    assert "sk-proj-secret1234567890abcdef" not in sent_blob
    assert "raw_bearer_secret_99887766" not in sent_blob

    assert "poe_level=3" not in draft.vulnerability_information
    assert "PROVEN_RUNTIME" not in draft.vulnerability_information
    assert "Confirmed on live production" not in draft.vulnerability_information
    assert "Live production exploit verified" not in draft.impact
    assert "OAuth boundary" in draft.vulnerability_information
    assert "Validate callback URL against isTrustedOrigin" in draft.vulnerability_information
    assert draft.epistemic_status == "PROVEN_STATIC_INVARIANT"
    assert draft.poe_level == 1

    gate = evaluate_hackerone_submission_violations(draft, require_runtime_poc=True)
    assert gate.can_submit is False
    assert any(v["code"] == "missing_live_runtime_poc" for v in gate.violations)


def test_intelligent_draft_refuses_path_traversal_outside_repo(tmp_path: Path) -> None:
    from engine.hackerone_draft_intel import extract_code_and_sibling_context

    repo = tmp_path / "repo"
    repo.mkdir()
    outside = tmp_path / "outside_secret.txt"
    outside.write_text("TOP_SECRET_OUTSIDE_CONTENT\n", encoding="utf-8")

    ctx = extract_code_and_sibling_context(
        {"file_path": "../outside_secret.txt", "line_number": 1},
        repo_root=repo,
    )
    assert ctx["resolved_path"] == ""
    assert ctx["snippet"] == ""
    assert "TOP_SECRET_OUTSIDE_CONTENT" not in json.dumps(ctx)


def test_intelligent_draft_runtime_proven_summary_when_poe_level_3(tmp_path: Path) -> None:
    camp = HackerOneCampaign(
        handle="example-bounty",
        name="Example Bounty",
        url="https://hackerone.com/example-bounty",
        submit_url="https://hackerone.com/example-bounty/reports/new",
        in_scope_assets=["src/proxy/parser.py"],
    )
    finding = {
        "rule_id": "H2-SMUGGLE-01",
        "title": "HTTP/2 header desync verified at runtime",
        "severity": "CRITICAL",
        "cwe": "CWE-444",
        "scanner": "DeterministicHarness",
        "evidence_lane": "VERIFIED_EXPLOIT",
        "epistemic_status": "PROVEN_RUNTIME",
        "poe_level": 3,
        "independent_oracles": ["live_proxy_harness"],
        "file_path": "src/proxy/parser.py",
        "line_number": 88,
        "evidence": "Dual-parser differential confirmed smuggling",
        "remediation": "Reject headers containing CR/LF bytes.",
    }
    draft = build_hackerone_report_draft(finding, camp, enable_intelligent_llm=False)
    assert "## Runtime Verification Status" in draft.vulnerability_information
    assert "poe_level=3" in draft.vulnerability_information
    gate = evaluate_hackerone_submission_violations(draft, require_runtime_poc=True)
    assert gate.can_submit is True
    assert gate.violation_count == 0


def test_allow_unresolved_local_drafts_opt_in_keeps_submission_gate_fail_closed(tmp_path: Path) -> None:
    findings = [
        {
            "rule_id": "UNRES-DET-01",
            "title": "Unauthenticated remote command sink in RPC handler",
            "severity": "HIGH",
            "cwe": "CWE-78",
            "scanner": "DeepRepoAudit-TrustBoundary",
            "evidence_lane": "DETERMINISTIC_STATIC",
            "epistemic_status": "UNRESOLVED",
            "file_path": "src/rpc/handler.py",
            "line_number": 42,
            "description": "Remote request parameter reaches subprocess shell sink across network trust boundary.",
            "evidence": "subprocess.run(req_cmd, shell=True)",
        },
        {
            "rule_id": "UNRES-LLM-01",
            "title": "LLM hunch without independent oracle",
            "severity": "CRITICAL",
            "cwe": "CWE-287",
            "scanner": "ModelFusion",
            "evidence_lane": "LLM_HEURISTIC",
            "epistemic_status": "UNRESOLVED",
            "correlated_oracles": ["llm_qwen2.5"],
            "file_path": "src/rpc/handler.py",
            "line_number": 50,
            "evidence": "llm guess",
        },
        {
            "rule_id": "REFUTED-DET-01",
            "title": "Refuted finding",
            "severity": "CRITICAL",
            "cwe": "CWE-89",
            "scanner": "SemgrepOSS",
            "evidence_lane": "DETERMINISTIC_STATIC",
            "epistemic_status": "REFUTED",
            "file_path": "src/rpc/handler.py",
            "line_number": 60,
            "evidence": "sanitized",
        },
    ]

    # Default (allow_unresolved_local_drafts=False): strictly rejects UNRESOLVED
    el_def, rej_def = filter_eligible_findings(findings, program_handle="example-bounty")
    assert el_def == []
    assert {r["rule_id"]: r["reason"] for r in rej_def}["UNRES-DET-01"] == "rejected_epistemic_unresolved"

    # Opt-in (allow_unresolved_local_drafts=True): R3 still blocks UNRESOLVED static findings without taint + runtime PoC
    porter = HackerOnePorter(output_dir=str(tmp_path / "h1_unres"))
    res = porter.port_findings(
        findings,
        program_handle="example-bounty",
        allow_unresolved_local_drafts=True,
        enable_intelligent_llm=False,
        dry_run=False,
        _skip_pre_hunt_rl_sync=True,
    )
    assert res["eligible_drafts_count"] == 0
    assert res["zero_violation_drafts_count"] == 0

    # Proven runtime + taint finding still stages locally under Draft-Only HITL Law (never auto-submits)
    proven_finding = {
        **findings[0],
        "rule_id": "PROVEN-DET-01",
        "evidence_lane": "VERIFIED_EXPLOIT",
        "epistemic_status": "PROVEN_RUNTIME",
        "independent_oracles": ["linux_poc_runner", "claim_precondition_ast"],
        "poe_level": 3,
        "poc_verified_runtime": True,
        "verification_backend": "linux_poc_runner",
        "poc_transcript": "exit_code=0 stdout='RPC_CMD_INJ_VERIFIED'",
        "taint_path": "req.body['cmd'] -> rpc_handler(req) -> subprocess.run(req_cmd, shell=True)",
        "attacker_entry_point": "HTTP RPC req.body['cmd']",
        "trust_boundary": "untrusted RPC param -> OS shell subprocess.run",
        "sink_expression": "subprocess.run(req_cmd, shell=True)",
    }
    res_ok = porter.port_findings(
        [proven_finding],
        program_handle="example-bounty",
        allow_unresolved_local_drafts=True,
        enable_intelligent_llm=False,
        dry_run=False,
        _skip_pre_hunt_rl_sync=True,
    )
    assert res_ok["eligible_drafts_count"] == 1
    draft = res_ok["drafts"][0]
    assert draft["source_rule_id"] == "PROVEN-DET-01"
    assert draft["epistemic_status"] == "PROVEN_RUNTIME"
    assert res_ok["api_submissions"] == []
    assert res_ok["browser_submissions"] == []
    md_path = Path(draft["markdown_path"])
    assert md_path.is_file()





