"""
Regression & Formal Verification Tests for Dec 2026 HackerOne Email-Discovered Rules:
  - Shopify #4337770 (deprecated Shopify PHP SDK, helper returns URL string with no deployed
    HTTP redirect/header sink, offline tests only, unchained open redirect ineligible)
  - Automattic #4340692 / #4340686 (stale checkout already fixed upstream in trunk)
  - Manulife Year-End Testing Freeze (Dec 22, 2026 7PM EST -> Jan 7, 2027 7PM EST)
  - Anthropic Holiday Reminder (X-HackerOne-Handle RoE header) & #4317190 (hardcoded constant)
  - Hourly read-only email rule sync loop & Autonomous24x7Hunter freeze/cap/nested-targets
  - Strict `scan_profile="general"` vs `scan_profile="hackerone"` isolation (`dropped_count == 0`)
  - Lean 4 kernel-checked `DraftQualityGate.lean` and `ProofOracleInvariants.lean` theorems
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shutil
from typing import Any, Dict, List

import pytest

from engine.asset_scope_gate import AssetScopeGate
from engine.autonomous_24x7_hunter import (
    Autonomous24x7Config,
    Autonomous24x7Hunter,
    _discover_target_repos,
)
from engine.draft_triager import triage_draft_candidate
from engine.epistemic_state import EpistemicStatus
from engine.gmail_h1_rl_ingester import (
    GmailHackerOneRLFeedbackEngine,
    is_program_in_testing_freeze,
    load_discovered_h1_email_rules,
    parse_gmail_h1_message,
    parse_h1_roe_email_notice,
    parse_h1_testing_freeze_notice,
    run_hourly_h1_email_rule_sync_loop,
)
from engine.hackerone_porter import (
    HackerOnePorter,
    HackerOneReportDraft,
    check_hackerone_signal_exclusions,
    evaluate_hackerone_submission_violations,
)
from engine.lean_formal_verifier import (
    audit_lean_file,
    build_draft_gate_facts,
    verify_draft_quality_with_lean4,
)
from engine.memory_reclaimer import MemoryReclaimer
from engine.parser_sink_gate import (
    VERDICT_HELPER_STRING_NO_SINK,
    VERDICT_OFFLINE_OUTBOUND_PATH_NO_AUTHZ_IMPACT,
    ParserSpecVsSinkGate,
)
from engine.scan_accuracy_gate import ScanAccuracyGate, TIER_HARDENING_OR_NON_BOUNDARY


SHOPIFY_4337770_BODY = """\
bobby_shopify closed your report #4337770 Open Redirect and URL Authority Injection in Shopify\\Utils::getEmbeddedAppUrl() via Unvalidated Base64 host Parameter (CWE-601) as Informative.
Hi,
Thank you for your report. We reviewed the behavior you described in `Shopify\\Utils::getEmbeddedAppUrl()`, a helper in the deprecated Shopify PHP SDK.
Your offline PHP tests show that the returned URL can point to a non-Shopify hostname and that, in a separate test, the returned string retained control characters. The helper only constructs a URL string. It does not issue a redirect.
The report does not show a deployed Shopify application redirecting a user or the control characters reaching an HTTP response header. The tests demonstrate control over the returned value, but not a security impact to Shopify or its merchants.
Even if a downstream application redirected users to the returned URL, unchained open redirects are not eligible under our Ineligible Issues policy:
Any issue that allows a user to be redirected to an arbitrary URL without user interaction is ineligible, unless it is chained with another vulnerability to demonstrate impact.
For these reasons, we are closing this report as Informative.
"""

AUTOMATTIC_4340692_BODY = """\
automattic_triager closed your report #4340692 Stored XSS in Gutenberg Block as Not Applicable.
This issue was already fixed in the public code in trunk prior to your submission. Please ensure you test against the latest version of the repository before reporting.
"""

MANULIFE_FREEZE_BODY = """\
Manulife Year-End Testing Freeze Notice.
Please note that our bug bounty program is observing a testing freeze beginning Dec 22, 2026 7:00PM EST through Jan 7, 2027 7:00PM EST.
All testing must be paused during this freeze window. Any reports submitted during this period will be closed as Not Applicable.
"""

ANTHROPIC_HOLIDAY_ROE_BODY = """\
Anthropic Bug Bounty Holiday Reminder.
When testing Anthropic endpoints, always include the header `X-HackerOne-Handle: <your handle>` and use your `@wearehackerone.com` email address. Stop immediately at the security boundary and do not test third-party vendors.
"""

ANTHROPIC_4317190_BODY = """\
anthropic_triage closed your report #4317190 Command Injection in CLI Helper as Informative.
The argument in question is a hardcoded constant version string rather than untrusted input. Theoretical scanner findings without a reachable untrusted data flow are not eligible.
"""

CLOUDFLARE_4337681_BODY = """\
cloudflare_security closed your report #4337681 Path Traversal and Account-Scope Bypass in mcp-server-cloudflare fetchCloudflareApi and Five Account-Scoped MCP Tools (CWE-22 / CWE-863) as N/A.
Hi @oyesanyf,
Thank you for the detailed report and offline tests. We confirmed that a tool argument can change the outbound API path after the MCP server has selected an account.
The tests show where the request would go, but not what the Cloudflare API would allow it to do. The request still uses the connected credential. The evidence does not show that the API accepted an unauthorized read or write, or that an outside attacker could trigger one through another user’s session.
Because the evidence does not demonstrate the claimed authorization bypass or an unauthorized outcome, we’re closing this report as Not Applicable to the bug bounty program.
"""


def _lean_dir() -> Path:
    return Path(__file__).resolve().parent.parent / "formal" / "lean4"


def _find_lake() -> str | None:
    exe_ext = ".exe" if os.name == "nt" else ""
    elan_lake = Path.home() / ".elan" / "bin" / f"lake{exe_ext}"
    if elan_lake.is_file():
        return str(elan_lake)
    return shutil.which("lake")


def _base_valid_lean_candidate() -> Dict[str, Any]:
    return {
        "matched_structured_scope": True,
        "eligible_for_submission": True,
        "explicitly_out_of_scope": False,
        "verification_kind": "runtimeExploit",
        "claimed_poe_level": 3,
        "claims_proven_runtime": True,
        "epistemic_status": "PROVEN_RUNTIME",
        "is_doc_or_markdown": False,
        "is_docstring_or_comment": False,
        "proof_oracle_refuted": False,
        "is_hardcoded_url_parameterized_fp": False,
        "has_multi_engine_corroboration": True,
        "has_z3_sat_witness": True,
        "has_runtime_boundary_test": True,
        "poc_verified_runtime": True,
        "has_independent_runtime_oracle": True,
        "verification_backend": "docker",
        "poc_transcript": "HTTP/1.1 200 OK\nuid=0(root)\nPASS: runtime exploit reproduced",
        "taint_path": "req.body.cmd -> subprocess.run(cmd, shell=True)",
        "vulnerable_mechanism": "command_injection",
        "sink_expression": "subprocess.run(cmd, shell=True)",
        "auto_submit_forbidden": True,
        "submission_allowed": False,
        "requires_archive": True,
        "archive_present": True,
        "archive_referenced_in_body": True,
        "is_duplicate_intent": False,
    }


def test_parse_shopify_4337770_and_export_discovered_rules(tmp_path: Path) -> None:
    ev = parse_gmail_h1_message(
        {
            "id": "msg-shopify-4337770",
            "subject": "[Shopify] #4337770 closed as Informative",
            "from": "no-reply@hackerone.com",
            "date": "Thu, 24 Dec 2026 14:30:00 +0000",
            "body": SHOPIFY_4337770_BODY,
        }
    )
    assert ev is not None
    assert ev.report_id == "4337770"
    assert ev.program_label.lower() == "shopify"
    assert ev.outcome_state == "informative"
    assert "helper_returns_string_no_sink" in ev.failure_tags
    assert "unchained_open_redirect_ineligible" in ev.failure_tags
    assert "deprecated_or_out_of_scope" in ev.failure_tags
    assert ev.recommended_action == "enforce_unchained_open_redirect_gate"
    assert any("shopify php sdk" in c.lower() or "getembeddedappurl" in c.lower() for c in ev.deprecated_components)

    # Export through GmailHackerOneRLFeedbackEngine via offline JSON feed
    mail_json = tmp_path / "h1_emails.json"
    mail_json.write_text(
        json.dumps(
            [
                {
                    "id": "msg-shopify-4337770",
                    "subject": "[Shopify] #4337770 closed as Informative",
                    "from": "no-reply@hackerone.com",
                    "date": "Thu, 24 Dec 2026 14:30:00 +0000",
                    "body": SHOPIFY_4337770_BODY,
                },
                {
                    "id": "msg-automattic-4340692",
                    "subject": "[Automattic] #4340692 closed as Not Applicable",
                    "from": "no-reply@hackerone.com",
                    "date": "Wed, 23 Dec 2026 18:00:00 +0000",
                    "body": AUTOMATTIC_4340692_BODY,
                },
                {
                    "id": "msg-manulife-freeze",
                    "subject": "Manulife Year-End Testing Freeze",
                    "from": "no-reply@hackerone.com",
                    "date": "Tue, 22 Dec 2026 16:00:00 +0000",
                    "body": MANULIFE_FREEZE_BODY,
                },
                {
                    "id": "msg-anthropic-roe",
                    "subject": "Anthropic Holiday Reminder - Rules of Engagement",
                    "from": "no-reply@hackerone.com",
                    "date": "Tue, 22 Dec 2026 15:00:00 +0000",
                    "body": ANTHROPIC_HOLIDAY_ROE_BODY,
                },
                {
                    "id": "msg-anthropic-4317190",
                    "subject": "[Anthropic] #4317190 closed as Informative",
                    "from": "no-reply@hackerone.com",
                    "date": "Wed, 16 Dec 2026 15:00:00 +0000",
                    "body": ANTHROPIC_4317190_BODY,
                },
            ]
        ),
        encoding="utf-8",
    )

    reports_dir = tmp_path / "reports"
    eng = GmailHackerOneRLFeedbackEngine(reports_dir=reports_dir)
    res = eng.sync_and_export(mail_source="json", mail_path=str(mail_json))
    assert res["status"] == "completed"
    assert res["email_rules_path"]
    rules_file = Path(res["email_rules_path"])
    assert rules_file.is_file()

    # Zero raw email body leak check
    raw_rules_text = rules_file.read_text(encoding="utf-8")
    assert "Thank you for your report. We reviewed the behavior" not in raw_rules_text

    loaded_rules = load_discovered_h1_email_rules(reports_dir=reports_dir)
    assert loaded_rules["schema"] == "rfchunt_hackerone_email_rules_v1"
    assert loaded_rules["testing_freezes"]
    assert "anthropic" in loaded_rules["program_roe_overrides"]
    assert any(
        "X-HackerOne-Handle" in h
        for h in loaded_rules["program_roe_overrides"]["anthropic"].get("required_headers", [])
    )

    flags = loaded_rules.get("active_rule_flags", {})
    assert flags.get("enforce_helper_string_no_sink_block") is True
    assert flags.get("enforce_unchained_open_redirect_block") is True
    assert flags.get("enforce_deprecated_sdk_block") is True
    assert flags.get("enforce_latest_upstream_freshness") is True
    assert flags.get("enforce_untrusted_taint_and_poc") is True
    assert flags.get("enforce_program_testing_freeze") is True

    # Active freeze window check (Dec 24, 2026 is inside Dec 22 7PM EST -> Jan 7 7PM EST)
    active_frz = is_program_in_testing_freeze(
        "manulife",
        reports_dir=reports_dir,
        now=datetime(2026, 12, 24, 15, 0, tzinfo=timezone.utc),
    )
    assert active_frz is not None
    assert active_frz["program_handle"] == "manulife"

    # Expired freeze window check (Jan 9, 2027 is after Jan 7 7PM EST)
    expired_frz = is_program_in_testing_freeze(
        "manulife",
        reports_dir=reports_dir,
        now=datetime(2027, 1, 9, 0, 0, tzinfo=timezone.utc),
    )
    assert expired_frz is None

    # Unrelated program is never frozen
    assert (
        is_program_in_testing_freeze(
            "ibm",
            reports_dir=reports_dir,
            now=datetime(2026, 12, 24, 15, 0, tzinfo=timezone.utc),
        )
        is None
    )


def test_automattic_stale_checkout_and_anthropic_constant_parsers() -> None:
    ev_auto = parse_gmail_h1_message(
        {
            "id": "m-auto",
            "subject": "[Automattic] #4340692 closed as Not Applicable",
            "from": "no-reply@hackerone.com",
            "date": "Wed, 23 Dec 2026 18:00:00 +0000",
            "body": AUTOMATTIC_4340692_BODY,
        }
    )
    assert ev_auto is not None
    assert "stale_checkout_already_fixed_upstream" in ev_auto.failure_tags
    assert ev_auto.recommended_action == "enforce_latest_upstream_git_pull_gate"

    ev_anth = parse_gmail_h1_message(
        {
            "id": "m-anth",
            "subject": "[Anthropic] #4317190 closed as Informative",
            "from": "no-reply@hackerone.com",
            "date": "Wed, 16 Dec 2026 18:00:00 +0000",
            "body": ANTHROPIC_4317190_BODY,
        }
    )
    assert ev_anth is not None
    assert "hardcoded_constant_no_untrusted_taint" in ev_anth.failure_tags

    frz = parse_h1_testing_freeze_notice(
        {
            "id": "m-frz",
            "from": "no-reply@hackerone.com",
            "subject": "Manulife Year-End Testing Freeze",
            "date": "Tue, 22 Dec 2026 16:00:00 +0000",
            "body": MANULIFE_FREEZE_BODY,
        }
    )
    assert frz is not None
    assert frz.program_handle == "manulife"
    assert frz.freeze_start_utc.startswith("2026-12-23T00:00:00")
    assert frz.freeze_end_utc.startswith("2027-01-08T00:00:00")

    roe = parse_h1_roe_email_notice(
        {
            "id": "m-roe",
            "from": "no-reply@hackerone.com",
            "subject": "Anthropic Holiday Reminder",
            "date": "Tue, 22 Dec 2026 16:00:00 +0000",
            "body": ANTHROPIC_HOLIDAY_ROE_BODY,
        }
    )
    assert roe is not None
    assert roe.program_handle == "anthropic"
    assert any("X-HackerOne-Handle" in h for h in roe.required_headers)
    assert roe.requires_wearehackerone_email is True


def test_hourly_email_rule_sync_loop_dry_run_and_bounded_iterations(tmp_path: Path) -> None:
    dry = run_hourly_h1_email_rule_sync_loop(
        reports_dir=tmp_path / "dry_reports",
        interval_sec=3600.0,
        dry_run=True,
    )
    assert dry["status"] == "dry_run_hourly_plan_ready"
    assert not (tmp_path / "dry_reports").exists()

    mail_json = tmp_path / "feed.json"
    mail_json.write_text(
        json.dumps(
            [
                {
                    "id": "msg-1",
                    "subject": "[Shopify] #4337770 closed as Informative",
                    "from": "no-reply@hackerone.com",
                    "date": "Thu, 24 Dec 2026 14:30:00 +0000",
                    "body": SHOPIFY_4337770_BODY,
                }
            ]
        ),
        encoding="utf-8",
    )
    sleeps: List[float] = []
    res = run_hourly_h1_email_rule_sync_loop(
        reports_dir=tmp_path / "reports",
        interval_sec=3600.0,
        mail_source="json",
        mail_path=str(mail_json),
        max_iterations=2,
        dry_run=False,
        sleep_fn=lambda s: sleeps.append(float(s)),
    )
    assert res["status"] == "completed"
    assert res["iterations_completed"] == 2
    assert sleeps == [3600.0]


def test_asset_scope_gate_composer_abandoned_deprecated_sdk_and_open_redirect(tmp_path: Path) -> None:
    php_repo = tmp_path / "shopify-api-php"
    php_repo.mkdir()
    (php_repo / "composer.json").write_text(
        json.dumps({"name": "shopify/shopify-api", "abandoned": True}),
        encoding="utf-8",
    )
    verdict = AssetScopeGate.evaluate_asset(php_repo, program_meta={"handle": "shopify"})
    assert verdict.actively_maintained is False
    assert verdict.verdict == "ASSET_DEPRECATED_OR_ARCHIVED"
    assert "composer.json" in verdict.matched_deprecation_notice

    # Positive control: active repo whose README links to a "Deprecations" guide MUST stay ASSET_QUALIFIED
    active_repo = tmp_path / "mcp-context-forge"
    active_repo.mkdir()
    (active_repo / "README.md").write_text(
        "# ContextForge\n\n"
        "| Resource | Description |\n"
        "| **[Deprecations](https://example.org/deprecations/)** | Deprecated runtime paths and migration guidance |\n",
        encoding="utf-8",
    )
    active_verdict = AssetScopeGate.evaluate_asset(active_repo, program_meta={"handle": "ibm"})
    assert active_verdict.actively_maintained is True
    assert active_verdict.verdict == "ASSET_QUALIFIED"

    # Unchained open redirect is rejected
    unchained_finding = {
        "title": "Open Redirect and URL Authority Injection in Shopify\\Utils::getEmbeddedAppUrl() (CWE-601)",
        "cwe": "CWE-601",
        "description": "Offline PHP test demonstrates unvalidated Base64 host parameter produces arbitrary external URL.",
        "file_path": "src/Utils.php",
    }
    res_dep = AssetScopeGate.check_deprecated_sdk_exclusion(unchained_finding)
    assert res_dep is not None
    assert res_dep["verdict"] == "OUT_OF_SCOPE_DEPRECATED_SDK"

    res_redir = AssetScopeGate.check_unchained_open_redirect_exclusion(unchained_finding)
    assert res_redir is not None
    assert res_redir["verdict"] == "OUT_OF_SCOPE_UNCHAINED_OPEN_REDIRECT"

    # Positive control: open redirect chained with OAuth token theft is NOT blocked
    chained_finding = {
        "title": "Open Redirect (CWE-601) chained with OAuth token theft on SSO callback",
        "cwe": "CWE-601",
        "description": "Leaks authorization code and OAuth access_token via redirect_uri bypass on deployed SSO gateway.",
        "file_path": "app/controllers/oauth_controller.rb",
    }
    assert AssetScopeGate.check_unchained_open_redirect_exclusion(chained_finding) is None


def test_parser_sink_gate_helper_returns_string_no_deployed_sink() -> None:
    offline_helper_finding = {
        "title": "Open Redirect and URL Authority Injection in Shopify\\Utils::getEmbeddedAppUrl()",
        "description": "Offline PHP test shows helper constructs a URL string with non-Shopify hostname and control characters.",
        "file_path": "src/Utils.php",
        "cwe": "CWE-601",
        "epistemic_status": "PROVEN_STATIC_INVARIANT",
        "poe_level": 2,
    }
    v_block = ParserSpecVsSinkGate.evaluate(offline_helper_finding, program_meta={"handle": "shopify"})
    assert v_block.verdict == VERDICT_HELPER_STRING_NO_SINK
    assert v_block.is_bounty_eligible is False

    # Positive control: deployed application HTTP response header / redirect sink proven at Level 3
    deployed_sink_finding = {
        **offline_helper_finding,
        "epistemic_status": "PROVEN_RUNTIME",
        "poe_level": 3,
        "deployed_app_sink_verified": True,
        "poc_output": "HTTP/1.1 302 Found\r\nLocation: https://evil.example/steal\r\nX-Injected: 1",
    }
    v_ok = ParserSpecVsSinkGate.evaluate(deployed_sink_finding, program_meta={"handle": "shopify"})
    assert v_ok.verdict != VERDICT_HELPER_STRING_NO_SINK


def test_scan_profile_general_vs_hackerone_strict_isolation(tmp_path: Path) -> None:
    shopify_finding = {
        "rule_id": "H1-SHOPIFY-REDIRECT",
        "title": "Open Redirect and URL Authority Injection in Shopify\\Utils::getEmbeddedAppUrl() (CWE-601)",
        "description": "Offline PHP tests show returned URL string points to non-Shopify host.",
        "file_path": "src/Utils.php",
        "severity": "HIGH",
        "cwe": "CWE-601",
        "epistemic_status": "PROVEN_STATIC_INVARIANT",
        "poe_level": 2,
    }

    # General profile MUST preserve finding untouched with zero H1 gate demotions and dropped_count == 0
    gen_res = ScanAccuracyGate.apply_to_findings(
        [dict(shopify_finding)],
        scan_profile="general",
        program_meta={"handle": "shopify"},
        skip_formal_papers=True,
    )
    assert gen_res["summary"]["dropped_count"] == 0
    assert gen_res["summary"]["hackerone_gates_applied"] is False
    assert len(gen_res["findings"]) == 1
    assert gen_res["findings"][0]["hackerone_gates_applied"] is False
    assert gen_res["findings"][0]["scan_profile"] == "general"
    assert gen_res["findings"][0]["accuracy_tier"] != TIER_HARDENING_OR_NON_BOUNDARY

    # HackerOne profile MUST flag & demote without dropping (dropped_count == 0)
    h1_res = ScanAccuracyGate.apply_to_findings(
        [dict(shopify_finding)],
        scan_profile="hackerone",
        program_meta={"handle": "shopify"},
        skip_formal_papers=True,
    )
    assert h1_res["summary"]["dropped_count"] == 0
    assert h1_res["summary"]["hackerone_gates_applied"] is True
    assert len(h1_res["findings"]) == 1
    assert h1_res["findings"][0]["hackerone_gates_applied"] is True
    assert h1_res["findings"][0]["accuracy_tier"] == TIER_HARDENING_OR_NON_BOUNDARY
    h1_flags = set(h1_res["findings"][0]["scan_accuracy_gate"]["accuracy_flags"])
    assert "scope:deprecated_sdk" in h1_flags
    assert "parser_sink:helper_returns_string_no_deployed_sink" in h1_flags


def test_draft_triager_and_porter_block_shopify_4337770_and_testing_freeze(tmp_path: Path) -> None:
    rules_dir = tmp_path / "reports" / "rl_calibration"
    rules_dir.mkdir(parents=True)
    (rules_dir / "hackerone_email_rules.json").write_text(
        json.dumps(
            {
                "testing_freezes": [
                    {
                        "program_handle": "manulife",
                        "freeze_start_utc": "2020-01-01T00:00:00+00:00",
                        "freeze_end_utc": "2099-01-01T00:00:00+00:00",
                        "reason": "Year-End Testing Freeze",
                    }
                ],
                "deprecated_components": ["shopify php sdk", "Shopify\\Utils::getEmbeddedAppUrl()"],
            }
        ),
        encoding="utf-8",
    )

    tr_shopify = triage_draft_candidate(
        draft_id="D-4337770",
        program_handle="shopify",
        rule_id="CWE-601",
        title="Open Redirect and URL Authority Injection in Shopify\\Utils::getEmbeddedAppUrl() (CWE-601)",
        cwe="CWE-601",
        scanner="semgrep",
        file_path="src/Utils.php",
        line_number=42,
        epistemic_status="PROVEN_STATIC_INVARIANT",
        submission_eligible=False,
        evidence="Offline PHP test returned URL string.",
        description="Helper only constructs a URL string.",
        reports_dir=tmp_path / "reports",
    )
    assert tr_shopify.is_rejected is True

    tr_freeze = triage_draft_candidate(
        draft_id="D-FREEZE",
        program_handle="manulife",
        rule_id="SQLI-1",
        title="Remote SQL Injection in Public Claims Portal",
        cwe="CWE-89",
        scanner="semgrep",
        file_path="app/claims.py",
        line_number=10,
        epistemic_status="PROVEN_RUNTIME",
        submission_eligible=True,
        evidence="Verified SQLi",
        description="Verified SQLi",
        reports_dir=tmp_path / "reports",
    )
    assert tr_freeze.is_rejected is True
    assert tr_freeze.reason_code == "program_testing_freeze_active"

    # HackerOnePorter signal exclusions & violation checks
    excl = check_hackerone_signal_exclusions(
        {
            "title": "Open Redirect and URL Authority Injection in Shopify\\Utils::getEmbeddedAppUrl()",
            "description": "Offline PHP helper test, unchained open redirect.",
            "cwe": "CWE-601",
            "file_path": "src/Utils.php",
            "program_handle": "shopify",
        }
    )
    assert excl is not None

    draft_frozen = HackerOneReportDraft(
        draft_id="D-FRZ-1",
        fingerprint="fp-frz-1",
        program_handle="manulife",
        submit_url="https://hackerone.com/manulife/reports/new",
        title="SQL Injection in Claims API",
        weakness_cwe="CWE-89",
        severity_rating="high",
        asset_identifier="claims.manulife.com",
        evidence_lane="VERIFIED_EXPLOIT",
        poe_level=3,
        epistemic_status="PROVEN_RUNTIME",
        poc_verified_runtime=True,
        vulnerability_information="Verified runtime SQLi.",
        impact="Data leak.",
        source_rule_id="SQLI-1",
        source_scanner="poe",
        scope_match_status="in_scope",
    )
    v_res = evaluate_hackerone_submission_violations(
        draft_frozen,
        reports_dir=tmp_path / "reports",
    )
    v_codes = {v["code"] for v in v_res.violations}
    assert "program_testing_freeze_active" in v_codes


def test_lean4_new_email_rule_theorems_and_kernel_enforcement(tmp_path: Path) -> None:
    lean_dir = _lean_dir()
    dqg_audit = audit_lean_file(lean_dir / "DraftQualityGate.lean")
    assert dqg_audit.clean_proofs is True
    assert set(dqg_audit.theorems) >= {
        "deprecated_sdk_rejected",
        "program_testing_freeze_rejected",
        "stale_checkout_rejected",
        "helper_string_only_no_sink_rejected",
        "unchained_open_redirect_rejected",
        "offline_outbound_path_rewrite_only_rejected",
    }

    poi_audit = audit_lean_file(lean_dir / "ProofOracleInvariants.lean")
    assert poi_audit.clean_proofs is True
    assert len(poi_audit.theorems) == 11

    if not _find_lake():
        pytest.skip("lake binary not installed")

    # 1. Auto-detected Shopify #4337770 candidate rejected in Lean 4 kernel
    shopify_cand = _base_valid_lean_candidate()
    shopify_cand.update(
        {
            "title": "Open Redirect and URL Authority Injection in Shopify\\Utils::getEmbeddedAppUrl() (CWE-601)",
            "description": "Offline PHP test shows helper constructs URL string.",
            "file_path": "src/Utils.php",
            "cwe": "CWE-601",
            "poc_transcript": "php -r 'echo Shopify\\Utils::getEmbeddedAppUrl();'",
        }
    )
    res_shop = verify_draft_quality_with_lean4(shopify_cand, lean_dir=lean_dir)
    assert res_shop["passed"] is False
    assert res_shop["kernel_checked"] is True
    assert "deprecated_sdk_or_asset" in res_shop["reasons"]
    assert "helper_returns_string_no_deployed_sink" in res_shop["reasons"]
    assert "unchained_open_redirect_ineligible" in res_shop["reasons"]

    # 2. Stale checkout rejected in Lean 4 kernel
    stale_cand = _base_valid_lean_candidate()
    stale_cand["target_synced_to_latest_upstream"] = False
    res_stale = verify_draft_quality_with_lean4(stale_cand, lean_dir=lean_dir)
    assert res_stale["passed"] is False
    assert res_stale["kernel_checked"] is True
    assert "stale_checkout_not_synced_to_latest" in res_stale["reasons"]

    # 3. Testing freeze rejected in Lean 4 kernel
    freeze_cand = _base_valid_lean_candidate()
    freeze_cand["is_program_testing_freeze_active"] = True
    res_frz = verify_draft_quality_with_lean4(freeze_cand, lean_dir=lean_dir)
    assert res_frz["passed"] is False
    assert res_frz["kernel_checked"] is True
    assert "program_testing_freeze_active" in res_frz["reasons"]

    # 4. Valid runtime candidate still passes Lean 4 kernel
    valid_facts = build_draft_gate_facts(_base_valid_lean_candidate())
    assert valid_facts["target_synced_to_latest_upstream"] is True
    res_ok = verify_draft_quality_with_lean4(_base_valid_lean_candidate(), lean_dir=lean_dir)
    assert res_ok["passed"] is True
    assert res_ok["kernel_checked"] is True
    assert res_ok["reasons"] == []


def test_autohunt_nested_targets_freeze_skip_hourly_sync_and_draft_cap(tmp_path: Path) -> None:
    # 1. Nested targets/<program>/<repo> discovery
    targets_root = tmp_path / "targets"
    repo_ibm = targets_root / "ibm" / "mcp-context-forge"
    repo_ibm.mkdir(parents=True)
    (repo_ibm / "pyproject.toml").write_text("[project]\nname='mcp-context-forge'\n", encoding="utf-8")
    discovered = _discover_target_repos([], str(targets_root))
    assert any(Path(p).name == "mcp-context-forge" for p in discovered)

    # 2. Active testing freeze skips `manulife` and selects `ibm`
    reports_root = tmp_path / "reports"
    rules_dir = reports_root / "rl_calibration"
    rules_dir.mkdir(parents=True)
    (rules_dir / "hackerone_email_rules.json").write_text(
        json.dumps(
            {
                "testing_freezes": [
                    {
                        "program_handle": "manulife",
                        "freeze_start_utc": "2020-01-01T00:00:00+00:00",
                        "freeze_end_utc": "2099-01-01T00:00:00+00:00",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    fake_clock = {"t": 1_798_120_000.0}
    rl_calls: List[float] = []

    def _fake_rl_sync(**kwargs: Any) -> Dict[str, Any]:
        rl_calls.append(fake_clock["t"])
        return {"status": "ok", "read_only": True, "priors": {}, "outcomes": []}

    cfg = Autonomous24x7Config(
        output_dir=str(reports_root / "autonomous_24x7"),
        hackerone_output_dir=str(reports_root / "hackerone"),
        programs=["manulife", "ibm"],
        targets_dir=str(targets_root),
        email_rule_sync_interval_sec=3600.0,
        max_total_local_drafts=2,
        cycle_interval_sec=0.0,
        max_cycles=5,
        dry_run=False,
    )
    reclaimer = MemoryReclaimer(
        memory_probe_fn=lambda: (64.0, 50.0, 24576.0),
        rss_probe_fn=lambda: 250.0,
        os_trim_fn=lambda: (True, "mock_trim"),
    )
    hunter = Autonomous24x7Hunter(
        cfg,
        memory_reclaimer=reclaimer,
        rl_sync_fn=_fake_rl_sync,
        repo_scan_fn=lambda **kw: {"verified_exploits": [], "deterministic_static_findings": []},
        clock_fn=lambda: fake_clock["t"],
    )
    assert hunter._get_eligible_open_programs() == ["ibm"]

    # Hourly sync throttle: cycle 1 runs, cycle 2 (+300s) uses cache, cycle 3 (+3700s) re-syncs
    r1 = hunter.run_once()
    assert r1["program_handle"] == "ibm"
    assert len(rl_calls) == 1
    fake_clock["t"] += 300.0
    r2 = hunter.run_once()
    assert r2["rl_sync_status"] == "cached_within_email_sync_interval"
    assert len(rl_calls) == 1
    fake_clock["t"] += 3400.0
    r3 = hunter.run_once()
    assert r3["rl_sync_status"] == "ok"
    assert len(rl_calls) == 2

    # 3. max_total_local_drafts cap stops run_forever cleanly
    h1_dir = reports_root / "hackerone"
    h1_dir.mkdir(parents=True, exist_ok=True)
    (h1_dir / "draft_1.md").write_text("# Draft 1\n", encoding="utf-8")
    (h1_dir / "draft_2.md").write_text("# Draft 2\n", encoding="utf-8")
    loop_res = hunter.run_forever()
    assert loop_res["status"] == "reached_max_total_local_drafts"
    assert loop_res["cycles_executed"] == 0


def test_cloudflare_4337681_offline_outbound_path_rewrite_across_gates_and_lean4(tmp_path: Path) -> None:
    ev = parse_gmail_h1_message(
        {
            "id": "msg-cf-4337681",
            "subject": "[cloudflare] #4337681: Path Traversal and Account-Scope Bypass in mcp-server-cloudflare fetchCloudflareApi",
            "from": '"cloudflare_security (via HackerOne)" <no-reply@hackerone.com>',
            "date": "Thu, 24 Dec 2026 16:59:13 +0000",
            "body": CLOUDFLARE_4337681_BODY,
        }
    )
    assert ev is not None
    assert ev.report_id == "4337681"
    assert ev.outcome_state == "not_applicable"
    assert "offline_outbound_url_rewrite_no_live_authz_impact" in ev.failure_tags
    assert ev.recommended_action == "enforce_live_api_authz_impact_proof"

    mail_json = tmp_path / "cf_email.json"
    mail_json.write_text(
        json.dumps(
            [
                {
                    "id": "msg-cf-4337681",
                    "subject": "[cloudflare] #4337681: Path Traversal and Account-Scope Bypass in mcp-server-cloudflare fetchCloudflareApi",
                    "from": "no-reply@hackerone.com",
                    "date": "Thu, 24 Dec 2026 16:59:13 +0000",
                    "body": CLOUDFLARE_4337681_BODY,
                }
            ]
        ),
        encoding="utf-8",
    )
    rep_dir = tmp_path / "reports"
    eng = GmailHackerOneRLFeedbackEngine(reports_dir=rep_dir)
    res = eng.sync_and_export(mail_source="json", mail_path=str(mail_json))
    assert res["status"] == "completed"
    rules = load_discovered_h1_email_rules(reports_dir=rep_dir)
    assert rules["active_rule_flags"]["enforce_live_api_authz_impact_proof"] is True
    assert res["dream_rsi_weight_adjustments"]["offline_outbound_path_rewrite_weight"] < 1.0

    cf_finding = {
        "rule_id": "MCP-OUTBOUND-TRAVERSAL",
        "title": "Path Traversal and Account-Scope Bypass in mcp-server-cloudflare fetchCloudflareApi (CWE-22 / CWE-863)",
        "description": "Offline tests show a tool argument changes the outbound API path using the connected credential.",
        "file_path": "packages/mcp-server-cloudflare/src/api.ts",
        "severity": "HIGH",
        "cwe": "CWE-22",
        "epistemic_status": "PROVEN_STATIC_INVARIANT",
        "poe_level": 2,
    }
    ps_block = ParserSpecVsSinkGate.evaluate(cf_finding, program_meta={"handle": "cloudflare"})
    assert ps_block.verdict == VERDICT_OFFLINE_OUTBOUND_PATH_NO_AUTHZ_IMPACT
    assert ps_block.is_bounty_eligible is False

    # Positive control: live API unauthorized write / cross-account proof passes
    cf_live = {
        **cf_finding,
        "epistemic_status": "PROVEN_RUNTIME",
        "poe_level": 3,
        "live_api_authz_bypass_verified": True,
        "poc_output": "HTTP/1.1 200 OK\nCross-account read confirmed from victim account.",
    }
    assert ParserSpecVsSinkGate.evaluate(cf_live, program_meta={"handle": "cloudflare"}).verdict != VERDICT_OFFLINE_OUTBOUND_PATH_NO_AUTHZ_IMPACT

    # Strict general vs hackerone scan_profile isolation (dropped_count == 0)
    gen = ScanAccuracyGate.apply_to_findings(
        [dict(cf_finding)],
        scan_profile="general",
        program_meta={"handle": "cloudflare"},
        skip_formal_papers=True,
        reports_dir=rep_dir,
    )
    assert gen["summary"]["dropped_count"] == 0
    assert gen["findings"][0]["hackerone_gates_applied"] is False
    assert gen["findings"][0]["accuracy_tier"] != TIER_HARDENING_OR_NON_BOUNDARY

    h1 = ScanAccuracyGate.apply_to_findings(
        [dict(cf_finding)],
        scan_profile="hackerone",
        program_meta={"handle": "cloudflare"},
        skip_formal_papers=True,
        reports_dir=rep_dir,
    )
    assert h1["summary"]["dropped_count"] == 0
    assert h1["findings"][0]["accuracy_tier"] == TIER_HARDENING_OR_NON_BOUNDARY
    assert "parser_sink:offline_outbound_path_rewrite_no_live_authz_impact" in h1["findings"][0]["scan_accuracy_gate"]["accuracy_flags"]

    # DraftTriager & HackerOnePorter signal exclusions
    tr = triage_draft_candidate(
        draft_id="D-CF-4337681",
        program_handle="cloudflare",
        rule_id="MCP-OUTBOUND-TRAVERSAL",
        title=cf_finding["title"],
        cwe="CWE-22",
        scanner="semgrep",
        file_path=cf_finding["file_path"],
        line_number=12,
        epistemic_status="PROVEN_STATIC_INVARIANT",
        submission_eligible=False,
        evidence="Offline unit test changed outbound URL path.",
        description=cf_finding["description"],
        reports_dir=rep_dir,
    )
    assert tr.is_rejected is True
    assert tr.reason_code == "offline_outbound_path_rewrite_no_live_authz_impact"
    assert check_hackerone_signal_exclusions(cf_finding, reports_dir=rep_dir) == "rejected_h1_offline_outbound_path_rewrite_no_live_authz_impact"

    # Lean 4 DraftQualityGate kernel rejection
    if _find_lake():
        cf_lean = _base_valid_lean_candidate()
        cf_lean.update(
            {
                "title": cf_finding["title"],
                "description": cf_finding["description"],
                "file_path": cf_finding["file_path"],
                "cwe": "CWE-22",
                "poc_transcript": "mock fetch captured https://api.cloudflare.com/client/v4/accounts/acct/../../zones",
            }
        )
        res_cf = verify_draft_quality_with_lean4(cf_lean, lean_dir=_lean_dir())
        assert res_cf["passed"] is False
        assert res_cf["kernel_checked"] is True
        assert "offline_outbound_path_rewrite_no_live_authz_impact" in res_cf["reasons"]


def test_git_origin_scope_matching_prevents_false_disqualification_and_blocks_owner_mismatch(tmp_path: Path) -> None:
    def _mk_git_repo(rel_path: str, origin_url: str, readme: str = "# Active Repo\n") -> Path:
        p = tmp_path / rel_path
        (p / ".git").mkdir(parents=True)
        (p / ".git" / "config").write_text(
            f'[core]\n\trepositoryformatversion = 0\n[remote "origin"]\n\turl = {origin_url}\n',
            encoding="utf-8",
        )
        (p / "README.md").write_text(readme, encoding="utf-8")
        return p

    aws_s2n = _mk_git_repo("aws_vdp/s2n-tls", "https://github.com/aws/s2n-tls")
    aws_mcp = _mk_git_repo("aws_vdp/awslabs-mcp", "https://github.com/awslabs/mcp.git")
    anth_sbx = _mk_git_repo("anthropic/sandbox-runtime", "https://github.com/anthropics/sandbox-runtime.git")
    evil_fork = _mk_git_repo("aws_vdp/s2n-tls-evil", "https://github.com/evilorg/s2n-tls.git")

    aws_meta = {
        "handle": "aws_vdp",
        "in_scope_repos": [
            "https://github.com/awslabs/mcp",
            "https://github.com/aws/s2n-tls",
        ],
    }
    anth_meta = {
        "handle": "anthropic",
        "in_scope_repos": ["https://github.com/anthropics/*"],
    }

    # Passing full Windows/OS path as target_repo (just like Autonomous24x7Hunter does!) MUST still match origin slug
    assert AssetScopeGate.is_evidence_tier_achievable(aws_meta, target_repo=str(aws_s2n), repo_path=aws_s2n)["achievable"] is True
    assert AssetScopeGate.is_evidence_tier_achievable(aws_meta, target_repo=str(aws_mcp), repo_path=aws_mcp)["achievable"] is True
    assert AssetScopeGate.is_evidence_tier_achievable(anth_meta, target_repo=str(anth_sbx), repo_path=anth_sbx)["achievable"] is True

    # Owner mismatch MUST fail closed even if repo leaf name matches `s2n-tls`!
    res_evil = AssetScopeGate.is_evidence_tier_achievable(aws_meta, target_repo=str(evil_fork), repo_path=evil_fork)
    assert res_evil["disqualified"] is True
    assert "asset_not_in_declared_scope" in res_evil["disqualification_reasons"]


def test_hardened_redirect_chain_backtick_poisoning_and_freeze_edge_cases(tmp_path: Path) -> None:
    # 1. Speculative / negated open-redirect prose MUST NOT bypass unchained open-redirect exclusion
    for sneaky_desc in (
        "Open redirect (CWE-601) is not chained with XSS or OAuth token theft.",
        "Open redirect (CWE-601) could potentially lead to SSRF or account takeover in theory.",
        "Open redirect (CWE-601) occurs near the OAuth callback route without proving token exfiltration.",
    ):
        verdict = AssetScopeGate.check_unchained_open_redirect_exclusion(
            {"title": "Open Redirect (CWE-601)", "cwe": "CWE-601", "description": sneaky_desc}
        )
        assert verdict is not None, f"Sneaky speculative/negated prose bypassed gate: {sneaky_desc!r}"

    # 2. evaluate_finding_scope_and_dos accepts reports_dir & normalizes hyphens/spaces in deprecated_components
    rules_dir = tmp_path / "reports" / "rl_calibration"
    rules_dir.mkdir(parents=True)
    (rules_dir / "hackerone_email_rules.json").write_text(
        json.dumps({"deprecated_components": ["Acme Go SDK"]}),
        encoding="utf-8",
    )
    scope_res = AssetScopeGate.evaluate_finding_scope_and_dos(
        {"title": "Bug in acme-go-sdk client", "file_path": "acme-go-sdk/client.go", "description": "Issue"},
        program_meta={"handle": "acme"},
        reports_dir=tmp_path / "reports",
    )
    assert scope_res["is_eligible"] is False
    assert scope_res["verdict"] == "OUT_OF_SCOPE_DEPRECATED_SDK"

    # 3. Generic backticks (`Location`, `CWE-601`) MUST NOT poison deprecated_components
    ev_bt = parse_gmail_h1_message(
        {
            "id": "m-bt-poison",
            "subject": "[Shopify] #4337770 closed as Informative",
            "from": "no-reply@hackerone.com",
            "date": "Thu, 24 Dec 2026 14:30:00 +0000",
            "body": (
                "We reviewed `Shopify\\Utils::getEmbeddedAppUrl()` in the deprecated Shopify PHP SDK. "
                "The `Location` header and `CWE-601` tag were mentioned in the report."
            ),
        }
    )
    assert ev_bt is not None
    low_comps = [c.lower() for c in ev_bt.deprecated_components]
    assert "location" not in low_comps
    assert "cwe-601" not in low_comps
    assert any("getembeddedappurl" in c for c in low_comps)

    # 4. Testing freeze parsing: IST (+05:30), ISO dates, "at", yearless start, and dateless fail-closed window
    frz_ist = parse_h1_testing_freeze_notice(
        {
            "id": "m-ist",
            "from": "no-reply@hackerone.com",
            "subject": "[acme_in] Testing Freeze Notice",
            "date": "Mon, 21 Dec 2026 10:00:00 +0000",
            "body": "We are observing a testing freeze from Dec 22, 2026 at 10:00AM IST through Jan 5, 2027 at 10:00AM IST.",
        }
    )
    assert frz_ist is not None
    assert frz_ist.freeze_start_utc.startswith("2026-12-22T04:30:00")
    assert frz_ist.freeze_end_utc.startswith("2027-01-05T04:30:00")

    frz_yearless = parse_h1_testing_freeze_notice(
        {
            "id": "m-yl",
            "from": "no-reply@hackerone.com",
            "subject": "[nordic_prog] Holiday Testing Freeze",
            "date": "Tue, 22 Dec 2026 10:00:00 +0000",
            "body": "Our program is observing a testing freeze from Dec 22 to Jan 7, 2027.",
        }
    )
    assert frz_yearless is not None
    assert frz_yearless.freeze_start_utc.startswith("2026-12-22")
    assert frz_yearless.freeze_end_utc.startswith("2027-01-07")

    dateless_rules = {
        "testing_freezes": [
            {
                "program_handle": "acme_dateless",
                "freeze_start_utc": "",
                "freeze_end_utc": "",
                "received_at": "Tue, 22 Dec 2026 12:00:00 +0000",
                "internal_date_ms": 0,
            }
        ]
    }
    assert is_program_in_testing_freeze(
        "acme_dateless",
        now=datetime(2026, 12, 25, 12, 0, tzinfo=timezone.utc),
        discovered_rules=dateless_rules,
    ) is not None
    assert is_program_in_testing_freeze(
        "acme_dateless",
        now=datetime(2027, 1, 20, 12, 0, tzinfo=timezone.utc),
        discovered_rules=dateless_rules,
    ) is None


def test_porter_blocks_testing_freeze_and_stale_checkout_via_lean4_gate(tmp_path: Path) -> None:
    rep_root = tmp_path / "reports"
    rules_dir = rep_root / "rl_calibration"
    rules_dir.mkdir(parents=True)
    (rules_dir / "hackerone_email_rules.json").write_text(
        json.dumps(
            {
                "testing_freezes": [
                    {
                        "program_handle": "manulife",
                        "freeze_start_utc": "2020-01-01T00:00:00+00:00",
                        "freeze_end_utc": "2099-01-01T00:00:00+00:00",
                        "summary": "Year-End Testing Freeze",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    porter = HackerOnePorter(output_dir=rep_root / "hackerone")
    frozen_res = porter.port_findings(
        [],
        program_handle="manulife",
        dry_run=True,
        _skip_pre_hunt_rl_sync=True,
    )
    assert frozen_res["status"] == "blocked_testing_freeze"
    assert frozen_res["eligible_drafts_count"] == 0

    # Stale checkout (`target_synced_to_latest_upstream=False`) blocked by Lean 4 DraftQualityGate inside port_findings
    stale_finding = {
        "rule_id": "SQLI-LIVE",
        "title": "Unauthenticated SQL Injection in Search Endpoint",
        "severity": "CRITICAL",
        "cwe": "CWE-89",
        "file_path": "app/search.py",
        "line_number": 42,
        "scanner": "LiveRuntimePoEVerifier",
        "evidence_lane": "VERIFIED_EXPLOIT",
        "poe_level": 3,
        "epistemic_status": EpistemicStatus.PROVEN_RUNTIME.value,
        "independent_oracles": ["poe_runtime_container_verifier"],
        "poc_verified_runtime": True,
        "verification_backend": "docker",
        "poc_transcript": "HTTP/1.1 200 OK\nSQLI_EXPLOIT_CONFIRMED",
        "taint_path": "req.args['q'] -> cursor.execute(q)",
        "attacker_entry_point": "GET /search?q=",
        "trust_boundary": "untrusted HTTP -> SQL DB",
        "sink_expression": "cursor.execute(q)",
        "evidence": "Verified runtime SQLi.",
        "description": "Unauthenticated remote SQLi across trust boundary.",
        "target_synced_to_latest_upstream": False,
    }
    stale_res = porter.port_findings(
        [stale_finding],
        program_handle="acme_open",
        dry_run=True,
        cash_tune=False,
        _skip_pre_hunt_rl_sync=True,
    )
    assert stale_res["eligible_drafts_count"] == 0
    assert any("stale_checkout_not_synced_to_latest" in str(r.get("reason") or "") for r in stale_res["rejected"])
