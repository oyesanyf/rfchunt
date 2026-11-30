"""
tests/test_gmail_h1_rl_ingester.py

Unit tests verifying dynamic Gmail -> HackerOne triage feedback ingestion,
failure taxonomy rules, and RL policy calibration adjustments.
"""

from engine.gmail_h1_rl_ingester import (
    classify_h1_email_outcome,
    parse_gmail_h1_message,
    OUTCOME_REWARDS,
)


def test_classify_bundled_gem_out_of_scope():
    subject = "[ruby] #4243840: Net::SMTP#tlsconnect Omits Hostname Verification"
    body = (
        "hsbt closed your report #4243840 as N/A.\n"
        "net-smtp is a bundled gem, and as stated in our policy at https://hackerone.com/ruby, "
        "bundled gems are outside the scope of this program and reports about them are not accepted here. "
        "Please submit it to https://github.com/ruby/net-smtp/security/advisories/new instead."
    )
    outcome, bounty_usd, reward, quarantined, failure_tags = classify_h1_email_outcome(subject, body)
    assert outcome == "not_applicable"
    assert reward == OUTCOME_REWARDS["not_applicable"]
    assert "bundled_gem_out_of_scope" in failure_tags

    event = parse_gmail_h1_message({
        "id": "msg_smtp_01",
        "threadId": "th_smtp_01",
        "from": "hsbt (via HackerOne) <no-reply@hackerone.com>",
        "subject": subject,
        "body": body,
    })
    assert event is not None
    assert event.recommended_action == "enforce_bundled_gem_scope_gate"


def test_classify_open_source_repo_not_prod_infra():
    subject = "[servicenow-disclosure] #4244478: ServiceNow/TapeAgents: Unsafe pickle.loads IPC"
    body = (
        "h1_analyst_shawn closed your report #4244478 as Informative.\n"
        "The vulnerabilities identified target ServiceNow/TapeAgents, an open-source developer framework "
        "hosted on GitHub, and do not affect any ServiceNow-operated production infrastructure, platform services, "
        "or customer-facing assets within scope. Requires local user access on the same host or self-hosted deployment. "
        "No evidence of unauthorized access to production data."
    )
    outcome, bounty_usd, reward, quarantined, failure_tags = classify_h1_email_outcome(subject, body)
    assert outcome == "informative"
    assert reward == OUTCOME_REWARDS["informative"]
    assert "open_source_repo_not_prod_infra" in failure_tags

    event = parse_gmail_h1_message({
        "id": "msg_tape_01",
        "threadId": "th_tape_01",
        "from": "h1_analyst_shawn (via HackerOne) <no-reply@hackerone.com>",
        "subject": subject,
        "body": body,
    })
    assert event is not None
    assert event.recommended_action == "enforce_prod_infra_asset_gate"


def test_classify_spec_hardening_not_vulnerability():
    subject = "[ruby] #4246037: Net::HTTP RFC 9110/9112 Framing Flaws"
    body = (
        "mame closed your report #4246037 as Informative.\n"
        "Net::HTTP does not guarantee validation of header names given by the application; "
        "we may accept it as hardening, but not as a vulnerability. "
        "I confirmed that nginx and HAProxy reject them. Handle them as regular bugs."
    )
    outcome, bounty_usd, reward, quarantined, failure_tags = classify_h1_email_outcome(subject, body)
    assert outcome == "informative"
    assert "spec_hardening_not_vulnerability" in failure_tags
    assert "proxy_rejects_malformed_response" in failure_tags

    event = parse_gmail_h1_message({
        "id": "msg_http_01",
        "threadId": "th_http_01",
        "from": "mame (via HackerOne) <no-reply@hackerone.com>",
        "subject": subject,
        "body": body,
    })
    assert event is not None
    assert event.recommended_action == "enforce_exploit_sink_gate"


def test_classify_sdk_token_leak_in_scope():
    subject = "[anthropic] #4244063: anthropic-sdk-go: Token Leak"
    body = (
        "claudesec-h1 changed the state of your report to Triaged.\n"
        "Changed the scope from github.com/anthropics to API & SDKs."
    )
    outcome, bounty_usd, reward, quarantined, failure_tags = classify_h1_email_outcome(subject, body)
    assert outcome == "triaged"
    assert reward == OUTCOME_REWARDS["triaged"]

    event = parse_gmail_h1_message({
        "id": "msg_sdk_01",
        "threadId": "th_sdk_01",
        "from": "claudesec-h1 (via HackerOne) <no-reply@hackerone.com>",
        "subject": subject,
        "body": body,
    })
    assert event is not None
    assert event.recommended_action == "reinforce_positive_archetype"


def test_asset_scope_gate_blocks_ruby_bundled_gems_and_routes_to_ghsa(tmp_path):
    from engine.asset_scope_gate import AssetScopeGate

    gem_repo = tmp_path / "net-smtp"
    gem_repo.mkdir()
    (gem_repo / "README.md").write_text("# net-smtp\nSimple Mail Transfer Protocol client library.\n", encoding="utf-8")

    # 1. evaluate_asset blocks bundled gem for HackerOne `ruby`
    asset_v = AssetScopeGate.evaluate_asset(gem_repo, {"handle": "ruby"}, github_repo="ruby/net-smtp")
    assert asset_v.in_scope is False
    assert asset_v.verdict == "ASSET_BUNDLED_GEM_OUT_OF_SCOPE"
    assert "https://github.com/ruby/net-smtp/security/advisories/new" in asset_v.rationale

    # 2. evaluate_finding_scope_and_dos blocks Net::SMTP even with TLS security impact
    finding = {
        "rule_id": "TLS-001",
        "title": "Net::SMTP#tlsconnect Omits Hostname Verification for Caller-Supplied SSLContext",
        "file_path": "lib/net/smtp.rb",
        "severity": "HIGH",
        "cwe": "CWE-297",
    }
    res = AssetScopeGate.evaluate_finding_scope_and_dos(finding, {"handle": "ruby"})
    assert res["is_eligible"] is False
    assert res["verdict"] == "OUT_OF_SCOPE_BUNDLED_GEM"
    assert res["matched_gem"] == "net-smtp"
    assert res["upstream_advisory_url"] == "https://github.com/ruby/net-smtp/security/advisories/new"
    assert res["recommended_action"] == "upstream_github_security_advisory"

    # 3. Core Ruby C-runtime finding MUST remain eligible (no false-positive blocking)
    core_finding = {
        "rule_id": "RUBY-VM-001",
        "title": "Heap buffer overflow in Ruby vm_exec_core",
        "file_path": "vm_insnhelper.c",
        "severity": "HIGH",
        "cwe": "CWE-787",
    }
    core_res = AssetScopeGate.evaluate_finding_scope_and_dos(core_finding, {"handle": "ruby"})
    assert core_res["is_eligible"] is True
    assert core_res["verdict"] == "QUALIFIED_SCOPE"


def test_scan_accuracy_gate_and_h1_porter_enforce_bundled_gem_and_oss_rules():
    from engine.epistemic_state import EpistemicStatus
    from engine.hackerone_porter import filter_eligible_findings
    from engine.scan_accuracy_gate import ScanAccuracyGate, TIER_HARDENING_OR_NON_BOUNDARY

    # Even with Level 3 runtime PoE, a Ruby bundled gem MUST NOT pass into HackerOne `ruby`
    smtp_finding = {
        "rule_id": "TLS-SMTP-001",
        "title": "Net::SMTP#tlsconnect Omits Hostname Verification for Caller-Supplied SSLContext",
        "description": "Missing post_connection_check in lib/net/smtp.rb allows MITM.",
        "file_path": "lib/net/smtp.rb",
        "line_number": 584,
        "severity": "high",
        "cwe": "CWE-297",
        "poe_level": 3,
        "poc_verified_runtime": 1,
        "runtime_poe_verified": True,
        "epistemic_status": EpistemicStatus.PROVEN_RUNTIME.value,
        "poc_output": "HTTP/1.1 200 OK\r\nTLS MITM verified",
        "evidence": "Verified MITM with mismatched CN certificate",
        "independent_oracles": ["runtime_poe_container"],
    }

    # ScanAccuracyGate lossless evaluation
    out = ScanAccuracyGate.apply_to_findings([smtp_finding], program_meta={"handle": "ruby"})
    assert out["summary"]["dropped_count"] == 0
    enriched = out["findings"][0]
    assert enriched["accuracy_tier"] == TIER_HARDENING_OR_NON_BOUNDARY
    assert enriched["scan_accuracy_gate"]["recommended_action"] == "upstream_github_security_advisory"
    assert enriched["upstream_advisory_url"] == "https://github.com/ruby/net-smtp/security/advisories/new"
    assert "scope:bundled_gem_out_of_scope:net-smtp" in enriched["scan_accuracy_gate"]["accuracy_flags"]

    # HackerOne Porter hard-block before drafting/submission
    eligible, rejected = filter_eligible_findings([smtp_finding], program_handle="ruby")
    assert eligible == []
    assert len(rejected) == 1
    assert rejected[0]["reason"] == "rejected_h1_bundled_gem_out_of_scope_net_smtp"

    # ServiceNow/TapeAgents OSS dev framework local IPC blocked for enterprise BBP
    oss_finding = {
        "rule_id": "IPC-001",
        "title": "ServiceNow/TapeAgents: Unsafe pickle.loads IPC Over /tmp Sockets & Unauthenticated EnvironmentServer",
        "description": "Local user can send pickled payload over /tmp socket in TapeAgents.",
        "file_path": "tapeagents/remote_environment.py",
        "line_number": 42,
        "severity": "high",
        "cwe": "CWE-502",
        "poe_level": 3,
        "poc_verified_runtime": 1,
        "runtime_poe_verified": True,
        "epistemic_status": EpistemicStatus.PROVEN_RUNTIME.value,
        "evidence": "Local /tmp socket deserialization verified",
        "independent_oracles": ["runtime_poe_container"],
    }
    el2, rej2 = filter_eligible_findings([oss_finding], program_handle="servicenow-disclosure")
    assert el2 == []
    assert len(rej2) == 1
    assert rej2[0]["reason"] == "rejected_h1_oss_dev_framework_not_prod_infra"


def test_dynamic_rl_weights_include_bundled_gem_oss_and_spec_hardening(tmp_path):
    from engine.gmail_h1_rl_ingester import GmailHackerOneRLFeedbackEngine

    eng = GmailHackerOneRLFeedbackEngine(reports_dir=tmp_path)
    res = eng.sync_and_export(
        messages_override=[
            {
                "id": "m_gem_1",
                "threadId": "t_gem_1",
                "from": "hsbt (via HackerOne) <no-reply@hackerone.com>",
                "subject": "[ruby] #4243840: Net::SMTP#tlsconnect",
                "body": "hsbt closed your report #4243840 as N/A. net-smtp is a bundled gem outside the scope.",
            },
            {
                "id": "m_oss_1",
                "threadId": "t_oss_1",
                "from": "h1_analyst_shawn (via HackerOne) <no-reply@hackerone.com>",
                "subject": "[servicenow-disclosure] #4244478: TapeAgents",
                "body": "closed your report as Informative. open-source developer framework do not affect any production infrastructure.",
            },
        ],
        offline=True,
    )
    assert res["status"] == "completed"
    assert res["outcome_counts"]["not_applicable"] == 1
    assert res["outcome_counts"]["informative"] == 1
    adj = res["dream_rsi_weight_adjustments"]
    assert adj["bundled_gem_weight"] == 0.5
    assert adj["oss_non_prod_weight"] == 0.65
    assert adj["spec_hardening_weight"] == 1.0
