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


def test_dec2026_rails_servicenow_oppo_email_rules_and_rl_weights(tmp_path):
    from engine.gmail_h1_rl_ingester import GmailHackerOneRLFeedbackEngine, parse_gmail_h1_message

    ev_ghsa = parse_gmail_h1_message(
        {
            "id": "m_rails_ghsa",
            "threadId": "t_rails_ghsa",
            "from": '"flavorjones (via HackerOne)" <no-reply@hackerone.com>',
            "subject": "[rails] #4243825: ActionController::Parameters Strong Parameters Bypass",
            "body": "flavorjones closed your report #4243825 as Duplicate. We're closing this as a duplicate of GHSA-j8q8-8c9h-gmwv which we're tracking.",
        }
    )
    assert ev_ghsa is not None
    assert ev_ghsa.outcome_state == "duplicate"
    assert "public_upstream_github_issue_duplicate" in ev_ghsa.failure_tags
    assert "duplicate_congestion" in ev_ghsa.failure_tags

    ev_aj = parse_gmail_h1_message(
        {
            "id": "m_rails_aj",
            "threadId": "t_rails_aj",
            "from": '"flavorjones (via HackerOne)" <no-reply@hackerone.com>',
            "subject": "[rails] #4244496: ActiveJob::Serializers.deserialize",
            "body": (
                "flavorjones closed your report #4244496 as Duplicate. "
                "Thank you. We're closing this as a duplicate of #3757934 which was closed as not applicable. "
                "Active Job deserializes job arguments from the queue backend, which Rails treats as a trusted data store. "
                "Reaching this code path requires the ability to write crafted payloads to your queue, which is not a remote or default attack surface."
            ),
        }
    )
    assert ev_aj is not None
    assert ev_aj.outcome_state == "duplicate"
    assert "trusted_backend_datastore_not_boundary" in ev_aj.failure_tags
    assert ev_aj.recommended_action == "enforce_trusted_datastore_boundary_gate"

    ev_agentlab = parse_gmail_h1_message(
        {
            "id": "m_sn_agentlab",
            "threadId": "t_sn_agentlab",
            "from": '"h1_analyst_dhruva (via HackerOne)" <no-reply@hackerone.com>',
            "subject": "[servicenow-disclosure] #4244016: ServiceNow/AgentLab (Agent X-Ray): Stored XSS",
            "body": (
                "h1_analyst_dhruva closed your report #4244016 as Informative. "
                "Agent X-Ray is part of the open-source ServiceNow/AgentLab research project and runs on a researcher's own computer "
                "(by default only on localhost, with no login). It does not run on any in-scope ServiceNow domain."
            ),
        }
    )
    assert ev_agentlab is not None
    assert ev_agentlab.outcome_state == "informative"
    assert "open_source_repo_not_prod_infra" in ev_agentlab.failure_tags

    ev_oppo = parse_gmail_h1_message(
        {
            "id": "m_oppo_mit",
            "threadId": "t_oppo_mit",
            "from": '"h1_analyst_shawn (via HackerOne)" <no-reply@hackerone.com>',
            "subject": "[oppo_bbp] #4244573: Oplus game_opt Kernel Driver",
            "body": (
                "h1_analyst_shawn closed your report #4244573 as Informative. "
                "vsnprintf() in android15-6.6 returns zero without writing when the size argument exceeds INT_MAX, "
                "neutralizing the size_t underflow."
            ),
        }
    )
    assert ev_oppo is not None
    assert ev_oppo.outcome_state == "informative"
    assert "kernel_mitigation_or_bounded_primitive" in ev_oppo.failure_tags

    eng = GmailHackerOneRLFeedbackEngine(reports_dir=tmp_path)
    res = eng.sync_and_export(
        messages_override=[
            {
                "id": "m_rails_aj",
                "threadId": "t_rails_aj",
                "from": '"flavorjones (via HackerOne)" <no-reply@hackerone.com>',
                "subject": "[rails] #4244496: ActiveJob::Serializers.deserialize",
                "body": "flavorjones closed your report #4244496 as Duplicate. Rails treats as a trusted data store.",
            },
            {
                "id": "m_oppo_mit",
                "threadId": "t_oppo_mit",
                "from": '"h1_analyst_shawn (via HackerOne)" <no-reply@hackerone.com>',
                "subject": "[oppo_bbp] #4244573: Oplus game_opt",
                "body": "h1_analyst_shawn closed your report #4244573 as Informative. vsnprintf() returns zero when exceeding INT_MAX.",
            },
        ],
        offline=True,
    )
    adj = res["dream_rsi_weight_adjustments"]
    assert adj["trusted_datastore_weight"] == 0.6
    assert adj["kernel_mitigation_weight"] == 0.75


def test_parse_private_program_invitation_and_nda_isolation(tmp_path):
    from engine.gmail_h1_rl_ingester import (
        GmailHackerOneRLFeedbackEngine,
        parse_h1_private_invitation,
    )

    hrb_msg = {
        "id": "msg_hrb_01",
        "threadId": "th_hrb_01",
        "internalDate": "1797084114000",
        "from": "HackerOne <no-reply@hackerone.com>",
        "subject": "HRB Tax Group, Inc. has invited you to their HackerOne program",
        "date": "Sat, 12 Dec 2026 14:01:54 +0000",
        "body": (
            "Hi researcher,\n\n"
            "You have been invited to a private program by HRB Tax Group, Inc. (/hrblock).\n"
            "Act now! Your exclusive invite expires on Sat, Dec 26, 2026 @ 02:01PM.\n"
            "View invitation (https://hackerone.com/invitations/75642f35eee59a141d34e267795f4ec2)\n"
        ),
    }
    inv = parse_h1_private_invitation(hrb_msg)
    assert inv is not None
    assert inv.source_platform == "hackerone"
    assert inv.program_name == "HRB Tax Group, Inc."
    assert inv.program_handle == "hrblock"
    assert inv.invitation_url == "https://hackerone.com/invitations/75642f35eee59a141d34e267795f4ec2"
    assert "Dec 26, 2026" in inv.expires_at
    assert inv.nda_local_only is True

    # GitHub private repo collaborator invitation
    gh_msg = {
        "id": "msg_gh_01",
        "threadId": "th_gh_01",
        "internalDate": "1797084200000",
        "from": "GitHub <noreply@github.com>",
        "subject": "acme-sec invited you to acme/private-vault",
        "date": "Sat, 12 Dec 2026 14:03:20 +0000",
        "body": (
            "@acme-sec has invited you to collaborate on the acme/private-vault repository.\n"
            "https://github.com/acme/private-vault/invitations\n"
        ),
    }
    gh_inv = parse_h1_private_invitation(gh_msg)
    assert gh_inv is not None
    assert gh_inv.source_platform == "github"
    assert gh_inv.github_repos == ["acme/private-vault"]
    assert gh_inv.invitation_url == "https://github.com/acme/private-vault/invitations"

    # Spoofed third-party sender MUST be rejected
    spoof_msg = {
        "id": "msg_spoof_01",
        "from": "attacker@evil.example.com",
        "subject": "ACME has invited you to their HackerOne program",
        "body": "https://hackerone.com/invitations/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    }
    assert parse_h1_private_invitation(spoof_msg) is None

    # Syncing mixed invite + triage report keeps private invite STRICTLY out of OpenPipe ART RL JSONL
    triage_msg = {
        "id": "msg_triage_01",
        "threadId": "th_triage_01",
        "from": "ibm_sec (via HackerOne) <no-reply@hackerone.com>",
        "subject": "[ibm] #4243918: Verified boundary issue",
        "body": "ibm_sec changed the state of your report to Triaged.",
    }
    eng = GmailHackerOneRLFeedbackEngine(reports_dir=tmp_path)
    res1 = eng.sync_and_export(messages_override=[hrb_msg, gh_msg, triage_msg], offline=True)
    assert res1["status"] == "completed"
    assert res1["events_parsed"] == 1
    assert res1["private_invitations_count"] == 2
    assert res1["new_private_invitations_count"] == 2
    assert res1["art_jsonl_path"]
    art_text = (tmp_path / "art_trajectories" / res1["art_jsonl_path"].split("\\")[-1].split("/")[-1]).read_text(encoding="utf-8")
    assert "HRB Tax Group" not in art_text
    assert "hrblock" not in art_text
    assert "75642f35eee59a141d34e267795f4ec2" not in art_text
    assert "acme/private-vault" not in art_text

    # Re-running sync deduplicates previously seen private invitations
    res2 = eng.sync_and_export(messages_override=[hrb_msg, gh_msg, triage_msg], offline=True)
    assert res2["private_invitations_count"] == 2
    assert res2["new_private_invitations_count"] == 0

