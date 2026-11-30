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
