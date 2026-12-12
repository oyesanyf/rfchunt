"""
Unit tests for HackerOne Signal Requirements, Signal Optimizer & Auto-Advance Gate
(`engine/signal_optimizer.py`).

Validates:
1. Program eligibility verdicts under the October 19, 2026 Signal Requirements policy:
   - Off (-1.0): freely qualified regardless of trial reports.
   - Strict (1.0) / Default (0.0) / Selective (3.0):
     - Unqualified + 0 trials -> SIGNAL_REQUIREMENT_UNMET -> AUTO_ADVANCE_NEXT_PROGRAM.
     - Unqualified + trials > 0 -> TRIAL_REPORT_CONSUMED.
     - Qualified outright (signal >= required) -> QUALIFIED_FREELY.
2. Auto-advance roster mechanics:
   - Automatically skips blocked programs (Vercel 1.0, Arc 3.0, Omarchy 0.0) and advances
     directly to an unlocked target (e.g. Common Codes / VDP) without manual friction.
3. Mathematical Signal Recovery delta (E[ΔSignal]) & strict recovery protection gate:
   - Blocks speculative/heuristic findings risking N/A or Informative outcomes.
   - Prioritizes PROVEN_RUNTIME independent oracles (+7.0 triage boost).
"""

from __future__ import annotations

import pytest

from engine.signal_optimizer import (
    AccountSignalState,
    CandidateSignalImpact,
    ProgramEligibilityVerdict,
    ProgramSignalSpec,
    SignalOptimizer,
)


def test_program_signal_eligibility_verdicts() -> None:
    # Account currently in recovery: "Still being determined", 0 trials left
    blocked_account = AccountSignalState(
        current_signal=None,
        is_determining=True,
        trial_reports_remaining=0,
        in_90_day_pause=True,
    )
    assert blocked_account.requires_signal_recovery is True

    # 1. Vercel: Strict 1.0 threshold -> Blocked with auto-advance action
    v_vercel = SignalOptimizer.evaluate_program_eligibility(
        ProgramSignalSpec(handle="vercel", name="Vercel", signal_required=1.0),
        blocked_account,
    )
    assert v_vercel.eligible is False
    assert v_vercel.verdict == "SIGNAL_REQUIREMENT_UNMET"
    assert v_vercel.action == "AUTO_ADVANCE_NEXT_PROGRAM"
    assert v_vercel.consumes_trial_report is False

    # 2. Common Codes: Signal requirement OFF (-1.0) -> Freely qualified
    v_cc = SignalOptimizer.evaluate_program_eligibility(
        ProgramSignalSpec(handle="common_codes", name="Common Codes", signal_required=-1.0),
        blocked_account,
    )
    assert v_cc.eligible is True
    assert v_cc.verdict == "QUALIFIED_FREELY"
    assert v_cc.action == "SUBMIT"
    assert v_cc.consumes_trial_report is False

    # 3. Account with 1 trial report remaining visiting Omarchy (0.0 threshold)
    trial_account = AccountSignalState(
        current_signal=None,
        is_determining=True,
        trial_reports_remaining=1,
    )
    v_omarchy = SignalOptimizer.evaluate_program_eligibility(
        ProgramSignalSpec(handle="omarchy", name="Omarchy", signal_required=0.0),
        trial_account,
    )
    assert v_omarchy.eligible is True
    assert v_omarchy.verdict == "TRIAL_REPORT_CONSUMED"
    assert v_omarchy.consumes_trial_report is True
    assert v_omarchy.remaining_trials_after == 0
    assert v_omarchy.action == "USE_TRIAL"

    # 4. Account with high signal (2.5) visiting Shopify (1.0 threshold)
    qualified_account = AccountSignalState(
        current_signal=2.5,
        is_determining=False,
        trial_reports_remaining=0,
    )
    v_shopify = SignalOptimizer.evaluate_program_eligibility(
        ProgramSignalSpec(handle="shopify", name="Shopify", signal_required=1.0),
        qualified_account,
    )
    assert v_shopify.eligible is True
    assert v_shopify.verdict == "QUALIFIED_FREELY"
    assert v_shopify.consumes_trial_report is False
    assert v_shopify.action == "SUBMIT"


def test_auto_advance_roster_skips_violations_to_next_eligible() -> None:
    # 0 trial reports, Signal undetermined
    account = AccountSignalState(
        current_signal=None,
        is_determining=True,
        trial_reports_remaining=0,
    )

    roster = [
        {"handle": "vercel", "name": "Vercel", "signal_required": 1.0},
        {"handle": "arc-bbp", "name": "Circle Arc", "signal_required": 3.0},
        {"handle": "omarchy", "name": "Omarchy", "signal_required": 0.0},
        {"handle": "northerntechhq", "name": "Northern.tech", "signal_required": 4.0},
        {"handle": "common_codes", "name": "Common Codes", "signal_required": -1.0},  # Unlocked
    ]

    selected, verdicts = SignalOptimizer.auto_advance_roster(roster, account)
    assert selected is not None
    assert selected["handle"] == "common_codes"

    # Verify first 4 were all logged as blocked auto-advance verdicts
    blocked_handles = [v.program_handle for v in verdicts if not v.eligible]
    assert blocked_handles == ["vercel", "arc-bbp", "omarchy", "northerntechhq"]
    assert verdicts[-1].program_handle == "common_codes"
    assert verdicts[-1].eligible is True


def test_signal_recovery_ranking_and_protection_gate() -> None:
    account = AccountSignalState(
        current_signal=None,
        is_determining=True,
        trial_reports_remaining=0,
    )

    findings = [
        # 1. Heuristic speculative finding (high N/A risk)
        {
            "draft_id": "HEURISTIC-01",
            "title": "Unverified query reflection",
            "epistemic_status": "UNRESOLVED",
            "poe_level": 1,
            "runtime_poe_verified": False,
        },
        # 2. Ruby drb trusted-client pattern (N/A disclaimer)
        {
            "draft_id": "DRB-01",
            "title": "DRb SSL hostname missing",
            "epistemic_status": "PROVEN_RUNTIME",
            "poe_level": 3,
            "runtime_poe_verified": True,
        },
        # 3. Verified runtime PoE container finding (Shopify #4234525 style)
        {
            "draft_id": "RUNTIME-POE-01",
            "title": "Host stack memory disclosure",
            "epistemic_status": "PROVEN_RUNTIME",
            "poe_level": 3,
            "runtime_poe_verified": True,
        },
    ]

    stride_verdicts = {
        "HEURISTIC-01": {"verdict": "CASH_GRADE_BOUNDARY_VIOLATION"},
        "DRB-01": {
            "verdict": "DOCUMENTED_AS_DESIGNED",
            "na_risk_disclaimer": "dRuby is for trusted client",
        },
        "RUNTIME-POE-01": {"verdict": "CASH_GRADE_BOUNDARY_VIOLATION"},
    }

    ranked = SignalOptimizer.rank_for_signal_recovery(
        findings,
        account,
        stride_verdicts=stride_verdicts,
    )

    # Top candidate MUST be RUNTIME-POE-01 with passed protection and positive expected delta
    assert ranked[0].draft_id == "RUNTIME-POE-01"
    assert ranked[0].signal_protection_passed is True
    assert ranked[0].p_valid >= 0.80
    assert ranked[0].expected_signal_delta > 5.0

    # DRB-01 and HEURISTIC-01 MUST fail protection gate in recovery mode
    drb_impact = next(r for r in ranked if r.draft_id == "DRB-01")
    assert drb_impact.signal_protection_passed is False
    assert drb_impact.p_na > 0.50

    heur_impact = next(r for r in ranked if r.draft_id == "HEURISTIC-01")
    assert heur_impact.signal_protection_passed is False


def test_submission_freeze_and_triage_recovery_simulation() -> None:
    # 1. Account with 4 N/A closures: 0 trials, Signal undetermined -> Freeze MUST be True
    damaged_account = AccountSignalState(
        current_signal=None,
        is_determining=True,
        trial_reports_remaining=0,
        closed_reports_last_365_days=4,
        net_points_last_365_days=-20.0,  # 4 * (-5.0)
        pending_triaged_count=7,  # e.g. 5 Rails + 2 Shopify
    )
    is_frozen, reason = SignalOptimizer.check_submission_freeze(damaged_account)
    assert is_frozen is True
    assert "SUBMISSION_FREEZE_ACTIVE" in reason

    # 2. Simulate 1 report triaged on Rails or Shopify (+7.0 points)
    recovered = SignalOptimizer.simulate_triage_recovery(damaged_account, triage_count=1)
    assert recovered.trial_reports_remaining == 3
    assert recovered.in_90_day_pause is False
    assert recovered.closed_reports_last_365_days == 5
    assert recovered.net_points_last_365_days == -13.0  # -20 + 7
    # Trials are now restored to 3
    is_frozen_after, _ = SignalOptimizer.check_submission_freeze(recovered)
    assert is_frozen_after is False

    # 3. Simulate 2 additional reports triaged (total 3 triaged)
    fully_recovered = SignalOptimizer.simulate_triage_recovery(recovered, triage_count=2)
    assert fully_recovered.trial_reports_remaining == 3
    assert fully_recovered.closed_reports_last_365_days == 7
    assert fully_recovered.net_points_last_365_days == 1.0  # -13 + 14 = +1.0
    assert fully_recovered.current_signal > 0.0


def test_signal_drop_detection_in_eligibility_db_and_account_hydration(tmp_path) -> None:
    from engine.program_eligibility_db import ProgramEligibilityDB

    db = ProgramEligibilityDB(db_path=tmp_path / "elig.sqlite3")
    st1 = db.update_account_state(signal_score=2.4, trial_reports_remaining=3, source="initial")
    assert st1.signal_score == pytest.approx(2.4)
    assert st1.previous_signal_score is None
    assert st1.signal_peak_score == pytest.approx(2.4)
    assert st1.signal_dropped is False

    # Signal drops from 2.4 -> 1.7 (still above 1.0, yet a real drop!)
    st2 = db.update_account_state(signal_score=1.7, source="after_informative")
    assert st2.signal_score == pytest.approx(1.7)
    assert st2.previous_signal_score == pytest.approx(2.4)
    assert st2.signal_peak_score == pytest.approx(2.4)
    assert st2.signal_delta == pytest.approx(-0.7)
    assert st2.signal_dropped is True

    hist = db.get_signal_history(limit=10)
    assert len(hist) == 2
    assert hist[0]["signal_score"] == pytest.approx(1.7)
    assert hist[0]["previous_signal_score"] == pytest.approx(2.4)
    assert hist[0]["delta"] == pytest.approx(-0.7)

    # Hydrate AccountSignalState from DB + RL state and verify needs_signal_lift triggers on drop
    acct = SignalOptimizer.build_account_state_from_sources(
        eligibility_db=db,
        rl_state={"outcome_counts": {"triaged": 6, "duplicate": 10, "informative": 5, "not_applicable": 1}},
    )
    assert acct.current_signal == pytest.approx(1.7)
    assert acct.previous_signal == pytest.approx(2.4)
    assert acct.peak_signal == pytest.approx(2.4)
    assert acct.signal_dropped is True
    assert acct.needs_signal_lift is True


def test_pick_tickets_for_signal_recovery_prioritizes_private_and_proven_triage_and_holds_risks() -> None:
    # Account just dropped from 0.80 -> 0.33 (needs Signal lift!)
    account = AccountSignalState(
        current_signal=0.33,
        previous_signal=0.80,
        peak_signal=0.80,
        is_determining=False,
        trial_reports_remaining=3,
        closed_reports_last_365_days=20,
        net_points_last_365_days=6.6,
    )

    program_stats = {
        "ibm": {"total": 4, "positive": 4, "informative": 0, "duplicate": 0, "not_applicable": 0},
        "ruby": {"total": 10, "positive": 0, "informative": 4, "duplicate": 0, "not_applicable": 5},
        "oppo_bbp": {"total": 20, "positive": 0, "informative": 15, "duplicate": 0, "not_applicable": 0},
    }
    program_eligibility = [
        {"handle": "kucoin_bbp", "status": "UNLOCKED", "signal_required": None, "resolved_count": 35, "first_response_hours": 18, "is_private": True},
        {"handle": "ibm", "status": "UNLOCKED", "signal_required": None, "resolved_count": 120, "is_vdp": True},
        {"handle": "cloudflare", "status": "UNLOCKED", "signal_required": None, "resolved_count": 3500, "offers_bounties": True},
        {"handle": "vercel", "status": "BLOCKED_SIGNAL", "signal_required": 1.0, "resolved_count": 400},
        {"handle": "ruby", "status": "UNLOCKED", "signal_required": None, "resolved_count": 200},
        {"handle": "oppo_bbp", "status": "UNLOCKED", "signal_required": None, "resolved_count": 500},
    ]

    tickets = [
        # 1. Clean PROVEN_RUNTIME Critical on accepted private program -> should be #1!
        {
            "draft_id": "PRIV-CRIT-01",
            "program_handle": "kucoin_bbp",
            "title": "Cross-Tenant Order Cancellation IDOR via Unscoped Account Token",
            "severity_rating": "critical",
            "state": "ready_to_submit",
            "epistemic_status": "PROVEN_RUNTIME",
            "poe_level": 3,
            "poc_verified_runtime": 1,
            "cash_ev_usd": 3500.0,
        },
        # 2. Clean PROVEN_RUNTIME High on IBM (4/4 triaged historical posterior + VDP) -> #2
        {
            "draft_id": "IBM-HIGH-02",
            "program_handle": "ibm",
            "title": "Server-Side JWT Signature Bypass in Federation Endpoint",
            "severity_rating": "high",
            "state": "ready_to_submit",
            "epistemic_status": "PROVEN_RUNTIME",
            "poe_level": 3,
            "poc_verified_runtime": 1,
            "cash_ev_usd": 0.0,
        },
        # 3. Clean PROVEN_RUNTIME High on crowded public Cloudflare -> #3 (still picked, below private/IBM)
        {
            "draft_id": "CF-HIGH-03",
            "program_handle": "cloudflare",
            "title": "Middleware Auth Header Bypass via Path Normalization Mismatch",
            "severity_rating": "high",
            "state": "ready_to_submit",
            "epistemic_status": "PROVEN_RUNTIME",
            "poe_level": 3,
            "poc_verified_runtime": 1,
            "cash_ev_usd": 5000.0,
        },
        # 4. Local-config env var finding -> MUST BE HELD (Informative risk like Anthropic #4295796)
        {
            "draft_id": "LOCAL-CFG-04",
            "program_handle": "kucoin_bbp",
            "title": "ANTHROPIC_BASE_URL local user setting redirects CLI logout token",
            "severity_rating": "high",
            "state": "ready_to_submit",
            "epistemic_status": "PROVEN_RUNTIME",
            "poe_level": 3,
            "poc_verified_runtime": 1,
        },
        # 5. High-N/A historical program (ruby: 5 N/A / 0 positive) -> MUST BE HELD in recovery mode
        {
            "draft_id": "RUBY-NA-05",
            "program_handle": "ruby",
            "title": "Bundled gem parser edge case in Net::HTTP",
            "severity_rating": "high",
            "state": "ready_to_submit",
            "epistemic_status": "PROVEN_RUNTIME",
            "poe_level": 3,
            "poc_verified_runtime": 1,
        },
        # 6. Signal-blocked program (vercel requires 1.0 > 0.33) -> MUST BE HELD
        {
            "draft_id": "VERCEL-BLK-06",
            "program_handle": "vercel",
            "title": "Cache poisoning via custom header",
            "severity_rating": "high",
            "state": "ready_to_submit",
            "epistemic_status": "PROVEN_RUNTIME",
            "poe_level": 3,
            "poc_verified_runtime": 1,
        },
        # 7. Unverified static-only candidate (poe_level=2, no runtime PoE) -> MUST BE HELD in recovery
        {
            "draft_id": "STATIC-ONLY-07",
            "program_handle": "kucoin_bbp",
            "title": "Potential SQL sink detected statically without runtime proof",
            "severity_rating": "high",
            "state": "draft_local",
            "epistemic_status": "PROVEN_STATIC_INVARIANT",
            "poe_level": 2,
            "poc_verified_runtime": 0,
        },
        # 8. OEM hardware target missing on-device logs -> MUST BE HELD
        {
            "draft_id": "OPPO-NO-LOG-08",
            "program_handle": "oppo_bbp",
            "title": "Kernel driver integer overflow in ioctl handler",
            "severity_rating": "high",
            "state": "ready_to_submit",
            "epistemic_status": "PROVEN_RUNTIME",
            "poe_level": 3,
            "poc_verified_runtime": 1,
        },
    ]

    plan = SignalOptimizer.pick_tickets_for_signal_recovery(
        tickets,
        account,
        program_stats=program_stats,
        program_eligibility=program_eligibility,
        private_program_handles=["kucoin_bbp"],
    )

    assert plan.recovery_active is True
    assert plan.dropped_count == 0
    assert len(plan.picked_tickets) + len(plan.held_tickets) == len(tickets)
    assert plan.reports_needed_for_target >= 1

    picked_ids = [p.draft_id for p in plan.picked_tickets]
    assert picked_ids == ["PRIV-CRIT-01", "IBM-HIGH-02", "CF-HIGH-03"]
    assert plan.picked_tickets[0].decision == "PICK_TO_RAISE_SIGNAL"
    assert plan.picked_tickets[0].projected_signal_lift > 0.0
    assert plan.picked_tickets[0].is_private_program is True
    assert plan.picked_tickets[0].recovery_priority_score > plan.picked_tickets[1].recovery_priority_score
    assert plan.picked_tickets[1].recovery_priority_score > plan.picked_tickets[2].recovery_priority_score

    held_by_id = {h.draft_id: h for h in plan.held_tickets}
    assert set(held_by_id.keys()) == {
        "LOCAL-CFG-04",
        "RUBY-NA-05",
        "VERCEL-BLK-06",
        "STATIC-ONLY-07",
        "OPPO-NO-LOG-08",
    }
    assert any("local_config_or_env_trust_boundary" in r for r in held_by_id["LOCAL-CFG-04"].hold_reasons)
    assert any("high_historical_rejection_program" in r for r in held_by_id["RUBY-NA-05"].hold_reasons)
    assert any("program_status_blocked_signal" in r for r in held_by_id["VERCEL-BLK-06"].hold_reasons)
    assert any("requires_runtime_poe_in_signal_recovery_mode" in r for r in held_by_id["STATIC-ONLY-07"].hold_reasons)
    assert any("oem_hardware_missing_device_logs" in r for r in held_by_id["OPPO-NO-LOG-08"].hold_reasons)

    # Recommended next programs should put private kucoin_bbp and proven ibm ahead of crowded cloudflare and exclude ruby/vercel
    rec_handles = [p["program_handle"] for p in plan.recommended_next_programs]
    assert "kucoin_bbp" in rec_handles
    assert "ibm" in rec_handles
    assert "vercel" not in rec_handles
    assert "ruby" not in rec_handles
    assert rec_handles.index("kucoin_bbp") < rec_handles.index("cloudflare")


def test_rank_submission_queue_switches_to_signal_recovery_on_drop() -> None:
    from engine.cash_bounty_tuner import rank_submission_queue

    # Crowded $5000 cash ticket vs Private/IBM +7 Signal-lifting ticket
    tickets = [
        {
            "draft_id": "BIG-CASH-CROWDED",
            "program_handle": "cloudflare",
            "title": "High-cash crowded public endpoint bypass",
            "severity_rating": "high",
            "state": "ready_to_submit",
            "poc_verified_runtime": 1,
            "cash_ev_usd": 5000.0,
        },
        {
            "draft_id": "SIGNAL-BUILDER-IBM",
            "program_handle": "ibm",
            "title": "Clean auth bypass in IBM service",
            "severity_rating": "high",
            "state": "ready_to_submit",
            "poc_verified_runtime": 1,
            "cash_ev_usd": 0.0,
        },
        {
            "draft_id": "RISKY-DOS",
            "program_handle": "ibm",
            "title": "Unamplified DoS via large JSON body",
            "severity_rating": "high",
            "state": "ready_to_submit",
            "poc_verified_runtime": 1,
            "cash_ev_usd": 9000.0,
        },
    ]

    # When Signal dropped (2.0 -> 1.2), IBM Signal-builder MUST overtake crowded $5000 & risky $9000 DoS!
    dropped_acct = AccountSignalState(
        current_signal=1.2,
        previous_signal=2.0,
        peak_signal=2.0,
        is_determining=False,
        trial_reports_remaining=3,
        closed_reports_last_365_days=15,
    )
    ranked = rank_submission_queue(
        tickets,
        account_state=dropped_acct,
        program_stats={"ibm": {"total": 4, "positive": 4, "informative": 0, "duplicate": 0, "not_applicable": 0}},
        program_eligibility=[
            {"handle": "ibm", "status": "UNLOCKED", "is_vdp": True, "resolved_count": 80},
            {"handle": "cloudflare", "status": "UNLOCKED", "offers_bounties": True, "resolved_count": 4000},
        ],
    )
    assert ranked[0]["draft_id"] == "SIGNAL-BUILDER-IBM"
    assert ranked[0]["signal_recovery_decision"] == "PICK_TO_RAISE_SIGNAL"
    assert ranked[-1]["draft_id"] == "RISKY-DOS"
    assert ranked[-1]["signal_recovery_decision"] == "HOLD_PROTECT_SIGNAL"
    assert len(ranked) == 3  # Lossless: zero tickets dropped!


def test_mcp_pick_signal_recovery_tickets_and_cli_flag(tmp_path) -> None:
    from engine.cli_parser import build_swarm_parser
    from engine.hackerone_porter import HackerOneReportDraft, HackerOneTicketStore
    from mcp_server import TerminatorMCPServer

    # 1. CLI flag parsing parity
    parser = build_swarm_parser()
    ns = parser.parse_args(["--hackerone-signal-recovery", "--hackerone-signal-score", "0.33", "--hackerone-previous-signal", "0.90"])
    assert ns.hackerone_signal_recovery is True
    assert ns.hackerone_signal_score == pytest.approx(0.33)
    assert ns.hackerone_previous_signal == pytest.approx(0.90)

    # 2. Seed SQLite ticket store and invoke MCP tool `pick_signal_recovery_tickets`
    out_dir = tmp_path / "reports"
    store = HackerOneTicketStore(db_path=str(out_dir / "hackerone" / "hackerone_tickets.db"))
    store.upsert_draft(
        HackerOneReportDraft(
            draft_id="MCP-SIG-01",
            fingerprint="fp-mcp-sig-01",
            program_handle="kucoin_bbp",
            submit_url="https://hackerone.com/kucoin_bbp/reports/new",
            title="Cross-account authorization bypass in withdrawal API",
            weakness_cwe="CWE-285",
            severity_rating="critical",
            asset_identifier="api.kucoin.com",
            evidence_lane="LANE_1_POC",
            poe_level=3,
            vulnerability_information="Verified cross-tenant authorization bypass.",
            impact="Unauthorized withdrawal across tenant boundary.",
            source_rule_id="AUTHZ-001",
            source_scanner="rfchunt",
            epistemic_status="PROVEN_RUNTIME",
            poc_verified_runtime=True,
            cash_ev_usd=4000.0,
        ),
        state="ready_to_submit",
        poc_verified_runtime=True,
        cash_ev_usd=4000.0,
    )
    store.upsert_draft(
        HackerOneReportDraft(
            draft_id="MCP-RISK-02",
            fingerprint="fp-mcp-risk-02",
            program_handle="kucoin_bbp",
            submit_url="https://hackerone.com/kucoin_bbp/reports/new",
            title="Missing HTTP security headers on marketing page",
            weakness_cwe="CWE-693",
            severity_rating="high",
            asset_identifier="www.kucoin.com",
            evidence_lane="LANE_1_POC",
            poe_level=3,
            vulnerability_information="Missing HTTP security headers.",
            impact="Informational hardening.",
            source_rule_id="HDR-001",
            source_scanner="rfchunt",
            epistemic_status="PROVEN_RUNTIME",
            poc_verified_runtime=True,
            cash_ev_usd=500.0,
        ),
        state="ready_to_submit",
        poc_verified_runtime=True,
        cash_ev_usd=500.0,
    )

    with TerminatorMCPServer(db_path=str(tmp_path / "mcp_sig.db")) as srv:
        res = srv._execute_tool(
            "pick_signal_recovery_tickets",
            {
                "signal_score": 0.33,
                "previous_signal": 0.90,
                "max_picks": 5,
                "output_dir": str(out_dir),
            },
        )
    assert res["status"] == "completed"
    assert res["recovery_active"] is True
    assert res["dropped_count"] == 0
    assert [p["draft_id"] for p in res["picked_tickets"]] == ["MCP-SIG-01"]
    assert [h["draft_id"] for h in res["held_tickets"]] == ["MCP-RISK-02"]


def test_post_ready_drafts_holds_risky_and_prioritizes_signal_lifter_on_drop(tmp_path) -> None:
    from engine.autonomous_24x7_hunter import Autonomous24x7Config, Autonomous24x7Hunter
    from engine.hackerone_porter import HackerOneCampaign, HackerOnePolicyRules, HackerOneReportDraft
    from engine.program_eligibility_db import ProgramEligibilityDB

    elig_path = tmp_path / "elig.sqlite3"
    elig_db = ProgramEligibilityDB(db_path=elig_path)
    elig_db.update_account_state(signal_score=2.0, trial_reports_remaining=3)
    elig_db.update_account_state(signal_score=1.1, trial_reports_remaining=3)  # Signal dropped!
    elig_db.upsert("kucoin_bbp", "UNLOCKED", notes="private program", bounty_max_usd=10000)
    elig_db.upsert("cloudflare", "UNLOCKED", bounty_max_usd=10000, scope_summary="3500 resolved")

    cfg = Autonomous24x7Config(
        output_dir=str(tmp_path / "auto24"),
        hackerone_output_dir=str(tmp_path / "h1"),
        dry_run=True,
        enable_auto_triage=False,
    )
    hunter = Autonomous24x7Hunter(cfg)

    camp_priv = HackerOneCampaign(handle="kucoin_bbp", name="KuCoin", url="https://hackerone.com/kucoin_bbp", submit_url="https://hackerone.com/kucoin_bbp/reports/new")
    camp_cf = HackerOneCampaign(handle="cloudflare", name="Cloudflare", url="https://hackerone.com/cloudflare", submit_url="https://hackerone.com/cloudflare/reports/new")
    rules_priv = HackerOnePolicyRules(
        program_handle="kucoin_bbp",
        automation_tier="in_scope_only_manual_verify",
        automated_scanning_prohibited=False,
    )
    rules_cf = HackerOnePolicyRules(
        program_handle="cloudflare",
        automation_tier="in_scope_only_manual_verify",
        automated_scanning_prohibited=False,
    )

    d_cf = HackerOneReportDraft(
        draft_id="D-CF-01",
        fingerprint="fp-cf-01",
        program_handle="cloudflare",
        submit_url=camp_cf.submit_url,
        title="Remote auth bypass in middleware router",
        weakness_cwe="CWE-287",
        severity_rating="high",
        asset_identifier="github.com/cloudflare/vinext",
        evidence_lane="LANE_1_POC",
        poe_level=3,
        vulnerability_information="## Reproduction Steps\nVerified runtime auth bypass.\n\n## Proof of Concept\nVerified live.\n\n## Remediation\nEnforce auth check.",
        impact="Bypasses middleware auth boundary.",
        source_rule_id="AUTH-1",
        source_scanner="rfchunt",
        epistemic_status="PROVEN_RUNTIME",
        poc_verified_runtime=True,
    )
    d_priv = HackerOneReportDraft(
        draft_id="D-PRIV-02",
        fingerprint="fp-priv-02",
        program_handle="kucoin_bbp",
        submit_url=camp_priv.submit_url,
        title="Cross-tenant account takeover via JWT signature bypass",
        weakness_cwe="CWE-347",
        severity_rating="critical",
        asset_identifier="api.kucoin.com",
        evidence_lane="LANE_1_POC",
        poe_level=3,
        vulnerability_information="## Reproduction Steps\nVerified runtime JWT bypass.\n\n## Proof of Concept\nVerified live.\n\n## Remediation\nVerify signature.",
        impact="Full cross-tenant account takeover.",
        source_rule_id="JWT-1",
        source_scanner="rfchunt",
        epistemic_status="PROVEN_RUNTIME",
        poc_verified_runtime=True,
    )
    d_risky = HackerOneReportDraft(
        draft_id="D-RISK-03",
        fingerprint="fp-risk-03",
        program_handle="kucoin_bbp",
        submit_url=camp_priv.submit_url,
        title="Local user setting ANTHROPIC_BASE_URL overrides endpoint",
        weakness_cwe="CWE-200",
        severity_rating="high",
        asset_identifier="cli",
        evidence_lane="LANE_1_POC",
        poe_level=3,
        vulnerability_information="## Reproduction Steps\nSet local user setting env var.",
        impact="Local user config only.",
        source_rule_id="CFG-1",
        source_scanner="rfchunt",
        epistemic_status="PROVEN_RUNTIME",
        poc_verified_runtime=True,
    )

    hunter._load_queued_cooldown_drafts = lambda **_kw: [  # type: ignore[method-assign]
        (d_cf, camp_cf, rules_cf),
        (d_risky, camp_priv, rules_priv),
        (d_priv, camp_priv, rules_priv),
    ]
    res = hunter.post_ready_drafts(
        dry_run=True,
        eligibility_db_path=elig_path,
        rl_state_path=tmp_path / "missing_rl.json",
    )
    plan = res["signal_recovery_plan"]
    assert plan is not None
    assert plan["recovery_active"] is True
    # Risky local-config draft MUST be held before submission
    assert any(b["draft_id"] == "D-RISK-03" and "signal_recovery_hold" in b["reason"] for b in res["blocked"])
    # Private Critical draft MUST be evaluated BEFORE crowded public Cloudflare draft!
    eval_ids = [e["draft_id"] for e in res["evaluated"]]
    assert eval_ids.index("D-PRIV-02") < eval_ids.index("D-CF-01")



