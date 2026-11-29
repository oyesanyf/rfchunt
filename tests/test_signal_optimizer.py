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

