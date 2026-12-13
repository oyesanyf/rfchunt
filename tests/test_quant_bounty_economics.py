"""
Unit & regression tests for RFCHunt Stochastic Control, Bayesian Bounty Economics &
Passive HAR Information-Theory Engine (`engine/quant_bounty_economics.py`) and
`HarThreatHunter` Stage 3B integration.
"""

from __future__ import annotations

from pathlib import Path

from engine.har_threat_hunter import HarThreatHunter
from engine.program_eligibility_db import ProgramEligibilityDB
from engine.quant_bounty_economics import (
    BayesianOutcomeModel,
    analyze_har_information_theory,
    build_quant_opportunity_brief,
    compute_exact_signal_cvar,
    compute_string_entropy_metrics,
    evaluate_submission_control,
    render_quant_opportunity_brief_markdown,
)


def test_bayesian_posterior_and_bellman_signal_cvar_barrier() -> None:
    # Weak PoE=1 static alert under Signal Recovery Mode (0.33 < 1.0) MUST NOT route to SUBMIT_PRIORITY
    weak_ctrl = evaluate_submission_control(
        draft_id="DRAFT-WEAK",
        program_handle="anthropic",
        severity_rating="high",
        poe_level=1,
        bounty_max_usd=15000.0,
        is_private=False,
        current_signal=0.33,
        closed_reports_count=58,
        program_stats={"positive": 0, "duplicate": 5, "informative": 4, "not_applicable": 1},
    )
    assert weak_ctrl.recovery_mode_active is True
    assert weak_ctrl.signal_barrier_passed is False
    assert weak_ctrl.action in ("UPGRADE_POC_BEFORE_SUBMIT", "HOLD_SIGNAL_BARRIER")
    assert weak_ctrl.action != "SUBMIT_PRIORITY"

    # Strong PoE=3 runtime-proven private-program finding with physics+Z3 passes barrier cleanly
    strong_ctrl = evaluate_submission_control(
        draft_id="DRAFT-STRONG",
        program_handle="kucoin_bbp",
        severity_rating="high",
        poe_level=3,
        bounty_max_usd=15000.0,
        is_private=True,
        physics_corroborated=True,
        z3_verified=True,
        current_signal=0.33,
        closed_reports_count=58,
    )
    assert strong_ctrl.signal_barrier_passed is True
    assert strong_ctrl.action == "SUBMIT_PRIORITY"
    assert strong_ctrl.expected_signal_delta > 0.0
    assert strong_ctrl.expected_cash_usd > 2000.0

    # Non-boundary local config finding ALWAYS routes to hardening PR
    non_b = evaluate_submission_control(
        draft_id="DRAFT-LOCAL",
        program_handle="ibm",
        poe_level=3,
        stride_boundary_crossed=False,
        current_signal=0.33,
    )
    assert non_b.action == "ROUTE_HARDENING_PR"

    # Exact CVaR sanity: higher N/A probability strictly worsens CVaR_95
    p_safe = BayesianOutcomeModel.estimate_posterior(poe_level=3, is_private=True, z3_verified=True)
    p_risky = BayesianOutcomeModel.estimate_posterior(poe_level=1, is_private=False)
    _, cvar_safe, _ = compute_exact_signal_cvar(p_safe, current_signal=0.33, closed_reports_count=58)
    _, cvar_risky, _ = compute_exact_signal_cvar(p_risky, current_signal=0.33, closed_reports_count=58)
    assert cvar_risky < cvar_safe


def test_passive_har_information_theory_and_har_hunter_integration(tmp_path: Path) -> None:
    # Weak numeric token entropy check
    weak_em = compute_string_entropy_metrics("100042")
    strong_em = compute_string_entropy_metrics("a9F3kL8mQ2vR7xZ1pW5nB0cD4eG6hJ8k")
    assert weak_em["shannon_total_bits"] < 20.0
    assert strong_em["shannon_total_bits"] > 120.0

    # Construct HAR 1.2 archive triggering all 3 passive info-theory detectors:
    #   1. Weak numeric session/reset token
    #   2. Sibling unauthenticated API endpoint (3 auth siblings + 1 unauth sibling)
    #   3. Cross-entity PII exposure (multiple user_ids + email/balance)
    har_doc = {
        "log": {
            "version": "1.2",
            "entries": [
                {
                    "request": {
                        "method": "GET",
                        "url": "https://api.example-priv.com/api/v1/profile",
                        "headers": [{"name": "Authorization", "value": "Bearer tok_1"}],
                    },
                    "response": {
                        "status": 200,
                        "headers": [{"name": "Set-Cookie", "value": "session_id=100042; Path=/"}],
                        "content": {"mimeType": "application/json", "text": '{"user_id":"u1","name":"Alice"}'},
                    },
                },
                {
                    "request": {
                        "method": "GET",
                        "url": "https://api.example-priv.com/api/v1/orders",
                        "headers": [{"name": "Authorization", "value": "Bearer tok_1"}],
                    },
                    "response": {
                        "status": 200,
                        "headers": [],
                        "content": {"mimeType": "application/json", "text": '{"orders":[1,2,3],"count":3}'},
                    },
                },
                {
                    "request": {
                        "method": "POST",
                        "url": "https://api.example-priv.com/api/v1/settings",
                        "headers": [{"name": "Authorization", "value": "Bearer tok_1"}],
                    },
                    "response": {
                        "status": 200,
                        "headers": [],
                        "content": {"mimeType": "application/json", "text": '{"updated":true,"ok":1}'},
                    },
                },
                {
                    "request": {
                        "method": "GET",
                        "url": "https://api.example-priv.com/api/v1/internal_export",
                        "headers": [],
                    },
                    "response": {
                        "status": 200,
                        "headers": [],
                        "content": {
                            "mimeType": "application/json",
                            "text": (
                                '{"items":['
                                '{"user_id":"u101","email":"alice@example.com","balance":"5000.00"},'
                                '{"user_id":"u102","email":"bob@example.com","balance":"9200.00"}'
                                ']}'
                            ),
                        },
                    },
                },
            ],
        }
    }

    it_findings = analyze_har_information_theory(har_doc["log"]["entries"], source_label="priv.har")
    rids = {f["rule_id"] for f in it_findings}
    assert "HAR-INFO-WEAK-TOKEN-ENTROPY" in rids
    assert "HAR-INFO-SIBLING-UNAUTH-ENDPOINT" in rids
    assert "HAR-INFO-CROSS-OBJECT-EXPOSURE" in rids

    # End-to-end integration inside HarThreatHunter (lossless dropped_count == 0)
    hunter = HarThreatHunter(reports_dir=str(tmp_path / "har_rep"), scan_profile="general", enable_rea=False, enable_llm=False)
    h_res = hunter.analyze_har_dict(har_doc, source_label="priv.har", write_reports=False)
    assert h_res["info_theory_findings_count"] >= 3
    assert h_res["accounting_proof"]["dropped_count"] == 0


def test_quant_opportunity_brief_dual_track_rendering(tmp_path: Path) -> None:
    elig_p = tmp_path / "elig_q.sqlite3"
    db = ProgramEligibilityDB(db_path=elig_p)
    db.upsert("ibm", "UNLOCKED", is_vdp=True, offers_bounties=False, in_scope_repos=["https://github.com/IBM/mcp-composer"])
    db.upsert("kucoin_bbp", "UNLOCKED", is_vdp=False, offers_bounties=True, bounty_max_usd=15000, notes="Private invite")

    brief = build_quant_opportunity_brief(
        eligibility_db=db,
        rl_state={"program_stats": {"ibm": {"positive": 4, "not_applicable": 0, "total": 4}}},
        current_signal=0.33,
        closed_reports_count=58,
        private_program_handles=["kucoin_bbp"],
        har_watch_dirs=[str(tmp_path / "har")],
    )
    assert brief["signal_state"]["recovery_mode_active"] is True
    assert brief["signal_state"]["triaged_reports_to_unlock_signal_1"] >= 1
    assert any(p["handle"] == "ibm" for p in brief["track_a_automated_oss"])
    assert any(p["program_handle"] == "kucoin_bbp" for p in brief["track_b_private_har_manual"])

    md = render_quant_opportunity_brief_markdown(brief)
    assert "## Track A" in md and "## Track B" in md and "kucoin_bbp" in md
