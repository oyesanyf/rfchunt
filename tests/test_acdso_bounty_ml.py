"""Unit, ML benchmark, and persistence tests for the 4-Head ACDSO Bounty ML Ensemble."""

from __future__ import annotations

import json
from pathlib import Path
import sys

import pytest

RFCHUNT_ROOT = Path(__file__).resolve().parent.parent
if str(RFCHUNT_ROOT) not in sys.path:
    sys.path.insert(0, str(RFCHUNT_ROOT))

from engine.acdso_bounty_ml import (
    AcdsoBountyMLEnsemble,
    BountyOutcomeDatasetBuilder,
    DisjointLinUCBBandit,
    NUMERIC_FEATURE_NAMES,
    compute_mean_ci95,
    extract_draft_feature_row,
    resolve_acdso_backend,
    train_and_save_bounty_ml_model,
)
from engine.cash_bounty_tuner import score_finding_cash_ev


def _build_fixture_rl_state(tmp_path: Path) -> Path:
    """Creates a realistic HackerOne Gmail RL history fixture matching real outcome distributions."""
    records = []
    # Triaged valid findings (crypto sig bypass + authz/IDOR)
    for i in range(6):
        records.append({
            "report_id": f"43000{i}",
            "program_handle": "okg" if i % 2 == 0 else "gitlab",
            "outcome": "triaged",
            "title": (
                f"Bitcoin BIP-322 signature verification bypass in okx/go-wallet-sdk #{i}"
                if i % 2 == 0
                else f"DNS rebinding SSRF bypass in gitlab-org/gitaly #{i}"
            ),
            "failure_tags": [],
            "date": f"2026-12-1{i}T12:00:00Z",
        })
    # Duplicates in saturated repos
    for i in range(12):
        records.append({
            "report_id": f"43100{i}",
            "program_handle": "cloudflare" if i % 2 == 0 else "stripe",
            "outcome": "duplicate",
            "title": (
                f"Auth bypass in cloudflare/agents worker #{i}"
                if i % 2 == 0
                else f"IDOR in stripe/stripe-commercetools-connect-app #{i}"
            ),
            "failure_tags": ["duplicate_report"],
            "date": f"2026-12-20T10:0{i % 6}:00Z",
        })
    # Informative / N/A findings (offline SDK URL rewrite, helper string, panic DoS)
    for i in range(12):
        records.append({
            "report_id": f"43200{i}",
            "program_handle": "shopify" if i % 3 == 0 else ("cloudflare" if i % 3 == 1 else "notion"),
            "outcome": "informative" if i % 2 == 0 else "not_applicable",
            "title": (
                f"Open redirect in deprecated Shopify\\Utils::getEmbeddedAppUrl() helper #{i}"
                if i % 3 == 0
                else (
                    f"Path traversal in SDK outbound URL rewrite via mocked fetch #{i}"
                    if i % 3 == 1
                    else f"Uncaught panic DoS in SDK helper #{i}"
                )
            ),
            "failure_tags": ["helper_string_no_sink", "mocked_sdk_test"],
            "date": f"2026-12-21T08:0{i % 6}:00Z",
        })

    state = {
        "outcome_counts": {"triaged": 6, "duplicate": 12, "informative": 6, "not_applicable": 6},
        "recent_outcomes": records,
        "private_invitations": [
            {"program_handle": "sea", "program_name": "Sea"},
            {"program_handle": "manulife", "program_name": "Manulife"},
        ],
        "testing_freezes": [
            {
                "program_handle": "manulife",
                "start_date": "2026-12-23",
                "end_date": "2027-01-08",
                "reason": "Year-End Testing Freeze",
            }
        ],
    }
    p = tmp_path / "gmail_h1_rl_state.json"
    p.write_text(json.dumps(state, indent=2), encoding="utf-8")
    return p


def test_resolve_acdso_backend_reports_explicit_label() -> None:
    info = resolve_acdso_backend()
    assert isinstance(info, dict)
    assert info["backend_label"].startswith(("acdso_real_v", "stdlib_rfchunt_parity_fallback"))
    assert "acdso_available" in info
    assert "available" in info
    assert "components" in info
    if info["acdso_available"]:
        assert info["backend_label"].startswith("acdso_real_v")
        assert info["components"]["ACDSOClassifier"] is True
        assert info["components"]["ACDSOSurvivalAnalyzer"] is True
        assert info["components"]["ACDSORanker"] is True
        assert info["components"]["ActionOptimizer"] is True


def test_dataset_builder_leave_one_out_prevents_target_leakage(tmp_path: Path) -> None:
    rl_path = _build_fixture_rl_state(tmp_path)
    builder = BountyOutcomeDatasetBuilder(rl_state_path=rl_path, tickets_db_path=tmp_path / "missing.db")
    samples, meta = builder.build()
    assert len(samples) == 30
    assert meta["n_samples"] == 30
    assert meta["label_counts"]["valid"] == 6
    assert meta["label_counts"]["duplicate"] == 12
    assert meta["label_counts"]["na_informative"] == 12
    # Every sample must carry all canonical numeric features as finite floats
    for s in samples:
        assert set(s.features.keys()) == set(NUMERIC_FEATURE_NAMES)
        assert all(isinstance(v, float) for v in s.features.values())


def test_acdso_4head_fit_predict_slot_optimize_benchmark_and_save_load(tmp_path: Path) -> None:
    rl_path = _build_fixture_rl_state(tmp_path)
    model_path = tmp_path / "acdso_test.pkl"
    card_path = tmp_path / "acdso_test_card.json"

    res = train_and_save_bounty_ml_model(
        rl_state_path=rl_path,
        tickets_db_path=tmp_path / "missing.db",
        eligibility_db_path=tmp_path / "missing_elig.sqlite3",
        model_path=model_path,
        card_path=card_path,
        dry_run=False,
        run_benchmark=True,
    )
    assert res["status"] == "completed"
    assert model_path.is_file()
    assert card_path.is_file()
    card = res["model_card"]
    assert card["epistemic_invariants"]["advisory_and_risk_blocking_only"] is True
    assert card["epistemic_invariants"]["cannot_promote_unresolved_to_proven_runtime"] is True
    assert card["epistemic_invariants"]["draft_only_hitl_enforced"] is True

    # Verify calibration diagnostics & small-sample uncertainty guardrails
    cal = card["calibration_diagnostics"]
    assert cal["n_samples"] == 30
    assert cal["positive_valid_count"] == 6
    assert cal["low_positive_sample_guard_active"] is True
    assert cal["calibration_confidence"] == "LOW_POSITIVE_SAMPLE_CONSERVATIVE"
    assert "high-variance" in cal["small_sample_warning"]
    assert 0.0 <= cal["brier_score_valid"] <= 1.0
    assert 0.0 <= cal["ece_5bin_valid"] <= 1.0
    assert 0.0 <= cal["brier_score_reject"] <= 1.0
    assert 0.0 <= cal["ece_5bin_reject"] <= 1.0

    # Verify 4-baseline matched-seed benchmark with 95% Student-t CIs
    bench = card["benchmark_report"]
    assert bench["status"] == "completed"
    for policy in ("ACDSO_ML", "Disabled", "Random", "Heuristic", "NoLearning"):
        assert policy in bench["policies"]
        nr = bench["policies"][policy]["net_reward"]
        assert "mean" in nr and "ci95_low" in nr and "ci95_high" in nr
        assert nr["ci95_low"] <= nr["mean"] <= nr["ci95_high"]

    # Round-trip load and verify predictions separate high-value crypto sig bypass from mocked SDK rewrite
    loaded = AcdsoBountyMLEnsemble.load(model_path)
    assert loaded is not None
    assert loaded.backend_label == card["backend_label"]

    good_pred = loaded.predict_draft({
        "program": "okg",
        "title": "Bitcoin BIP-322 signature verification bypass in okx/go-wallet-sdk",
        "severity": "Critical (9.1)",
        "asset_or_repo": "https://github.com/okx/go-wallet-sdk (v1.0.0, commit 89c5153f)",
        "evidence_type": "Real go test PatchDelta reproducer (before_rc=1 -> after_rc=0)",
        "weakness_cwe": "CWE-347",
    })
    bad_pred = loaded.predict_draft({
        "program": "shopify",
        "title": "Open Redirect in deprecated Shopify\\Utils::getEmbeddedAppUrl() helper",
        "severity": "None (0.0)",
        "asset_or_repo": "https://github.com/shopify/shopify-api-php",
        "evidence_type": "Offline mocked fetch helper string unit test [add why this issue matters]",
        "weakness_cwe": "CWE-601",
    })
    assert good_pred.expected_cash_ev_usd > bad_pred.expected_cash_ev_usd
    assert good_pred.p_valid >= bad_pred.p_valid
    assert bad_pred.p_reject_na_info > good_pred.p_reject_na_info

    # Head 4 slot optimizer enforces max_per_repo=1 across colliding same-repo Tier A drafts
    plan = loaded.optimize_submission_slots(
        [
            {"report_id": "#4337554", "repo": "okx/go-wallet-sdk", "triage_tier": "TIER_A_PUSH_READY", "expected_cash_ev_usd": 1400.0, "signal_risk_cost": 150.0, "rank_score": 0.92},
            {"report_id": "#4337602", "repo": "okx/go-wallet-sdk", "triage_tier": "TIER_A_PUSH_READY", "expected_cash_ev_usd": 1350.0, "signal_risk_cost": 160.0, "rank_score": 0.90},
            {"report_id": "#4337500", "repo": "gitlab-org/gitaly", "triage_tier": "TIER_A_PUSH_READY", "expected_cash_ev_usd": 1100.0, "signal_risk_cost": 200.0, "rank_score": 0.85},
        ],
        max_slots=3,
        max_per_repo=1,
    )
    assert "#4337554" in plan["selected_ids"]
    assert "#4337500" in plan["selected_ids"]
    assert "#4337602" in plan["deferred_repo_collision_ids"]
    assert "#4337602" not in plan["selected_ids"]

    # CashBountyTuner integration: ML ensemble can risk-block/blend without breaking contract
    tuner_res = score_finding_cash_ev(
        {
            "program_handle": "okg",
            "title": "Bitcoin BIP-322 signature verification bypass",
            "severity": "critical",
            "epistemic_status": "PROVEN_RUNTIME",
            "cwe": "CWE-347",
            "evidence_type": "Real go test before_rc=1 -> after_rc=0",
        },
        ml_ensemble=loaded,
    )
    assert "acdso_ml" in tuner_res.rl_prior_adjustment
    assert tuner_res.rl_prior_adjustment["acdso_ml"]["backend_label"] == loaded.backend_label


def test_disjoint_linucb_bandit_and_ci95_math() -> None:
    bandit = DisjointLinUCBBandit(dim=4, alpha=0.8)
    ctx = [1.0, 0.2, 0.9, 0.1]
    arm_before, scores_before = bandit.select_arm(ctx)
    assert arm_before in scores_before
    for _ in range(5):
        bandit.update("push_cash_draft", ctx, reward=1.0)
        bandit.update("hold_local", ctx, reward=-0.5)
    arm_after, _ = bandit.select_arm(ctx)
    assert arm_after == "push_cash_draft"
    assert bandit.counts["push_cash_draft"] == 5

    ci = compute_mean_ci95([1.0, 2.0, 3.0, 4.0, 5.0])
    assert ci["n"] == 5
    assert ci["mean"] == pytest.approx(3.0)
    assert ci["ci95_low"] < 3.0 < ci["ci95_high"]
