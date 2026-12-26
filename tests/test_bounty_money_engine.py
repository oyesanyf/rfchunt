"""Unit, 17-draft triage, Lean 4 gate, E2E local-save->CDP portal push, and resume tests."""

from __future__ import annotations

import json
from pathlib import Path
import sys

import pytest

RFCHUNT_ROOT = Path(__file__).resolve().parent.parent
if str(RFCHUNT_ROOT) not in sys.path:
    sys.path.insert(0, str(RFCHUNT_ROOT))

from engine.acdso_bounty_ml import AcdsoBountyMLEnsemble, BountyOutcomeDatasetBuilder
from engine.bounty_money_engine import (
    BountyMoneyEngine,
    TIER_A_PUSH_READY,
    TIER_B_FIX_AND_VERIFY,
    TIER_C_HOLD_DO_NOT_SUBMIT,
    select_paid_cash_targets,
    triage_draft_portfolio,
)
from engine.cli_parser import parse_swarm_arguments
from engine.portal_draft_sync import (
    PORTAL_DRAFTS_URL,
    _run_unsubstantiated_filter,
)
from tests.test_portal_draft_sync import (
    _FakeBrowser,
    _FakeContext,
    _FakePage,
    _standard_form_elements,
)

# Exact 17 real HackerOne portal drafts inventoried from More -> Draft (17)
REAL_17_PORTAL_DRAFTS = [
    # Tier A (3)
    {
        "report_id": "#4337554",
        "program": "okg",
        "title": "Bitcoin BIP-322 signature verification bypass via unvalidated P2WPKH witness path",
        "severity": "Critical (9.1)",
        "asset_or_repo": "https://github.com/okx/go-wallet-sdk (v1.0.0, commit 89c5153f4669b0d81658b37bae902b62d495d574)",
        "weakness_cwe": "CWE-347",
        "evidence_type": "Real go test execution against okx/go-wallet-sdk (before_rc=1 -> after_rc=0)",
        "poc_transcript": "=== RUN TestBIP322ForgedSignatureBypass\n--- FAIL: forged signature accepted (before_rc=1)\nPATCHED: PASS (after_rc=0)",
    },
    {
        "report_id": "#4337602",
        "program": "okg",
        "title": "Aptos v2 MultiKey signature verification bypass and out-of-bounds panic in go-wallet-sdk",
        "severity": "Critical (9.1)",
        "asset_or_repo": "https://github.com/okx/go-wallet-sdk (v1.0.0, commit 89c5153f4669b0d81658b37bae902b62d495d574)",
        "weakness_cwe": "CWE-347",
        "evidence_type": "Real go test execution against okx/go-wallet-sdk (before_rc=1 -> after_rc=0)",
        "poc_transcript": "=== RUN TestAptosMultiKeyBypass\n--- FAIL: forged multikey accepted (before_rc=1)\nPATCHED: PASS (after_rc=0)",
    },
    {
        "report_id": "#4337500",
        "program": "gitlab",
        "title": "DNS rebinding SSRF bypass via git:// transport in Gitaly GetURLAndResolveConfig",
        "severity": "High (7.7)",
        "asset_or_repo": "https://gitlab.com/gitlab-org/gitaly (commit bfc2ac1a518cc41862a79a2ee0da2384bf598e71)",
        "weakness_cwe": "CWE-918",
        "evidence_type": "Real go test + live git binary against dual loopback TCP listeners",
        "poc_transcript": "=== RUN TestGitalyGitSchemeDNSRebindingSSRF\nHTTP/1.1 200 OK\n2 passed in 0.42s",
    },
    # Tier B (5)
    {
        "report_id": "#4337618",
        "program": "cloudflare",
        "title": "SSRF via loopback HTTP redirect bypass in ContainerProxy.fetch",
        "severity": "High (8.2)",
        "asset_or_repo": "Open source tools from Cloudflare / https://github.com/cloudflare/containers (commit a17055ca)",
        "weakness_cwe": "CWE-918",
        "evidence_type": "Local Node loopback HTTP redirect server test",
    },
    {
        "report_id": "#4337612",
        "program": "omise",
        "title": "Authentication and IDOR bypass in Omise WooCommerce webhook handler",
        "severity": "Medium (6.8) (sidebar) / High (8.2) (body)",
        "asset_or_repo": "github.com (sidebar) / https://github.com/omise/omise-woocommerce (v7.2.1, commit 24e425d1)",
        "weakness_cwe": "CWE-287",
        "evidence_type": "Offline Docker PHP container with minimal WooCommerce and OmiseCharge stubs",
    },
    {
        "report_id": "#4337671",
        "program": "kubernetes",
        "title": "Silent privilege overwrite in kubernetes/org cmd/merge/main.go",
        "severity": "Critical (9.8) (sidebar) / High (body)",
        "asset_or_repo": "https://github.com/kubernetes/org (commit 35041f50)",
        "weakness_cwe": "CWE-863",
        "evidence_type": "Real go test on cmd/merge/main.go",
    },
    {
        "report_id": "#4337573",
        "program": "kubernetes",
        "title": "Nested child teams restriction bypass in kubernetes/org cmd/restrictions",
        "severity": "Critical (9.8) (sidebar) / High (body)",
        "asset_or_repo": "https://github.com/kubernetes/org (commit 35041f50)",
        "weakness_cwe": "CWE-863",
        "evidence_type": "Real go test on cmd/restrictions",
    },
    {
        "report_id": "#4337606",
        "program": "automattic",
        "title": "Jetpack Search REST API IDOR disclosing private post metadata",
        "severity": "High (7.7)",
        "asset_or_repo": "Jetpack / https://github.com/Automattic/jetpack (commit 9c261344)",
        "weakness_cwe": "CWE-639",
        "evidence_type": "Offline PHP container test against Jetpack Search REST endpoint",
    },
    # Tier C (9)
    {
        "report_id": "#4337581",
        "program": "notion",
        "title": "Path traversal in notion-sdk-js client endpoint path construction",
        "severity": "None (0.0) (sidebar) / High (7.5) (body)",
        "asset_or_repo": "https://github.com/makenotion/notion-sdk-js (v5.35.2, commit 3a80c7b)",
        "weakness_cwe": "CWE-22",
        "evidence_type": "Mocked fetch SDK path traversal test",
    },
    {
        "report_id": "#4337565",
        "program": "coinbase",
        "title": "Path traversal and auth bypass via SDK outbound URL rewrite in coinbase/cdp-sdk",
        "severity": "High (8.6)",
        "asset_or_repo": "https://github.com/coinbase/cdp-sdk (commit 91e48a6f)",
        "weakness_cwe": "CWE-22",
        "evidence_type": "Offline loopback test with ephemeral dummy keys rewriting outbound SDK URL",
    },
    {
        "report_id": "#4337536",
        "program": "stripe",
        "title": "Path traversal in stripe/link-cli API path builder",
        "severity": "Critical (9.6) (sidebar) / High (body)",
        "asset_or_repo": "https://github.com/stripe/link-cli (commit 1e2d0da6)",
        "weakness_cwe": "CWE-22",
        "evidence_type": "Mocked fetch unit test against link-cli",
    },
    {
        "report_id": "#4337629",
        "program": "stripe",
        "title": "Authorization bypass in stripe-commercetools-connect-app payment handler",
        "severity": "High (7.6)",
        "asset_or_repo": "https://github.com/stripe/stripe-commercetools-connect-app (v4.0.1, commit 1c9281c6)",
        "weakness_cwe": "CWE-863",
        "evidence_type": "Mocked commercetools and Stripe services offline test",
    },
    {
        "report_id": "#4337525",
        "program": "cloudflare",
        "title": "Authorization bypass in cloudflare/agents WebSocket session handler",
        "severity": "High (8.2)",
        "asset_or_repo": "https://github.com/cloudflare/agents (commit 810e04ab)",
        "weakness_cwe": "CWE-863",
        "evidence_type": "Offline Node unit test against cloudflare/agents",
    },
    {
        "report_id": "#4337507",
        "program": "elastic",
        "title": "GitHub Actions workflow injection in elastic/ecs .github/workflows/pr-triage.yml",
        "severity": "High (8.6)",
        "asset_or_repo": "https://github.com/elastic/ecs (.github/workflows/pr-triage.yml, commit e9cbdb78)",
        "weakness_cwe": "CWE-829",
        "evidence_type": "Offline pytest script. Impact: [add why this issue matters]",
    },
    {
        "report_id": "#4337540",
        "program": "chainlink",
        "title": "SSRF and credential leak in smartcontractkit/external-adapters-js",
        "severity": "High (8.9) (sidebar) / High (8.2) (body)",
        "asset_or_repo": "https://github.com/smartcontractkit/external-adapters-js/ (commit fd599214)",
        "weakness_cwe": "CWE-918",
        "evidence_type": "2 local 127.0.0.1 mock sink servers with dummy API key",
    },
    {
        "report_id": "#4337569",
        "program": "chia_network",
        "title": "Uncaught Rust panic DoS in chia_rs with --features pos2",
        "severity": "High (7.5)",
        "asset_or_repo": "https://github.com/Chia-Network/chia_rs (v0.56.1, commit 83ce0be6)",
        "weakness_cwe": "CWE-248",
        "evidence_type": "Cargo test triggering uncaught Rust panic on experimental pos2 feature",
    },
    {
        "report_id": "#4337666",
        "program": "okg",
        "title": "Library panic and unbounded allocation DoS in okx/go-wallet-sdk",
        "severity": "High (7.5)",
        "asset_or_repo": "https://github.com/okx/go-wallet-sdk (v1.0.0, commit 89c5153f)",
        "weakness_cwe": "CWE-248",
        "evidence_type": "Go unit test triggering library panic and allocation DoS",
    },
]


def _make_rl_state_file(tmp_path: Path) -> Path:
    state = {
        "outcome_counts": {"triaged": 4, "duplicate": 6, "informative": 4, "not_applicable": 4},
        "recent_outcomes": [
            {"report_id": "1", "program_handle": "okg", "outcome": "triaged", "title": "BIP-322 sig bypass okx/go-wallet-sdk", "date": "2026-12-10T00:00:00Z"},
            {"report_id": "2", "program_handle": "gitlab", "outcome": "triaged", "title": "DNS rebinding SSRF gitlab-org/gitaly", "date": "2026-12-11T00:00:00Z"},
            {"report_id": "3", "program_handle": "okg", "outcome": "triaged", "title": "MultiKey sig bypass okx/go-wallet-sdk", "date": "2026-12-12T00:00:00Z"},
            {"report_id": "4", "program_handle": "gitlab", "outcome": "triaged", "title": "Authz bypass gitlab", "date": "2026-12-13T00:00:00Z"},
            {"report_id": "5", "program_handle": "cloudflare", "outcome": "duplicate", "title": "cloudflare/agents auth bypass", "date": "2026-12-20T00:00:00Z"},
            {"report_id": "6", "program_handle": "stripe", "outcome": "duplicate", "title": "stripe/stripe-commercetools-connect-app auth bypass", "date": "2026-12-20T01:00:00Z"},
            {"report_id": "7", "program_handle": "cloudflare", "outcome": "duplicate", "title": "cloudflare/agents bypass 2", "date": "2026-12-20T02:00:00Z"},
            {"report_id": "8", "program_handle": "stripe", "outcome": "duplicate", "title": "stripe/stripe-commercetools-connect-app bypass 2", "date": "2026-12-20T03:00:00Z"},
            {"report_id": "9", "program_handle": "cloudflare", "outcome": "not_applicable", "title": "SDK outbound URL rewrite mocked fetch", "date": "2026-12-20T04:00:00Z"},
            {"report_id": "10", "program_handle": "shopify", "outcome": "informative", "title": "Open redirect deprecated helper string", "date": "2026-12-20T05:00:00Z"},
            {"report_id": "11", "program_handle": "notion", "outcome": "not_applicable", "title": "Mocked fetch path traversal", "date": "2026-12-20T06:00:00Z"},
            {"report_id": "12", "program_handle": "coinbase", "outcome": "not_applicable", "title": "Offline SDK URL rewrite dummy key", "date": "2026-12-20T07:00:00Z"},
        ],
        "private_invitations": [
            {"program_handle": "sea", "program_name": "Sea"},
            {"program_handle": "swan_bitcoin", "program_name": "Swan Bitcoin"},
            {"program_handle": "manulife", "program_name": "Manulife"},
            {"program_handle": "american_airlines", "program_name": "American Airlines"},
            {"program_handle": "little_caesars_enterprises", "program_name": "Little Caesars Enterprises"},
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


def test_triage_all_17_real_portal_drafts_exact_tiers_and_lossless(tmp_path: Path) -> None:
    rl_path = _make_rl_state_file(tmp_path)
    builder = BountyOutcomeDatasetBuilder(rl_state_path=rl_path, tickets_db_path=tmp_path / "none.db")
    samples, meta = builder.build()
    ens = AcdsoBountyMLEnsemble()
    ens.fit(samples, dataset_meta=meta, run_benchmark=False)

    res = triage_draft_portfolio(
        REAL_17_PORTAL_DRAFTS,
        ml_ensemble=ens,
        rl_context={"program_stats": meta["program_stats"], "dup_repos": meta["dup_repos"]},
        cash_only=True,
        max_slots=3,
        max_per_repo=1,
    )
    assert res["total_drafts"] == 17
    assert res["dropped_count"] == 0
    assert res["draft_only_hitl_enforced"] is True
    assert res["submission_allowed"] is False

    by_id = {v["report_id"]: v for v in res["verdicts"]}

    # Tier A must be the exact 3 strongest cash drafts
    for rid in ("#4337554", "#4337602", "#4337500"):
        assert by_id[rid]["triage_tier"] == TIER_A_PUSH_READY, f"Expected {rid} Tier A, got {by_id[rid]}"

    # Tier B must be the exact 5 fix-and-verify drafts
    for rid in ("#4337618", "#4337612", "#4337671", "#4337573", "#4337606"):
        assert by_id[rid]["triage_tier"] == TIER_B_FIX_AND_VERIFY, f"Expected {rid} Tier B, got {by_id[rid]}"

    # Tier C must hold all 9 risky drafts with specific blockers
    for rid in ("#4337581", "#4337565", "#4337536", "#4337629", "#4337525", "#4337507", "#4337540", "#4337569", "#4337666"):
        assert by_id[rid]["triage_tier"] == TIER_C_HOLD_DO_NOT_SUBMIT, f"Expected {rid} Tier C, got {by_id[rid]}"

    assert "sidebar_severity_none" in by_id["#4337581"]["blocking_reasons"]
    assert "unfilled_template_placeholder" in by_id["#4337507"]["blocking_reasons"]
    assert "same_repo_duplicate_congestion" in by_id["#4337525"]["blocking_reasons"]
    assert "same_repo_duplicate_congestion" in by_id["#4337629"]["blocking_reasons"]
    assert "sdk_panic_dos_low_priority" in by_id["#4337569"]["blocking_reasons"]
    assert "sdk_panic_dos_low_priority" in by_id["#4337666"]["blocking_reasons"]

    # Head 4 slot allocation enforces <=1 concurrent draft on okx/go-wallet-sdk
    selected = set(res["slot_allocation_plan"]["selected_ids"])
    deferred = set(res["slot_allocation_plan"]["deferred_repo_collision_ids"])
    assert "#4337500" in selected
    assert len(selected & {"#4337554", "#4337602"}) == 1
    assert len(deferred & {"#4337554", "#4337602"}) == 1


def test_select_paid_cash_targets_prioritizes_private_invites_and_blocks_vdp(tmp_path: Path) -> None:
    rl_path = _make_rl_state_file(tmp_path)
    out = select_paid_cash_targets(rl_state_path=rl_path, cash_only=True)
    handles = [t["program_handle"] for t in out["targets"]]
    assert "sea" in handles
    assert "swan_bitcoin" in handles
    assert "ibm" not in handles  # non-paying VDP excluded when cash_only=True
    assert "american_airlines" not in handles  # live-verified VDP (no monetary rewards)
    assert "little_caesars_enterprises" not in handles  # live-verified VDP (no bounties)
    private_eligible = [t for t in out["targets"] if t["lane"] == "PRIVATE_INVITE_CASH_BBP" and t["eligible_now"]]
    assert len(private_eligible) >= 2


def test_portal_draft_sync_blocks_placeholder_and_none_severity() -> None:
    placeholder_cand = {
        "title": "Workflow injection",
        "vulnerability_information": "Impact: [add why this issue matters]",
        "severity_rating": "High",
        "poc_verified_runtime": True,
        "poc_transcript": "HTTP/1.1 200 OK",
    }
    assert _run_unsubstantiated_filter(placeholder_cand) == "blocked_unfilled_template_placeholder"

    none_sev_cand = {
        "title": "SDK path traversal",
        "vulnerability_information": "Detailed real impact statement.",
        "severity_rating": "None (0.0)",
        "poc_verified_runtime": True,
        "poc_transcript": "HTTP/1.1 200 OK",
    }
    assert _run_unsubstantiated_filter(none_sev_cand) == "blocked_severity_none"


def test_e2e_local_save_lean4_gate_cdp_portal_push_and_crash_resume(tmp_path: Path) -> None:
    """
    Full E2E verification (isolated from live HackerOne):
      1. Rejects auto_submit=True / confirm_submit=True immediately (Draft-Only HITL Law).
      2. Trains ACDSO ML ensemble, triages Tier A + Tier C drafts losslessly (`dropped_count == 0`).
      3. Runs ProgramScopeSchema + DraftQAChecker + Lean 4 DraftQualityGate.
      4. Saves Tier A draft atomically to local `cash_ready/` + SQLite and holds Tier C in `triaged_out/`.
      5. Pushes staged Tier A draft through isolated fake CDP browser (`saved_count == 1`, `auto_submitted == False`, Submit button NEVER clicked).
      6. Re-runs after simulated crash/restart and proves idempotent checkpoint resume (`skipped_already_processed_count == 1`).
    """
    rl_path = _make_rl_state_file(tmp_path)
    engine = BountyMoneyEngine(
        reports_dir=tmp_path / "reports",
        rl_state_path=rl_path,
        model_path=tmp_path / "models" / "acdso.pkl",
        card_path=tmp_path / "models" / "acdso_card.json",
        state_file=tmp_path / "reports" / "hackerone" / "money_engine_state.json",
        cash_only=True,
        min_ev_usd=10.0,
        max_slots=2,
        max_per_repo=1,
    )

    # 1. Draft-Only HITL Law must fail closed on auto_submit / confirm_submit
    with pytest.raises(PermissionError, match="Draft-Only HITL Law"):
        engine.process_candidates_save_and_push([REAL_17_PORTAL_DRAFTS[0]], auto_submit=True)
    with pytest.raises(PermissionError, match="Draft-Only HITL Law"):
        engine.process_candidates_save_and_push([REAL_17_PORTAL_DRAFTS[0]], confirm_submit=True)

    # 2. Isolated fake CDP page for OKG new-report draft save
    submit_url = "https://hackerone.com/okg/reports/new?type=team&report_type=vulnerability"
    saved_draft_url = "https://hackerone.com/bugs?subject=user&report_id=9900001"
    draft_title = REAL_17_PORTAL_DRAFTS[0]["title"]
    form_elems = _standard_form_elements(
        saved_url=saved_draft_url,
        bugs_after=[{"id": 9900001, "title": draft_title, "substate": "editing"}],
    )
    form_elems['[role="option"]:has-text("https://github.com/okx/go-wallet-sdk")'] = [{"label": "opt-asset-okg"}]
    form_elems['[role="option"]:has-text("CWE-347")'] = [{"label": "opt-weakness-347"}]
    form_elems['button:has-text("Critical")'] = [{"label": "Critical"}]
    fake_page = _FakePage(
        routes={
            PORTAL_DRAFTS_URL: {
                "url": PORTAL_DRAFTS_URL,
                "body": "My Drafts",
            },
            submit_url: {
                "url": submit_url,
                "body": "Submit vulnerability report",
                "elements": form_elems,
            },
        }
    )
    fake_ctx = _FakeContext(fake_page)
    fake_browser = _FakeBrowser(fake_ctx)

    # Pass 1 Tier A (OKG BIP-322) + 1 Tier C (Elastic placeholder)
    candidates = [REAL_17_PORTAL_DRAFTS[0], REAL_17_PORTAL_DRAFTS[13]]
    run1 = engine.process_candidates_save_and_push(
        candidates,
        retrain_ml=True,
        save_local=True,
        push_portal_drafts=True,
        cdp_connector=lambda _url: fake_browser,
        enforce_lean4_gate=True,
        dry_run=False,
    )
    assert run1["status"] == "completed"
    assert run1["dropped_count"] == 0
    assert run1["draft_only_hitl_enforced"] is True
    assert run1["submission_allowed"] is False
    assert run1["auto_submitted"] is False
    assert run1["saved_local_count"] == 1, f"Expected 1 saved local draft, gate_records={run1.get('gate_records')}"
    assert run1["archived_held_count"] == 1
    assert Path(run1["saved_local_paths"][0]).is_file()
    assert Path(run1["checkpoint_path"]).is_file()

    # Verify portal push saved 1 draft and NEVER clicked Submit report
    push_res = run1["portal_push_result"]
    assert push_res["auto_submitted"] is False
    assert push_res["submission_allowed"] is False
    assert push_res["saved_count"] == 1, f"Expected saved_count==1, got push_res={push_res}"
    assert "Submit report" not in fake_page.clicks
    assert "Save draft" in fake_page.clicks

    # 3. Simulated crash-restart: second engine instance resumes idempotently without re-saving or re-pushing
    engine_restarted = BountyMoneyEngine(
        reports_dir=tmp_path / "reports",
        rl_state_path=rl_path,
        model_path=tmp_path / "models" / "acdso.pkl",
        card_path=tmp_path / "models" / "acdso_card.json",
        state_file=tmp_path / "reports" / "hackerone" / "money_engine_state.json",
        cash_only=True,
        min_ev_usd=10.0,
        max_slots=2,
        max_per_repo=1,
    )
    run2 = engine_restarted.process_candidates_save_and_push(
        candidates,
        retrain_ml=False,
        save_local=True,
        push_portal_drafts=False,
        enforce_lean4_gate=True,
        dry_run=False,
    )
    assert run2["skipped_already_processed_count"] == 1
    assert run2["saved_local_count"] == 0


def test_cli_parser_accepts_bounty_money_train_ml_and_outbound_proxy() -> None:
    args1 = parse_swarm_arguments(
        ["train-bounty-ml", "--dry-run", "--json"]
    )
    assert args1.command == "train-bounty-ml"
    assert args1.dry_run is True

    args2 = parse_swarm_arguments(
        ["bounty-money", "--money-targets", "--cash-only", "--outbound-proxy", "http://127.0.0.1:8080", "--dry-run"]
    )
    assert args2.command == "bounty-money"
    assert args2.money_targets is True
    assert args2.cash_only is True
    assert args2.outbound_proxy == "http://127.0.0.1:8080"
