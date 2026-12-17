"""
Zero-Mock Unit & Regression Tests for M3: Signal-Aware EV Router, Pre-Scan
Capability Disqualifier, Fresh-Delta Prioritizer & Public Issue/PR/GHSA Dedup.

Uses real SQLite WAL DBs, real temp git repositories, and real loopback
`ThreadingHTTPServer` endpoints (zero `unittest.mock` / `MagicMock`).
"""

from __future__ import annotations

import contextlib
import json
import os
import subprocess
import threading
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from engine.asset_scope_gate import AssetScopeGate
from engine.freshness_watcher import (
    FreshCandidate,
    check_public_issue_duplicates,
    prioritize_fresh_deltas,
)
from engine.hackerone_porter import (
    HACKERONE_TICKET_STATES,
    HackerOneCampaign,
    HackerOnePorter,
    build_hackerone_report_draft,
    evaluate_hackerone_submission_violations,
)
from engine.ml_program_selector import (
    classify_program_lane,
    rank_hackerone_programs,
)
from engine.program_eligibility_db import (
    AccountSignalState,
    ProgramEligibilityDB,
    load_gmail_h1_rl_state,
)


@contextlib.contextmanager
def _scoped_env(**updates: str | None):
    saved: dict[str, str | None] = {}
    for k, v in updates.items():
        saved[k] = os.environ.get(k)
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v
    try:
        yield
    finally:
        for k, old in saved.items():
            if old is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = old


def _run_git(cwd: Path, *args: str) -> None:
    cf = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
    proc = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        shell=False,
        creationflags=cf,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {proc.stderr or proc.stdout}")


def test_account_signal_state_sync_live_and_missing_file_graceful(tmp_path: Path) -> None:
    db = ProgramEligibilityDB(tmp_path / "acct_sync.sqlite3")

    # 1. Missing RL JSON preserves defaults gracefully without error
    missing_path = tmp_path / "does_not_exist_gmail_h1_rl_state.json"
    st_missing = db.sync_account_state_from_rl_json(missing_path)
    assert isinstance(st_missing, AccountSignalState)
    assert st_missing.signal_score is None
    assert st_missing.reputation_score is None
    assert st_missing.signal_established is False

    # 2. Direct live sync (-5.00 Signal / -30 Rep) via update_account_state
    st_live = db.update_account_state(signal_score=-5.00, reputation_score=-30.0)
    assert st_live.signal_established is True
    assert st_live.signal_score == pytest.approx(-5.00)
    assert st_live.reputation_score == pytest.approx(-30.0)

    # 3. Sync from JSON containing account_state overrides cleanly
    rl_json = tmp_path / "gmail_h1_rl_state.json"
    rl_json.write_text(
        json.dumps(
            {
                "schema": "rfchunt_gmail_h1_rl_v1",
                "account_state": {
                    "signal_score": -4.25,
                    "reputation": -25,
                    "signal_established": True,
                },
                "program_stats": {"ibm": {"total": 6, "positive": 1, "informative": 1, "duplicate": 2, "not_applicable": 0}},
            }
        ),
        encoding="utf-8",
    )
    db2 = ProgramEligibilityDB(tmp_path / "acct_sync2.sqlite3")
    st_from_json = db2.sync_account_state_from_rl_json(rl_json)
    assert st_from_json.signal_score == pytest.approx(-4.25)
    assert st_from_json.reputation_score == pytest.approx(-25.0)
    assert st_from_json.signal_established is True

    # 4. Real repo gmail_h1_rl_state.json loads safely when present
    real_rl = load_gmail_h1_rl_state()
    if real_rl.get("available"):
        assert "program_stats" in real_rl


def test_signal_rebuild_dual_lane_efficiency_reconciliation_and_ev_ranking(tmp_path: Path) -> None:
    db = ProgramEligibilityDB(tmp_path / "ev_router.sqlite3")
    now = datetime(2026, 12, 10, 6, 0, 0, tzinfo=UTC)
    db.seed_observed_hackerone_baseline(now=now)
    db.update_account_state(signal_score=-5.00, reputation_score=-30.0, now=now)

    # Write realistic RL calibration state matching empirical inbox stats
    rl_path = tmp_path / "rl_state.json"
    rl_path.write_text(
        json.dumps(
            {
                "account_state": {"signal_score": -5.00, "reputation": -30},
                "program_stats": {
                    "ibm": {"total": 6, "positive": 1, "informative": 1, "duplicate": 2, "not_applicable": 0},
                    "rails": {"total": 7, "positive": 0, "informative": 0, "duplicate": 7, "not_applicable": 0},
                    "aws_vdp": {"total": 5, "positive": 0, "informative": 0, "duplicate": 5, "not_applicable": 0},
                    "anthropic": {"total": 16, "positive": 0, "informative": 9, "duplicate": 6, "not_applicable": 0},
                    "ruby": {"total": 7, "positive": 0, "informative": 1, "duplicate": 0, "not_applicable": 5},
                    "servicenow-disclosure": {"total": 2, "positive": 0, "informative": 2, "duplicate": 0, "not_applicable": 0},
                },
            }
        ),
        encoding="utf-8",
    )

    # 1. Default Signal-rebuild mode: signal_rebuild_min_efficiency_pct=50.0 admits ibm (71%), aws_vdp (52%), rails (96%)
    res = rank_hackerone_programs(
        eligibility_db=db,
        min_efficiency_pct=80.0,
        signal_rebuild_min_efficiency_pct=50.0,
        strict_efficiency_floor=False,
        capacity=6,
        rl_state_path=rl_path,
        now=now,
    )
    assert res["signal_rebuild_regime"] is True
    assert res["account_state"]["signal_score"] == pytest.approx(-5.00)
    assert res["account_state"]["reputation_score"] == pytest.approx(-30.0)

    by_handle = {r["handle"]: r for r in res["ranked_programs"]}
    disq_handles = {d["handle"]: d for d in res["disqualified_targets"]}

    # Level-4 physical hardware target oppo_bbp MUST be disqualified pre-scan
    assert "oppo_bbp" in disq_handles
    assert "level4_physical_hardware" in disq_handles["oppo_bbp"]["reason"]
    assert "oppo_bbp" not in by_handle

    # Blocked paid programs (shopify, vercel) MUST NOT appear in ranked_programs
    assert "shopify" not in by_handle
    assert "vercel" not in by_handle

    # Fast-triage Signal-rebuild VDPs populate LANE_1_VDP_FAST_SIGNAL alongside LANE_2_BBP_HIGH_EV paid BBPs
    assert by_handle["ibm"]["lane"] == "LANE_1_VDP_FAST_SIGNAL"
    assert by_handle["aws_vdp"]["lane"] == "LANE_1_VDP_FAST_SIGNAL"
    assert by_handle["rails"]["lane"] == "LANE_1_VDP_FAST_SIGNAL"
    assert by_handle["anthropic"]["lane"] == "LANE_2_BBP_HIGH_EV"

    # Generalized RankScore(P) formula exactness on every ranked program
    for r in res["ranked_programs"]:
        expected_rs = round(r["expected_cash_ev_usd"] * (1.0 - r["p_dup"]) * r["p_triaged"], 4)
        assert r["rank_score"] == pytest.approx(expected_rs, abs=1e-4)

    # Unlocked paid BBP with in-scope repos (anthropic) + fast-triage VDPs outrank high-N/A ruby
    assert by_handle["anthropic"]["rank_score"] > by_handle["ruby"]["rank_score"]
    assert by_handle["rails"]["rank_score"] > by_handle["ruby"]["rank_score"]
    assert by_handle["ibm"]["rank_score"] > by_handle["ruby"]["rank_score"]

    # Two-phase portfolio includes both Lane 1 VDPs and Lane 2 paid BBPs
    port = res["daily_hunt_portfolio"]
    assert port["low_signal_regime"] is True
    assert port["lane1_count"] >= 3
    assert port["lane2_count"] >= 1

    # 2. Dynamically unlocking a high-EV paid BBP (e.g. shopify) immediately promotes it without hardcoded rules
    db.upsert(
        "shopify",
        "UNLOCKED",
        bounty_min_usd=500,
        bounty_max_usd=50000,
        response_efficiency_pct=96.0,
        first_response_hours=12.0,
        offers_bounties=True,
        is_vdp=False,
        in_scope_repos=["https://github.com/Shopify/function-runner", "https://github.com/Shopify/hydrogen"],
        source_repo_count=2,
        now=now,
    )
    res_unlocked = rank_hackerone_programs(
        eligibility_db=db,
        rl_state_path=rl_path,
        capacity=6,
        now=now,
    )
    by_h_un = {r["handle"]: r for r in res_unlocked["ranked_programs"]}
    assert by_h_un["shopify"]["lane"] == "LANE_2_BBP_HIGH_EV"
    assert by_h_un["shopify"]["rank"] <= 2

    # 3. Efficiency floor reconciliation: strict_efficiency_floor=True enforces >=80% on VDPs too
    res_strict = rank_hackerone_programs(
        eligibility_db=db,
        min_efficiency_pct=80.0,
        strict_efficiency_floor=True,
        rl_state_path=rl_path,
        now=now,
    )
    strict_handles = {r["handle"] for r in res_strict["ranked_programs"]}
    deferred_handles = {d["handle"] for d in res_strict["deferred_low_efficiency"]}
    assert "ibm" not in strict_handles and "ibm" in deferred_handles
    assert "aws_vdp" not in strict_handles and "aws_vdp" in deferred_handles
    assert "rails" in strict_handles

    # Direct classify_program_lane(..., min_efficiency_pct=80.0) preserves strict >=80% behavior
    assert classify_program_lane(db.get("ibm"), min_efficiency_pct=80.0)[0] == "DEFERRED_LOW_EFFICIENCY"
    assert classify_program_lane(db.get("rails"), min_efficiency_pct=80.0)[0] == "LANE_1_VDP_FAST_SIGNAL"


def test_pre_scan_target_capability_disqualifier_m3_m6_contract(tmp_path: Path) -> None:
    db = ProgramEligibilityDB(tmp_path / "cap_gate.sqlite3")
    db.seed_observed_hackerone_baseline()

    # 1. Level-4 OEM hardware target disqualified locally, allowed when physical device logs available
    oppo_no_hw = db.evaluate_target_capability("oppo_bbp", local_capabilities={"has_physical_oem_device": False})
    assert oppo_no_hw["eligible"] is False
    assert oppo_no_hw["disqualified"] is True
    assert oppo_no_hw["required_evidence_tier"] == 4
    assert oppo_no_hw["achievable_evidence_tier"] == 3

    oppo_with_hw = db.evaluate_target_capability("oppo_bbp", local_capabilities={"has_physical_oem_device": True})
    assert oppo_with_hw["eligible"] is True
    assert oppo_with_hw["disqualified"] is False

    # 2. Out-of-scope demo / quickstart repos disqualified; real in-scope runtime repo qualified
    demo_res = db.evaluate_target_capability("anthropic", target_repo="anthropics/claude-quickstarts")
    assert demo_res["disqualified"] is True
    assert "demo_or_quickstart" in demo_res["reason"]

    prod_res = db.evaluate_target_capability("anthropic", target_repo="anthropics/sandbox-runtime")
    assert prod_res["eligible"] is True

    # 3. Ruby bundled gems disqualified; ruby core qualified
    gem_res = db.evaluate_target_capability("ruby", target_repo="ruby/net-smtp")
    assert gem_res["disqualified"] is True
    assert "bundled_gem" in gem_res["reason"]
    assert gem_res["recommended_action"] == "upstream_github_security_advisory"

    ruby_core = db.evaluate_target_capability("ruby", target_repo="ruby/ruby")
    assert ruby_core["eligible"] is True

    # 4. Non-prod OSS repo on enterprise prod-infra disclosure program disqualified
    oss_non_prod = db.evaluate_target_capability("servicenow-disclosure", target_repo="ServiceNow/AgentLab")
    assert oss_non_prod["disqualified"] is True
    assert oss_non_prod["reason"] == "non_prod_oss_repo_out_of_scope"

    # 5. Deprecated local repository disqualified via AssetScopeGate.is_evidence_tier_achievable
    dep_repo = tmp_path / "old-pkg"
    dep_repo.mkdir()
    (dep_repo / "README.md").write_text("# Old Pkg\nThis repository is deprecated and unmaintained.\n", encoding="utf-8")
    dep_verdict = AssetScopeGate.is_evidence_tier_achievable(
        {"handle": "anthropic", "in_scope_repos": ["https://github.com/anthropics/old-pkg"]},
        target_repo="anthropics/old-pkg",
        repo_path=dep_repo,
    )
    assert dep_verdict["disqualified"] is True
    assert "deprecated" in dep_verdict["reason"]


def test_fresh_delta_prioritization_via_commit_diff_ranker() -> None:
    cands = [
        FreshCandidate(
            program="anthropic",
            repo="anthropics/sandbox-runtime",
            event_type="commit",
            ref_id="stale150h",
            sha="stale150h",
            title="fix: stale oauth redirect check",
            url="https://github.com/anthropics/sandbox-runtime/commit/stale150h",
            landed_at="2026-12-03T00:00:00+00:00",
            age_hours=150.0,
            surface_score=80,
            changed_files=["src/oauth.ts"],
        ),
        FreshCandidate(
            program="rails",
            repo="rails/rails",
            event_type="commit",
            ref_id="docs48h",
            sha="docs48h",
            title="docs: update changelog",
            url="https://github.com/rails/rails/commit/docs48h",
            landed_at="2026-12-08T06:00:00+00:00",
            age_hours=48.0,
            surface_score=10,
            changed_files=["README.md"],
        ),
        FreshCandidate(
            program="anthropic",
            repo="anthropics/sandbox-runtime",
            event_type="merged_pr",
            ref_id="#901",
            sha="pr901fresh4h",
            title="[PR #901] Enforce O_NOFOLLOW symlink guard and SSRF allowFrom proxy check",
            url="https://github.com/anthropics/sandbox-runtime/pull/901",
            landed_at="2026-12-10T02:00:00+00:00",
            age_hours=4.0,
            surface_score=90,
            changed_files=["src/fs_guard.ts", "src/proxy.ts"],
        ),
    ]

    # Default excludes >72h stale items and ranks <24h security PR #1
    fresh_only = prioritize_fresh_deltas(cands, max_age_hours=72.0, program_scores={"anthropic": 0.9, "rails": 0.7})
    assert [c["ref_id"] for c in fresh_only] == ["#901", "docs48h"]
    assert fresh_only[0]["freshness_bucket"] == "FRESH_24H"
    assert fresh_only[0]["ml_priority_score"] > fresh_only[1]["ml_priority_score"]

    # With include_stale=True, >72h item is ranked strictly after <=72h items
    with_stale = prioritize_fresh_deltas(cands, max_age_hours=72.0, include_stale=True)
    assert [c["ref_id"] for c in with_stale] == ["#901", "docs48h", "stale150h"]
    assert with_stale[-1]["freshness_bucket"] == "STALE_GT_72H"


def test_check_public_issue_duplicates_offline_git_etag_and_429_backoff(tmp_path: Path) -> None:
    # 1. Offline local git log detection
    git_repo = tmp_path / "rails_local"
    git_repo.mkdir()
    _run_git(git_repo, "init")
    _run_git(git_repo, "config", "user.email", "tester@example.com")
    _run_git(git_repo, "config", "user.name", "Tester")
    (git_repo / "actionpack").mkdir()
    (git_repo / "actionpack" / "parameters.rb").write_text("class Parameters; end\n", encoding="utf-8")
    _run_git(git_repo, "add", ".")
    _run_git(git_repo, "commit", "-m", "fix: guard ActionController::Parameters permit key confusion bypass")

    finding_match = {
        "rule_id": "RAILS-PARAMS-001",
        "title": "ActionController::Parameters permit key confusion bypass",
        "file_path": "actionpack/parameters.rb",
        "cwe": "CWE-287",
        "description": "Unfiltered ActionController::Parameters permit accepts nested symbol keys.",
    }
    git_res = check_public_issue_duplicates(
        "rails/rails",
        finding_match,
        allow_network=False,
        local_repo_path=git_repo,
    )
    assert git_res["duplicate_check_status"] == "HOLD_LIKELY_PATCHED_UPSTREAM"
    assert git_res["is_duplicate"] is True
    assert any("git:" in ref for ref in git_res["matched_refs"])
    assert git_res["network_calls"] == 0

    # 1b. Multi-commit repo: unrelated security fix touching same file must NOT false-match,
    #     and single-generic-word overlap must NOT match across files; shallow clone root ignored.
    multi_repo = tmp_path / "multi_repo"
    multi_repo.mkdir()
    _run_git(multi_repo, "init")
    _run_git(multi_repo, "config", "user.email", "tester@example.com")
    _run_git(multi_repo, "config", "user.name", "Tester")
    (multi_repo / "docker-compose.yml").write_text("services:\n  api:\n    image: app\n", encoding="utf-8")
    (multi_repo / "auth.py").write_text("def check(): return True\n", encoding="utf-8")
    _run_git(multi_repo, "add", ".")
    _run_git(multi_repo, "commit", "-m", "initial commit")
    (multi_repo / "docker-compose.yml").write_text("services:\n  api:\n    image: app:v2\n", encoding="utf-8")
    (multi_repo / "auth.py").write_text("def check(owner): return owner is not None\n", encoding="utf-8")
    _run_git(multi_repo, "add", ".")
    _run_git(multi_repo, "commit", "-m", "fix: Harden cross-owner tool auth token check (#7860)")

    unrelated_same_file = {
        "rule_id": "SEM-CLOUD-IAM-WILDCARD-018",
        "title": "Direct unpinned cloud metadata endpoint token access without IMDSv2",
        "file_path": "docker-compose.yml",
        "cwe": "CWE-284",
        "description": "Container configuration omits IMDSv2 token enforcement.",
    }
    res_unrel_multi = check_public_issue_duplicates(
        "IBM/mcp-context-forge",
        unrelated_same_file,
        allow_network=False,
        local_repo_path=multi_repo,
    )
    assert res_unrel_multi["duplicate_check_status"] == "CLEAR"
    assert res_unrel_multi["is_duplicate"] is False

    # Simulated depth-1 shallow clone (.git/shallow present) ignores root squashed commit
    shallow_repo = tmp_path / "shallow_clone"
    shallow_repo.mkdir()
    _run_git(shallow_repo, "init")
    _run_git(shallow_repo, "config", "user.email", "tester@example.com")
    _run_git(shallow_repo, "config", "user.name", "Tester")
    (shallow_repo / "tool_auth.py").write_text("def check_tool_owner(): return True\n", encoding="utf-8")
    _run_git(shallow_repo, "add", ".")
    _run_git(shallow_repo, "commit", "-m", "fix: Harden cross-owner tool auth (#7860)")
    (shallow_repo / ".git" / "shallow").write_text("0000000000000000000000000000000000000000\n", encoding="utf-8")
    res_shallow = check_public_issue_duplicates(
        "IBM/mcp-context-forge",
        {
            "rule_id": "SEM-PARITY-TENANT-002",
            "title": "Cross-owner tool auth bypass (#7860)",
            "file_path": "tool_auth.py",
            "cwe": "CWE-863",
        },
        allow_network=False,
        local_repo_path=shallow_repo,
    )
    assert res_shallow["duplicate_check_status"] == "CLEAR"
    assert res_shallow["is_duplicate"] is False

    # 2. Real loopback GitHub API server testing 429 Retry-After backoff, ETag 304 caching, and offline guard
    state = {"issues_calls": 0, "total_calls": 0}
    lock = threading.Lock()
    issues_etag = '"issues-etag-v1"'
    adv_etag = '"adv-etag-v1"'

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            with lock:
                state["total_calls"] += 1
            if self.path.startswith("/repos/acme/web-app/issues"):
                with lock:
                    state["issues_calls"] += 1
                    call_n = state["issues_calls"]
                # Trigger HTTP 429 with Retry-After on very first call to test backoff
                if call_n == 1:
                    self.send_response(429)
                    self.send_header("Retry-After", "0.02")
                    self.end_headers()
                    return
                if self.headers.get("If-None-Match") == issues_etag:
                    self.send_response(304)
                    self.end_headers()
                    return
                payload = [
                    {
                        "number": 4243825,
                        "state": "open",
                        "title": "ActionController::Parameters permit key confusion in parameters.rb",
                        "body": "Public issue tracking permit bypass.",
                        "labels": [{"name": "security"}],
                        "html_url": "https://github.com/acme/web-app/issues/4243825",
                    }
                ]
                body = json.dumps(payload).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("ETag", issues_etag)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if self.path.startswith("/repos/acme/web-app/security-advisories"):
                if self.headers.get("If-None-Match") == adv_etag:
                    self.send_response(304)
                    self.end_headers()
                    return
                body = json.dumps([]).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("ETag", adv_etag)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            self.send_response(404)
            self.end_headers()

        def log_message(self, format: str, *args: Any) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    cache_db = tmp_path / "pub_issue_cache.db"
    base_url = f"http://127.0.0.1:{server.server_port}"

    try:
        # 2a. RFCHUNT_OFFLINE=1 MUST forbid network even if allow_network=True
        with _scoped_env(RFCHUNT_OFFLINE="1"):
            off_res = check_public_issue_duplicates(
                "acme/web-app",
                finding_match,
                allow_network=True,
                cache_db_path=cache_db,
                api_base=base_url,
            )
            assert off_res["duplicate_check_status"] == "CLEAR"
            assert off_res["network_calls"] == 0
            assert state["total_calls"] == 0

        # 2b. Authorized live lookup handles HTTP 429 Retry-After backoff + finds public issue match
        with _scoped_env(RFCHUNT_OFFLINE=None):
            live_res = check_public_issue_duplicates(
                "acme/web-app",
                finding_match,
                allow_network=True,
                cache_db_path=cache_db,
                api_base=base_url,
                max_retries=2,
                max_retry_wait_sec=1.0,
            )
            assert live_res["duplicate_check_status"] == "UPSTREAM_MATCH_FOUND"
            assert live_res["is_duplicate"] is True
            assert any("4243825" in r for r in live_res["matched_refs"])
            assert state["issues_calls"] == 2  # 429 then 200

            # 2c. Second call hits ETag 304 Not Modified and STILL returns matched issue from SQLite cache
            etag_res = check_public_issue_duplicates(
                "acme/web-app",
                finding_match,
                allow_network=True,
                cache_db_path=cache_db,
                api_base=base_url,
            )
            assert etag_res["duplicate_check_status"] == "UPSTREAM_MATCH_FOUND"
            assert etag_res["etag_cache_hits"] >= 2

        # 2d. Subsequent offline call uses SQLite ETag cache with ZERO network calls
        calls_before_offline = state["total_calls"]
        with _scoped_env(RFCHUNT_OFFLINE="1"):
            cached_offline = check_public_issue_duplicates(
                "acme/web-app",
                finding_match,
                allow_network=False,
                cache_db_path=cache_db,
                api_base=base_url,
            )
            assert state["total_calls"] == calls_before_offline
            assert cached_offline["duplicate_check_status"] == "UPSTREAM_MATCH_FOUND"
            assert cached_offline["is_duplicate"] is True

            # Unrelated novel finding returns CLEAR
            novel_res = check_public_issue_duplicates(
                "acme/web-app",
                {
                    "rule_id": "NOVEL-001",
                    "title": "Unauthenticated WebSocket binary frame overflow in ws_gateway.rs",
                    "file_path": "src/ws_gateway.rs",
                    "cwe": "CWE-120",
                    "description": "Novel frame length truncation flaw.",
                },
                allow_network=False,
                cache_db_path=cache_db,
                api_base=base_url,
            )
            assert novel_res["duplicate_check_status"] == "CLEAR"
            assert novel_res["is_duplicate"] is False
            assert novel_res["matched_refs"] == []
    finally:
        server.shutdown()
        server.server_close()
        t.join(timeout=2.0)


def test_hackerone_porter_pre_draft_dedup_and_canonical_ticket_states(tmp_path: Path) -> None:
    # Preserve canonical ticket states
    for required_state in (
        "ready_to_submit",
        "held_cool_off",
        "needs_live_poc",
        "hardening_pr_only",
        "duplicate_risk_hold",
        "informative_prevented",
    ):
        assert required_state in HACKERONE_TICKET_STATES

    # Seed public issue SQLite ETag cache for offline pre-draft dedup in HackerOnePorter
    from engine.freshness_watcher import FreshnessStateStore

    cache_db = tmp_path / "h1_pub_cache.db"
    with FreshnessStateStore(cache_db) as store:
        store.set_cached_response(
            "https://api.github.com/repos/acme/gateway/issues?state=all&sort=updated&direction=desc&per_page=30",
            '"etag-1"',
            [
                {
                    "number": 7711,
                    "state": "open",
                    "title": "Tenant SQL scoping omission in orders_controller.py",
                    "body": "Known public issue for orders_controller.py CWE-863.",
                    "labels": [],
                    "html_url": "https://github.com/acme/gateway/issues/7711",
                }
            ],
        )

    dup_finding = {
        "rule_id": "SEM-PARITY-TENANT-002",
        "title": "Tenant SQL scoping omission in orders_controller.py",
        "severity": "HIGH",
        "cwe": "CWE-863",
        "scanner": "SemanticBoundaryDetector",
        "evidence_lane": "VERIFIED_EXPLOIT",
        "epistemic_status": "PROVEN_RUNTIME",
        "independent_oracles": ["ast_cfg", "runtime_poe_harness"],
        "file_path": "src/api/orders_controller.py",
        "line_number": 42,
        "poe_level": 3,
        "runtime_poe_verified": True,
        "poc_verified_runtime": True,
        "verification_backend": "linux_poc_runner",
        "poc_transcript": "exit_code=0 stdout='CROSS_TENANT_ROWS_RETURNED'",
        "taint_path": "req.query['order_id'] -> orders_controller -> SELECT without tenant_id",
        "attacker_entry_point": "HTTP query req.query['order_id']",
        "trust_boundary": "untrusted tenant A request -> tenant B SQL row read",
        "sink_expression": "db.execute('SELECT * FROM orders WHERE id=' + req.query['order_id'])",
        "github_repo": "acme/gateway",
        "evidence": "Cross-tenant query returned tenant B rows in local test harness.",
    }
    novel_finding = {
        "rule_id": "SEM-PROXY-SECRET-LEAK-009",
        "title": "Credential proxy leaks never-on-wire signing secret via redirect",
        "severity": "CRITICAL",
        "cwe": "CWE-200",
        "scanner": "SemanticBoundaryDetector",
        "evidence_lane": "VERIFIED_EXPLOIT",
        "epistemic_status": "PROVEN_RUNTIME",
        "independent_oracles": ["ast_cfg", "runtime_poe_harness"],
        "file_path": "src/proxy/egress_signer.py",
        "line_number": 88,
        "poe_level": 3,
        "runtime_poe_verified": True,
        "poc_verified_runtime": True,
        "verification_backend": "linux_poc_runner",
        "poc_transcript": "exit_code=0 stdout='X-Signing-Secret observed on loopback redirect'",
        "taint_path": "req.query['redirect_uri'] -> egress_signer -> forward X-Signing-Secret",
        "attacker_entry_point": "HTTP query req.query['redirect_uri']",
        "trust_boundary": "untrusted redirect target -> internal credential header forwarding",
        "sink_expression": "http.request(req.query['redirect_uri'], headers={'X-Signing-Secret': secret})",
        "github_repo": "acme/gateway",
        "evidence": "Loopback redirect server received X-Signing-Secret header.",
    }

    porter = HackerOnePorter(output_dir=str(tmp_path / "h1_out"))
    res = porter.port_findings(
        [dup_finding, novel_finding],
        program_handle="example-bounty",
        cool_off_mode=True,
        cash_tune=True,
        github_repo="acme/gateway",
        public_issue_cache_db=cache_db,
        _skip_pre_hunt_rl_sync=True,
    )

    # Duplicate blocked pre-draft and recorded in ticket store as duplicate_risk_hold
    assert res["eligible_drafts_count"] == 1
    assert res["drafts"][0]["source_rule_id"] == "SEM-PROXY-SECRET-LEAK-009"
    assert res["api_submissions"] == []
    assert res["browser_submissions"] == []
    assert any("public_issue_duplicate:UPSTREAM_MATCH_FOUND" in str(r.get("reason") or "") for r in res["rejected"])

    tickets = porter.ticket_store.list_tickets(limit=10)
    by_rule = {t["source_rule_id"]: t for t in tickets}
    assert by_rule["SEM-PARITY-TENANT-002"]["state"] == "duplicate_risk_hold"
    assert by_rule["SEM-PARITY-TENANT-002"]["duplicate_check_status"] == "UPSTREAM_MATCH_FOUND"
    assert by_rule["SEM-PROXY-SECRET-LEAK-009"]["state"] == "held_cool_off"

    # evaluate_hackerone_submission_violations blocks duplicate_check_status != CLEAR
    camp = HackerOneCampaign(
        handle="example-bounty",
        name="Example Bounty",
        url="https://hackerone.com/example-bounty",
        submit_url="https://hackerone.com/example-bounty/reports/new",
    )
    d_dup = build_hackerone_report_draft(dup_finding, camp, enable_intelligent_llm=False)
    d_dup.poc_verified_runtime = True
    gate_dup = evaluate_hackerone_submission_violations(
        d_dup,
        cool_off_mode=False,
        duplicate_check_status="UPSTREAM_MATCH_FOUND",
    )
    assert gate_dup.can_submit is False
    assert any(v["code"] == "duplicate_or_patched_upstream" for v in gate_dup.violations)
