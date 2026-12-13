"""
Unit & regression tests for RFCHunt Self-Healing Queue-Starvation Detector &
Hawkes/Gittins Replenisher (`engine/queue_replenisher.py`) and Stage 3C AutoHunt wiring.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

from engine.cli_cmd_scanners import build_autonomous_hunt_argv
from engine.cli_parser import build_swarm_parser
from engine.hunt_dedup_db import HuntDedupDB
from engine.program_eligibility_db import ProgramEligibilityDB
from engine.queue_replenisher import (
    QueueStarvationReplenisher,
    assess_queue_starvation,
    compute_hawkes_competing_risks_win_prob,
    compute_repo_attack_surface_score,
    is_low_ev_docs_or_samples_repo,
    rank_programs_for_replenishment,
    record_timed_out_target,
)
from engine.repo_cloner import CloneResult, parse_clone_spec
import hunt
from scripts.autonomous_hunt import build_parser as build_ah_parser, execute_hunt_cycle


def test_hawkes_competing_risks_favors_fresh_low_star_over_crowded_stale() -> None:
    fresh_low = compute_hawkes_competing_risks_win_prob(
        stars=2, watchers=1, age_hours=3.0, recent_push_count=2, is_vdp=True
    )
    stale_crowded = compute_hawkes_competing_risks_win_prob(
        stars=25000, watchers=500, age_hours=48.0, recent_push_count=1, is_vdp=False
    )
    private_fresh = compute_hawkes_competing_risks_win_prob(
        stars=0, watchers=0, age_hours=6.0, recent_push_count=1, is_private=True
    )
    assert 0.0 < stale_crowded["p_win"] < fresh_low["p_win"] <= 1.0
    assert fresh_low["p_win"] > 10.0 * stale_crowded["p_win"]
    assert private_fresh["p_win"] > 0.85


def test_assess_queue_starvation_catches_all_skipped_and_clears_on_fresh_work() -> None:
    s_all_proc = assess_queue_starvation(
        [
            {"program": "ibm", "status": "skipped_already_processed"},
            {"program": "circle-bbp", "status": "skipped_already_processed"},
        ],
        har_hunted_count=0,
    )
    assert s_all_proc.starvation_detected is True
    assert s_all_proc.reason == "all_targets_already_processed"

    s_mixed = assess_queue_starvation(
        [
            {"program": "shopify", "status": "skipped_ineligible"},
            {"program": "ibm", "status": "skipped_already_processed"},
        ],
        har_hunted_count=0,
    )
    assert s_mixed.starvation_detected is True
    assert s_mixed.skipped_ineligible_count == 1
    assert s_mixed.skipped_already_processed_count == 1

    s_har_ok = assess_queue_starvation(
        [{"program": "ibm", "status": "skipped_already_processed"}],
        har_hunted_count=1,
    )
    assert s_har_ok.starvation_detected is False

    s_fresh_repo = assess_queue_starvation(
        [{"program": "ibm", "fast_ooda_status": "ok"}],
        har_hunted_count=0,
    )
    assert s_fresh_repo.starvation_detected is False
    assert s_fresh_repo.fresh_audited_count == 1


def test_gittins_program_ranking_respects_signal_recovery_and_eligibility(tmp_path: Path) -> None:
    elig_p = tmp_path / "elig.sqlite3"
    db = ProgramEligibilityDB(db_path=elig_p)
    db.upsert(
        "ibm",
        "UNLOCKED",
        is_vdp=True,
        offers_bounties=False,
        in_scope_repos=["https://github.com/IBM/mcp-composer"],
    )
    db.upsert(
        "circle-bbp",
        "UNLOCKED",
        is_vdp=False,
        offers_bounties=True,
        bounty_max_usd=100000,
        in_scope_repos=["https://github.com/circlefin/evm-cctp-contracts"],
    )
    db.upsert(
        "shopify",
        "BLOCKED_SIGNAL",
        signal_required=1.0,
        offers_bounties=True,
        bounty_max_usd=50000,
        in_scope_repos=["https://github.com/Shopify/shopify-app-js"],
    )
    db.upsert(
        "bad_prog",
        "UNLOCKED",
        is_vdp=False,
        offers_bounties=True,
        in_scope_repos=["https://github.com/bad/repo"],
    )

    rl_state = {
        "program_stats": {
            "ibm": {"positive": 4, "duplicate": 1, "informative": 0, "not_applicable": 0, "total": 5},
            "bad_prog": {"positive": 0, "duplicate": 0, "informative": 3, "not_applicable": 3, "total": 6},
        }
    }
    ranked_rec = rank_programs_for_replenishment(
        eligibility_db=db,
        signal_score=0.33,
        rl_state=rl_state,
    )
    handles = [p.handle for p in ranked_rec]
    assert "shopify" not in handles  # Blocked by Signal=1.0 > 0.33
    assert "bad_prog" not in handles  # Filtered by NA>=2 and positive==0 during Signal Recovery
    assert handles[0] == "ibm"  # Proven +7 Signal builder ranked first during recovery
    assert "circle-bbp" in handles

    # Single-repo scope URLs must NOT expand to org-wide wildcards unless explicitly `github.com/<org>/*`
    db.upsert(
        "single_repo_prog",
        "UNLOCKED",
        is_vdp=True,
        scope_summary="In scope: https://github.com/exampleorg/only-this-repo",
        in_scope_repos=["https://github.com/exampleorg/only-this-repo"],
    )
    ranked_single = rank_programs_for_replenishment(eligibility_db=db, signal_score=0.33, rl_state=rl_state)
    single_row = next(p for p in ranked_single if p.handle == "single_repo_prog")
    assert single_row.github_orgs == ()


def test_queue_replenisher_discovers_filters_processed_respects_ram_and_dry_run(tmp_path: Path) -> None:
    elig_p = tmp_path / "elig.sqlite3"
    db = ProgramEligibilityDB(db_path=elig_p)
    db.upsert(
        "ibm",
        "UNLOCKED",
        is_vdp=True,
        offers_bounties=False,
        in_scope_repos=["https://github.com/IBM/already-done"],
    )
    db.upsert(
        "circle-bbp",
        "UNLOCKED",
        is_vdp=False,
        offers_bounties=True,
        bounty_max_usd=50000,
        in_scope_repos=[
            "https://github.com/circlefin/evm-cctp-contracts",
            "https://github.com/circlefin/solana-cctp-contracts",
        ],
    )

    dedup = HuntDedupDB(tmp_path / "hunt_state.sqlite3")
    done_dir = tmp_path / "IBM__already-done"
    done_dir.mkdir()
    dedup.record_processed_target("ibm", done_dir, repo_slug="IBM/already-done", commit_sha="a" * 40)

    now_iso = (datetime.now(UTC) - timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")

    def fake_gh_fetcher(org: str) -> list[dict]:
        if org == "IBM":
            return [
                {
                    "full_name": "IBM/already-done",
                    "archived": False,
                    "disabled": False,
                    "fork": False,
                    "size": 1200,
                    "language": "Python",
                    "stargazers_count": 5,
                    "watchers_count": 2,
                    "pushed_at": now_iso,
                },
                {
                    "full_name": "IBM/huge-monorepo",
                    "archived": False,
                    "disabled": False,
                    "fork": False,
                    "size": 999999,  # > 40 MB RAM cap -> filtered!
                    "language": "Python",
                    "stargazers_count": 3,
                    "watchers_count": 1,
                    "pushed_at": now_iso,
                },
                {
                    "full_name": "IBM/fresh-mcp-guard",
                    "archived": False,
                    "disabled": False,
                    "fork": False,
                    "size": 2048,
                    "language": "Python",
                    "stargazers_count": 4,
                    "watchers_count": 1,
                    "pushed_at": now_iso,
                },
            ]
        return []

    def fake_cloner(raw_spec: str, cache_root: Path, **kwargs) -> CloneResult:
        spec = parse_clone_spec(raw_spec)
        dest = Path(cache_root) / spec.cache_dir_name
        dest.mkdir(parents=True, exist_ok=True)
        (dest / "main.py").write_text("x = 1\n", encoding="utf-8")
        return CloneResult(status="cloned", spec=spec, local_path=str(dest))

    out_root = tmp_path / "out_rep"
    repl = QueueStarvationReplenisher(
        eligibility_db=db,
        dedup_db=dedup,
        github_org_fetcher=fake_gh_fetcher,
        free_ram_probe=lambda: 2.5,
        cloner_fn=fake_cloner,
    )

    # 1. Dry-run performs zero writes and returns planned candidates from local DB
    dry_res = repl.replenish(out_root=out_root, max_replenish=2, signal_score=0.33, dry_run=True)
    assert dry_res["status"] == "dry_run_planned"
    assert len(dry_res["planned_candidates"]) == 2
    assert not out_root.exists()

    # 2. Low-RAM deferral triggers when live free RAM < 1.2 GB
    repl_low = QueueStarvationReplenisher(
        eligibility_db=db,
        dedup_db=dedup,
        github_org_fetcher=fake_gh_fetcher,
        free_ram_probe=lambda: 0.75,
        cloner_fn=fake_cloner,
    )
    low_res = repl_low.replenish(out_root=out_root, max_replenish=2, signal_score=0.33, dry_run=False)
    assert low_res["status"] == "deferred_low_ram"
    assert low_res["replenished_count"] == 0

    # 3. Normal live replenish skips IBM/already-done & IBM/huge-monorepo and clones fresh unlocked repos
    live_res = repl.replenish(out_root=out_root, max_replenish=2, signal_score=0.33, offline=False, dry_run=False)
    assert live_res["status"] == "replenished"
    assert live_res["replenished_count"] == 2
    slugs = [t["repo_slug"] for t in live_res["replenished_targets"]]
    assert "IBM/already-done" not in slugs
    assert "IBM/huge-monorepo" not in slugs
    assert (out_root / "replenished_targets.json").is_file()


def test_autohunt_cli_auto_replenish_flags_and_starvation_detection(tmp_path: Path) -> None:
    # 1. Unified CLI -> hunt.py -> scripts/autonomous_hunt.py flag forwarding
    sp = build_swarm_parser()
    ns = sp.parse_args(["--hunt", "--auto-replenish", "--auto-replenish-max", "3", "--once", "--dry-run"])
    argv = build_autonomous_hunt_argv(ns)
    assert "--auto-replenish" in argv
    assert "--auto-replenish-max" in argv and "3" in argv
    ns_hunt = hunt.build_parser().parse_args(argv)
    fwd = hunt.build_hunt_argv(ns_hunt)
    assert "--auto-replenish" in fwd and "--auto-replenish-max" in fwd

    # 2. Starvation detection during execute_hunt_cycle when all targets are skipped_ineligible
    elig_p = tmp_path / "elig_starve.sqlite3"
    db = ProgramEligibilityDB(db_path=elig_p)
    db.upsert("locked_prog", "BLOCKED_SIGNAL", signal_required=2.0)
    db.upsert("ibm", "UNLOCKED", is_vdp=True, in_scope_repos=["https://github.com/IBM/fresh-demo"])

    locked_dir = tmp_path / "locked_repo"
    locked_dir.mkdir()
    (locked_dir / "a.py").write_text("x = 1\n", encoding="utf-8")

    ah_parser = build_ah_parser()
    out_dir = tmp_path / "starve_dry_out"
    res = execute_hunt_cycle(
        ah_parser.parse_args(
            [
                "--target",
                f"locked_prog={locked_dir}",
                "--eligibility-db",
                str(elig_p),
                "--out",
                str(out_dir),
                "--auto-replenish",
                "--dry-run",
                "--no-browser-hunt",
                "--no-llm",
                "--skip-freshness",
                "--skip-lean",
                "--skip-qa-drafts",
                "--skip-check-drafts",
                "--skip-email-sync",
                "--skip-ml-ranking",
                "--skip-har-hunt",
                "--signal-score",
                "0.33",
            ]
        ),
        cycle_num=1,
    )
    qs = res["queue_starvation"]
    assert qs["starvation_detected"] is True
    assert qs["skipped_ineligible_count"] == 1
    assert qs["replenish_status"] == "dry_run_planned"
    assert len(qs["planned_candidates"]) >= 1
    assert not out_dir.exists()


def test_timeout_cooldown_rotates_away_from_timed_out_repo_and_expires_after_24h(tmp_path: Path) -> None:
    import json

    elig_p = tmp_path / "elig_to.sqlite3"
    db = ProgramEligibilityDB(db_path=elig_p)
    db.upsert(
        "ibm",
        "UNLOCKED",
        is_vdp=True,
        offers_bounties=False,
        in_scope_repos=[
            "https://github.com/IBM/slow-timeout-repo",
            "https://github.com/IBM/fast-fresh-repo",
        ],
    )

    out_root = tmp_path / "out_to"

    # Dry-run record must NOT write files
    dry_rec = record_timed_out_target(
        out_root,
        program="ibm",
        repo_slug="IBM/slow-timeout-repo",
        reason="stage3_ensemble_audit:timeout",
        dry_run=True,
    )
    assert dry_rec["recorded"] is False
    assert dry_rec["dry_run"] is True
    assert not out_root.exists()

    # Live record normalizes cache-dir `IBM__slow-timeout-repo` -> `ibm/slow-timeout-repo`
    rec1 = record_timed_out_target(
        out_root,
        program="ibm",
        target_path=out_root / "repos_cache" / "IBM__slow-timeout-repo",
        reason="stage3_ensemble_audit:timeout",
        dry_run=False,
    )
    assert rec1["recorded"] is True
    assert rec1["slug"] == "ibm/slow-timeout-repo"
    assert rec1["entry"]["timeout_count"] == 1

    # Second timeout increments timeout_count
    rec2 = record_timed_out_target(
        out_root,
        program="ibm",
        repo_slug="IBM/slow-timeout-repo",
        reason="stage3_ensemble_audit:timeout",
        dry_run=False,
    )
    assert rec2["entry"]["timeout_count"] == 2

    def fake_cloner(raw_spec: str, cache_root: Path, **kwargs) -> CloneResult:
        spec = parse_clone_spec(raw_spec)
        dest = Path(cache_root) / spec.cache_dir_name
        dest.mkdir(parents=True, exist_ok=True)
        (dest / "app.py").write_text("x = 1\n", encoding="utf-8")
        return CloneResult(status="cloned", spec=spec, local_path=str(dest))

    repl = QueueStarvationReplenisher(
        eligibility_db=db,
        free_ram_probe=lambda: 3.0,
        cloner_fn=fake_cloner,
    )
    res = repl.replenish(out_root=out_root, max_replenish=2, signal_score=0.33, offline=True, dry_run=False)
    assert res["status"] == "replenished"
    assert res["timed_out_cooldown_active"] == 1
    slugs = [t["repo_slug"] for t in res["replenished_targets"]]
    assert "IBM/slow-timeout-repo" not in slugs
    assert "IBM/fast-fresh-repo" in slugs

    # Backdate timed_out_utc by 25h -> cooldown expires and repo becomes eligible again
    state_p = out_root / "replenished_targets.json"
    sdoc = json.loads(state_p.read_text(encoding="utf-8"))
    expired_iso = (datetime.now(UTC) - timedelta(hours=25)).strftime("%Y-%m-%dT%H:%M:%SZ")
    sdoc["timed_out_targets"]["ibm/slow-timeout-repo"]["timed_out_utc"] = expired_iso
    state_p.write_text(json.dumps(sdoc, indent=2), encoding="utf-8")

    cands, _ = repl.discover_candidates(
        signal_score=0.33,
        timeout_cooldown_map=sdoc["timed_out_targets"],
        offline=True,
    )
    cand_slugs = {c.repo_slug for c in cands}
    assert "IBM/slow-timeout-repo" in cand_slugs


def test_attack_surface_scoring_prioritizes_mcp_servers_over_autogen_sdks_and_skips_docs(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.delenv("RFCHUNT_OFFLINE", raising=False)
    mcp_score, mcp_tags = compute_repo_attack_surface_score(
        "IBM/mcp-auth-gateway",
        description="MCP proxy gateway with OAuth verification",
        language="Python",
    )
    sdk_score, sdk_tags = compute_repo_attack_surface_score(
        "IBM/networking-go-sdk",
        description="Generated Go client SDK",
        language="Go",
    )
    assert mcp_score > 0.10
    assert sdk_score < -0.20
    assert "autogen_client_sdk_penalty" in sdk_tags
    assert any(t.startswith("surface:") for t in mcp_tags)
    assert is_low_ev_docs_or_samples_repo("aws/aws-networking-best-practices") is True
    assert is_low_ev_docs_or_samples_repo("IBM/mcp-auth-gateway") is False

    elig_p = tmp_path / "elig_surf.sqlite3"
    db = ProgramEligibilityDB(db_path=elig_p)
    db.upsert("ibm", "UNLOCKED", is_vdp=True, in_scope_repos=[])
    now_iso = (datetime.now(UTC) - timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")

    def fake_gh(org: str) -> list[dict]:
        if org != "IBM":
            return []
        return [
            {
                "full_name": "IBM/aws-networking-best-practices",
                "archived": False,
                "disabled": False,
                "fork": False,
                "size": 500,
                "language": "Python",
                "stargazers_count": 2,
                "watchers_count": 1,
                "pushed_at": now_iso,
            },
            {
                "full_name": "IBM/networking-go-sdk",
                "archived": False,
                "disabled": False,
                "fork": False,
                "size": 1200,
                "language": "Go",
                "stargazers_count": 2,
                "watchers_count": 1,
                "pushed_at": now_iso,
            },
            {
                "full_name": "IBM/mcp-auth-gateway",
                "archived": False,
                "disabled": False,
                "fork": False,
                "size": 1200,
                "language": "Python",
                "description": "MCP OAuth gateway server",
                "stargazers_count": 2,
                "watchers_count": 1,
                "pushed_at": now_iso,
            },
        ]

    repl = QueueStarvationReplenisher(eligibility_db=db, github_org_fetcher=fake_gh)
    cands, _ = repl.discover_candidates(signal_score=0.33, offline=False, dry_run=False)
    slugs = [c.repo_slug for c in cands]
    assert "IBM/aws-networking-best-practices" not in slugs
    assert slugs[0] == "IBM/mcp-auth-gateway"
    assert slugs.index("IBM/mcp-auth-gateway") < slugs.index("IBM/networking-go-sdk")

