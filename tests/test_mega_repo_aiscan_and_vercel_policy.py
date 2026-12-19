from __future__ import annotations

import asyncio
import json
import subprocess
import sys
import time
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import threading
from typing import Any

import pytest

RFCHUNT_ROOT = Path(__file__).resolve().parent.parent
if str(RFCHUNT_ROOT) not in sys.path:
    sys.path.insert(0, str(RFCHUNT_ROOT))

import revenue_cli
from engine.aiscan_integrator import AiscanIntegrator, _select_aiscan_native_targets
from engine.async_blackboard_runtime import (
    _prioritize_and_cap_repo_files,
    run_local_rfchunt_async,
    run_stage1_cpu_check,
)
from engine.freshness_watcher import FreshnessWatcher, WatchTarget
from engine.ml_program_selector import rank_hackerone_programs
from engine.parity_invariant_auditor import NOISE_DIR_SEGMENTS
from engine.program_eligibility_db import (
    ProgramEligibilityDB,
    get_program_policy_weight,
    is_program_deprioritized,
)
from scripts.autonomous_hunt import (
    compute_stage2_fast_ooda_timeout,
    compute_watchlist_sort_key,
)


def test_select_aiscan_native_targets_small_vs_mega(tmp_path: Path) -> None:
    small_repo = tmp_path / "small"
    (small_repo / "src").mkdir(parents=True)
    (small_repo / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")
    targets_small, is_mega_small = _select_aiscan_native_targets(small_repo, max_files=10)
    assert is_mega_small is False
    assert targets_small == [small_repo]

    mega_repo = tmp_path / "mega"
    for d in ("packages", "crates", "misc", "test", "examples", "docs", "bench", "evals", ".git"):
        (mega_repo / d).mkdir(parents=True)
    for i in range(12):
        (mega_repo / "packages" / f"f{i}.ts").write_text("export const x = 1;\n", encoding="utf-8")
    for i in range(5):
        (mega_repo / "test" / f"t{i}.ts").write_text("export const t = 1;\n", encoding="utf-8")

    targets_mega, is_mega = _select_aiscan_native_targets(mega_repo, max_files=10)
    assert is_mega is True
    names = [p.name for p in targets_mega]
    assert "packages" in names
    assert "crates" in names
    assert "misc" in names
    assert names.index("packages") < names.index("misc")
    assert names.index("crates") < names.index("misc")
    for noise_name in ("test", "examples", "docs", "bench", "evals", ".git"):
        assert noise_name not in names


def test_aiscan_integrator_clamps_deadline_and_handles_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "main.py").write_text("OPENAI_API_KEY = 'sk-proj-abc1234567890abcdef123456'\n", encoding="utf-8")

    integrator = AiscanIntegrator(reports_dir=tmp_path / "reports", auto_install=False)
    monkeypatch.setattr(integrator, "binary_path", Path("fake_aiscan.exe"))

    called_timeouts: list[float] = []

    def _timeout_run(*args: Any, **kwargs: Any) -> Any:
        called_timeouts.append(float(kwargs.get("timeout", -1)))
        raise subprocess.TimeoutExpired(cmd=args[0], timeout=kwargs.get("timeout", 0))

    monkeypatch.setattr(subprocess, "run", _timeout_run)

    # 1. Nearly exhausted deadline (<5s remaining) skips native entirely
    res_skip = integrator.scan_target(repo, deadline=time.monotonic() + 2.0)
    assert called_timeouts == []
    assert res_skip["engine"] == "python_ast_fallback"
    assert res_skip["total_findings"] >= 1

    # 2. Active deadline clamps native timeout and falls back cleanly on TimeoutExpired
    res_to = integrator.scan_target(repo, deadline=time.monotonic() + 20.0)
    assert len(called_timeouts) == 1
    assert 5.0 <= called_timeouts[0] <= 12.5
    assert res_to["engine"] == "python_ast_fallback"
    assert res_to["total_findings"] >= 1

    # 3. Mega-repo continues to next prioritized subdir after TimeoutExpired if >=5s remains
    mega = tmp_path / "mega_continue"
    (mega / "packages").mkdir(parents=True)
    (mega / "crates").mkdir(parents=True)
    for i in range(6):
        (mega / "packages" / f"p{i}.py").write_text("x = 1\n", encoding="utf-8")
    (mega / "crates" / "c.py").write_text("y = 2\n", encoding="utf-8")

    for i in range(105):
        (mega / "packages" / f"extra_{i}.py").write_text("z = 1\n", encoding="utf-8")
    monkeypatch.setenv("RFCHUNT_AISCAN_NATIVE_MAX_FILES", "100")
    seen_dirs: list[str] = []

    class _FakeProc:
        returncode = 0
        stdout = json.dumps({"findings": [{"type": "credential", "severity": "HIGH", "file": "c.py", "line": 1, "model": "t", "message": "ok"}]})

    def _subdir_run(*args: Any, **kwargs: Any) -> Any:
        target_arg = str(args[0][-1])
        seen_dirs.append(Path(target_arg).name)
        if Path(target_arg).name == "packages":
            raise subprocess.TimeoutExpired(cmd=args[0], timeout=kwargs.get("timeout", 0))
        return _FakeProc()

    monkeypatch.setattr(subprocess, "run", _subdir_run)
    res_cont = integrator.scan_target(mega, deadline=time.monotonic() + 50.0)
    assert seen_dirs == ["packages", "crates"]
    assert res_cont["engine"] == "haasonsaas/aiscan"


def test_prioritize_and_cap_repo_files_behavior() -> None:
    small = ["src/a.py", "test/b.py"]
    out_small, capped_small = _prioritize_and_cap_repo_files(small, max_files=10)
    assert capped_small is False
    assert out_small == small

    mega = [
        "test/t1.ts",
        "examples/e1.ts",
        "evals/ev1.py",
        "bench/b1.rs",
        "docs/d1.md",
        "other/z.txt",
        "packages/core/index.ts",
        "crates/engine/lib.rs",
        "src/server.py",
    ]
    out_mega, capped_mega = _prioritize_and_cap_repo_files(mega, max_files=4)
    assert capped_mega is True
    assert len(out_mega) == 4
    assert all(
        not any(seg in p for seg in ("test/", "examples/", "evals/", "bench/", "docs/"))
        for p in out_mega
    )
    assert {"packages/core/index.ts", "crates/engine/lib.rs", "src/server.py"}.issubset(set(out_mega))

    all_noise = ["examples/a.py", "examples/b.py", "examples/c.py"]
    out_fb, capped_fb = _prioritize_and_cap_repo_files(all_noise, max_files=2)
    assert capped_fb is True
    assert len(out_fb) == 2


def test_run_stage1_cpu_check_caps_mega_repos_and_preserves_small_repos(tmp_path: Path) -> None:
    small_repo = tmp_path / "small_repo"
    (small_repo / "tests").mkdir(parents=True)
    (small_repo / "src").mkdir(parents=True)
    (small_repo / "tests" / "test_leak.py").write_text("API_KEY = 'sk-test-1234567890abcdef'\n", encoding="utf-8")
    (small_repo / "src" / "main.py").write_text("x = 1\n", encoding="utf-8")

    small_res = run_stage1_cpu_check(
        {
            "repo_path": str(small_repo),
            "embedded": True,
            "no_external_scanners": True,
            "max_files": 500,
            "candidate_findings": [
                {
                    "engine": "test_seed",
                    "rule_id": "R1",
                    "title": "Test noise finding",
                    "file_path": "tests/test_leak.py",
                    "line": 1,
                }
            ],
        }
    )
    assert small_res["mega_repo_capped"] is False
    assert small_res["repo_files_total"] == 2
    assert small_res["repo_files_scanned"] == 2
    assert small_res["dropped_noise_count"] >= 1

    mega_repo = tmp_path / "mega_repo"
    (mega_repo / "src").mkdir(parents=True)
    (mega_repo / "docs").mkdir(parents=True)
    for i in range(110):
        (mega_repo / "src" / f"mod_{i}.py").write_text(f"val = {i}\n", encoding="utf-8")
    for i in range(20):
        (mega_repo / "docs" / f"doc_{i}.md").write_text("# doc\n", encoding="utf-8")

    mega_res = run_stage1_cpu_check(
        {
            "repo_path": str(mega_repo),
            "embedded": True,
            "no_external_scanners": True,
            "max_files": 100,
        }
    )
    assert mega_res["mega_repo_capped"] is True
    assert mega_res["repo_files_total"] == 130
    assert mega_res["repo_files_scanned"] == 100


def test_run_local_rfchunt_async_soft_budget_partial_timeout(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("x = 1\n", encoding="utf-8")

    seeds = [
        {
            "intent_type": "stage1_cpu",
            "payload": {"repo_path": str(repo), "embedded": True, "no_external_scanners": True},
        }
    ]
    res = asyncio.run(
        run_local_rfchunt_async(
            seeds,
            repo_path=repo,
            db_path=tmp_path / "bb.sqlite3",
            max_cpu_workers=1,
            max_duration_sec=0.0001,
        )
    )
    assert res["status"] == "partial_timeout"
    assert res["budget_exhausted"] is True


def test_compute_stage2_fast_ooda_timeout_tiers_and_overrides() -> None:
    # Default zero-timeout contract: unbounded (None, 0) regardless of file_count
    assert compute_stage2_fast_ooda_timeout(file_count=100, env={}) == (None, 0)
    assert compute_stage2_fast_ooda_timeout(file_count=6_000, env={}) == (None, 0)
    assert compute_stage2_fast_ooda_timeout(file_count=16_000, env={}) == (None, 0)

    # Explicit positive base_step_timeout_sec / env / positional overrides remain honored
    assert compute_stage2_fast_ooda_timeout(file_count=100, base_step_timeout_sec=600.0, env={}) == (600.0, 510)
    assert compute_stage2_fast_ooda_timeout(file_count=6_000, base_step_timeout_sec=600.0, env={}) == (900.0, 765)
    assert compute_stage2_fast_ooda_timeout(file_count=16_000, base_step_timeout_sec=600.0, env={}) == (1200.0, 1020)
    assert compute_stage2_fast_ooda_timeout(
        file_count=16_000, env={"RFCHUNT_STAGE2_FAST_OODA_TIMEOUT_SEC": "750"}
    ) == (750.0, 637)
    assert compute_stage2_fast_ooda_timeout(
        300.0, file_count=16_000, env={"RFCHUNT_STAGE2_FAST_OODA_TIMEOUT_SEC": "750"}
    ) == (300.0, 255)


def test_revenue_cli_fast_ooda_accepts_max_duration_and_max_files() -> None:
    parser = revenue_cli.build_parser()
    args = parser.parse_args(
        ["fast-ooda", "--target", ".", "--max-duration", "450", "--max-files", "2500"]
    )
    assert args.max_duration == 450.0
    assert args.max_files == 2500


def test_program_policy_weights_defaults_overrides_and_clamping() -> None:
    assert get_program_policy_weight("vercel", env={}) == 0.25
    assert is_program_deprioritized("vercel", env={}) is True
    assert get_program_policy_weight("shopify", env={}) == 1.0
    assert is_program_deprioritized("shopify", env={}) is False

    csv_env = {"RFCHUNT_PROGRAM_POLICY_WEIGHTS": "vercel=1.0, other=5.0, low=-2, bad=nan, malformed"}
    assert get_program_policy_weight("vercel", env=csv_env) == 1.0
    assert get_program_policy_weight("other", env=csv_env) == 2.0
    assert get_program_policy_weight("low", env=csv_env) == 0.0

    json_env = {"RFCHUNT_PROGRAM_POLICY_WEIGHTS": json.dumps({"vercel": 0.5, "acme": 9.0})}
    assert get_program_policy_weight("vercel", env=json_env) == 0.5
    assert get_program_policy_weight("acme", env=json_env) == 2.0


def test_compute_watchlist_sort_key_deprioritizes_vercel() -> None:
    k_vercel = compute_watchlist_sort_key(
        "vercel", 100.0, in_cooldown=False, already_done=False, orig_idx=0, env={}
    )
    k_other = compute_watchlist_sort_key(
        "shopify", 20.0, in_cooldown=False, already_done=False, orig_idx=1, env={}
    )
    k_done = compute_watchlist_sort_key(
        "shopify", 100.0, in_cooldown=False, already_done=True, orig_idx=2, env={}
    )
    assert k_other < k_vercel < k_done

    override_env = {"RFCHUNT_PROGRAM_POLICY_WEIGHTS": "vercel=1.0"}
    k_vercel_ov = compute_watchlist_sort_key(
        "vercel", 100.0, in_cooldown=False, already_done=False, orig_idx=0, env=override_env
    )
    k_other_ov = compute_watchlist_sort_key(
        "shopify", 20.0, in_cooldown=False, already_done=False, orig_idx=1, env=override_env
    )
    assert k_vercel_ov < k_other_ov


def test_rank_hackerone_programs_and_freshness_watcher_deprioritize_vercel(tmp_path: Path) -> None:
    db = ProgramEligibilityDB(tmp_path / "elig.sqlite3")
    now = datetime(2026, 12, 18, 12, 0, 0, tzinfo=UTC)
    for handle in ("acme_bbp", "vercel"):
        db.upsert(
            handle,
            "UNLOCKED",
            is_vdp=False,
            offers_bounties=True,
            bounty_max_usd=50000,
            response_efficiency_pct=95.0,
            first_response_hours=4.0,
            triage_hours=12.0,
            launched_at_utc=(now - timedelta(days=30)).isoformat(),
            source_repo_count=2,
            in_scope_repos=[f"{handle}/core"],
            now=now,
        )
    db.update_account_state(signal_established=True, signal_score=3.0, now=now)

    ranked_res = rank_hackerone_programs(eligibility_db=db, deterministic_bandit=True, now=now)
    handles = [r["handle"] for r in ranked_res["ranked_programs"]]
    assert "vercel" in handles and "acme_bbp" in handles
    assert handles.index("acme_bbp") < handles.index("vercel")
    vercel_row = next(r for r in ranked_res["ranked_programs"] if r["handle"] == "vercel")
    assert vercel_row["policy_weight"] == 0.25

    fresh_ts = (now - timedelta(hours=4)).strftime("%Y-%m-%dT%H:%M:%SZ")
    routes = {}
    for slug in ("vercel/next.js", "acme/core"):
        routes[f"/repos/{slug}/releases?per_page=5"] = (
            f'"etag-rel-{slug}"',
            [
                {
                    "tag_name": "v1.0.0",
                    "name": "Wasmtime sandbox & OAuth JWT verifier",
                    "target_commitish": "relsha1",
                    "published_at": fresh_ts,
                    "html_url": f"https://github.com/{slug}/releases/tag/v1.0.0",
                    "body": "Refactors WASI sandbox and JWT token parser.",
                }
            ],
        )
        routes[f"/repos/{slug}/pulls?state=closed&sort=updated&direction=desc&per_page=10"] = (f'"etag-pr-{slug}"', [])
        routes[f"/repos/{slug}/commits?per_page=10"] = (f'"etag-cm-{slug}"', [])

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            entry = routes.get(self.path)
            if entry is None:
                self.send_response(404)
                self.end_headers()
                return
            etag, payload = entry
            body = json.dumps(payload).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("ETag", etag)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        watcher = FreshnessWatcher(
            api_base=f"http://127.0.0.1:{server.server_port}",
            token="",
            state_db=tmp_path / "freshness.db",
            now_utc=now,
        )
        rep = watcher.poll_watchlist(
            [
                WatchTarget(program="vercel", repo="vercel/next.js", bounty_tier="High"),
                WatchTarget(program="acme_bbp", repo="acme/core", bounty_tier="High"),
            ],
            freshness_hours=72,
            min_score=20,
            skip_seen=False,
        )
        watcher.close()
    finally:
        server.shutdown()
        server.server_close()

    progs = [c.program for c in rep.candidates]
    assert "vercel" in progs and "acme_bbp" in progs
    assert progs.index("acme_bbp") < progs.index("vercel")


def test_noise_dir_segments_includes_new_dirs_and_excludes_errors() -> None:
    for seg in ("evals", "bench", "stories", "__snapshots__"):
        assert seg in NOISE_DIR_SEGMENTS
    assert "errors" not in NOISE_DIR_SEGMENTS
