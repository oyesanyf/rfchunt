from __future__ import annotations

import inspect
import json
import subprocess
import sys
from pathlib import Path

import pytest

RFCHUNT_ROOT = Path(__file__).resolve().parent.parent
if str(RFCHUNT_ROOT) not in sys.path:
    sys.path.insert(0, str(RFCHUNT_ROOT))

from scripts import autonomous_hunt as ah


def _run_git(cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
    )


def _init_bare_repo_with_commits(base: Path) -> tuple[Path, Path]:
    bare = base / "upstream.git"
    bare.mkdir(parents=True, exist_ok=True)
    _run_git(bare, "init", "--bare")

    work = base / "work_author"
    _run_git(base, "clone", str(bare), str(work))
    _run_git(work, "config", "user.email", "test@example.com")
    _run_git(work, "config", "user.name", "Test User")
    (work / "README.md").write_text("v1\n", encoding="utf-8")
    _run_git(work, "add", "README.md")
    _run_git(work, "commit", "-m", "initial")
    _run_git(work, "branch", "-M", "main")
    _run_git(work, "push", "-u", "origin", "main")
    _run_git(bare, "symbolic-ref", "HEAD", "refs/heads/main")
    return bare, work


def test_diverged_shallow_clone_inside_repos_cache_updates_via_fetch_and_reset(tmp_path: Path) -> None:
    bare, work = _init_bare_repo_with_commits(tmp_path)

    repos_cache = tmp_path / "repos_cache"
    repos_cache.mkdir(parents=True, exist_ok=True)
    cached_repo = repos_cache / "owner__demo"
    _run_git(tmp_path, "clone", "--depth", "1", f"file://{bare.as_posix()}", str(cached_repo))
    _run_git(cached_repo, "config", "user.email", "local@example.com")
    _run_git(cached_repo, "config", "user.name", "Local Cache")

    # Diverge local shallow commit AND force-push a rewritten upstream commit
    (cached_repo / "local_graft.txt").write_text("stale local\n", encoding="utf-8")
    _run_git(cached_repo, "add", "local_graft.txt")
    _run_git(cached_repo, "commit", "-m", "local diverged commit")

    (work / "README.md").write_text("v2 rewritten\n", encoding="utf-8")
    _run_git(work, "add", "README.md")
    _run_git(work, "commit", "--amend", "-m", "force pushed upstream")
    _run_git(work, "push", "--force", "origin", "main")
    upstream_sha = _run_git(work, "rev-parse", "HEAD").stdout.strip()

    res = ah.sync_cached_git_repo(
        cached_repo,
        repos_cache,
        label="git_pull:owner/demo",
        env={},
        timeout_sec=30.0,
        max_attempts=3,
    )

    assert res["status"] == "ok"
    assert res["exit_code"] == 0
    assert res["sync_mode"] == "fetch_reset_cached"
    assert res["inside_repos_cache"] is True
    assert res["attempts"] == 1
    cached_sha = _run_git(cached_repo, "rev-parse", "HEAD").stdout.strip()
    assert cached_sha == upstream_sha
    assert (cached_repo / "README.md").read_text(encoding="utf-8") == "v2 rewritten\n"
    assert not (cached_repo / "local_graft.txt").exists()


def test_repo_outside_repos_cache_never_runs_reset_hard(tmp_path: Path) -> None:
    bare, work = _init_bare_repo_with_commits(tmp_path)

    repos_cache = tmp_path / "repos_cache"
    repos_cache.mkdir(parents=True, exist_ok=True)

    external_repo = tmp_path / "external_checkout"
    _run_git(tmp_path, "clone", "--depth", "1", f"file://{bare.as_posix()}", str(external_repo))
    _run_git(external_repo, "config", "user.email", "local@example.com")
    _run_git(external_repo, "config", "user.name", "Local User")
    (external_repo / "important_local.txt").write_text("keep me\n", encoding="utf-8")
    _run_git(external_repo, "add", "important_local.txt")
    _run_git(external_repo, "commit", "-m", "local unpushed work")
    local_sha = _run_git(external_repo, "rev-parse", "HEAD").stdout.strip()

    (work / "README.md").write_text("v2 upstream\n", encoding="utf-8")
    _run_git(work, "add", "README.md")
    _run_git(work, "commit", "-m", "upstream advance")
    _run_git(work, "push", "origin", "main")

    res = ah.sync_cached_git_repo(
        external_repo,
        repos_cache,
        label="git_pull:external",
        env={},
        timeout_sec=30.0,
        max_attempts=3,
    )

    assert res["sync_mode"] == "pull_ff_only_external"
    assert res["inside_repos_cache"] is False
    assert res["status"] == "failed"
    assert res["attempts"] == 1
    assert "--ff-only" in res["command"]
    assert "reset" not in res["command"]
    assert _run_git(external_repo, "rev-parse", "HEAD").stdout.strip() == local_sha
    assert (external_repo / "important_local.txt").is_file()


def test_compute_stage3_ensemble_timeout_scales_and_honors_overrides() -> None:
    # Default zero-timeout contract: returns (None, 0) unbounded when no override is supplied
    assert ah.compute_stage3_ensemble_timeout(
        model="huihui_ai/foundation-sec-abliterated:8b",
        no_llm=False,
        embedded=False,
        free_vram_mb=0.0,
        free_ram_gb=27.0,
        cpu_busy_pct=50.0,
        env={},
    ) == (None, 0)
    assert ah.compute_stage3_ensemble_timeout(
        model=None,
        no_llm=True,
        embedded=False,
        free_vram_mb=0.0,
        free_ram_gb=27.0,
        cpu_busy_pct=50.0,
        env={},
    ) == (None, 0)

    # Explicit positive base_step_timeout_sec preserves hardware-aware scaling
    hard_cpu, soft_cpu = ah.compute_stage3_ensemble_timeout(
        base_step_timeout_sec=600.0,
        model="huihui_ai/foundation-sec-abliterated:8b",
        no_llm=False,
        embedded=False,
        free_vram_mb=0.0,
        free_ram_gb=27.0,
        cpu_busy_pct=50.0,
        env={},
    )
    assert hard_cpu is not None and hard_cpu >= 1800.0
    assert soft_cpu == int(hard_cpu * 0.85)

    hard_no_llm, soft_no_llm = ah.compute_stage3_ensemble_timeout(
        base_step_timeout_sec=600.0,
        model=None,
        no_llm=True,
        embedded=False,
        free_vram_mb=0.0,
        free_ram_gb=27.0,
        cpu_busy_pct=50.0,
        env={},
    )
    assert hard_no_llm is not None and hard_no_llm >= 900.0
    assert soft_no_llm == int(hard_no_llm * 0.85)

    hard_env, soft_env = ah.compute_stage3_ensemble_timeout(
        model="huihui_ai/foundation-sec-abliterated:8b",
        no_llm=False,
        embedded=False,
        env={"RFCHUNT_STAGE3_ENSEMBLE_TIMEOUT_SEC": "2400"},
    )
    assert hard_env == 2400.0
    assert soft_env == int(2400 * 0.85)

    hard_cli, soft_cli = ah.compute_stage3_ensemble_timeout(
        1500.0,
        model="huihui_ai/foundation-sec-abliterated:8b",
        env={"RFCHUNT_STAGE3_ENSEMBLE_TIMEOUT_SEC": "2400"},
    )
    assert hard_cli == 1500.0
    assert soft_cli == int(1500 * 0.85)


def test_classify_hunt_step_failure_categories() -> None:
    assert ah.classify_hunt_step_failure(0, "ok", "", False) == "ok"
    assert ah.classify_hunt_step_failure(124, "", "timed out", True) == "timeout"
    assert ah.classify_hunt_step_failure(1, "", "MemoryError: cannot allocate", False) == "oom_or_memory"
    assert ah.classify_hunt_step_failure(1, "", "OllamaLockTimeoutError on :11434", False) == "ollama_busy"
    assert ah.classify_hunt_step_failure(128, "", "fatal: unable to access: Could not resolve host", False) == "transient"
    assert ah.classify_hunt_step_failure(128, "", "fatal: index.lock: File exists", False) == "transient"
    assert ah.classify_hunt_step_failure(2, "", "usage: rfc_hunt_swarm.py\nunrecognized arguments: --bad", False) == "fatal_cli_or_roe"
    assert ah.classify_hunt_step_failure(128, "", "remote: Repository not found. 404", False) == "fatal_cli_or_roe"


def test_compute_adaptive_retry_plan_timeout_preserves_model_and_scales_budget() -> None:
    base_argv = [
        sys.executable,
        "rfc_hunt_swarm.py",
        "ensemble-audit",
        "--target",
        "C:/repo",
        "--max-duration",
        "1530",
        "--swarm-workers",
        "4",
        "--model",
        "huihui_ai/foundation-sec-abliterated:8b",
    ]
    plan = ah.compute_adaptive_retry_plan(
        1,
        "timeout",
        1800.0,
        base_argv,
        free_ram_gb=10.0,
        completed_tools=["formal_lean4", "semgrep_oss"],
        max_attempts=2,
    )
    assert plan["should_retry"] is True
    assert plan["next_timeout_sec"] == 2700.0
    next_argv = plan["next_argv"]
    assert "--no-llm" not in next_argv
    assert "--model" in next_argv
    assert "huihui_ai/foundation-sec-abliterated:8b" in next_argv
    assert "--resume" in next_argv
    assert next_argv[next_argv.index("--max-duration") + 1] == str(int(2700 * 0.85))
    assert next_argv[next_argv.index("--swarm-workers") + 1] == "1"
    disabled_val = next_argv[next_argv.index("--disabled-tools") + 1]
    assert "formal_lean4" in disabled_val and "semgrep_oss" in disabled_val
    assert plan["env_overrides"].get("RFCHUNT_SCANNER_INNER_WORKERS") == "1"

    # Unbounded zero-timeout plan preserves next_timeout_sec=None, --model, and cool-off backoff_sec
    unbounded_plan = ah.compute_adaptive_retry_plan(
        1,
        "transient",
        None,
        [sys.executable, "rfc_hunt_swarm.py", "ensemble-audit", "--model", "huihui_ai/glm-4.7-flash-abliterated:latest"],
        max_attempts=2,
    )
    assert unbounded_plan["should_retry"] is True
    assert unbounded_plan["next_timeout_sec"] is None
    assert unbounded_plan["backoff_sec"] > 0.0
    assert "--no-llm" not in unbounded_plan["next_argv"]
    assert "huihui_ai/glm-4.7-flash-abliterated:latest" in unbounded_plan["next_argv"]


def test_compute_adaptive_retry_plan_fatal_stops_and_git_transient_retries() -> None:
    fatal_plan = ah.compute_adaptive_retry_plan(
        1,
        "fatal_cli_or_roe",
        1800.0,
        ["python", "rfc_hunt_swarm.py", "ensemble-audit", "--model", "m"],
        max_attempts=3,
    )
    assert fatal_plan["should_retry"] is False

    git_plan_1 = ah.compute_adaptive_retry_plan(
        1,
        "transient",
        120.0,
        ["git", "fetch", "--depth", "1", "origin"],
        max_attempts=3,
        is_git_sync=True,
    )
    assert git_plan_1["should_retry"] is True
    assert 1.5 <= git_plan_1["backoff_sec"] <= 1.85

    git_plan_2 = ah.compute_adaptive_retry_plan(
        2,
        "transient",
        120.0,
        ["git", "fetch", "--depth", "1", "origin"],
        max_attempts=3,
        is_git_sync=True,
    )
    assert git_plan_2["should_retry"] is True
    assert 3.0 <= git_plan_2["backoff_sec"] <= 3.35

    git_plan_3 = ah.compute_adaptive_retry_plan(
        3,
        "transient",
        120.0,
        ["git", "fetch", "--depth", "1", "origin"],
        max_attempts=3,
        is_git_sync=True,
    )
    assert git_plan_3["should_retry"] is False


def test_stage3_ensemble_audit_preserves_model_and_forwards_max_duration(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    target = tmp_path / "repo"
    target.mkdir(parents=True, exist_ok=True)
    out_dir = tmp_path / "out"
    recorded_cmds: list[list[str]] = []
    recorded_timeouts: list[float] = []

    def _fake_run_step(label: str, cmd, *, cwd: Path, env: dict[str, str], timeout_sec: float = 600.0, dry_run: bool = False):
        if label.startswith("stage3_ensemble_audit:"):
            recorded_cmds.append(list(cmd))
            recorded_timeouts.append(float(timeout_sec))
        return {
            "label": label,
            "status": "ok",
            "exit_code": 0,
            "duration_sec": 0.1,
            "command": list(cmd),
            "stdout_tail": "{}",
            "stderr_tail": "",
        }

    monkeypatch.setattr(ah, "run_step", _fake_run_step)
    monkeypatch.setattr(ah, "probe_http_fast", lambda *a, **kw: False)
    monkeypatch.setattr(ah, "discover_ollama_models", lambda *a, **kw: [])
    monkeypatch.setattr(ah, "compute_stage3_ensemble_timeout", lambda *a, **kw: (1800.0, 1530))

    rc = ah.main(
        [
            "--no-browser-hunt",
            "--skip-freshness",
            "--skip-har-hunt",
            "--skip-email-sync",
            "--skip-lean",
            "--skip-qa-drafts",
            "--skip-check-drafts",
            "--skip-ml-ranking",
            "--no-stage-drafts",
            "--no-auto-replenish",
            "--no-auto-reclaim-memory",
            "--no-langgraph",
            "--allow-blocked",
            "--target",
            str(target),
            "--out",
            str(out_dir),
            "--model",
            "huihui_ai/foundation-sec-abliterated:8b",
        ]
    )
    assert rc == 0
    assert len(recorded_cmds) == 1
    cmd = recorded_cmds[0]
    assert "--no-llm" not in cmd
    assert "--model" in cmd
    assert "huihui_ai/foundation-sec-abliterated:8b" in cmd
    assert "--max-duration" in cmd
    assert cmd[cmd.index("--max-duration") + 1] == "1530"
    assert recorded_timeouts[0] == 1800.0

    summary = json.loads((out_dir / "latest_summary.json").read_text(encoding="utf-8"))
    stage3_steps = [s for s in summary["steps"] if str(s.get("label", "")).startswith("stage3_ensemble_audit:")]
    assert len(stage3_steps) == 1
    assert stage3_steps[0]["attempts"] == 1
    assert stage3_steps[0]["retry_history"][0]["kind"] == "ok"


def test_stage3_ensemble_audit_retries_timeout_with_scaled_budget_and_model_intact(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    target = tmp_path / "repo"
    target.mkdir(parents=True, exist_ok=True)
    out_dir = tmp_path / "out"
    recorded_cmds: list[list[str]] = []
    recorded_timeouts: list[float] = []
    call_count = 0

    def _fake_run_step(label: str, cmd, *, cwd: Path, env: dict[str, str], timeout_sec: float = 600.0, dry_run: bool = False):
        nonlocal call_count
        if label.startswith("stage3_ensemble_audit:"):
            call_count += 1
            recorded_cmds.append(list(cmd))
            recorded_timeouts.append(float(timeout_sec))
            if call_count == 1:
                return {
                    "label": label,
                    "status": "timeout",
                    "exit_code": 124,
                    "duration_sec": float(timeout_sec),
                    "command": list(cmd),
                    "stdout_tail": "",
                    "stderr_tail": f"Timed out after {timeout_sec}s",
                }
        return {
            "label": label,
            "status": "ok",
            "exit_code": 0,
            "duration_sec": 0.2,
            "command": list(cmd),
            "stdout_tail": "{}",
            "stderr_tail": "",
        }

    monkeypatch.setattr(ah, "run_step", _fake_run_step)
    monkeypatch.setattr(ah, "probe_http_fast", lambda *a, **kw: False)
    monkeypatch.setattr(ah, "discover_ollama_models", lambda *a, **kw: [])
    monkeypatch.setattr(ah, "compute_stage3_ensemble_timeout", lambda *a, **kw: (1800.0, 1530))
    monkeypatch.setattr(ah.time, "sleep", lambda *_a, **_kw: None)

    rc = ah.main(
        [
            "--no-browser-hunt",
            "--skip-freshness",
            "--skip-har-hunt",
            "--skip-email-sync",
            "--skip-lean",
            "--skip-qa-drafts",
            "--skip-check-drafts",
            "--skip-ml-ranking",
            "--no-stage-drafts",
            "--no-auto-replenish",
            "--no-auto-reclaim-memory",
            "--no-langgraph",
            "--allow-blocked",
            "--target",
            str(target),
            "--out",
            str(out_dir),
            "--model",
            "huihui_ai/foundation-sec-abliterated:8b",
        ]
    )
    assert rc == 0
    assert call_count == 2
    assert recorded_timeouts == [1800.0, 2700.0]
    assert "--no-llm" not in recorded_cmds[1]
    assert "huihui_ai/foundation-sec-abliterated:8b" in recorded_cmds[1]
    assert recorded_cmds[1][recorded_cmds[1].index("--max-duration") + 1] == str(int(2700 * 0.85))

    summary = json.loads((out_dir / "latest_summary.json").read_text(encoding="utf-8"))
    stage3_steps = [s for s in summary["steps"] if str(s.get("label", "")).startswith("stage3_ensemble_audit:")]
    assert len(stage3_steps) == 1
    assert stage3_steps[0]["attempts"] == 2
    assert [h["kind"] for h in stage3_steps[0]["retry_history"]] == ["timeout", "ok"]


def test_autonomous_hunt_zero_timeout_defaults_stage2_stage3_and_git_sync(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert inspect.signature(ah.sync_cached_git_repo).parameters["timeout_sec"].default is None
    assert inspect.signature(ah.run_step).parameters["timeout_sec"].default is None

    target = tmp_path / "repo_zero"
    target.mkdir(parents=True, exist_ok=True)
    out_dir = tmp_path / "out_zero"
    seen: list[tuple[str, list[str], float | None]] = []

    def _fake_run_step(label: str, cmd, *, cwd: Path, env: dict[str, str], timeout_sec: float | None = None, dry_run: bool = False):
        seen.append((label, list(cmd), timeout_sec))
        return {
            "label": label,
            "status": "ok",
            "exit_code": 0,
            "duration_sec": 0.05,
            "command": list(cmd),
            "stdout_tail": "{}",
            "stderr_tail": "",
        }

    monkeypatch.setattr(ah, "run_step", _fake_run_step)
    monkeypatch.setattr(ah, "probe_http_fast", lambda *a, **kw: False)
    monkeypatch.setattr(ah, "discover_ollama_models", lambda *a, **kw: [])
    monkeypatch.delenv("RFCHUNT_STAGE2_FAST_OODA_TIMEOUT_SEC", raising=False)
    monkeypatch.delenv("RFCHUNT_STAGE3_ENSEMBLE_TIMEOUT_SEC", raising=False)

    rc = ah.main(
        [
            "--no-browser-hunt",
            "--skip-freshness",
            "--skip-har-hunt",
            "--skip-email-sync",
            "--skip-lean",
            "--skip-qa-drafts",
            "--skip-check-drafts",
            "--skip-ml-ranking",
            "--no-stage-drafts",
            "--no-auto-replenish",
            "--no-auto-reclaim-memory",
            "--no-langgraph",
            "--allow-blocked",
            "--target",
            str(target),
            "--out",
            str(out_dir),
            "--model",
            "huihui_ai/glm-4.7-flash-abliterated:latest",
        ]
    )
    assert rc == 0
    s2 = [row for row in seen if row[0].startswith("stage2_fast_ooda:")]
    s3 = [row for row in seen if row[0].startswith("stage3_ensemble_audit:")]
    assert len(s2) == 1 and len(s3) == 1
    assert s2[0][2] is None
    assert s2[0][1][s2[0][1].index("--max-duration") + 1] == "0"
    assert s3[0][2] is None
    assert s3[0][1][s3[0][1].index("--max-duration") + 1] == "0"
    assert "--skip-completed-blackboard" in s3[0][1]
    assert "--no-stride-diagrams" in s3[0][1]
    assert "--no-llm" not in s2[0][1] and "--no-llm" not in s3[0][1]
