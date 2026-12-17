"""RFCHunt 6-Hour Automated Freshness + Bounded-Concurrent Exhaustive Hunt (`scripts/run_scheduled_bounty_hunt.py`).

Pure-Python replacement for `scripts/run_scheduled_bounty_hunt.ps1`: replaces
PowerShell `Start-Job` workers with `ThreadPoolExecutor` + `silent_subprocess_run`,
zero Registry/PATH mutation, and deterministic single-writer log merging.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
import sys
from typing import Dict, List, Optional, Sequence, Tuple

REPO_ROOT: Path = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from engine.host_containment import silent_subprocess_run  # noqa: E402

LOCAL_REPOS: Tuple[Dict[str, str], ...] = (
    {
        "slug": "anthropics__claude-code-action",
        "dir": "reports/ensemble_hunt/repos/anthropics__claude-code-action",
        "prog": "anthropic",
        "out": "reports/ensemble_hunt/anthropic_core/anthropics__claude-code-action",
    },
    {
        "slug": "anthropics__claude-agent-sdk-python",
        "dir": "reports/ensemble_hunt/repos/anthropics__claude-agent-sdk-python",
        "prog": "anthropic",
        "out": "reports/ensemble_hunt/anthropic_core/anthropics__claude-agent-sdk-python",
    },
    {
        "slug": "anthropics__claude-agent-sdk-typescript",
        "dir": "reports/ensemble_hunt/repos/anthropics__claude-agent-sdk-typescript",
        "prog": "anthropic",
        "out": "reports/ensemble_hunt/anthropic_core/anthropics__claude-agent-sdk-typescript",
    },
    {
        "slug": "vercel__ai",
        "dir": "reports/ensemble_hunt/repos/vercel__ai",
        "prog": "vercel",
        "out": "reports/ensemble_hunt/vercel__ai",
    },
)


def _utc_stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _append_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(text)


def _run_and_capture(cmd: Sequence[str], *, cwd: Path, log_path: Path) -> int:
    proc = silent_subprocess_run(
        [str(c) for c in cmd],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    chunks: List[str] = []
    if proc.stdout:
        chunks.append(proc.stdout)
    if proc.stderr:
        chunks.append(proc.stderr)
    if chunks:
        _append_text(log_path, "".join(chunks))
    return int(proc.returncode)


def _run_repo_worker(
    *,
    repo_root: Path,
    python_exe: str,
    full_dir: Path,
    out_dir: Path,
    program: str,
    proxy_url: str,
    include_full_swarm_all: bool,
) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    repo_log = out_dir / "hunt_worker.log"
    _run_and_capture(["git", "-C", str(full_dir), "pull", "--ff-only"], cwd=repo_root, log_path=repo_log)

    if include_full_swarm_all:
        swarm_cmd = [python_exe, "rfc_hunt_swarm.py", "--all", str(full_dir), "--output-dir", str(out_dir)]
        if proxy_url:
            swarm_cmd.extend(["--proxy", proxy_url])
        _run_and_capture(swarm_cmd, cwd=repo_root, log_path=repo_log)

    ens_cmd = [
        python_exe,
        "revenue_cli.py",
        "ensemble-audit",
        "--target",
        str(full_dir),
        "--program",
        program,
        "--freshness-hours",
        "72",
        "--all",
        "--ensemble",
        "--proxy",
        proxy_url,
        "--out",
        str(out_dir),
    ]
    _run_and_capture(ens_cmd, cwd=repo_root, log_path=repo_log)
    return repo_log


def run_scheduled_hunt(
    *,
    proxy_url: str = "auto",
    include_full_swarm_all: bool = True,
    max_concurrent_repos: int = 2,
    repo_root: Path = REPO_ROOT,
    python_exe: str = sys.executable,
) -> int:
    bounded = max(1, min(3, int(max_concurrent_repos)))
    out_root = repo_root / "reports" / "ensemble_hunt"
    out_root.mkdir(parents=True, exist_ok=True)
    log_file = out_root / "scheduled_hunt.log"

    _append_text(
        log_file,
        f"[{_utc_stamp()}] Starting 6-hour Freshness + Bounded-Concurrent (max={bounded}) --all --ensemble --proxy Hunt...\n",
    )

    fresh_cmd = [
        python_exe,
        "revenue_cli.py",
        "freshness-watch",
        "--watchlist",
        "config/freshness_watchlist.example.json",
        "--repo",
        "anthropics/claude-code-action",
        "--repo",
        "anthropics/claude-agent-sdk-python",
        "--repo",
        "anthropics/claude-agent-sdk-typescript",
        "--repo",
        "vercel/ai",
        "--hours",
        "72",
        "--min-score",
        "20",
        "--out",
        "reports/ensemble_hunt/fresh_hunt_queue",
    ]
    _run_and_capture(fresh_cmd, cwd=repo_root, log_path=log_file)

    work_items: List[Tuple[Path, Path, str]] = []
    for item in LOCAL_REPOS:
        full_dir = repo_root / item["dir"]
        if full_dir.exists():
            work_items.append((full_dir, repo_root / item["out"], item["prog"]))

    job_logs: List[Path] = []
    if work_items:
        with ThreadPoolExecutor(max_workers=bounded, thread_name_prefix="rfchunt-sched") as pool:
            futures = [
                pool.submit(
                    _run_repo_worker,
                    repo_root=repo_root,
                    python_exe=python_exe,
                    full_dir=full_dir,
                    out_dir=out_dir,
                    program=prog,
                    proxy_url=proxy_url,
                    include_full_swarm_all=include_full_swarm_all,
                )
                for full_dir, out_dir, prog in work_items
            ]
            for fut in as_completed(futures):
                try:
                    job_logs.append(fut.result())
                except Exception as exc:
                    _append_text(log_file, f"[{_utc_stamp()}] Worker error: {exc}\n")

    for rlog in job_logs:
        if rlog.is_file():
            _append_text(log_file, f"=== Worker Log: {rlog} ===\n")
            _append_text(log_file, rlog.read_text(encoding="utf-8", errors="replace"))

    _append_text(
        log_file,
        f"[{_utc_stamp()}] 6-hour Freshness + Bounded-Concurrent --all --ensemble --proxy Hunt complete.\n",
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="RFCHunt scheduled bounty hunt runner (pure Python).")
    p.add_argument("--proxy-url", default="auto")
    p.add_argument("--include-full-swarm-all", action=argparse.BooleanOptionalAction, default=True)
    p.add_argument("--max-concurrent-repos", type=int, default=2)
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(list(argv) if argv is not None else None)
    return run_scheduled_hunt(
        proxy_url=args.proxy_url,
        include_full_swarm_all=args.include_full_swarm_all,
        max_concurrent_repos=args.max_concurrent_repos,
    )


if __name__ == "__main__":
    raise SystemExit(main())
