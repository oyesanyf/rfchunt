#!/usr/bin/env python3
"""
RFCHunt + ModelFusion Turnkey Python Autonomous Hunter (`hunt.py`)
==================================================================
Single pure-Python command that runs everything automatically up to your
final manual "Submit report" click in Google Chrome:

    python hunt.py

Default behavior (no flags required):
  1. Auto-starts local ModelFusion server (:5000) with abliterated security models
     and deterministic Anti-Junk & Grounding Guards (falls back to Ollama if :5000 is absent).
  2. Polls & shallow-clones UNLOCKED in-scope watchlist repos (`ProgramEligibilityDB`).
  3. Runs ALL checks:
       - `freshness-watch` (<72h PRs/releases)
       - `fast-ooda` (3-stage parallel SQLite Blackboard + ACDSO + Auto-PoC Gate)
       - `ensemble-audit --all --ensemble --quorum 2` (SARIF 2.1.0)
       - `lean-verify` (Lean 4 formal proof check)
       - Safety & violation checks (blocks secret leaks, `&lt;` HTML entities, control chars)
       - `qa-drafts --write-repaired --strict` + `check-drafts`
  4. Stages ONLY verified, zero-violation, QA-PASS drafts (never clicks Submit,
     never bypasses login/2FA/CAPTCHA), prints every clickable URL, writes
     `out/autonomous_hunt/READY_TO_CLICK_SUBMIT.md`, and opens Google Chrome
     directly to those URLs so you only review and click Submit.
  5. Repeats every 60 minutes (or pass `--once` for a single pass, or
     `--install-schedule` to register an automatic OS scheduled task).
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

RFCHUNT_ROOT = Path(__file__).resolve().parent
if str(RFCHUNT_ROOT) not in sys.path:
    sys.path.insert(0, str(RFCHUNT_ROOT))

from engine.host_containment import get_silent_subprocess_kwargs  # noqa: F401 (silent-subprocess contract)
from scripts.autonomous_hunt import main as autonomous_hunt_main

DEFAULT_TASK_NAME = "RFCHunt-Autonomous-Defensive-Hunt"


def _probe_free_ram_gb() -> float | None:
    """Lightweight live free physical RAM probe in GB (zero subprocesses)."""
    with contextlib.suppress(ImportError, OSError, AttributeError, ValueError):
        import psutil  # type: ignore[import-untyped]

        return round(float(psutil.virtual_memory().available) / (1024.0 ** 3), 3)
    if os.name == "nt":
        with contextlib.suppress(ImportError, OSError, AttributeError, ValueError):
            import ctypes

            class _MemStatusEx(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_ulong),
                    ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]

            stat = _MemStatusEx()
            stat.dwLength = ctypes.sizeof(_MemStatusEx)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
                return round(float(stat.ullAvailPhys) / (1024.0 ** 3), 3)
    return None


def compute_dynamic_swarm_workers(
    *,
    max_repos: int = 4,
    free_ram_gb: float | None = None,
) -> int:
    """
    Computes bounded dynamic swarm worker concurrency when `--swarm` is enabled
    without an explicit `--swarm-workers N` flag:
        min(max_repos, max(2, int(free_ram_gb // 8)))
    capped safely to [1, 8].
    """
    eff_max_repos = max(1, min(8, int(max_repos or 4)))
    eff_ram = free_ram_gb if free_ram_gb is not None else _probe_free_ram_gb()
    if eff_ram is None:
        eff_ram = 16.0
    ram_workers = max(2, int(max(0.0, float(eff_ram)) // 8))
    return max(1, min(8, min(eff_max_repos, ram_workers)))


def build_hunt_argv(ns: argparse.Namespace) -> list[str]:
    """Translates simple `hunt.py` flags into full `scripts/autonomous_hunt.py` argv."""
    argv: list[str] = ["--start-modelfusion"]

    if getattr(ns, "sync_public_directory", False):
        argv.append("--sync-public-directory")
    if getattr(ns, "eligibility_db", None):
        argv.extend(["--eligibility-db", str(ns.eligibility_db)])
    if getattr(ns, "min_efficiency", None) is not None:
        argv.extend(["--min-efficiency", str(float(ns.min_efficiency))])
    if getattr(ns, "portfolio_capacity", None) is not None:
        argv.extend(["--portfolio-capacity", str(max(1, int(ns.portfolio_capacity)))])

    local_targets: list[str] = []
    remote_repos: list[str] = []

    def _add_local(val: str) -> None:
        v = str(val or "").strip()
        if v and v not in local_targets:
            local_targets.append(v)

    def _add_repo_or_local(val: str) -> None:
        v = str(val or "").strip()
        if not v:
            return
        if os.path.isdir(v) or v in (".", "..") or v.startswith(("./", "../", ".\\", "..\\")):
            _add_local(v)
        elif v not in remote_repos:
            remote_repos.append(v)

    for t in getattr(ns, "targets", None) or []:
        _add_local(str(t))
    for f in getattr(ns, "folders", None) or []:
        _add_local(str(f))
    for r in getattr(ns, "repos", None) or []:
        _add_repo_or_local(str(r))

    for t in local_targets:
        argv.extend(["--target", t])
    if local_targets or remote_repos:
        argv.extend(["--program", str(ns.program)])

    for r in remote_repos:
        argv.extend(["--repo", r])
    for cs in getattr(ns, "clone_specs", None) or []:
        s_cs = str(cs or "").strip()
        if s_cs == "__AUTO_UNLOCKED__":
            if "--clone-unlocked" not in argv:
                argv.append("--clone-unlocked")
        elif s_cs:
            argv.extend(["--clone", s_cs])
    for hf in getattr(ns, "har_files", None) or []:
        if str(hf or "").strip():
            argv.extend(["--har", str(hf).strip()])
    for hd in getattr(ns, "har_dirs", None) or []:
        if str(hd or "").strip():
            argv.extend(["--har-dir", str(hd).strip()])
    if getattr(ns, "skip_har_hunt", False):
        argv.append("--skip-har-hunt")
    if getattr(ns, "auto_replenish", False):
        argv.append("--auto-replenish")
    if getattr(ns, "no_auto_replenish", False):
        argv.append("--no-auto-replenish")
    if getattr(ns, "auto_replenish_max", None) is not None and int(ns.auto_replenish_max) != 2:
        argv.extend(["--auto-replenish-max", str(max(1, min(6, int(ns.auto_replenish_max))))])
    if getattr(ns, "isolate_cycle_process", False):
        argv.append("--isolate-cycle-process")
    if getattr(ns, "no_isolate_cycle_process", False):
        argv.append("--no-isolate-cycle-process")
    if getattr(ns, "force_qa_rescan", False):
        argv.append("--force-qa-rescan")
    if getattr(ns, "no_monorepo_diff_first", False):
        argv.append("--no-monorepo-diff-first")
    if getattr(ns, "monorepo_full_tree_fallback", False):
        argv.append("--monorepo-full-tree-fallback")
    if getattr(ns, "signal_score", None) is not None:
        argv.extend(["--signal-score", str(float(ns.signal_score))])

    explicit_clone = bool(getattr(ns, "clone_unlocked", False)) or any(
        str(c or "").strip() == "__AUTO_UNLOCKED__" for c in (getattr(ns, "clone_specs", None) or [])
    )
    explicit_no_clone = bool(getattr(ns, "no_clone_unlocked", False))
    want_unlocked_hunt = (
        not explicit_no_clone
        and (
            not local_targets
            or explicit_clone
            or bool(getattr(ns, "sync_public_directory", False))
            or bool(ns.watchlist)
        )
    )
    if want_unlocked_hunt:
        argv.extend(["--clone-unlocked", "--max-repos", str(max(1, int(ns.max_repos)))])
        if not ns.watchlist:
            argv.append("--from-eligibility-db")

    if ns.watchlist:
        argv.extend(["--watchlist", str(ns.watchlist)])
    if ns.model:
        argv.extend(["--model", str(ns.model)])
    if ns.out:
        argv.extend(["--out", str(ns.out)])
    if ns.embedded:
        argv.append("--embedded")
    if ns.no_llm:
        argv.append("--no-llm")
    if ns.allow_blocked:
        argv.append("--allow-blocked")
    if getattr(ns, "hunt_url", None):
        argv.extend(["--hunt-url", str(ns.hunt_url)])
    if getattr(ns, "browser_profile", None):
        argv.extend(["--browser-profile", str(ns.browser_profile)])
    if getattr(ns, "cdp_url", None):
        argv.extend(["--cdp-url", str(ns.cdp_url)])
    if getattr(ns, "login_timeout", None) is not None and float(ns.login_timeout) != 300.0:
        argv.extend(["--login-timeout", str(float(ns.login_timeout))])
    if getattr(ns, "probe_report_id", None) is not None and int(ns.probe_report_id) != 4243972:
        argv.extend(["--probe-report-id", str(int(ns.probe_report_id))])
    swarm_enabled = bool(getattr(ns, "swarm", False))
    if swarm_enabled:
        argv.append("--swarm")
    raw_sw = getattr(ns, "swarm_workers", None)
    if raw_sw is not None:
        argv.extend(["--swarm-workers", str(max(1, int(raw_sw)))])
    elif swarm_enabled:
        eff_max_repos = max(1, int(getattr(ns, "max_repos", 4) or 4))
        argv.extend(["--swarm-workers", str(compute_dynamic_swarm_workers(max_repos=eff_max_repos))])
    if getattr(ns, "dedup_db", None):
        argv.extend(["--dedup-db", str(ns.dedup_db)])
    if getattr(ns, "force_rescan", False):
        argv.append("--force-rescan")
    if getattr(ns, "no_stage_drafts", False):
        argv.append("--no-stage-drafts")
    if getattr(ns, "stage_drafts_api", False):
        argv.append("--stage-drafts-api")
    if getattr(ns, "no_browser_hunt", False):
        argv.append("--no-browser-hunt")
    elif getattr(ns, "browser_hunt", False) or (not ns.headless_only and not ns.embedded):
        argv.append("--browser-hunt")
    if not ns.headless_only:
        if not getattr(ns, "no_stage_drafts", False):
            argv.append("--stage-drafts")
        argv.append("--open-chrome")
    if not ns.once and not ns.dry_run:
        argv.extend(["--watch", "--interval-minutes", str(float(ns.interval_minutes))])
    if ns.max_cycles and int(ns.max_cycles) > 0:
        argv.extend(["--max-cycles", str(int(ns.max_cycles))])
    if ns.dry_run:
        argv.append("--dry-run")
    if ns.json_out:
        argv.append("--json")
    return argv


def manage_os_schedule(ns: argparse.Namespace) -> dict[str, Any]:
    """
    Deprecated: OS Task Scheduler registration is disabled.
    Returns a structured deprecation notice directing callers to the HugOS IDE-hosted
    24/7 `@director /start` loop (zero OS scheduler subprocess calls).
    """
    task_name = str(getattr(ns, "task_name", None) or DEFAULT_TASK_NAME).strip()
    action = "uninstall" if getattr(ns, "uninstall_schedule", False) else "install"
    notice: dict[str, Any] = {
        "status": "deprecated",
        "deprecated": True,
        "action": action,
        "task_name": task_name,
        "replacement": "@director /start",
        "message": (
            "OS Task Scheduler registration is deprecated and disabled. "
            "Use the HugOS IDE-hosted 24/7 `@director /start` loop instead."
        ),
    }
    print(json.dumps(notice, indent=2), flush=True)
    return notice


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="hunt.py",
        description="Turnkey pure-Python RFCHunt + ModelFusion autonomous hunter (lists ready URLs & opens Chrome for manual Submit).",
    )
    p.add_argument("--target", dest="targets", action="append", default=[], help="Local repo or folder directory to audit (repeatable).")
    p.add_argument("--folder", "--dir", "--path", dest="folders", action="append", default=[], help="Additional local folder/path to audit alongside --repo or unlocked hunt (repeatable).")
    p.add_argument("--program", default="generic", help="HackerOne program handle (default: generic).")
    p.add_argument("--repo", dest="repos", action="append", default=[], help="Local repo directory or GitHub 'owner/repo' slug to include (repeatable).")
    p.add_argument("--clone", dest="clone_specs", nargs="?", const="__AUTO_UNLOCKED__", action="append", default=[], help="Shallow-clone an HTTPS GitHub/GitLab/Bitbucket URL or 'owner/repo' slug locally to audit (repeatable), or pass bare `--clone` as an alias for `--clone-unlocked`.")
    p.add_argument("--clone-unlocked", action="store_true", default=False, help="Also clone and hunt UNLOCKED watchlist/EligibilityDB repos alongside local --target/--folder/--repo targets.")
    p.add_argument("--no-clone-unlocked", action="store_true", default=False, help="Disable cloning unlocked watchlist/EligibilityDB repos (audit only explicitly passed local targets/repos).")
    p.add_argument("--watchlist", default=None, help="Optional custom watchlist JSON path (omitting uses UNLOCKED ProgramEligibilityDB repos).")
    p.add_argument("--eligibility-db", default=None, help="Optional ProgramEligibilityDB SQLite path.")
    p.add_argument("--sync-public-directory", action="store_true", default=False, help="Refresh public HackerOne Program Directory sorted by newest launch date before ML ranking.")
    p.add_argument("--min-efficiency", type=float, default=80.0, help="Minimum HackerOne response efficiency %% (default: 80).")
    p.add_argument("--portfolio-capacity", type=int, default=6, help="Daily Two-Phase Knapsack portfolio capacity (default: 6).")
    p.add_argument("--max-repos", type=int, default=4, help="Max unlocked watchlist repos per cycle (default: 4).")
    p.add_argument("--interval-minutes", type=float, default=60.0, help="Minutes between cycles (default: 60).")
    p.add_argument("--max-cycles", type=int, default=0, help="Stop after N cycles (0 = run continuously).")
    p.add_argument("--once", action="store_true", default=False, help="Run one complete cycle and exit.")
    p.add_argument("--hunt-url", "--bug-hunt-url", dest="hunt_url", default=None, help="Official bug bounty URL opened in browser for human login + discovery (default: https://hackerone.com/opportunities/all).")
    p.add_argument("--browser-hunt", action="store_true", default=False, help="Open --hunt-url in Chromium, wait for login/2FA/CAPTCHA, sync inbox/cooldown/scopes, and stage verified drafts.")
    p.add_argument("--no-browser-hunt", action="store_true", default=False, help="Disable interactive browser login/discovery phase on --hunt-url.")
    p.add_argument("--browser-profile", default=None, help="Persistent local Chromium profile directory so login persists across cycles.")
    p.add_argument("--cdp-url", default=None, help="Attach to an already-logged-in Chrome / HugOS Browser CDP endpoint (e.g. http://127.0.0.1:9222).")
    p.add_argument("--login-timeout", type=float, default=300.0, help="Seconds to wait for human login/2FA/CAPTCHA in browser (default: 300).")
    p.add_argument("--probe-report-id", type=int, default=4243972, help="HackerOne report ID probed read-only for cooldown can_submit_draft? status (default: 4243972).")
    p.add_argument("--swarm", action="store_true", default=False, help="Enable parallel multi-agent swarm auditing across discovered and local targets.")
    p.add_argument("--swarm-workers", type=int, default=None, help="Bounded concurrent swarm target workers (1..8).")
    p.add_argument("--dedup-db", default=None, help="SQLite WAL ledger storing processed target SHAs and drafted/submitted findings (default: <out>/hunt_state.sqlite3).")
    p.add_argument("--force-rescan", action="store_true", default=False, help="Re-scan targets even if their current commit SHA / folder digest was already processed in SQLite.")
    p.add_argument("--no-stage-drafts", action="store_true", default=False, help="Do not stage drafts on HackerOne /reports/new; record local drafts and SQLite dedup state only.")
    p.add_argument("--stage-drafts-api", action="store_true", default=False, help="Stage QA-verified HIGH/CRITICAL drafts server-side via HackerOne Hacker API v1 report_intents (browser-free, draft-only).")
    p.add_argument("--har", "--har-path", dest="har_files", action="append", default=[], help="Local `.har` capture file to threat-hunt alongside repos (accepts `file.har` or `program=file.har`, repeatable).")
    p.add_argument("--har-dir", "--har-watch-dir", dest="har_dirs", action="append", default=[], help="Directory watched for `.har` capture files each cycle (repeatable; defaults also scan `reports/har` and workspace parent).")
    p.add_argument("--skip-har-hunt", action="store_true", default=False, help="Skip `.har` file discovery and threat hunting.")
    p.add_argument("--auto-replenish", action="store_true", default=False, help="Automatically detect zero-fresh-work queue starvation and shallow-clone fresh unlocked repos via Hawkes/Gittins ranking.")
    p.add_argument("--no-auto-replenish", action="store_true", default=False, help="Disable automatic queue-starvation detection and fresh-repo auto-replenishment.")
    p.add_argument("--auto-replenish-max", type=int, default=2, help="Max fresh unlocked repositories cloned per starved cycle (1..6, default: 2).")
    p.add_argument("--isolate-cycle-process", action="store_true", default=False, help="Spawn each --watch LangGraph cycle inside an isolated subprocess for full OS heap reclamation.")
    p.add_argument("--no-isolate-cycle-process", action="store_true", default=False, help="Run --watch cycles in-process instead of isolated worker subprocesses.")
    p.add_argument("--force-qa-rescan", action="store_true", default=False, help="Bypass SHA-256 unchanged-draft QA cache (`draft_qa_cache.json`) and re-evaluate all legacy drafts.")
    p.add_argument("--no-monorepo-diff-first", action="store_true", default=False, help="Disable fresh-commit diff+dependency-slice-first prioritization for giant monorepos and scan the full tree immediately.")
    p.add_argument("--monorepo-full-tree-fallback", action="store_true", default=False, help="After running the Pass 1 diff+dependency-slice scan on a giant monorepo, also run full-tree fallback in the same cycle.")
    p.add_argument("--signal-score", type=float, default=None, help="Optional explicit HackerOne Signal score override (default: hydrate from ProgramEligibilityDB without 0.0 clobber).")
    p.add_argument("--headless-only", action="store_true", default=False, help="Do not open browser, stage drafts, or launch Chrome; write READY_TO_CLICK_SUBMIT.md only.")
    p.add_argument("--model", default=None, help="Explicit abliterated Ollama model override.")
    p.add_argument("--out", default="out/autonomous_hunt", help="Output directory (default: out/autonomous_hunt).")
    p.add_argument("--embedded", action="store_true", default=False, help="Offline deterministic checks only.")
    p.add_argument("--no-llm", action="store_true", default=False, help="Disable Stage-3 LLM triage.")
    p.add_argument("--allow-blocked", action="store_true", default=False, help="Allow Signal-blocked programs for local research.")
    p.add_argument("--dry-run", action="store_true", default=False, help="Preview full execution plan with zero side effects.")
    p.add_argument("--json", dest="json_out", action="store_true", default=False, help="Print full JSON summary to stdout.")
    p.add_argument("--install-schedule", action="store_true", default=False, help="Deprecated: OS scheduler registration is replaced by the HugOS IDE-hosted 24/7 @director /start loop.")
    p.add_argument("--uninstall-schedule", action="store_true", default=False, help="Deprecated: returns deprecation notice for OS scheduler removal.")
    p.add_argument("--run-now", action="store_true", default=False, help="Trigger immediate run right after --install-schedule.")
    p.add_argument("--task-name", default=DEFAULT_TASK_NAME, help="Scheduled task name.")
    return p


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    ns = parser.parse_args(argv)

    if ns.install_schedule or ns.uninstall_schedule:
        manage_os_schedule(ns)
        return 0

    if not ns.json_out:
        print("=" * 72, flush=True)
        print(" RFCHunt + ModelFusion Autonomous Hunter (Pure Python, Draft-Only HITL)", flush=True)
        print(" -> Auto-Submit: FORBIDDEN | CAPTCHA Bypass: FORBIDDEN", flush=True)
        print(f" -> Ready URLs: {RFCHUNT_ROOT / ns.out / 'READY_TO_CLICK_SUBMIT.md'}", flush=True)
        print("=" * 72, flush=True)

    forwarded = build_hunt_argv(ns)
    return int(autonomous_hunt_main(forwarded))


if __name__ == "__main__":
    raise SystemExit(main())
