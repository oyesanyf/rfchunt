"""Global Windows ConPTY / Shell Deadlock Cleaner & Watchdog (`scripts/clear_conpty_deadlocks.py`).

Pure-Python replacement for `scripts/clear_conpty_deadlocks.ps1`: diagnoses and clears
orphaned conhost.exe / OpenConsole.exe pseudo-consoles, hung non-interactive agent
shells, orphaned git/pytest/cargo workers, and stale .git/index.lock files across all
repositories under `D:\\harfile` with zero PowerShell spawns and zero console popups.
"""

from __future__ import annotations

import argparse
import ctypes
from ctypes import wintypes
from datetime import datetime
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

REPO_ROOT: Path = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from engine.host_containment import silent_subprocess_run  # noqa: E402

DEFAULT_REPO_ROOTS: Tuple[str, ...] = (
    r"D:\harfile\rfchunt",
    r"D:\harfile\ModelFusion",
    r"D:\harfile\rfc",
    r"D:\harfile\OshoosiClaw",
    r"D:\harfile\QuorumRAG",
)

_PROTECTED_SIDECAR_RE = re.compile(
    r"(agy-node\.cmd|sidecar_sdk|compose-preview|device-hub|mcp_server|"
    r"main\.py[\"']?\s+mcp|climcp|litert_mcp_server|raptor_mcp_server|"
    r"language_server|antigravity[\\/]+(bin|resources)|"
    r"\.gemini[\\/]+config[\\/]+plugins|chrome-devtools|main\.mjs)",
    re.IGNORECASE,
)
_NON_INTERACTIVE_RE = re.compile(r"(-EncodedCommand|-Command|-NonInteractive|/c\s)", re.IGNORECASE)
_SELF_WATCHDOG_RE = re.compile(
    r"(clear_conpty_deadlocks\.(?:py|ps1)|run_hidden_watchdog\.pyw)",
    re.IGNORECASE,
)
_SHELL_NAMES = frozenset({"powershell.exe", "pwsh.exe", "cmd.exe"})
_CONSOLE_NAMES = frozenset({"conhost.exe", "openconsole.exe"})
_WORKER_NAMES = frozenset({"git.exe", "pytest.exe", "cargo.exe"})
_AGENT_PARENT_HINTS = ("language_server", "antigravity", "node.exe", "python.exe", "pytest")


def _normalize_legacy_ps_args(argv: Sequence[str]) -> List[str]:
    """Allows PowerShell-style single-dash flags (`-DryRun`, `-GlobalScan`, etc.) seamlessly."""
    mapping = {
        "-dryrun": "--dry-run",
        "-minageminutes": "--min-age-minutes",
        "-includestaleworkers": "--include-stale-workers",
        "-workerminageminutes": "--worker-min-age-minutes",
        "-globalscan": "--global-scan",
        "-workspacebasedir": "--workspace-base-dir",
        "-reporoots": "--repo-roots",
        "-quiet": "--quiet",
        "-logpath": "--log-path",
        "-watch": "--watch",
        "-intervalseconds": "--interval-seconds",
    }
    out: List[str] = []
    for tok in argv:
        low = tok.lower()
        out.append(mapping.get(low, tok))
    return out


class _WatchdogLogger:
    def __init__(self, *, quiet: bool = False, log_path: str = "") -> None:
        self.quiet = quiet
        self.log_path = Path(log_path) if log_path else None

    def log(self, message: str, *, important: bool = False) -> None:
        if not self.quiet:
            print(message, flush=True)
        if self.log_path and (important or not self.quiet):
            try:
                self.log_path.parent.mkdir(parents=True, exist_ok=True)
                if self.log_path.exists() and self.log_path.stat().st_size > 2 * 1024 * 1024:
                    lines = self.log_path.read_text(encoding="utf-8", errors="replace").splitlines()
                    self.log_path.write_text("\n".join(lines[-400:]) + "\n", encoding="utf-8")
                ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                with self.log_path.open("a", encoding="utf-8") as fh:
                    fh.write(f"[{ts}] {message}\n")
            except OSError:
                pass


def _get_memory_health() -> Tuple[float, float, float, float, float]:
    """Returns (free_ram_gb, total_ram_gb, free_virt_gb, total_virt_gb, used_virt_pct)."""
    try:
        import psutil  # type: ignore[import-untyped]

        vm = psutil.virtual_memory()
        sm = psutil.swap_memory()
        total_ram = round(vm.total / (1024 ** 3), 2)
        free_ram = round(vm.available / (1024 ** 3), 2)
        total_virt = round((vm.total + sm.total) / (1024 ** 3), 2)
        free_virt = round((vm.available + sm.free) / (1024 ** 3), 2)
        used_pct = round(((total_virt - free_virt) / total_virt) * 100.0, 1) if total_virt > 0 else 0.0
        return free_ram, total_ram, free_virt, total_virt, used_pct
    except Exception:
        if os.name == "nt":
            class _MEMORYSTATUSEX(ctypes.Structure):
                _fields_ = [
                    ("dwLength", wintypes.DWORD),
                    ("dwMemoryLoad", wintypes.DWORD),
                    ("ullTotalPhys", ctypes.c_uint64),
                    ("ullAvailPhys", ctypes.c_uint64),
                    ("ullTotalPageFile", ctypes.c_uint64),
                    ("ullAvailPageFile", ctypes.c_uint64),
                    ("ullTotalVirtual", ctypes.c_uint64),
                    ("ullAvailVirtual", ctypes.c_uint64),
                    ("ullAvailExtendedVirtual", ctypes.c_uint64),
                ]

            stat = _MEMORYSTATUSEX()
            stat.dwLength = ctypes.sizeof(_MEMORYSTATUSEX)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
                total_ram = round(stat.ullTotalPhys / (1024 ** 3), 2)
                free_ram = round(stat.ullAvailPhys / (1024 ** 3), 2)
                total_virt = round(stat.ullTotalPageFile / (1024 ** 3), 2)
                free_virt = round(stat.ullAvailPageFile / (1024 ** 3), 2)
                used_pct = round(((total_virt - free_virt) / total_virt) * 100.0, 1) if total_virt > 0 else 0.0
                return free_ram, total_ram, free_virt, total_virt, used_pct
        return 0.0, 0.0, 0.0, 0.0, 0.0


def _snapshot_processes() -> Dict[int, Dict[str, Any]]:
    """Collects process metadata via psutil without spawning any external shell."""
    procs: Dict[int, Dict[str, Any]] = {}
    try:
        import psutil  # type: ignore[import-untyped]

        for proc in psutil.process_iter(["pid", "ppid", "name", "cmdline", "create_time"]):
            try:
                info = proc.info
                pid = int(info.get("pid") or 0)
                if pid <= 0:
                    continue
                cmdline_list = info.get("cmdline") or []
                cmdline = " ".join(str(x) for x in cmdline_list) if isinstance(cmdline_list, list) else str(cmdline_list)
                procs[pid] = {
                    "pid": pid,
                    "ppid": int(info.get("ppid") or 0),
                    "name": str(info.get("name") or ""),
                    "cmdline": cmdline,
                    "create_time": float(info.get("create_time") or 0.0),
                }
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
    except ImportError:
        pass
    return procs


def _get_protected_ancestor_pids(proc_by_pid: Dict[int, Dict[str, Any]]) -> Set[int]:
    protected: Set[int] = set()
    curr = os.getpid()
    for _ in range(32):
        if curr <= 0 or curr in protected:
            break
        protected.add(curr)
        rec = proc_by_pid.get(curr)
        if not rec:
            break
        parent = int(rec.get("ppid") or 0)
        if parent <= 0 or parent == curr:
            break
        curr = parent
    return protected


def _resolve_global_repo_roots(
    repo_roots: Sequence[str],
    workspace_base_dir: str,
    global_scan: bool,
) -> List[Path]:
    seen: Set[str] = set()
    resolved: List[Path] = []
    for raw in repo_roots:
        if not raw:
            continue
        p = Path(raw)
        key = str(p).lower()
        if key not in seen and p.exists():
            seen.add(key)
            resolved.append(p)
    if global_scan and workspace_base_dir:
        base = Path(workspace_base_dir)
        if base.is_dir():
            if (base / ".git").exists() and str(base).lower() not in seen:
                seen.add(str(base).lower())
                resolved.append(base)
            try:
                for child in base.iterdir():
                    if child.is_dir() and (child / ".git").exists():
                        key = str(child).lower()
                        if key not in seen:
                            seen.add(key)
                            resolved.append(child)
            except OSError:
                pass
    return resolved


def _stop_target_process_safe(
    pid: int,
    name: str,
    reason: str,
    *,
    dry_run: bool,
    log: _WatchdogLogger,
) -> bool:
    if dry_run:
        log.log(f"  [DRY-RUN] Would stop PID {pid} ({name}) - {reason}", important=True)
        return False
    try:
        import psutil  # type: ignore[import-untyped]

        psutil.Process(pid).kill()
        log.log(f"  [CLEARED] Stopped PID {pid} ({name}) - {reason}", important=True)
        return True
    except ImportError:
        if os.name == "nt":
            res = silent_subprocess_run(
                ["taskkill.exe", "/F", "/PID", str(pid)],
                capture_output=True,
                text=True,
                timeout=5.0,
                check=False,
            )
            if res.returncode == 0:
                log.log(f"  [CLEARED] Stopped PID {pid} ({name}) - {reason}", important=True)
                return True
        return False
    except Exception as exc:
        log.log(f"  [SKIP] Could not stop PID {pid} ({name}): {exc}")
        return False


def _test_python_subprocess_spawn(log: _WatchdogLogger) -> bool:
    log.log("=== [5/5] Live Subprocess Spawn Verification ===")
    t0 = time.perf_counter()
    try:
        proc = silent_subprocess_run(
            [sys.executable, "-c", "print('SUBPROC_OK')"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15.0,
            check=False,
        )
        elapsed_ms = int((time.perf_counter() - t0) * 1000)
        out = (proc.stdout or "").strip()
        if proc.returncode == 0 and out == "SUBPROC_OK":
            log.log(f"  [PASS] Fresh Python subprocess probe returned SUBPROC_OK in {elapsed_ms} ms.")
            return True
        log.log(f"  [WARN] Subprocess probe exited ({proc.returncode}) in {elapsed_ms} ms with '{out}'", important=True)
        return False
    except subprocess.TimeoutExpired:
        log.log("  [FAIL] Fresh Python subprocess probe timed out (>15s).", important=True)
        return False
    except Exception as exc:
        log.log(f"  [FAIL] Probe launch error: {exc}", important=True)
        return False


def invoke_deadlock_sweep_core(
    *,
    dry_run: bool = False,
    min_age_minutes: int = 3,
    include_stale_workers: bool = False,
    worker_min_age_minutes: int = 15,
    global_scan: bool = True,
    workspace_base_dir: str = r"D:\harfile",
    repo_roots: Sequence[str] = DEFAULT_REPO_ROOTS,
    log: Optional[_WatchdogLogger] = None,
) -> bool:
    wlog = log or _WatchdogLogger()
    now_ts = time.time()
    wlog.log(f"Starting Global ConPTY & Shell Deadlock Sweep (DryRun={dry_run})")

    free_ram, total_ram, free_virt, total_virt, used_virt_pct = _get_memory_health()
    wlog.log("=== [1/5] Windows Memory & Commit Charge Health ===")
    wlog.log(f"  Physical RAM  : {free_ram} GB free / {total_ram} GB total")
    wlog.log(f"  Virtual Commit: {free_virt} GB free / {total_virt} GB limit ({used_virt_pct}% committed)")
    if used_virt_pct >= 88.0 or (total_virt > 0 and free_virt < 4.0):
        wlog.log(
            f"  [WARN] High virtual commit pressure ({used_virt_pct}%, {free_virt} GB free) can freeze Windows ConPTY spawns.",
            important=True,
        )

    proc_by_pid = _snapshot_processes()
    children_by_ppid: Dict[int, List[Dict[str, Any]]] = {}
    for rec in proc_by_pid.values():
        children_by_ppid.setdefault(int(rec["ppid"]), []).append(rec)
    protected_pids = _get_protected_ancestor_pids(proc_by_pid)
    cleared_count = 0

    # --- [2/5] Orphaned conhost.exe / OpenConsole.exe ---
    wlog.log("=== [2/5] Orphaned ConPTY Consoles (conhost.exe / OpenConsole.exe) ===")
    console_procs = [p for p in proc_by_pid.values() if p["name"].lower() in _CONSOLE_NAMES]
    orphan_consoles = [
        p for p in console_procs if p["pid"] not in protected_pids and p["ppid"] not in proc_by_pid
    ]
    wlog.log(f"  Total conhost/OpenConsole: {len(console_procs)} | True orphans (dead parent): {len(orphan_consoles)}")
    for oc in orphan_consoles:
        if _stop_target_process_safe(
            oc["pid"], oc["name"], f"dead parent PID {oc['ppid']}", dry_run=dry_run, log=wlog
        ):
            cleared_count += 1

    # --- [3/5] Hung non-interactive / agent-spawned shells ---
    wlog.log(f"=== [3/5] Hung Non-Interactive Shells (age >= {min_age_minutes} min) ===")
    hung_shells: List[Tuple[int, str, str]] = []
    for sp in proc_by_pid.values():
        if sp["name"].lower() not in _SHELL_NAMES:
            continue
        spid = sp["pid"]
        if spid in protected_pids:
            continue
        ctime = sp["create_time"]
        if ctime <= 0.0:
            continue
        age_min = (now_ts - ctime) / 60.0
        if age_min < min_age_minutes:
            continue

        ppid = sp["ppid"]
        parent_rec = proc_by_pid.get(ppid)
        parent_alive = parent_rec is not None
        parent_name = parent_rec["name"] if parent_rec else "<dead>"
        cmd_line = sp["cmdline"]

        if _SELF_WATCHDOG_RE.search(cmd_line):
            continue
        if _PROTECTED_SIDECAR_RE.search(cmd_line):
            continue
        if any(_PROTECTED_SIDECAR_RE.search(ch["cmdline"]) for ch in children_by_ppid.get(spid, [])):
            continue

        is_orphan_shell = not parent_alive
        is_non_interactive = bool(_NON_INTERACTIVE_RE.search(cmd_line))
        parent_low = parent_name.lower()
        is_agent_child = any(hint in parent_low for hint in _AGENT_PARENT_HINTS)

        if is_orphan_shell or (is_non_interactive and is_agent_child):
            reason = (
                f"orphaned shell (dead parent {ppid}, age {age_min:.1f}m)"
                if is_orphan_shell
                else f"hung non-interactive child of {parent_name} (age {age_min:.1f}m)"
            )
            hung_shells.append((spid, sp["name"], reason))

    wlog.log(f"  Candidate hung shells found: {len(hung_shells)}")
    for pid, name, reason in hung_shells:
        if _stop_target_process_safe(pid, name, reason, dry_run=dry_run, log=wlog):
            cleared_count += 1

    if include_stale_workers:
        wlog.log(f"  [OPT] Checking orphaned git/pytest/cargo workers (age >= {worker_min_age_minutes} min)...")
        for wp in proc_by_pid.values():
            if wp["name"].lower() not in _WORKER_NAMES:
                continue
            wpid = wp["pid"]
            if wpid in protected_pids or wp["create_time"] <= 0.0:
                continue
            age_min = (now_ts - wp["create_time"]) / 60.0
            if age_min < worker_min_age_minutes:
                continue
            if wp["ppid"] not in proc_by_pid:
                if _stop_target_process_safe(
                    wpid, wp["name"], f"orphaned worker age {age_min:.1f}m", dry_run=dry_run, log=wlog
                ):
                    cleared_count += 1

    # --- [4/5] Global stale .git/index.lock files ---
    resolved_repos = _resolve_global_repo_roots(repo_roots, workspace_base_dir, global_scan)
    wlog.log(f"=== [4/5] Stale Git Lock Files ({len(resolved_repos)} repos scanned) ===")
    live_git = sum(1 for p in proc_by_pid.values() if p["name"].lower() == "git.exe")
    for root in resolved_repos:
        lock_path = root / ".git" / "index.lock"
        if not lock_path.exists():
            continue
        try:
            lock_age_min = round((now_ts - lock_path.stat().st_mtime) / 60.0, 1)
        except OSError:
            continue
        if live_git > 0:
            wlog.log(f"  [SKIP] {lock_path} exists (age {lock_age_min}m) while {live_git} git.exe active.")
        elif lock_age_min < min_age_minutes:
            wlog.log(f"  [SKIP] {lock_path} too recent ({lock_age_min}m < {min_age_minutes}m).")
        elif dry_run:
            wlog.log(f"  [DRY-RUN] Would remove stale lock: {lock_path} (age {lock_age_min}m)", important=True)
        else:
            try:
                lock_path.unlink(missing_ok=True)
                wlog.log(f"  [CLEARED] Removed stale git lock: {lock_path} (age {lock_age_min}m)", important=True)
                cleared_count += 1
            except OSError as exc:
                wlog.log(f"  [SKIP] Could not remove {lock_path}: {exc}")

    # --- [5/5] Verify fresh subprocess spawns cleanly ---
    probe_ok = _test_python_subprocess_spawn(wlog)
    wlog.log(
        f"Summary: cleared={cleared_count} item(s) | Probe={'PASS' if probe_ok else 'NEEDS_RESTART'}",
        important=(cleared_count > 0 or not probe_ok),
    )
    return probe_ok


def invoke_deadlock_sweep(**kwargs: Any) -> bool:
    """Acquires single-instance mutex on Windows before running deadlock sweep."""
    if os.name == "nt":
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.CreateMutexW(None, False, "Local\\AntigravityConPtyDeadlockSweep")
        already_exists = kernel32.GetLastError() == 183  # ERROR_ALREADY_EXISTS
        try:
            if already_exists:
                return True
            return invoke_deadlock_sweep_core(**kwargs)
        finally:
            if handle:
                kernel32.CloseHandle(handle)
    return invoke_deadlock_sweep_core(**kwargs)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Global Windows ConPTY / Shell Deadlock Cleaner (pure Python).")
    p.add_argument("--dry-run", action="store_true", help="Read-only preview without terminating processes or deleting locks.")
    p.add_argument("--min-age-minutes", type=int, default=3)
    p.add_argument("--include-stale-workers", action="store_true")
    p.add_argument("--worker-min-age-minutes", type=int, default=15)
    p.add_argument("--global-scan", action=argparse.BooleanOptionalAction, default=True)
    p.add_argument("--workspace-base-dir", default=r"D:\harfile")
    p.add_argument("--repo-roots", nargs="*", default=list(DEFAULT_REPO_ROOTS))
    p.add_argument("--quiet", action="store_true")
    p.add_argument("--log-path", default="")
    p.add_argument("--watch", action="store_true")
    p.add_argument("--interval-seconds", type=int, default=120)
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    pause_sentinel = REPO_ROOT / "out" / ".pause_deadlock_watchdog"
    if pause_sentinel.exists() and os.environ.get("RFCHUNT_IGNORE_WATCHDOG_PAUSE") != "1":
        return 0

    raw_args = list(argv if argv is not None else sys.argv[1:])
    args = build_parser().parse_args(_normalize_legacy_ps_args(raw_args))
    wlog = _WatchdogLogger(quiet=args.quiet, log_path=args.log_path)

    if args.watch:
        sleep_sec = max(30, int(args.interval_seconds))
        wlog.log(f"Watching globally for shell deadlocks every {sleep_sec}s (Ctrl+C to stop)...")
        try:
            while True:
                invoke_deadlock_sweep(
                    dry_run=args.dry_run,
                    min_age_minutes=args.min_age_minutes,
                    include_stale_workers=args.include_stale_workers,
                    worker_min_age_minutes=args.worker_min_age_minutes,
                    global_scan=args.global_scan,
                    workspace_base_dir=args.workspace_base_dir,
                    repo_roots=args.repo_roots,
                    log=wlog,
                )
                time.sleep(sleep_sec)
        except KeyboardInterrupt:
            return 0

    ok = invoke_deadlock_sweep(
        dry_run=args.dry_run,
        min_age_minutes=args.min_age_minutes,
        include_stale_workers=args.include_stale_workers,
        worker_min_age_minutes=args.worker_min_age_minutes,
        global_scan=args.global_scan,
        workspace_base_dir=args.workspace_base_dir,
        repo_roots=args.repo_roots,
        log=wlog,
    )
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
