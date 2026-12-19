"""
Adaptive Auto-Free-Memory & 24/7 Runtime Reclamation Engine (`engine/memory_reclaimer.py`)
==========================================================================================

Keeps long-running 24/7 RFCHunt hunting loops, HAR/Kitesurf captures, REA bundle
analyzers, and local zero-cost ModelFusion (Ollama) sessions leak-free and OOM-safe
across ALL hardware classes — from 8 GB laptops (`constrained`) up to 32 GB
(`high_memory`) and 64 GB–256 GB+ multi-GPU workstations (`workstation`):

  1. Adaptive Hardware Tiering (`compute_adaptive_memory_profile`):
     - Automatically scales concurrency, ModelFusion model sizes, RSS watermarks,
       HAR/history retention, and Ollama unload aggressiveness to live host RAM & VRAM.
     - On high-memory machines (`high_memory` / `workstation`), keeps hot Ollama
       models resident across normal back-to-back cycles for fast throughput while
       automatically unloading them on memory pressure OR before cooldown sleeps.
     - On constrained machines (`<= 12 GB`), unloads Ollama models after every cycle.
  2. Multi-Stage Deterministic Reclamation (`MemoryReclaimer.reclaim`):
     - Invokes registered subsystem cache-clear callbacks (HAR caches, Mission Control
       bounded buffers, replay caches).
     - Clears Python stdlib regex & line caches (`re.purge()`, `linecache.clearcache()`).
     - Runs full multi-generation cyclic garbage collection (`gc.collect(0/1/2)`).
     - Shrinks SQLite page caches & checkpoints WAL files (`PRAGMA shrink_memory` +
       `PRAGMA wal_checkpoint(TRUNCATE)`).
     - Evicts resident local Ollama models from RAM/VRAM (`keep_alive=0`) when policy
       or pressure triggers (respecting `RFCHUNT_OFFLINE=1` & `dry_run=True`).
     - Safely prunes expired RFCHunt temp directories and excess rotated `.har` files.
     - Returns freed heap pages to the OS (`SetProcessWorkingSetSize(-1, -1)` /
       `EmptyWorkingSet` on Windows; `libc.malloc_trim(0)` on Linux).
"""

from __future__ import annotations

import ctypes
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import gc
import linecache
import logging
import os
from pathlib import Path
import re
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import contextmanager
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Tuple, Union

from ollama_manager import (
    OllamaLifecycleManager,
    compute_adaptive_memory_profile,
    get_free_memory_gb,
    get_free_vram_mb,
    get_total_memory_gb,
)

logger = logging.getLogger("rfchunt.memory_reclaimer")

_SYSTEM_OS_PREFIXES_POSIX: Tuple[str, ...] = (
    "/etc",
    "/proc",
    "/sys",
    "/dev",
    "/boot",
    "/root",
    "/usr/bin",
    "/usr/sbin",
    "/bin",
    "/sbin",
)
_SYSTEM_OS_PREFIXES_WIN: Tuple[str, ...] = (
    "c:/windows",
    "c:/program files",
    "c:/program files (x86)",
    "c:/programdata",
)

DEFAULT_TEMP_PREFIXES: Tuple[str, ...] = (
    "rfchunt_h1_",
    "rfchunt_24x7_",
    "rfchunt_har_",
    "rfchunt_kitesurf_",
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _is_link_or_junction(path: Path) -> bool:
    """Returns True for POSIX/Windows symlinks AND Windows NTFS directory junctions."""
    try:
        if path.is_symlink():
            return True
        is_junc = getattr(path, "is_junction", None)
        if callable(is_junc) and is_junc():
            return True
    except OSError:
        return True
    return False


def _is_protected_system_path(path: Path) -> bool:
    try:
        resolved = path.resolve(strict=False)
    except OSError:
        return True
    norm = str(resolved).replace("\\", "/").lower().rstrip("/")
    if not norm or norm == "/" or (len(norm) == 2 and norm[1] == ":" and norm[0].isalpha()):
        return True
    for prefix in _SYSTEM_OS_PREFIXES_POSIX + _SYSTEM_OS_PREFIXES_WIN:
        if norm == prefix or norm.startswith(prefix + "/"):
            return True
    return False


def _safe_unlink_file(target_file: Path, expected_root: Path) -> bool:
    """
    Safely deletes a regular file strictly contained under `expected_root`.
    Refuses symlinks and Windows NTFS junctions, and clears read-only attributes
    so Windows read-only `.har`/temp/report artifacts cannot stall 24/7 pruning.
    """
    if _is_link_or_junction(target_file) or not target_file.is_file():
        return False
    try:
        resolved_root = expected_root.resolve(strict=False)
        resolved_target = target_file.resolve(strict=False)
        if resolved_target == resolved_root or not resolved_target.is_relative_to(resolved_root):
            return False
    except OSError:
        return False
    try:
        target_file.unlink()
        return True
    except PermissionError:
        try:
            if _is_link_or_junction(target_file):
                return False
            os.chmod(target_file, stat.S_IWRITE | stat.S_IREAD)
            target_file.unlink()
            return True
        except OSError:
            return False
    except OSError:
        return False


def _safe_rmtree_dir(target_dir: Path, expected_root: Path) -> bool:
    """
    Safely deletes a regular directory strictly contained under `expected_root`.
    Refuses symlinks and Windows NTFS junctions, and clears read-only attributes
    on non-link entries inside `expected_root` so Windows read-only scan artifacts
    cannot stall 24/7 pruning.
    """
    if _is_link_or_junction(target_dir) or not target_dir.is_dir():
        return False
    try:
        resolved_root = expected_root.resolve(strict=False)
        resolved_target = target_dir.resolve(strict=False)
        if resolved_target == resolved_root or not resolved_target.is_relative_to(resolved_root):
            return False
    except OSError:
        return False

    def _handle_exc(func: Callable[..., Any], failed_path: str, exc: Any) -> None:
        p = Path(failed_path)
        try:
            if _is_link_or_junction(p):
                return
            if not p.resolve(strict=False).is_relative_to(resolved_root):
                return
            os.chmod(p, stat.S_IWRITE | stat.S_IREAD)
            func(failed_path)
        except OSError:
            pass

    try:
        if sys.version_info >= (3, 12):
            shutil.rmtree(target_dir, onexc=_handle_exc)
        else:
            shutil.rmtree(target_dir, onerror=lambda fn, fp, ei: _handle_exc(fn, fp, ei[1]))
    except OSError:
        pass
    return not target_dir.exists()


def get_process_rss_mb() -> float:
    """
    Returns current Python process resident memory (Working Set / VmRSS) in MiB
    across Windows, Linux, and macOS with zero required third-party dependencies.
    """
    try:
        if os.name == "nt":
            class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
                _fields_ = [
                    ("cb", ctypes.c_ulong),
                    ("PageFaultCount", ctypes.c_ulong),
                    ("PeakWorkingSetSize", ctypes.c_size_t),
                    ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                    ("PagefileUsage", ctypes.c_size_t),
                    ("PeakPagefileUsage", ctypes.c_size_t),
                ]

            counters = PROCESS_MEMORY_COUNTERS()
            counters.cb = ctypes.sizeof(PROCESS_MEMORY_COUNTERS)
            proc_handle = ctypes.windll.kernel32.GetCurrentProcess()
            get_mem_info = getattr(ctypes.windll.kernel32, "K32GetProcessMemoryInfo", None)
            if get_mem_info is None:
                get_mem_info = ctypes.windll.psapi.GetProcessMemoryInfo
            if get_mem_info(proc_handle, ctypes.byref(counters), counters.cb):
                return round(float(counters.WorkingSetSize) / (1024 ** 2), 2)
        elif os.path.isfile("/proc/self/status"):
            with open("/proc/self/status", "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    if line.startswith("VmRSS:"):
                        parts = line.split()
                        if len(parts) >= 2 and parts[1].isdigit():
                            return round(float(int(parts[1])) / 1024.0, 2)
    except Exception:
        pass

    try:
        import psutil  # type: ignore[import-untyped]

        return round(float(psutil.Process(os.getpid()).memory_info().rss) / (1024 ** 2), 2)
    except Exception:
        pass

    try:
        import resource  # type: ignore[import-not-found]

        rss = float(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
        if sys.platform == "darwin":
            return round(rss / (1024 ** 2), 2)
        return round(rss / 1024.0, 2)
    except Exception:
        return 0.0


def trim_process_memory() -> Tuple[bool, str]:
    """
    Requests the host OS allocator to return freed heap pages from the current
    Python process back to the operating system.
    """
    try:
        if os.name == "nt":
            kernel32 = ctypes.windll.kernel32
            proc_handle = kernel32.GetCurrentProcess()
            set_ws = kernel32.SetProcessWorkingSetSize
            set_ws.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_size_t]
            set_ws.restype = ctypes.c_int
            neg_one = ctypes.c_size_t(-1).value
            if set_ws(proc_handle, neg_one, neg_one):
                return True, "win32_SetProcessWorkingSetSize"
            try:
                empty_ws = getattr(kernel32, "K32EmptyWorkingSet", None) or ctypes.windll.psapi.EmptyWorkingSet
                empty_ws.argtypes = [ctypes.c_void_p]
                empty_ws.restype = ctypes.c_int
                if empty_ws(proc_handle):
                    return True, "win32_EmptyWorkingSet"
            except Exception:
                pass
            return False, "win32_trim_declined"

        if sys.platform.startswith("linux"):
            libc = ctypes.CDLL("libc.so.6")
            malloc_trim = getattr(libc, "malloc_trim", None)
            if malloc_trim is not None:
                malloc_trim.argtypes = [ctypes.c_size_t]
                malloc_trim.restype = ctypes.c_int
                rc = int(malloc_trim(0))
                return bool(rc), "glibc_malloc_trim"
    except Exception as exc:
        logger.debug("OS memory trim skipped: %s", exc)
        return False, f"trim_error:{type(exc).__name__}"
    return False, "unsupported_platform"


def shrink_sqlite_db(db_path: Union[str, Path]) -> bool:
    """
    Safely shrinks SQLite in-memory page caches and checkpoints WAL files (if any)
    on an existing SQLite database without creating new files.
    """
    p = Path(db_path)
    if not p.is_file() or _is_link_or_junction(p):
        return False
    conn: Optional[sqlite3.Connection] = None
    try:
        from engine.sqlite_utils import open_sqlite_wal

        conn = open_sqlite_wal(p, timeout=2.0, busy_timeout_ms=2000)
        try:
            row = conn.execute("PRAGMA journal_mode").fetchone()
            if row and str(row[0]).strip().lower() == "wal":
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        except sqlite3.Error:
            pass
        try:
            conn.execute("PRAGMA shrink_memory")
        except sqlite3.Error:
            pass
        return True
    except Exception as exc:
        logger.debug("SQLite shrink skipped for %s: %s", p, exc)
        return False
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def prune_ephemeral_artifacts(
    *,
    temp_root: Optional[Union[str, Path]] = None,
    temp_prefixes: Sequence[str] = DEFAULT_TEMP_PREFIXES,
    temp_max_age_sec: float = 3600.0,
    har_dir: Optional[Union[str, Path]] = None,
    max_retained_har: int = 20,
    now_ts: Optional[float] = None,
    dry_run: bool = False,
) -> Tuple[int, int]:
    """
    Safely prunes expired RFCHunt ephemeral temp directories and excess rotated `.har`
    files so 24/7 operation cannot exhaust disk or page cache.

    Safety invariants:
      - Refuses to touch OS critical system directories or symlinks.
      - Only removes directories in `temp_root` whose basename starts with `temp_prefixes`
        and whose age exceeds `temp_max_age_sec`.
      - Only removes excess `.har` regular files directly inside `har_dir`, always keeping
        the newest `max_retained_har` files.
    Returns `(temp_items_pruned, har_files_pruned)`.
    """
    now = float(time.time() if now_ts is None else now_ts)
    temp_pruned = 0
    har_pruned = 0

    if temp_root is not None:
        t_raw = Path(temp_root)
        t_root = t_raw.resolve(strict=False)
        if not _is_link_or_junction(t_raw) and t_root.is_dir() and not _is_protected_system_path(t_root):
            valid_prefixes = tuple(p for p in temp_prefixes if p and "/" not in p and "\\" not in p and ".." not in p)
            if valid_prefixes:
                try:
                    for child in list(t_root.iterdir()):
                        if _is_link_or_junction(child):
                            continue
                        if not any(child.name.startswith(pref) for pref in valid_prefixes):
                            continue
                        try:
                            resolved_child = child.resolve(strict=False)
                            if resolved_child == t_root or not resolved_child.is_relative_to(t_root):
                                continue
                            age = now - float(child.stat().st_mtime)
                        except OSError:
                            continue
                        if age < float(max(0.0, temp_max_age_sec)):
                            continue
                        if not dry_run:
                            if child.is_dir():
                                if not _safe_rmtree_dir(child, t_root):
                                    continue
                            elif child.is_file():
                                if not _safe_unlink_file(child, t_root):
                                    continue
                        temp_pruned += 1
                except OSError:
                    pass

    if har_dir is not None and int(max_retained_har) >= 0:
        h_raw = Path(har_dir)
        h_root = h_raw.resolve(strict=False)
        if not _is_link_or_junction(h_raw) and h_root.is_dir() and not _is_protected_system_path(h_root):
            har_candidates: List[Tuple[float, Path]] = []
            try:
                for child in list(h_root.iterdir()):
                    if _is_link_or_junction(child) or not child.is_file():
                        continue
                    if child.suffix.lower() != ".har":
                        continue
                    try:
                        resolved_child = child.resolve(strict=False)
                        if not resolved_child.is_relative_to(h_root):
                            continue
                        har_candidates.append((float(child.stat().st_mtime), child))
                    except OSError:
                        continue
            except OSError:
                har_candidates = []
            har_candidates.sort(key=lambda item: item[0], reverse=True)
            keep_n = max(0, int(max_retained_har))
            for _, stale_har in har_candidates[keep_n:]:
                if not dry_run:
                    if not _safe_unlink_file(stale_har, h_root):
                        continue
                har_pruned += 1

    return temp_pruned, har_pruned


def prune_har_reports(
    har_reports_dir: Optional[Union[str, Path]],
    *,
    max_retained_reports: int = 30,
    dry_run: bool = False,
) -> int:
    """
    Safely bounds rotated `har_threat_report_*.json` / `.sarif` files written during
    24/7 HAR threat hunting so continuous multi-month captures cannot exhaust disk space.
    Refuses OS system paths, symlinks, and Windows NTFS junctions, clears read-only
    attributes on contained files, and respects `dry_run=True`.
    """
    if har_reports_dir is None or int(max_retained_reports) < 0:
        return 0
    raw = Path(har_reports_dir)
    if _is_link_or_junction(raw):
        return 0
    r_root = raw.resolve(strict=False)
    if not r_root.is_dir() or _is_protected_system_path(r_root):
        return 0

    candidates: List[Tuple[float, str, Path]] = []
    try:
        for child in list(r_root.iterdir()):
            if _is_link_or_junction(child) or not child.is_file():
                continue
            if not child.name.startswith("har_threat_report_") or child.suffix.lower() not in (".json", ".sarif"):
                continue
            try:
                resolved_child = child.resolve(strict=False)
                if resolved_child == r_root or not resolved_child.is_relative_to(r_root):
                    continue
                candidates.append((float(child.stat().st_mtime), child.name, child))
            except OSError:
                continue
    except OSError:
        return 0

    candidates.sort(key=lambda item: (item[0], item[1]), reverse=True)
    keep_n = max(0, int(max_retained_reports))
    pruned = 0
    for _, _, stale_rep in candidates[keep_n:]:
        if not dry_run:
            if not _safe_unlink_file(stale_rep, r_root):
                continue
        pruned += 1
    return pruned


_CYCLE_DIR_NUM_RX = re.compile(r"^cycle_(\d+)(?:_|$)")


def _cycle_dir_sort_key(path: Path, mtime: float) -> Tuple[float, int, str]:
    m = _CYCLE_DIR_NUM_RX.match(path.name)
    cycle_idx = int(m.group(1)) if m else -1
    return (float(mtime), cycle_idx, path.name)


def prune_cycle_directories(
    cycle_root: Optional[Union[str, Path]],
    *,
    max_retained_dirs: int = 12,
    prefix: str = "cycle_",
    dry_run: bool = False,
) -> int:
    """
    Safely prunes excess rotated 24/7 per-cycle scan output directories (`cycle_*`)
    inside `cycle_root` so continuous multi-day operation cannot exhaust disk space.

    Safety invariants:
      - Refuses OS critical system paths, symlinks, and invalid prefixes (`/` / `\\` / `..`).
      - Only removes regular subdirectories directly inside `cycle_root` whose basename
        starts with `prefix` (`cycle_`), leaving `captured_hars/`, `queued_drafts/`,
        `har_reports/`, and SQLite state files untouched.
      - Always retains the newest `max_retained_dirs` directories (ordered by mtime with
        numeric cycle index tie-breaker).
      - Respects `dry_run=True` (counts candidates without touching disk).
    """
    if cycle_root is None or int(max_retained_dirs) < 0:
        return 0
    if not prefix or "/" in prefix or "\\" in prefix or ".." in prefix:
        return 0

    root_raw = Path(cycle_root)
    if _is_link_or_junction(root_raw):
        return 0
    c_root = root_raw.resolve(strict=False)
    if not c_root.is_dir() or _is_protected_system_path(c_root):
        return 0

    candidates: List[Tuple[Tuple[float, int, str], Path]] = []
    try:
        for child in list(c_root.iterdir()):
            if _is_link_or_junction(child) or not child.is_dir():
                continue
            if not child.name.startswith(prefix):
                continue
            try:
                resolved_child = child.resolve(strict=False)
                if resolved_child == c_root or not resolved_child.is_relative_to(c_root):
                    continue
                mtime = float(child.stat().st_mtime)
                candidates.append((_cycle_dir_sort_key(child, mtime), child))
            except OSError:
                continue
    except OSError:
        return 0

    candidates.sort(key=lambda item: item[0], reverse=True)
    keep_n = max(0, int(max_retained_dirs))
    pruned = 0
    for _, stale_dir in candidates[keep_n:]:
        if not dry_run:
            if not _safe_rmtree_dir(stale_dir, c_root):
                continue
        pruned += 1
    return pruned


def _dir_size_bytes_safe(dir_path: Path) -> int:
    """Computes regular-file byte total inside `dir_path` without traversing symlinks/junctions."""
    total = 0
    stack = [dir_path]
    while stack:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    p = Path(entry.path)
                    if _is_link_or_junction(p):
                        continue
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(p)
                        elif entry.is_file(follow_symlinks=False):
                            total += int(entry.stat(follow_symlinks=False).st_size)
                    except OSError:
                        continue
        except OSError:
            continue
    return total


def prune_repos_cache(
    repos_cache_dir: Optional[Union[str, Path]],
    *,
    max_retained_repos: int = 12,
    max_cache_mb: float = 350.0,
    protected_paths: Sequence[Union[str, Path]] = (),
    dry_run: bool = False,
) -> Tuple[int, float]:
    """
    Safely enforces bounded LRU count & size budgets on 24/7 shallow-cloned repositories
    inside `<out_root>/repos_cache/` so continuous multi-week auto-replenishment cannot
    exhaust disk space, NTFS handles, or Windows standby RAM cache.

    Safety invariants:
      - Refuses OS critical system paths, symlinks, and Windows NTFS junctions.
      - Never deletes any directory matching `protected_paths` (explicit `--target` repos
        or currently active cycle targets).
      - Clears Windows read-only `.git` packfiles via `_safe_rmtree_dir` while verifying
        strict containment under `repos_cache_dir`.
      - Preserves SQLite commit-SHA dedup history in `hunt_state.sqlite3`.
      - Respects `dry_run=True` (counts candidates & bytes without deleting anything).
    Returns `(dirs_pruned, mb_freed)`.
    """
    if repos_cache_dir is None or (int(max_retained_repos) < 0 and float(max_cache_mb) < 0):
        return 0, 0.0
    raw = Path(repos_cache_dir)
    if _is_link_or_junction(raw):
        return 0, 0.0
    r_root = raw.resolve(strict=False)
    if not r_root.is_dir() or _is_protected_system_path(r_root):
        return 0, 0.0

    protected_resolved = set()
    for pp in protected_paths or ():
        if not pp:
            continue
        try:
            protected_resolved.add(Path(pp).resolve(strict=False))
        except OSError:
            continue

    protected_entries: List[Tuple[float, int, str, Path]] = []
    evictable_entries: List[Tuple[float, int, str, Path]] = []

    try:
        for child in list(r_root.iterdir()):
            if _is_link_or_junction(child) or not child.is_dir():
                continue
            try:
                resolved_child = child.resolve(strict=False)
                if resolved_child == r_root or not resolved_child.is_relative_to(r_root):
                    continue
                mtime = float(child.stat().st_mtime)
                sz = _dir_size_bytes_safe(child)
            except OSError:
                continue
            item = (mtime, sz, child.name, child)
            if resolved_child in protected_resolved:
                protected_entries.append(item)
            else:
                evictable_entries.append(item)
    except OSError:
        return 0, 0.0

    # Sort evictable clones oldest-first (LRU eviction)
    evictable_entries.sort(key=lambda item: (item[0], item[2]))
    total_count = len(protected_entries) + len(evictable_entries)
    total_bytes = sum(x[1] for x in protected_entries) + sum(x[1] for x in evictable_entries)
    max_bytes = max(0.0, float(max_cache_mb)) * (1024.0 ** 2)
    max_cnt = max(0, int(max_retained_repos))

    pruned_count = 0
    freed_bytes = 0
    for _mtime, sz, _name, stale_repo in evictable_entries:
        over_count = total_count > max_cnt
        over_size = (max_bytes > 0.0) and (total_bytes > max_bytes)
        if not (over_count or over_size):
            break
        if not dry_run:
            if not _safe_rmtree_dir(stale_repo, r_root):
                continue
        pruned_count += 1
        freed_bytes += sz
        total_count -= 1
        total_bytes = max(0, total_bytes - sz)

    return pruned_count, round(freed_bytes / (1024.0 ** 2), 2)


def terminate_process_tree(pid: int, *, timeout_sec: float = 3.0) -> int:
    """
    Deterministically terminates a timed-out subprocess AND all of its descendants
    (e.g. `semgrep.exe`, `zizmor.exe`, `git.exe`, `lean.exe`) so orphaned scanner children
    cannot leak RAM across 24/7 cycles. Strictly `shell=False` with `CREATE_NO_WINDOW`.
    """
    try:
        target_pid = int(pid)
    except (TypeError, ValueError):
        return 0
    if target_pid <= 0 or target_pid == os.getpid():
        return 0

    killed = 0
    psutil_handled = False
    try:
        import psutil  # type: ignore[import-untyped]

        parent = psutil.Process(target_pid)
        procs = parent.children(recursive=True) + [parent]
        for p in procs:
            try:
                p.terminate()
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
        gone, alive = psutil.wait_procs(procs, timeout=max(0.2, float(timeout_sec)))
        killed += len(gone)
        for p in alive:
            try:
                p.kill()
                killed += 1
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
        if alive:
            psutil.wait_procs(alive, timeout=1.0)
        psutil_handled = True
    except Exception:
        psutil_handled = False

    if not psutil_handled and os.name == "nt":
        try:
            from engine.host_containment import silent_subprocess_run

            res = silent_subprocess_run(
                ["taskkill.exe", "/F", "/T", "/PID", str(target_pid)],
                capture_output=True,
                timeout=5.0,
                check=False,
            )
            if res.returncode == 0:
                killed = max(killed, 1)
        except Exception:
            pass

    return killed


@dataclass
class MemorySnapshot:
    timestamp: str
    total_ram_gb: float
    free_ram_gb: float
    used_ram_pct: float
    free_vram_mb: float
    process_rss_mb: float
    memory_tier: str
    pressure_level: str  # "normal" | "elevated" | "critical"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ReclaimPolicy:
    tier: str = "standard"  # constrained | standard | high_memory | workstation
    min_free_ram_gb: float = 2.0
    pressure_free_ram_gb: float = 3.5
    max_process_rss_mb: float = 1536.0
    ollama_unload_policy: str = "auto"  # auto | always | on_pressure | never
    unload_ollama_after_cycle: bool = False
    unload_ollama_on_cooldown: bool = True
    unload_ollama_on_pressure: bool = True
    ollama_keep_alive: str = "5m"
    max_loaded_models: int = 2
    num_parallel: int = 2
    recommended_qwen_model: str = "qwen2.5:7b"
    max_retained_har_files: int = 15
    max_retained_cycle_dirs: int = 12
    max_retained_repos_cache: int = 30
    max_repos_cache_mb: float = 1024.0
    isolate_cycle_process: bool = False
    max_cycle_history: int = 100
    max_mc_findings_per_lane: int = 1000
    temp_max_age_sec: float = 3600.0
    enable_os_heap_trim: bool = True

    @classmethod
    def for_hardware(
        cls,
        *,
        total_ram_gb: Optional[float] = None,
        free_ram_gb: Optional[float] = None,
        free_vram_mb: Optional[float] = None,
        tier_override: Optional[str] = None,
        ollama_unload_policy: str = "auto",
        max_retained_har_files: Optional[int] = None,
        max_retained_cycle_dirs: Optional[int] = None,
        max_retained_repos_cache: Optional[int] = None,
        max_repos_cache_mb: Optional[float] = None,
        allow_in_tests: bool = False,
    ) -> "ReclaimPolicy":
        prof = compute_adaptive_memory_profile(
            total_ram_gb=total_ram_gb,
            free_ram_gb=free_ram_gb,
            free_vram_mb=free_vram_mb,
            tier_override=tier_override,
            allow_in_tests=allow_in_tests,
        )
        norm_unload = str(ollama_unload_policy or "auto").strip().lower()
        if norm_unload not in ("auto", "always", "on_pressure", "never"):
            norm_unload = "auto"
        return cls(
            tier=str(prof["tier"]),
            min_free_ram_gb=float(prof["min_free_ram_gb"]),
            pressure_free_ram_gb=float(prof["pressure_free_ram_gb"]),
            max_process_rss_mb=float(prof["max_process_rss_mb"]),
            ollama_unload_policy=norm_unload,
            unload_ollama_after_cycle=bool(prof["unload_ollama_after_cycle"]),
            unload_ollama_on_cooldown=bool(prof["unload_ollama_on_cooldown"]),
            unload_ollama_on_pressure=bool(prof["unload_ollama_on_pressure"]),
            ollama_keep_alive=str(prof["ollama_keep_alive"]),
            max_loaded_models=int(prof["max_loaded_models"]),
            num_parallel=int(prof["num_parallel"]),
            recommended_qwen_model=str(prof["recommended_qwen_model"]),
            max_retained_har_files=(
                int(max_retained_har_files)
                if max_retained_har_files is not None
                else int(prof["max_retained_har_files"])
            ),
            max_retained_cycle_dirs=(
                int(max_retained_cycle_dirs)
                if max_retained_cycle_dirs is not None
                else int(prof.get("max_retained_cycle_dirs", 12))
            ),
            max_retained_repos_cache=(
                int(max_retained_repos_cache)
                if max_retained_repos_cache is not None
                else int(prof.get("max_retained_repos_cache", 30))
            ),
            max_repos_cache_mb=(
                float(max_repos_cache_mb)
                if max_repos_cache_mb is not None
                else float(prof.get("max_repos_cache_mb", 1024.0))
            ),
            isolate_cycle_process=bool(prof.get("isolate_cycle_process", False)),
            max_cycle_history=int(prof["max_cycle_history"]),
            max_mc_findings_per_lane=int(prof["max_mc_findings_per_lane"]),
        )

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ReclaimReport:
    status: str  # "reclaimed" | "dry_run"
    reason: str
    memory_tier: str
    entering_cooldown: bool
    before: MemorySnapshot
    after: MemorySnapshot
    reclaimed_rss_mb: float
    free_ram_delta_gb: float
    gc_collected_objects: int
    caches_cleared: List[str] = field(default_factory=list)
    os_trim_applied: bool = False
    os_trim_method: str = ""
    sqlite_dbs_trimmed: List[str] = field(default_factory=list)
    ollama_unload_triggered: bool = False
    ollama_unload_result: Dict[str, Any] = field(default_factory=dict)
    temp_items_pruned: int = 0
    har_files_pruned: int = 0
    har_reports_pruned: int = 0
    cycle_dirs_pruned: int = 0
    repos_cache_pruned: int = 0
    repos_cache_mb_freed: float = 0.0
    node_reclaims_count: int = 0
    duration_ms: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        out = asdict(self)
        out["before"] = self.before.to_dict()
        out["after"] = self.after.to_dict()
        return out


class MemoryReclaimer:
    """
    Thread-safe, adaptive multi-stage memory manager for 24/7 RFCHunt execution.
    Scales thresholds and Ollama unload rules automatically to host RAM/VRAM so
    machines with abundant memory (32 GB / 64 GB / 128 GB+) get full performance
    while still preventing long-uptime RSS growth, VRAM bloat, and temp leaks.
    """

    def __init__(
        self,
        *,
        policy: Optional[ReclaimPolicy] = None,
        tier_override: Optional[str] = None,
        ollama_unload_policy: str = "auto",
        ollama_endpoint: Optional[str] = None,
        temp_root: Optional[Union[str, Path]] = None,
        sqlite_paths: Sequence[Union[str, Path]] = (),
        har_dir: Optional[Union[str, Path]] = None,
        cycle_output_dir: Optional[Union[str, Path]] = None,
        repos_cache_dir: Optional[Union[str, Path]] = None,
        protected_repo_paths: Sequence[Union[str, Path]] = (),
        memory_probe_fn: Optional[Callable[[], Tuple[float, float, float]]] = None,
        rss_probe_fn: Optional[Callable[[], float]] = None,
        os_trim_fn: Optional[Callable[[], Tuple[bool, str]]] = None,
        ollama_unload_fn: Optional[Callable[[str], Dict[str, Any]]] = None,
    ) -> None:
        self._lock = threading.RLock()
        self._memory_probe_fn = memory_probe_fn
        self._rss_probe_fn = rss_probe_fn or get_process_rss_mb
        self._os_trim_fn = os_trim_fn or trim_process_memory
        self._ollama_unload_fn = ollama_unload_fn
        self.ollama_endpoint = (
            ollama_endpoint
            or os.environ.get("OLLAMA_ENDPOINT")
            or OllamaLifecycleManager.DEFAULT_ENDPOINT
        ).rstrip("/")
        self.temp_root = Path(temp_root) if temp_root is not None else Path(tempfile.gettempdir())
        self._sqlite_paths: List[Path] = [Path(p) for p in sqlite_paths if p]
        self.har_dir = Path(har_dir) if har_dir is not None else None
        self.cycle_output_dir = Path(cycle_output_dir) if cycle_output_dir is not None else None
        self.repos_cache_dir = Path(repos_cache_dir) if repos_cache_dir is not None else None
        self._protected_repo_paths: List[Path] = [Path(p) for p in protected_repo_paths if p]
        self._cache_clearers: Dict[str, Callable[[], Any]] = {}
        self._reclaim_count: int = 0
        self._node_reclaim_count: int = 0
        self._last_report: Optional[ReclaimReport] = None

        if policy is not None:
            self.policy = policy
        else:
            tot_gb, free_gb, vram_mb = self._probe_host_memory()
            self.policy = ReclaimPolicy.for_hardware(
                total_ram_gb=tot_gb,
                free_ram_gb=free_gb,
                free_vram_mb=vram_mb,
                tier_override=tier_override,
                ollama_unload_policy=ollama_unload_policy,
            )

    def _probe_host_memory(self, *, allow_in_tests: bool = False) -> Tuple[float, float, float]:
        if self._memory_probe_fn is not None:
            tot, free, vram = self._memory_probe_fn()
            return max(0.5, float(tot)), max(0.0, float(free)), max(0.0, float(vram))
        return (
            max(0.5, float(get_total_memory_gb())),
            max(0.0, float(get_free_memory_gb())),
            max(0.0, float(get_free_vram_mb(allow_in_tests=allow_in_tests))),
        )

    def register_cache_clearer(self, name: str, fn: Callable[[], Any]) -> None:
        clean = str(name or "").strip()
        if not clean or not callable(fn):
            return
        with self._lock:
            self._cache_clearers[clean] = fn

    def unregister_cache_clearer(self, name: str) -> None:
        with self._lock:
            self._cache_clearers.pop(str(name or "").strip(), None)

    def register_sqlite_db(self, db_path: Union[str, Path]) -> None:
        p = Path(db_path)
        with self._lock:
            if p not in self._sqlite_paths:
                self._sqlite_paths.append(p)

    def _classify_pressure(self, total_ram_gb: float, free_ram_gb: float, rss_mb: float) -> str:
        low_pct_floor = total_ram_gb * 0.05 if total_ram_gb > 0 else 0.0
        if free_ram_gb < self.policy.min_free_ram_gb or (low_pct_floor > 0 and free_ram_gb < low_pct_floor):
            return "critical"
        if free_ram_gb < self.policy.pressure_free_ram_gb or rss_mb >= self.policy.max_process_rss_mb:
            return "elevated"
        return "normal"

    def inspect_memory(self, *, allow_in_tests: bool = False) -> MemorySnapshot:
        tot_gb, free_gb, vram_mb = self._probe_host_memory(allow_in_tests=allow_in_tests)
        rss_mb = max(0.0, float(self._rss_probe_fn()))
        used_pct = round(max(0.0, min(100.0, ((tot_gb - free_gb) / tot_gb) * 100.0)), 1) if tot_gb > 0 else 0.0
        pressure = self._classify_pressure(tot_gb, free_gb, rss_mb)
        return MemorySnapshot(
            timestamp=_utc_now_iso(),
            total_ram_gb=round(tot_gb, 2),
            free_ram_gb=round(free_gb, 2),
            used_ram_pct=used_pct,
            free_vram_mb=round(vram_mb, 1),
            process_rss_mb=round(rss_mb, 2),
            memory_tier=self.policy.tier,
            pressure_level=pressure,
        )

    def should_unload_ollama(
        self,
        snapshot: MemorySnapshot,
        *,
        entering_cooldown: bool = False,
        force: bool = False,
        keep_warm_min_free_gb: Optional[float] = None,
    ) -> bool:
        if force:
            return True
        pol = self.policy.ollama_unload_policy
        if pol == "never":
            return False
        if pol == "always":
            return True
        if pol == "on_pressure":
            return snapshot.pressure_level in ("elevated", "critical")
        # Default "auto": tier-aware smart unload
        if snapshot.pressure_level in ("elevated", "critical") and self.policy.unload_ollama_on_pressure:
            return True
        if entering_cooldown and self.policy.unload_ollama_on_cooldown:
            if keep_warm_min_free_gb is not None and snapshot.free_ram_gb >= float(keep_warm_min_free_gb):
                return False
            return True
        return bool(self.policy.unload_ollama_after_cycle)

    def reclaim_node_boundary(
        self,
        node_name: str,
        *,
        sqlite_paths: Sequence[Union[str, Path]] = (),
        dry_run: bool = False,
        allow_in_tests: bool = False,
    ) -> Dict[str, Any]:
        """
        Lightweight inter-node reclamation executed between LangGraph agent nodes and
        between sequential target audits. Always trims stdlib caches and gen-0/1 GC;
        automatically escalates to full gen-2 GC + SQLite shrink + Ollama eviction +
        OS heap trim whenever live RAM pressure is elevated or critical.
        """
        with self._lock:
            before = self.inspect_memory(allow_in_tests=allow_in_tests)
            if dry_run:
                return {
                    "node": str(node_name or "node"),
                    "status": "dry_run",
                    "escalated": before.pressure_level in ("elevated", "critical"),
                    "pressure_level": before.pressure_level,
                    "before_rss_mb": before.process_rss_mb,
                    "after_rss_mb": before.process_rss_mb,
                    "free_ram_gb": before.free_ram_gb,
                    "gc_collected": 0,
                    "os_trim_applied": False,
                }

            try:
                re.purge()
            except Exception:
                pass
            try:
                linecache.clearcache()
            except Exception:
                pass

            gc_collected = 0
            for gen in (0, 1):
                try:
                    gc_collected += int(gc.collect(gen))
                except Exception:
                    pass

            escalated = before.pressure_level in ("elevated", "critical")
            os_trim_ok = False
            sqlite_trimmed = 0
            ollama_unloaded = False

            if escalated:
                try:
                    gc_collected += int(gc.collect(2))
                except Exception:
                    pass
                all_dbs = list(dict.fromkeys([*self._sqlite_paths, *(Path(p) for p in sqlite_paths if p)]))
                for db_p in all_dbs:
                    if shrink_sqlite_db(db_p):
                        sqlite_trimmed += 1
                if self.should_unload_ollama(before, entering_cooldown=False, force=(before.pressure_level == "critical")):
                    try:
                        if self._ollama_unload_fn is not None:
                            self._ollama_unload_fn(self.ollama_endpoint)
                        else:
                            OllamaLifecycleManager.unload_all_models(
                                endpoint=self.ollama_endpoint,
                                allow_in_tests=allow_in_tests,
                            )
                        ollama_unloaded = True
                    except Exception:
                        pass
                if self.policy.enable_os_heap_trim:
                    os_trim_ok, _ = self._os_trim_fn()

            after = self.inspect_memory(allow_in_tests=allow_in_tests)
            self._node_reclaim_count += 1
            return {
                "node": str(node_name or "node"),
                "status": "reclaimed",
                "escalated": escalated,
                "pressure_level": after.pressure_level,
                "before_rss_mb": before.process_rss_mb,
                "after_rss_mb": after.process_rss_mb,
                "free_ram_gb": after.free_ram_gb,
                "gc_collected": gc_collected,
                "sqlite_trimmed": sqlite_trimmed,
                "ollama_unloaded": ollama_unloaded,
                "os_trim_applied": bool(os_trim_ok),
            }

    def reclaim(
        self,
        *,
        reason: str = "cycle_complete",
        entering_cooldown: bool = False,
        force_unload_ollama: bool = False,
        keep_warm_min_free_gb: Optional[float] = None,
        sqlite_paths: Sequence[Union[str, Path]] = (),
        har_dir: Optional[Union[str, Path]] = None,
        cycle_output_dir: Optional[Union[str, Path]] = None,
        repos_cache_dir: Optional[Union[str, Path]] = None,
        protected_repo_paths: Sequence[Union[str, Path]] = (),
        dry_run: bool = False,
        allow_in_tests: bool = False,
    ) -> ReclaimReport:
        """Executes multi-stage memory reclamation and returns full before/after telemetry."""
        t0 = time.monotonic()
        with self._lock:
            before = self.inspect_memory(allow_in_tests=allow_in_tests)
            want_unload = self.should_unload_ollama(
                before,
                entering_cooldown=entering_cooldown,
                force=force_unload_ollama,
                keep_warm_min_free_gb=keep_warm_min_free_gb,
            )
            eff_har_dir = Path(har_dir) if har_dir is not None else self.har_dir
            eff_cycle_dir = Path(cycle_output_dir) if cycle_output_dir is not None else self.cycle_output_dir
            eff_repos_dir = Path(repos_cache_dir) if repos_cache_dir is not None else self.repos_cache_dir
            all_protected_repos = list(
                dict.fromkeys([*self._protected_repo_paths, *(Path(p) for p in protected_repo_paths if p)])
            )
            all_dbs: List[Path] = list(dict.fromkeys([*self._sqlite_paths, *(Path(p) for p in sqlite_paths if p)]))
            clearers_snapshot = list(self._cache_clearers.items())

            if dry_run:
                temp_cnt, har_cnt = prune_ephemeral_artifacts(
                    temp_root=self.temp_root,
                    temp_max_age_sec=self.policy.temp_max_age_sec,
                    har_dir=eff_har_dir,
                    max_retained_har=self.policy.max_retained_har_files,
                    dry_run=True,
                )
                cycle_cnt = prune_cycle_directories(
                    eff_cycle_dir,
                    max_retained_dirs=self.policy.max_retained_cycle_dirs,
                    dry_run=True,
                )
                repos_cnt, repos_mb = prune_repos_cache(
                    eff_repos_dir,
                    max_retained_repos=self.policy.max_retained_repos_cache,
                    max_cache_mb=self.policy.max_repos_cache_mb,
                    protected_paths=all_protected_repos,
                    dry_run=True,
                )
                har_rep_cnt = (
                    prune_har_reports(
                        eff_cycle_dir / "har_reports",
                        max_retained_reports=max(0, self.policy.max_retained_har_files * 2),
                        dry_run=True,
                    )
                    if eff_cycle_dir is not None
                    else 0
                )
                rep = ReclaimReport(
                    status="dry_run",
                    reason=str(reason or "dry_run"),
                    memory_tier=self.policy.tier,
                    entering_cooldown=bool(entering_cooldown),
                    before=before,
                    after=before,
                    reclaimed_rss_mb=0.0,
                    free_ram_delta_gb=0.0,
                    gc_collected_objects=0,
                    caches_cleared=[name for name, _ in clearers_snapshot],
                    os_trim_applied=False,
                    os_trim_method="dry_run_skipped",
                    sqlite_dbs_trimmed=[str(p) for p in all_dbs if p.is_file()],
                    ollama_unload_triggered=want_unload,
                    ollama_unload_result={"status": "dry_run_planned" if want_unload else "dry_run_not_needed"},
                    temp_items_pruned=temp_cnt,
                    har_files_pruned=har_cnt,
                    har_reports_pruned=har_rep_cnt,
                    cycle_dirs_pruned=cycle_cnt,
                    repos_cache_pruned=repos_cnt,
                    repos_cache_mb_freed=repos_mb,
                    node_reclaims_count=self._node_reclaim_count,
                    duration_ms=round((time.monotonic() - t0) * 1000.0, 2),
                )
                return rep

            # Stage 1: Subsystem caches + Python stdlib regex & line caches
            cleared: List[str] = []
            for name, fn in clearers_snapshot:
                try:
                    fn()
                    cleared.append(name)
                except Exception as exc:
                    logger.debug("Cache clearer '%s' failed: %s", name, exc)
            try:
                re.purge()
                cleared.append("stdlib_re_cache")
            except Exception:
                pass
            try:
                linecache.clearcache()
                cleared.append("stdlib_linecache")
            except Exception:
                pass

            # Stage 2: Full cyclic garbage collection across all generations
            collected_total = 0
            for gen in (0, 1, 2):
                try:
                    collected_total += int(gc.collect(gen))
                except Exception:
                    pass

            # Stage 3: SQLite page-cache shrink & WAL checkpoint
            trimmed_dbs: List[str] = []
            for db_p in all_dbs:
                if shrink_sqlite_db(db_p):
                    trimmed_dbs.append(str(db_p))

            # Stage 4: Local Ollama RAM/VRAM model eviction (keep_alive=0)
            ollama_res: Dict[str, Any] = {"status": "not_triggered", "unloaded_models": []}
            if want_unload:
                try:
                    if self._ollama_unload_fn is not None:
                        ollama_res = dict(self._ollama_unload_fn(self.ollama_endpoint) or {})
                    else:
                        ollama_res = OllamaLifecycleManager.unload_all_models(
                            endpoint=self.ollama_endpoint,
                            allow_in_tests=allow_in_tests,
                        )
                except Exception as exc:
                    ollama_res = {"status": "error", "error": str(exc), "unloaded_models": []}

            # Stage 5: Ephemeral temp dirs, excess HAR archives & old 24/7 cycle_* scan dirs
            temp_cnt, har_cnt = prune_ephemeral_artifacts(
                temp_root=self.temp_root,
                temp_max_age_sec=self.policy.temp_max_age_sec,
                har_dir=eff_har_dir,
                max_retained_har=self.policy.max_retained_har_files,
                dry_run=False,
            )
            cycle_cnt = prune_cycle_directories(
                eff_cycle_dir,
                max_retained_dirs=self.policy.max_retained_cycle_dirs,
                dry_run=False,
            )
            repos_cnt, repos_mb = prune_repos_cache(
                eff_repos_dir,
                max_retained_repos=self.policy.max_retained_repos_cache,
                max_cache_mb=self.policy.max_repos_cache_mb,
                protected_paths=all_protected_repos,
                dry_run=False,
            )
            har_rep_cnt = (
                prune_har_reports(
                    eff_cycle_dir / "har_reports",
                    max_retained_reports=max(0, self.policy.max_retained_har_files * 2),
                    dry_run=False,
                )
                if eff_cycle_dir is not None
                else 0
            )

            # Stage 6: OS process working-set / glibc malloc_trim
            os_trim_ok = False
            os_trim_method = "disabled"
            if self.policy.enable_os_heap_trim:
                os_trim_ok, os_trim_method = self._os_trim_fn()

            after = self.inspect_memory(allow_in_tests=allow_in_tests)
            report = ReclaimReport(
                status="reclaimed",
                reason=str(reason or "cycle_complete"),
                memory_tier=self.policy.tier,
                entering_cooldown=bool(entering_cooldown),
                before=before,
                after=after,
                reclaimed_rss_mb=round(before.process_rss_mb - after.process_rss_mb, 2),
                free_ram_delta_gb=round(after.free_ram_gb - before.free_ram_gb, 3),
                gc_collected_objects=collected_total,
                caches_cleared=cleared,
                os_trim_applied=bool(os_trim_ok),
                os_trim_method=str(os_trim_method),
                sqlite_dbs_trimmed=trimmed_dbs,
                ollama_unload_triggered=want_unload,
                ollama_unload_result=ollama_res,
                temp_items_pruned=temp_cnt,
                har_files_pruned=har_cnt,
                har_reports_pruned=har_rep_cnt,
                cycle_dirs_pruned=cycle_cnt,
                repos_cache_pruned=repos_cnt,
                repos_cache_mb_freed=repos_mb,
                node_reclaims_count=self._node_reclaim_count,
                duration_ms=round((time.monotonic() - t0) * 1000.0, 2),
            )
            self._reclaim_count += 1
            self._last_report = report
            return report

    def preflight_check(
        self,
        *,
        sqlite_paths: Sequence[Union[str, Path]] = (),
        har_dir: Optional[Union[str, Path]] = None,
        cycle_output_dir: Optional[Union[str, Path]] = None,
        dry_run: bool = False,
        allow_in_tests: bool = False,
    ) -> Dict[str, Any]:
        """
        Pre-cycle memory preflight. If host memory pressure is elevated or critical,
        automatically runs reclamation (including Ollama VRAM/RAM unload) and re-checks
        before deciding whether to proceed or pause cleanly.
        """
        snap = self.inspect_memory(allow_in_tests=allow_in_tests)
        if snap.pressure_level == "normal":
            return {
                "status": "ok",
                "can_proceed": True,
                "snapshot": snap.to_dict(),
                "policy": self.policy.to_dict(),
                "reclaim_report": None,
            }

        reclaim_rep = self.reclaim(
            reason=f"preflight_{snap.pressure_level}_pressure",
            force_unload_ollama=(snap.pressure_level == "critical"),
            sqlite_paths=sqlite_paths,
            har_dir=har_dir,
            cycle_output_dir=cycle_output_dir,
            dry_run=dry_run,
            allow_in_tests=allow_in_tests,
        )
        post = reclaim_rep.after
        if post.pressure_level == "critical":
            return {
                "status": "pressure_critical",
                "can_proceed": False,
                "snapshot": post.to_dict(),
                "policy": self.policy.to_dict(),
                "reclaim_report": reclaim_rep.to_dict(),
            }
        return {
            "status": "reclaimed_ok",
            "can_proceed": True,
            "snapshot": post.to_dict(),
            "policy": self.policy.to_dict(),
            "reclaim_report": reclaim_rep.to_dict(),
        }

    @contextmanager
    def cycle_guard(
        self,
        *,
        reason: str = "cycle_guard",
        entering_cooldown: bool = False,
        sqlite_paths: Sequence[Union[str, Path]] = (),
        har_dir: Optional[Union[str, Path]] = None,
        cycle_output_dir: Optional[Union[str, Path]] = None,
        dry_run: bool = False,
    ) -> Iterator[MemorySnapshot]:
        """Context manager guaranteeing automatic post-cycle memory reclamation even on errors."""
        snap = self.inspect_memory()
        try:
            yield snap
        finally:
            try:
                self.reclaim(
                    reason=reason,
                    entering_cooldown=entering_cooldown,
                    sqlite_paths=sqlite_paths,
                    har_dir=har_dir,
                    cycle_output_dir=cycle_output_dir,
                    dry_run=dry_run,
                )
            except Exception as exc:
                logger.debug("cycle_guard reclaim error: %s", exc)

    def get_status(self) -> Dict[str, Any]:
        with self._lock:
            snap = self.inspect_memory()
            return {
                "memory_tier": self.policy.tier,
                "snapshot": snap.to_dict(),
                "policy": self.policy.to_dict(),
                "reclaim_count": self._reclaim_count,
                "registered_cache_clearers": sorted(self._cache_clearers.keys()),
                "last_reclaim": self._last_report.to_dict() if self._last_report is not None else None,
            }


__all__ = [
    "DEFAULT_TEMP_PREFIXES",
    "MemoryReclaimer",
    "MemorySnapshot",
    "ReclaimPolicy",
    "ReclaimReport",
    "get_process_rss_mb",
    "prune_cycle_directories",
    "prune_ephemeral_artifacts",
    "prune_har_reports",
    "prune_repos_cache",
    "shrink_sqlite_db",
    "terminate_process_tree",
    "trim_process_memory",
]
