"""Thread-safe, process-safe concurrency budget and runtime host pressure helper.

Provides:
- `HostPressure` frozen snapshot of runtime available RAM, CPU busy %, and core counts.
- `get_host_pressure(force_refresh=False)` with a 2.0s monotonic cache under `threading.Lock`.
- `inner_workers_scope(limit)` using a `ContextVar` (isolated across threads/tasks, never mutating `os.environ`).
- `get_active_inner_workers_override()` returning the active `ContextVar` override if set.
- `resolve_inner_workers(default=4, *, workload="cpu", max_cap=8)` computing bounded worker counts.
"""

from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
import os
import sys
import threading
import time
from typing import Iterator, Optional

_CACHE_TTL_SEC: float = 2.0
_PRESSURE_LOCK = threading.Lock()
_CACHED_PRESSURE: Optional["HostPressure"] = None
_CACHED_AT: float = 0.0
_CPU_PRIMED: bool = False

_INNER_WORKERS_VAR: ContextVar[Optional[int]] = ContextVar("rfchunt_inner_workers", default=None)


@dataclass(frozen=True)
class HostPressure:
    free_ram_gb: float
    cpu_busy_pct: float
    physical_cores: int
    logical_cores: int


def _read_free_ram_gb() -> float:
    """Reads runtime available/free RAM in GiB (never total installed RAM)."""
    try:
        import psutil  # type: ignore[import-untyped]

        avail = float(psutil.virtual_memory().available)
        if avail >= 0.0:
            return avail / (1024.0 ** 3)
    except Exception:
        pass

    if os.name == "nt":
        try:
            import ctypes
            from ctypes import wintypes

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
                return float(stat.ullAvailPhys) / (1024.0 ** 3)
        except Exception:
            pass
    else:
        try:
            with open("/proc/meminfo", "r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    if line.startswith("MemAvailable:"):
                        kb = float(line.split()[1])
                        return (kb * 1024.0) / (1024.0 ** 3)
        except Exception:
            pass

    return 0.0


def _read_cpu_and_cores() -> tuple[float, int, int]:
    global _CPU_PRIMED
    logical_cores = max(1, int(os.cpu_count() or 1))
    physical_cores = max(1, logical_cores // 2)
    cpu_busy_pct = 0.0

    try:
        import psutil  # type: ignore[import-untyped]

        phys = psutil.cpu_count(logical=False)
        if isinstance(phys, int) and phys >= 1:
            physical_cores = phys
        if not _CPU_PRIMED:
            raw_pct = float(psutil.cpu_percent(interval=0.05))
            _CPU_PRIMED = True
        else:
            raw_pct = float(psutil.cpu_percent(interval=None))
        cpu_busy_pct = max(0.0, min(100.0, raw_pct))
    except Exception:
        cpu_busy_pct = 0.0

    return cpu_busy_pct, physical_cores, logical_cores


def get_host_pressure(*, force_refresh: bool = False) -> HostPressure:
    """Returns cached (2.0s TTL) runtime host memory and CPU pressure."""
    global _CACHED_PRESSURE, _CACHED_AT
    now = time.monotonic()
    with _PRESSURE_LOCK:
        if not force_refresh and _CACHED_PRESSURE is not None and (now - _CACHED_AT) < _CACHE_TTL_SEC:
            return _CACHED_PRESSURE
        free_ram_gb = _read_free_ram_gb()
        cpu_busy_pct, physical_cores, logical_cores = _read_cpu_and_cores()
        snap = HostPressure(
            free_ram_gb=free_ram_gb,
            cpu_busy_pct=cpu_busy_pct,
            physical_cores=physical_cores,
            logical_cores=logical_cores,
        )
        _CACHED_PRESSURE = snap
        _CACHED_AT = time.monotonic()
        return snap


def get_active_inner_workers_override() -> Optional[int]:
    """Returns the current ContextVar inner-worker limit override, if any."""
    return _INNER_WORKERS_VAR.get()


@contextmanager
def inner_workers_scope(limit: Optional[int]) -> Iterator[None]:
    """Temporarily sets an isolated inner-worker cap in the current ContextVar without touching os.environ."""
    val: Optional[int] = max(1, int(limit)) if limit is not None else None
    token = _INNER_WORKERS_VAR.set(val)
    try:
        yield
    finally:
        _INNER_WORKERS_VAR.reset(token)


def resolve_inner_workers(
    default: int = 4,
    *,
    workload: str = "cpu",
    max_cap: int = 8,
) -> int:
    """Resolves bounded inner worker concurrency based on ContextVar/env overrides and runtime host pressure."""
    cap = max(1, int(max_cap))
    base = max(1, int(default))

    ctx_limit = _INNER_WORKERS_VAR.get()
    if ctx_limit is not None:
        upper = min(base, max(1, int(ctx_limit)), cap)
    else:
        env_raw = os.environ.get("RFCHUNT_SCANNER_INNER_WORKERS", "").strip()
        env_limit: Optional[int] = None
        if env_raw:
            try:
                parsed = int(env_raw)
                if parsed > 0:
                    env_limit = parsed
            except ValueError:
                env_limit = None
        upper = min(base, env_limit, cap) if env_limit is not None else min(base, cap)

    pressure = get_host_pressure()
    if pressure.free_ram_gb < 4.0:
        return 1

    wl = (workload or "cpu").strip().lower()
    if wl not in ("cpu", "io", "native"):
        wl = "cpu"

    gil_fn = getattr(sys, "_is_gil_enabled", None)
    gil_enabled = bool(gil_fn()) if callable(gil_fn) else True

    if pressure.free_ram_gb < 6.0 or pressure.cpu_busy_pct >= 85.0:
        hw_cap = 2 if wl == "io" else 1
    elif pressure.free_ram_gb < 16.0 or pressure.cpu_busy_pct >= 45.0:
        hw_cap = min(4, pressure.logical_cores) if wl == "io" else min(2, pressure.physical_cores)
    else:
        if wl == "io":
            hw_cap = min(8, pressure.logical_cores)
        elif wl == "native":
            hw_cap = min(4, pressure.physical_cores)
        else:
            hw_cap = min(2, pressure.physical_cores) if gil_enabled else max(1, pressure.physical_cores)

    return max(1, min(upper, hw_cap))


__all__ = [
    "HostPressure",
    "get_active_inner_workers_override",
    "get_host_pressure",
    "inner_workers_scope",
    "resolve_inner_workers",
]
