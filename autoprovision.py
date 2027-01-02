from __future__ import annotations

import argparse
import ctypes
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shutil
import sys
import threading
import time
from typing import Any, Callable, Dict, Optional, Sequence, Tuple

REPO_ROOT = Path(__file__).resolve().parent
for candidate in (REPO_ROOT, REPO_ROOT / "engine"):
    if (candidate / "tool_provisioner.py").is_file() and str(candidate) not in sys.path:
        sys.path.insert(0, str(candidate))

from tool_provisioner import (  # noqa: E402
    ALL_TOOL_IDS,
    TOOL_CATALOG,
    ToolProvisioner,
    register_process_bin_dir,
)

DEFAULT_AUTOPROVISION_LOCK_PATH: Path = REPO_ROOT / "tools" / ".autoprovision.lock"
LOCK_HEARTBEAT_INTERVAL_SEC: float = 10.0
LOCK_STALE_SECONDS: float = 45.0
PARENT_WATCHDOG_INTERVAL_SEC: float = 2.0


def is_pid_alive(pid: int) -> bool:
    """Checks whether a process ID is alive without modifying any OS state."""
    try:
        pid_i = int(pid)
    except (TypeError, ValueError):
        return False
    if pid_i <= 0:
        return False

    if os.name == "nt":
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        STILL_ACTIVE = 259
        ERROR_ACCESS_DENIED = 5
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid_i)
        if not handle:
            err = ctypes.get_last_error() or kernel32.GetLastError()
            return err == ERROR_ACCESS_DENIED
        try:
            exit_code = ctypes.c_ulong(0)
            if kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                return exit_code.value == STILL_ACTIVE
            return False
        finally:
            kernel32.CloseHandle(handle)

    try:
        os.kill(pid_i, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def _parse_lock_timestamp(val: Any) -> Optional[float]:
    if val is None:
        return None
    if isinstance(val, (int, float)):
        return float(val)
    raw = str(val).strip()
    if not raw:
        return None
    try:
        return float(raw)
    except ValueError:
        pass
    try:
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"
        dt = datetime.fromisoformat(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except ValueError:
        return None


def _read_lock_payload(lock_path: Path) -> Optional[Dict[str, Any]]:
    try:
        text = lock_path.read_text(encoding="utf-8", errors="replace").strip()
        if not text:
            return None
        data = json.loads(text)
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def acquire_autoprovision_lock(
    lock_path: Path = DEFAULT_AUTOPROVISION_LOCK_PATH,
    *,
    owner: str = "autoprovision",
    stale_sec: float = LOCK_STALE_SECONDS,
    now_ts: Optional[float] = None,
) -> Tuple[bool, Dict[str, Any]]:
    """
    Atomically acquires `tools/.autoprovision.lock` via `O_CREAT | O_EXCL` with
    PID-liveness + 45s heartbeat staleness recovery.
    Returns `(True, our_payload)` if acquired, or `(False, holder_payload)` if held.
    """
    lock_path = Path(lock_path)
    lock_path.parent.mkdir(parents=True, exist_ok=True)

    for _attempt in range(3):
        eff_now = float(now_ts if now_ts is not None else time.time())
        iso_now = datetime.fromtimestamp(eff_now, tz=timezone.utc).isoformat()
        payload: Dict[str, Any] = {
            "pid": os.getpid(),
            "started_at": iso_now,
            "heartbeat_at": iso_now,
            "owner": owner,
        }
        try:
            fd = os.open(str(lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            try:
                os.write(fd, json.dumps(payload, indent=2).encode("utf-8"))
            finally:
                os.close(fd)
            return True, payload
        except FileExistsError:
            existing = _read_lock_payload(lock_path)
            is_stale = False
            if existing is None:
                try:
                    mtime = lock_path.stat().st_mtime
                    is_stale = (eff_now - mtime) > 2.0
                except FileNotFoundError:
                    continue
                except OSError:
                    is_stale = True
            else:
                holder_pid = existing.get("pid")
                hb_ts = _parse_lock_timestamp(existing.get("heartbeat_at"))
                if hb_ts is None:
                    hb_ts = _parse_lock_timestamp(existing.get("started_at"))
                alive = is_pid_alive(holder_pid) if holder_pid is not None else False
                fresh = hb_ts is not None and (eff_now - hb_ts) <= stale_sec
                if alive and fresh:
                    return False, existing
                is_stale = True

            if is_stale:
                try:
                    lock_path.unlink(missing_ok=True)
                except OSError:
                    pass
                continue
            return False, existing or {}

    existing = _read_lock_payload(lock_path) or {}
    return False, existing


def refresh_autoprovision_lock(
    lock_path: Path = DEFAULT_AUTOPROVISION_LOCK_PATH,
    *,
    owner: str = "autoprovision",
    now_ts: Optional[float] = None,
) -> bool:
    """Atomically refreshes `heartbeat_at` if the current process owns the lock."""
    lock_path = Path(lock_path)
    existing = _read_lock_payload(lock_path)
    if not existing or existing.get("pid") != os.getpid():
        return False
    eff_now = float(now_ts if now_ts is not None else time.time())
    updated = dict(existing)
    updated["heartbeat_at"] = datetime.fromtimestamp(eff_now, tz=timezone.utc).isoformat()
    updated["owner"] = existing.get("owner") or owner
    tmp_path = lock_path.with_name(f".{lock_path.name}.{os.getpid()}.tmp")
    try:
        tmp_path.write_text(json.dumps(updated, indent=2), encoding="utf-8")
        os.replace(str(tmp_path), str(lock_path))
        return True
    except OSError:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        return False


def release_autoprovision_lock(lock_path: Path = DEFAULT_AUTOPROVISION_LOCK_PATH) -> None:
    """Releases the lockfile only if held by the current process."""
    lock_path = Path(lock_path)
    existing = _read_lock_payload(lock_path)
    if existing is None or existing.get("pid") == os.getpid():
        try:
            lock_path.unlink(missing_ok=True)
        except OSError:
            pass


def _start_heartbeat_thread(
    lock_path: Path,
    stop_event: threading.Event,
    *,
    interval_sec: float = LOCK_HEARTBEAT_INTERVAL_SEC,
) -> threading.Thread:
    def _loop() -> None:
        while not stop_event.wait(interval_sec):
            refresh_autoprovision_lock(lock_path)

    t = threading.Thread(target=_loop, name="autoprovision-lock-heartbeat", daemon=True)
    t.start()
    return t


def start_parent_watchdog(
    parent_pid: int,
    stop_event: threading.Event,
    *,
    lock_path: Optional[Path] = None,
    poll_interval_sec: float = PARENT_WATCHDOG_INTERVAL_SEC,
    on_parent_dead: Optional[Callable[[], None]] = None,
) -> threading.Thread:
    """Daemon thread checking parent PID liveness every 2s and exiting cleanly if parent dies."""
    def _watch() -> None:
        while not stop_event.wait(poll_interval_sec):
            if not is_pid_alive(parent_pid):
                if lock_path is not None:
                    release_autoprovision_lock(lock_path)
                if on_parent_dead is not None:
                    on_parent_dead()
                    return
                os._exit(0)

    t = threading.Thread(target=_watch, name="autoprovision-parent-watchdog", daemon=True)
    t.start()
    return t


class FullCatalogProvisioner(ToolProvisioner):
    """Backward-compatible alias; resilient Cisco/ART/mobile venv provisioning lives on ToolProvisioner."""

    pass


def ensure_host_toolchains(
    *,
    tools_dir: Optional[Path] = None,
    on_trace: Optional[Callable[[str], None]] = None,
) -> Dict[str, Optional[str]]:
    """
    Read-only toolchain discovery + portable user-space `tools/toolchains/` registration
    with process-scoped `PATH` only (zero host-mutating installers, zero Registry writes).
    """
    base_tools = Path(tools_dir) if tools_dir else (REPO_ROOT / "tools")
    portable_root = base_tools / "toolchains"
    if portable_root.is_dir():
        for cand_dir in [portable_root, *sorted(portable_root.iterdir())]:
            if not cand_dir.is_dir():
                continue
            bin_sub = cand_dir / "bin"
            if bin_sub.is_dir():
                register_process_bin_dir(bin_sub)
            else:
                register_process_bin_dir(cand_dir)

    discovered: Dict[str, Optional[str]] = {}
    for binary in ("node", "go", "cargo", "git"):
        resolved = shutil.which(binary)
        if not resolved and portable_root.is_dir():
            exe_name = f"{binary}.exe" if os.name == "nt" else binary
            for match in portable_root.rglob(exe_name):
                if match.is_file():
                    register_process_bin_dir(match.parent)
                    resolved = str(match)
                    break
        discovered[binary] = resolved
        if not resolved and on_trace is not None:
            on_trace(
                f"[toolchain] '{binary}' not found on process PATH or {portable_root}; "
                "continuing without OS-wide installer mutation."
            )
    return discovered


def _build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="RFCHunt full-catalog user-space provisioner")
    p.add_argument("--force", action="store_true", default=False, help="Force re-provisioning")
    p.add_argument("--no-models", action="store_true", default=False, help="Skip Ollama model pulls")
    p.add_argument("--no-docker", action="store_true", default=False, help="Skip Docker checks")
    p.add_argument(
        "--json-stream",
        action="store_true",
        default=False,
        help="Emit structured JSON lines to stdout instead of plain progress banners",
    )
    p.add_argument(
        "--parent-pid",
        type=int,
        default=None,
        help="Parent PID to watch every 2s; exits cleanly if parent dies",
    )
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = _build_arg_parser().parse_args(list(argv) if argv is not None else None)
    force = bool(args.force)
    skip_models = bool(args.no_models)
    skip_docker = bool(args.no_docker)
    json_stream = bool(args.json_stream)
    parent_pid = args.parent_pid

    def _emit(event: str, message: str, **extra: Any) -> None:
        if json_stream:
            payload = {
                "event": event,
                "message": message,
                "ts": datetime.now(timezone.utc).isoformat(),
                **extra,
            }
            print(json.dumps(payload, ensure_ascii=False), flush=True)
        else:
            print(f"[PROVISION] {message}", flush=True)

    acquired, lock_info = acquire_autoprovision_lock(DEFAULT_AUTOPROVISION_LOCK_PATH)
    if not acquired:
        print(
            json.dumps({"status": "already_running", "lock": lock_info}, ensure_ascii=False),
            flush=True,
        )
        return 0

    stop_event = threading.Event()
    _start_heartbeat_thread(DEFAULT_AUTOPROVISION_LOCK_PATH, stop_event)
    if parent_pid is not None and int(parent_pid) > 0:
        start_parent_watchdog(
            int(parent_pid),
            stop_event,
            lock_path=DEFAULT_AUTOPROVISION_LOCK_PATH,
        )

    try:
        toolchains = ensure_host_toolchains(
            tools_dir=REPO_ROOT / "tools",
            on_trace=lambda msg: _emit("toolchain", msg),
        )

        prov = FullCatalogProvisioner(
            repo_root=REPO_ROOT,
            on_trace=lambda msg: _emit("progress", str(msg)),
            allow_in_tests=True,
        )

        _emit(
            "start",
            f"Provisioning all {len(ALL_TOOL_IDS)} RFCHunt tools into {prov.tools_dir}",
            total_tools=len(ALL_TOOL_IDS),
            toolchains=toolchains,
        )
        summary: Dict[str, Any] = prov.ensure_all(
            tool_ids=ALL_TOOL_IDS,
            include_docker=not skip_docker,
            include_models=not skip_models,
            include_formal_stack=True,
            auto_fix_docker=False,
            force=force,
        )

        raw_tools_map: Dict[str, Dict[str, Any]] = dict(summary.get("tools") or {})
        for spec in TOOL_CATALOG:
            if spec.tool_id not in raw_tools_map:
                raw_tools_map[spec.tool_id] = prov.check_tool_status(
                    spec.tool_id,
                    allow_probes=not prov.is_offline_or_blocked(),
                ).to_dict()
        tools_map: Dict[str, Dict[str, Any]] = {
            spec.tool_id: raw_tools_map[spec.tool_id]
            for spec in TOOL_CATALOG
            if spec.tool_id in raw_tools_map
        }
        summary["tools"] = tools_map
        summary["total"] = len(tools_map)
        summary["installed_count"] = sum(1 for v in tools_map.values() if v.get("installed"))

        if not json_stream:
            print("\n=== Final Provisioning Report ===", flush=True)
        for spec in TOOL_CATALOG:
            info = tools_map.get(spec.tool_id, {})
            ok = bool(info.get("installed"))
            tag = "READY" if ok else "UNAVAILABLE"
            method = info.get("method", "unknown")
            detail = info.get("error") or info.get("detail") or info.get("path_or_source") or ""
            if json_stream:
                _emit(
                    "tool_status",
                    f"[{tag}] {spec.tool_id}",
                    tool_id=spec.tool_id,
                    ready=ok,
                    method=method,
                    detail=detail,
                )
            else:
                print(f"[{tag:11s}] {spec.tool_id:24s} ({method}) -> {detail}", flush=True)

        report_path = REPO_ROOT / "tools" / "provision_report.json"
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
        _emit(
            "complete",
            f"Completed in {summary.get('elapsed_sec')}s: "
            f"{summary.get('installed_count')}/{summary.get('total')} ready "
            f"({summary.get('newly_installed_count')} newly installed). Report saved to {report_path}.",
            installed_count=summary.get("installed_count"),
            total=summary.get("total"),
            newly_installed_count=summary.get("newly_installed_count"),
            report_path=str(report_path),
        )
        return 0
    finally:
        stop_event.set()
        release_autoprovision_lock(DEFAULT_AUTOPROVISION_LOCK_PATH)


if __name__ == "__main__":
    raise SystemExit(main())