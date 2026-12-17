"""Windowless launcher for ``scripts/clear_conpty_deadlocks.py`` on Windows.

Running this ``.pyw`` script via ``pythonw.exe`` (GUI subsystem) invokes
``clear_conpty_deadlocks.py`` directly in Python with ``CREATE_NO_WINDOW``,
``STARTUPINFO(SW_HIDE)``, and ``stdin=DEVNULL`` (zero PowerShell spawns, zero
console window flashes).
"""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys


def _silent_run(cmd: list[str], *, timeout: int = 120) -> subprocess.CompletedProcess:
    repo_root = Path(__file__).resolve().parent.parent
    if str(repo_root) not in sys.path:
        sys.path.insert(0, str(repo_root))
    try:
        from engine.host_containment import silent_subprocess_run

        return silent_subprocess_run(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
            check=False,
        )
    except ImportError:
        kwargs: dict = {
            "shell": False,
            "stdin": subprocess.DEVNULL,
            "stdout": subprocess.DEVNULL,
            "stderr": subprocess.DEVNULL,
            "check": False,
            "timeout": timeout,
        }
        if os.name == "nt":
            kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
            si = subprocess.STARTUPINFO()
            si.dwFlags |= getattr(subprocess, "STARTF_USESHOWWINDOW", 0x00000001)
            si.wShowWindow = getattr(subprocess, "SW_HIDE", 0)
            kwargs["startupinfo"] = si
        return subprocess.run(cmd, **kwargs)


def main(argv: list[str] | None = None) -> int:
    repo_root = Path(__file__).resolve().parent.parent
    pause_sentinel = repo_root / "out" / ".pause_deadlock_watchdog"
    if pause_sentinel.exists() and os.environ.get("RFCHUNT_IGNORE_WATCHDOG_PAUSE") != "1":
        return 0

    cleaner = repo_root / "scripts" / "clear_conpty_deadlocks.py"
    if not cleaner.exists():
        return 1

    extra_args = list(argv if argv is not None else sys.argv[1:])
    cmd = [sys.executable, str(cleaner), *extra_args]
    proc = _silent_run(cmd, timeout=120)
    return int(proc.returncode)


if __name__ == "__main__":
    raise SystemExit(main())
