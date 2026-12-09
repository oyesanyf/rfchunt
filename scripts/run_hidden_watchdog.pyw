"""Windowless launcher for ``scripts/clear_conpty_deadlocks.ps1`` on Windows.

Windows Task Scheduler flashes a black console window whenever an Interactive
task invokes ``powershell.exe`` directly (even with ``-WindowStyle Hidden``).
Running this ``.pyw`` script via ``pythonw.exe`` (GUI subsystem) spawns
``powershell.exe`` with ``CREATE_NO_WINDOW`` and ``stdin=DEVNULL`` so zero
console windows ever appear.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path


def main(argv: list[str] | None = None) -> int:
    repo_root = Path(__file__).resolve().parent.parent
    pause_sentinel = repo_root / "out" / ".pause_deadlock_watchdog"
    if pause_sentinel.exists() and os.environ.get("RFCHUNT_IGNORE_WATCHDOG_PAUSE") != "1":
        return 0

    cleaner = repo_root / "scripts" / "clear_conpty_deadlocks.ps1"
    if not cleaner.exists():
        return 1

    extra_args = list(argv if argv is not None else sys.argv[1:])
    cmd = [
        "powershell.exe",
        "-NoProfile",
        "-NonInteractive",
        "-WindowStyle",
        "Hidden",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
        str(cleaner),
        *extra_args,
    ]
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000) if os.name == "nt" else 0
    proc = subprocess.run(
        cmd,
        shell=False,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=creationflags,
        check=False,
        timeout=120,
    )
    return int(proc.returncode)


if __name__ == "__main__":
    raise SystemExit(main())
