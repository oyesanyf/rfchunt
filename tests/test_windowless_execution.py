"""Regression tests ensuring RFCHunt scheduled & background executions never pop up Windows console windows."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

from engine.host_containment import (
    CREATE_NEW_CONSOLE,
    CREATE_NO_WINDOW,
    DETACHED_PROCESS,
    get_silent_subprocess_kwargs,
    resolve_windowless_python,
)
from scripts import autonomous_hunt


def test_silent_subprocess_kwargs_strips_console_and_detached_flags() -> None:
    kw = get_silent_subprocess_kwargs(creationflags=CREATE_NEW_CONSOLE | DETACHED_PROCESS)
    assert kw["shell"] is False
    assert kw["stdin"] is not None
    if sys.platform == "win32" or os.name == "nt":
        cf = int(kw["creationflags"])
        assert (cf & CREATE_NO_WINDOW) == CREATE_NO_WINDOW
        assert (cf & CREATE_NEW_CONSOLE) == 0
        assert (cf & DETACHED_PROCESS) == 0
        si = kw.get("startupinfo")
        assert si is not None
        assert si.wShowWindow == 0


def test_resolve_windowless_python_prefers_sibling_pythonw(tmp_path: Path) -> None:
    fake_py = tmp_path / "python.exe"
    fake_pyw = tmp_path / "pythonw.exe"
    fake_py.write_bytes(b"")
    fake_pyw.write_bytes(b"")
    resolved = resolve_windowless_python(str(fake_py))
    if sys.platform == "win32" or os.name == "nt":
        assert Path(resolved).name.lower() == "pythonw.exe"
    else:
        assert resolved == str(fake_py)


def test_ensure_windowless_stdio_binds_none_streams_to_log(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sys, "stdout", None)
    monkeypatch.setattr(sys, "stderr", None)
    log_path = autonomous_hunt._ensure_windowless_stdio(tmp_path)
    try:
        assert log_path == tmp_path / "autonomous_hunt_scheduled.log"
        assert sys.stdout is not None
        assert sys.stderr is not None
        print("windowless stdout ok", flush=True)
        print("windowless stderr ok", file=sys.stderr, flush=True)
    finally:
        if sys.stdout is not None:
            sys.stdout.close()
    text = (tmp_path / "autonomous_hunt_scheduled.log").read_text(encoding="utf-8")
    assert "windowless stdout ok" in text
    assert "windowless stderr ok" in text


def test_install_hunt_schedule_uses_pythonw_and_hidden_settings() -> None:
    ps1 = Path(__file__).resolve().parent.parent / "scripts" / "install_hunt_schedule.ps1"
    content = ps1.read_text(encoding="utf-8")
    assert '[string]$PythonExe = "pythonw.exe"' in content
    assert "-Hidden" in content
    assert "pythonw.exe is required" in content


def test_hide_standalone_console_is_noop_under_pytest(tmp_path: Path) -> None:
    assert autonomous_hunt._hide_standalone_console_if_owned(tmp_path) is False

