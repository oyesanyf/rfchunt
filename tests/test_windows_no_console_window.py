"""
Regression tests enforcing Windows IDE & console-window hygiene across RFCHunt:
1. Every production subprocess call in root, engine/, and scripts/ passes
   `creationflags` (or a CREATE_NO_WINDOW kwargs dict) so background tools never
   flash DOS console windows on Windows.
2. `scripts/autonomous_hunt.py` honors `<out>/.pause_scheduled_hunt` fail-closed
   (exits 0 immediately with zero subprocesses when paused).
3. `engine/hunt_dedup_db.compute_target_revision` resolves `.git/HEAD` in pure
   Python without spawning `git.exe`.
4. `.antigravityignore` excludes `out/`, `reports/`, `logs/`, `runs/`, and
   SQLite/SARIF artifacts so the IDE language server never indexes churn directories.
"""

from __future__ import annotations

import ast
import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

RFCHUNT_ROOT = Path(__file__).resolve().parent.parent
SUBPROC_FUNCS = {"run", "Popen", "call", "check_call", "check_output"}


def _has_creationflags_or_unpacked_kwargs(call: ast.Call) -> bool:
    for kw in call.keywords:
        if kw.arg == "creationflags":
            return True
        if kw.arg is None:
            return True
    return False


def test_all_production_subprocess_calls_suppress_windows_console() -> None:
    files = (
        list(RFCHUNT_ROOT.glob("*.py"))
        + list((RFCHUNT_ROOT / "engine").glob("*.py"))
        + list((RFCHUNT_ROOT / "scripts").glob("*.py"))
        + list((RFCHUNT_ROOT / "scripts").glob("*.pyw"))
    )
    violations: list[str] = []
    for py_file in sorted(set(files)):
        src = py_file.read_text(encoding="utf-8", errors="ignore")
        tree = ast.parse(src, filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                fn = node.func
                if (
                    isinstance(fn, ast.Attribute)
                    and fn.attr in SUBPROC_FUNCS
                    and isinstance(fn.value, ast.Name)
                    and fn.value.id == "subprocess"
                ):
                    if not _has_creationflags_or_unpacked_kwargs(node):
                        rel = py_file.relative_to(RFCHUNT_ROOT).as_posix()
                        violations.append(f"{rel}:{node.lineno} subprocess.{fn.attr}() missing creationflags")
    assert violations == [], "Unflagged subprocess calls can pop up DOS windows on Windows:\n" + "\n".join(violations)


def test_autonomous_hunt_honors_pause_sentinel_with_zero_subprocesses(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from scripts import autonomous_hunt

    monkeypatch.delenv("RFCHUNT_IGNORE_PAUSE", raising=False)
    out_dir = tmp_path / "out_paused"
    out_dir.mkdir(parents=True, exist_ok=True)
    sentinel = out_dir / ".pause_scheduled_hunt"
    sentinel.write_text("paused\n", encoding="utf-8")

    def _forbid(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("No subprocess should be spawned while .pause_scheduled_hunt exists")

    monkeypatch.setattr(subprocess, "run", _forbid)
    monkeypatch.setattr(subprocess, "Popen", _forbid)

    rc = autonomous_hunt.main(["--out", str(out_dir), "--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "paused_by_sentinel"


def test_hunt_dedup_compute_target_revision_uses_pure_python_git_head(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from engine.hunt_dedup_db import compute_target_revision

    def _forbid(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("git subprocess should not be spawned when .git/HEAD resolves in pure Python")

    monkeypatch.setattr(subprocess, "run", _forbid)
    repo = tmp_path / "sample_repo"
    (repo / ".git" / "refs" / "heads").mkdir(parents=True)
    sha = "d" * 40
    (repo / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (repo / ".git" / "refs" / "heads" / "main").write_text(sha + "\n", encoding="utf-8")

    got_sha, digest = compute_target_revision(repo)
    assert got_sha == sha
    assert digest == ""


def test_antigravityignore_excludes_generated_hunt_and_db_artifacts() -> None:
    ignore_path = RFCHUNT_ROOT / ".antigravityignore"
    assert ignore_path.is_file()
    lines = {ln.strip() for ln in ignore_path.read_text(encoding="utf-8").splitlines() if ln.strip() and not ln.strip().startswith("#")}
    for required in ("out/", "reports/", "logs/", "runs/", "tools/", "bin/", "*.db", "*.db-wal", "*.db-shm", "*.sqlite3"):
        assert required in lines, f"Missing {required!r} in .antigravityignore"


def test_conpty_deadlock_watchdog_protects_ide_sidecars_and_honors_pause() -> None:
    watchdog = (RFCHUNT_ROOT / "scripts" / "clear_conpty_deadlocks.ps1").read_text(encoding="utf-8")
    assert ".pause_deadlock_watchdog" in watchdog
    for protected_token in ("agy-node\\.cmd", "sidecar_sdk", "compose-preview", "device-hub", "mcp_server"):
        assert protected_token in watchdog, f"Missing IDE sidecar guard {protected_token!r} in clear_conpty_deadlocks.ps1"

    installer = (RFCHUNT_ROOT / "scripts" / "install_global_deadlock_watchdog.ps1").read_text(encoding="utf-8")
    assert "pythonw.exe" in installer
    assert "run_hidden_watchdog.pyw" in installer

    hunt_installer = (RFCHUNT_ROOT / "scripts" / "install_hunt_schedule.ps1").read_text(encoding="utf-8")
    assert "pythonw.exe" in hunt_installer
    assert "-Hidden" in hunt_installer

