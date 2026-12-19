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
SILENT_SUBPROC_HELPERS = {
    "get_silent_subprocess_kwargs",
    "silent_subprocess_run",
    "silent_subprocess_popen",
    "_silent_subproc_run",
}


def _call_name(node: ast.Call) -> str:
    fn = node.func
    if isinstance(fn, ast.Name):
        return fn.id
    if isinstance(fn, ast.Attribute):
        return fn.attr
    return ""


def _collect_silent_kw_vars(func_node: ast.AST) -> set[str]:
    """Finds local dict/kwarg variables in `func_node` built via silent-subprocess helpers or setting both flags."""
    silent_vars: set[str] = set()
    assigned_keys: dict[str, set[str]] = {}
    for node in ast.walk(func_node):
        if isinstance(node, ast.Assign):
            if (
                isinstance(node.value, ast.Call)
                and _call_name(node.value) in SILENT_SUBPROC_HELPERS
            ):
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name):
                        silent_vars.add(tgt.id)
            elif isinstance(node.value, ast.Dict):
                keys = {
                    k.value for k in node.value.keys
                    if isinstance(k, ast.Constant) and isinstance(k.value, str)
                }
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name):
                        assigned_keys.setdefault(tgt.id, set()).update(keys)
        elif isinstance(node, ast.AnnAssign) and node.value is not None and isinstance(node.target, ast.Name):
            if isinstance(node.value, ast.Call) and _call_name(node.value) in SILENT_SUBPROC_HELPERS:
                silent_vars.add(node.target.id)
            elif isinstance(node.value, ast.Dict):
                keys = {
                    k.value for k in node.value.keys
                    if isinstance(k, ast.Constant) and isinstance(k.value, str)
                }
                assigned_keys.setdefault(node.target.id, set()).update(keys)
        elif isinstance(node, ast.Subscript):
            if (
                isinstance(node.value, ast.Name)
                and isinstance(node.slice, ast.Constant)
                and isinstance(node.slice.value, str)
            ):
                assigned_keys.setdefault(node.value.id, set()).add(node.slice.value)
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if (
                isinstance(node.func.value, ast.Name)
                and node.func.attr == "setdefault"
                and node.args
                and isinstance(node.args[0], ast.Constant)
                and isinstance(node.args[0].value, str)
            ):
                assigned_keys.setdefault(node.func.value.id, set()).add(node.args[0].value)

    for var_name, keys in assigned_keys.items():
        if {"creationflags", "startupinfo"}.issubset(keys):
            silent_vars.add(var_name)
    return silent_vars


def _is_gui_allowlisted_call(rel_path: str, func_name: str, call: ast.Call) -> tuple[bool, str | None]:
    """
    Explicit GUI launch allowlist:
      1. `scripts/autonomous_hunt.py:open_urls_in_chrome` -> `chrome.exe` (`creationflags` only, no `SW_HIDE`)
      2. `engine/docker_wsl_doctor.py` -> `explorer.exe` (`creationflags` + `startupinfo` with `SW_SHOWNORMAL`, not `SW_HIDE`)
    """
    call_dump = ast.dump(call)
    kw_names = {kw.arg for kw in call.keywords if kw.arg}
    if rel_path == "scripts/autonomous_hunt.py" and func_name == "open_urls_in_chrome" and "chrome_exe" in call_dump:
        if "creationflags" not in kw_names:
            return True, f"{rel_path}:{call.lineno} allowlisted chrome.exe launch missing creationflags"
        if "SW_HIDE" in call_dump:
            return True, f"{rel_path}:{call.lineno} allowlisted chrome.exe launch must not set SW_HIDE"
        return True, None
    if rel_path == "engine/docker_wsl_doctor.py" and "explorer.exe" in call_dump:
        if "creationflags" not in kw_names or "startupinfo" not in kw_names:
            return True, f"{rel_path}:{call.lineno} allowlisted explorer.exe launch missing creationflags/startupinfo"
        if "SW_HIDE" in call_dump:
            return True, f"{rel_path}:{call.lineno} allowlisted explorer.exe launch must not set SW_HIDE"
        return True, None
    return False, None


def _check_headless_subproc_call(
    rel_path: str,
    call: ast.Call,
    silent_vars: set[str],
    func_name: str,
) -> str | None:
    kw_names = {kw.arg for kw in call.keywords if kw.arg}
    star_names = [
        kw.value.id for kw in call.keywords
        if kw.arg is None and isinstance(kw.value, ast.Name)
    ]

    # Inside `engine/host_containment.py` itself, wrapper functions forward `merged` / `safe_kwargs`
    # built from `get_silent_subprocess_kwargs(...)`, which guarantees both flags.
    if any(sv in silent_vars for sv in star_names):
        return None
    if "creationflags" in kw_names and "startupinfo" in kw_names:
        return None
    missing: list[str] = []
    if "creationflags" not in kw_names:
        missing.append("creationflags")
    if "startupinfo" not in kw_names:
        missing.append("startupinfo")
    fn_attr = call.func.attr if isinstance(call.func, ast.Attribute) else "call"
    return f"{rel_path}:{call.lineno} ({func_name or '<module>'}) subprocess.{fn_attr}() missing {' & '.join(missing)}"


def _walk_calls_with_enclosing_func(tree: ast.AST) -> list[tuple[ast.AST, str, ast.Call]]:
    out: list[tuple[ast.AST, str, ast.Call]] = []

    def _visit(node: ast.AST, cur_scope: ast.AST, cur_name: str) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            cur_scope = node
            cur_name = node.name
        elif isinstance(node, ast.Call):
            out.append((cur_scope, cur_name, node))
        for child in ast.iter_child_nodes(node):
            _visit(child, cur_scope, cur_name)

    _visit(tree, tree, "<module>")
    return out


def test_all_production_subprocess_calls_suppress_windows_console() -> None:
    files = (
        list(RFCHUNT_ROOT.glob("*.py"))
        + list((RFCHUNT_ROOT / "engine").glob("*.py"))
        + list((RFCHUNT_ROOT / "scripts").glob("*.py"))
        + list((RFCHUNT_ROOT / "scripts").glob("*.pyw"))
    )
    violations: list[str] = []
    for py_file in sorted(set(files)):
        rel = py_file.relative_to(RFCHUNT_ROOT).as_posix()
        src = py_file.read_text(encoding="utf-8", errors="ignore")
        tree = ast.parse(src, filename=str(py_file))
        scope_silent_cache: dict[int, set[str]] = {}
        for scope_node, func_name, node in _walk_calls_with_enclosing_func(tree):
            fn = node.func
            if (
                isinstance(fn, ast.Attribute)
                and fn.attr in SUBPROC_FUNCS
                and isinstance(fn.value, ast.Name)
                and fn.value.id == "subprocess"
            ):
                is_gui, gui_err = _is_gui_allowlisted_call(rel, func_name, node)
                if is_gui:
                    if gui_err:
                        violations.append(gui_err)
                    continue
                sid = id(scope_node)
                if sid not in scope_silent_cache:
                    scope_silent_cache[sid] = _collect_silent_kw_vars(scope_node)
                err = _check_headless_subproc_call(rel, node, scope_silent_cache[sid], func_name)
                if err:
                    violations.append(err)
    assert violations == [], "Headless subprocess calls missing CREATE_NO_WINDOW + SW_HIDE startupinfo:\n" + "\n".join(violations)


def test_silent_subprocess_helpers_cannot_strip_creationflags_or_startupinfo() -> None:
    import os
    from engine.host_containment import (
        CREATE_NO_WINDOW,
        STARTF_USESHOWWINDOW,
        SW_HIDE,
        get_silent_subprocess_kwargs,
    )

    kw = get_silent_subprocess_kwargs(creationflags=0, startupinfo=None, shell=True)
    assert kw["shell"] is False
    assert kw["stdin"] == subprocess.DEVNULL
    if os.name == "nt":
        assert (kw["creationflags"] & CREATE_NO_WINDOW) == CREATE_NO_WINDOW
        si = kw["startupinfo"]
        assert si is not None
        assert (si.dwFlags & STARTF_USESHOWWINDOW) == STARTF_USESHOWWINDOW
        assert si.wShowWindow == SW_HIDE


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

