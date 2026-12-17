"""Tests for Phase 1 (zero console popups & PowerShell-free runtime) and Phase 2 safety modules."""

from __future__ import annotations

import ast
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import threading
from unittest.mock import MagicMock, patch

import pytest

from engine.concurrency_budget import (
    HostPressure,
    get_active_inner_workers_override,
    get_host_pressure,
    inner_workers_scope,
    resolve_inner_workers,
)
from engine.host_containment import (
    CREATE_NEW_CONSOLE,
    CREATE_NO_WINDOW,
    STARTF_USESHOWWINDOW,
    SW_HIDE,
    get_silent_subprocess_kwargs,
)
from engine.raptor_integrator import RaptorIntegrator
from engine.sqlite_utils import (
    atomic_write_json,
    atomic_write_text,
    open_sqlite_wal,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------------------
# 1. get_silent_subprocess_kwargs hardening
# ---------------------------------------------------------------------------

def test_silent_subprocess_kwargs_enforces_hidden_window_and_defaults():
    kw = get_silent_subprocess_kwargs()
    assert kw["shell"] is False
    assert kw["stdin"] == subprocess.DEVNULL

    if sys.platform == "win32" or os.name == "nt":
        assert kw["creationflags"] & CREATE_NO_WINDOW
        assert not (kw["creationflags"] & CREATE_NEW_CONSOLE)
        si = kw["startupinfo"]
        assert si.dwFlags & STARTF_USESHOWWINDOW
        assert si.wShowWindow == SW_HIDE

        # Cannot strip CREATE_NO_WINDOW via creationflags=0 or CREATE_NEW_CONSOLE
        kw_zero = get_silent_subprocess_kwargs(creationflags=0)
        assert kw_zero["creationflags"] & CREATE_NO_WINDOW

        kw_console = get_silent_subprocess_kwargs(creationflags=CREATE_NEW_CONSOLE)
        assert kw_console["creationflags"] & CREATE_NO_WINDOW
        assert not (kw_console["creationflags"] & CREATE_NEW_CONSOLE)

        # Merges into caller-supplied STARTUPINFO
        custom_si = subprocess.STARTUPINFO()
        custom_si.dwXSize = 640
        kw_si = get_silent_subprocess_kwargs(startupinfo=custom_si)
        assert kw_si["startupinfo"] is custom_si
        assert kw_si["startupinfo"].dwXSize == 640
        assert kw_si["startupinfo"].dwFlags & STARTF_USESHOWWINDOW
        assert kw_si["startupinfo"].wShowWindow == SW_HIDE

    # Explicit stdin overrides are preserved
    assert get_silent_subprocess_kwargs(stdin=subprocess.PIPE)["stdin"] == subprocess.PIPE
    assert get_silent_subprocess_kwargs(stdin=None)["stdin"] is None


# ---------------------------------------------------------------------------
# 2. AST & Runtime No-PowerShell / No-Bare-Subprocess Verification
# ---------------------------------------------------------------------------

def _collect_docstring_nodes(tree: ast.AST) -> set[int]:
    doc_ids: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.body and isinstance(node.body[0], ast.Expr) and isinstance(node.body[0].value, ast.Constant):
                doc_ids.add(id(node.body[0].value))
    return doc_ids


def test_no_runtime_powershell_in_refactored_modules():
    no_ps_paths = [
        REPO_ROOT / "engine" / "docker_wsl_doctor.py",
        REPO_ROOT / "scripts" / "clear_conpty_deadlocks.py",
        REPO_ROOT / "scripts" / "run_scheduled_bounty_hunt.py",
        REPO_ROOT / "scripts" / "run_hidden_watchdog.pyw",
    ]
    for p in no_ps_paths:
        src = p.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=str(p))
        doc_ids = _collect_docstring_nodes(tree)
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in doc_ids:
                low = node.value.lower()
                # clear_conpty_deadlocks.py intentionally inspects/cleans orphaned powershell.exe processes
                if p.name == "clear_conpty_deadlocks.py":
                    assert "invoke-raptorscan.ps1" not in low
                    continue
                assert "invoke-raptorscan.ps1" not in low, f"Unexpected Invoke-RaptorScan.ps1 in {p}"
                assert "clear_conpty_deadlocks.ps1" not in low, f"Unexpected clear_conpty_deadlocks.ps1 in {p}"
                assert "powershell" not in low, f"Unexpected PowerShell literal in {p}:{node.lineno}: {node.value!r}"

    # Verify raptor_integrator.py never invokes powershell/pwsh/setup_raptor.ps1 in any code path
    raptor_src = (REPO_ROOT / "engine" / "raptor_integrator.py").read_text(encoding="utf-8")
    raptor_tree = ast.parse(raptor_src)
    for node in ast.walk(raptor_tree):
        if isinstance(node, ast.Call):
            fn = node.func
            fn_name = fn.attr if isinstance(fn, ast.Attribute) else (fn.id if isinstance(fn, ast.Name) else "")
            if fn_name in ("silent_subprocess_run", "run", "Popen"):
                dumped = ast.dump(node).lower()
                assert "powershell" not in dumped
                assert "pwsh" not in dumped
                assert "setup_raptor.ps1" not in dumped
                assert "invoke-raptorscan.ps1" not in dumped

    # Verify install_global_deadlock_watchdog.ps1 removed flashing powershell.exe ScheduledTask fallback
    install_ps = (REPO_ROOT / "scripts" / "install_global_deadlock_watchdog.ps1").read_text(encoding="utf-8")
    assert '-Execute "powershell.exe"' not in install_ps
    assert "& powershell.exe" not in install_ps


def test_raptor_integrator_invokes_docker_directly_without_powershell(tmp_path: Path):
    raptor_root = tmp_path / "raptor_root"
    raptor_root.mkdir(parents=True, exist_ok=True)
    target = tmp_path / "sample_repo"
    target.mkdir(parents=True, exist_ok=True)

    integrator = RaptorIntegrator(raptor_root=raptor_root)
    seen_cmds = []

    def fake_run(cmd, **kwargs):
        seen_cmds.append(list(cmd))
        return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="ok", stderr="")

    with patch.object(integrator, "check_status", return_value={"docker_ready": True}), \
         patch("subprocess.run", side_effect=fake_run):
        res_desc = integrator.describe_target(target)
        res_scan = integrator.run_scan(target, mode="scan")
        with patch("engine.safe_network_validator.validate_and_authorize_target", return_value=(True, "ok")):
            res_web = integrator.run_host_scan("example.com", authorized=True)

    assert res_desc["returncode"] == 0
    assert res_scan["returncode"] == 0
    assert res_web["returncode"] == 0
    assert len(seen_cmds) == 3
    for cmd in seen_cmds:
        assert cmd[0] == "docker"
        assert "run" in cmd
        assert "danielcuthbert/raptor:latest" in cmd
        assert all("powershell" not in str(arg).lower() for arg in cmd)


def test_no_bare_subprocess_calls_in_touched_files():
    touched = [
        REPO_ROOT / "engine" / "host_containment.py",
        REPO_ROOT / "engine" / "tool_provisioner.py",
        REPO_ROOT / "engine" / "dynamic_tool_router.py",
        REPO_ROOT / "engine" / "raptor_integrator.py",
        REPO_ROOT / "engine" / "docker_wsl_doctor.py",
        REPO_ROOT / "engine" / "memory_reclaimer.py",
        REPO_ROOT / "engine" / "asset_scope_gate.py",
        REPO_ROOT / "engine" / "bench_plugin.py",
        REPO_ROOT / "engine" / "bounty_audit_pipeline.py",
        REPO_ROOT / "engine" / "cisco_defense_bridge.py",
        REPO_ROOT / "engine" / "code_verification_repair.py",
        REPO_ROOT / "engine" / "dedup_gate.py",
        REPO_ROOT / "engine" / "deep_repo_audit.py",
        REPO_ROOT / "engine" / "ensemble_orchestrator.py",
        REPO_ROOT / "engine" / "formal_papers_bridge.py",
        REPO_ROOT / "engine" / "freshness_watcher.py",
        REPO_ROOT / "engine" / "hackerone_porter.py",
        REPO_ROOT / "engine" / "lean_formal_verifier.py",
        REPO_ROOT / "engine" / "pqc_cbom_scanner.py",
        REPO_ROOT / "engine" / "sbom_drift_guard.py",
        REPO_ROOT / "engine" / "swarm_dispatcher.py",
        REPO_ROOT / "scripts" / "clear_conpty_deadlocks.py",
        REPO_ROOT / "scripts" / "run_scheduled_bounty_hunt.py",
        REPO_ROOT / "scripts" / "run_hidden_watchdog.pyw",
        REPO_ROOT / "scripts" / "ci_run_reusable_audit.py",
        REPO_ROOT / "scripts" / "setup_antigravity_rfchunt_ide.py",
        REPO_ROOT / "tools" / "initraptor.py",
        REPO_ROOT / "tools" / "raptor_cli.py",
    ]
    for p in touched:
        src = p.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=str(p))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            fn = node.func
            if isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Name):
                if fn.value.id == "os" and fn.attr in ("system", "popen"):
                    pytest.fail(f"Forbidden os.{fn.attr} in {p}:{node.lineno}")
                if fn.value.id == "subprocess" and fn.attr in ("call", "check_call", "check_output"):
                    pytest.fail(f"Forbidden subprocess.{fn.attr} in {p}:{node.lineno}")
                if fn.value.id == "subprocess" and fn.attr in ("run", "Popen"):
                    # Only allowed inside host_containment wrapper, standalone fallbacks with creationflags+startupinfo+stdin,
                    # or get_silent_subprocess_kwargs(**...)
                    if p.name in ("host_containment.py", "run_hidden_watchdog.pyw", "initraptor.py", "raptor_cli.py"):
                        continue
                    kw_names = {kw.arg for kw in node.keywords if kw.arg}
                    has_star = any(kw.arg is None for kw in node.keywords)
                    assert has_star or ("creationflags" in kw_names and "stdin" in kw_names), (
                        f"Bare subprocess.{fn.attr} in {p}:{node.lineno}"
                    )


# ---------------------------------------------------------------------------
# 3. concurrency_budget.py tests
# ---------------------------------------------------------------------------

def test_inner_workers_scope_contextvar_isolation_and_no_env_mutation(monkeypatch):
    monkeypatch.delenv("RFCHUNT_SCANNER_INNER_WORKERS", raising=False)
    env_before = dict(os.environ)
    assert get_active_inner_workers_override() is None

    seen_in_threads = []
    barrier = threading.Barrier(2)

    def worker(limit_val: int) -> int:
        with inner_workers_scope(limit_val):
            barrier.wait(timeout=3.0)
            return get_active_inner_workers_override() or -1

    with inner_workers_scope(3):
        assert get_active_inner_workers_override() == 3
        with ThreadPoolExecutor(max_workers=2) as pool:
            f1 = pool.submit(worker, 1)
            f2 = pool.submit(worker, 6)
            seen_in_threads = [f1.result(), f2.result()]
        assert get_active_inner_workers_override() == 3

    assert get_active_inner_workers_override() is None
    assert seen_in_threads == [1, 6]
    assert dict(os.environ) == env_before


def test_resolve_inner_workers_pressure_scaling(monkeypatch):
    monkeypatch.delenv("RFCHUNT_SCANNER_INNER_WORKERS", raising=False)

    # Severe RAM < 4 GB -> always 1
    with patch(
        "engine.concurrency_budget.get_host_pressure",
        return_value=HostPressure(free_ram_gb=3.2, cpu_busy_pct=10.0, physical_cores=8, logical_cores=16),
    ):
        assert resolve_inner_workers(default=8, workload="io", max_cap=8) == 1
        assert resolve_inner_workers(default=4, workload="cpu", max_cap=8) == 1

    # Low RAM < 6 GB or CPU >= 85% -> cpu/native=1, io=min(2, ...)
    with patch(
        "engine.concurrency_budget.get_host_pressure",
        return_value=HostPressure(free_ram_gb=5.0, cpu_busy_pct=20.0, physical_cores=8, logical_cores=16),
    ):
        assert resolve_inner_workers(default=4, workload="cpu", max_cap=8) == 1
        assert resolve_inner_workers(default=4, workload="native", max_cap=8) == 1
        assert resolve_inner_workers(default=4, workload="io", max_cap=8) == 2

    with patch(
        "engine.concurrency_budget.get_host_pressure",
        return_value=HostPressure(free_ram_gb=32.0, cpu_busy_pct=90.0, physical_cores=8, logical_cores=16),
    ):
        assert resolve_inner_workers(default=4, workload="cpu", max_cap=8) == 1
        assert resolve_inner_workers(default=4, workload="io", max_cap=8) == 2

    # Idle host -> scales up, respects inner_workers_scope and env override
    with patch(
        "engine.concurrency_budget.get_host_pressure",
        return_value=HostPressure(free_ram_gb=32.0, cpu_busy_pct=10.0, physical_cores=8, logical_cores=16),
    ):
        assert resolve_inner_workers(default=8, workload="io", max_cap=8) == 8
        assert resolve_inner_workers(default=8, workload="native", max_cap=8) == 4
        with inner_workers_scope(2):
            assert resolve_inner_workers(default=8, workload="io", max_cap=8) == 2
        monkeypatch.setenv("RFCHUNT_SCANNER_INNER_WORKERS", "3")
        assert resolve_inner_workers(default=8, workload="io", max_cap=8) == 3


def test_get_host_pressure_caches_with_force_refresh(monkeypatch):
    with patch("engine.concurrency_budget._read_free_ram_gb", return_value=24.0) as m_ram, \
         patch("engine.concurrency_budget._read_cpu_and_cores", return_value=(12.5, 8, 16)):
        p1 = get_host_pressure(force_refresh=True)
        p2 = get_host_pressure(force_refresh=False)
        assert p1 == p2
        assert m_ram.call_count == 1
        get_host_pressure(force_refresh=True)
        assert m_ram.call_count == 2


# ---------------------------------------------------------------------------
# 4. sqlite_utils.py tests
# ---------------------------------------------------------------------------

def test_open_sqlite_wal_disk_and_memory(tmp_path: Path):
    db_file = tmp_path / "nested" / "state.db"
    conn = open_sqlite_wal(db_file)
    try:
        mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
        busy = conn.execute("PRAGMA busy_timeout;").fetchone()[0]
        assert str(mode).lower() == "wal"
        assert int(busy) == 30000
    finally:
        conn.close()

    mem_conn = open_sqlite_wal(":memory:")
    try:
        busy_mem = mem_conn.execute("PRAGMA busy_timeout;").fetchone()[0]
        assert int(busy_mem) == 30000
    finally:
        mem_conn.close()


def test_atomic_write_json_concurrent_writers_and_retry(tmp_path: Path):
    target = tmp_path / "sub" / "report.json"

    def write_worker(idx: int) -> None:
        atomic_write_json(target, {"worker": idx, "items": list(range(20))})

    with ThreadPoolExecutor(max_workers=6) as pool:
        list(pool.map(write_worker, range(24)))

    parsed = json.loads(target.read_text(encoding="utf-8"))
    assert "worker" in parsed
    assert len(parsed["items"]) == 20

    # Verify transient PermissionError retry succeeds with zero leftover temp files
    retry_target = tmp_path / "retry.txt"
    real_replace = os.replace
    attempts = {"n": 0}

    def flaky_replace(src, dst):
        attempts["n"] += 1
        if attempts["n"] <= 2:
            err = PermissionError("sharing violation")
            err.winerror = 32
            raise err
        return real_replace(src, dst)

    with patch("engine.sqlite_utils.os.replace", side_effect=flaky_replace), \
         patch("engine.sqlite_utils.time.sleep", return_value=None):
        atomic_write_text(retry_target, "final-ok")

    assert attempts["n"] == 3
    assert retry_target.read_text(encoding="utf-8") == "final-ok"
    leftover_tmps = [p for p in tmp_path.iterdir() if p.name.endswith(".tmp")]
    assert leftover_tmps == []
