"""Concurrency, SQLite WAL stress, and AST safety invariant tests."""

from __future__ import annotations

import ast
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import sqlite3
import subprocess
import sys

import pytest

from engine.concurrency_budget import inner_workers_scope
from engine.host_containment import silent_subprocess_popen
from engine.sqlite_utils import open_sqlite_wal

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_open_sqlite_wal_multithread_and_multiprocess_stress(tmp_path: Path) -> None:
    """4 threads + 2 subprocesses concurrently writing 50 rows each -> 300 rows, zero SQLITE_BUSY."""
    db_path = tmp_path / "stress_wal.sqlite3"
    init_conn = open_sqlite_wal(db_path, timeout=30.0, busy_timeout_ms=30000)
    try:
        init_conn.execute(
            "CREATE TABLE IF NOT EXISTS stress_rows ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, "
            "worker TEXT NOT NULL, "
            "seq INTEGER NOT NULL)"
        )
        init_conn.commit()
    finally:
        init_conn.close()

    rows_per_worker = 50
    thread_count = 4
    proc_count = 2

    def _thread_writer(worker_id: int) -> int:
        conn = open_sqlite_wal(db_path, timeout=30.0, busy_timeout_ms=30000)
        try:
            for seq in range(rows_per_worker):
                with conn:
                    conn.execute(
                        "INSERT INTO stress_rows (worker, seq) VALUES (?, ?)",
                        (f"thread-{worker_id}", seq),
                    )
            return rows_per_worker
        finally:
            conn.close()

    proc_script = (
        "import sys\n"
        f"sys.path.insert(0, {str(REPO_ROOT)!r})\n"
        "from engine.sqlite_utils import open_sqlite_wal\n"
        "db_path, wid, n = sys.argv[1], sys.argv[2], int(sys.argv[3])\n"
        "conn = open_sqlite_wal(db_path, timeout=30.0, busy_timeout_ms=30000)\n"
        "try:\n"
        "    for seq in range(n):\n"
        "        with conn:\n"
        "            conn.execute('INSERT INTO stress_rows (worker, seq) VALUES (?, ?)', (f'proc-{wid}', seq))\n"
        "finally:\n"
        "    conn.close()\n"
    )

    env = dict(os.environ)
    env.pop("PYTEST_CURRENT_TEST", None)

    procs = [
        silent_subprocess_popen(
            [sys.executable, "-c", proc_script, str(db_path), str(pid_idx), str(rows_per_worker)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
        )
        for pid_idx in range(proc_count)
    ]

    with ThreadPoolExecutor(max_workers=thread_count) as pool:
        thread_counts = list(pool.map(_thread_writer, range(thread_count)))

    for p in procs:
        _, err = p.communicate(timeout=45)
        assert p.returncode == 0, f"Subprocess SQLite writer failed: {err}"

    assert sum(thread_counts) == thread_count * rows_per_worker

    verify_conn = open_sqlite_wal(db_path, timeout=30.0, busy_timeout_ms=30000)
    try:
        total = int(verify_conn.execute("SELECT COUNT(*) FROM stress_rows").fetchone()[0])
        mode = str(verify_conn.execute("PRAGMA journal_mode;").fetchone()[0]).lower()
    finally:
        verify_conn.close()

    assert mode == "wal"
    assert total == (thread_count + proc_count) * rows_per_worker


def test_ast_zero_unconfigured_on_disk_sqlite_connect() -> None:
    """Verifies no remaining unconfigured on-disk sqlite3.connect calls across root, engine/, and scripts/."""
    py_files = (
        list(REPO_ROOT.glob("*.py"))
        + list((REPO_ROOT / "engine").rglob("*.py"))
        + list((REPO_ROOT / "scripts").rglob("*.py"))
    )
    unexpected: list[str] = []

    for path in sorted(py_files):
        rel = path.relative_to(REPO_ROOT).as_posix()
        if rel == "engine/sqlite_utils.py":
            continue
        src = path.read_text(encoding="utf-8", errors="replace")
        tree = ast.parse(src, filename=rel)
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            fn_name = ast.unparse(node.func)
            if fn_name != "sqlite3.connect":
                continue
            call_src = ast.unparse(node)
            # Allowed: database.py's URI/:memory: fallback branch, or explicit mode=ro URI calls
            if rel == "database.py" and "use_uri" in call_src:
                continue
            if "mode=ro" in call_src and "uri=True" in call_src:
                continue
            if call_src.startswith("sqlite3.connect(':memory:'") or call_src.startswith('sqlite3.connect(":memory:"'):
                continue
            unexpected.append(f"{rel}:{node.lineno}: {call_src}")

    assert unexpected == [], f"Found unconfigured on-disk sqlite3.connect calls: {unexpected}"


def test_ast_no_bare_subprocess_in_orchestrator_and_formal_papers() -> None:
    """Verifies ensemble_orchestrator.py and formal_papers_bridge.py route subprocess.run via silent_subprocess_run."""
    for rel in ("engine/ensemble_orchestrator.py", "engine/formal_papers_bridge.py"):
        p = REPO_ROOT / rel
        src = p.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=rel)
        bare_calls: list[str] = []
        uses_silent_helper = False

        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                fn = ast.unparse(node.func)
                if fn == "silent_subprocess_run":
                    uses_silent_helper = True
                if fn in (
                    "subprocess.run",
                    "subprocess.Popen",
                    "subprocess.call",
                    "subprocess.check_call",
                    "subprocess.check_output",
                    "os.system",
                    "os.popen",
                ):
                    bare_calls.append(f"{rel}:{node.lineno}: {fn}")

        assert uses_silent_helper, f"{rel} should invoke silent_subprocess_run"
        assert bare_calls == [], f"Bare subprocess calls remain in {rel}: {bare_calls}"


def test_wave2_inner_thread_pools_wired_to_resolve_inner_workers() -> None:
    """Verifies all 9 Wave 2 inner ThreadPoolExecutor modules import resolve_inner_workers and respect scope."""
    modules = [
        "engine/crlf_desync_engine.py",
        "engine/gha_agent_auditor.py",
        "engine/web_llm_auditor.py",
        "engine/arxiv_security_bridge.py",
        "engine/last30days_security_skills.py",
        "engine/pe_magika_classifier.py",
        "engine/deep_repo_audit.py",
        "engine/linux_poc_runner.py",
        "engine/mantis_integrator.py",
    ]
    for rel in modules:
        src = (REPO_ROOT / rel).read_text(encoding="utf-8")
        assert "resolve_inner_workers" in src, f"{rel} missing resolve_inner_workers wiring"

    with inner_workers_scope(1):
        from engine.mantis_integrator import MantisThreatModeler

        assert MantisThreatModeler._resolve_inner_workers() == 1


def test_docker_wsl_doctor_explorer_launch_not_sw_hide() -> None:
    """Verifies docker_wsl_doctor.py launches explorer.exe without SW_HIDE while keeping CLI commands silent."""
    src = (REPO_ROOT / "engine" / "docker_wsl_doctor.py").read_text(encoding="utf-8")
    tree = ast.parse(src, filename="engine/docker_wsl_doctor.py")
    saw_explorer_popen = False
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and ast.unparse(node.func) == "subprocess.Popen":
            dumped = ast.unparse(node)
            if "explorer.exe" in dumped:
                saw_explorer_popen = True
                assert "SW_HIDE" not in dumped
    assert saw_explorer_popen
    assert "SW_SHOWNORMAL" in src
    assert "silent_subprocess_run" in src
