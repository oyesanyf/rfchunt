"""
tests/test_core_and_root_modules_regression.py

Deterministic offline unit & regression coverage for previously uncovered core `engine/`
and root-level Python modules:
  - `engine/z3_lock.py`
  - `engine/morluto_rea.py`
  - `rfchunt.py` (top-level package shim)
  - `forensics.py` (`ForensicLogger`)
  - `rfchunt_rogue_eval.py` (ROGUE-AI CLI & plugin re-exports)
  - `test_protocol_ruler.py` / `protocol_ruler.py` + `test_lab_server.py` (live loopback)
  - `patch_rfchunt.py` (import-safety & AST verification without mutating workspace files)
"""

from __future__ import annotations

import ast
import json
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------------------
# 1. engine/z3_lock.py
# ---------------------------------------------------------------------------


def test_z3_lock_reentrancy_serialization_and_concurrent_solver() -> None:
    from engine.z3_lock import Z3_SOLVER_LOCK, with_z3_lock

    # Reentrancy: same thread can nest acquisitions cleanly
    with Z3_SOLVER_LOCK:
        with Z3_SOLVER_LOCK:
            assert True

    # Metadata preservation via @functools.wraps
    active_inside = 0
    max_concurrent = 0
    observed_results: list[int] = []

    @with_z3_lock
    def critical_section(idx: int) -> int:
        """Docstring must survive decorator wrapping."""
        nonlocal active_inside, max_concurrent
        active_inside += 1
        max_concurrent = max(max_concurrent, active_inside)
        time.sleep(0.01)
        active_inside -= 1
        return idx * 2

    assert critical_section.__name__ == "critical_section"
    assert "Docstring must survive" in (critical_section.__doc__ or "")

    with ThreadPoolExecutor(max_workers=4) as pool:
        observed_results = list(pool.map(critical_section, range(8)))

    assert max_concurrent == 1
    assert observed_results == [i * 2 for i in range(8)]

    # Concurrent Z3 SMT solver invocation serialized through with_z3_lock
    z3 = pytest.importorskip("z3")

    @with_z3_lock
    def solve_linear(n: int) -> bool:
        x = z3.Int("x")
        s = z3.Solver()
        s.add(x > n, x < n + 2)
        return s.check() == z3.sat

    with ThreadPoolExecutor(max_workers=3) as pool:
        verdicts = list(pool.map(solve_linear, range(6)))
    assert all(verdicts)


# ---------------------------------------------------------------------------
# 2. engine/morluto_rea.py
# ---------------------------------------------------------------------------


def test_morluto_rea_surface_mining_and_query_filtering(tmp_path: Path) -> None:
    from engine import morluto_rea

    assert morluto_rea.mine_surface is morluto_rea.discover_surface
    assert morluto_rea.mine_surface is morluto_rea.analyze_surface

    # Empty/blank target_path short-circuits safely
    assert morluto_rea.mine_surface(None) == {"endpoints": [], "ai_sinks": []}
    assert morluto_rea.mine_surface("   ") == {"endpoints": [], "ai_sinks": []}

    # Offline JS/Electron surface fixture
    bundle = tmp_path / "renderer.bundle.js"
    bundle.write_text(
        'const adminEp = "/api/v1/admin/export";\n'
        'const chatEp = "/api/v1/llm/chat/completions";\n'
        'ipcRenderer.invoke("vault:exportKeys", payload);\n'
        'fetch("/api/v1/admin/export", { method: "POST" });\n',
        encoding="utf-8",
    )

    full_res = morluto_rea.mine_surface(str(tmp_path))
    assert set(full_res.keys()) == {"endpoints", "ai_sinks", "ipc_channels"}
    assert isinstance(full_res["endpoints"], list)
    assert isinstance(full_res["ai_sinks"], list)
    assert isinstance(full_res["ipc_channels"], list)

    # Query filtering narrows endpoints when a match exists and preserves dict contract
    filtered = morluto_rea.mine_surface(str(tmp_path), query="admin")
    assert set(filtered.keys()) == {"endpoints", "ai_sinks", "ipc_channels"}
    if filtered["endpoints"] and any(
        "admin" in str(ep.get("route", "")).lower() for ep in full_res["endpoints"]
    ):
        assert all(
            "admin" in str(ep.get("route", "")).lower()
            or "admin" in str(ep.get("node_type", "")).lower()
            for ep in filtered["endpoints"]
        )


# ---------------------------------------------------------------------------
# 3. rfchunt.py (top-level package shim)
# ---------------------------------------------------------------------------


def test_rfchunt_top_level_package_shim() -> None:
    import engine.bench_plugin as engine_bp
    import rfchunt
    import rfchunt.bench_plugin as shim_bp

    assert rfchunt.__path__ == [str(REPO_ROOT / "engine")]
    assert shim_bp is engine_bp
    assert rfchunt.bench_plugin is engine_bp
    assert hasattr(rfchunt.bench_plugin, "RFCHuntDefense")

    with pytest.raises(AttributeError):
        _ = getattr(rfchunt, "nonexistent_attribute_xyz_404")


# ---------------------------------------------------------------------------
# 4. forensics.py (ForensicLogger)
# ---------------------------------------------------------------------------


def test_forensic_logger_creates_sanitized_logs_and_json_report(tmp_path: Path) -> None:
    from forensics import ForensicLogger

    logs_dir = tmp_path / "logs"
    forensics_dir = tmp_path / "forensics"
    logger = ForensicLogger(
        target_host="lab:127.0.0.1/path",
        target_port=8080,
        logs_dir=str(logs_dir),
        forensics_dir=str(forensics_dir),
    )

    assert logger.port_number() == 8080
    assert logger.log_file.is_file()
    assert "/" not in logger.log_file.name and ":" not in logger.log_file.name

    # ANSI codes stripped in log file
    logger.log("\x1b[31mALERT: Framing anomaly detected\x1b[0m")
    log_text = logger.log_file.read_text(encoding="utf-8")
    assert "ALERT: Framing anomaly detected" in log_text
    assert "\x1b[" not in log_text

    # RFC deduplication + probe trial accounting
    logger.record_rfc_ingested("RFC9112", "HTTP/1.1")
    logger.record_rfc_ingested("RFC9112", "HTTP/1.1")
    logger.record_probe_trial()
    logger.record_probe_trial()
    assert logger.scanned_rfcs == ["RFC9112: HTTP/1.1"]
    assert logger.evaluated_probes_count == 2

    # Record finding & verify structured JSON output + 1000-char snippet truncation
    long_resp = "HTTP/1.1 200 OK\r\n\r\n" + ("A" * 2500)
    logger.record_finding(
        rfc_num=9112,
        rfc_fragment="Section 6.3 Content-Length vs Transfer-Encoding",
        rationale="Ambiguous framing triggers request desynchronization.",
        raw_request="POST / HTTP/1.1\r\nHost: localhost\r\n\r\n",
        is_vuln=True,
        desync_class="CL.TE",
        details="Confirmed against loopback lab harness",
        metadata={
            "baseline_resp": long_resp,
            "attacker_resp": "HTTP/1.1 400 Bad Request",
            "polluted_resp": "HTTP/1.1 404 Not Found",
            "anomalies": [{"type": "status_flip"}],
        },
        concept_analysis={
            "concept_name": "Dual Framing Disagreement",
            "architectural_explanation": "Frontend uses CL while backend honors TE.",
        },
    )

    assert logger.json_file.is_file()
    report = json.loads(logger.json_file.read_text(encoding="utf-8"))
    assert report["metadata"]["target_port"] == 8080
    assert report["metadata"]["total_rfcs_ingested"] == 1
    assert report["metadata"]["total_probes_evaluated"] == 2
    assert report["metadata"]["total_breakthrough_flaws"] == 1
    assert report["metadata"]["total_anomalies_detected"] == 1
    finding = report["confirmed_breakthrough_findings"][0]
    assert finding["verification_status"] == "CONFIRMED_VULNERABLE"
    assert finding["vulnerability_concept_name"] == "Dual Framing Disagreement"
    assert len(finding["forensic_evidence"]["baseline_response_snippet"]) == 1000


# ---------------------------------------------------------------------------
# 5. rfchunt_rogue_eval.py
# ---------------------------------------------------------------------------


def test_rfchunt_rogue_eval_exports_and_status_only_cli() -> None:
    import rfchunt_rogue_eval

    for sym in (
        "RFCHuntDefense",
        "RFCHuntBenchBridge",
        "TargetAuthorizationGate",
        "FormalSpecOracle",
        "MerkleProofLedger",
        "VerificationVerdict",
        "EvaluationRunRecord",
        "execute_full_campaign",
        "resolve_rogue_eval_budget",
    ):
        assert hasattr(rfchunt_rogue_eval, sym), f"Missing export {sym}"

    proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "rfchunt_rogue_eval.py"), "--status-only"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
        shell=False,
        check=False,
    )
    assert proc.returncode == 0, f"stderr={proc.stderr}\nstdout={proc.stdout}"
    assert "RFCHunt ROGUE-AI Evaluator initialized" in proc.stdout
    assert "Auto-scale active:" in proc.stdout


# ---------------------------------------------------------------------------
# 6. test_protocol_ruler.py / ProtocolRuler live loopback regression
# ---------------------------------------------------------------------------


def test_protocol_ruler_loopback_calibration_and_expansion() -> None:
    from protocol_ruler import ProtocolRuler, format_kettle_ruler_bytes
    from test_lab_server import TestLabServer

    assert format_kettle_ruler_bytes(b"A: " + b"A" * 100) == "A: AAA...{100}"
    assert format_kettle_ruler_bytes(b"") == ""

    max_limit = 64040
    server = TestLabServer(host="127.0.0.1", port=0, max_header_limit=max_limit)
    server.start()
    try:
        time.sleep(0.15)
        ruler = ProtocolRuler(host="127.0.0.1", port=server.port, timeout=3.0)
        baseline = ruler.calibrate_baseline_limit(min_size=1024, max_size=70000)
        assert baseline == max_limit

        exp_res = ruler.measure_sequence_transformation("Kettle Overlong UTF-8", b"\xc0\x8a", baseline)
        assert exp_res["delta_bytes"] == 10
        assert exp_res["classification"] == "EXPANSION"
        assert exp_res["mutated_limit"] == max_limit - 10

        verbatim = ruler.measure_sequence_transformation("Standard Slash", b"/", baseline)
        assert verbatim["delta_bytes"] == 0
        assert verbatim["classification"] == "VERBATIM"
    finally:
        server.stop()


# ---------------------------------------------------------------------------
# 7. patch_rfchunt.py (AST & import-safety check without mutating live files)
# ---------------------------------------------------------------------------


def test_patch_rfchunt_is_import_safe_and_valid_ast() -> None:
    path = REPO_ROOT / "patch_rfchunt.py"
    src = path.read_text(encoding="utf-8")
    tree = ast.parse(src, filename=str(path))
    fn_names = {n.name for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}
    assert {"patch_db", "patch_mcp", "patch_harness", "patch_anomaly", "patch_rfc"}.issubset(fn_names)

    # Importing patch_rfchunt MUST NOT execute mutations at import time
    import patch_rfchunt

    assert callable(patch_rfchunt.patch_db)
    assert callable(patch_rfchunt.patch_mcp)
