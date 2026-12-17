"""
Tests for Cycle #21 Speed Hotspots, Database Indexes, Bounded Hydration,
Cross-Process Rate Limiting, Singleton Caching, and CLI --disabled-tools/--skip-engines.
"""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import subprocess
import sys
from unittest.mock import patch

import pytest

from database import Database
from engine.async_blackboard_runtime import (
    SqliteBlackboard,
    emit_sibling_parity_intents,
    run_local_rfchunt_async,
)
from engine.cli_common import _collect_ensemble_disabled_tools
from engine.cli_parser import parse_swarm_arguments
from engine.dual_graph_engine import DualGraphAttackEngine
from engine.formal_papers_bridge import (
    _AUDIT_RESULT_CACHE,
    _SKIP_DIRS,
    audit_lean_sources,
    run_formal_papers_audits,
)
from engine.scan_accuracy_gate import validate_tool_output_with_formal_papers


REPO_ROOT = Path(__file__).resolve().parent.parent


def test_formal_papers_skip_dirs_and_disk_cache(tmp_path: Path) -> None:
    expected_skips = {"out", "reports", "benchmarks", ".ruff_cache", "runs", "logs", "rfcs"}
    assert expected_skips.issubset(_SKIP_DIRS)

    # Ensure audit_lean_sources skips all newly added directories
    target = tmp_path / "repo"
    target.mkdir()
    for d in expected_skips:
        bad_dir = target / d
        bad_dir.mkdir()
        (bad_dir / "Bad.lean").write_text("theorem x : False := by sorry\n", encoding="utf-8")

    src_res = audit_lean_sources(target)
    assert src_res["files_scanned"] == 0
    assert src_res["violations_count"] == 0

    # Disk cache avoids re-spawning Lean 4 / Lake subprocesses on subsequent calls
    reports_dir = tmp_path / "reports_cache"
    reports_dir.mkdir()
    with _AUDIT_RESULT_CACHE_CLEAR():
        res1 = run_formal_papers_audits(
            target,
            reports_dir=reports_dir,
            use_native_binary=False,
        )
        assert res1["status"] == "passed"
        cache_file = reports_dir / ".formal_papers_audit_cache.json"
        assert cache_file.is_file()

        _AUDIT_RESULT_CACHE.clear()
        with patch("engine.formal_papers_bridge._run_quiet_proc", side_effect=AssertionError("Should not spawn Lean/Lake")):
            res2 = run_formal_papers_audits(
                target,
                reports_dir=reports_dir,
                use_native_binary=False,
            )
        assert res2["axiom_dependencies"] == res1["axiom_dependencies"]
        assert res2["status"] == "passed"


class _AUDIT_RESULT_CACHE_CLEAR:
    def __enter__(self) -> None:
        _AUDIT_RESULT_CACHE.clear()

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        _AUDIT_RESULT_CACHE.clear()


def test_scan_accuracy_gate_skips_native_lean4_for_metadata_and_skip_flag(tmp_path: Path) -> None:
    with patch("engine.formal_papers_bridge._run_quiet_proc", side_effect=AssertionError("Native Lean4 must not run")):
        out_skip = validate_tool_output_with_formal_papers(
            {"status": "ok", "tickets": [{"id": "T-1"}]},
            tool_name="pick_signal_recovery_tickets",
            skip_formal_papers=True,
        )
        assert out_skip["dropped_count"] == 0
        assert "formal_papers_audit" in out_skip
        assert "axiom_dependencies" in out_skip
        assert out_skip["formal_papers_audit"].get("skipped_heavy_audit") is True

        out_meta = validate_tool_output_with_formal_papers(
            {"status": "ok", "summary": "metadata only"},
            reports_dir=tmp_path / "r_meta",
            tool_name="compute_quant_bounty_economics",
        )
        assert out_meta["dropped_count"] == 0
        assert "formal_papers_audit" in out_meta
        assert "axiom_dependencies" in out_meta
        assert len(out_meta["axiom_dependencies"]) >= 1


def test_database_indexes_and_dual_graph_bounded_hydration_and_dedup(tmp_path: Path) -> None:
    db_path = tmp_path / "dual_graph_idx.db"
    db = Database(str(db_path), encrypt_at_rest=False)
    try:
        rows = db.conn.execute("SELECT name FROM sqlite_master WHERE type='index'").fetchall()
        idx_names = {str(r[0]) for r in rows}
        expected_indexes = {
            "idx_dual_graph_nodes_graph_type",
            "idx_dual_graph_edges_src_dst",
            "idx_exploration_anchors_task_id",
            "idx_exploration_anchors_asset_id",
            "idx_attack_chains_task_created",
        }
        assert expected_indexes.issubset(idx_names)

        # Insert 15 ASSET nodes and 12 edges
        for i in range(15):
            db.save_dual_graph_node(
                f"ASSET-{i:02d}",
                "ASSET",
                "ENDPOINT",
                f"GET /v1/item/{i}",
                {"host": "127.0.0.1", "port": 8080, "method": "GET", "route": f"/v1/item/{i}"},
            )
        for i in range(12):
            db.save_dual_graph_edge(f"ASSET-{i:02d}", f"ASSET-{(i + 1) % 15:02d}", "CALLS")

        # Bounded hydration respects max_nodes and max_edges
        eng_bounded = DualGraphAttackEngine(db=db, reports_dir=tmp_path / "rep_b", task_id="T-BOUND")
        counts = eng_bounded.ingest_from_database(db, max_nodes=5, max_edges=3)
        assert counts is not None
        assert len(eng_bounded.asset_graph.nodes) == 5
        assert len(eng_bounded.asset_graph.edges) <= 3

        # full_hydration=True loads all rows
        eng_full = DualGraphAttackEngine(db=db, reports_dir=tmp_path / "rep_f", task_id="T-FULL")
        eng_full.ingest_from_database(db, max_nodes=5, max_edges=3, full_hydration=True)
        assert len(eng_full.asset_graph.nodes) == 15
        assert len(eng_full.asset_graph.edges) == 12

        # Deduplicate validate_artex_chains_with_formal_papers within a cycle
        eng_full.exploration_graph.add_intent(
            "CHAIN-DEDUP-1",
            "CONFIRMED_EXPLOIT",
            "Test Exploit",
            attributes={"poe_level": 3, "hop_count": 2, "verification_status": "VERIFIED"},
            status="VERIFIED",
        )
        with patch("engine.dual_graph_engine.validate_artex_chains_with_formal_papers") as mock_val:
            mock_val.return_value = {
                "findings": [{"chain_id": "CHAIN-DEDUP-1", "poe_level": 3}],
                "dropped_count": 0,
                "formal_papers_audit": {"status": "passed", "catalog_domains_total": 31},
                "axiom_dependencies": ["propext"],
                "megatheorem_dependencies": [],
                "paperlib_references": ["PaperLib.Logic"],
            }
            eng_full.generate_reports()
            eng_full.export_attack_chains_to_sarif_findings()
            eng_full.compute_coverage_ledger()
            assert mock_val.call_count == 1
    finally:
        db.close()


def test_cli_parser_disabled_tools_and_skip_engines() -> None:
    args1 = parse_swarm_arguments(["--all", "--ensemble", "--disabled-tools", "trufflehog,zizmor"])
    assert args1.disabled_tools == "trufflehog,zizmor"
    assert set(_collect_ensemble_disabled_tools(args1)) == {"trufflehog", "zizmor"}

    args2 = parse_swarm_arguments(["--all", "--skip-engines", "actionlint, lean4"])
    assert args2.disabled_tools == "actionlint, lean4"
    assert set(_collect_ensemble_disabled_tools(args2)) == {"actionlint", "lean4"}


def test_cross_process_rate_limit_sqlite_wal(tmp_path: Path) -> None:
    rl_db = tmp_path / "shared_rl.sqlite3"
    worker_script = (
        "import os, sys\n"
        f"sys.path.insert(0, {str(REPO_ROOT)!r})\n"
        "from mcp_server import TargetAuthorizationGate\n"
        "TargetAuthorizationGate.RATE_LIMIT_PER_MINUTE = 10\n"
        "ok = 0\n"
        "blocked = 0\n"
        "for _ in range(8):\n"
        "    try:\n"
        "        TargetAuthorizationGate.check_rate_limit('shared_client')\n"
        "        ok += 1\n"
        "    except RuntimeError:\n"
        "        blocked += 1\n"
        "print(f'{ok},{blocked}')\n"
    )
    env = dict(os.environ)
    env["RFCHUNT_RATE_LIMIT_DB"] = str(rl_db)
    env.pop("PYTEST_CURRENT_TEST", None)

    p1 = subprocess.Popen(
        [sys.executable, "-c", worker_script],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )
    p2 = subprocess.Popen(
        [sys.executable, "-c", worker_script],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )
    out1, err1 = p1.communicate(timeout=30)
    out2, err2 = p2.communicate(timeout=30)
    assert p1.returncode == 0, err1
    assert p2.returncode == 0, err2

    ok1, blk1 = (int(x) for x in out1.strip().split(","))
    ok2, blk2 = (int(x) for x in out2.strip().split(","))
    assert ok1 + ok2 == 10
    assert blk1 + blk2 == 6


def test_bugbounty_mcp_server_caches_terminator_singleton() -> None:
    import bugbounty_mcp_server as bb

    bb._TERMINATOR_SERVER_INSTANCE = None
    created = []

    class _DummyTerminator:
        def __init__(self) -> None:
            created.append(self)

        def _execute_tool(self, name: str, args: dict) -> dict:
            return {"tool": name, "args": args, "id": id(self)}

    with patch("mcp_server.TerminatorMCPServer", _DummyTerminator):
        srv = bb.BugBountyMCPServer()
        r1 = srv._dispatch_tool("bb_autoresearch_detector_ratchet", {})
        r2 = srv._dispatch_tool("bb_autoresearch_detector_ratchet", {})
        assert len(created) == 1
        assert r1["id"] == r2["id"]
    bb._TERMINATOR_SERVER_INSTANCE = None


def test_async_runtime_in_process_when_single_worker_and_loop2_dedup(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "packages" / "pkg-a").mkdir(parents=True)
    (repo / "packages" / "pkg-b").mkdir(parents=True)
    (repo / "packages" / "pkg-a" / "a.py").write_text("x = 1\n", encoding="utf-8")
    (repo / "packages" / "pkg-b" / "b.py").write_text("y = 2\n", encoding="utf-8")

    bb = SqliteBlackboard(tmp_path / "dedup_bb.sqlite3")
    try:
        seen_scopes: set[tuple[str, str, tuple[str, ...]]] = set()
        first = emit_sibling_parity_intents(
            bb,
            repo_path=repo,
            changed_files=["packages/pkg-a/a.py"],
            trigger_reason="landed_fact",
            depth=0,
            seen_scopes=seen_scopes,
        )
        second = emit_sibling_parity_intents(
            bb,
            repo_path=repo,
            changed_files=["packages/pkg-a/a.py"],
            trigger_reason="landed_fact",
            parent_intent_id="other_parent",
            depth=0,
            seen_scopes=seen_scopes,
        )
        assert len(first) >= 1
        assert second == []
    finally:
        bb.close()

    res = asyncio.run(
        run_local_rfchunt_async(
            [{"intent_type": "stage1_cpu", "payload": {"repo_path": str(repo), "embedded": True}}],
            repo_path=repo,
            db_path=tmp_path / "inproc_bb.sqlite3",
            max_cpu_workers=1,
        )
    )
    assert res["status"] == "completed"
    assert res["cpu_workers"] == 1
    assert res["worker_pids"] == [os.getpid()]
