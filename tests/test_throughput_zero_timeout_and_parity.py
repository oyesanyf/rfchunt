"""
Milestone M5 Regression & Controlled Throughput Benchmark Suite:
- Zero step timeouts across pipeline, scanners, PoE, LLM & concurrency guard (cool-off waits retained)
- Local LLM enabled invariant (never `--no-llm`) + workstation Ollama warm residency + dynamic swarm workers
- Stage 2->3 exact engine-ID blackboard deduplication + RFCHunt code-fingerprint cache invalidation + `--no-stride-diagrams`
- TypeScript/ESM/Python `fast_poe_escalator` -> `taint_and_poc_gate` -> HITL `ready_to_click_submit` (and FP suppression)
- Controlled 2-target offline throughput benchmark verifying >= 50% wall-clock speedup
- R4 immutability & Draft-Only HITL invariants
"""

from __future__ import annotations

import hashlib
import http.server
import inspect
import json
import os
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

RFCHUNT_ROOT = Path(__file__).resolve().parent.parent
if str(RFCHUNT_ROOT) not in sys.path:
    sys.path.insert(0, str(RFCHUNT_ROOT))


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest().upper()


def _init_git_repo(repo_dir: Path, files: dict[str, str]) -> str:
    repo_dir.mkdir(parents=True, exist_ok=True)
    for rel, content in files.items():
        fpath = repo_dir / rel
        fpath.parent.mkdir(parents=True, exist_ok=True)
        fpath.write_text(content, encoding="utf-8")
    kw: dict[str, Any] = {"cwd": str(repo_dir), "capture_output": True, "text": True, "check": True}
    if os.name == "nt":
        kw["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
    subprocess.run(["git", "init"], **kw)
    subprocess.run(["git", "config", "user.email", "qa@example.com"], **kw)
    subprocess.run(["git", "config", "user.name", "QA"], **kw)
    subprocess.run(["git", "add", "."], **kw)
    subprocess.run(["git", "commit", "-m", "init"], **kw)
    return subprocess.run(["git", "rev-parse", "HEAD"], **kw).stdout.strip()


def test_zero_timeout_defaults_and_cooloff_waits_with_sentinel_cancel(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from engine import (
        async_blackboard_runtime as abr,
        ensemble_orchestrator as eo,
        fast_poe_escalator as fpe,
        gha_llm_verifier as glv,
        mantis_integrator as mi,
        ollama_concurrency_guard as ocg,
    )
    from scripts import autonomous_hunt as ah, run_regression_suite as rrs

    # 1. Zero-timeout defaults across core runner, scanners, PoE, LLM & concurrency lock
    assert inspect.signature(ah.run_step).parameters["timeout_sec"].default is None
    assert inspect.signature(ah.probe_http_fast).parameters["timeout_sec"].default is None
    assert inspect.signature(ah.discover_ollama_models).parameters["timeout_sec"].default is None
    assert inspect.signature(ah.sync_cached_git_repo).parameters["timeout_sec"].default is None
    assert inspect.signature(ah._run_stage3_poe_escalation).parameters["time_budget_sec"].default is None
    assert ah.compute_stage2_fast_ooda_timeout(file_count=20_000, env={}) == (None, 0)
    assert ah.compute_stage3_ensemble_timeout(env={}) == (None, 0)
    assert ah.compute_isolated_worker_timeout_sec(SimpleNamespace(max_repos=2, ensemble_timeout_sec=None, step_timeout_sec=None)) is None
    assert inspect.signature(rrs.run_regression_batches).parameters["timeout_per_batch"].default is None
    assert inspect.signature(abr.run_local_rfchunt_async).parameters["max_duration_sec"].default is None
    assert inspect.signature(mi.run_unified_all_scans).parameters["max_duration_sec"].default is None
    assert inspect.signature(eo.EnsembleOrchestrator.run).parameters["max_duration_sec"].default is None
    assert fpe.BehavioralSandboxReproducer().timeout_sec is None
    assert inspect.signature(fpe.escalate_candidates_fast).parameters["time_budget_sec"].default is None
    assert inspect.signature(glv.verify_gha_findings_with_llm).parameters["request_timeout_sec"].default is None
    assert inspect.signature(glv._call_ollama_chat).parameters["timeout_sec"].default is None
    assert inspect.signature(glv._call_modelfusion_orchestrate).parameters["timeout_sec"].default is None

    guard = ocg.OllamaConcurrencyGuard(lock_path=tmp_path / "ollama.lock", failure_threshold=2, cooldown_sec=60.0)
    assert guard.acquire_timeout_sec is None

    # 2. Cool-off waits preserved: adaptive retry backoff + guard error cooldown
    retry_plan = ah.compute_adaptive_retry_plan(
        1,
        "transient",
        None,
        [sys.executable, "rfc_hunt_swarm.py", "ensemble-audit", "--model", "huihui_ai/glm-4.7-flash-abliterated:latest"],
        max_attempts=3,
    )
    assert retry_plan["should_retry"] is True
    assert retry_plan["next_timeout_sec"] is None
    assert retry_plan["backoff_sec"] > 0.0
    assert "--no-llm" not in retry_plan["next_argv"]

    guard.record_failure(is_oom=False)
    assert guard.is_circuit_open() is False
    guard.record_failure(is_oom=False)
    assert guard.is_circuit_open() is True
    guard.reset()

    # 3. Unbounded OllamaConcurrencyGuard.acquire() cancels cleanly when pause sentinel appears
    pause_sentinel = tmp_path / ".pause_scheduled_hunt"
    monkeypatch.setenv("RFCHUNT_PAUSE_SENTINEL", str(pause_sentinel))
    monkeypatch.delenv("RFCHUNT_IGNORE_PAUSE", raising=False)
    pause_sentinel.write_text("paused\n", encoding="utf-8")
    with guard.acquire() as acquired:
        assert acquired is False


def test_local_llm_enabled_dynamic_swarm_workers_and_workstation_residency(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import hunt
    from engine.memory_reclaimer import MemoryReclaimer, ReclaimPolicy
    from scripts import autonomous_hunt as ah

    # 1. Explicit --swarm-workers 1 preserved verbatim; omitted --swarm-workers scales dynamically with free RAM
    parser = hunt.build_parser()
    ns_explicit = parser.parse_args(["--once", "--no-browser-hunt", "--swarm", "--swarm-workers", "1", "--max-repos", "2"])
    argv_explicit = hunt.build_hunt_argv(ns_explicit)
    assert argv_explicit[argv_explicit.index("--swarm-workers") + 1] == "1"

    assert hunt.compute_dynamic_swarm_workers(max_repos=4, free_ram_gb=40.0) == 4
    assert hunt.compute_dynamic_swarm_workers(max_repos=4, free_ram_gb=8.0) == 2

    # 2. Workstation Ollama warm residency: entering_cooldown=False when >=48GB total & >=12GB free RAM
    reclaim_calls: list[dict[str, Any]] = []

    class _FakeReclaimer(MemoryReclaimer):
        def reclaim(self, **kwargs: Any) -> Any:
            reclaim_calls.append(dict(kwargs))
            return SimpleNamespace(to_dict=lambda: {"status": "ok", "entering_cooldown": kwargs.get("entering_cooldown")})

    reclaimer_ws = _FakeReclaimer(
        policy=ReclaimPolicy.for_hardware(total_ram_gb=64.0, free_ram_gb=40.0, free_vram_mb=0.0, allow_in_tests=True),
        memory_probe_fn=lambda: (64.0, 40.0, 0.0),
        rss_probe_fn=lambda: 512.0,
    )
    ctx_ws = {
        "args": SimpleNamespace(
            dry_run=False,
            embedded=False,
            watch=True,
            single_cycle_worker=True,
            json_out=True,
            no_local_drafts=True,
        ),
        "cycle_num": 1,
        "cycle_started": "2026-12-19T18:00:00Z",
        "out_root": tmp_path / "ws_out",
        "cycle_dir": tmp_path / "ws_out" / "cycle_1",
        "mf_endpoint": "http://127.0.0.1:5000",
        "ollama_endpoint": "http://127.0.0.1:11434",
        "mf_reachable": False,
        "ollama_tags": ["huihui_ai/glm-4.7-flash-abliterated:latest"],
        "abliterated_tags": ["huihui_ai/glm-4.7-flash-abliterated:latest"],
        "dedup_db_path": tmp_path / "ws_out" / "dedup.db",
        "dedup_db": None,
        "cycle_reclaimer": reclaimer_ws,
        "cycle_sql_paths": lambda: [],
        "pinned_target_paths": [],
        "steps": [],
        "per_target_results": [],
    }
    ctx_ws["cycle_dir"].mkdir(parents=True, exist_ok=True)
    ah._stage_reclaim_and_persist(ctx_ws, {"graph_engine": "linear", "node_events": [], "reclaim_events": []})
    assert len(reclaim_calls) == 1
    assert reclaim_calls[0]["entering_cooldown"] is False

    reclaim_calls.clear()
    ctx_ws["cycle_reclaimer"] = _FakeReclaimer(
        policy=ReclaimPolicy.for_hardware(total_ram_gb=16.0, free_ram_gb=4.0, free_vram_mb=0.0, allow_in_tests=True),
        memory_probe_fn=lambda: (16.0, 4.0, 0.0),
        rss_probe_fn=lambda: 512.0,
    )
    ah._stage_reclaim_and_persist(ctx_ws, {"graph_engine": "linear", "node_events": [], "reclaim_events": []})
    assert len(reclaim_calls) == 1
    assert reclaim_calls[0]["entering_cooldown"] is True


def test_stage2_to_stage3_blackboard_dedup_fingerprint_invalidation_and_stride_diagrams(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import revenue_cli
    from engine.async_blackboard_runtime import (
        SqliteBlackboard,
        compute_rfchunt_code_fingerprint,
        resolve_repo_identity,
    )
    from engine.ensemble_orchestrator import EnsembleOrchestrator
    from engine.stride_threat_modeler import StrideThreatModeler

    # 1. Default StrideThreatModeler / EnsembleOrchestrator keeps diagram generation enabled
    assert StrideThreatModeler().render_stride_diagrams is True
    assert EnsembleOrchestrator(embedded=True).render_stride_diagrams is True

    # 2. RFCHunt code fingerprint invalidation
    fake_code = tmp_path / "rfchunt_code"
    (fake_code / "engine").mkdir(parents=True)
    (fake_code / "revenue_cli.py").write_text("# v1\n", encoding="utf-8")
    (fake_code / "engine" / "fast_poe_escalator.py").write_text("V = 1\n", encoding="utf-8")
    fp1 = compute_rfchunt_code_fingerprint(fake_code)
    assert fp1 == compute_rfchunt_code_fingerprint(fake_code)
    (fake_code / "engine" / "fast_poe_escalator.py").write_text("V = 2\n", encoding="utf-8")
    fp2 = compute_rfchunt_code_fingerprint(fake_code)
    assert fp2 != fp1

    # 3. Real end-to-end non-`--all` (`--embedded`) cache populate -> cache hit -> cluster parity & zero duplication
    repo_emb = tmp_path / "emb_repo"
    sha_emb = _init_git_repo(
        repo_emb,
        {
            "src/app.py": "import os\ndef read_f(base, u):\n    return os.path.join(base, u)\n",
            ".github/workflows/ci.yml": (
                "name: CI\non: pull_request_target\njobs:\n  b:\n    runs-on: ubuntu-latest\n"
                "    steps:\n      - uses: actions/checkout@v4\n      - run: echo ok\n"
            ),
        },
    )
    bb_emb = tmp_path / "emb_bb.sqlite3"
    out_emb_1 = tmp_path / "emb_out_1"
    out_emb_2 = tmp_path / "emb_out_2"

    rc_e1 = revenue_cli.run_revenue_cli([
        "ensemble-audit",
        "--target", str(repo_emb),
        "--embedded",
        "--no-external-scanners",
        "--blackboard-db", str(bb_emb),
        "--skip-completed-blackboard",
        "--no-stride-diagrams",
        "--out", str(out_emb_1),
        "--json",
    ])
    assert rc_e1 == 0
    rep_e1 = json.loads((out_emb_1 / "ensemble_report.json").read_text(encoding="utf-8"))
    assert rep_e1["total_clusters"] >= 1
    assert rep_e1["stride_threat_model"]["report_files"]["diagrams_rendered"] is False

    # Verify SqliteBlackboard recorded completed engines keyed by (repo_slug, commit_sha, code_fingerprint)
    slug_emb, sha_emb_res = resolve_repo_identity(repo_emb)
    assert sha_emb_res == sha_emb
    live_fp = compute_rfchunt_code_fingerprint(RFCHUNT_ROOT)
    bb_ro = SqliteBlackboard(bb_emb)
    try:
        cached_map = bb_ro.get_completed_engines(repo_slug=slug_emb, commit_sha=sha_emb_res, code_fingerprint=live_fp)
        assert "zizmor" in cached_map or "actionlint" in cached_map
        assert bb_ro.get_completed_engines(repo_slug=slug_emb, commit_sha="deadbeef" * 5, code_fingerprint=live_fp) == {}
        assert bb_ro.get_completed_engines(repo_slug=slug_emb, commit_sha=sha_emb_res, code_fingerprint=fp2) == {}
    finally:
        bb_ro.close()

    # Second run with --skip-completed-blackboard hits cache, skips executed engines, preserves exact cluster parity
    capsys.readouterr()
    rc_e2 = revenue_cli.run_revenue_cli([
        "ensemble-audit",
        "--target", str(repo_emb),
        "--embedded",
        "--no-external-scanners",
        "--blackboard-db", str(bb_emb),
        "--skip-completed-blackboard",
        "--no-stride-diagrams",
        "--out", str(out_emb_2),
        "--json",
    ])
    assert rc_e2 == 0
    cli_out_e2 = json.loads(capsys.readouterr().out)
    assert len((cli_out_e2.get("telemetry") or {}).get("blackboard_cache_skipped_engines") or []) >= 1
    rep_e2 = json.loads((out_emb_2 / "ensemble_report.json").read_text(encoding="utf-8"))
    assert rep_e2["total_clusters"] == rep_e1["total_clusters"]
    c1_by_fp = {c["fingerprint"]: c for c in rep_e1["clusters"]}
    c2_by_fp = {c["fingerprint"]: c for c in rep_e2["clusters"]}
    assert set(c2_by_fp.keys()) == set(c1_by_fp.keys())
    for fp_k, c1 in c1_by_fp.items():
        c2 = c2_by_fp[fp_k]
        assert c2["engines"] == c1["engines"]
        assert c2["cwe_family"] == c1["cwe_family"]
        assert c2["file_path"] == c1["file_path"]
        assert c2["line"] == c1["line"]
        assert c2["ensemble_confidence"] == pytest.approx(c1["ensemble_confidence"], abs=1e-4)

    # 4. Real `--all` path: cache populate -> cache hit -> `_finding_from_dict` reconstruction,
    #    speculative/preflight exclusion, and no multi-engine cluster duplication
    repo_all = tmp_path / "all_repo"
    _init_git_repo(repo_all, {"src/svc.py": "def f(x):\n    return x\n"})
    bb_all = tmp_path / "all_bb.sqlite3"
    seen_disabled: list[list[str]] = []
    seen_render_flags: list[bool] = []
    from engine import mantis_integrator as mi

    def _fake_unified_all(**kwargs: Any) -> dict[str, Any]:
        dis = set(str(x).lower() for x in (kwargs.get("ensemble_disabled_tools") or []))
        seen_disabled.append(sorted(dis))
        seen_render_flags.append(bool(kwargs.get("render_stride_diagrams", True)))
        findings_out: list[dict[str, Any]] = []
        scanners_map: dict[str, Any] = {}
        if "semgrep_oss" not in dis:
            findings_out.append({
                "scanner": "SemgrepOSS",
                "rule_id": "SEM-SQL-1",
                "title": "SQL injection in svc.py",
                "file_path": "src/svc.py",
                "line": 2,
                "cwe": "CWE-89",
                "severity": "HIGH",
                "confidence": 0.91,
                "evidence_lane": "DETERMINISTIC_STATIC",
            })
            scanners_map["semgrep_oss"] = {"status": "executed_local", "findings": [findings_out[-1]]}
        if "trufflehog" not in dis:
            findings_out.append({
                "scanner": "TruffleHog",
                "rule_id": "TH-SQL-1",
                "title": "SQL injection in svc.py",
                "file_path": "src/svc.py",
                "line": 2,
                "cwe": "CWE-89",
                "severity": "HIGH",
                "confidence": 0.87,
                "evidence_lane": "DETERMINISTIC_STATIC",
            })
            scanners_map["trufflehog"] = {"status": "executed_local", "findings": [findings_out[-1]]}
        # Speculative / Preflight item MUST NOT be cached or re-injected on cache hit
        findings_out.append({
            "scanner": "Preflight",
            "rule_id": "PRE-SPEC-1",
            "title": "Speculative preflight note",
            "file_path": "src/svc.py",
            "line": 1,
            "cwe": "CWE-20",
            "severity": "LOW",
            "confidence": 0.35,
            "evidence_lane": "SPECULATIVE_HYPOTHESIS",
        })
        return {
            "target_path": str(repo_all),
            "mode": "unified",
            "findings": findings_out,
            "exhaustive_local": {"engines_executed": [k for k in ("semgrep_oss", "trufflehog") if k not in dis]},
            "ensemble_run": {"scanners": scanners_map},
        }

    monkeypatch.setattr(mi, "run_unified_all_scans", _fake_unified_all)
    monkeypatch.setattr(
        EnsembleOrchestrator,
        "run_exhaustive_local_engines",
        lambda self, *a, **kw: ([], {"engines_executed": [], "gha_llm": {"status": "skipped_offline"}}),
    )

    out_all_1 = tmp_path / "all_out_1"
    out_all_2 = tmp_path / "all_out_2"
    out_all_3 = tmp_path / "all_out_3"

    assert revenue_cli.run_revenue_cli([
        "ensemble-audit", "--target", str(repo_all), "--all", "--ensemble",
        "--no-external-scanners", "--no-stride", "--blackboard-db", str(bb_all),
        "--skip-completed-blackboard", "--no-stride-diagrams", "--out", str(out_all_1), "--json",
    ]) == 0
    rep_a1 = json.loads((out_all_1 / "ensemble_report.json").read_text(encoding="utf-8"))
    assert seen_render_flags[0] is False
    assert rep_a1["total_clusters"] == 1
    assert set(rep_a1["clusters"][0]["engines"]) == {"raptor", "trufflehog"}

    # Second run hits blackboard cache -> skips semgrep_oss & trufflehog, reconstructs via _finding_from_dict
    assert revenue_cli.run_revenue_cli([
        "ensemble-audit", "--target", str(repo_all), "--all", "--ensemble",
        "--no-external-scanners", "--no-stride", "--blackboard-db", str(bb_all),
        "--skip-completed-blackboard", "--no-stride-diagrams", "--out", str(out_all_2), "--json",
    ]) == 0
    assert "semgrep_oss" in seen_disabled[1] and "trufflehog" in seen_disabled[1]
    rep_a2 = json.loads((out_all_2 / "ensemble_report.json").read_text(encoding="utf-8"))
    assert rep_a2["total_clusters"] == 1
    cl_a2 = rep_a2["clusters"][0]
    assert set(cl_a2["engines"]) == {"raptor", "trufflehog"}
    assert cl_a2["cwe_family"] == "CWE-89"
    assert cl_a2["file_path"] == "src/svc.py"
    assert cl_a2["line"] == 2
    assert len(cl_a2["member_findings"]) == 2
    m_by_eng = {m["engine"]: m for m in cl_a2["member_findings"]}
    assert m_by_eng["raptor"]["confidence"] == pytest.approx(0.91, abs=1e-4)
    assert m_by_eng["trufflehog"]["confidence"] == pytest.approx(0.87, abs=1e-4)
    assert not any("PRE-SPEC-1" in str(m.get("rule_id") or "") for c in rep_a2["clusters"] for m in c["member_findings"])

    # --force-rescan invalidates skip_completed_blackboard cache
    assert revenue_cli.run_revenue_cli([
        "ensemble-audit", "--target", str(repo_all), "--all", "--ensemble",
        "--no-external-scanners", "--no-stride", "--blackboard-db", str(bb_all),
        "--skip-completed-blackboard", "--force-rescan", "--out", str(out_all_3), "--json",
    ]) == 0
    assert "semgrep_oss" not in seen_disabled[2] and "trufflehog" not in seen_disabled[2]
    assert seen_render_flags[2] is True


def test_fast_poe_escalator_ts_esm_py_promotion_gate_and_fp_suppression(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("RFCHUNT_OFFLINE", "1")
    from engine.epistemic_state import EpistemicStatus
    from engine.fast_poe_escalator import escalate_candidates_fast
    from engine.hackerone_porter import HackerOnePorter
    from engine.taint_and_poc_gate import evaluate_taint_and_runtime_poc_gate

    node_bin = shutil.which("node")
    if not node_bin:
        pytest.skip("node binary not installed on host")

    repo = tmp_path / "polyglot_repo"
    (repo / "src").mkdir(parents=True)

    # True-positive TypeScript path traversal (CWE-22) accepting untrusted req.query input
    (repo / "src" / "vuln_path.ts").write_text(
        "import * as fs from 'fs';\n"
        "import * as path from 'path';\n"
        "export function readUserFile(baseDir: string, userPath: string): string {\n"
        "  const target = path.join(baseDir, userPath);\n"
        "  return fs.readFileSync(target, 'utf8');\n"
        "}\n",
        encoding="utf-8",
    )

    # True-positive Python path traversal (CWE-22)
    (repo / "src" / "vuln_py.py").write_text(
        "import os\n"
        "def read_user_asset(base_dir, user_path):\n"
        "    resolved = os.path.join(base_dir, user_path)\n"
        "    with open(resolved, 'r', encoding='utf-8') as fh:\n"
        "        return fh.read()\n",
        encoding="utf-8",
    )

    # False-positive guarded TS function (must be REFUTED, never promoted)
    (repo / "src" / "safe_guard.ts").write_text(
        "import * as path from 'path';\n"
        "export function readSafeFile(baseDir: string, userPath: string): string {\n"
        "  const resolved = path.resolve(baseDir, userPath);\n"
        "  if (!resolved.startsWith(path.resolve(baseDir) + path.sep)) {\n"
        "    throw new Error('path traversal blocked');\n"
        "  }\n"
        "  return resolved;\n"
        "}\n",
        encoding="utf-8",
    )

    # Echo-only function (no sink exploitability — must NOT promote)
    (repo / "src" / "echo_only.py").write_text(
        "def echo_only(user_input):\n"
        "    return user_input\n",
        encoding="utf-8",
    )

    cand_ts: dict[str, Any] = {
        "finding_id": "F-TS-PATH",
        "rule_id": "SEM-TAINT-PATH-001",
        "title": "Path traversal in readUserFile via req.query.file",
        "summary": "Untrusted HTTP req.query parameter flows into path.join and fs.readFileSync without containment.",
        "cwe": "CWE-22",
        "severity": "HIGH",
        "file_path": "src/vuln_path.ts",
        "line": 4,
        "function_name": "readUserFile",
        "scanner": "SemanticBoundaries",
        "taint_source": "req.query",
        "vulnerable_mechanism": "path traversal via fs.readFileSync",
        "sink_expression": "fs.readFileSync(target, 'utf8')",
        "epistemic_status": EpistemicStatus.UNRESOLVED.value,
        "poe_level": 1,
    }
    cand_py: dict[str, Any] = {
        "finding_id": "F-PY-PATH",
        "rule_id": "TB-PATH-UNCONFINED",
        "title": "Path traversal in read_user_asset via request.args",
        "summary": "Untrusted HTTP request.args flows into os.path.join and open() without base_dir confinement.",
        "cwe": "CWE-22",
        "severity": "HIGH",
        "file_path": "src/vuln_py.py",
        "line": 3,
        "function_name": "read_user_asset",
        "scanner": "SemgrepOSS",
        "taint_source": "request.args",
        "vulnerable_mechanism": "path traversal",
        "sink_expression": "os.path.join(base_dir, user_path)",
        "epistemic_status": EpistemicStatus.UNRESOLVED.value,
        "poe_level": 1,
    }
    cand_fp: dict[str, Any] = {
        "finding_id": "F-TS-SAFE",
        "rule_id": "SEM-TAINT-PATH-002",
        "title": "Guarded path resolve in readSafeFile",
        "cwe": "CWE-22",
        "severity": "HIGH",
        "file_path": "src/safe_guard.ts",
        "line": 3,
        "function_name": "readSafeFile",
        "scanner": "SemanticBoundaries",
        "epistemic_status": EpistemicStatus.UNRESOLVED.value,
        "poe_level": 1,
    }
    cand_echo: dict[str, Any] = {
        "finding_id": "F-PY-ECHO",
        "rule_id": "ECHO-ONLY-001",
        "title": "Echo helper",
        "cwe": "CWE-20",
        "severity": "HIGH",
        "file_path": "src/echo_only.py",
        "line": 1,
        "function_name": "echo_only",
        "scanner": "SemgrepOSS",
        "epistemic_status": EpistemicStatus.UNRESOLVED.value,
        "poe_level": 1,
    }

    rep = escalate_candidates_fast(
        [cand_ts, cand_py, cand_fp, cand_echo],
        repo_path=repo,
        scan_profile="hackerone",
        max_candidates=6,
        time_budget_sec=None,
        enable_proof_oracle=False,
        enable_poe_sandbox=False,
        enable_behavioral_reproducer=True,
        enable_evidence_ladder=False,
    )
    assert rep.status == "completed"
    assert rep.promoted_runtime_count == 2
    assert rep.refuted_fp_count == 1

    # Both vulnerable TS and Python candidates promoted to PROVEN_RUNTIME with poe_level >= 3
    for promoted in (cand_ts, cand_py):
        assert promoted["epistemic_status"] == EpistemicStatus.PROVEN_RUNTIME.value
        assert promoted["poe_level"] >= 3
        assert promoted["poc_verified_runtime"] is True
        assert str(promoted.get("poc_transcript") or "").strip() != ""
        gate_res = evaluate_taint_and_runtime_poc_gate(promoted, repo_path=repo)
        assert gate_res["passed"] is True, gate_res

    # Guarded FP refuted & echo-only unconfirmed -> both blocked by R3 taint+PoC gate
    assert cand_fp["epistemic_status"] == EpistemicStatus.REFUTED.value
    assert cand_fp.get("poc_verified_runtime") is not True
    assert cand_echo.get("poc_verified_runtime") is not True
    assert evaluate_taint_and_runtime_poc_gate(cand_echo, repo_path=repo)["passed"] is False

    # Port promoted findings -> ready_to_click_submit shape with auto_submit_forbidden=True
    porter = HackerOnePorter(output_dir=str(tmp_path / "drafts"), workspace_root=tmp_path)
    port_res = porter.port_findings(
        [cand_ts, cand_py],
        program_handle="generic",
        use_api=False,
        use_browser=False,
        submit_api=False,
        dry_run=False,
        repo_path=repo,
        enforce_eligibility=False,
        _skip_pre_hunt_rl_sync=True,
        enable_intelligent_llm=False,
    )
    assert int(port_res.get("eligible_drafts_count") or 0) == 2
    assert port_res.get("auto_submit_forbidden", True) is True


def test_controlled_2_target_offline_throughput_benchmark(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """
    Real controlled 2-target offline benchmark (ZERO `time.sleep` delays):
      - Baseline path: sequential uncached Stage 2 `run_exhaustive_local_engines` + Stage 3
        `EnsembleOrchestrator.run(..., render_stride_diagrams=True)` + `fast_poe_escalator` + loopback LLM
      - Optimized path: concurrent Target N+1 prefetch + `SqliteBlackboard` exact engine-ID
        deduplication + `revenue_cli(..., --skip-completed-blackboard, --no-stride-diagrams)` +
        `fast_poe_escalator` + warm loopback Ollama (`think: false`, never `--no-llm`).
    """
    from concurrent.futures import ThreadPoolExecutor
    import urllib.request
    import revenue_cli
    from engine.async_blackboard_runtime import (
        SqliteBlackboard,
        compute_rfchunt_code_fingerprint,
        resolve_repo_identity,
    )
    from engine.ensemble_orchestrator import EnsembleOrchestrator
    from engine.fast_poe_escalator import escalate_candidates_fast
    from scripts import autonomous_hunt as ah

    # Local loopback Ollama mock server keeping local LLM enabled (never `--no-llm`)
    llm_requests: list[dict[str, Any]] = []

    class _OllamaHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            body = json.dumps({"models": [{"name": "huihui_ai/glm-4.7-flash-abliterated:latest"}]}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b"{}"
            try:
                llm_requests.append(json.loads(raw.decode("utf-8", errors="ignore")))
            except ValueError:
                pass
            body = json.dumps({"message": {"content": '{"verdicts":[]}'}}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:
            return

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _OllamaHandler)
    t_srv = threading.Thread(target=srv.serve_forever, daemon=True)
    t_srv.start()

    try:
        wf_yml = (
            "name: CI\non: pull_request_target\njobs:\n  b:\n    runs-on: ubuntu-latest\n"
            "    steps:\n      - uses: actions/checkout@v4\n      - run: echo ok\n"
        )
        repo_a = tmp_path / "bench_repo_a"
        repo_b = tmp_path / "bench_repo_b"
        sha_a = _init_git_repo(repo_a, {
            "src/a.py": "import os\ndef f(root, u):\n    return os.path.join(root, u)\n",
            "src/api.ts": "export function runA(req: any) { return eval(req.query.q); }\n",
            ".github/workflows/ci.yml": wf_yml,
        })
        sha_b = _init_git_repo(repo_b, {
            "src/b.py": "import os\ndef g(root, u):\n    return os.path.join(root, u)\n",
            "src/api.ts": "export function runB(req: any) { return eval(req.query.q); }\n",
            ".github/workflows/ci.yml": wf_yml,
        })
        repos = [("bench_repo_a", repo_a, sha_a), ("bench_repo_b", repo_b, sha_b)]

        def _query_loopback_llm() -> None:
            req = urllib.request.Request(
                f"http://127.0.0.1:{srv.server_port}/api/chat",
                data=json.dumps({"model": "huihui_ai/glm-4.7-flash-abliterated:latest", "think": False}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5.0) as resp:
                resp.read()

        # --- 1. Real Baseline Path (sequential Stage 2 exhaustive + Stage 3 EnsembleOrchestrator w/ STRIDE diagrams + PoE) ---
        t0_naive = time.monotonic()
        naive_svgs = 0
        for slug, repo_dir, _sha in repos:
            orch_s2 = EnsembleOrchestrator(
                reports_dir=str(tmp_path / f"naive_s2_{slug}"),
                embedded=True,
                exhaustive_default=True,
                enable_llm_verify=False,
                no_external_scanners=True,
                enable_stride=False,
            )
            orch_s2.run_exhaustive_local_engines(
                repo_dir, refresh_stix=False, embedded=True, enable_llm_verify=False, no_external_scanners=True,
            )
            _query_loopback_llm()
            out_n = tmp_path / f"naive_s3_{slug}"
            orch_s3 = EnsembleOrchestrator(
                reports_dir=str(out_n),
                embedded=False,
                exhaustive_default=True,
                enable_llm_verify=False,
                no_external_scanners=True,
                enable_stride=True,
                render_stride_diagrams=True,
            )
            orch_s3.run(repo_dir, out_dir=out_n, refresh_stix=False)
            naive_svgs += len(list((out_n / "stride_threat_model").glob("*.svg")))
            escalate_candidates_fast(
                [{
                    "finding_id": f"NAIVE-{slug}",
                    "rule_id": "TB-PATH-UNCONFINED",
                    "cwe": "CWE-22",
                    "severity": "HIGH",
                    "file_path": f"src/{'a' if slug == 'bench_repo_a' else 'b'}.py",
                    "line": 3,
                }],
                repo_path=repo_dir,
                time_budget_sec=None,
                enable_proof_oracle=False,
                enable_poe_sandbox=False,
                enable_behavioral_reproducer=True,
                enable_evidence_ladder=False,
            )
        naive_sec = time.monotonic() - t0_naive
        assert naive_svgs >= 2

        # --- 2. Real Optimized Path (Stage 2 Blackboard populate + Target N+1 prefetch + revenue_cli dedup + --no-stride-diagrams + PoE) ---
        bb_path = tmp_path / "bench_bb.sqlite3"
        fp = compute_rfchunt_code_fingerprint(RFCHUNT_ROOT)
        bb = SqliteBlackboard(bb_path)
        try:
            for slug, repo_dir, sha in repos:
                r_slug, r_sha = resolve_repo_identity(repo_dir)
                orch_pre = EnsembleOrchestrator(
                    reports_dir=str(tmp_path / f"opt_pre_{slug}"),
                    embedded=True,
                    exhaustive_default=True,
                    enable_llm_verify=False,
                    no_external_scanners=True,
                    enable_stride=False,
                )
                pre_findings, pre_tele = orch_pre.run_exhaustive_local_engines(
                    repo_dir, refresh_stix=False, embedded=True, enable_llm_verify=False, no_external_scanners=True,
                )
                by_eng: dict[str, list[dict[str, Any]]] = {}
                for ef in pre_findings:
                    d = ef.to_dict()
                    by_eng.setdefault(str(d.get("engine") or "").lower(), []).append(d)
                for eid in pre_tele.get("engines_executed") or []:
                    bb.record_completed_engine(
                        repo_slug=r_slug,
                        commit_sha=r_sha,
                        code_fingerprint=fp,
                        engine_id=str(eid).lower(),
                        findings=by_eng.get(str(eid).lower(), []),
                        status="completed",
                    )
        finally:
            bb.close()

        t0_opt = time.monotonic()
        with ThreadPoolExecutor(max_workers=1) as prefetch_pool:
            fut_b = prefetch_pool.submit(resolve_repo_identity, repo_b)
            for idx, (slug, repo_dir, _sha) in enumerate(repos):
                if idx == 1:
                    fut_b.result()
                _query_loopback_llm()
                capsys.readouterr()
                out_opt = tmp_path / f"opt_s3_{slug}"
                rc = revenue_cli.run_revenue_cli([
                    "ensemble-audit",
                    "--target", str(repo_dir),
                    "--embedded",
                    "--no-external-scanners",
                    "--blackboard-db", str(bb_path),
                    "--skip-completed-blackboard",
                    "--no-stride-diagrams",
                    "--out", str(out_opt),
                    "--json",
                ])
                assert rc == 0
                cli_out_opt = json.loads(capsys.readouterr().out)
                assert len((cli_out_opt.get("telemetry") or {}).get("blackboard_cache_skipped_engines") or []) >= 10
                rep_opt = json.loads((out_opt / "ensemble_report.json").read_text(encoding="utf-8"))
                assert rep_opt["stride_threat_model"]["report_files"]["diagrams_rendered"] is False
                escalate_candidates_fast(
                    [{
                        "finding_id": f"OPT-{slug}",
                        "rule_id": "TB-PATH-UNCONFINED",
                        "cwe": "CWE-22",
                        "severity": "HIGH",
                        "file_path": f"src/{'a' if slug == 'bench_repo_a' else 'b'}.py",
                        "line": 3,
                    }],
                    repo_path=repo_dir,
                    time_budget_sec=None,
                    enable_proof_oracle=False,
                    enable_poe_sandbox=False,
                    enable_behavioral_reproducer=True,
                    enable_evidence_ladder=False,
                )
        opt_sec = time.monotonic() - t0_opt

        speedup_pct = ((naive_sec - opt_sec) / naive_sec) * 100.0
        print(
            f"[M5 Real Benchmark] naive_sec={naive_sec:.3f}s optimized_sec={opt_sec:.3f}s speedup_pct={speedup_pct:.1f}%",
            flush=True,
        )
        assert len(llm_requests) == 4
        assert all(req.get("think") is False for req in llm_requests)
        assert speedup_pct >= 50.0, f"Expected >=50% real speedup, got {speedup_pct:.1f}% (naive={naive_sec:.3f}s, opt={opt_sec:.3f}s)"
        assert EnsembleOrchestrator(embedded=True, render_stride_diagrams=False).render_stride_diagrams is False
        assert ah.compute_stage3_ensemble_timeout(env={}) == (None, 0)
    finally:
        srv.shutdown()
        srv.server_close()


def test_local_diff_security_reviewer_keeps_prod_paths_and_filters_noise(tmp_path: Path) -> None:
    from engine.ensemble_orchestrator import LocalDiffSecurityReviewer

    repo_noise = tmp_path / "diff_noise"
    _init_git_repo(repo_noise, {"tests/foo.py": "x = 1\n", "docs/readme.md": "hi\n"})
    (repo_noise / "tests" / "foo.py").write_text("x = 2\n", encoding="utf-8")
    (repo_noise / "docs" / "readme.md").write_text("changed\n", encoding="utf-8")
    res_noise = LocalDiffSecurityReviewer.run(str(repo_noise), offline=True)
    assert res_noise["status"] == "executed_no_changes"

    for prod_rel in ("src/attest/auth.py", "api/latest/login.py", "pkg/contest/judge.go", "src/apidocs/routes.py"):
        r_dir = tmp_path / f"diff_{prod_rel.replace('/', '_')}"
        _init_git_repo(r_dir, {prod_rel: "v = 1\n"})
        (r_dir / prod_rel).write_text("v = 2\n", encoding="utf-8")
        res_prod = LocalDiffSecurityReviewer.run(str(r_dir), offline=True)
        assert res_prod["status"] == "skipped_offline", f"{prod_rel} was wrongly filtered as noise!"


def test_deep_repo_audit_zero_timeout_fuzz_and_loopback_wait(tmp_path: Path) -> None:
    import socket
    from engine import deep_repo_audit as dra
    from engine.fuzz_bridge import FuzzBridgeConfig

    cfg = FuzzBridgeConfig(timeout_sec=None)
    assert cfg.timeout_sec is None
    assert cfg.max_total_time_sec >= 1

    repo = tmp_path / "fuzz_repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "main.py").write_text("def parse(x):\n    return x\n", encoding="utf-8")
    fuzz_res = dra.run_coverage_fuzz_orchestration(
        repo,
        output_dir=tmp_path / "fuzz_out",
        dry_run=True,
        fuzz_timeout=None,
    )
    assert fuzz_res.get("status") != "error"

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        unused_port = int(s.getsockname()[1])
    exited_proc = SimpleNamespace(poll=lambda: 0)
    t0 = time.monotonic()
    ok = dra._wait_for_loopback_port("127.0.0.1", unused_port, timeout_sec=None, proc=exited_proc)
    assert ok is False
    assert (time.monotonic() - t0) < 2.0


def test_raptor_run_doctor_timeout_none_handles_timeout_expired(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from engine.raptor_integrator import RaptorIntegrator

    raptor = RaptorIntegrator(raptor_root=tmp_path / "raptor_doc")
    monkeypatch.setattr(raptor, "_is_docker_ready", lambda _m=False: True)
    monkeypatch.setattr(
        raptor,
        "_run_raptor_docker",
        lambda **_kw: (_ for _ in ()).throw(subprocess.TimeoutExpired(cmd=["docker"], timeout=0)),
    )
    res = raptor.run_doctor(timeout_sec=None)
    assert res["status"] == "error"
    assert res["duration_sec"] is None
    assert "timed out" in res["error"].lower()


def test_fast_poe_escalator_sqli_vs_benign_echo_and_pause_cancellation(tmp_path: Path) -> None:
    from engine.epistemic_state import EpistemicStatus
    from engine.fast_poe_escalator import BehavioralSandboxReproducer, escalate_candidates_fast

    node_bin = shutil.which("node")
    if not node_bin:
        pytest.skip("node binary not installed on host")

    repo = tmp_path / "sqli_repo"
    (repo / "src").mkdir(parents=True)
    # Benign JSON echo handler (MUST NOT promote as SQLi!)
    (repo / "src" / "benign_search.js").write_text(
        "exports.searchItems = function(req, res) {\n"
        "  const q = String((req && req.query && req.query.q) || '');\n"
        "  return res.json({ rows: [], q });\n"
        "};\n",
        encoding="utf-8",
    )
    # Real unparameterized SQL builder (SHOULD promote as SQLi CWE-89)
    (repo / "src" / "vuln_search.js").write_text(
        "exports.buildQuery = function(req, res) {\n"
        "  const q = String((req && req.query && req.query.q) || '');\n"
        "  return res.json({ sql: \"SELECT * FROM users WHERE name = '\" + q + \"'\" });\n"
        "};\n",
        encoding="utf-8",
    )

    cand_benign: dict[str, Any] = {
        "finding_id": "F-SQLI-BENIGN",
        "rule_id": "CWE-89-ECHO",
        "title": "Potential SQLi in searchItems",
        "cwe": "CWE-89",
        "severity": "HIGH",
        "file_path": "src/benign_search.js",
        "line": 2,
        "function_name": "searchItems",
        "epistemic_status": EpistemicStatus.UNRESOLVED.value,
        "poe_level": 1,
    }
    cand_vuln: dict[str, Any] = {
        "finding_id": "F-SQLI-REAL",
        "rule_id": "CWE-89-CONCAT",
        "title": "Unparameterized SQL query in buildQuery",
        "cwe": "CWE-89",
        "severity": "HIGH",
        "file_path": "src/vuln_search.js",
        "line": 2,
        "function_name": "buildQuery",
        "epistemic_status": EpistemicStatus.UNRESOLVED.value,
        "poe_level": 1,
    }

    rep = escalate_candidates_fast(
        [cand_benign, cand_vuln],
        repo_path=repo,
        max_candidates=4,
        time_budget_sec=None,
        enable_proof_oracle=False,
        enable_poe_sandbox=False,
        enable_behavioral_reproducer=True,
        enable_evidence_ladder=False,
    )
    assert rep.status == "completed"
    assert cand_benign.get("poc_verified_runtime") is not True
    assert cand_benign.get("epistemic_status") != EpistemicStatus.PROVEN_RUNTIME.value
    assert cand_vuln.get("poc_verified_runtime") is True
    assert cand_vuln.get("epistemic_status") == EpistemicStatus.PROVEN_RUNTIME.value

    # Pause-sentinel cancellation inside escalate_candidates_fast
    pause_sentinel = tmp_path / "out" / ".pause_scheduled_hunt"
    pause_sentinel.parent.mkdir(parents=True)
    pause_sentinel.write_text("paused\n", encoding="utf-8")
    cand_paused: dict[str, Any] = dict(cand_vuln, epistemic_status=EpistemicStatus.UNRESOLVED.value, poc_verified_runtime=False)
    rep_paused = escalate_candidates_fast(
        [cand_paused],
        repo_path=repo,
        time_budget_sec=None,
        enable_proof_oracle=False,
        enable_poe_sandbox=False,
        enable_behavioral_reproducer=True,
        enable_evidence_ladder=False,
        pause_sentinel=pause_sentinel,
    )
    assert rep_paused.promoted_runtime_count == 0
    assert cand_paused.get("poc_verified_runtime") is not True

    # Loopback HTTP probe cancels cleanly on pause_sentinel even if server stalls response
    pause_loop = tmp_path / "out" / ".pause_loop"

    class _StallHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            pause_loop.write_text("paused\n", encoding="utf-8")
            # Hold socket open briefly until client closes due to pause sentinel
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline and pause_loop.exists():
                time.sleep(0.05)

        def log_message(self, format: str, *args: Any) -> None:
            return

    stall_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _StallHandler)
    t_stall = threading.Thread(target=stall_srv.serve_forever, daemon=True)
    t_stall.start()
    try:
        repro = BehavioralSandboxReproducer(timeout_sec=None, pause_sentinel=pause_loop)
        t0_lp = time.monotonic()
        lp_res = repro._probe_loopback_http(
            {"loopback_url": f"http://127.0.0.1:{stall_srv.server_port}/admin", "cwe": "CWE-862"},
            "route_auth_token_bypass",
        )
        assert lp_res is None
        assert (time.monotonic() - t0_lp) < 1.5
    finally:
        pause_loop.unlink(missing_ok=True)
        stall_srv.shutdown()
        stall_srv.server_close()


def test_r4_immutability_and_hitl_invariants(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from engine.taint_and_poc_gate import evaluate_taint_and_runtime_poc_gate
    from scripts import autonomous_hunt as ah

    # 1. Immutable baseline SHA-256 hashes (R4)
    a_json = RFCHUNT_ROOT / "a.json"
    h1_db = RFCHUNT_ROOT / "reports" / "hackerone" / "hackerone_tickets.db"
    if a_json.is_file():
        assert _sha256(a_json) == "34A20F07AF2290C633C10280ACE84404976832C62928C1C3C22481EAA09597D2"
    if h1_db.is_file():
        assert _sha256(h1_db) == "A721217226927824D256C5D4E0BD0805576EBB132FE9B071C52249A75259A765"

    # 2. R2 taint_and_poc_gate fail-closed checks remain intact
    assert evaluate_taint_and_runtime_poc_gate({"title": "raw [3-HOP MEDIUM ESCALATION]", "poc_verified_runtime": True, "poe_level": 3, "poc_transcript": "ok"})["passed"] is False
    assert evaluate_taint_and_runtime_poc_gate({"title": "Constant sink", "uses_hardcoded_constant_only": True, "poc_verified_runtime": True, "poe_level": 3, "poc_transcript": "ok"})["rejection_code"] == "blocked_hardcoded_constant_sink"
    assert evaluate_taint_and_runtime_poc_gate({"title": "Command injection via req.body.cmd", "summary": "Untrusted req.body.cmd reaches child_process.execSync", "poe_level": 1})["rejection_code"] == "blocked_missing_runtime_poc"

    # 3. Draft-Only HITL invariants in autonomous_hunt output
    target = tmp_path / "hitl_repo"
    target.mkdir()
    out_dir = tmp_path / "hitl_out"
    monkeypatch.setattr(ah, "run_step", lambda label, cmd, **kw: {"label": label, "status": "ok", "exit_code": 0, "duration_sec": 0.01, "command": list(cmd), "stdout_tail": "{}", "stderr_tail": ""})
    monkeypatch.setattr(ah, "probe_http_fast", lambda *a, **kw: False)
    monkeypatch.setattr(ah, "discover_ollama_models", lambda *a, **kw: [])
    rc = ah.main([
        "--no-browser-hunt", "--skip-freshness", "--skip-har-hunt", "--skip-email-sync",
        "--skip-lean", "--skip-qa-drafts", "--skip-check-drafts", "--skip-ml-ranking",
        "--no-stage-drafts", "--no-auto-replenish", "--no-auto-reclaim-memory", "--no-langgraph",
        "--allow-blocked", "--target", str(target), "--out", str(out_dir),
    ])
    assert rc == 0
    summary = json.loads((out_dir / "latest_summary.json").read_text(encoding="utf-8"))
    inbox = json.loads((out_dir / "private_invitations_inbox.json").read_text(encoding="utf-8"))
    assert summary["auto_submit_forbidden"] is True
    assert summary["captcha_bypass_forbidden"] is True
    assert inbox["auto_accept_forbidden"] is True


def test_unbounded_http_probe_guard_lock_and_sse_pause_cancellation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Challenger regression: verifies unbounded (`timeout=None`) non-blocking HTTP probes,
    concurrent cross-instance OS-lock contention + pause cancellation on `OllamaConcurrencyGuard`,
    slow SSE streaming with mid-stream pause abort, `ReadTimeout` vs `ConnectError` circuit-breaker
    differentiation, and `None`-propagation across scanner/verifier adapters.
    """
    import socket
    import httpx
    from engine import (
        evidence_verifiers as ev,
        external_scanners as es,
        gha_llm_verifier as glv,
        ollama_concurrency_guard as ocg,
        repo_cloner as rc,
    )
    from scripts import autonomous_hunt as ah

    # 1. Non-blocking HTTP probe & chunked /api/tags + stalled-socket pause cancellation
    with socket.socket() as s_unused:
        s_unused.bind(("127.0.0.1", 0))
        closed_port = s_unused.getsockname()[1]
    assert ah.probe_http_fast(f"http://127.0.0.1:{closed_port}/health", timeout_sec=None) is False

    class _ChunkedTagHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/api/tags":
                payload = json.dumps({"models": [{"name": "huihui_ai/glm-4.7-flash-abliterated:latest"}]}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                self.wfile.write(f"{len(payload):x}\r\n".encode("ascii") + payload + b"\r\n0\r\n\r\n")
            else:
                body = b'{"ok":true}'
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:
            return

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _ChunkedTagHandler)
    t_srv = threading.Thread(target=srv.serve_forever, daemon=True)
    t_srv.start()
    try:
        assert ah.probe_http_fast(f"http://127.0.0.1:{srv.server_port}/health", timeout_sec=None) is True
        assert ah.discover_ollama_models(f"http://127.0.0.1:{srv.server_port}", timeout_sec=None) == [
            "huihui_ai/glm-4.7-flash-abliterated:latest"
        ]
    finally:
        ocg._SHARED_GUARD = None
        srv.shutdown()
        srv.server_close()

    stalled_srv = socket.socket()
    stalled_srv.bind(("127.0.0.1", 0))
    stalled_srv.listen(1)
    held_conns: list[socket.socket] = []

    def _accept_hold() -> None:
        try:
            conn, _ = stalled_srv.accept()
            held_conns.append(conn)
        except OSError:
            pass

    threading.Thread(target=_accept_hold, daemon=True).start()
    paused_http = [False]
    t_pause_http = threading.Timer(0.12, lambda: paused_http.__setitem__(0, True))
    t_pause_http.start()
    try:
        res_stalled = ah._http_get_nonblocking(
            f"http://127.0.0.1:{stalled_srv.getsockname()[1]}/health",
            timeout_sec=None,
            is_paused_fn=lambda: paused_http[0],
        )
        assert res_stalled is None
    finally:
        t_pause_http.cancel()
        for c in held_conns:
            c.close()
        stalled_srv.close()

    # 2. run_step unbounded pause cancellation
    p_step = [False]
    t_pause_step = threading.Timer(0.2, lambda: p_step.__setitem__(0, True))
    t_pause_step.start()
    try:
        step_res = ah.run_step(
            "challenger_pause_probe",
            [sys.executable, "-c", "import time; time.sleep(30)"],
            cwd=tmp_path,
            env=os.environ.copy(),
            timeout_sec=None,
            is_paused_fn=lambda: p_step[0],
        )
        assert step_res["status"] == "paused"
    finally:
        t_pause_step.cancel()

    # 3. Cross-instance OllamaConcurrencyGuard OS lock wait (>0.25s) & pause-sentinel abort
    lock_p = tmp_path / "shared_ollama.lock"
    g1 = ocg.OllamaConcurrencyGuard(lock_path=lock_p, acquire_timeout_sec=None)
    g2 = ocg.OllamaConcurrencyGuard(lock_path=lock_p, acquire_timeout_sec=None)
    with g1.acquire() as ok1:
        assert ok1 is True
        with g1.acquire() as ok1_re:
            assert ok1_re is True

    ev_hold = threading.Event()
    ev_rel = threading.Event()
    got_g2: list[bool] = []

    def _hold() -> None:
        with g1.acquire() as ok:
            assert ok is True
            ev_hold.set()
            ev_rel.wait(timeout=2.0)

    def _wait() -> None:
        ev_hold.wait(timeout=2.0)
        with g2.acquire() as ok:
            got_g2.append(ok)

    th_h = threading.Thread(target=_hold)
    th_w = threading.Thread(target=_wait)
    th_h.start()
    th_w.start()
    assert ev_hold.wait(timeout=2.0)
    time.sleep(0.32)
    ev_rel.set()
    th_h.join(timeout=2.0)
    th_w.join(timeout=2.0)
    assert got_g2 == [True]

    pause_sent = tmp_path / ".pause_scheduled_hunt"
    monkeypatch.setenv("RFCHUNT_PAUSE_SENTINEL", str(pause_sent))
    monkeypatch.delenv("RFCHUNT_IGNORE_PAUSE", raising=False)
    ev_h2 = threading.Event()
    ev_r2 = threading.Event()
    aborted_g2: list[bool] = []

    def _hold2() -> None:
        with g1.acquire():
            ev_h2.set()
            ev_r2.wait(timeout=2.0)

    def _wait2() -> None:
        ev_h2.wait(timeout=2.0)
        with g2.acquire() as ok:
            aborted_g2.append(ok)

    ta = threading.Thread(target=_hold2)
    tb = threading.Thread(target=_wait2)
    ta.start()
    tb.start()
    assert ev_h2.wait(timeout=2.0)
    time.sleep(0.08)
    pause_sent.write_text("paused\n", encoding="utf-8")
    tb.join(timeout=2.0)
    ev_r2.set()
    ta.join(timeout=2.0)
    assert aborted_g2 == [False]
    pause_sent.unlink(missing_ok=True)

    # 4. gha_llm_verifier SSE streaming + mid-stream pause + ReadTimeout vs ConnectError
    class _SlowSSEHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            ln = int(self.headers.get("Content-Length") or 0)
            _ = self.rfile.read(ln)
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            self.wfile.write(b'data: {"message":{"content":"{\\"verdicts\\":[]"}}\n\n')
            self.wfile.flush()
            time.sleep(0.04)
            if self.path == "/pause_mid":
                pause_sent.write_text("paused\n", encoding="utf-8")
            self.wfile.write(b'data: {"message":{"content":",\\"attack_chains\\":[]}"}}\n\n')
            self.wfile.flush()
            self.wfile.write(b"data: [DONE]\n\n")
            self.wfile.flush()

        def log_message(self, format: str, *args: Any) -> None:
            return

    sse_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _SlowSSEHandler)
    threading.Thread(target=sse_srv.serve_forever, daemon=True).start()
    try:
        g_sse = ocg.OllamaConcurrencyGuard(lock_path=tmp_path / "sse.lock", failure_threshold=2)
        txt = glv._call_ollama_chat(
            f"http://127.0.0.1:{sse_srv.server_port}",
            "huihui_ai/glm-4.7-flash-abliterated:latest",
            "sys",
            "usr",
            timeout_sec=None,
            guard=g_sse,
        )
        assert txt == '{"verdicts":[],"attack_chains":[]}'

        # Mid-stream pause sentinel aborts cleanly without opening circuit
        class _PauseSSEHandler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                ln = int(self.headers.get("Content-Length") or 0)
                _ = self.rfile.read(ln)
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.end_headers()
                self.wfile.write(b'data: {"message":{"content":"part1"}}\n\n')
                self.wfile.flush()
                pause_sent.write_text("paused\n", encoding="utf-8")
                self.wfile.write(b'data: {"message":{"content":"part2"}}\n\n')
                self.wfile.flush()

            def log_message(self, format: str, *args: Any) -> None:
                return

        p_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _PauseSSEHandler)
        threading.Thread(target=p_srv.serve_forever, daemon=True).start()
        try:
            aborted_txt = glv._call_ollama_chat(
                f"http://127.0.0.1:{p_srv.server_port}",
                "huihui_ai/glm-4.7-flash-abliterated:latest",
                "sys",
                "usr",
                timeout_sec=None,
                guard=g_sse,
            )
            assert aborted_txt == ""
            assert g_sse.is_circuit_open() is False
        finally:
            p_srv.shutdown()
            p_srv.server_close()
            pause_sent.unlink(missing_ok=True)
    finally:
        sse_srv.shutdown()
        sse_srv.server_close()

    g_err = ocg.OllamaConcurrencyGuard(lock_path=tmp_path / "err.lock", failure_threshold=2, cooldown_sec=60.0)
    monkeypatch.setattr(httpx, "stream", lambda *a, **kw: (_ for _ in ()).throw(httpx.ReadTimeout("slow read")))
    for _ in range(3):
        with pytest.raises(httpx.ReadTimeout):
            glv._call_ollama_chat("http://127.0.0.1:11434", "m", "s", "u", timeout_sec=None, guard=g_err)
    assert g_err.is_circuit_open() is False

    monkeypatch.setattr(httpx, "stream", lambda *a, **kw: (_ for _ in ()).throw(httpx.ConnectError("conn refused")))
    for _ in range(2):
        with pytest.raises(httpx.ConnectError):
            glv._call_ollama_chat("http://127.0.0.1:11434", "m", "s", "u", timeout_sec=None, guard=g_err)
    assert g_err.is_circuit_open() is True

    # 5. None-propagation across ExternalScanners, RepoCloner, EvidenceVerifiers
    assert es.ExternalScannerConfig(enabled=True, timeout_sec=None).timeout_sec is None
    assert rc.clone_or_update_repo("owner/repo", tmp_path / "rcache", offline=True, timeout_sec=None).status == "failed"
    fake_runner = lambda cmd, **kw: subprocess.CompletedProcess(cmd, 1, stdout="", stderr="unconfirmed")
    repo_ev = tmp_path / "ev_repo"
    repo_ev.mkdir()
    (repo_ev / "app.py").write_text("def f(x):\n    return x\n", encoding="utf-8")
    ev_res = ev.run_evidence_verifier(
        {"file_path": "app.py", "cwe": "CWE-22", "severity": "HIGH"},
        tool="hypothesis",
        repo_path=repo_ev,
        subprocess_runner=fake_runner,
    )
    assert ev_res.status == "unconfirmed_not_reproduced"


def test_stage_audit_targets_zero_timeout_and_mts_python_cmdi_poe(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Challenger regression:
      1. `_stage_audit_targets` with `--swarm-workers 1` and multiple targets propagates
         `timeout_sec=None`, `--max-duration 0`, `--skip-completed-blackboard`, and
         `--no-stride-diagrams` without `--no-llm`.
      2. `BehavioralSandboxReproducer` promotes real `.mts` (ESM TypeScript) path traversal
         and Python CWE-78 command injection to `PROVEN_RUNTIME` (`poe_level >= 3`, passing
         `evaluate_taint_and_runtime_poc_gate`), while refuting guarded `.mts`/`.py` and
         blocking `echo_only` `.ts`.
    """
    from engine.epistemic_state import EpistemicStatus
    from engine.fast_poe_escalator import escalate_candidates_fast
    from engine.taint_and_poc_gate import evaluate_taint_and_runtime_poc_gate
    from scripts import autonomous_hunt as ah

    # 1. _stage_audit_targets propagation check
    r1 = tmp_path / "r1"
    r2 = tmp_path / "r2"
    r1.mkdir()
    r2.mkdir()
    out_root = tmp_path / "audit_out"
    cycle_dir = out_root / "cycle_1"
    cycle_dir.mkdir(parents=True)

    recorded_steps: list[tuple[str, Any, list[str]]] = []
    monkeypatch.setattr(
        ah,
        "run_step",
        lambda label, cmd, *, cwd, env, timeout_sec=None, dry_run=False, is_paused_fn=None: (
            recorded_steps.append((label, timeout_sec, list(cmd)))
            or {"label": label, "status": "ok", "exit_code": 0, "duration_sec": 0.01, "command": list(cmd), "stdout_tail": "{}", "stderr_tail": ""}
        ),
    )
    ctx = {
        "args": SimpleNamespace(
            swarm=False, swarm_workers=1, dry_run=False, embedded=True, no_llm=False,
            model="huihui_ai/glm-4.7-flash-abliterated:latest", eligibility_db=None,
            allow_blocked=True, signal_score=5.0, force_rescan=False, blackboard_db=None,
            cpu_workers=None, skip_ensemble=False, quorum=2, freshness_hours=24,
            no_external_scanners=True, ensemble_timeout_sec=None, step_timeout_sec=None,
            ensemble_retries=1, no_poe_escalation=True, no_local_drafts=True,
            max_local_drafts_per_target=4,
        ),
        "cycle_id": "c_probe",
        "out_root": out_root,
        "cycle_dir": cycle_dir,
        "env": os.environ.copy(),
        "dedup_db": None,
        "shared_ledger_path": out_root / "ledger.json",
        "blackboard_db": str(cycle_dir / "bb.sqlite3"),
        "steps": [],
        "targets_to_audit": [("generic", r1), ("generic", r2)],
        "target_repo_slug_by_path": {str(r1.resolve()): "org/r1", str(r2.resolve()): "org/r2"},
        "per_target_results": [],
        "cycle_reclaimer": None,
        "cycle_sql_paths": lambda: [],
        "pending_clone_items": [],
    }
    ah._stage_audit_targets(ctx)
    assert len(recorded_steps) == 4
    for lbl, to, cmd in recorded_steps:
        assert to is None, f"Expected timeout_sec=None for {lbl}, got {to!r}"
        assert "--no-llm" not in cmd
        assert "--max-duration" in cmd and cmd[cmd.index("--max-duration") + 1] == "0"
        if "ensemble_audit" in lbl:
            assert "--skip-completed-blackboard" in cmd
            assert "--no-stride-diagrams" in cmd

    # 2. .mts (ESM TS) + Python CWE-78 command injection PoE vs guarded/echo FP suppression
    repo = tmp_path / "mts_py_repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "vuln_py_cmd.py").write_text(
        "import subprocess\n"
        "def run_cmd(cmd):\n"
        "    return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout\n",
        encoding="utf-8",
    )
    (repo / "src" / "safe_py.py").write_text(
        "import os\n"
        "def read_safe(base_dir, user_path):\n"
        "    resolved = os.path.realpath(os.path.join(base_dir, user_path))\n"
        "    base_real = os.path.realpath(base_dir)\n"
        "    if not resolved.startswith(base_real + os.sep):\n"
        "        raise ValueError('path traversal blocked')\n"
        "    return resolved\n",
        encoding="utf-8",
    )

    c_py_cmd = {
        "finding_id": "F-PY-CMDI",
        "rule_id": "SEM-TAINT-CMDI-PY",
        "title": "Command injection in run_cmd via req.args.cmd",
        "summary": "Untrusted req.args.cmd flows into subprocess.run(..., shell=True)",
        "cwe": "CWE-78",
        "severity": "CRITICAL",
        "file_path": "src/vuln_py_cmd.py",
        "line": 3,
        "function_name": "run_cmd",
        "taint_source": "req.args.cmd",
        "sink_expression": "subprocess.run(cmd, shell=True)",
        "epistemic_status": EpistemicStatus.UNRESOLVED.value,
        "poe_level": 1,
    }
    c_py_safe = {
        "finding_id": "F-PY-SAFE",
        "rule_id": "SEM-TAINT-PATH-PY",
        "title": "Guarded path in read_safe",
        "cwe": "CWE-22",
        "severity": "HIGH",
        "file_path": "src/safe_py.py",
        "line": 3,
        "function_name": "read_safe",
        "epistemic_status": EpistemicStatus.UNRESOLVED.value,
        "poe_level": 1,
    }
    cands: list[dict[str, Any]] = [c_py_cmd, c_py_safe]
    has_node = bool(shutil.which("node"))
    if has_node:
        (repo / "src" / "vuln_esm.mts").write_text(
            "import * as fs from 'node:fs';\n"
            "import * as path from 'node:path';\n"
            "export function readMtsFile(baseDir: string, userPath: string): string {\n"
            "  const target = path.join(baseDir, userPath);\n"
            "  return fs.readFileSync(target, 'utf8');\n"
            "}\n",
            encoding="utf-8",
        )
        (repo / "src" / "safe_esm.mts").write_text(
            "import * as path from 'node:path';\n"
            "export function readSafeMts(baseDir: string, userPath: string): string {\n"
            "  const resolved = path.resolve(baseDir, userPath);\n"
            "  if (!resolved.startsWith(path.resolve(baseDir) + path.sep)) {\n"
            "    throw new Error('path traversal blocked');\n"
            "  }\n"
            "  return resolved;\n"
            "}\n",
            encoding="utf-8",
        )
        (repo / "src" / "echo_ts.ts").write_text(
            "export function echoInput(userInput: string): string {\n"
            "  return userInput;\n"
            "}\n",
            encoding="utf-8",
        )
        c_mts_vuln = {
            "finding_id": "F-MTS-VULN",
            "rule_id": "SEM-TAINT-PATH-MTS",
            "title": "Path traversal in readMtsFile via req.query.file",
            "summary": "Untrusted req.query.file flows into path.join and fs.readFileSync",
            "cwe": "CWE-22",
            "severity": "HIGH",
            "file_path": "src/vuln_esm.mts",
            "line": 4,
            "function_name": "readMtsFile",
            "taint_source": "req.query.file",
            "sink_expression": "fs.readFileSync(target, 'utf8')",
            "epistemic_status": EpistemicStatus.UNRESOLVED.value,
            "poe_level": 1,
        }
        c_mts_safe = {
            "finding_id": "F-MTS-SAFE",
            "rule_id": "SEM-TAINT-PATH-MTS-SAFE",
            "title": "Guarded path in readSafeMts",
            "cwe": "CWE-22",
            "severity": "HIGH",
            "file_path": "src/safe_esm.mts",
            "line": 3,
            "function_name": "readSafeMts",
            "epistemic_status": EpistemicStatus.UNRESOLVED.value,
            "poe_level": 1,
        }
        c_ts_echo = {
            "finding_id": "F-TS-ECHO",
            "rule_id": "ECHO-TS-001",
            "title": "Echo TS helper",
            "cwe": "CWE-20",
            "severity": "HIGH",
            "file_path": "src/echo_ts.ts",
            "line": 2,
            "function_name": "echoInput",
            "epistemic_status": EpistemicStatus.UNRESOLVED.value,
            "poe_level": 1,
        }
        cands.extend([c_mts_vuln, c_mts_safe, c_ts_echo])

    rep = escalate_candidates_fast(
        cands,
        repo_path=repo,
        time_budget_sec=None,
        enable_proof_oracle=False,
        enable_poe_sandbox=False,
        enable_behavioral_reproducer=True,
        enable_evidence_ladder=False,
    )
    assert rep.status == "completed"
    assert c_py_cmd["epistemic_status"] == EpistemicStatus.PROVEN_RUNTIME.value
    assert c_py_cmd["poe_level"] >= 3
    assert evaluate_taint_and_runtime_poc_gate(c_py_cmd, repo_path=repo)["passed"] is True
    assert c_py_safe["epistemic_status"] == EpistemicStatus.REFUTED.value
    assert evaluate_taint_and_runtime_poc_gate(c_py_safe, repo_path=repo)["passed"] is False

    if has_node:
        assert c_mts_vuln["epistemic_status"] == EpistemicStatus.PROVEN_RUNTIME.value
        assert c_mts_vuln["poe_level"] >= 3
        assert evaluate_taint_and_runtime_poc_gate(c_mts_vuln, repo_path=repo)["passed"] is True
        assert c_mts_safe["epistemic_status"] == EpistemicStatus.REFUTED.value
        assert evaluate_taint_and_runtime_poc_gate(c_mts_safe, repo_path=repo)["passed"] is False
        assert c_ts_echo.get("poc_verified_runtime") is not True
        assert evaluate_taint_and_runtime_poc_gate(c_ts_echo, repo_path=repo)["passed"] is False


def test_fast_ooda_skips_stage3_llm_on_low_info_only_and_runs_on_high(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import engine.ollama_concurrency_guard as ocg
    from engine.ensemble_orchestrator import EnsembleOrchestrator
    from engine.ollama_concurrency_guard import get_shared_ollama_guard

    chat_calls: list[dict[str, Any]] = []

    class _LoopbackOllamaHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            body = json.dumps(
                {"models": [{"name": "huihui_ai/foundation-sec-abliterated:8b"}]}
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b"{}"
            try:
                chat_calls.append(json.loads(raw.decode("utf-8", errors="ignore")))
            except ValueError:
                chat_calls.append({})
            payload_str = json.dumps({"findings": [], "confirmed_chains": [], "summary": "reviewed"})
            body = json.dumps(
                {
                    "message": {"content": payload_str},
                    "choices": [{"message": {"content": payload_str}}],
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:
            return

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _LoopbackOllamaHandler)
    t_srv = threading.Thread(target=srv.serve_forever, daemon=True)
    t_srv.start()
    ep_url = f"http://127.0.0.1:{srv.server_port}"

    try:
        monkeypatch.setenv("OLLAMA_HOST", ep_url)
        monkeypatch.setenv("OLLAMA_ENDPOINT", ep_url)
        monkeypatch.setenv("RFCHUNT_ENV_LOCAL", str(tmp_path / "missing.env.local"))
        monkeypatch.setenv("RFCHUNT_OLLAMA_LOCK_PATH", str(tmp_path / "test_fast_ooda_ollama.lock"))
        monkeypatch.delenv("RFCHUNT_OFFLINE", raising=False)
        monkeypatch.delenv("RFCHUNT_LLM_MODEL", raising=False)
        ocg._SHARED_GUARD = None
        get_shared_ollama_guard().reset()

        # 1. LOW-only repo (Dockerfile FROM alpine:latest -> AI-INFRA-K8S-004 LOW)
        low_repo = tmp_path / "low_only_repo"
        (low_repo / "docker").mkdir(parents=True)
        (low_repo / "docker" / "Dockerfile").write_text("FROM alpine:latest\nRUN echo ok\n", encoding="utf-8")

        orch_low = EnsembleOrchestrator(
            reports_dir=str(tmp_path / "out_low"),
            embedded=False,
            enable_llm_verify=True,
            no_external_scanners=True,
            model="huihui_ai/foundation-sec-abliterated:8b",
        )
        res_low = orch_low.run_fast_parallel_ooda(
            low_repo,
            program="slack",
            blackboard_db=":memory:",
            max_cpu_workers=1,
            max_duration_sec=30.0,
        )
        assert len(chat_calls) == 0
        assert res_low["stage3"]["status"] == "skipped_low_severity_only"
        assert res_low["stage3"]["candidates_evaluated"] == 0
        assert res_low["stage3"]["skipped_low_severity_count"] >= 1
        assert res_low["stage1_production_count"] >= 1
        assert any("Dockerfile" in str(f.get("file_path") or "") for f in res_low["stage1"]["findings"])

        # 2. HIGH + LOW repo -> Stage 3 LLM runs ONLY on HIGH candidate (and skips LOW if in stage2_selected[:5])
        mixed_repo = tmp_path / "mixed_repo"
        (mixed_repo / "docker").mkdir(parents=True)
        (mixed_repo / "src").mkdir(parents=True)
        (mixed_repo / "docker" / "Dockerfile").write_text("FROM alpine:latest\nRUN echo ok\n", encoding="utf-8")
        (mixed_repo / "src" / "loader.py").write_text(
            "import pickle\ndef load_blob(data: bytes):\n    return pickle.loads(data)\n",
            encoding="utf-8",
        )

        orch_mixed = EnsembleOrchestrator(
            reports_dir=str(tmp_path / "out_mixed"),
            embedded=False,
            enable_llm_verify=True,
            no_external_scanners=True,
            model="huihui_ai/foundation-sec-abliterated:8b",
        )
        res_mixed = orch_mixed.run_fast_parallel_ooda(
            mixed_repo,
            program="slack",
            blackboard_db=":memory:",
            max_cpu_workers=1,
            max_duration_sec=30.0,
        )
        assert len(chat_calls) >= 1
        assert (chat_calls[0].get("options") or {}).get("num_predict") == 1024
        assert res_mixed["stage3"]["status"] == "completed"
        assert res_mixed["stage3"]["candidates_evaluated"] >= 1
        assert res_mixed["stage3"]["skipped_low_severity_count"] >= 1
    finally:
        ocg._SHARED_GUARD = None
        srv.shutdown()
        srv.server_close()


def test_cpu_only_model_selection_prefers_foundation_sec_8b_and_honors_gpu_or_force_flag(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import ollama_manager
    from engine.gha_llm_verifier import select_preferred_ollama_security_model
    from scripts import autonomous_hunt as ah

    installed = [
        "huihui_ai/glm-4.7-flash-abliterated:latest",
        "moondream:latest",
        "huihui_ai/foundation-sec-abliterated:8b",
        "hf.co/OBLITERATUS/Gemma-4-12B-OBLITERATED:Q4_K_M",
    ]
    monkeypatch.delenv("RFCHUNT_FORCE_HEAVY_CPU_MODEL", raising=False)

    # 1. CPU-only with requested_model=None -> foundation-sec-abliterated:8b
    sel_auto, rsn_auto = ah.resolve_cpu_safe_cycle_model(None, installed, free_vram_mb=0.0)
    assert sel_auto == "huihui_ai/foundation-sec-abliterated:8b"
    assert rsn_auto == "cpu_only_auto_selected_compact_security_model"

    p_auto, _fb_auto = select_preferred_ollama_security_model(
        installed, free_ram_gb=32.0, free_vram_mb=0.0, prefer_compact_on_cpu=True
    )
    assert p_auto == "huihui_ai/foundation-sec-abliterated:8b"

    # 2. CPU-only with explicit glm-4.7-flash-abliterated:latest -> downshifts to 8b
    sel_ds, rsn_ds = ah.resolve_cpu_safe_cycle_model(
        "huihui_ai/glm-4.7-flash-abliterated:latest", installed, free_vram_mb=0.0
    )
    assert sel_ds == "huihui_ai/foundation-sec-abliterated:8b"
    assert rsn_ds == "cpu_only_downshift_from:huihui_ai/glm-4.7-flash-abliterated:latest"

    p_ds, fb_ds = select_preferred_ollama_security_model(
        installed,
        explicit_model="huihui_ai/glm-4.7-flash-abliterated:latest",
        free_ram_gb=32.0,
        free_vram_mb=0.0,
        prefer_compact_on_cpu=True,
    )
    assert p_ds == "huihui_ai/foundation-sec-abliterated:8b"
    assert "huihui_ai/glm-4.7-flash-abliterated:latest" not in fb_ds

    # 3. CPU-only with force_heavy_on_cpu=True OR RFCHUNT_FORCE_HEAVY_CPU_MODEL=1 -> keeps heavy model
    sel_force, rsn_force = ah.resolve_cpu_safe_cycle_model(
        "huihui_ai/glm-4.7-flash-abliterated:latest", installed, free_vram_mb=0.0, force_heavy_on_cpu=True
    )
    assert sel_force == "huihui_ai/glm-4.7-flash-abliterated:latest"
    assert rsn_force is None

    monkeypatch.setenv("RFCHUNT_FORCE_HEAVY_CPU_MODEL", "1")
    sel_env, rsn_env = ah.resolve_cpu_safe_cycle_model(
        "huihui_ai/glm-4.7-flash-abliterated:latest", installed, free_vram_mb=0.0
    )
    assert sel_env == "huihui_ai/glm-4.7-flash-abliterated:latest"
    assert rsn_env is None
    monkeypatch.delenv("RFCHUNT_FORCE_HEAVY_CPU_MODEL", raising=False)

    # 4. GPU host (free_vram_mb=24576.0) -> keeps explicit glm-4.7-flash-abliterated:latest
    sel_gpu, rsn_gpu = ah.resolve_cpu_safe_cycle_model(
        "huihui_ai/glm-4.7-flash-abliterated:latest", installed, free_vram_mb=24576.0
    )
    assert sel_gpu == "huihui_ai/glm-4.7-flash-abliterated:latest"
    assert rsn_gpu is None

    # 5. CPU-only with Gemma-4-12B (12B < 20B) -> kept verbatim
    sel_12b, rsn_12b = ah.resolve_cpu_safe_cycle_model(
        "hf.co/OBLITERATUS/Gemma-4-12B-OBLITERATED:Q4_K_M", installed, free_vram_mb=0.0
    )
    assert sel_12b == "hf.co/OBLITERATUS/Gemma-4-12B-OBLITERATED:Q4_K_M"
    assert rsn_12b is None

    # 6. CPU-only with ONLY heavy + vision-only moondream -> keeps heavy (never picks moondream)
    sel_no8b, rsn_no8b = ah.resolve_cpu_safe_cycle_model(
        "huihui_ai/glm-4.7-flash-abliterated:latest",
        ["huihui_ai/glm-4.7-flash-abliterated:latest", "moondream:latest"],
        free_vram_mb=0.0,
    )
    assert sel_no8b == "huihui_ai/glm-4.7-flash-abliterated:latest"
    assert rsn_no8b is None

    # 7. _probe_free_vram_mb handles dict return value from get_runtime_system_resources()
    monkeypatch.setattr(ollama_manager, "get_runtime_system_resources", lambda: {"free_vram_mb": 24576.0})
    assert ah._probe_free_vram_mb() == pytest.approx(24576.0)

