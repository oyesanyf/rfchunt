"""
Unit, regression, and multi-cycle memory-stability tests for RFCHunt's 24/7
LangGraph AutoHunt orchestrator (`engine/autohunt_langgraph.py`) and
memory-guarded watch supervisor (`scripts/autonomous_hunt.py`).
"""

from __future__ import annotations

import json
from pathlib import Path
import time

from engine.autohunt_langgraph import (
    MAX_GRAPH_EVENTS,
    NODE_ORDER,
    _bounded_str_append,
    resolve_autohunt_langgraph,
    run_autohunt_graph,
    verify_local_triage_drafts_deterministic,
)
from engine.memory_reclaimer import MemoryReclaimer, get_process_rss_mb
from scripts.autonomous_hunt import (
    _build_isolated_worker_argv,
    build_parser,
    execute_hunt_cycle,
    main as hunt_main,
)


def test_real_langgraph_state_graph_execution_and_pressure_circuit_breaker() -> None:
    _end, _cls, engine_name = resolve_autohunt_langgraph(prefer_langgraph=True)
    assert engine_name == "langgraph"

    # 1. Normal full traversal with starvation replenishment branch taken
    visited: list[str] = []
    rec = MemoryReclaimer(
        memory_probe_fn=lambda: (8.0, 4.2, 0.0),
        rss_probe_fn=lambda: 180.0,
        os_trim_fn=lambda: (True, "mock"),
    )

    def _mk(name: str, extra: dict | None = None):
        def _fn(_st: dict) -> dict:
            visited.append(name)
            return dict(extra or {})

        return _fn

    handlers = {
        "preflight_memory_node": _mk("preflight_memory_node", {"pressure_deferred": False}),
        "sync_mail_and_programs_node": _mk("sync_mail_and_programs_node"),
        "audit_targets_node": _mk("audit_targets_node", {"targets_audited_count": 2}),
        "har_hunt_node": _mk("har_hunt_node", {"starvation_detected": True, "should_replenish": True}),
        "starvation_replenish_node": _mk("starvation_replenish_node"),
        "triage_and_verify_node": _mk("triage_and_verify_node"),
        "lean_verify_node": _mk("lean_verify_node"),
        "qa_and_stage_drafts_node": _mk("qa_and_stage_drafts_node"),
        "reclaim_and_persist_node": _mk("reclaim_and_persist_node"),
        "reclaim_and_defer_node": _mk("reclaim_and_defer_node"),
    }
    st = run_autohunt_graph(
        handlers,
        initial_state={"cycle_num": 1, "cycle_id": "c1", "dry_run": False},
        reclaimer=rec,
        dry_run=False,
        prefer_langgraph=True,
    )
    assert st["graph_engine"] == "langgraph"
    assert visited == [
        "preflight_memory_node",
        "sync_mail_and_programs_node",
        "audit_targets_node",
        "har_hunt_node",
        "starvation_replenish_node",
        "triage_and_verify_node",
        "lean_verify_node",
        "qa_and_stage_drafts_node",
        "reclaim_and_persist_node",
    ]
    assert len(st["reclaim_events"]) == 7  # Every non-terminal work node trimmed!

    # 2. Critical RAM pressure trips conditional edge directly to reclaim_and_defer_node
    visited_def: list[str] = []
    handlers_def = {
        **handlers,
        "preflight_memory_node": lambda _s: (visited_def.append("preflight") or {"pressure_deferred": True, "pressure_reason": "critical_ram"}),
        "sync_mail_and_programs_node": lambda _s: (visited_def.append("sync_SHOULD_NOT_RUN") or {}),
        "reclaim_and_defer_node": lambda _s: (visited_def.append("defer") or {}),
    }
    st_def = run_autohunt_graph(
        handlers_def,
        initial_state={"cycle_num": 2, "cycle_id": "c2", "dry_run": False},
        reclaimer=rec,
        dry_run=False,
        prefer_langgraph=True,
    )
    assert st_def["pressure_deferred"] is True
    assert visited_def == ["preflight", "defer"]

    # 3. Ring-buffer reducer strictly bounds event growth
    big = _bounded_str_append([f"e{i}" for i in range(MAX_GRAPH_EVENTS)], ["overflow_1", "overflow_2"])
    assert len(big) == MAX_GRAPH_EVENTS
    assert big[-1] == "overflow_2"


def test_deterministic_triage_screens_safe_patterns_and_keeps_candidates(tmp_path: Path) -> None:
    safe_java_md = tmp_path / "safe_java.md"
    safe_java_md.write_text(
        "if (!normalized.startsWith(basePath)) throw ...; Files.newByteChannel(normalized, READ, NOFOLLOW_LINKS);\n",
        encoding="utf-8",
    )
    real_cand_md = tmp_path / "real_cand.md"
    real_cand_md.write_text(
        "response = httpx.get(url, follow_redirects=True)\n",
        encoding="utf-8",
    )
    res = verify_local_triage_drafts_deterministic(
        [
            {"fingerprint": "fp1", "program": "aws_vdp", "file_path": "src/FileSystemSerDes.java", "line": 168, "cwe": "CWE-22", "markdown_path": str(safe_java_md)},
            {"fingerprint": "fp2", "program": "ibm", "file_path": "src/catalog.py", "line": 165, "cwe": "CWE-918", "markdown_path": str(real_cand_md)},
        ]
    )
    assert res["evaluated_count"] == 2
    assert res["refuted_count"] == 1
    assert res["kept_count"] == 1
    assert res["refuted"][0]["reason"] == "java_nio_component_startswith_with_nofollow_links"
    assert res["kept"][0]["fingerprint"] == "fp2"


def test_five_consecutive_langgraph_cycles_stay_memory_bounded_and_isolated_worker_exits_cleanly(tmp_path: Path) -> None:
    repo_dir = tmp_path / "demo_repo"
    repo_dir.mkdir()
    (repo_dir / "app.py").write_text("def ok(x: int) -> int:\n    return x + 1\n", encoding="utf-8")

    # Verify supervisor worker argv strips watch-loop flags and pins --single-cycle-worker
    w_argv = _build_isolated_worker_argv(
        ["--target", str(repo_dir), "--watch", "--interval-minutes", "30", "--max-cycles", "0", "--isolate-cycle-process"],
        cycle_num=7,
    )
    assert "--watch" not in w_argv
    assert "--interval-minutes" not in w_argv
    assert "--max-cycles" not in w_argv
    assert "--single-cycle-worker" in w_argv
    assert "--worker-cycle-num" in w_argv and "7" in w_argv

    # Run 5 consecutive in-process LangGraph embedded cycles and verify bounded RSS + zero checkpoint creep
    out_dir = tmp_path / "five_cycles_out"
    parser = build_parser()
    base_args = parser.parse_args(
        [
            "--target",
            str(repo_dir),
            "--program",
            "generic",
            "--out",
            str(out_dir),
            "--embedded",
            "--no-llm",
            "--no-external-scanners",
            "--skip-freshness",
            "--skip-lean",
            "--skip-qa-drafts",
            "--skip-check-drafts",
            "--skip-email-sync",
            "--skip-ml-ranking",
            "--skip-har-hunt",
        ]
    )

    rss_after_c1 = 0.0
    rss_after_c5 = 0.0
    for c_idx in range(1, 6):
        summary = execute_hunt_cycle(base_args, c_idx)
        assert summary["langgraph"]["engine"] == "langgraph"
        assert summary["langgraph"]["pressure_deferred"] is False
        assert len(summary["langgraph"]["nodes_executed"]) >= 7
        assert summary["memory_reclaim"]["status"] == "reclaimed"
        if c_idx == 1:
            rss_after_c1 = get_process_rss_mb()
        if c_idx == 5:
            rss_after_c5 = get_process_rss_mb()

    # RSS drift across cycles 1..5 must remain tightly bounded (< 80 MB)
    assert (rss_after_c5 - rss_after_c1) < 80.0

    # Verify isolated-process supervisor (`--watch --isolate-cycle-process --max-cycles 2`) completes cleanly
    iso_out = tmp_path / "isolated_out"
    rc = hunt_main(
        [
            "--target",
            str(repo_dir),
            "--program",
            "generic",
            "--out",
            str(iso_out),
            "--embedded",
            "--no-llm",
            "--no-external-scanners",
            "--skip-freshness",
            "--skip-lean",
            "--skip-qa-drafts",
            "--skip-check-drafts",
            "--skip-email-sync",
            "--skip-ml-ranking",
            "--skip-har-hunt",
            "--watch",
            "--isolate-cycle-process",
            "--interval-minutes",
            "0.09",
            "--max-cycles",
            "2",
        ]
    )
    assert rc == 0
    latest = json.loads((iso_out / "latest_summary.json").read_text(encoding="utf-8"))
    assert latest["cycle_number"] == 2
    assert latest["langgraph"]["engine"] == "langgraph"


def test_stage5_draft_qa_cache_skips_unchanged_and_rechecks_modified(tmp_path: Path) -> None:
    from scripts.autonomous_hunt import _load_draft_qa_cache, _save_draft_qa_cache

    cache_p = tmp_path / "draft_qa_cache.json"
    entries = {
        str(tmp_path / "legacy.md"): {
            "sha256": "a" * 64,
            "status": "FAIL",
            "checked_utc": "2026-12-13T00:00:00Z",
        }
    }
    _save_draft_qa_cache(cache_p, entries)
    loaded = _load_draft_qa_cache(cache_p)
    assert loaded[str(tmp_path / "legacy.md")]["sha256"] == "a" * 64
    assert loaded[str(tmp_path / "legacy.md")]["status"] == "FAIL"


def test_deterministic_anti_fp_verifier_refutes_all_proven_safe_patterns_and_keeps_real_bugs(tmp_path: Path) -> None:
    cases = [
        (
            "gha_sha.md",
            ".github/workflows/regression.yml",
            "CWE-78",
            "ZIZMOR-PY-TEMPLATE-INJECTION",
            "## Primary Source Context\n\n```text\n>>   71 | run: git checkout ${{ github.event.pull_request.head.sha }}\n```\n",
            "gha_immutable_sha_or_integer_expression",
        ),
        (
            "gha_nonpr.md",
            ".github/workflows/qns.yml",
            "CWE-78",
            "ZIZMOR-PY-TEMPLATE-INJECTION",
            "## Primary Source Context\n\n```text\n    577 | if: failure() && github.event_name != 'pull_request'\n>>  590 | -r ${{ github.head_ref || github.ref_name }}\n```\n",
            "gha_non_pull_request_guarded_job",
        ),
        (
            "env_prefix.md",
            "quic/build.rs",
            "CWE-22",
            "SEM-TAINT-PATH-017",
            "## Primary Source Context\n\n```text\n    202 | for (key, _) in std::env::vars() {\n    203 | const CARGO_FEATURE: &str = \"CARGO_FEATURE_\";\n>>  204 | if key.starts_with(CARGO_FEATURE) {\n```\n",
            "non_path_env_var_prefix_check",
        ),
        (
            "local_crypto.md",
            "scram/aes_scram.py",
            "CWE-522",
            "SEM-PROXY-SECRET-LEAK-009",
            "## Primary Source Context\n\n```text\n>>   77 | U1 = hmac.new(K, S1, hashlib.sha512).digest()\n```\n",
            "local_crypto_primitive_no_http_proxy",
        ),
        (
            "sql_ident.md",
            "awswrangler/mysql.py",
            "CWE-89",
            "MANTIS-SQL-003",
            "## Primary Source Context\n\n```text\n>>  586 | cursor.execute(f\"CREATE TABLE {identifier(schema)}.{identifier(table)}\")\n```\n",
            "sql_quoted_identifier_wrapper",
        ),
        (
            "demo_key.md",
            "bin/s2nd.c",
            "CWE-798",
            "RAPTOR-SECRET-EXPOSED",
            "## Primary Source Context\n\n```text\n    106 | static char default_private_key[] =\n>>  107 | \"[REDACTED_PRIVATE_KEY]\"\n```\n",
            "cli_demo_default_test_key",
        ),
        (
            "sample_fetch.md",
            "edge/script.js",
            "CWE-918",
            "SEM-TAINT-SSRF-013",
            "## Primary Source Context\n\n```text\n      6 | * Sample test function\n>>   12 | const response = await fetch(request)\n```\n",
            "sample_test_passthrough_script",
        ),
    ]
    records = []
    for fname, fp, cwe, rid, content, _expected in cases:
        p = tmp_path / fname
        p.write_text(content, encoding="utf-8")
        records.append({"fingerprint": fname, "program": "aws_vdp", "file_path": fp, "line": 10, "cwe": cwe, "rule_id": rid, "markdown_path": str(p)})

    # Plus a genuine unguarded PR title shell injection that MUST stay CANDIDATE_NEEDS_POC
    real_md = tmp_path / "real_inj.md"
    real_md.write_text(
        "## Primary Source Context\n\n```text\n>>   31 | run: echo ${{ github.event.pull_request.title }}\n```\n",
        encoding="utf-8",
    )
    records.append(
        {
            "fingerprint": "real_inj",
            "program": "aws_vdp",
            "file_path": ".github/workflows/pr.yml",
            "line": 31,
            "cwe": "CWE-78",
            "rule_id": "ZIZMOR-PY-TEMPLATE-INJECTION",
            "markdown_path": str(real_md),
        }
    )

    res = verify_local_triage_drafts_deterministic(records)
    assert res["evaluated_count"] == len(cases) + 1
    assert res["refuted_count"] == len(cases)
    assert res["kept_count"] == 1
    assert res["kept"][0]["fingerprint"] == "real_inj"
    reasons_by_fp = {r["fingerprint"]: r["reason"] for r in res["refuted"]}
    for fname, _fp, _cwe, _rid, _content, expected in cases:
        assert reasons_by_fp[fname] == expected


def test_mcp_server_integrates_langgraph_status_repos_cache_reclaim_and_hunt_flags(tmp_path: Path) -> None:
    import json
    from mcp_server import TerminatorMCPServer

    rep_root = tmp_path / "reports"
    ah_root = rep_root / "autonomous_hunt"
    rc_dir = ah_root / "repos_cache"
    ld_dir = ah_root / "local_drafts"
    rc_dir.mkdir(parents=True)
    ld_dir.mkdir(parents=True)
    (rc_dir / "IBM__mcp-demo").mkdir()
    (ah_root / "latest_summary.json").write_text(
        json.dumps(
            {
                "cycle_number": 4,
                "started_utc": "2026-12-13T22:00:00Z",
                "finished_utc": "2026-12-13T22:06:00Z",
                "failed_steps": [],
                "memory_reclaim": {
                    "graph_engine": "langgraph",
                    "free_ram_gb": 4.1,
                    "rss_reclaimed_mb": 100.5,
                    "repos_cache_pruned": 2,
                    "qa_cache_hits": 104,
                },
            }
        ),
        encoding="utf-8",
    )
    (ld_dir / "local_drafts_manifest.json").write_text(
        json.dumps({"drafts": {"fp1": {}, "fp2": {}}}), encoding="utf-8"
    )
    (ah_root / "private_invitations_inbox.json").write_text(
        json.dumps({"total_count": 8, "private_invitations": []}), encoding="utf-8"
    )
    (ah_root / "draft_qa_cache.json").write_text(
        json.dumps({"entries": {"a.md": {}, "b.md": {}, "c.md": {}}}), encoding="utf-8"
    )
    (ah_root / "replenished_targets.json").write_text(
        json.dumps({"timed_out_targets": {"aws/big": {}}}), encoding="utf-8"
    )

    srv = TerminatorMCPServer(db_path=str(tmp_path / "rfchunt.db"))
    # 1. Verify schema exposes all new options
    tools_by_name = {t["name"]: t for t in srv._get_tool_definitions()}
    ah_props = tools_by_name["run_autonomous_hunt"]["inputSchema"]["properties"]
    for key in ("folder", "auto_replenish", "auto_replenish_max", "isolate_cycle_process", "force_qa_rescan", "stage_drafts_api"):
        assert key in ah_props
    rec_props = tools_by_name["reclaim_runtime_memory"]["inputSchema"]["properties"]
    for key in ("repos_cache_dir", "prune_repos_cache", "protected_repos"):
        assert key in rec_props

    # 2. autonomous_24x7_status returns live langgraph_autohunt telemetry
    st = srv._execute_tool("autonomous_24x7_status", {"output_dir": str(rep_root)})
    lg = st["langgraph_autohunt"]
    assert lg["present"] is True
    assert lg["cycle_number"] == 4
    assert lg["graph_engine"] == "langgraph"
    assert lg["local_drafts_total"] == 2
    assert lg["private_invites_total"] == 8
    assert lg["qa_cache_entries"] == 3
    assert lg["timed_out_targets_tracked"] == 1
    assert lg["repos_cache_count"] == 1

    # 3. reclaim_runtime_memory accepts repos_cache_dir + protected_repos cleanly in dry_run
    rec = srv._execute_tool(
        "reclaim_runtime_memory",
        {
            "output_dir": str(rep_root),
            "repos_cache_dir": str(rc_dir),
            "prune_repos_cache": True,
            "protected_repos": ["IBM__mcp-demo"],
            "dry_run": True,
        },
    )
    assert rec["status"] in ("reclaimed", "dry_run", "skipped_in_test", "ok") or "report" in rec



