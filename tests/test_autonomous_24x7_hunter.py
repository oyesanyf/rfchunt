"""
Comprehensive Tests for 24/7 Autonomous Hunt -> Violation Check -> Submit -> Cooldown ->
Auto-Free-Memory Engine (`engine/autonomous_24x7_hunter.py`), Mission Control Daemon APIs,
CLI `hunt-24x7` / `reclaim-memory`, and MCP Tools.
"""

from __future__ import annotations

import contextvars
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import threading
import time
from types import SimpleNamespace
import urllib.error
import urllib.request
from typing import Any, Dict, List

import pytest

from engine.autonomous_24x7_hunter import (
    Autonomous24x7Config,
    Autonomous24x7Hunter,
    _extract_payload_or_exc_text,
    detect_signal_or_paused_program,
    inspect_rl_sync_for_violations,
    validate_github_clone_url,
)
from engine.epistemic_state import EpistemicStatus
from engine.hackerone_porter import HackerOnePorter
from engine.har_threat_hunter import HarThreatHunter
from engine.memory_reclaimer import MemoryReclaimer
from engine.mission_control_server import MissionControlOrchestrator, MissionControlServer
from mcp_server import TerminatorMCPServer
from rfc_hunt_swarm import main_swarm, parse_swarm_arguments


def _make_clean_runtime_finding(
    rule_id: str,
    file_path: str,
    line_number: int,
    title: str,
    severity: str = "CRITICAL",
    cwe: str = "CWE-89",
) -> Dict[str, Any]:
    return {
        "rule_id": rule_id,
        "title": title,
        "severity": severity,
        "cwe": cwe,
        "file_path": file_path,
        "line_number": line_number,
        "scanner": "LiveRuntimePoEVerifier",
        "evidence_lane": "VERIFIED_EXPLOIT",
        "poe_level": 3,
        "epistemic_status": EpistemicStatus.PROVEN_RUNTIME.value,
        "independent_oracles": ["poe_runtime_container_verifier"],
        "poc_verified_runtime": True,
        "verification_backend": "linux_poc_runner",
        "poc_transcript": f"exit_code=0 stdout='RFCHUNT_RUNTIME_POE_OK:{file_path}:{line_number}'",
        "taint_path": f"req.body['input'] -> handle_request(req) -> {file_path}:{line_number}",
        "attacker_entry_point": "HTTP body req.body['input']",
        "trust_boundary": "untrusted HTTP payload -> privileged sink",
        "sink_expression": f"sink(req.body['input']) @ {file_path}:{line_number}",
        "evidence": f"Verified runtime exploitation of {file_path}:{line_number} with deterministic marker echo.",
        "description": f"Unauthenticated remote exploitation across trust boundary at {file_path}:{line_number}.",
        "remediation": "Use parameterized queries and strict server-side authorization checks.",
        "status_justification": {
            "epistemic_status": EpistemicStatus.PROVEN_RUNTIME.value,
            "satisfied_checks": ["runtime_poe_3_of_3_reproduced"],
            "failed_checks": [],
            "missing_evidence": [],
            "independent_oracles": ["poe_runtime_container_verifier"],
            "correlated_oracles": [],
        },
    }


def _make_static_only_finding(rule_id: str, file_path: str) -> Dict[str, Any]:
    return {
        "rule_id": rule_id,
        "title": "Unverified static candidate without live runtime PoC",
        "severity": "HIGH",
        "cwe": "CWE-79",
        "file_path": file_path,
        "line_number": 18,
        "scanner": "SemgrepOSS",
        "evidence_lane": "DETERMINISTIC_STATIC",
        "poe_level": 1,
        "epistemic_status": EpistemicStatus.PROVEN_STATIC_INVARIANT.value,
        "independent_oracles": ["semgrep_ast_rule"],
        "poc_verified_runtime": False,
        "evidence": "Static AST taint match without live PoE.",
        "description": "Static match only (Level 1) — must fail HackerOne zero-violation runtime PoC check.",
        "remediation": "Validate and escape untrusted output.",
    }


def _write_sample_har(path: Path) -> None:
    har_doc = {
        "log": {
            "version": "1.2",
            "creator": {"name": "RFCHuntTest", "version": "1.0"},
            "entries": [
                {
                    "startedDateTime": "2026-12-04T00:00:00Z",
                    "time": 12.0,
                    "request": {
                        "method": "GET",
                        "url": "https://app.example.test/static/app.js",
                        "httpVersion": "HTTP/1.1",
                        "headers": [{"name": "Host", "value": "app.example.test"}],
                        "queryString": [],
                        "cookies": [],
                        "headersSize": -1,
                        "bodySize": 0,
                    },
                    "response": {
                        "status": 200,
                        "statusText": "OK",
                        "httpVersion": "HTTP/1.1",
                        "headers": [{"name": "Content-Type", "value": "application/javascript"}],
                        "cookies": [],
                        "content": {
                            "size": 120,
                            "mimeType": "application/javascript",
                            "text": "fetch('/api/admin/export'); const k = 'ghp_1234567890abcdefghijklmnopqrstuvwxyz';",
                        },
                        "redirectURL": "",
                        "headersSize": -1,
                        "bodySize": 120,
                    },
                    "cache": {},
                    "timings": {"send": 1, "wait": 5, "receive": 6},
                }
            ],
        }
    }
    path.write_text(json.dumps(har_doc), encoding="utf-8")


def _http_json(url: str, *, method: str = "GET", headers: dict | None = None, payload: dict | None = None):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req_headers = dict(headers or {})
    if data is not None:
        req_headers.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        return exc.code, json.loads(body) if body.startswith("{") else {"raw": body}


def test_dry_run_plan_zero_side_effects_and_high_memory_tier(tmp_path: Path) -> None:
    out_dir = tmp_path / "auto24"
    h1_dir = tmp_path / "h1"
    reclaimer = MemoryReclaimer(
        memory_probe_fn=lambda: (64.0, 50.0, 24576.0),
        rss_probe_fn=lambda: 320.0,
        os_trim_fn=lambda: (True, "mock_trim"),
    )
    cfg = Autonomous24x7Config(
        output_dir=str(out_dir),
        hackerone_output_dir=str(h1_dir),
        programs=["acme-bounty"],
        submission_mode="draft_only",
        dry_run=True,
    )
    hunter = Autonomous24x7Hunter(cfg, memory_reclaimer=reclaimer)
    plan = hunter.run_once()
    assert plan["status"] == "dry_run_24x7_plan_ready"
    assert plan["dry_run"] is True
    assert plan["zero_cost_local_modelfusion"] is True
    assert plan["adaptive_memory_profile"]["tier"] == "workstation"
    assert plan["adaptive_memory_profile"]["recommended_qwen_model"] == "qwen2.5:32b"
    assert plan["auto_submit_armed"] is False
    # Zero disk mutations during dry_run!
    assert not out_dir.exists()
    assert not h1_dir.exists()


def test_end_to_end_24x7_hunt_har_rea_llm_zero_violation_submit_cooldown_and_restart_unlock(
    tmp_path: Path,
) -> None:
    repo_dir = tmp_path / "target_repo"
    repo_dir.mkdir()
    (repo_dir / "server.py").write_text("def handle(): pass\n", encoding="utf-8")

    har_watch = tmp_path / "har_inbox"
    har_watch.mkdir()
    _write_sample_har(har_watch / "session_01.har")

    fake_clock = {"t": 1_770_000_000.0}
    submitted_api_calls: List[str] = []
    rl_calls: List[int] = []
    reclaim_os_calls: List[int] = []

    porter = HackerOnePorter(output_dir=str(tmp_path / "h1"))

    def _fake_submit_api(draft: Any, **kwargs: Any) -> Dict[str, Any]:
        assert kwargs.get("hitl_approved") is True
        submitted_api_calls.append(draft.draft_id)
        return {"data": {"id": f"9990{len(submitted_api_calls)}"}}

    porter.api_client.submit_report_api = _fake_submit_api  # type: ignore[method-assign]

    def _fake_rl_sync(**kwargs: Any) -> Dict[str, Any]:
        rl_calls.append(len(rl_calls) + 1)
        return {"status": "ok", "read_only": True, "priors": {}, "outcomes": []}

    cycle_findings_returned = {"done": False}

    def _fake_repo_scan(**kwargs: Any) -> Dict[str, Any]:
        if cycle_findings_returned["done"]:
            return {"verified_exploits": [], "deterministic_static_findings": []}
        cycle_findings_returned["done"] = True
        return {
            "verified_exploits": [
                _make_clean_runtime_finding(
                    "RUNTIME-SQLI-001",
                    "src/api/orders.py",
                    42,
                    "Unauthenticated SQL Injection in Public Orders API",
                    severity="CRITICAL",
                    cwe="CWE-89",
                ),
                _make_clean_runtime_finding(
                    "RUNTIME-AUTHZ-002",
                    "src/api/invoices.py",
                    88,
                    "Cross-Tenant IDOR Bypass on Public Invoice Endpoint",
                    severity="HIGH",
                    cwe="CWE-639",
                ),
            ],
            "deterministic_static_findings": [
                _make_static_only_finding("STATIC-ONLY-003", "src/ui/render.ts"),
            ],
        }

    def _har_factory(**kwargs: Any) -> HarThreatHunter:
        # Inject deterministic redacted LLM lead to verify it stays UNRESOLVED/LLM_HEURISTIC and never submits
        def _fake_llm(redacted_bundle: Dict[str, Any]) -> Dict[str, Any]:
            assert "ghp_1234567890" not in json.dumps(redacted_bundle)
            return {
                "model": "qwen2.5:32b",
                "summary": "Correlated client JS admin endpoint lead",
                "correlations": [
                    {
                        "rule_id": "HAR-LLM-ADMIN-LEAD",
                        "title": "Potential Admin Endpoint Exposure Lead",
                        "severity": "HIGH",
                        "cwe": "CWE-284",
                        "url": "https://app.example.test/api/admin/export",
                        "evidence": "Referenced in app.js",
                    }
                ],
            }

        return HarThreatHunter(
            reports_dir=kwargs["reports_dir"],
            scan_profile=kwargs["scan_profile"],
            program_meta=kwargs.get("program_meta"),
            policy_text=kwargs.get("policy_text") or "",
            enable_rea=True,
            enable_llm=True,
            llm_analyzer_fn=_fake_llm,
        )

    def _make_reclaimer() -> MemoryReclaimer:
        return MemoryReclaimer(
            memory_probe_fn=lambda: (64.0, 48.0, 24576.0),
            rss_probe_fn=lambda: 450.0,
            os_trim_fn=lambda: (reclaim_os_calls.append(1) or True, "mock_trim"),
            ollama_unload_fn=lambda ep: {"status": "unloaded", "unloaded_models": ["qwen2.5:32b"]},
        )

    cfg = Autonomous24x7Config(
        output_dir=str(tmp_path / "auto24"),
        hackerone_output_dir=str(tmp_path / "h1"),
        programs=["acme-bounty"],
        local_repos=[str(repo_dir)],
        har_watch_dir=str(har_watch),
        enable_rea=True,
        enable_har_llm=True,
        submission_mode="auto_submit_clean",
        pre_authorized_submit=True,
        delivery_mode="api",
        submit_cooldown_sec=86400.0,
        max_submissions_per_24h=1,
        max_submissions_per_cycle=1,
        cycle_interval_sec=120.0,
    )

    # --- CYCLE 1: hunts repo + HAR (REA + redacted LLM), blocks static violation, submits #1, queues #2 ---
    hunter1 = Autonomous24x7Hunter(
        cfg,
        porter=porter,
        memory_reclaimer=_make_reclaimer(),
        rl_sync_fn=_fake_rl_sync,
        repo_scan_fn=_fake_repo_scan,
        har_hunter_factory=_har_factory,
        clock_fn=lambda: fake_clock["t"],
        sleep_fn=lambda s: None,
    )
    c1 = hunter1.run_once()
    assert c1["status"] == "completed"
    assert len(rl_calls) == 1
    assert c1["har_files_hunted"] == 1
    assert c1["har_findings_count"] >= 1
    assert c1["blocked_violations_count"] >= 1  # STATIC-ONLY-003 blocked by missing live runtime PoC!
    assert c1["zero_violation_drafts_count"] == 2  # Only the 2 runtime PoE=3 findings passed 0-violation gate!
    assert c1["submitted_count"] == 1
    assert c1["queued_cooldown_count"] == 1
    assert c1["cooldown_active"] is True
    assert c1["state"] == "COOLDOWN"
    assert len(submitted_api_calls) == 1
    assert c1["memory_reclaim"]["status"] == "reclaimed"
    assert c1["memory_reclaim"]["ollama_unload_triggered"] is True  # entering cooldown unloads Ollama on workstation!
    assert len(reclaim_os_calls) == 1

    # --- CYCLE 2 (simulated process restart 1 hour later, still inside 24h cooldown!) ---
    fake_clock["t"] += 3600.0
    porter2 = HackerOnePorter(output_dir=str(tmp_path / "h1"))
    porter2.api_client.submit_report_api = _fake_submit_api  # type: ignore[method-assign]
    hunter2 = Autonomous24x7Hunter(
        cfg,
        porter=porter2,
        memory_reclaimer=_make_reclaimer(),
        rl_sync_fn=_fake_rl_sync,
        repo_scan_fn=_fake_repo_scan,
        har_hunter_factory=_har_factory,
        clock_fn=lambda: fake_clock["t"],
        sleep_fn=lambda s: None,
    )
    c2 = hunter2.run_once()
    assert c2["status"] == "completed"
    assert c2["har_files_hunted"] == 0  # Same HAR SHA-256 already processed!
    assert c2["cooldown_active"] is True
    assert c2["submitted_count"] == 0  # Cooldown persisted across restart!
    assert c2["queued_cooldown_count"] == 1
    assert len(submitted_api_calls) == 1

    # --- CYCLE 3 (24 hours + 10s after Cycle 1 -> cooldown unlocks -> queued #2 submits!) ---
    fake_clock["t"] += 86410.0
    c3 = hunter2.run_once()
    assert c3["status"] == "completed"
    assert c3["submitted_count"] == 1
    assert len(submitted_api_calls) == 2
    assert submitted_api_calls[0] != submitted_api_calls[1]
    assert c3["cooldown_active"] is True  # Fresh 24h cooldown started after #2!

    # Confirm final persisted status
    st = hunter2.get_status()
    assert st["cycles_completed"] == 3
    assert st["totals"]["submitted"] == 2
    assert st["violation_breaker"]["tripped"] is False


def test_fail_closed_draft_only_missing_preauth_and_cool_off_lock(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo_dir = tmp_path / "repo"
    (repo_dir / "src").mkdir(parents=True)
    (repo_dir / "src" / "auth.py").write_text(
        "\n".join(
            [f"# line {i}" for i in range(1, 11)]
            + [
                "def check_auth(req):",
                "    return req.query",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    submitted: List[str] = []

    porter = HackerOnePorter(output_dir=str(tmp_path / "h1"))
    porter.api_client.submit_report_api = lambda d, **kw: (submitted.append(d.draft_id) or {"data": {"id": "1"}})  # type: ignore[method-assign]

    def _scan(**kwargs: Any) -> Dict[str, Any]:
        return {
            "verified_exploits": [
                _make_clean_runtime_finding("RUNTIME-001", "src/auth.py", 12, "Critical Auth Bypass")
            ]
        }

    # 1. auto_submit_clean WITHOUT pre_authorized_submit -> NEVER submits!
    cfg_no_preauth = Autonomous24x7Config(
        output_dir=str(tmp_path / "auto_nopre"),
        hackerone_output_dir=str(tmp_path / "h1"),
        programs=["acme"],
        local_repos=[str(repo_dir)],
        submission_mode="auto_submit_clean",
        pre_authorized_submit=False,
    )
    h_nopre = Autonomous24x7Hunter(
        cfg_no_preauth,
        porter=porter,
        memory_reclaimer=MemoryReclaimer(memory_probe_fn=lambda: (32.0, 20.0, 0.0), rss_probe_fn=lambda: 150.0, os_trim_fn=lambda: (True, "mock")),
        rl_sync_fn=lambda **kw: {"status": "ok", "priors": {}},
        repo_scan_fn=_scan,
    )
    r_nopre = h_nopre.run_once()
    assert r_nopre["zero_violation_drafts_count"] == 1
    assert r_nopre["submitted_count"] == 0
    assert submitted == []

    # 2. RFCHUNT_HACKERONE_COOL_OFF=1 -> hard-blocks even when pre_authorized_submit=True!
    monkeypatch.setenv("RFCHUNT_HACKERONE_COOL_OFF", "1")
    cfg_cool = Autonomous24x7Config(
        output_dir=str(tmp_path / "auto_cool"),
        hackerone_output_dir=str(tmp_path / "h1_cool"),
        programs=["acme"],
        local_repos=[str(repo_dir)],
        submission_mode="auto_submit_clean",
        pre_authorized_submit=True,
    )
    porter_cool = HackerOnePorter(output_dir=str(tmp_path / "h1_cool"))
    porter_cool.api_client.submit_report_api = lambda d, **kw: (submitted.append(d.draft_id) or {"data": {"id": "2"}})  # type: ignore[method-assign]
    h_cool = Autonomous24x7Hunter(
        cfg_cool,
        porter=porter_cool,
        memory_reclaimer=MemoryReclaimer(memory_probe_fn=lambda: (32.0, 20.0, 0.0), rss_probe_fn=lambda: 150.0, os_trim_fn=lambda: (True, "mock")),
        rl_sync_fn=lambda **kw: {"status": "ok", "priors": {}},
        repo_scan_fn=_scan,
    )
    r_cool = h_cool.run_once()
    assert r_cool["submitted_count"] == 0
    assert r_cool["state"] == "PAUSED_COOL_OFF"
    assert submitted == []


def test_violation_circuit_breaker_trips_from_gmail_rl_and_resets(tmp_path: Path) -> None:
    tripped, reason = inspect_rl_sync_for_violations(
        {"status": "ok", "outcomes": [{"outcome": "spam", "report_id": "#4200001"}]},
    )
    assert tripped is True
    assert "spam" in reason

    tripped_na, reason_na = inspect_rl_sync_for_violations(
        {"status": "ok", "outcome_counts": {"not_applicable": 3}},
        na_spike_threshold=3,
    )
    assert tripped_na is True
    assert "not_applicable" in reason_na

    repo_dir = tmp_path / "repo"
    (repo_dir / "src").mkdir(parents=True)
    (repo_dir / "src" / "auth.py").write_text(
        "\n".join(
            [f"# line {i}" for i in range(1, 11)]
            + [
                "def check_auth(req):",
                "    return req.query",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    submitted: List[str] = []
    porter = HackerOnePorter(output_dir=str(tmp_path / "h1"))
    porter.api_client.submit_report_api = lambda d, **kw: (submitted.append(d.draft_id) or {"data": {"id": "99"}})  # type: ignore[method-assign]

    cfg = Autonomous24x7Config(
        output_dir=str(tmp_path / "auto_vb"),
        hackerone_output_dir=str(tmp_path / "h1"),
        programs=["acme"],
        local_repos=[str(repo_dir)],
        submission_mode="auto_submit_clean",
        pre_authorized_submit=True,
    )
    hunter = Autonomous24x7Hunter(
        cfg,
        porter=porter,
        memory_reclaimer=MemoryReclaimer(memory_probe_fn=lambda: (32.0, 24.0, 0.0), rss_probe_fn=lambda: 120.0, os_trim_fn=lambda: (True, "mock")),
        rl_sync_fn=lambda **kw: {"status": "ok", "notice": "Account temporarily in cool-off submission limit", "priors": {}},
        repo_scan_fn=lambda **kw: {
            "verified_exploits": [_make_clean_runtime_finding("RUNTIME-VB-1", "src/pay.py", 10, "Payment Bypass")]
        },
    )
    res = hunter.run_once()
    assert res["violation_breaker_tripped"] is True
    assert res["state"] == "PAUSED_COOL_OFF"
    assert res["submitted_count"] == 0
    assert submitted == []

    # Manual operator reset clears breaker
    reset_st = hunter.reset_violation_breaker(reason="reviewed_by_researcher")
    assert reset_st["violation_breaker_tripped"] is False


def test_memory_pressure_pause_and_error_backoff_resilience(tmp_path: Path) -> None:
    sleeps: List[float] = []
    # Cycle 1: critical memory pressure -> pauses cleanly without running hunt
    # Cycle 2: memory recovered, hunt raises RuntimeError -> catches, reclaims memory, backs off!
    # Cycle 3: succeeds cleanly!
    call_idx = {"n": 0}
    mem_state = {"free": 0.4}

    def _mem_probe() -> tuple[float, float, float]:
        return (16.0, mem_state["free"], 0.0)

    def _rl_sync(**kw: Any) -> Dict[str, Any]:
        call_idx["n"] += 1
        if call_idx["n"] == 1:
            raise RuntimeError("transient gmail timeout")
        return {"status": "ok", "priors": {}}

    def _sleep(sec: float) -> None:
        sleeps.append(sec)
        # Recover RAM after first memory-pressure sleep
        mem_state["free"] = 12.0

    cfg = Autonomous24x7Config(
        output_dir=str(tmp_path / "auto_resil"),
        hackerone_output_dir=str(tmp_path / "h1"),
        programs=["acme"],
        max_cycles=3,
        cycle_interval_sec=5.0,
        memory_pressure_backoff_sec=45.0,
        error_backoff_base_sec=12.0,
    )
    hunter = Autonomous24x7Hunter(
        cfg,
        memory_reclaimer=MemoryReclaimer(
            tier_override="standard",
            memory_probe_fn=_mem_probe,
            rss_probe_fn=lambda: 200.0,
            os_trim_fn=lambda: (True, "mock"),
            ollama_unload_fn=lambda ep: {"status": "unloaded", "unloaded_models": []},
        ),
        rl_sync_fn=_rl_sync,
        sleep_fn=_sleep,
    )
    summary = hunter.run_forever()
    assert summary["status"] == "completed_max_cycles"
    assert summary["cycles_executed"] == 3
    statuses = [c["status"] for c in summary["recent_cycles"]]
    assert statuses == ["paused_memory_pressure", "error", "completed"]
    assert sleeps == [45.0, 12.0]


def test_kitesurf_capture_honors_authorized_guard_and_hunts_har(tmp_path: Path) -> None:
    crawl_calls: List[str] = []

    def _fake_kitesurf(url: str, **kwargs: Any) -> Dict[str, Any]:
        crawl_calls.append(url)
        har_p = Path(kwargs["har_output_path"])
        _write_sample_har(har_p)
        return {"status": "completed", "har_path": str(har_p)}

    # 1. authorized=False -> Kitesurf live crawl MUST NOT run
    cfg_unauth = Autonomous24x7Config(
        output_dir=str(tmp_path / "ks_unauth"),
        hackerone_output_dir=str(tmp_path / "h1_unauth"),
        kitesurf_cdp="ws://127.0.0.1:9222/devtools/browser/test",
        target_urls=["https://app.example.test/"],
        authorized=False,
        enable_har_llm=False,
    )
    h_unauth = Autonomous24x7Hunter(
        cfg_unauth,
        memory_reclaimer=MemoryReclaimer(memory_probe_fn=lambda: (32.0, 20.0, 0.0), rss_probe_fn=lambda: 150.0, os_trim_fn=lambda: (True, "mock")),
        rl_sync_fn=lambda **kw: {"status": "ok", "priors": {}},
        kitesurf_crawl_fn=_fake_kitesurf,
    )
    r_unauth = h_unauth.run_once()
    assert r_unauth["kitesurf_urls_crawled"] == 0
    assert crawl_calls == []

    # 2. authorized=True -> crawls via Kitesurf CDP, exports HAR, hunts HAR with REA!
    cfg_auth = Autonomous24x7Config(
        output_dir=str(tmp_path / "ks_auth"),
        hackerone_output_dir=str(tmp_path / "h1_auth"),
        kitesurf_cdp="ws://127.0.0.1:9222/devtools/browser/test",
        target_urls=["http://127.0.0.1:8080/"],
        authorized=True,
        enable_rea=True,
        enable_har_llm=False,
    )
    h_auth = Autonomous24x7Hunter(
        cfg_auth,
        memory_reclaimer=MemoryReclaimer(memory_probe_fn=lambda: (32.0, 20.0, 0.0), rss_probe_fn=lambda: 150.0, os_trim_fn=lambda: (True, "mock")),
        rl_sync_fn=lambda **kw: {"status": "ok", "priors": {}},
        kitesurf_crawl_fn=_fake_kitesurf,
    )
    r_auth = h_auth.run_once()
    assert r_auth["kitesurf_urls_crawled"] == 1
    assert r_auth["har_files_hunted"] == 1
    assert r_auth["har_findings_count"] >= 1
    assert crawl_calls == ["http://127.0.0.1:8080/"]


def test_mission_control_daemon_24x7_and_memory_reclaim_endpoints(tmp_path: Path) -> None:
    orch = MissionControlOrchestrator(
        reports_root=str(tmp_path / "mc_reports"),
        db_path=str(tmp_path / "mc.db"),
    )
    srv = MissionControlServer(
        host="127.0.0.1",
        port=0,
        orchestrator=orch,
        daemon_24x7_factory=lambda cfg: Autonomous24x7Hunter(
            cfg,
            memory_reclaimer=MemoryReclaimer(
                memory_probe_fn=lambda: (32.0, 24.0, 0.0),
                rss_probe_fn=lambda: 150.0,
                os_trim_fn=lambda: (True, "mock"),
            ),
            rl_sync_fn=lambda **kw: {"status": "ok", "priors": {}},
        ),
    )
    host, port = srv.start_background()
    base = f"http://{host}:{port}"
    tok_hdr = {"X-RFCHunt-Token": srv.session_token}
    try:
        # 1. GET daemon & memory status
        st_d, d_status = _http_json(f"{base}/api/daemon/status")
        assert st_d == 200
        assert d_status["running"] is False
        assert "memory" in d_status

        st_m, m_status = _http_json(f"{base}/api/memory/status")
        assert st_m == 200
        assert "snapshot" in m_status

        # 2. Unauthenticated POST rejected
        st_unauth, _ = _http_json(f"{base}/api/memory/reclaim", method="POST", payload={})
        assert st_unauth == 401

        # 3. Authenticated memory reclaim works
        st_rec, rec_body = _http_json(f"{base}/api/memory/reclaim", method="POST", headers=tok_hdr, payload={"dry_run": True})
        assert st_rec == 200
        assert rec_body["status"] == "dry_run"

        # 4. auto_submit_clean without pre_authorized_submit rejected fail-closed (403)
        st_forb, forb_body = _http_json(
            f"{base}/api/daemon/start",
            method="POST",
            headers=tok_hdr,
            payload={"submission_mode": "auto_submit_clean", "pre_authorized_submit": False},
        )
        assert st_forb == 403
        assert "pre_authorized_submit" in forb_body["error"]

        # 5. Dry-run start returns 202 plan without launching background thread or mutating server daemon handle
        st_start, start_body = _http_json(
            f"{base}/api/daemon/start",
            method="POST",
            headers=tok_hdr,
            payload={"programs": ["acme"], "dry_run": True},
        )
        assert st_start == 202
        assert start_body["status"] == "dry_run_24x7_plan_ready"
        st_stop_dry, stop_dry_body = _http_json(f"{base}/api/daemon/stop", method="POST", headers=tok_hdr, payload={})
        assert st_stop_dry == 200
        assert stop_dry_body["status"] == "not_running"

        # 6. Live start + stop lifecycle works cleanly
        st_live, live_body = _http_json(
            f"{base}/api/daemon/start",
            method="POST",
            headers=tok_hdr,
            payload={"programs": ["acme"], "dry_run": False, "max_cycles": 1, "cycle_interval_sec": 0.0},
        )
        assert st_live == 202
        assert live_body["status"] == "started"
        st_stop, stop_body = _http_json(f"{base}/api/daemon/stop", method="POST", headers=tok_hdr, payload={})
        assert st_stop == 200
        assert stop_body["status"] == "stopped"
    finally:
        srv.stop()


def test_cli_and_mcp_24x7_and_memory_reclaim_integration(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    # 1. CLI flag parsing
    args = parse_swarm_arguments(
        [
            "hunt-24x7",
            "--hackerone-program", "acme,beta",
            "--memory-tier", "workstation",
            "--ollama-unload-policy", "on_pressure",
            "--submit-cooldown", "43200",
            "--max-cycles", "2",
            "--dry-run",
            "--json",
        ]
    )
    assert args.command == "hunt-24x7"
    assert args.memory_tier == "workstation"
    assert args.ollama_unload_policy == "on_pressure"
    assert args.submit_cooldown_sec == 43200.0
    assert args.max_cycles == 2

    # 2. Live CLI dispatch `hunt-24x7 --dry-run --json`
    main_swarm(
        [
            "hunt-24x7",
            "--hackerone-program", "acme",
            "--memory-tier", "workstation",
            "--output-dir", str(tmp_path / "cli_out"),
            "--dry-run",
            "--json",
        ]
    )
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "dry_run_24x7_plan_ready"
    assert out["adaptive_memory_profile"]["tier"] == "workstation"
    assert out["zero_cost_local_modelfusion"] is True
    assert out["surfaces"]["har_llm_enabled"] is True

    main_swarm(["hunt-24x7", "--no-har-llm", "--dry-run", "--json"])
    out_nollm = json.loads(capsys.readouterr().out)
    assert out_nollm["surfaces"]["har_llm_enabled"] is False

    # 2b. Primary `--autohunt` flag, `--auto-hunt` alias, and `autohunt` subcommand dispatch
    args_auto = parse_swarm_arguments(["--autohunt", "--hackerone-program", "acme", "--max-cycles", "1", "--dry-run"])
    assert args_auto.hunt_24x7 is True
    assert args_auto.max_cycles == 1
    args_auto_dash = parse_swarm_arguments(["--auto-hunt", "--dry-run"])
    assert args_auto_dash.hunt_24x7 is True

    main_swarm(["--autohunt", "--hackerone-program", "acme", "--output-dir", str(tmp_path / "cli_autohunt"), "--dry-run", "--json"])
    out_auto = json.loads(capsys.readouterr().out)
    assert out_auto["status"] == "dry_run_24x7_plan_ready"
    assert out_auto["surfaces"]["programs"] == ["acme"]

    main_swarm(["autohunt", "--hackerone-program", "beta", "--output-dir", str(tmp_path / "cli_autohunt_sub"), "--dry-run", "--json"])
    out_auto_sub = json.loads(capsys.readouterr().out)
    assert out_auto_sub["status"] == "dry_run_24x7_plan_ready"
    assert out_auto_sub["surfaces"]["programs"] == ["beta"]

    # 3. Live CLI dispatch `reclaim-memory --dry-run --json`
    main_swarm(["reclaim-memory", "--memory-tier", "high_memory", "--dry-run", "--json"])
    mem_out = json.loads(capsys.readouterr().out)
    assert mem_out["status"] == "dry_run"
    assert mem_out["adaptive_policy"]["tier"] == "high_memory"

    # 4. Fail-closed CLI check: --auto-submit-clean without --pre-authorized-submit raises PermissionError
    with pytest.raises(PermissionError, match="pre-authorized-submit"):
        main_swarm(["hunt-24x7", "--auto-submit-clean", "--output-dir", str(tmp_path / "cli_fail")])

    # 5. MCP tools: tools/list, run_autonomous_24x7_cycle, autonomous_24x7_status, reclaim_runtime_memory, shell=True rejection
    with TerminatorMCPServer(db_path=str(tmp_path / "mcp.db")) as srv:
        tools = {t["name"] for t in srv._get_tool_definitions()}
        assert "run_autonomous_24x7_cycle" in tools
        assert "autonomous_24x7_status" in tools
        assert "reclaim_runtime_memory" in tools

        r_plan = srv._execute_tool(
            "run_autonomous_24x7_cycle",
            {
                "folder": str(tmp_path),
                "programs": ["acme"],
                "memory_tier": "workstation",
                "output_dir": str(tmp_path / "mcp_out"),
                "dry_run": True,
            },
        )
        assert r_plan["status"] == "dry_run_24x7_plan_ready"
        assert r_plan["adaptive_memory_profile"]["tier"] == "workstation"

        r_stat = srv._execute_tool("autonomous_24x7_status", {"output_dir": str(tmp_path / "mcp_out")})
        assert r_stat["running"] is False
        assert "cooldown" in r_stat

        r_mem = srv._execute_tool("reclaim_runtime_memory", {"memory_tier": "high_memory", "dry_run": True})
        assert r_mem["status"] == "dry_run"
        assert r_mem["adaptive_policy"]["tier"] == "high_memory"

        with pytest.raises(PermissionError):
            srv._execute_tool("reclaim_runtime_memory", {"shell": True})
        with pytest.raises(PermissionError):
            srv._execute_tool("run_autonomous_24x7_cycle", {"command": "rm -rf /"})


def test_background_thread_start_stop_and_submit_429_trips_breaker(tmp_path: Path) -> None:
    repo_dir = tmp_path / "repo"
    (repo_dir / "src").mkdir(parents=True)
    (repo_dir / "src" / "auth.py").write_text(
        "\n".join(
            [f"# line {i}" for i in range(1, 11)]
            + [
                "def check_auth(req):",
                "    return req.query",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    # 1. Submission HTTP 429 rate-limit error -> engages cooldown & trips violation breaker!
    porter = HackerOnePorter(output_dir=str(tmp_path / "h1_429"))

    def _raise_429(draft: Any, **kwargs: Any) -> Dict[str, Any]:
        raise RuntimeError("HTTP 429 rate limit exceeded: cool-off active")

    porter.api_client.submit_report_api = _raise_429  # type: ignore[method-assign]
    cfg_429 = Autonomous24x7Config(
        output_dir=str(tmp_path / "auto_429"),
        hackerone_output_dir=str(tmp_path / "h1_429"),
        programs=["acme"],
        local_repos=[str(repo_dir)],
        submission_mode="auto_submit_clean",
        pre_authorized_submit=True,
        submit_cooldown_sec=3600.0,
    )
    h_429 = Autonomous24x7Hunter(
        cfg_429,
        porter=porter,
        memory_reclaimer=MemoryReclaimer(memory_probe_fn=lambda: (64.0, 48.0, 0.0), rss_probe_fn=lambda: 180.0, os_trim_fn=lambda: (True, "mock")),
        rl_sync_fn=lambda **kw: {"status": "ok", "priors": {}},
        repo_scan_fn=lambda **kw: {
            "verified_exploits": [_make_clean_runtime_finding("RUNTIME-429", "src/pay.py", 7, "Critical SSRF")]
        },
    )
    res_429 = h_429.run_once()
    assert res_429["submitted_count"] == 0
    assert res_429["violation_breaker_tripped"] is True
    assert res_429["state"] == "PAUSED_COOL_OFF"
    assert h_429.check_cooldown_status()["cooldown_active"] is True

    # 2. Real background daemon thread starts, executes at least 1 cycle, and stops cleanly within timeout
    cfg_bg = Autonomous24x7Config(
        output_dir=str(tmp_path / "auto_bg"),
        hackerone_output_dir=str(tmp_path / "h1_bg"),
        programs=["acme"],
        cycle_interval_sec=30.0,
        max_cycles=0,
    )
    h_bg = Autonomous24x7Hunter(
        cfg_bg,
        memory_reclaimer=MemoryReclaimer(memory_probe_fn=lambda: (32.0, 24.0, 0.0), rss_probe_fn=lambda: 160.0, os_trim_fn=lambda: (True, "mock")),
        rl_sync_fn=lambda **kw: {"status": "ok", "priors": {}},
    )
    start_res = h_bg.start_background()
    assert start_res["status"] == "started"
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        if h_bg.get_status()["cycles_completed"] >= 1:
            break
        time.sleep(0.05)
    assert h_bg.get_status()["cycles_completed"] >= 1
    t_stop = time.monotonic()
    h_bg.stop(timeout=3.0)
    assert (time.monotonic() - t_stop) < 3.0
    assert h_bg.is_running() is False
    assert h_bg.get_status()["state"] == "STOPPED"


def test_multi_program_rotation_reloads_queued_cooldown_drafts_without_stranding(tmp_path: Path) -> None:
    repo_dir = tmp_path / "repo"
    (repo_dir / "src").mkdir(parents=True)
    (repo_dir / "src" / "auth.py").write_text(
        "\n".join(
            [f"# line {i}" for i in range(1, 11)]
            + [
                "def check_auth(req):",
                "    return req.query",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    fake_clock = {"t": 1_771_000_000.0}
    submitted: List[tuple[str, str]] = []

    porter = HackerOnePorter(output_dir=str(tmp_path / "h1_mp"))
    porter.api_client.submit_report_api = lambda d, **kw: (  # type: ignore[method-assign]
        submitted.append((d.program_handle, d.draft_id)) or {"data": {"id": f"mp-{len(submitted)}"}}
    )

    # Pre-seed an unrelated unconfigured program 'gamma' in queued_cooldown; must NOT be submitted
    # when config.programs is restricted to ["acme", "beta"].
    gamma_port = porter.port_findings(
        [_make_clean_runtime_finding("GAMMA-1", "src/gamma.py", 9, "Gamma Critical RCE")],
        program_handle="gamma",
        min_severity="high",
        submit_api=False,
        submit_if_no_violations=False,
        strict_epistemic=True,
        enforce_signal_filter=True,
        cash_tune=True,
        dry_run=False,
        _skip_pre_hunt_rl_sync=True,
    )
    gamma_draft_id = gamma_port["drafts"][0]["draft_id"]
    porter.ticket_store.transition_state(gamma_draft_id, "queued_cooldown", reason="preexisting_gamma")

    scanned_programs: List[str] = []

    def _scan(**kwargs: Any) -> Dict[str, Any]:
        prog = kwargs["program_handle"]
        scanned_programs.append(prog)
        if prog == "acme" and len(scanned_programs) == 1:
            return {
                "verified_exploits": [
                    _make_clean_runtime_finding("ACME-1", "src/acme_a.py", 10, "Acme Critical SQLi"),
                    _make_clean_runtime_finding("ACME-2", "src/acme_b.py", 20, "Acme Critical IDOR"),
                ]
            }
        return {"verified_exploits": []}

    cfg = Autonomous24x7Config(
        output_dir=str(tmp_path / "auto_mp"),
        hackerone_output_dir=str(tmp_path / "h1_mp"),
        programs=["acme", "beta"],
        local_repos=[str(repo_dir)],
        submission_mode="auto_submit_clean",
        pre_authorized_submit=True,
        delivery_mode="api",
        submit_cooldown_sec=3600.0,
        max_submissions_per_24h=5,
        max_submissions_per_cycle=1,
    )
    hunter = Autonomous24x7Hunter(
        cfg,
        porter=porter,
        memory_reclaimer=MemoryReclaimer(
            memory_probe_fn=lambda: (64.0, 48.0, 0.0),
            rss_probe_fn=lambda: 150.0,
            os_trim_fn=lambda: (True, "mock"),
        ),
        rl_sync_fn=lambda **kw: {"status": "ok", "priors": {}},
        repo_scan_fn=_scan,
        clock_fn=lambda: fake_clock["t"],
    )

    # Cycle 1 rotates to 'acme': submits #1, queues #2 (for 'acme')
    c1 = hunter.run_once()
    assert c1["program_handle"] == "acme"
    assert c1["submitted_count"] == 1
    assert c1["queued_cooldown_count"] == 1
    assert len(submitted) == 1
    assert submitted[0][0] == "acme"

    # Advance past cooldown; Cycle 2 rotates to 'beta' (0 new findings).
    # Queued 'acme' draft MUST reload and submit immediately on Cycle 2 instead of being stranded!
    fake_clock["t"] += 3610.0
    c2 = hunter.run_once()
    assert c2["program_handle"] == "beta"
    assert c2["submitted_count"] == 1
    assert len(submitted) == 2
    assert submitted[1][0] == "acme"
    assert submitted[0][1] != submitted[1][1]
    assert all(prog != "gamma" for prog, _ in submitted)

    # When config.programs is empty, _load_queued_cooldown_drafts(program_handles=None) loads ALL programs including 'gamma'
    all_queued = hunter._load_queued_cooldown_drafts(program_handles=None)
    assert any(d.program_handle == "gamma" and d.draft_id == gamma_draft_id for d, _, _ in all_queued)


def test_force_ollama_context_thread_isolation_preserves_concurrent_paid_models(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from engine.paid_model_provider import load_paid_model_config

    monkeypatch.delenv("RFCHUNT_FORCE_OLLAMA", raising=False)
    monkeypatch.delenv("RFCHUNT_USE_PAID_MODELS", raising=False)
    env_file = tmp_path / ".env.local"
    env_file.write_text("OPENAI_API_KEY=sk-test-thread-isolation-1234567890\n", encoding="utf-8")
    assert load_paid_model_config(env_local_path=env_file).enabled is True

    repo_dir = tmp_path / "repo"
    (repo_dir / "src").mkdir(parents=True)
    (repo_dir / "src" / "auth.py").write_text(
        "\n".join(
            [f"# line {i}" for i in range(1, 11)]
            + [
                "def check_auth(req):",
                "    return req.query",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    barrier_in = threading.Barrier(2)
    barrier_out = threading.Barrier(2)
    observed: Dict[str, Any] = {}

    def _scan(**kwargs: Any) -> Dict[str, Any]:
        # Inside 24/7 thread: force_ollama_context must disable paid routing without touching os.environ
        cfg_inside = load_paid_model_config(env_local_path=env_file)
        observed["inside_enabled"] = cfg_inside.enabled
        observed["inside_reason"] = cfg_inside.reason
        observed["inside_env_mutated"] = "RFCHUNT_FORCE_OLLAMA" in os.environ

        # Propagated child thread (as in EnsembleOrchestrator) inherits force_ollama_context
        child_ctx = contextvars.copy_context()
        child_res: List[bool] = []
        child_t = threading.Thread(
            target=lambda: child_ctx.run(lambda: child_res.append(load_paid_model_config(env_local_path=env_file).enabled))
        )
        child_t.start()
        child_t.join(timeout=3.0)
        observed["child_enabled"] = child_res[0] if child_res else None

        barrier_in.wait(timeout=5.0)
        barrier_out.wait(timeout=5.0)
        return {"verified_exploits": []}

    cfg = Autonomous24x7Config(
        output_dir=str(tmp_path / "auto_thr"),
        hackerone_output_dir=str(tmp_path / "h1_thr"),
        programs=["acme"],
        local_repos=[str(repo_dir)],
        force_ollama=True,
    )
    hunter = Autonomous24x7Hunter(
        cfg,
        memory_reclaimer=MemoryReclaimer(
            memory_probe_fn=lambda: (32.0, 24.0, 0.0),
            rss_probe_fn=lambda: 150.0,
            os_trim_fn=lambda: (True, "mock"),
        ),
        rl_sync_fn=lambda **kw: {"status": "ok", "priors": {}},
        repo_scan_fn=_scan,
    )

    err_box: List[BaseException] = []

    def _run_hunter() -> None:
        try:
            hunter.run_once()
        except BaseException as exc:  # noqa: BLE001
            err_box.append(exc)

    t = threading.Thread(target=_run_hunter)
    t.start()
    try:
        barrier_in.wait(timeout=5.0)
        # Concurrent sibling thread MUST still see paid models enabled and zero os.environ mutation!
        cfg_other = load_paid_model_config(env_local_path=env_file)
        observed["other_thread_enabled"] = cfg_other.enabled
        observed["other_thread_env_present"] = "RFCHUNT_FORCE_OLLAMA" in os.environ
        barrier_out.wait(timeout=5.0)
    finally:
        t.join(timeout=5.0)

    assert not err_box
    assert observed["inside_enabled"] is False
    assert observed["inside_reason"] == "forced_ollama"
    assert observed["inside_env_mutated"] is False
    assert observed["child_enabled"] is False
    assert observed["other_thread_enabled"] is True
    assert observed["other_thread_env_present"] is False
    assert "RFCHUNT_FORCE_OLLAMA" not in os.environ
    assert load_paid_model_config(env_local_path=env_file).enabled is True


def test_unattended_browser_delivery_mode_deadlock_guard(tmp_path: Path) -> None:
    # 1. Core Autonomous24x7Hunter refuses unattended auto_submit_clean + browser without wait_for_human_fn
    cfg_bad = Autonomous24x7Config(
        output_dir=str(tmp_path / "auto_browser"),
        hackerone_output_dir=str(tmp_path / "h1_browser"),
        programs=["acme"],
        submission_mode="auto_submit_clean",
        pre_authorized_submit=True,
        delivery_mode="browser",
        dry_run=False,
    )
    with pytest.raises(ValueError, match="delivery_mode='api'"):
        Autonomous24x7Hunter(cfg_bad)

    # 2. Dry-run plan reports auto_submit_armed=False and unattended_browser_auto_submit_blocked=True
    cfg_dry = Autonomous24x7Config(
        output_dir=str(tmp_path / "auto_browser_dry"),
        hackerone_output_dir=str(tmp_path / "h1_browser_dry"),
        programs=["acme"],
        submission_mode="auto_submit_clean",
        pre_authorized_submit=True,
        delivery_mode="browser",
        dry_run=True,
    )
    plan = Autonomous24x7Hunter(cfg_dry).build_dry_run_plan()
    assert plan["auto_submit_armed"] is False
    assert plan["unattended_browser_auto_submit_blocked"] is True

    # 3. Providing explicit interactive wait_for_human_fn permits browser mode cleanly
    hunter_interactive = Autonomous24x7Hunter(
        cfg_bad,
        wait_for_human_fn=lambda prompt: "",
        memory_reclaimer=MemoryReclaimer(
            memory_probe_fn=lambda: (32.0, 24.0, 0.0),
            rss_probe_fn=lambda: 140.0,
            os_trim_fn=lambda: (True, "mock"),
        ),
        rl_sync_fn=lambda **kw: {"status": "ok", "priors": {}},
    )
    assert hunter_interactive.run_once()["status"] == "completed"

    # 4. Mission Control HTTP /api/daemon/start rejects unattended auto_submit_clean + browser with HTTP 400
    orch = MissionControlOrchestrator(
        reports_root=str(tmp_path / "mc_browser"),
        db_path=str(tmp_path / "mc_browser.db"),
    )
    srv = MissionControlServer(host="127.0.0.1", port=0, orchestrator=orch)
    host, port = srv.start_background()
    try:
        code, body = _http_json(
            f"http://{host}:{port}/api/daemon/start",
            method="POST",
            headers={"X-RFCHunt-Token": srv.session_token},
            payload={
                "submission_mode": "auto_submit_clean",
                "pre_authorized_submit": True,
                "delivery_mode": "browser",
                "dry_run": False,
            },
        )
        assert code == 400
        assert "delivery_mode='api'" in body["error"]
    finally:
        srv.stop()

    # 5. CLI & MCP also fail closed for unattended browser auto-submit
    with pytest.raises(ValueError, match="--submit-delivery api"):
        main_swarm(
            [
                "hunt-24x7",
                "--auto-submit-clean",
                "--pre-authorized-submit",
                "--submit-delivery",
                "browser",
                "--output-dir",
                str(tmp_path / "cli_browser"),
            ]
        )
    with TerminatorMCPServer(db_path=str(tmp_path / "mcp_browser.db")) as mcp_srv:
        with pytest.raises(ValueError, match="delivery_mode='api'"):
            mcp_srv._execute_tool(
                "run_autonomous_24x7_cycle",
                {
                    "submission_mode": "auto_submit_clean",
                    "pre_authorized_submit": True,
                    "delivery_mode": "browser",
                    "dry_run": False,
                    "output_dir": str(tmp_path / "mcp_browser_out"),
                },
            )


def test_mission_control_start_daemon_24x7_cool_off_env_memory_overrides_and_proxy_target(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    orch = MissionControlOrchestrator(
        reports_root=str(tmp_path / "mc_opts"),
        db_path=str(tmp_path / "mc_opts.db"),
    )
    srv = MissionControlServer(host="127.0.0.1", port=0, orchestrator=orch)
    host, port = srv.start_background()
    base = f"http://{host}:{port}"
    tok_hdr = {"X-RFCHunt-Token": srv.session_token}
    try:
        # 1. RFCHUNT_HACKERONE_COOL_OFF=1 must block arming auto_submit_clean even if body cool_off_mode=False
        monkeypatch.setenv("RFCHUNT_HACKERONE_COOL_OFF", "1")
        code_cool, body_cool = _http_json(
            f"{base}/api/daemon/start",
            method="POST",
            headers=tok_hdr,
            payload={
                "submission_mode": "auto_submit_clean",
                "pre_authorized_submit": True,
                "cool_off_mode": False,
                "dry_run": False,
            },
        )
        assert code_cool == 403
        assert "cool-off" in body_cool["error"].lower()

        # 2. Caller-supplied memory_tier, ollama_unload_policy, and proxy_target must be respected
        monkeypatch.delenv("RFCHUNT_HACKERONE_COOL_OFF", raising=False)
        code_ok, plan = _http_json(
            f"{base}/api/daemon/start",
            method="POST",
            headers=tok_hdr,
            payload={
                "programs": ["acme"],
                "memory_tier": "workstation",
                "ollama_unload_policy": "on_pressure",
                "proxy_target": "http://127.0.0.1:8788",
                "cycle_interval_sec": None,
                "submit_cooldown_sec": None,
                "dry_run": True,
            },
        )
        assert code_ok == 202
        assert plan["adaptive_memory_profile"]["tier"] == "workstation"
        assert plan["adaptive_memory_profile"]["ollama_unload_policy"] == "on_pressure"
        assert plan["surfaces"]["proxy_target"] == "http://127.0.0.1:8788"
        assert plan["config"]["cycle_interval_sec"] == 300.0
        assert plan["config"]["submit_cooldown_sec"] == 86400.0
    finally:
        srv.stop()


def test_cli_hunt_24x7_combines_kitesurf_url_targets_and_guards_none_timing(tmp_path: Path) -> None:
    from engine.cli_cmd_ops import cmd_hunt_24x7

    ns_none = SimpleNamespace(
        output_dir=str(tmp_path / "cli_none"),
        dry_run=True,
        as_json=False,
        kitesurf_url="https://alpha.example.test/app",
        targets=["https://alpha.example.test/app", "https://beta.example.test/api"],
        cycle_interval_sec=None,
        submit_cooldown_sec=None,
    )
    plan_none = cmd_hunt_24x7(ns_none, return_dict_only=True)
    assert plan_none["surfaces"]["target_urls"] == [
        "https://alpha.example.test/app",
        "https://beta.example.test/api",
    ]
    assert plan_none["config"]["cycle_interval_sec"] == 300.0
    assert plan_none["config"]["submit_cooldown_sec"] == 86400.0

    # Explicit 0.0 must be preserved (not overwritten by defaults), and CSV string targets also work
    ns_zero = SimpleNamespace(
        output_dir=str(tmp_path / "cli_zero"),
        dry_run=True,
        as_json=False,
        targets="https://c.example.test,https://d.example.test",
        cycle_interval_sec=0.0,
        submit_cooldown_sec=0.0,
    )
    plan_zero = cmd_hunt_24x7(ns_zero, return_dict_only=True)
    assert plan_zero["surfaces"]["target_urls"] == ["https://c.example.test", "https://d.example.test"]
    assert plan_zero["config"]["cycle_interval_sec"] == 0.0
    assert plan_zero["config"]["submit_cooldown_sec"] == 0.0


def test_live_loopback_proxy_har_capture_and_kitesurf_fallback_end_to_end(tmp_path: Path) -> None:
    from engine.local_mitm_proxy import LocalRecordingMITMProxy

    class _LoopbackAppHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            body = (
                b"fetch('/api/admin/export?all=1'); "
                b"const gh = 'ghp_1234567890abcdefghijklmnopqrstuvwxyz'; "
                b"console.log('" + self.path.encode("ascii", errors="ignore") + b"');"
            )
            self.send_response(200)
            self.send_header("Content-Type", "application/javascript")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _LoopbackAppHandler)
    app_port = int(httpd.server_address[1])
    app_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    app_thread.start()

    proxy = LocalRecordingMITMProxy(
        host="127.0.0.1",
        port=0,
        keys_dir=tmp_path / "ca",
        authorized=True,
    )
    proxy.start()
    llm_saw_redacted: List[bool] = []

    def _har_factory(**kwargs: Any) -> HarThreatHunter:
        def _fake_llm(redacted_bundle: Dict[str, Any]) -> Dict[str, Any]:
            blob = json.dumps(redacted_bundle)
            llm_saw_redacted.append("ghp_1234567890" not in blob)
            return {
                "model": "qwen2.5:14b",
                "summary": "Detected admin export API route in proxied JS",
                "correlations": [
                    {
                        "rule_id": "HAR-LLM-PROXY-ADMIN",
                        "title": "Admin Export Route Lead via Proxy HAR",
                        "severity": "HIGH",
                        "cwe": "CWE-284",
                        "url": f"http://127.0.0.1:{app_port}/api/admin/export",
                        "evidence": "Observed in proxied JS bundle",
                    }
                ],
            }

        return HarThreatHunter(
            reports_dir=kwargs["reports_dir"],
            scan_profile=kwargs["scan_profile"],
            program_meta=kwargs.get("program_meta"),
            policy_text=kwargs.get("policy_text") or "",
            enable_rea=True,
            enable_llm=True,
            llm_analyzer_fn=_fake_llm,
        )

    try:
        # 1. Direct loopback --proxy HAR capture -> HarThreatHunter (REA + redacted LLM)
        cfg_proxy = Autonomous24x7Config(
            output_dir=str(tmp_path / "auto_proxy"),
            hackerone_output_dir=str(tmp_path / "h1_proxy"),
            programs=["acme"],
            proxy_target=proxy.proxy_url,
            target_urls=[f"http://127.0.0.1:{app_port}/app.js"],
            authorized=True,
            enable_rea=True,
            enable_har_llm=True,
            submission_mode="draft_only",
        )
        h_proxy = Autonomous24x7Hunter(
            cfg_proxy,
            memory_reclaimer=MemoryReclaimer(
                memory_probe_fn=lambda: (32.0, 24.0, 0.0),
                rss_probe_fn=lambda: 180.0,
                os_trim_fn=lambda: (True, "mock"),
            ),
            rl_sync_fn=lambda **kw: {"status": "ok", "priors": {}},
            har_hunter_factory=_har_factory,
        )
        res1 = h_proxy.run_once()
        assert res1["status"] == "completed"
        assert res1["har_files_hunted"] == 1
        assert res1["har_findings_count"] >= 1
        assert res1["submitted_count"] == 0
        assert llm_saw_redacted == [True]
        assert len(proxy.traffic_session.list_exchanges()) >= 1
        assert list((tmp_path / "auto_proxy" / "captured_hars").glob("proxy_c1_*.har"))

        # 2. Kitesurf CDP unavailable/failing -> automatically falls back to proxy HAR capture!
        def _failing_kitesurf(*args: Any, **kwargs: Any) -> Dict[str, Any]:
            raise ConnectionRefusedError("Kitesurf CDP unavailable")

        cfg_fb = Autonomous24x7Config(
            output_dir=str(tmp_path / "auto_proxy_fb"),
            hackerone_output_dir=str(tmp_path / "h1_proxy_fb"),
            programs=["acme"],
            kitesurf_cdp="ws://127.0.0.1:9222/devtools/browser/offline",
            proxy_target=proxy.proxy_url,
            target_urls=[f"http://127.0.0.1:{app_port}/fallback.js"],
            authorized=True,
            enable_rea=True,
            enable_har_llm=True,
        )
        h_fb = Autonomous24x7Hunter(
            cfg_fb,
            memory_reclaimer=MemoryReclaimer(
                memory_probe_fn=lambda: (32.0, 24.0, 0.0),
                rss_probe_fn=lambda: 180.0,
                os_trim_fn=lambda: (True, "mock"),
            ),
            rl_sync_fn=lambda **kw: {"status": "ok", "priors": {}},
            kitesurf_crawl_fn=_failing_kitesurf,
            har_hunter_factory=_har_factory,
        )
        res_fb = h_fb.run_once()
        assert res_fb["status"] == "completed"
        assert res_fb["kitesurf_urls_crawled"] == 0
        assert res_fb["har_files_hunted"] == 1
        assert res_fb["har_findings_count"] >= 1
        assert llm_saw_redacted == [True, True]
    finally:
        proxy.stop()
        httpd.shutdown()
        httpd.server_close()


def test_non_exception_cool_off_and_antibot_submit_response_trips_breaker_and_cooldown(tmp_path: Path) -> None:
    repo_dir = tmp_path / "repo"
    (repo_dir / "src").mkdir(parents=True)
    (repo_dir / "src" / "auth.py").write_text(
        "\n".join(
            [f"# line {i}" for i in range(1, 11)]
            + [
                "def check_auth(req):",
                "    return req.query",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    cases = [
        (
            "cooloff_resp",
            {
                "submitted": False,
                "status": "blocked_cool_off",
                "notice": "Your account is currently in a cool-off period due to submission limit.",
            },
        ),
        (
            "captcha_resp",
            {
                "submitted": False,
                "status": "paused_antibot",
                "detail": "Cloudflare Turnstile CAPTCHA verification required before continuing.",
            },
        ),
    ]
    for slug, fake_resp in cases:
        porter = HackerOnePorter(output_dir=str(tmp_path / f"h1_{slug}"))
        porter.submit_draft_if_clean = lambda d, **kw: dict(fake_resp, draft_id=d.draft_id)  # type: ignore[method-assign]
        cfg = Autonomous24x7Config(
            output_dir=str(tmp_path / f"auto_{slug}"),
            hackerone_output_dir=str(tmp_path / f"h1_{slug}"),
            programs=["acme"],
            local_repos=[str(repo_dir)],
            submission_mode="auto_submit_clean",
            pre_authorized_submit=True,
            delivery_mode="api",
            submit_cooldown_sec=7200.0,
        )
        hunter = Autonomous24x7Hunter(
            cfg,
            porter=porter,
            memory_reclaimer=MemoryReclaimer(
                memory_probe_fn=lambda: (32.0, 24.0, 0.0),
                rss_probe_fn=lambda: 150.0,
                os_trim_fn=lambda: (True, "mock"),
            ),
            rl_sync_fn=lambda **kw: {"status": "ok", "priors": {}},
            repo_scan_fn=lambda **kw: {
                "verified_exploits": [_make_clean_runtime_finding(f"RT-{slug}", "src/api.py", 15, "Critical Auth Bypass")]
            },
        )
        res = hunter.run_once()
        assert res["status"] == "completed"
        assert res["submitted_count"] == 0
        assert res["violation_breaker_tripped"] is True
        assert res["violation_breaker_reason"] == "live_cool_off_or_antibot_detected_during_submit"
        assert res["state"] == "PAUSED_COOL_OFF"
        assert res["cooldown_active"] is True
        assert res["cooldown_remaining_sec"] == 7200.0
        assert hunter.check_cooldown_status()["cooldown_active"] is True


def test_paused_memory_pressure_does_not_double_reclaim_and_prunes_cycle_dirs(tmp_path: Path) -> None:
    out_dir = tmp_path / "auto_memp"
    out_dir.mkdir()
    for i in range(1, 6):
        cdir = out_dir / f"cycle_{i}_acme"
        cdir.mkdir()
        os.utime(cdir, (1000 + i * 10, 1000 + i * 10))

    trim_calls: List[int] = []
    ollama_calls: List[int] = []
    reclaimer = MemoryReclaimer(
        tier_override="standard",
        cycle_output_dir=out_dir,
        memory_probe_fn=lambda: (16.0, 0.3, 0.0),
        rss_probe_fn=lambda: 500.0,
        os_trim_fn=lambda: (trim_calls.append(1) or True, "mock_trim"),
        ollama_unload_fn=lambda ep: (ollama_calls.append(1) or {"status": "unloaded", "unloaded_models": ["m1"]}),
    )
    cfg = Autonomous24x7Config(
        output_dir=str(out_dir),
        hackerone_output_dir=str(tmp_path / "h1_memp"),
        programs=["acme"],
        max_retained_cycle_dirs=2,
    )
    hunter = Autonomous24x7Hunter(
        cfg,
        memory_reclaimer=reclaimer,
        rl_sync_fn=lambda **kw: {"status": "ok", "priors": {}},
    )
    res = hunter.run_once()
    assert res["status"] == "paused_memory_pressure"
    assert res["state"] == "PAUSED_MEMORY_PRESSURE"
    # Preflight reclaimed once; finally MUST NOT double-reclaim!
    assert len(trim_calls) == 1
    assert len(ollama_calls) == 1
    # Returned outcome dict must include populated memory_reclaim telemetry & pruned cycle dirs
    assert res["memory_reclaim"]["status"] == "reclaimed"
    assert res["memory_reclaim"]["cycle_dirs_pruned"] == 3
    remaining = sorted(p.name for p in out_dir.iterdir() if p.is_dir() and p.name.startswith("cycle_"))
    assert remaining == ["cycle_4_acme", "cycle_5_acme"]


def test_real_run_unified_all_scans_propagates_force_ollama_context_and_prunes_cycle_dirs(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import engine.mantis_integrator as mi
    from engine.paid_model_provider import is_force_ollama_active, load_paid_model_config

    monkeypatch.delenv("RFCHUNT_FORCE_OLLAMA", raising=False)
    monkeypatch.delenv("RFCHUNT_USE_PAID_MODELS", raising=False)
    env_file = tmp_path / ".env.local"
    env_file.write_text("OPENAI_API_KEY=sk-test-unified-propagation-9876543210\n", encoding="utf-8")
    assert load_paid_model_config(env_local_path=env_file).enabled is True

    repo_dir = tmp_path / "tiny_repo"
    repo_dir.mkdir()
    (repo_dir / "app.py").write_text("def greet(name):\n    return f'hi {name}'\n", encoding="utf-8")

    out_dir = tmp_path / "auto_real_unified"
    h1_dir = tmp_path / "h1_real_unified"
    observed_worker_force: List[bool] = []
    observed_worker_paid_enabled: List[bool] = []

    def _spy_run_scan(self_m: Any, *args: Any, **kwargs: Any) -> Dict[str, Any]:
        observed_worker_force.append(is_force_ollama_active())
        observed_worker_paid_enabled.append(load_paid_model_config(env_local_path=env_file).enabled)
        return {"status": "ok", "findings": [], "total_findings": 0}

    monkeypatch.setattr(mi.MantisIntegrator, "run_scan", _spy_run_scan)

    cfg = Autonomous24x7Config(
        output_dir=str(out_dir),
        hackerone_output_dir=str(h1_dir),
        programs=["acme"],
        local_repos=[str(repo_dir)],
        enable_phi_scan=False,
        enable_ensemble=False,
        enable_rea=False,
        enable_har_llm=False,
        max_retained_cycle_dirs=2,
        force_ollama=True,
    )

    def _mk_rec() -> MemoryReclaimer:
        return MemoryReclaimer(
            tier_override="standard",
            cycle_output_dir=out_dir,
            memory_probe_fn=lambda: (32.0, 24.0, 0.0),
            rss_probe_fn=lambda: 200.0,
            os_trim_fn=lambda: (True, "mock"),
        )

    h1 = Autonomous24x7Hunter(
        cfg,
        memory_reclaimer=_mk_rec(),
        rl_sync_fn=lambda **kw: {"status": "ok", "priors": {}},
    )
    r1 = h1.run_once()
    r2 = h1.run_once()
    r3 = h1.run_once()
    assert [r1["status"], r2["status"], r3["status"]] == ["completed", "completed", "completed"]
    assert [r1["cycle_number"], r2["cycle_number"], r3["cycle_number"]] == [1, 2, 3]
    # Every Mantis worker thread inside run_unified_all_scans MUST inherit force_ollama_context!
    assert observed_worker_force == [True, True, True]
    assert observed_worker_paid_enabled == [False, False, False]
    assert "RFCHUNT_FORCE_OLLAMA" not in os.environ
    assert load_paid_model_config(env_local_path=env_file).enabled is True

    # Bounded cycle_* directory pruning ran on real unified scan output directories
    assert r3["memory_reclaim"]["cycle_dirs_pruned"] == 1
    remaining = sorted(p.name for p in out_dir.iterdir() if p.is_dir() and p.name.startswith("cycle_"))
    assert remaining == ["cycle_2_acme", "cycle_3_acme"]

    # Simulated restart resumes monotonically at cycle 4 instead of colliding on cycle_1_acme
    h2 = Autonomous24x7Hunter(
        cfg,
        memory_reclaimer=_mk_rec(),
        rl_sync_fn=lambda **kw: {"status": "ok", "priors": {}},
    )
    r4 = h2.run_once()
    assert r4["cycle_number"] == 4
    remaining_after_restart = sorted(p.name for p in out_dir.iterdir() if p.is_dir() and p.name.startswith("cycle_"))
    assert remaining_after_restart == ["cycle_3_acme", "cycle_4_acme"]


def test_unattended_save_draft_on_site_guard_mc_strict_bools_and_wait_for_human_forwarding(
    tmp_path: Path,
) -> None:
    # 1. Core hunter blocks save_draft_on_site=True in unattended mode (even in draft_only)
    cfg_site = Autonomous24x7Config(
        output_dir=str(tmp_path / "auto_site"),
        hackerone_output_dir=str(tmp_path / "h1_site"),
        programs=["acme"],
        submission_mode="draft_only",
        save_draft_on_site=True,
        dry_run=False,
    )
    with pytest.raises(ValueError, match="save_draft_on_site=True"):
        Autonomous24x7Hunter(cfg_site)

    # Dry-run plan reports unattended_browser_site_draft_blocked=True
    cfg_site_dry = Autonomous24x7Config(
        output_dir=str(tmp_path / "auto_site_dry"),
        hackerone_output_dir=str(tmp_path / "h1_site_dry"),
        programs=["acme"],
        save_draft_on_site=True,
        dry_run=True,
    )
    plan_site = Autonomous24x7Hunter(cfg_site_dry).build_dry_run_plan()
    assert plan_site["unattended_browser_site_draft_blocked"] is True

    # 2. When interactive wait_for_human_fn IS supplied, port_findings receives it cleanly
    seen_wait_fns: List[Any] = []
    repo_dir = tmp_path / "repo_site"
    repo_dir.mkdir()
    porter = HackerOnePorter(output_dir=str(tmp_path / "h1_site_ok"))
    orig_port = porter.port_findings

    def _spy_port(*args: Any, **kwargs: Any) -> Dict[str, Any]:
        seen_wait_fns.append(kwargs.get("wait_for_human_fn"))
        kwargs["save_draft_on_site"] = False
        kwargs["use_browser"] = False
        return orig_port(*args, **kwargs)

    porter.port_findings = _spy_port  # type: ignore[method-assign]
    my_wait = lambda prompt: ""  # noqa: E731
    cfg_site_ok = Autonomous24x7Config(
        output_dir=str(tmp_path / "auto_site_ok"),
        hackerone_output_dir=str(tmp_path / "h1_site_ok"),
        programs=["acme"],
        local_repos=[str(repo_dir)],
        save_draft_on_site=True,
        dry_run=False,
    )
    h_ok = Autonomous24x7Hunter(
        cfg_site_ok,
        porter=porter,
        wait_for_human_fn=my_wait,
        memory_reclaimer=MemoryReclaimer(
            memory_probe_fn=lambda: (32.0, 24.0, 0.0),
            rss_probe_fn=lambda: 150.0,
            os_trim_fn=lambda: (True, "mock"),
        ),
        rl_sync_fn=lambda **kw: {"status": "ok", "priors": {}},
        repo_scan_fn=lambda **kw: {
            "verified_exploits": [_make_clean_runtime_finding("RT-SITE-1", "src/a.py", 5, "Critical SSRF")]
        },
    )
    assert h_ok.run_once()["status"] == "completed"
    assert seen_wait_fns == [my_wait]

    # 3. CLI blocks --hackerone-save-site-draft in unattended live hunt-24x7
    with pytest.raises(ValueError, match="--hackerone-save-site-draft"):
        main_swarm(["hunt-24x7", "--hackerone-save-site-draft", "--output-dir", str(tmp_path / "cli_site")])

    # 4. Mission Control: strict boolean parsing (string "false" must NOT arm auto_submit_clean!),
    #    blocks save_draft_on_site=True, wires cycle_output_dir/har_dir, and does not leak probe clearers
    orch = MissionControlOrchestrator(
        reports_root=str(tmp_path / "mc_strict"),
        db_path=str(tmp_path / "mc_strict.db"),
    )
    srv = MissionControlServer(host="127.0.0.1", port=0, orchestrator=orch)
    host, port = srv.start_background()
    base = f"http://{host}:{port}"
    tok_hdr = {"X-RFCHunt-Token": srv.session_token}
    try:
        assert orch.memory_reclaimer.cycle_output_dir == (tmp_path / "mc_strict").resolve() / "autonomous_24x7"
        assert orch.memory_reclaimer.har_dir == (tmp_path / "mc_strict").resolve() / "autonomous_24x7" / "captured_hars"

        # GET status probe must not leak autonomous_24x7_cycle_cache into MC reclaimer
        st_code, _ = _http_json(f"{base}/api/daemon/status")
        assert st_code == 200
        assert "autonomous_24x7_cycle_cache" not in orch.memory_reclaimer._cache_clearers

        # String "false" for pre_authorized_submit MUST return 403, NOT arm auto_submit_clean!
        code_str_false, body_str_false = _http_json(
            f"{base}/api/daemon/start",
            method="POST",
            headers=tok_hdr,
            payload={
                "submission_mode": "auto_submit_clean",
                "pre_authorized_submit": "false",
                "dry_run": True,
            },
        )
        assert code_str_false == 403
        assert "pre_authorized_submit" in body_str_false["error"]

        # Unattended save_draft_on_site=True rejected with HTTP 400
        code_site_mc, body_site_mc = _http_json(
            f"{base}/api/daemon/start",
            method="POST",
            headers=tok_hdr,
            payload={"save_draft_on_site": True, "dry_run": False},
        )
        assert code_site_mc == 400
        assert "save_draft_on_site" in body_site_mc["error"]

        # max_retained_cycle_dirs forwarded without mutating shared server reclaimer
        orig_server_cdirs = orch.memory_reclaimer.policy.max_retained_cycle_dirs
        code_cdir, plan_cdir = _http_json(
            f"{base}/api/daemon/start",
            method="POST",
            headers=tok_hdr,
            payload={"programs": ["acme"], "max_retained_cycle_dirs": 3, "dry_run": True},
        )
        assert code_cdir == 202
        assert plan_cdir["adaptive_memory_profile"]["max_retained_cycle_dirs"] == 3
        assert orch.memory_reclaimer.policy.max_retained_cycle_dirs == orig_server_cdirs
    finally:
        srv.stop()

    # 5. MCP normalizes uppercase submission_mode before pre_authorized_submit check
    with TerminatorMCPServer(db_path=str(tmp_path / "mcp_case.db")) as mcp_srv:
        with pytest.raises(PermissionError, match="pre_authorized_submit"):
            mcp_srv._execute_tool(
                "run_autonomous_24x7_cycle",
                {
                    "submission_mode": "AUTO_SUBMIT_CLEAN",
                    "pre_authorized_submit": False,
                    "dry_run": False,
                    "output_dir": str(tmp_path / "mcp_case_out"),
                },
            )


def test_same_cycle_cooldown_enforcement_rate_limit_dict_and_queued_cool_off_duplicate_transitions(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo_dir = tmp_path / "repo_cd"
    repo_dir.mkdir()
    fake_clock = {"t": 1_772_000_000.0}
    submitted: List[str] = []

    porter = HackerOnePorter(output_dir=str(tmp_path / "h1_cd"))
    porter.api_client.submit_report_api = lambda d, **kw: (  # type: ignore[method-assign]
        submitted.append(d.draft_id) or {"data": {"id": f"cd-{len(submitted)}"}}
    )

    first_scan = {"done": False}

    def _scan(**kwargs: Any) -> Dict[str, Any]:
        if first_scan["done"]:
            return {"verified_exploits": []}
        first_scan["done"] = True
        return {
            "verified_exploits": [
                _make_clean_runtime_finding("CD-1", "src/x.py", 10, "Critical SQLi 1"),
                _make_clean_runtime_finding("CD-2", "src/y.py", 20, "Critical SQLi 2"),
            ]
        }

    # Even with max_submissions_per_cycle=2, submit_cooldown_sec=3600 MUST limit Cycle 1 to 1 submit + 1 queued!
    cfg = Autonomous24x7Config(
        output_dir=str(tmp_path / "auto_cd"),
        hackerone_output_dir=str(tmp_path / "h1_cd"),
        programs=["acme"],
        local_repos=[str(repo_dir)],
        submission_mode="auto_submit_clean",
        pre_authorized_submit=True,
        delivery_mode="api",
        submit_cooldown_sec=3600.0,
        max_submissions_per_24h=5,
        max_submissions_per_cycle=2,
    )
    hunter = Autonomous24x7Hunter(
        cfg,
        porter=porter,
        memory_reclaimer=MemoryReclaimer(
            memory_probe_fn=lambda: (32.0, 24.0, 0.0),
            rss_probe_fn=lambda: 150.0,
            os_trim_fn=lambda: (True, "mock"),
        ),
        rl_sync_fn=lambda **kw: {"status": "ok", "priors": {}},
        repo_scan_fn=_scan,
        clock_fn=lambda: fake_clock["t"],
    )
    r1 = hunter.run_once()
    assert r1["submitted_count"] == 1
    assert r1["queued_cooldown_count"] == 1
    assert len(submitted) == 1

    # On Cycle 2 with RFCHUNT_HACKERONE_COOL_OFF=1, the previously queued draft transitions to held_cool_off!
    monkeypatch.setenv("RFCHUNT_HACKERONE_COOL_OFF", "1")
    fake_clock["t"] += 4000.0
    r2 = hunter.run_once()
    assert r2["state"] == "PAUSED_COOL_OFF"
    assert r2["submitted_count"] == 0
    queued_remaining = porter.ticket_store.list_tickets(program_handle="acme", state="queued_cooldown")
    held_tickets = porter.ticket_store.list_tickets(program_handle="acme", state="held_cool_off")
    assert queued_remaining == []
    assert len(held_tickets) == 1

    # Stale queued_cooldown draft whose fingerprint is already in the submitted ledger
    # must transition cleanly to duplicate_risk_hold and remove its queued snapshot file.
    monkeypatch.delenv("RFCHUNT_HACKERONE_COOL_OFF", raising=False)
    dup_clock = {"t": 1_772_100_000.0}
    dup_submitted: List[str] = []
    porter_dup = HackerOnePorter(output_dir=str(tmp_path / "h1_dup_hold"))
    porter_dup.api_client.submit_report_api = lambda d, **kw: (  # type: ignore[method-assign]
        dup_submitted.append(d.draft_id) or {"data": {"id": f"dup-{len(dup_submitted)}"}}
    )
    dup_scan_state = {"done": False}

    def _dup_scan(**kwargs: Any) -> Dict[str, Any]:
        if dup_scan_state["done"]:
            return {"verified_exploits": []}
        dup_scan_state["done"] = True
        return {
            "verified_exploits": [
                _make_clean_runtime_finding("DUP-1", "src/d1.py", 11, "Critical SSRF 1"),
                _make_clean_runtime_finding("DUP-2", "src/d2.py", 22, "Critical SSRF 2"),
            ]
        }

    h_dup = Autonomous24x7Hunter(
        Autonomous24x7Config(
            output_dir=str(tmp_path / "auto_dup_hold"),
            hackerone_output_dir=str(tmp_path / "h1_dup_hold"),
            programs=["acme"],
            local_repos=[str(repo_dir)],
            submission_mode="auto_submit_clean",
            pre_authorized_submit=True,
            delivery_mode="api",
            submit_cooldown_sec=3600.0,
            max_submissions_per_24h=5,
            max_submissions_per_cycle=2,
        ),
        porter=porter_dup,
        memory_reclaimer=MemoryReclaimer(
            memory_probe_fn=lambda: (32.0, 24.0, 0.0),
            rss_probe_fn=lambda: 150.0,
            os_trim_fn=lambda: (True, "mock"),
        ),
        rl_sync_fn=lambda **kw: {"status": "ok", "priors": {}},
        repo_scan_fn=_dup_scan,
        clock_fn=lambda: dup_clock["t"],
    )
    r_dup1 = h_dup.run_once()
    assert r_dup1["submitted_count"] == 1
    assert r_dup1["queued_cooldown_count"] == 1
    queued_before = porter_dup.ticket_store.list_tickets(program_handle="acme", state="queued_cooldown")
    assert len(queued_before) == 1
    stale_draft_id = str(queued_before[0]["draft_id"])
    stale_snap = h_dup._queued_snapshot_path(stale_draft_id)
    assert stale_snap.is_file()
    stale_fp = str(json.loads(stale_snap.read_text(encoding="utf-8"))["draft"]["fingerprint"])
    assert stale_fp

    # Simulate out-of-band submission recording the queued draft's fingerprint into the ledger
    dup_ledger = porter_dup._load_ledger()
    dup_fps = list(dup_ledger.get("submitted_fingerprints") or [])
    if stale_fp not in dup_fps:
        dup_fps.append(stale_fp)
    dup_ledger["submitted_fingerprints"] = dup_fps
    porter_dup.ledger_path.write_text(json.dumps(dup_ledger, indent=2), encoding="utf-8")

    dup_clock["t"] += 4000.0
    r_dup2 = h_dup.run_once()
    assert r_dup2["status"] == "completed"
    assert r_dup2["submitted_count"] == 0
    assert r_dup2["blocked_violations_count"] >= 1
    assert any(
        b.get("draft_id") == stale_draft_id
        and any(v.get("code") == "already_submitted_fingerprint" for v in (b.get("violations") or []))
        for b in (r_dup2.get("blocked_drafts") or [])
    )
    assert porter_dup.ticket_store.list_tickets(program_handle="acme", state="queued_cooldown") == []
    dup_holds = porter_dup.ticket_store.list_tickets(program_handle="acme", state="duplicate_risk_hold")
    assert len(dup_holds) == 1
    assert dup_holds[0]["draft_id"] == stale_draft_id
    assert not stale_snap.exists()

    # Subsequent cycle does not re-load or re-block the resolved stale draft
    dup_clock["t"] += 4000.0
    r_dup3 = h_dup.run_once()
    assert r_dup3["eligible_drafts_count"] == 0
    assert r_dup3["blocked_violations_count"] == 0

    # Non-exception HTTP 429 dict response also trips violation breaker & engages cooldown
    monkeypatch.delenv("RFCHUNT_HACKERONE_COOL_OFF", raising=False)
    porter_429 = HackerOnePorter(output_dir=str(tmp_path / "h1_429_dict"))
    porter_429.submit_draft_if_clean = lambda d, **kw: {  # type: ignore[method-assign]
        "draft_id": d.draft_id,
        "submitted": False,
        "status_code": 429,
        "detail": "Too many requests",
    }
    h_429 = Autonomous24x7Hunter(
        Autonomous24x7Config(
            output_dir=str(tmp_path / "auto_429_dict"),
            hackerone_output_dir=str(tmp_path / "h1_429_dict"),
            programs=["acme"],
            local_repos=[str(repo_dir)],
            submission_mode="auto_submit_clean",
            pre_authorized_submit=True,
            delivery_mode="api",
            submit_cooldown_sec=1800.0,
        ),
        porter=porter_429,
        memory_reclaimer=MemoryReclaimer(
            memory_probe_fn=lambda: (32.0, 24.0, 0.0),
            rss_probe_fn=lambda: 150.0,
            os_trim_fn=lambda: (True, "mock"),
        ),
        rl_sync_fn=lambda **kw: {"status": "ok", "priors": {}},
        repo_scan_fn=lambda **kw: {
            "verified_exploits": [_make_clean_runtime_finding("RT-429-DICT", "src/z.py", 12, "Critical RCE")]
        },
    )
    r429 = h_429.run_once()
    assert r429["violation_breaker_tripped"] is True
    assert r429["state"] == "PAUSED_COOL_OFF"
    assert r429["cooldown_active"] is True


def test_proxy_auto_schemeless_loopback_target_and_cli_phi_flag_defaults(tmp_path: Path) -> None:
    from engine.cli_cmd_ops import cmd_hunt_24x7

    # 1. Real CLI argparse: enable_phi_scan defaults to True, --no-phi disables it
    args_def = parse_swarm_arguments(["hunt-24x7", "--output-dir", str(tmp_path / "cli_phi1"), "--dry-run"])
    plan_def = cmd_hunt_24x7(args_def, return_dict_only=True)
    assert plan_def["config"]["enable_phi_scan"] is True

    args_nophi = parse_swarm_arguments(["hunt-24x7", "--no-phi", "--output-dir", str(tmp_path / "cli_phi2"), "--dry-run"])
    plan_nophi = cmd_hunt_24x7(args_nophi, return_dict_only=True)
    assert plan_nophi["config"]["enable_phi_scan"] is False

    # 2. proxy_target="auto" + scheme-less loopback target_url works end-to-end and cleans up ephemeral proxy
    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            body = b"fetch('/api/internal/keys'); const tok = 'ghp_1234567890abcdefghijklmnopqrstuvwxyz';"
            self.send_response(200)
            self.send_header("Content-Type", "application/javascript")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = int(httpd.server_address[1])
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    try:
        cfg = Autonomous24x7Config(
            output_dir=str(tmp_path / "auto_proxy_auto"),
            hackerone_output_dir=str(tmp_path / "h1_proxy_auto"),
            programs=["acme"],
            proxy_target="auto",
            target_urls=[f"127.0.0.1:{port}/bundle.js"],
            authorized=True,
            enable_rea=True,
            enable_har_llm=False,
        )
        h = Autonomous24x7Hunter(
            cfg,
            memory_reclaimer=MemoryReclaimer(
                memory_probe_fn=lambda: (32.0, 24.0, 0.0),
                rss_probe_fn=lambda: 150.0,
                os_trim_fn=lambda: (True, "mock"),
            ),
            rl_sync_fn=lambda **kw: {"status": "ok", "priors": {}},
        )
        res = h.run_once()
        assert res["status"] == "completed"
        assert res["har_files_hunted"] == 1
        assert res["har_findings_count"] >= 1
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_high_memory_workstation_keeps_ollama_warm_across_default_cycles_and_unloads_on_long_sleep(
    tmp_path: Path,
) -> None:
    unload_calls: List[str] = []

    def _mk_ws_reclaimer() -> MemoryReclaimer:
        return MemoryReclaimer(
            tier_override="workstation",
            memory_probe_fn=lambda: (64.0, 48.0, 24576.0),
            rss_probe_fn=lambda: 320.0,
            os_trim_fn=lambda: (True, "mock"),
            ollama_unload_fn=lambda ep: (unload_calls.append(ep) or {"status": "unloaded", "unloaded_models": ["qwen2.5:32b"]}),
        )

    # Normal 5-minute default cycle on 64 GB workstation (keep_alive="30m") keeps models warm!
    h_warm = Autonomous24x7Hunter(
        Autonomous24x7Config(
            output_dir=str(tmp_path / "ws_warm"),
            hackerone_output_dir=str(tmp_path / "ws_warm_h1"),
            programs=["acme"],
            cycle_interval_sec=300.0,
        ),
        memory_reclaimer=_mk_ws_reclaimer(),
        rl_sync_fn=lambda **kw: {"status": "ok", "priors": {}},
    )
    r_warm = h_warm.run_once()
    assert r_warm["status"] == "completed"
    assert r_warm["memory_reclaim"]["entering_cooldown"] is False
    assert r_warm["memory_reclaim"]["ollama_unload_triggered"] is False
    assert unload_calls == []

    # Long inter-cycle sleep >= keep_alive ("30m" = 1800s) triggers cooldown Ollama unload cleanly
    h_sleep = Autonomous24x7Hunter(
        Autonomous24x7Config(
            output_dir=str(tmp_path / "ws_sleep"),
            hackerone_output_dir=str(tmp_path / "ws_sleep_h1"),
            programs=["acme"],
            cycle_interval_sec=1800.0,
        ),
        memory_reclaimer=_mk_ws_reclaimer(),
        rl_sync_fn=lambda **kw: {"status": "ok", "priors": {}},
    )
    r_sleep = h_sleep.run_once()
    assert r_sleep["status"] == "completed"
    assert r_sleep["memory_reclaim"]["entering_cooldown"] is True
    assert r_sleep["memory_reclaim"]["ollama_unload_triggered"] is True
    assert len(unload_calls) == 1


def test_stop_preserves_running_thread_on_timeout_and_max_consecutive_errors_status(
    tmp_path: Path,
) -> None:
    # 1. stop() timing out while a cycle is still executing MUST NOT blind is_running() or permit a 2nd thread
    started_ev = threading.Event()
    release_ev = threading.Event()

    def _blocking_rl(**kw: Any) -> Dict[str, Any]:
        started_ev.set()
        release_ev.wait(timeout=3.0)
        return {"status": "ok", "priors": {}}

    h_bg = Autonomous24x7Hunter(
        Autonomous24x7Config(
            output_dir=str(tmp_path / "bg_timeout"),
            hackerone_output_dir=str(tmp_path / "bg_timeout_h1"),
            programs=["acme"],
            max_cycles=1,
            cycle_interval_sec=0.0,
        ),
        memory_reclaimer=MemoryReclaimer(
            memory_probe_fn=lambda: (32.0, 24.0, 0.0),
            rss_probe_fn=lambda: 150.0,
            os_trim_fn=lambda: (True, "mock"),
        ),
        rl_sync_fn=_blocking_rl,
    )
    h_bg.start_background()
    assert started_ev.wait(timeout=2.0)
    try:
        h_bg.stop(timeout=0.1)
        assert h_bg.is_running() is True
        dup_start = h_bg.start_background()
        assert dup_start["status"] == "already_running"
    finally:
        release_ev.set()
        h_bg.stop(timeout=5.0)
    assert h_bg.is_running() is False

    # 2. run_forever() terminating on max_consecutive_errors reports truthful status (not completed_max_cycles)
    h_err = Autonomous24x7Hunter(
        Autonomous24x7Config(
            output_dir=str(tmp_path / "err_exit"),
            hackerone_output_dir=str(tmp_path / "err_exit_h1"),
            programs=["acme"],
            max_cycles=0,
            max_consecutive_errors=2,
            cycle_interval_sec=0.0,
            error_backoff_base_sec=0.0,
        ),
        memory_reclaimer=MemoryReclaimer(
            memory_probe_fn=lambda: (32.0, 24.0, 0.0),
            rss_probe_fn=lambda: 150.0,
            os_trim_fn=lambda: (True, "mock"),
        ),
        rl_sync_fn=lambda **kw: (_ for _ in ()).throw(RuntimeError("transient_failure")),
        sleep_fn=lambda s: None,
    )
    err_out = h_err.run_forever()
    assert err_out["status"] == "stopped_max_consecutive_errors"
    assert err_out["cycles_executed"] == 2


def test_post_submit_24h_slot_cap_cooldown_nested_429_and_cool_off_plus_duplicate_priority(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("RFCHUNT_HACKERONE_COOL_OFF", raising=False)
    repo_dir = tmp_path / "repo_slots"
    repo_dir.mkdir()

    # 1. submit_cooldown_sec=0.0 with max_submissions_per_24h=1 must still report COOLDOWN (~86400s) after 1st submit
    clock1 = {"t": 1_773_000_000.0}
    porter1 = HackerOnePorter(output_dir=str(tmp_path / "h1_slot24"))
    porter1.api_client.submit_report_api = lambda d, **kw: {"data": {"id": "slot-1"}}  # type: ignore[method-assign]
    h1 = Autonomous24x7Hunter(
        Autonomous24x7Config(
            output_dir=str(tmp_path / "auto_slot24"),
            hackerone_output_dir=str(tmp_path / "h1_slot24"),
            programs=["acme"],
            local_repos=[str(repo_dir)],
            submission_mode="auto_submit_clean",
            pre_authorized_submit=True,
            delivery_mode="api",
            submit_cooldown_sec=0.0,
            max_submissions_per_24h=1,
            max_submissions_per_cycle=1,
        ),
        porter=porter1,
        memory_reclaimer=MemoryReclaimer(
            memory_probe_fn=lambda: (32.0, 24.0, 0.0),
            rss_probe_fn=lambda: 150.0,
            os_trim_fn=lambda: (True, "mock"),
        ),
        rl_sync_fn=lambda **kw: {"status": "ok", "priors": {}},
        repo_scan_fn=lambda **kw: {"verified_exploits": [_make_clean_runtime_finding("SLOT-1", "src/s.py", 9, "Critical SSRF")]},
        clock_fn=lambda: clock1["t"],
    )
    r_slot = h1.run_once()
    assert r_slot["submitted_count"] == 1
    assert r_slot["cooldown_active"] is True
    assert r_slot["cooldown_remaining_sec"] >= 86000.0
    assert r_slot["state"] == "COOLDOWN"

    # 2. Nested string HTTP 429 dict response trips violation breaker
    for idx, payload in enumerate(
        (
            {"draft_id": "d", "submitted": False, "api_result": {"status_code": "429"}},
            {"draft_id": "d", "submitted": False, "error": "Upstream returned HTTP 429"},
        ),
        start=1,
    ):
        porter_n = HackerOnePorter(output_dir=str(tmp_path / f"h1_nested429_{idx}"))
        porter_n.submit_draft_if_clean = lambda d, _p=payload, **kw: dict(_p, draft_id=d.draft_id)  # type: ignore[method-assign]
        h_n = Autonomous24x7Hunter(
            Autonomous24x7Config(
                output_dir=str(tmp_path / f"auto_nested429_{idx}"),
                hackerone_output_dir=str(tmp_path / f"h1_nested429_{idx}"),
                programs=["acme"],
                local_repos=[str(repo_dir)],
                submission_mode="auto_submit_clean",
                pre_authorized_submit=True,
                delivery_mode="api",
                submit_cooldown_sec=1200.0,
            ),
            porter=porter_n,
            memory_reclaimer=MemoryReclaimer(
                memory_probe_fn=lambda: (32.0, 24.0, 0.0),
                rss_probe_fn=lambda: 150.0,
                os_trim_fn=lambda: (True, "mock"),
            ),
            rl_sync_fn=lambda **kw: {"status": "ok", "priors": {}},
            repo_scan_fn=lambda **kw: {"verified_exploits": [_make_clean_runtime_finding(f"N429-{idx}", "src/n.py", 7, "Critical SSRF")]},
        )
        rn = h_n.run_once()
        assert rn["violation_breaker_tripped"] is True
        assert rn["state"] == "PAUSED_COOL_OFF"

    # 3. Combined RFCHUNT_HACKERONE_COOL_OFF=1 + already-submitted queued draft transitions to duplicate_risk_hold
    clock_c = {"t": 1_773_100_000.0}
    porter_c = HackerOnePorter(output_dir=str(tmp_path / "h1_combo"))
    combo_subs: List[str] = []
    porter_c.api_client.submit_report_api = lambda d, **kw: (  # type: ignore[method-assign]
        combo_subs.append(d.draft_id) or {"data": {"id": f"c-{len(combo_subs)}"}}
    )
    combo_scan_ran = {"done": False}

    def _combo_scan(**kw: Any) -> Dict[str, Any]:
        if combo_scan_ran["done"]:
            return {"verified_exploits": []}
        combo_scan_ran["done"] = True
        return {
            "verified_exploits": [
                _make_clean_runtime_finding("CMB-1", "src/c1.py", 10, "Critical SSRF 1"),
                _make_clean_runtime_finding("CMB-2", "src/c2.py", 20, "Critical SSRF 2"),
            ]
        }

    h_c = Autonomous24x7Hunter(
        Autonomous24x7Config(
            output_dir=str(tmp_path / "auto_combo"),
            hackerone_output_dir=str(tmp_path / "h1_combo"),
            programs=["acme"],
            local_repos=[str(repo_dir)],
            submission_mode="auto_submit_clean",
            pre_authorized_submit=True,
            delivery_mode="api",
            submit_cooldown_sec=3600.0,
            max_submissions_per_24h=5,
            max_submissions_per_cycle=2,
        ),
        porter=porter_c,
        memory_reclaimer=MemoryReclaimer(
            memory_probe_fn=lambda: (32.0, 24.0, 0.0),
            rss_probe_fn=lambda: 150.0,
            os_trim_fn=lambda: (True, "mock"),
        ),
        rl_sync_fn=lambda **kw: {"status": "ok", "priors": {}},
        repo_scan_fn=_combo_scan,
        clock_fn=lambda: clock_c["t"],
    )
    rc1 = h_c.run_once()
    assert rc1["submitted_count"] == 1
    assert rc1["queued_cooldown_count"] == 1
    q_rows = porter_c.ticket_store.list_tickets(program_handle="acme", state="queued_cooldown")
    assert len(q_rows) == 1
    q_did = str(q_rows[0]["draft_id"])
    q_snap = h_c._queued_snapshot_path(q_did)
    q_fp = str(json.loads(q_snap.read_text(encoding="utf-8"))["draft"]["fingerprint"])
    led = porter_c._load_ledger()
    led["submitted_fingerprints"] = sorted(set(list(led.get("submitted_fingerprints") or []) + [q_fp]))
    porter_c.ledger_path.write_text(json.dumps(led, indent=2), encoding="utf-8")

    monkeypatch.setenv("RFCHUNT_HACKERONE_COOL_OFF", "1")
    clock_c["t"] += 4000.0
    rc2 = h_c.run_once()
    assert rc2["state"] == "PAUSED_COOL_OFF"
    assert porter_c.ticket_store.list_tickets(program_handle="acme", state="queued_cooldown") == []
    dup_rows = porter_c.ticket_store.list_tickets(program_handle="acme", state="duplicate_risk_hold")
    assert len(dup_rows) == 1 and dup_rows[0]["draft_id"] == q_did
    assert not q_snap.exists()


def test_mission_control_status_probe_race_safety_dry_run_isolation_and_strict_parsing(
    tmp_path: Path,
) -> None:
    from engine.mission_control_server import MissionControlOrchestrator, MissionControlServer

    orch = MissionControlOrchestrator(
        reports_root=str(tmp_path / "mc_iso"),
        db_path=str(tmp_path / "mc_iso.db"),
    )
    # Pre-register a simulated live clearer on shared reclaimer; status probe must NEVER touch it
    orch.memory_reclaimer.register_cache_clearer("autonomous_24x7_cycle_cache", lambda: None)
    st = orch.get_daemon_24x7_status()
    assert "autonomous_24x7_cycle_cache" in orch.memory_reclaimer._cache_clearers
    assert st["memory"]["registered_cache_clearers"] == orch.memory_reclaimer.get_status()["registered_cache_clearers"]

    # dry_run=True must NOT overwrite _daemon_24x7, emit RUNNING SSE, or split string programs into chars
    sse_events: List[Any] = []
    orig_bc = orch._broadcast
    orch._broadcast = lambda ev, data: (sse_events.append((ev, data)) or orig_bc(ev, data))  # type: ignore[method-assign]

    srv = MissionControlServer(host="127.0.0.1", port=0, orchestrator=orch)
    host, port = srv.start_background()
    base = f"http://{host}:{port}"
    tok_hdr = {"X-RFCHunt-Token": srv.session_token}
    try:
        code_dry, body_dry = _http_json(
            f"{base}/api/daemon/start",
            method="POST",
            headers=tok_hdr,
            payload={"dry_run": True, "programs": "acme, beta", "memory_tier": "workstation"},
        )
        assert code_dry == 202
        assert body_dry["config"]["programs"] == ["acme", "beta"]
        assert orch._daemon_24x7 is None
        assert not any(ev == "daemon_24x7_started" for ev, _ in sse_events)

        # Invalid list/numeric field types must return HTTP 400 (not HTTP 500)
        code_bad_int, _ = _http_json(
            f"{base}/api/daemon/start",
            method="POST",
            headers=tok_hdr,
            payload={"dry_run": True, "max_cycles": {"bad": 1}},
        )
        assert code_bad_int == 400
        code_bad_list, _ = _http_json(
            f"{base}/api/daemon/start",
            method="POST",
            headers=tok_hdr,
            payload={"dry_run": True, "programs": 12345},
        )
        assert code_bad_list == 400
    finally:
        srv.stop()


def test_sqlite_connections_closed_processed_hars_bounded_and_har_arbiter_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import sqlite3
    import fusion_engine
    from engine.har_threat_hunter import HarThreatHunter

    # 1. Autonomous24x7StateStore & HackerOneTicketStore close SQLite handles immediately (Windows unlink-safe!)
    h_db = Autonomous24x7Hunter(
        Autonomous24x7Config(
            output_dir=str(tmp_path / "db_close_auto"),
            hackerone_output_dir=str(tmp_path / "db_close_h1"),
            programs=["acme"],
            max_cycles=1,
            cycle_interval_sec=0.0,
        ),
        memory_reclaimer=MemoryReclaimer(
            memory_probe_fn=lambda: (32.0, 24.0, 0.0),
            rss_probe_fn=lambda: 150.0,
            os_trim_fn=lambda: (True, "mock"),
        ),
        rl_sync_fn=lambda **kw: {"status": "ok", "priors": {}},
    )
    h_db.run_forever()
    # Record 505 HAR digests into a store with max_cycle_history=10 (bound = max(500, 100) = 500)
    h_db.state_store.max_cycle_history = 10
    for i in range(505):
        h_db.state_store.mark_har_processed(f"sha_{i:04d}", f"/tmp/{i}.har", 0)
    conn = sqlite3.connect(str(h_db.state_store.db_path))
    try:
        cnt = conn.execute("SELECT COUNT(*) FROM processed_hars").fetchone()[0]
    finally:
        conn.close()
    assert cnt == 500
    # Unlinking the SQLite DB immediately without gc.collect() proves zero leaked handles!
    h_db.state_store.db_path.unlink()
    assert not h_db.state_store.db_path.exists()

    # 2. HarThreatHunter closes FusionArbiter context manager cleanly on every LLM correlation call
    closed_flags: List[bool] = []

    class _SpyArbiter:
        def __init__(self, **kwargs: Any) -> None:
            self.kwargs = kwargs

        def __enter__(self) -> "_SpyArbiter":
            return self

        def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
            closed_flags.append(True)
            return False

        def arbitrate_structured_json(self, **kwargs: Any) -> Dict[str, Any]:
            return {"status": "ok", "data": {"correlations": [], "summary": "clean"}, "participating_models": ["local-qwen"]}

    monkeypatch.setattr(fusion_engine, "FusionArbiter", _SpyArbiter)
    monkeypatch.delenv("RFCHUNT_OFFLINE", raising=False)
    har_hunter = HarThreatHunter(
        reports_dir=str(tmp_path / "har_close_rep"),
        enable_rea=False,
        enable_llm=True,
        force_ollama=True,
    )
    har_hunter.analyze_har_dict(
        {
            "log": {
                "version": "1.2",
                "entries": [
                    {
                        "request": {"method": "GET", "url": "https://example.com/api", "headers": []},
                        "response": {"status": 200, "headers": [], "content": {"mimeType": "application/json", "text": "{}"}},
                    }
                ],
            }
        },
        source_label="https://example.com/api",
        write_reports=False,
    )
    assert closed_flags == [True]


def _init_git_repo(repo_dir: Path, filename: str = "app.py", content: str = "print('v1')\n") -> str:
    import subprocess

    repo_dir.mkdir(parents=True, exist_ok=True)
    kw: Dict[str, Any] = {
        "cwd": str(repo_dir),
        "capture_output": True,
        "text": True,
        "check": True,
        "shell": False,
    }
    if os.name == "nt":
        kw["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
    subprocess.run(["git", "init"], **kw)
    subprocess.run(["git", "config", "user.name", "RFCHunt Test"], **kw)
    subprocess.run(["git", "config", "user.email", "test@rfchunt.local"], **kw)
    target_file = repo_dir / filename
    target_file.parent.mkdir(parents=True, exist_ok=True)
    target_file.write_text(content, encoding="utf-8")
    subprocess.run(["git", "add", "."], **kw)
    subprocess.run(["git", "commit", "-m", f"add {filename}"], **kw)
    sha = subprocess.run(["git", "rev-parse", "HEAD"], **kw).stdout.strip()
    return sha


def _commit_git_change(repo_dir: Path, filename: str, content: str) -> str:
    import subprocess

    kw: Dict[str, Any] = {
        "cwd": str(repo_dir),
        "capture_output": True,
        "text": True,
        "check": True,
        "shell": False,
    }
    if os.name == "nt":
        kw["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
    target_file = repo_dir / filename
    target_file.parent.mkdir(parents=True, exist_ok=True)
    target_file.write_text(content, encoding="utf-8")
    subprocess.run(["git", "add", "."], **kw)
    subprocess.run(["git", "commit", "-m", f"update {filename}"], **kw)
    return subprocess.run(["git", "rev-parse", "HEAD"], **kw).stdout.strip()


def test_violation_cooldown_continues_hunting_stages_drafts_and_auto_resumes_submission(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("RFCHUNT_HACKERONE_COOL_OFF", raising=False)
    targets_dir = tmp_path / "targets"
    repo_a = targets_dir / "repo_a"
    repo_b = targets_dir / "repo_b"
    _init_git_repo(repo_a, "a.py", "x = 1\n")
    _init_git_repo(repo_b, "b.py", "y = 2\n")

    now = [1_700_000_000.0]
    rl_state = {"violation": True}
    submitted_ids: List[str] = []

    def _fake_rl_sync(**kw: Any) -> Dict[str, Any]:
        if rl_state["violation"]:
            return {
                "status": "ok",
                "outcomes": [
                    {
                        "outcome": "not_applicable",
                        "report_id": "#4270000",
                        "subject": "HackerOne submission limit cool-off active",
                    }
                ],
                "priors": {},
            }
        return {"status": "ok", "outcomes": [], "priors": {}}

    def _fake_scan(repo: str, **kw: Any) -> Dict[str, Any]:
        rname = Path(repo).name
        return {
            "verified_exploits": [
                _make_clean_runtime_finding(
                    f"RT-{rname}",
                    f"{rname}/auth.py",
                    10,
                    f"Critical Unauthenticated Auth Bypass in {rname}",
                )
            ]
        }

    porter = HackerOnePorter(output_dir=str(tmp_path / "h1"))

    def _fake_submit(draft: Any, **kw: Any) -> Dict[str, Any]:
        submitted_ids.append(draft.draft_id)
        return {
            "submitted": True,
            "remote_id": f"H1-{len(submitted_ids)}",
            "draft_id": draft.draft_id,
            "program_handle": draft.program_handle,
            "status": "submitted",
        }

    porter.submit_draft_if_clean = _fake_submit  # type: ignore[method-assign]

    cfg = Autonomous24x7Config(
        output_dir=str(tmp_path / "auto"),
        hackerone_output_dir=str(tmp_path / "h1"),
        programs=["acme"],
        targets_dir=str(targets_dir),
        submission_mode="auto_submit_clean",
        pre_authorized_submit=True,
        delivery_mode="api",
        cycle_interval_sec=300.0,
        burst_interval_sec=5.0,
        submit_cooldown_sec=86400.0,
        violation_cooldown_sec=1800.0,
        auto_resume_after_violation_cooldown=True,
        intelligent_continuation=True,
        unchanged_repo_cooldown_sec=3600.0,
    )
    hunter = Autonomous24x7Hunter(
        cfg,
        porter=porter,
        memory_reclaimer=MemoryReclaimer(
            memory_probe_fn=lambda: (32.0, 24.0, 0.0),
            rss_probe_fn=lambda: 150.0,
            os_trim_fn=lambda: (True, "mock"),
        ),
        rl_sync_fn=_fake_rl_sync,
        repo_scan_fn=_fake_scan,
        clock_fn=lambda: now[0],
        sleep_fn=lambda s: None,
    )

    # Cycle 1: Violation breaker trips -> blocks submit, stages draft A in held_cool_off,
    # and schedules immediate continuation onto remaining unscanned repo B.
    c1 = hunter.run_once()
    assert c1["status"] == "completed"
    assert c1["state"] == "PAUSED_COOL_OFF"
    assert c1["violation_breaker_tripped"] is True
    assert c1["submitted_count"] == 0
    assert c1["queued_cooldown_count"] == 1
    assert c1["selection_reason"] == "unscanned_repo"
    assert c1["continuation_decision"]["next_action"] == "continue_hunting_during_violation_cooldown"
    assert c1["continuation_decision"]["next_sleep_sec"] == 5.0
    assert c1["continuation_decision"]["violation_cooldown_remaining_sec"] == 1800.0

    # Cycle 2 (t + 60s, still inside violation cooldown): RL sync clean, breaker MUST stay
    # tripped, hunter still audits repo B and stages clean draft B in held_cool_off.
    now[0] += 60.0
    rl_state["violation"] = False
    c2 = hunter.run_once()
    assert c2["state"] == "PAUSED_COOL_OFF"
    assert c2["violation_breaker_tripped"] is True
    assert c2["submitted_count"] == 0
    assert c2["selection_reason"] == "unscanned_repo"
    assert Path(c2["local_repo"]).name != Path(c1["local_repo"]).name
    assert c2["queued_cooldown_count"] == 1
    assert c2["continuation_decision"]["next_action"] == "wait_violation_cooldown_and_continue"
    assert len(list(hunter.queued_drafts_dir.glob("*.json"))) == 2

    # Cycle 3 (t + 1900s, past violation cooldown, but RL sync STILL reports violation):
    # Breaker must NOT auto-resume and must refresh violation cooldown.
    now[0] += 1840.0
    rl_state["violation"] = True
    c3 = hunter.run_once()
    assert c3["state"] == "PAUSED_COOL_OFF"
    assert c3["violation_breaker_tripped"] is True
    assert c3["submitted_count"] == 0
    assert c3["continuation_decision"]["violation_breaker_auto_resumed"] is False
    assert c3["continuation_decision"]["violation_cooldown_remaining_sec"] == 1800.0

    # Cycle 4 (t + 3800s, past refreshed cooldown & RL sync clean, BUT operator env lock active):
    # Must stay paused while RFCHUNT_HACKERONE_COOL_OFF=1 is set.
    now[0] += 1900.0
    rl_state["violation"] = False
    monkeypatch.setenv("RFCHUNT_HACKERONE_COOL_OFF", "1")
    c4 = hunter.run_once()
    assert c4["state"] == "PAUSED_COOL_OFF"
    assert c4["violation_breaker_tripped"] is True
    assert c4["submitted_count"] == 0
    assert c4["continuation_decision"]["violation_breaker_auto_resumed"] is False

    # Cycle 5 (t + 3860s, operator env lock cleared, RL sync clean, past violation cooldown):
    # Autonomously clears violation breaker, reloads held_cool_off drafts, submits 1 cleanly,
    # and keeps the second held draft queued in cooldown!
    now[0] += 60.0
    monkeypatch.delenv("RFCHUNT_HACKERONE_COOL_OFF", raising=False)
    c5 = hunter.run_once()
    assert c5["status"] == "completed"
    assert c5["violation_breaker_tripped"] is False
    assert c5["continuation_decision"]["violation_breaker_auto_resumed"] is True
    assert c5["submitted_count"] == 1
    assert c5["queued_cooldown_count"] == 1
    assert c5["state"] == "COOLDOWN"
    assert len(submitted_ids) == 1


def test_antibot_captcha_breaker_never_auto_resumes_unattended(tmp_path: Path) -> None:
    repo_dir = tmp_path / "repo"
    (repo_dir / "src").mkdir(parents=True)
    (repo_dir / "src" / "auth.py").write_text(
        "\n".join(
            [f"# line {i}" for i in range(1, 11)]
            + [
                "def check_auth(req):",
                "    return req.query",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    now = [1_700_100_000.0]
    submit_mode = {"antibot": True}

    porter = HackerOnePorter(output_dir=str(tmp_path / "h1"))

    def _fake_submit(draft: Any, **kw: Any) -> Dict[str, Any]:
        if submit_mode["antibot"]:
            return {
                "submitted": False,
                "status": "paused_antibot",
                "detail": "Cloudflare Turnstile CAPTCHA verification required before continuing.",
                "draft_id": draft.draft_id,
            }
        return {
            "submitted": True,
            "remote_id": "H1-AFTER-HUMAN",
            "draft_id": draft.draft_id,
            "program_handle": draft.program_handle,
            "status": "submitted",
        }

    porter.submit_draft_if_clean = _fake_submit  # type: ignore[method-assign]

    cfg = Autonomous24x7Config(
        output_dir=str(tmp_path / "auto"),
        hackerone_output_dir=str(tmp_path / "h1"),
        programs=["acme"],
        local_repos=[str(repo_dir)],
        submission_mode="auto_submit_clean",
        pre_authorized_submit=True,
        delivery_mode="api",
        submit_cooldown_sec=3600.0,
        violation_cooldown_sec=3600.0,
        auto_resume_after_violation_cooldown=True,
    )
    hunter = Autonomous24x7Hunter(
        cfg,
        porter=porter,
        memory_reclaimer=MemoryReclaimer(
            memory_probe_fn=lambda: (32.0, 24.0, 0.0),
            rss_probe_fn=lambda: 150.0,
            os_trim_fn=lambda: (True, "mock"),
        ),
        rl_sync_fn=lambda **kw: {"status": "ok", "priors": {}},
        repo_scan_fn=lambda **kw: {
            "verified_exploits": [_make_clean_runtime_finding("RT-AB", "src/auth.py", 12, "Critical Auth Bypass")]
        },
        clock_fn=lambda: now[0],
    )

    c1 = hunter.run_once()
    assert c1["violation_breaker_tripped"] is True
    assert c1["submitted_count"] == 0
    assert c1["state"] == "PAUSED_COOL_OFF"

    # Even well past cooldown, an anti-bot/CAPTCHA challenge MUST NEVER auto-resume unattended
    now[0] += 100_000.0
    submit_mode["antibot"] = False
    c2 = hunter.run_once()
    assert c2["violation_breaker_tripped"] is True
    assert c2["submitted_count"] == 0
    assert c2["continuation_decision"]["violation_breaker_auto_resumed"] is False

    # Manual operator reset clears the anti-bot lock and resumes cleanly
    hunter.reset_violation_breaker("human_verified")
    c3 = hunter.run_once()
    assert c3["violation_breaker_tripped"] is False
    assert c3["submitted_count"] == 1


def test_intelligent_multi_repo_targets_dir_git_head_and_adaptive_pacing(tmp_path: Path) -> None:
    targets_dir = tmp_path / "targets"
    alpha = targets_dir / "alpha"
    beta = targets_dir / "beta"
    scratch = targets_dir / "notes"
    scratch.mkdir(parents=True)
    (scratch / "readme.txt").write_text("not a git repo", encoding="utf-8")

    sha_a1 = _init_git_repo(alpha, "main.py", "print('a1')\n")
    _init_git_repo(beta, "main.py", "print('b1')\n")

    now = [1_700_200_000.0]
    sleeps: List[float] = []
    scanned_repos: List[str] = []

    def _fake_sleep(sec: float) -> None:
        sleeps.append(sec)
        now[0] += sec

    def _fake_scan(repo: str, **kw: Any) -> Dict[str, Any]:
        scanned_repos.append(Path(repo).name)
        return {"verified_exploits": [], "findings": []}

    cfg = Autonomous24x7Config(
        output_dir=str(tmp_path / "auto"),
        hackerone_output_dir=str(tmp_path / "h1"),
        programs=["chia_network"],
        targets_dir=str(targets_dir),
        max_cycles=3,
        cycle_interval_sec=120.0,
        burst_interval_sec=5.0,
        max_idle_interval_sec=600.0,
        unchanged_repo_cooldown_sec=3600.0,
        intelligent_continuation=True,
    )
    hunter = Autonomous24x7Hunter(
        cfg,
        memory_reclaimer=MemoryReclaimer(
            memory_probe_fn=lambda: (32.0, 24.0, 0.0),
            rss_probe_fn=lambda: 150.0,
            os_trim_fn=lambda: (True, "mock"),
        ),
        rl_sync_fn=lambda **kw: {"status": "ok", "priors": {}},
        repo_scan_fn=_fake_scan,
        clock_fn=lambda: now[0],
        sleep_fn=_fake_sleep,
    )

    discovered = hunter._discover_repos_for_hunt()
    assert sorted(Path(p).name for p in discovered) == ["alpha", "beta"]

    res = hunter.run_forever()
    cycles = res["recent_cycles"]
    assert len(cycles) == 3
    assert scanned_repos == ["alpha", "beta"]
    assert cycles[0]["selection_reason"] == "unscanned_repo"
    assert cycles[1]["selection_reason"] == "unscanned_repo"
    assert cycles[2]["selection_reason"] == "all_repos_unchanged_idle"
    assert cycles[2]["local_repo"] == ""
    assert cycles[2]["continuation_decision"]["next_action"] == "wait_for_changes"
    # Cycle 1 burst-paced onto pending beta (5s); Cycle 2 normal interval (120s)
    assert sleeps == [5.0, 120.0]

    # Push a new commit to alpha -> Cycle 4 immediately detects new_commit_detected!
    sha_a2 = _commit_git_change(alpha, "main.py", "print('a2')\n")
    assert sha_a2 != sha_a1
    c4 = hunter.run_once()
    assert c4["selection_reason"] == "new_commit_detected"
    assert Path(c4["local_repo"]).name == "alpha"
    assert c4["repo_commit_sha"] == sha_a2


def test_hackerone_test_fixture_phi_fp_filter_and_commit_finding_dedup_with_epistemic_upgrade(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "chia_like"
    _init_git_repo(repo, "src/consensus.rs", "fn verify() {}\n")

    phase = {"step": 1}

    def _fake_scan(repo: str, **kw: Any) -> Dict[str, Any]:
        phi_fp = {
            "rule_id": "PHI-HIPAA-NPI",
            "title": "PHI NPI match inside blockchain generator test fixture",
            "severity": "CRITICAL",
            "cwe": "CWE-359",
            "file_path": "generator-tests/block-e5002df2.txt",
            "line_number": 7,
            "scanner": "PHIComplianceScanner",
            "epistemic_status": EpistemicStatus.UNRESOLVED.value,
            "description": "10-digit mojo amount matched Luhn NPI regex in test fixture.",
            "evidence": "1750000000",
        }
        if phase["step"] in (1, 2):
            real_finding = _make_static_only_finding("REAL-CONSENSUS-1", "src/consensus.rs")
            return {"findings": [phi_fp, real_finding], "verified_exploits": []}
        # Step 3: exact same finding upgraded to PROVEN_RUNTIME -> must break through commit dedup!
        upgraded = _make_clean_runtime_finding(
            "REAL-CONSENSUS-1",
            "src/consensus.rs",
            18,
            "Unverified static candidate without live runtime PoC",
            severity="HIGH",
            cwe="CWE-79",
        )
        return {"findings": [], "verified_exploits": [upgraded]}

    cfg = Autonomous24x7Config(
        output_dir=str(tmp_path / "auto"),
        hackerone_output_dir=str(tmp_path / "h1"),
        programs=["chia_network"],
        local_repos=[str(repo)],
        unchanged_repo_cooldown_sec=0.0,
        dedup_seen_findings=True,
        intelligent_continuation=True,
    )
    hunter = Autonomous24x7Hunter(
        cfg,
        memory_reclaimer=MemoryReclaimer(
            memory_probe_fn=lambda: (32.0, 24.0, 0.0),
            rss_probe_fn=lambda: 150.0,
            os_trim_fn=lambda: (True, "mock"),
        ),
        rl_sync_fn=lambda **kw: {"status": "ok", "priors": {}},
        repo_scan_fn=_fake_scan,
    )

    # Cycle 1: Lossless discovery (2 findings), PHI test-fixture suppressed from H1 drafting (1),
    # and static-only REAL-CONSENSUS-1 is blocked from H1 drafting by R3 until Cycle 3 PROVEN_RUNTIME!
    c1 = hunter.run_once()
    assert c1["findings_discovered"] == 2
    assert c1["suppressed_fp_count"] == 1
    assert c1["eligible_drafts_count"] == 0

    # Cycle 2 (same git commit, same epistemic tier): still blocked by R3 / deduped!
    phase["step"] = 2
    c2 = hunter.run_once()
    assert c2["findings_discovered"] == 2
    assert c2["suppressed_fp_count"] == 1
    assert c2["eligible_drafts_count"] == 0

    # Cycle 3 (same git commit, epistemic upgrade PROVEN_STATIC_INVARIANT -> PROVEN_RUNTIME + taint + PoC):
    # Breaks through dedup and produces a clean zero-violation draft!
    phase["step"] = 3
    c3 = hunter.run_once()
    assert c3["repeat_findings_deduped"] == 0
    assert c3["eligible_drafts_count"] == 1
    assert c3["zero_violation_drafts_count"] == 1


def test_cli_and_mcp_intelligent_continuation_and_violation_cooldown_parity(tmp_path: Path) -> None:
    targets_dir = tmp_path / "targets"
    _init_git_repo(targets_dir / "svc_a", "a.py", "a = 1\n")
    _init_git_repo(targets_dir / "svc_b", "b.py", "b = 2\n")

    # 1. CLI --autohunt parity
    args = parse_swarm_arguments(
        [
            "--autohunt",
            "--hackerone-program",
            "chia_network",
            "--targets-dir",
            str(targets_dir),
            "--violation-cooldown",
            "1800",
            "--burst-interval",
            "3",
            "--unchanged-repo-cooldown",
            "900",
            "--output-dir",
            str(tmp_path / "cli_out"),
            "--dry-run",
            "--json",
        ]
    )
    from engine.cli_cmd_ops import cmd_hunt_24x7

    cli_res = cmd_hunt_24x7(args, return_dict_only=True)
    assert isinstance(cli_res, dict)
    assert cli_res["status"] == "dry_run_24x7_plan_ready"
    ic_cli = cli_res["intelligent_continuation"]
    assert ic_cli["enabled"] is True
    assert ic_cli["auto_resume_after_violation_cooldown"] is True
    assert ic_cli["violation_cooldown_sec"] == 1800.0
    assert ic_cli["burst_interval_sec"] == 3.0
    assert ic_cli["unchanged_repo_cooldown_sec"] == 900.0
    assert sorted(Path(p).name for p in ic_cli["discovered_repos"]) == ["svc_a", "svc_b"]

    # 2. MCP run_autonomous_24x7_cycle parity
    with TerminatorMCPServer(db_path=str(tmp_path / "mcp_parity.db")) as srv:
        mcp_res = srv._execute_tool(
            "run_autonomous_24x7_cycle",
            {
                "programs": ["chia_network"],
                "targets_dir": str(targets_dir),
                "violation_cooldown_sec": 1800.0,
                "auto_resume_after_violation_cooldown": True,
                "intelligent_continuation": True,
                "burst_interval_sec": 3.0,
                "unchanged_repo_cooldown_sec": 900.0,
                "output_dir": str(tmp_path / "mcp_out"),
                "dry_run": True,
            },
        )
    assert mcp_res["status"] == "dry_run_24x7_plan_ready"
    ic_mcp = mcp_res["intelligent_continuation"]
    assert ic_mcp["enabled"] is True
    assert ic_mcp["auto_resume_after_violation_cooldown"] is True
    assert ic_mcp["violation_cooldown_sec"] == 1800.0
    assert sorted(Path(p).name for p in ic_mcp["discovered_repos"]) == ["svc_a", "svc_b"]


def test_violation_cooldown_livelock_prevention_and_local_gate_plus_submit_violation_cooldown(
    tmp_path: Path,
) -> None:
    """
    Verifies all violation-driven cooldown guarantees:
      1. Repeated identical Gmail RL violation notice during active cooldown does NOT slide/reset
         `violation_cooldown_until` forward while continuing to hunt other repos; once the original
         timer expires and RL sync is clean, submission auto-resumes.
      2. A Phase 4 local Zero-Violation Gate spike (>= violation_breaker_threshold blocked drafts,
         0 clean drafts) engages violation cooldown (`PAUSED_COOL_OFF` + `violation_cooldown_until`)
         and auto-resumes after cooldown elapses.
      3. A Phase 5 live submission policy violation response (`status='blocked_policy_violation'`,
         `violation_count=1`) engages violation cooldown and holds clean drafts in `held_cool_off`.
    """
    # --- PART 1: Sliding-window livelock prevention on repeated same Gmail violation ---
    targets_dir = tmp_path / "t_livelock"
    repo_a = targets_dir / "repo_a"
    repo_b = targets_dir / "repo_b"
    _init_git_repo(repo_a, "src/a.py", "def a(): return 1\n")
    _init_git_repo(repo_b, "src/b.py", "def b(): return 2\n")

    now = [1_770_000_000.0]
    rl_violation_active = [True]

    def _rl_fn(**_kw: Any) -> Dict[str, Any]:
        if rl_violation_active[0]:
            return {
                "status": "ok",
                "outcomes": [
                    {
                        "report_id": "4272892",
                        "outcome": "informative",
                        "subject": "Account temporary cool-off policy violation notice",
                        "snippet": "Temporary cool-off restriction active.",
                    }
                ],
            }
        return {"status": "ok", "outcomes": []}

    def _scan_fn(repo: str, **_kw: Any) -> Dict[str, Any]:
        return {"verified_exploits": [], "deterministic_static_findings": []}

    porter1 = HackerOnePorter(output_dir=str(tmp_path / "h1_p1"))
    cfg1 = Autonomous24x7Config(
        output_dir=str(tmp_path / "out_p1"),
        hackerone_output_dir=str(tmp_path / "h1_p1"),
        programs=["chia_network"],
        targets_dir=str(targets_dir),
        submission_mode="auto_submit_clean",
        pre_authorized_submit=True,
        delivery_mode="api",
        submit_cooldown_sec=3600.0,
        violation_cooldown_sec=3600.0,
        auto_resume_after_violation_cooldown=True,
        intelligent_continuation=True,
        dry_run=False,
    )
    hunter1 = Autonomous24x7Hunter(
        cfg1,
        porter=porter1,
        rl_sync_fn=_rl_fn,
        repo_scan_fn=_scan_fn,
        clock_fn=lambda: now[0],
        sleep_fn=lambda _s: None,
    )

    c1 = hunter1.run_once()
    assert c1["violation_breaker_tripped"] is True
    assert c1["state"] == "PAUSED_COOL_OFF"
    cd1 = hunter1.check_cooldown_status(now_ts=now[0])
    assert cd1["violation_cooldown_active"] is True
    first_unlock_iso = cd1["violation_cooldown_until"]
    assert cd1["violation_cooldown_remaining_sec"] == 3600.0

    # Advance 300s (still inside cooldown) and hunt repo_b while the SAME email is still in Gmail
    now[0] += 300.0
    c2 = hunter1.run_once()
    assert c2["violation_breaker_tripped"] is True
    cd2 = hunter1.check_cooldown_status(now_ts=now[0])
    assert cd2["violation_cooldown_until"] == first_unlock_iso  # Did NOT slide forward!
    assert cd2["violation_cooldown_remaining_sec"] == 3300.0

    # Advance past original 3600s timer with clean RL sync -> auto-resumes!
    now[0] += 3305.0
    rl_violation_active[0] = False
    c3 = hunter1.run_once()
    assert c3["violation_breaker_tripped"] is False
    assert c3["continuation_decision"]["violation_breaker_auto_resumed"] is True

    # --- PART 2: Phase 4 Local Zero-Violation Gate spike engages violation cooldown ---
    repo_gate = tmp_path / "repo_gate"
    _init_git_repo(repo_gate, "src/app.py", "x = 1\n")
    now2 = [1_770_100_000.0]

    def _scan_gate(repo: str, **_kw: Any) -> Dict[str, Any]:
        return {
            "verified_exploits": [],
            "deterministic_static_findings": [
                _make_static_only_finding("STATIC-GATE-1", str(Path(repo) / "src" / "app.py")),
                _make_static_only_finding("STATIC-GATE-2", str(Path(repo) / "src" / "app.py")),
                _make_static_only_finding("STATIC-GATE-3", str(Path(repo) / "src" / "app.py")),
            ],
        }

    porter2 = HackerOnePorter(output_dir=str(tmp_path / "h1_p2"))
    cfg2 = Autonomous24x7Config(
        output_dir=str(tmp_path / "out_p2"),
        hackerone_output_dir=str(tmp_path / "h1_p2"),
        programs=["chia_network"],
        local_repos=[str(repo_gate)],
        submission_mode="draft_only",
        violation_breaker_threshold=3,
        violation_cooldown_sec=1800.0,
        auto_resume_after_violation_cooldown=True,
        dry_run=False,
    )
    hunter2 = Autonomous24x7Hunter(
        cfg2,
        porter=porter2,
        rl_sync_fn=lambda **_kw: {"status": "ok", "outcomes": []},
        repo_scan_fn=_scan_gate,
        clock_fn=lambda: now2[0],
        sleep_fn=lambda _s: None,
    )
    g1 = hunter2.run_once()
    assert g1["blocked_violations_count"] >= 3
    assert g1["zero_violation_drafts_count"] == 0
    assert g1["violation_breaker_tripped"] is True
    assert "local_zero_violation_gate_spike" in g1["violation_breaker_reason"]
    assert g1["state"] == "PAUSED_COOL_OFF"
    assert g1["cooldown_active"] is True
    assert hunter2.check_cooldown_status(now_ts=now2[0])["violation_cooldown_remaining_sec"] == 1800.0

    # --- PART 3: Phase 5 Live submission policy violation response engages cooldown ---
    repo_sub = tmp_path / "repo_sub"
    _init_git_repo(repo_sub, "src/api.py", "y = 1\n")
    now3 = [1_770_200_000.0]

    porter3 = HackerOnePorter(output_dir=str(tmp_path / "h1_p3"))
    porter3.submit_draft_if_clean = lambda *a, **kw: {  # type: ignore[method-assign]
        "submitted": False,
        "status": "blocked_policy_violation",
        "violation_count": 1,
        "error": "HackerOne rejected submission due to policy violation",
    }
    cfg3 = Autonomous24x7Config(
        output_dir=str(tmp_path / "out_p3"),
        hackerone_output_dir=str(tmp_path / "h1_p3"),
        programs=["chia_network"],
        local_repos=[str(repo_sub)],
        submission_mode="auto_submit_clean",
        pre_authorized_submit=True,
        delivery_mode="api",
        violation_cooldown_sec=2400.0,
        auto_resume_after_violation_cooldown=True,
        dry_run=False,
    )
    hunter3 = Autonomous24x7Hunter(
        cfg3,
        porter=porter3,
        rl_sync_fn=lambda **_kw: {"status": "ok", "outcomes": []},
        repo_scan_fn=lambda repo, **_kw: {
            "verified_exploits": [
                _make_clean_runtime_finding(
                    "LIVE-SUB-VIOL-1",
                    str(Path(repo) / "src" / "api.py"),
                    12,
                    "Verified auth bypass",
                )
            ],
            "deterministic_static_findings": [],
        },
        clock_fn=lambda: now3[0],
        sleep_fn=lambda _s: None,
    )
    s1 = hunter3.run_once()
    assert s1["submitted_count"] == 0
    assert s1["violation_breaker_tripped"] is True
    assert s1["violation_breaker_reason"] == "live_submission_violation_detected_during_submit"
    assert s1["state"] == "PAUSED_COOL_OFF"
    assert s1["cooldown_active"] is True
    assert s1["queued_cooldown_count"] == 1
    assert hunter3.check_cooldown_status(now_ts=now3[0])["violation_cooldown_remaining_sec"] == 2400.0


def test_mcp_autohunt_daemon_lifecycle_start_status_reset_stop_and_safety(
    tmp_path: Path,
) -> None:
    """
    Verifies full IDE MCP integration for continuous `--autohunt`:
      1. `tools/list` exposes `start_autohunt_daemon`, `stop_autohunt_daemon`,
         `reset_autohunt_breaker`, and `autonomous_24x7_status`.
      2. Dry-run and fail-closed safety guards (`shell=True`, missing `pre_authorized_submit`,
         browser auto-submit block, `reset_autohunt_breaker` without `confirm_operator_review=True`).
      3. Live non-blocking background start -> single-worker `already_running` cap -> live
         `autonomous_24x7_status` (`running=True`, `daemon_managed_by_mcp=True`) -> explicit
         `reset_autohunt_breaker` -> clean `stop_autohunt_daemon` + auto-cleanup on `close()`.
    """
    targets_dir = tmp_path / "mcp_targets"
    _init_git_repo(targets_dir / "alpha", "src/a.py", "print('a')\n")
    _init_git_repo(targets_dir / "beta", "src/b.py", "print('b')\n")
    out_dir = tmp_path / "mcp_daemon_out"

    with TerminatorMCPServer(db_path=str(tmp_path / "mcp_daemon.db")) as srv:
        # 1. tools/list advertises all autohunt daemon lifecycle tools
        tlist = srv.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
        tool_names = {t["name"] for t in tlist["result"]["tools"]}
        assert "start_autohunt_daemon" in tool_names
        assert "stop_autohunt_daemon" in tool_names
        assert "reset_autohunt_breaker" in tool_names
        assert "autonomous_24x7_status" in tool_names
        assert "run_autonomous_24x7_cycle" in tool_names

        # 2. Pure dry_run plan leaves daemon untouched
        dry_plan = srv._execute_tool(
            "start_autohunt_daemon",
            {
                "programs": ["chia_network"],
                "targets_dir": str(targets_dir),
                "violation_cooldown_sec": 7200.0,
                "auto_resume_after_violation_cooldown": True,
                "output_dir": str(out_dir),
                "dry_run": True,
            },
        )
        assert dry_plan["status"] == "dry_run_24x7_plan_ready"
        assert dry_plan["daemon_managed_by_mcp"] is False
        assert dry_plan["intelligent_continuation"]["violation_cooldown_sec"] == 7200.0
        assert sorted(Path(p).name for p in dry_plan["intelligent_continuation"]["discovered_repos"]) == [
            "alpha",
            "beta",
        ]

        # 3. Fail-closed safety checks
        with pytest.raises(PermissionError):
            srv._execute_tool("start_autohunt_daemon", {"shell": True})
        with pytest.raises(PermissionError):
            srv._execute_tool(
                "start_autohunt_daemon",
                {
                    "programs": ["chia_network"],
                    "submission_mode": "auto_submit_clean",
                    "pre_authorized_submit": False,
                    "output_dir": str(out_dir),
                    "dry_run": False,
                },
            )
        with pytest.raises(ValueError):
            srv._execute_tool(
                "start_autohunt_daemon",
                {
                    "programs": ["chia_network"],
                    "submission_mode": "auto_submit_clean",
                    "pre_authorized_submit": True,
                    "delivery_mode": "browser",
                    "output_dir": str(out_dir),
                    "dry_run": False,
                },
            )
        with pytest.raises(PermissionError):
            srv._execute_tool(
                "reset_autohunt_breaker",
                {"confirm_operator_review": False, "output_dir": str(out_dir)},
            )

        # 4. Live non-blocking background daemon lifecycle via deterministic injected factory
        first_cycle_done = threading.Event()

        def _factory(cfg: Autonomous24x7Config) -> Autonomous24x7Hunter:
            def _scan_mock(repo: str, **_kw: Any) -> Dict[str, Any]:
                first_cycle_done.set()
                return {"verified_exploits": [], "deterministic_static_findings": []}

            return Autonomous24x7Hunter(
                cfg,
                rl_sync_fn=lambda **_kw: {"status": "ok", "outcomes": []},
                repo_scan_fn=_scan_mock,
            )

        srv._autohunt_factory = _factory

        started = srv._execute_tool(
            "start_autohunt_daemon",
            {
                "programs": ["chia_network"],
                "targets_dir": str(targets_dir),
                "cycle_interval_sec": 30.0,
                "burst_interval_sec": 30.0,
                "violation_cooldown_sec": 3600.0,
                "auto_resume_after_violation_cooldown": True,
                "output_dir": str(out_dir),
                "dry_run": False,
            },
        )
        assert started["status"] == "started"
        assert started["daemon_managed_by_mcp"] is True
        assert first_cycle_done.wait(timeout=5.0) is True

        # Single-worker cap: second start returns already_running instead of spawning overlapping daemon
        second = srv._execute_tool(
            "start_autohunt_daemon",
            {
                "programs": ["chia_network"],
                "targets_dir": str(targets_dir),
                "output_dir": str(out_dir),
                "dry_run": False,
            },
        )
        assert second["status"] == "already_running"
        assert second["daemon_managed_by_mcp"] is True

        # Live status reflects running MCP-managed daemon
        live_st = srv._execute_tool("autonomous_24x7_status", {"output_dir": str(out_dir)})
        assert live_st["daemon_managed_by_mcp"] is True
        assert live_st["running"] is True
        assert live_st["intelligent_continuation"]["enabled"] is True

        # Simulate fail-closed MANUAL_RESET_REQUIRED breaker -> clear via reset_autohunt_breaker
        assert srv._autohunt_daemon is not None
        srv._autohunt_daemon.state_store.update_state(
            violation_breaker_tripped=True,
            violation_breaker_reason="live_cool_off_or_antibot_detected_during_submit",
            violation_cooldown_until="MANUAL_RESET_REQUIRED",
            state="PAUSED_COOL_OFF",
        )
        reset_res = srv._execute_tool(
            "reset_autohunt_breaker",
            {
                "confirm_operator_review": True,
                "reason": "operator_verified_h1_clean",
                "output_dir": str(out_dir),
            },
        )
        assert reset_res["status"] == "violation_breaker_reset"
        assert reset_res["daemon_managed_by_mcp"] is True
        assert reset_res["state"]["violation_breaker_tripped"] is False
        assert reset_res["state"]["violation_cooldown_until"] == ""

        # Graceful stop + memory reclamation
        stopped = srv._execute_tool("stop_autohunt_daemon", {"timeout_sec": 5.0, "reclaim_memory": True})
        assert stopped["status"] == "stopped"
        assert stopped["running"] is False
        assert stopped["daemon_managed_by_mcp"] is False
        assert "memory_reclaim" in stopped

        # Stopping when not running is clean & idempotent
        stopped_again = srv._execute_tool("stop_autohunt_daemon", {})
        assert stopped_again["status"] == "not_running"
        assert stopped_again["running"] is False

        # Start once more and verify context-manager `close()` cleanly terminates it (zero orphans)
        first_cycle_done.clear()
        restarted = srv._execute_tool(
            "start_autohunt_daemon",
            {
                "programs": ["chia_network"],
                "targets_dir": str(targets_dir),
                "cycle_interval_sec": 30.0,
                "burst_interval_sec": 30.0,
                "output_dir": str(out_dir),
                "dry_run": False,
            },
        )
        assert restarted["status"] == "started"
        live_ref = srv._autohunt_daemon
        assert live_ref is not None and live_ref.is_running() is True

    # Outside `with TerminatorMCPServer(...) as srv:` -> `close()` must have stopped the daemon thread
    assert live_ref.is_running() is False


def test_autohunt_live_screen_progress_activity_log_and_mcp_reports_root_anchoring(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """
    Verifies live screen progress visibility and MCP workspace path anchoring:
      1. `Autonomous24x7Hunter` prints live timestamped step-by-step progress to stdout by default
         (and to stderr when `progress_to_stderr=True`), persists `autohunt_activity.log`, and
         exposes `current_activity`, `recent_activity`, and `activity_log_path` in `get_status()`.
      2. Relative `output_dir="reports"` in `TerminatorMCPServer` resolves against the RFCHunt
         repository root rather than an arbitrary IDE host CWD.
    """
    repo_dir = tmp_path / "live_prog_repo"
    _init_git_repo(repo_dir, "src/main.py", "def main(): return 42\n")
    out_dir = tmp_path / "live_prog_out"

    captured_lines: List[str] = []
    cfg = Autonomous24x7Config(
        output_dir=str(out_dir / "autonomous_24x7"),
        hackerone_output_dir=str(out_dir / "hackerone"),
        programs=["chia_network"],
        local_repos=[str(repo_dir)],
        submission_mode="draft_only",
        max_cycles=1,
        cycle_interval_sec=0.0,
        verbose_progress=True,
        progress_to_stderr=False,
        dry_run=False,
    )
    hunter = Autonomous24x7Hunter(
        cfg,
        rl_sync_fn=lambda **_kw: {"status": "ok", "outcomes": []},
        repo_scan_fn=lambda repo, **_kw: {"verified_exploits": [], "deterministic_static_findings": []},
        sleep_fn=lambda _s: None,
    )
    hunter.run_forever()
    std = capsys.readouterr()
    assert "[AUTOHUNT DAEMON | RUNNING]" in std.out
    assert "[AUTOHUNT C#1 | PREFLIGHT_MEMORY]" in std.out
    assert "[AUTOHUNT C#1 | RL_FEEDBACK_SYNC]" in std.out
    assert "[AUTOHUNT C#1 | HUNTING]" in std.out
    assert "[AUTOHUNT C#1 | MEMORY_RECLAIM]" in std.out
    assert "[AUTOHUNT C#1 | STOPPED]" in std.out

    # Status snapshot includes live current_activity, recent_activity, and persisted activity_log_path
    st = hunter.get_status()
    assert st["current_activity"]["phase"] == "STOPPED"
    assert isinstance(st["current_activity"]["elapsed_sec"], float)
    assert len(st["recent_activity"]) >= 5
    log_path = Path(st["activity_log_path"])
    assert log_path.is_file()
    log_text = log_path.read_text(encoding="utf-8")
    assert "[AUTOHUNT C#1 | HUNTING]" in log_text

    # progress_to_stderr=True routes live prints to stderr so --json / MCP stdout stays clean
    cfg_err = Autonomous24x7Config(
        output_dir=str(out_dir / "stderr_24x7"),
        hackerone_output_dir=str(out_dir / "stderr_h1"),
        programs=["chia_network"],
        local_repos=[str(repo_dir)],
        max_cycles=1,
        cycle_interval_sec=0.0,
        verbose_progress=True,
        progress_to_stderr=True,
        dry_run=False,
    )
    hunter_err = Autonomous24x7Hunter(
        cfg_err,
        rl_sync_fn=lambda **_kw: {"status": "ok", "outcomes": []},
        repo_scan_fn=lambda repo, **_kw: {"verified_exploits": [], "deterministic_static_findings": []},
        sleep_fn=lambda _s: None,
    )
    hunter_err.run_forever()
    std2 = capsys.readouterr()
    assert std2.out == ""
    assert "[AUTOHUNT C#1 | HUNTING]" in std2.err

    # Relative `output_dir="reports"` in MCP anchors to RFCHunt repo root even from another CWD
    other_cwd = tmp_path / "ide_install_dir"
    other_cwd.mkdir()
    monkeypatch.chdir(other_cwd)
    import mcp_server as _mcp_mod

    expected_reports = (Path(_mcp_mod.__file__).resolve().parent / "reports").resolve(strict=False)
    resolved_base = TerminatorMCPServer._resolve_reports_base("reports")
    assert resolved_base == expected_reports
    assert str(other_cwd) not in str(resolved_base)
    assert captured_lines == []


def test_autohunt_swarm_mode_adaptive_ram_cap_parallel_dispatch_board_and_periodic_heartbeat(
    tmp_path: Path,
) -> None:
    """
    Verifies full Swarm support and periodic live status heartbeats in `--autohunt`:
      1. On `constrained` (<=12 GB RAM), requesting `swarm_workers=4` dynamically caps to
         `effective_workers=1` (`sequential_role_swarm`, `capped_by_ram=True`) with live `SwarmCLIBoard`.
      2. On `standard` tier with `swarm_workers=2`, dispatches 2 target repos concurrently in a single
         cycle, aggregates findings losslessly, records both repos in `repo_hunt_memory`, and marks
         `Scout-1` & `Scout-2` Done on `SwarmCLIBoard`.
      3. Periodic `heartbeat_interval_sec` emits live `[AUTOHUNT C#1 | HEARTBEAT]` lines during active scans.
      4. CLI (`--autohunt --swarm --swarm-workers 2 --heartbeat-interval 15`) and MCP (`start_autohunt_daemon`)
         expose matching `swarm` and `heartbeat_interval_sec` plans.
    """
    targets_dir = tmp_path / "swarm_targets"
    repo_alpha = targets_dir / "svc_alpha"
    repo_beta = targets_dir / "svc_beta"
    _init_git_repo(repo_alpha, "src/alpha.py", "def alpha(): return 1\n")
    _init_git_repo(repo_beta, "src/beta.py", "def beta(): return 2\n")

    # 1. Constrained tier MUST enforce strict single-worker cap (8 GB laptop safety)
    cfg_low = Autonomous24x7Config(
        output_dir=str(tmp_path / "low_24x7"),
        hackerone_output_dir=str(tmp_path / "low_h1"),
        programs=["chia_network"],
        targets_dir=str(targets_dir),
        memory_tier="constrained",
        swarm_mode=True,
        swarm_workers=4,
        heartbeat_interval_sec=0.0,
        dry_run=True,
    )
    plan_low = Autonomous24x7Hunter(cfg_low).build_dry_run_plan()
    assert plan_low["swarm"]["enabled"] is True
    assert plan_low["swarm"]["tier_cap"] == 1
    assert plan_low["swarm"]["effective_workers"] == 1
    assert plan_low["swarm"]["capped_by_ram"] is True
    assert plan_low["swarm"]["execution_mode"] == "sequential_role_swarm"
    assert plan_low["swarm"]["board_enabled"] is True
    assert "RFCHunt 24/7 Autonomous Swarm" in plan_low["swarm"]["board_ascii"]

    # 2. Standard tier parallel 2-worker swarm + live periodic heartbeat during scan
    hb_lines: List[str] = []
    scanned_repos: List[str] = []
    scan_lock = threading.Lock()

    def _slow_swarm_scan(repo: str, **_kw: Any) -> Dict[str, Any]:
        time.sleep(0.28)
        with scan_lock:
            scanned_repos.append(Path(repo).name)
        return {
            "verified_exploits": [
                _make_clean_runtime_finding(
                    f"SWARM-{Path(repo).name.upper()}-1",
                    str(Path(repo) / "src" / f"{Path(repo).name.split('_')[-1]}.py"),
                    1,
                    f"Verified swarm finding in {Path(repo).name}",
                )
            ],
            "deterministic_static_findings": [],
        }

    cfg_par = Autonomous24x7Config(
        output_dir=str(tmp_path / "par_24x7"),
        hackerone_output_dir=str(tmp_path / "par_h1"),
        programs=["chia_network"],
        targets_dir=str(targets_dir),
        memory_tier="standard",
        swarm_mode=True,
        swarm_workers=2,
        heartbeat_interval_sec=0.1,
        max_cycles=1,
        cycle_interval_sec=0.0,
        dry_run=False,
    )
    hunter_par = Autonomous24x7Hunter(
        cfg_par,
        rl_sync_fn=lambda **_kw: {"status": "ok", "outcomes": []},
        repo_scan_fn=_slow_swarm_scan,
        progress_fn=hb_lines.append,
    )
    c1 = hunter_par.run_once()
    assert c1["status"] == "completed"
    assert sorted(scanned_repos) == ["svc_alpha", "svc_beta"]
    assert c1["findings_discovered"] == 2
    assert c1["swarm_summary"]["execution_mode"] == "parallel_swarm"
    assert c1["swarm_summary"]["effective_workers"] == 2
    assert len(c1["swarm_summary"]["workers_dispatched"]) == 2
    hb_only = [ln for ln in hb_lines if "| HEARTBEAT]" in ln]
    assert len(hb_only) >= 1
    assert all("Active phase=HEARTBEAT" not in ln for ln in hb_only)
    # Decorative divider lines must not clobber real active phase detail
    hunter_par._emit_progress("HUNTING", "[scout-1:svc_alpha] [*] Running RAPTOR", cycle=1)
    hunter_par._emit_progress("HUNTING", "[scout-1:svc_alpha] ===================================", cycle=1)
    assert "Running RAPTOR" in hunter_par._get_current_activity_snapshot()["detail"]

    st_par = hunter_par.get_status()
    assert len(st_par["intelligent_continuation"]["repo_memory"]) == 2
    assert st_par["swarm"]["board_enabled"] is True
    assert "Scout-1" in st_par["swarm"]["board_ascii"]
    assert "Scout-2" in st_par["swarm"]["board_ascii"]

    # 3. CLI & MCP swarm + heartbeat parity
    args = parse_swarm_arguments(
        [
            "--autohunt",
            "--swarm",
            "--swarm-workers",
            "2",
            "--heartbeat-interval",
            "15",
            "--hackerone-program",
            "chia_network",
            "--targets-dir",
            str(targets_dir),
            "--memory-tier",
            "standard",
            "--output-dir",
            str(tmp_path / "cli_sw"),
            "--dry-run",
            "--json",
        ]
    )
    from engine.cli_cmd_ops import cmd_hunt_24x7

    cli_plan = cmd_hunt_24x7(args, return_dict_only=True)
    assert cli_plan["swarm"]["enabled"] is True
    assert cli_plan["swarm"]["effective_workers"] == 2
    assert cli_plan["heartbeat_interval_sec"] == 15.0

    with TerminatorMCPServer(db_path=str(tmp_path / "mcp_sw.db")) as srv:
        mcp_plan = srv._execute_tool(
            "start_autohunt_daemon",
            {
                "programs": ["chia_network"],
                "targets_dir": str(targets_dir),
                "memory_tier": "standard",
                "swarm_mode": True,
                "swarm_workers": 2,
                "heartbeat_interval_sec": 15.0,
                "output_dir": str(tmp_path / "mcp_sw_out"),
                "dry_run": True,
            },
        )
    assert mcp_plan["swarm"]["enabled"] is True
    assert mcp_plan["swarm"]["effective_workers"] == 2
    assert mcp_plan["heartbeat_interval_sec"] == 15.0


def test_eager_drafts_created_before_unified_scan_and_unresolved_safety_gates(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Verifies all eager-draft guarantees & epistemic fail-closed invariants:
      1. On real repo scans with `eager_drafts=True`, fast Deep Trust-Boundary Audit runs FIRST
         and flushes local Markdown drafts (`reports/hackerone/*.md`) BEFORE `run_unified_all_scans`
         even starts, emitting `[AUTOHUNT C#1 | DRAFT_CREATED]` live progress lines.
      2. Earlier `UNRESOLVED` local review drafts never starve a later `PROVEN_RUNTIME` exploit.
      3. `stage_unresolved_local_drafts=True` stages `HIGH`/`CRITICAL` deterministic independent-oracle
         `UNRESOLVED` findings as local `needs_live_poc` drafts with explicit banner, while:
           - NEVER spoofing `PROVEN_*`,
           - NEVER passing `evaluate_hackerone_submission_violations` or auto-submitting even under
             `auto_submit_clean` + `pre_authorized_submit=True`,
           - NEVER falsely tripping `local_zero_violation_gate_spike` on expected missing-PoC drafts,
           - STILL hard-rejecting `REFUTED`, `LLM_HEURISTIC`, correlated-only multi-LLM claims,
             and `< HIGH` findings.
      4. CLI (`--no-eager-drafts`, `--strict-draft-epistemic`) and MCP (`eager_drafts`,
         `stage_unresolved_local_drafts`) parity.
    """
    import engine.deep_repo_audit as deep_audit_mod
    import engine.mantis_integrator as mantis_mod

    repo_fast = tmp_path / "fast_repo"
    _init_git_repo(repo_fast, "src/wallet_rpc.py", "def handle_rpc(req):\n    return req\n")
    h1_dir = tmp_path / "h1_eager"

    call_order: List[str] = []
    drafts_on_disk_when_unified_started: List[str] = []
    progress_lines: List[str] = []

    def _fake_deep_audit(repo_path: str, **_kw: Any) -> Dict[str, Any]:
        call_order.append("deep_audit")
        return {
            "status": "completed",
            "findings": [
                {
                    "rule_id": "TB-FAST-AUTH-BYPASS",
                    "severity": "HIGH",
                    "cwe": "CWE-287",
                    "category": "web_rpc_controller_boundary",
                    "file_path": str(Path(repo_path) / "src" / "wallet_rpc.py"),
                    "line_number": 1,
                    "title": "Unauthenticated RPC handler allows remote state mutation",
                    "description": "Remote HTTP RPC endpoint mutates wallet state without validating caller token across network boundary.",
                    "evidence": "def handle_rpc(req): return req",
                    "remediation": "Enforce constant-time bearer token check before dispatching RPC.",
                    "scanner": "DeepRepoAudit-TrustBoundary",
                }
            ],
        }

    def _fake_unified_scan(**kw: Any) -> Dict[str, Any]:
        call_order.append("unified_scan")
        if h1_dir.exists():
            drafts_on_disk_when_unified_started.extend(sorted(p.name for p in h1_dir.glob("*.md")))
        return {
            "verified_exploits": [
                _make_clean_runtime_finding(
                    "RUNTIME-LATE-001",
                    str(Path(kw["repo"]) / "src" / "wallet_rpc.py"),
                    2,
                    "Verified Remote Auth Bypass in Wallet RPC",
                    severity="CRITICAL",
                    cwe="CWE-287",
                )
            ],
            "deterministic_static_findings": [],
        }

    monkeypatch.setattr(deep_audit_mod, "run_trust_boundary_review", _fake_deep_audit)
    monkeypatch.setattr(mantis_mod, "run_unified_all_scans", _fake_unified_scan)

    cfg = Autonomous24x7Config(
        output_dir=str(tmp_path / "auto_eager"),
        hackerone_output_dir=str(h1_dir),
        programs=["chia_network"],
        local_repos=[str(repo_fast)],
        max_reports_per_cycle=1,  # Tight cap proves late PROVEN_RUNTIME is not starved by earlier UNRESOLVED draft
        enable_deep_audit=True,
        enable_poe_local_fallback=False,
        eager_drafts=True,
        stage_unresolved_local_drafts=True,
        submission_mode="draft_only",
        heartbeat_interval_sec=0.0,
        dry_run=False,
    )
    hunter = Autonomous24x7Hunter(
        cfg,
        memory_reclaimer=MemoryReclaimer(
            memory_probe_fn=lambda: (16.0, 10.0, 0.0),
            rss_probe_fn=lambda: 150.0,
            os_trim_fn=lambda: (True, "mock"),
        ),
        rl_sync_fn=lambda **_kw: {"status": "ok", "outcomes": []},
        progress_fn=progress_lines.append,
    )
    c1 = hunter.run_once()
    assert c1["status"] == "completed"
    # Fast Deep Trust-Boundary Audit MUST run BEFORE slow unified scan!
    assert call_order == ["deep_audit", "unified_scan"]
    # Local Markdown draft MUST ALREADY exist on disk BEFORE unified scan even began!
    assert len(drafts_on_disk_when_unified_started) == 1
    assert "TB-FAST-AUTH-BYPASS" in drafts_on_disk_when_unified_started[0]
    first_md_text = (h1_dir / drafts_on_disk_when_unified_started[0]).read_text(encoding="utf-8")
    assert "[LOCAL REVIEW DRAFT — NEEDS LIVE RUNTIME PoC]" in first_md_text
    assert "`UNRESOLVED`" in first_md_text
    assert "can_submit=False" in first_md_text

    # Late PROVEN_RUNTIME finding ALSO got drafted (not starved by the earlier UNRESOLVED draft!)
    assert c1["eager_drafts_created"] == 2
    assert c1["eligible_drafts_count"] == 2
    assert c1["zero_violation_drafts_count"] == 1
    assert len(c1["draft_files_created"]) == 2
    assert any("| DRAFT_CREATED]" in ln for ln in progress_lines)
    st = hunter.get_status()
    assert st["eager_drafts"] is True
    assert st["stage_unresolved_local_drafts"] is True
    assert len(st["recent_drafts"]) >= 2

    # --- PART 2: UNRESOLVED local drafts NEVER submit & NEVER trip breaker; LLM/REFUTED still hard-rejected ---
    repo_gate = tmp_path / "unresolved_gate_repo"
    _init_git_repo(repo_gate, "src/auth.py", "def check(u):\n    return True\n")
    submitted_calls: List[str] = []
    porter2 = HackerOnePorter(output_dir=str(tmp_path / "h1_unresolved"))
    porter2.api_client.submit_report_api = lambda draft, **kw: submitted_calls.append(draft.draft_id)  # type: ignore[method-assign]

    def _unresolved_and_bad_scan(repo: str, **_kw: Any) -> Dict[str, Any]:
        src_p = str(Path(repo) / "src" / "auth.py")
        return {
            "verified_exploits": [],
            "deterministic_static_findings": [
                {
                    "rule_id": f"UNRES-AST-{idx}",
                    "title": f"Unauthenticated SQL/Command Injection Sink #{idx} on External API",
                    "severity": "HIGH",
                    "cwe": "CWE-89",
                    "file_path": src_p,
                    "line_number": idx,
                    "scanner": "SemgrepOSS",
                    "evidence_lane": "DETERMINISTIC_STATIC",
                    "poe_level": 1,
                    "epistemic_status": EpistemicStatus.UNRESOLVED.value,
                    "independent_oracles": ["semgrep_native"],
                    "description": "Untrusted remote HTTP input reaches SQL sink without parameterization across trust boundary.",
                    "evidence": f"cursor.execute(f'SELECT * FROM users WHERE id={{req_{idx}}}')",
                    "remediation": "Use parameterized SQL queries.",
                }
                for idx in (1, 2, 3)
            ]
            + [
                # MUST STILL BE REJECTED: REFUTED
                {
                    "rule_id": "BAD-REFUTED-1",
                    "title": "Refuted SQLi",
                    "severity": "CRITICAL",
                    "cwe": "CWE-89",
                    "file_path": src_p,
                    "line_number": 10,
                    "scanner": "SemgrepOSS",
                    "evidence_lane": "DETERMINISTIC_STATIC",
                    "epistemic_status": EpistemicStatus.REFUTED.value,
                    "independent_oracles": ["semgrep_native"],
                    "evidence": "refuted",
                },
                # MUST STILL BE REJECTED: LLM_HEURISTIC / multi-LLM correlated-only without independent oracle
                {
                    "rule_id": "BAD-LLM-ONLY-1",
                    "title": "LLM Guessed Auth Bypass",
                    "severity": "CRITICAL",
                    "cwe": "CWE-287",
                    "file_path": src_p,
                    "line_number": 11,
                    "scanner": "ModelFusion",
                    "evidence_lane": "LLM_HEURISTIC",
                    "llm_only": True,
                    "epistemic_status": EpistemicStatus.UNRESOLVED.value,
                    "correlated_oracles": ["llm_qwen2.5", "llm_deepseek"],
                    "evidence": "llm hunch",
                },
                # MUST STILL BE REJECTED: MEDIUM severity (< HIGH floor)
                {
                    "rule_id": "BAD-MED-1",
                    "title": "Medium Severity Static Note",
                    "severity": "MEDIUM",
                    "cwe": "CWE-200",
                    "file_path": src_p,
                    "line_number": 12,
                    "scanner": "SemgrepOSS",
                    "evidence_lane": "DETERMINISTIC_STATIC",
                    "epistemic_status": EpistemicStatus.UNRESOLVED.value,
                    "independent_oracles": ["semgrep_native"],
                    "evidence": "medium note",
                },
            ],
        }

    cfg2 = Autonomous24x7Config(
        output_dir=str(tmp_path / "auto_unresolved"),
        hackerone_output_dir=str(tmp_path / "h1_unresolved"),
        programs=["chia_network"],
        local_repos=[str(repo_gate)],
        max_reports_per_cycle=5,
        submission_mode="auto_submit_clean",
        pre_authorized_submit=True,
        delivery_mode="api",
        violation_breaker_threshold=3,
        eager_drafts=True,
        stage_unresolved_local_drafts=True,
        heartbeat_interval_sec=0.0,
        dry_run=False,
    )
    hunter2 = Autonomous24x7Hunter(
        cfg2,
        porter=porter2,
        memory_reclaimer=MemoryReclaimer(
            memory_probe_fn=lambda: (16.0, 10.0, 0.0),
            rss_probe_fn=lambda: 150.0,
            os_trim_fn=lambda: (True, "mock"),
        ),
        rl_sync_fn=lambda **_kw: {"status": "ok", "outcomes": []},
        repo_scan_fn=_unresolved_and_bad_scan,
    )
    c2 = hunter2.run_once()
    assert c2["status"] == "completed"
    # Only the 3 HIGH independent-oracle UNRESOLVED findings become local review drafts
    assert c2["eligible_drafts_count"] == 3
    assert len(c2["draft_files_created"]) == 3
    assert all("BAD-" not in p for p in c2["draft_files_created"])
    # STRICT ZERO-VIOLATION SUBMISSION GUARANTEE: 0 clean, 0 submitted, never auto-submitted!
    assert c2["zero_violation_drafts_count"] == 0
    assert c2["submitted_count"] == 0
    assert submitted_calls == []
    assert c2["blocked_violations_count"] == 3
    # Expected missing-PoC local review drafts do NOT falsely trip 24h breaker!
    assert c2["violation_breaker_tripped"] is False
    for bd in c2["blocked_drafts"]:
        codes = {v["code"] for v in bd["violations"]}
        assert "epistemic_not_proven" in codes
        assert "missing_live_runtime_poc" in codes

    # --- PART 3: CLI & MCP parity for eager_drafts & stage_unresolved_local_drafts ---
    from engine.cli_cmd_ops import cmd_hunt_24x7

    args_off = parse_swarm_arguments(
        [
            "--autohunt",
            "--no-eager-drafts",
            "--strict-draft-epistemic",
            "--hackerone-program",
            "chia_network",
            "--output-dir",
            str(tmp_path / "cli_off"),
            "--dry-run",
            "--json",
        ]
    )
    plan_off = cmd_hunt_24x7(args_off, return_dict_only=True)
    assert plan_off["eager_drafts"] is False
    assert plan_off["stage_unresolved_local_drafts"] is False

    with TerminatorMCPServer(db_path=str(tmp_path / "mcp_eager.db")) as srv:
        mcp_def = srv._execute_tool(
            "run_autonomous_24x7_cycle",
            {"programs": ["chia_network"], "output_dir": str(tmp_path / "mcp_e1"), "dry_run": True},
        )
        mcp_off = srv._execute_tool(
            "start_autohunt_daemon",
            {
                "programs": ["chia_network"],
                "eager_drafts": False,
                "stage_unresolved_local_drafts": False,
                "output_dir": str(tmp_path / "mcp_e2"),
                "dry_run": True,
            },
        )
    assert mcp_def["eager_drafts"] is True
    assert mcp_def["stage_unresolved_local_drafts"] is True
    assert mcp_off["eager_drafts"] is False
    assert mcp_off["stage_unresolved_local_drafts"] is False


def test_autonomous_triage_filters_fps_and_posts_only_completed_runtime_drafts_to_hackerone(
    tmp_path: Path,
) -> None:
    """
    End-to-end verification of integrated autonomous triage + completed-draft HackerOne posting:
      1. Static FPs (public CA key, safe GHA `with:` input, Rust Mutex poison unwrap) are
         automatically refuted during `--autohunt` BEFORE consuming draft slots or reaching
         HackerOne submission, and persisted in `seen_findings` as `auto_triage:*`.
      2. Genuine `UNRESOLVED` static findings pass triage (`PASSED_NEEDS_LIVE_POC`), create a
         local Markdown draft, and remain strictly blocked from HackerOne submission.
      3. Only triaged, completed (`PROVEN_RUNTIME`, 0 violations) drafts are automatically posted
         to HackerOne when `submission_mode='auto_submit_clean'` + `pre_authorized_submit=True`.
      4. `run_forever()` automatically triages and archives pre-existing backlog FP drafts into
         `reports/hackerone/triaged_out/`.
      5. CLI (`--no-auto-triage`, `--no-archive-triaged-fps`) and MCP parity.
    """
    repo = tmp_path / "chia_like_triage"
    _init_git_repo(repo, "src/api/handler.py", "def handle(req):\n    return req\n")
    (repo / "chia" / "ssl").mkdir(parents=True)
    (repo / "chia" / "ssl" / "chia_ca.key").write_text("-----BEGIN PRIVATE KEY-----\nPUBLIC\n", encoding="utf-8")
    (repo / "chia" / "ssl" / "create_ssl.py").write_text("# public ca helper\n", encoding="utf-8")
    (repo / "crates" / "bls").mkdir(parents=True)
    (repo / "crates" / "bls" / "cache.rs").write_text("fn len(&self) { self.cache.lock().expect(\"cache\"); }\n", encoding="utf-8")

    h1_dir = tmp_path / "h1_triage"
    porter = HackerOnePorter(output_dir=str(h1_dir))
    submitted_ids: List[str] = []

    def _fake_submit_api(draft: Any, **_kw: Any) -> Dict[str, Any]:
        submitted_ids.append(draft.draft_id)
        return {"status": "submitted", "report_id": "999001", "draft_id": draft.draft_id}

    porter.api_client.submit_report_api = _fake_submit_api  # type: ignore[method-assign]

    # Pre-seed an old backlog FP Markdown draft (locale bundle) to verify startup backlog triage archives it!
    porter.port_findings(
        [
            {
                "rule_id": "AISCAN-001",
                "title": "AI Risk Finding",
                "severity": "CRITICAL",
                "cwe": "CWE-77",
                "scanner": "Module-18-aiscan",
                "evidence_lane": "DETERMINISTIC_STATIC",
                "epistemic_status": "UNRESOLVED",
                "file_path": "packages/core/src/locales/fa-IR/messages.js",
                "line_number": 1,
                "description": "Remote untrusted input in locale file.",
                "evidence": "rtl text",
            }
        ],
        program_handle="chia_network",
        allow_unresolved_local_drafts=True,
        enable_intelligent_llm=False,
        _skip_pre_hunt_rl_sync=True,
    )
    assert len(list(h1_dir.glob("*.md"))) == 1

    def _mixed_scan(repo: str, **_kw: Any) -> Dict[str, Any]:
        return {
            "verified_exploits": [
                _make_clean_runtime_finding(
                    "COMPLETED-RT-001",
                    str(Path(repo) / "src" / "api" / "handler.py"),
                    2,
                    "Verified Unauthenticated Remote SQL Injection in API Handler",
                    severity="CRITICAL",
                    cwe="CWE-89",
                )
            ],
            "deterministic_static_findings": [
                # FP 1: Public shared CA key
                {
                    "rule_id": "TRUFFLEHOG-PRIVATEKEY",
                    "title": "TruffleHog Secret Exposure: PrivateKey",
                    "severity": "CRITICAL",
                    "cwe": "CWE-798",
                    "scanner": "TruffleHog",
                    "evidence_lane": "DETERMINISTIC_STATIC",
                    "epistemic_status": "UNRESOLVED",
                    "file_path": "chia/ssl/chia_ca.key",
                    "line_number": 1,
                    "description": "Private key found in repository.",
                    "evidence": "BEGIN PRIVATE KEY",
                },
                # FP 2: Idiomatic Rust Mutex poison unwrap
                {
                    "rule_id": "INV-DEV-REACHABLE-PANIC",
                    "title": "Entry-reachable Rust panic",
                    "severity": "HIGH",
                    "cwe": "CWE-248",
                    "scanner": "VerificationInversionHunter",
                    "evidence_lane": "DETERMINISTIC_STATIC",
                    "epistemic_status": "UNRESOLVED",
                    "file_path": "crates/bls/cache.rs",
                    "line_number": 1,
                    "description": "Mutex unwrap.",
                    "evidence": "self.cache.lock().expect(\"cache\")",
                },
                # Genuine UNRESOLVED static candidate -> passes triage, drafts locally, NEVER submits!
                {
                    "rule_id": "REAL-STATIC-AUTHZ-002",
                    "title": "Missing Authorization Guard in Remote API Handler",
                    "severity": "HIGH",
                    "cwe": "CWE-863",
                    "scanner": "SemgrepOSS",
                    "evidence_lane": "DETERMINISTIC_STATIC",
                    "epistemic_status": "UNRESOLVED",
                    "independent_oracles": ["semgrep_native"],
                    "file_path": str(Path(repo) / "src" / "api" / "handler.py"),
                    "line_number": 1,
                    "description": "Remote endpoint handles request across trust boundary without authorization check.",
                    "evidence": "def handle(req): return req",
                },
            ],
        }

    cfg = Autonomous24x7Config(
        output_dir=str(tmp_path / "auto_triage"),
        hackerone_output_dir=str(h1_dir),
        programs=["chia_network"],
        local_repos=[str(repo)],
        max_reports_per_cycle=2,  # Tight cap proves the 2 FPs were refuted BEFORE consuming draft slots!
        submission_mode="auto_submit_clean",
        pre_authorized_submit=True,
        delivery_mode="api",
        max_cycles=1,
        cycle_interval_sec=0.0,
        heartbeat_interval_sec=0.0,
        enable_auto_triage=True,
        archive_triaged_fp_drafts=True,
        dry_run=False,
    )
    hunter = Autonomous24x7Hunter(
        cfg,
        porter=porter,
        memory_reclaimer=MemoryReclaimer(
            memory_probe_fn=lambda: (16.0, 10.0, 0.0),
            rss_probe_fn=lambda: 150.0,
            os_trim_fn=lambda: (True, "mock"),
        ),
        rl_sync_fn=lambda **_kw: {"status": "ok", "outcomes": []},
        repo_scan_fn=_mixed_scan,
        sleep_fn=lambda _s: None,
    )
    run_res = hunter.run_forever()
    assert run_res["cycles_executed"] == 1
    c1 = run_res["recent_cycles"][-1]
    assert c1["status"] == "completed"
    # Backlog locale FP was automatically archived into triaged_out/ on startup!
    archived_names = [p.name for p in (h1_dir / "triaged_out").glob("*.md")]
    assert any("AISCAN-001" in n for n in archived_names)
    # The 2 in-cycle FPs (chia_ca.key & Mutex unwrap) were refuted before taking draft slots!
    assert c1["triaged_refuted_fp_count"] == 2
    assert c1["triaged_passed_count"] == 2
    # Active drafts contain ONLY COMPLETED-RT-001 and REAL-STATIC-AUTHZ-002 (zero FPs!)
    active_names = [p.name for p in h1_dir.glob("*.md")]
    assert len(active_names) == 2
    assert any("COMPLETED-RT-001" in n for n in active_names)
    assert any("REAL-STATIC-AUTHZ-002" in n for n in active_names)
    assert all("TRUFFLEHOG" not in n and "PANIC" not in n and "AISCAN" not in n for n in active_names)
    # ONLY the completed PROVEN_RUNTIME draft was posted to HackerOne!
    assert c1["zero_violation_drafts_count"] == 1
    assert c1["submitted_count"] == 1
    assert len(submitted_ids) == 1

    # CLI & MCP parity
    from engine.cli_cmd_ops import cmd_hunt_24x7

    args_tr_off = parse_swarm_arguments(
        [
            "--autohunt",
            "--no-auto-triage",
            "--no-archive-triaged-fps",
            "--hackerone-program",
            "chia_network",
            "--output-dir",
            str(tmp_path / "cli_tr_off"),
            "--dry-run",
            "--json",
        ]
    )
    plan_tr_off = cmd_hunt_24x7(args_tr_off, return_dict_only=True)
    assert plan_tr_off["enable_auto_triage"] is False
    assert plan_tr_off["archive_triaged_fp_drafts"] is False
    assert "hackerone_api_credentials_configured" in plan_tr_off

    with TerminatorMCPServer(db_path=str(tmp_path / "mcp_tr.db")) as srv:
        mcp_tr = srv._execute_tool(
            "start_autohunt_daemon",
            {
                "programs": ["chia_network"],
                "enable_auto_triage": False,
                "archive_triaged_fp_drafts": False,
                "output_dir": str(tmp_path / "mcp_tr_out"),
                "dry_run": True,
            },
        )
    assert mcp_tr["enable_auto_triage"] is False
    assert mcp_tr["archive_triaged_fp_drafts"] is False
    assert "hackerone_api_credentials_configured" in mcp_tr


def test_fast_race_mode_skips_llm_scan_and_posts_completed_draft_mid_cycle(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Verifies the sub-2-minute READY -> ASSESS -> VERIFY & DRAFT -> POST race pipeline:
      1. `fast_race_mode=True` calls `run_unified_all_scans` with `use_fusion=False`,
         `mantis_mode='fast'`, and `depth=15` (skipping slow 8B CPU LLM scan passes).
      2. When Stage A (Deep Audit + FastPoEEscalator) yields a `PROVEN_RUNTIME` zero-violation
         draft, `post_immediately_mid_cycle=True` posts it to HackerOne BEFORE `run_unified_all_scans`
         even starts — and Phase 5 does NOT double-post it!
      3. `check_post_readiness()` accurately reports blockers (`missing_hackerone_api_credentials`, etc.).
      4. CLI (`--full-llm-scan`, `--no-mid-cycle-post`, `--post-ready --dry-run`) and MCP
         (`post_ready_drafts`, `fast_race_mode`) parity.
    """
    import engine.deep_repo_audit as deep_audit_mod
    import engine.mantis_integrator as mantis_mod

    repo = tmp_path / "race_repo"
    _init_git_repo(repo, "src/api/auth.py", "def login(u): return u\n")

    posted_before_unified: List[str] = []
    submitted_api_ids: List[str] = []
    observed_unified_kwargs: Dict[str, Any] = {}

    h1_dir = tmp_path / "h1_race"
    porter = HackerOnePorter(output_dir=str(h1_dir))

    def _fake_submit(draft: Any, **_kw: Any) -> Dict[str, Any]:
        submitted_api_ids.append(draft.draft_id)
        return {"status": "submitted", "report_id": "777001", "draft_id": draft.draft_id}

    porter.api_client.submit_report_api = _fake_submit  # type: ignore[method-assign]

    def _fake_deep_audit(repo_path: str, **_kw: Any) -> Dict[str, Any]:
        return {
            "status": "completed",
            "findings": [
                _make_clean_runtime_finding(
                    "FAST-MIDCYCLE-001",
                    str(Path(repo_path) / "src" / "api" / "auth.py"),
                    1,
                    "Verified Remote Auth Bypass Found in Fast Stage A",
                    severity="CRITICAL",
                    cwe="CWE-287",
                )
            ],
        }

    def _fake_unified(**kw: Any) -> Dict[str, Any]:
        observed_unified_kwargs.update(kw)
        # Snapshot already-posted IDs BEFORE unified scan finishes!
        posted_before_unified.extend(submitted_api_ids)
        return {"verified_exploits": [], "deterministic_static_findings": []}

    monkeypatch.setattr(deep_audit_mod, "run_trust_boundary_review", _fake_deep_audit)
    monkeypatch.setattr(mantis_mod, "run_unified_all_scans", _fake_unified)

    cfg = Autonomous24x7Config(
        output_dir=str(tmp_path / "auto_race"),
        hackerone_output_dir=str(h1_dir),
        programs=["chia_network"],
        local_repos=[str(repo)],
        submission_mode="auto_submit_clean",
        pre_authorized_submit=True,
        delivery_mode="api",
        fast_race_mode=True,
        post_immediately_mid_cycle=True,
        enable_poe_local_fallback=False,
        heartbeat_interval_sec=0.0,
        dry_run=False,
    )
    hunter = Autonomous24x7Hunter(
        cfg,
        porter=porter,
        memory_reclaimer=MemoryReclaimer(
            memory_probe_fn=lambda: (16.0, 10.0, 0.0),
            rss_probe_fn=lambda: 150.0,
            os_trim_fn=lambda: (True, "mock"),
        ),
        rl_sync_fn=lambda **_kw: {"status": "ok", "outcomes": []},
    )
    c1 = hunter.run_once()
    assert c1["status"] == "completed"
    assert c1["fast_race_mode"] is True
    # Unified scan MUST have been invoked in lean deterministic fast mode (no 8B CPU LLM or non-bounty heavy passes!)
    assert observed_unified_kwargs["use_fusion"] is False
    assert observed_unified_kwargs["mantis_mode"] == "fast"
    assert observed_unified_kwargs["depth"] == 15
    assert observed_unified_kwargs["enable_phi_scan"] is False
    assert observed_unified_kwargs["enable_ensemble"] is False
    assert observed_unified_kwargs["enable_pqc_cbom"] is False
    assert observed_unified_kwargs["enable_arxiv_detect"] is False
    assert observed_unified_kwargs["enable_last30days_skills"] is False
    assert observed_unified_kwargs["enable_preflight"] is False
    # Completed PROVEN_RUNTIME draft MUST have been posted MID-CYCLE before unified scan ran!
    assert len(posted_before_unified) == 1
    # And Phase 5 MUST NOT double-post it!
    assert len(submitted_api_ids) == 1
    assert c1["mid_cycle_posted_count"] == 1
    assert c1["submitted_count"] == 1
    assert c1["zero_violation_drafts_count"] == 1

    # Readiness check + CLI --post-ready --dry-run + MCP post_ready_drafts parity
    pr = hunter.check_post_readiness()
    assert "blockers" in pr
    assert pr["submission_mode"] == "auto_submit_clean"

    from engine.cli_cmd_ops import cmd_hunt_24x7

    args_post_dry = parse_swarm_arguments(
        [
            "--post-ready",
            "--hackerone-program",
            "chia_network",
            "--output-dir",
            str(tmp_path / "cli_pr"),
            "--dry-run",
            "--json",
        ]
    )
    pr_cli = cmd_hunt_24x7(args_post_dry, return_dict_only=True)
    assert pr_cli["status"] == "dry_run_post_ready_checked"
    assert "post_readiness" in pr_cli

    args_full = parse_swarm_arguments(
        [
            "--autohunt",
            "--full-llm-scan",
            "--no-mid-cycle-post",
            "--hackerone-program",
            "chia_network",
            "--output-dir",
            str(tmp_path / "cli_full"),
            "--dry-run",
            "--json",
        ]
    )
    plan_full = cmd_hunt_24x7(args_full, return_dict_only=True)
    assert plan_full["fast_race_mode"] is False
    assert plan_full["post_immediately_mid_cycle"] is False

    with TerminatorMCPServer(db_path=str(tmp_path / "mcp_race.db")) as srv:
        mcp_pr = srv._execute_tool(
            "post_ready_drafts",
            {"programs": ["chia_network"], "output_dir": str(tmp_path / "mcp_pr_out"), "dry_run": True},
        )
        mcp_st = srv._execute_tool(
            "autonomous_24x7_status",
            {"output_dir": str(tmp_path / "mcp_pr_out")},
        )
    assert mcp_pr["status"] == "dry_run_post_ready_checked"
    assert "post_readiness" in mcp_st
    assert mcp_st["fast_race_mode"] is True


def test_signal_requirement_and_paused_program_failover_without_breaker(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    R1a acceptance & regression test:
      1. `detect_signal_or_paused_program()` classifies Signal-requirement / paused strings,
         dicts, and one-shot `HTTPError` bodies (caching `.read()`), while rejecting bare 403/422.
      2. Mid-cycle (`_try_post_completed_draft_immediately`) and Phase 5 Signal/paused rejections
         rotate automatically from `chia_network` -> `ibm` (`auto_rotate_on_signal_block=True`),
         keep blocked drafts intact locally without re-submitting them on fallback cycles, and
         NEVER trip `violation_breaker_tripped`, `PAUSED_COOL_OFF`, or `cooldown_until`.
      3. `auto_rotate_on_signal_block=False` stops cleanly without falling back to `ibm`.
      4. `signal_blocked_programs` persists across DB reloads and clears via
         `clear_signal_blocked_programs()` / `reset_violation_breaker(clear_signal_blocks=True)`.
    """
    import engine.deep_repo_audit as deep_audit_mod
    import engine.mantis_integrator as mantis_mod

    monkeypatch.setenv("RFCHUNT_OFFLINE", "1")
    monkeypatch.delenv("RFCHUNT_HACKERONE_COOL_OFF", raising=False)

    # 1. Pure classifier + one-shot HTTPError body caching + negative cases
    assert detect_signal_or_paused_program("Signal requirement not met for this program") == "signal_requirement_not_met"
    assert detect_signal_or_paused_program("Your signal does not meet the minimum signal requirement of 1") == "signal_requirement_not_met"
    assert detect_signal_or_paused_program("Cannot submit due to insufficient signal") == "signal_requirement_not_met"
    assert detect_signal_or_paused_program("signal_requirement_not_met") == "signal_requirement_not_met"
    assert detect_signal_or_paused_program("This program is paused right now") == "program_paused_or_closed"
    assert detect_signal_or_paused_program('{"submission_state": "paused"}') == "program_paused_or_closed"
    assert detect_signal_or_paused_program({"submission_state": "paused"}) == "program_paused_or_closed"
    assert detect_signal_or_paused_program({"data": {"attributes": {"submission_state": "soft_launched"}}}) == "program_paused_or_closed"

    err_422_sig = urllib.error.HTTPError(
        "https://api.hackerone.com/v1/hackers/reports",
        422,
        "Unprocessable Entity",
        hdrs=None,  # type: ignore[arg-type]
        fp=io.BytesIO(b'{"errors":[{"detail":"Signal requirement is not met for chia_network"}]}'),
    )
    assert detect_signal_or_paused_program(err_422_sig) == "signal_requirement_not_met"
    # Second inspection still sees cached body even though BytesIO was read once
    assert detect_signal_or_paused_program(err_422_sig) == "signal_requirement_not_met"
    assert "Signal requirement is not met" in _extract_payload_or_exc_text(err_422_sig)

    err_403_paused = urllib.error.HTTPError(
        "https://api.hackerone.com/v1/hackers/reports",
        403,
        "Forbidden",
        hdrs=None,  # type: ignore[arg-type]
        fp=io.BytesIO(b'{"submission_state": "paused", "message": "Program is currently paused"}'),
    )
    assert detect_signal_or_paused_program(err_403_paused) == "program_paused_or_closed"
    assert "Program is currently paused" in _extract_payload_or_exc_text(err_403_paused)

    # Bare 403/422 non-signal/non-paused errors MUST NOT classify as signal-blocked
    err_403_tok = urllib.error.HTTPError(
        "https://api.hackerone.com/v1/hackers/reports",
        403,
        "Forbidden",
        hdrs=None,  # type: ignore[arg-type]
        fp=io.BytesIO(b'{"error":"Invalid API token"}'),
    )
    err_422_val = urllib.error.HTTPError(
        "https://api.hackerone.com/v1/hackers/reports",
        422,
        "Unprocessable Entity",
        hdrs=None,  # type: ignore[arg-type]
        fp=io.BytesIO(b'{"errors":[{"detail":"Title cannot be blank"}]}'),
    )
    assert detect_signal_or_paused_program(err_403_tok) is None
    assert detect_signal_or_paused_program(err_422_val) is None
    assert detect_signal_or_paused_program("HTTP 422 validation error") is None
    assert detect_signal_or_paused_program("403 Forbidden") is None

    # 2. Mid-cycle Signal-requirement failover: chia_network -> ibm (never trips breaker or cooldown)
    targets_root = tmp_path / "targets"
    chia_repo = targets_root / "chia_network" / "chia_core"
    ibm_repo = targets_root / "ibm" / "mcp-context-forge"
    _init_git_repo(chia_repo, "src/wallet.py", "def send(x): return x\n")
    _init_git_repo(ibm_repo, "src/gateway.py", "def handle(x): return x\n")

    def _fake_da_mid(repo_path: str, **_kw: Any) -> Dict[str, Any]:
        if "ibm" in repo_path.lower():
            return {
                "status": "completed",
                "findings": [
                    _make_clean_runtime_finding(
                        "IBM-MID-001",
                        str(Path(repo_path) / "src" / "gateway.py"),
                        1,
                        "Verified Remote Auth Bypass in IBM MCP Context Forge",
                    )
                ],
            }
        return {
            "status": "completed",
            "findings": [
                _make_clean_runtime_finding(
                    "CHIA-MID-001",
                    str(Path(repo_path) / "src" / "wallet.py"),
                    1,
                    "Verified Remote Wallet RPC Bypass in Chia Core",
                )
            ],
        }

    monkeypatch.setattr(deep_audit_mod, "run_trust_boundary_review", _fake_da_mid)
    monkeypatch.setattr(
        mantis_mod,
        "run_unified_all_scans",
        lambda **_kw: {"verified_exploits": [], "deterministic_static_findings": []},
    )

    h1_mid_dir = tmp_path / "h1_mid"
    porter_mid = HackerOnePorter(output_dir=str(h1_mid_dir))
    porter_mid.api_client.username = "test_user"
    porter_mid.api_client.api_token = "test_tok"
    attempted_programs: List[str] = []
    submitted_programs: List[str] = []

    def _submit_mid(draft: Any, **_kw: Any) -> Dict[str, Any]:
        attempted_programs.append(draft.program_handle)
        if draft.program_handle == "chia_network":
            raise urllib.error.HTTPError(
                "https://api.hackerone.com/v1/hackers/reports",
                422,
                "Unprocessable Entity",
                hdrs=None,  # type: ignore[arg-type]
                fp=io.BytesIO(b'{"errors":[{"detail":"Your signal does not meet the minimum signal requirement"}]}'),
            )
        submitted_programs.append(draft.program_handle)
        return {"data": {"id": "IBM-SUB-101"}}

    porter_mid.api_client.submit_report_api = _submit_mid  # type: ignore[method-assign]

    cfg_mid = Autonomous24x7Config(
        output_dir=str(tmp_path / "auto_mid"),
        hackerone_output_dir=str(h1_mid_dir),
        programs=["chia_network"],
        fallback_programs=["ibm"],
        auto_rotate_on_signal_block=True,
        targets_dir=str(targets_root),
        env_local_path="none",
        submission_mode="auto_submit_clean",
        pre_authorized_submit=True,
        delivery_mode="api",
        fast_race_mode=True,
        post_immediately_mid_cycle=True,
        enable_poe_local_fallback=False,
        submit_cooldown_sec=86400.0,
        cycle_interval_sec=300.0,
        burst_interval_sec=5.0,
        heartbeat_interval_sec=0.0,
    )
    hunter_mid = Autonomous24x7Hunter(
        cfg_mid,
        porter=porter_mid,
        memory_reclaimer=MemoryReclaimer(
            memory_probe_fn=lambda: (16.0, 10.0, 0.0),
            rss_probe_fn=lambda: 150.0,
            os_trim_fn=lambda: (True, "mock"),
        ),
        rl_sync_fn=lambda **_kw: {"status": "ok", "outcomes": [], "priors": {}},
    )

    c1 = hunter_mid.run_once()
    assert c1["status"] == "completed"
    assert c1["program_handle"] == "chia_network"
    assert c1["rotated_from_program"] == "chia_network"
    assert c1["rotated_to_program"] == "ibm"
    assert c1["signal_blocked_programs"] == ["chia_network"]
    assert c1["violation_breaker_tripped"] is False
    assert c1["state"] != "PAUSED_COOL_OFF"
    assert c1["cooldown_active"] is False
    assert c1["submitted_count"] == 0
    assert attempted_programs == ["chia_network"]  # Phase 5 did NOT re-attempt mid-cycle blocked draft!
    assert c1["continuation_decision"]["next_action"] == "rotate_to_fallback_program"
    assert c1["continuation_decision"]["next_sleep_sec"] == 5.0

    # Blocked chia_network draft remains intact locally and is NOT in held_cool_off
    chia_draft_files = list(h1_mid_dir.glob("*chia_network*.md"))
    assert len(chia_draft_files) == 1
    assert porter_mid.ticket_store.list_tickets(program_handle="chia_network", state="held_cool_off") == []
    assert hunter_mid.state_store.get_state()["cooldown_until"] == ""

    # Cycle 2: rotates to ibm, excludes chia_network draft from Phase 4/5, submits ibm finding cleanly
    c2 = hunter_mid.run_once()
    assert c2["status"] == "completed"
    assert c2["program_handle"] == "ibm"
    assert c2["submitted_count"] == 1
    assert c2["violation_breaker_tripped"] is False
    assert submitted_programs == ["ibm"]
    assert attempted_programs == ["chia_network", "ibm"]

    # 3. Persistence across DB reload + clear_signal_blocked_programs() + reset_violation_breaker()
    hunter_reloaded = Autonomous24x7Hunter(
        cfg_mid,
        memory_reclaimer=MemoryReclaimer(
            memory_probe_fn=lambda: (16.0, 10.0, 0.0),
            rss_probe_fn=lambda: 150.0,
            os_trim_fn=lambda: (True, "mock"),
        ),
        rl_sync_fn=lambda **_kw: {"status": "ok", "outcomes": [], "priors": {}},
    )
    assert hunter_reloaded.signal_blocked_programs == ["chia_network"]
    assert hunter_reloaded._get_eligible_open_programs() == ["ibm"]
    hunter_reloaded.clear_signal_blocked_programs(reason="test_clear")
    assert hunter_reloaded.signal_blocked_programs == []
    hunter_reloaded2 = Autonomous24x7Hunter(cfg_mid)
    assert hunter_reloaded2.signal_blocked_programs == []
    assert hunter_reloaded2._get_eligible_open_programs() == ["chia_network"]

    # Re-block and verify reset_violation_breaker(clear_signal_blocks=True) clears persisted blocks
    hunter_reloaded2._record_signal_blocked_program("chia_network", reason="program_paused_or_closed", source="test")
    assert Autonomous24x7Hunter(cfg_mid).signal_blocked_programs == ["chia_network"]
    hunter_reloaded2.reset_violation_breaker(reason="operator_reopened", clear_signal_blocks=True)
    assert Autonomous24x7Hunter(cfg_mid).signal_blocked_programs == []

    # 4. Phase 5 Signal-requirement/program-paused failure (post_immediately_mid_cycle=False)
    h1_p5_dir = tmp_path / "h1_p5"
    porter_p5 = HackerOnePorter(output_dir=str(h1_p5_dir))
    porter_p5.api_client.username = "u"
    porter_p5.api_client.api_token = "t"

    def _submit_p5(draft: Any, **_kw: Any) -> Dict[str, Any]:
        if draft.program_handle == "chia_network":
            raise urllib.error.HTTPError(
                "https://api.hackerone.com/v1/hackers/reports",
                403,
                "Forbidden",
                hdrs=None,  # type: ignore[arg-type]
                fp=io.BytesIO(b'{"message":"Program is paused and not accepting submissions"}'),
            )
        return {"data": {"id": "IBM-P5-1"}}

    porter_p5.api_client.submit_report_api = _submit_p5  # type: ignore[method-assign]
    cfg_p5 = Autonomous24x7Config(
        output_dir=str(tmp_path / "auto_p5"),
        hackerone_output_dir=str(h1_p5_dir),
        programs=["chia_network"],
        fallback_programs=["ibm"],
        auto_rotate_on_signal_block=True,
        targets_dir=str(targets_root),
        env_local_path="none",
        submission_mode="auto_submit_clean",
        pre_authorized_submit=True,
        delivery_mode="api",
        post_immediately_mid_cycle=False,
        submit_cooldown_sec=86400.0,
        heartbeat_interval_sec=0.0,
    )
    hunter_p5 = Autonomous24x7Hunter(
        cfg_p5,
        porter=porter_p5,
        memory_reclaimer=MemoryReclaimer(
            memory_probe_fn=lambda: (16.0, 10.0, 0.0),
            rss_probe_fn=lambda: 150.0,
            os_trim_fn=lambda: (True, "mock"),
        ),
        rl_sync_fn=lambda **_kw: {"status": "ok", "outcomes": [], "priors": {}},
        repo_scan_fn=lambda repo, **_kw: {
            "verified_exploits": [
                _make_clean_runtime_finding(
                    f"P5-{Path(repo).name}",
                    str(Path(repo) / "src" / "app.py"),
                    1,
                    f"Verified Auth Bypass in {Path(repo).name}",
                )
            ]
        },
    )
    p5_c1 = hunter_p5.run_once()
    assert p5_c1["rotated_from_program"] == "chia_network"
    assert p5_c1["rotated_to_program"] == "ibm"
    assert p5_c1["violation_breaker_tripped"] is False
    assert p5_c1["cooldown_active"] is False
    assert p5_c1["state"] == "IDLE"
    assert hunter_p5.state_store.get_state()["cooldown_until"] == ""
    p5_c2 = hunter_p5.run_once()
    assert p5_c2["program_handle"] == "ibm"
    assert p5_c2["submitted_count"] == 1

    # 5. auto_rotate_on_signal_block=False does NOT fall back to fallback_programs
    porter_norot = HackerOnePorter(output_dir=str(tmp_path / "h1_norot"))
    porter_norot.api_client.username = "u"
    porter_norot.api_client.api_token = "t"
    porter_norot.api_client.submit_report_api = _submit_p5  # type: ignore[method-assign]
    cfg_norot = Autonomous24x7Config(
        output_dir=str(tmp_path / "auto_norot"),
        hackerone_output_dir=str(tmp_path / "h1_norot"),
        programs=["chia_network"],
        fallback_programs=["ibm"],
        auto_rotate_on_signal_block=False,
        targets_dir=str(targets_root),
        env_local_path="none",
        submission_mode="auto_submit_clean",
        pre_authorized_submit=True,
        delivery_mode="api",
        post_immediately_mid_cycle=False,
        heartbeat_interval_sec=0.0,
    )
    hunter_norot = Autonomous24x7Hunter(
        cfg_norot,
        porter=porter_norot,
        memory_reclaimer=MemoryReclaimer(
            memory_probe_fn=lambda: (16.0, 10.0, 0.0),
            rss_probe_fn=lambda: 150.0,
            os_trim_fn=lambda: (True, "mock"),
        ),
        rl_sync_fn=lambda **_kw: {"status": "ok", "outcomes": [], "priors": {}},
        repo_scan_fn=lambda repo, **_kw: {
            "verified_exploits": [
                _make_clean_runtime_finding("NOROT-1", str(Path(repo) / "src" / "app.py"), 1, "Verified Auth Bypass")
            ]
        },
    )
    norot_c1 = hunter_norot.run_once()
    assert norot_c1["rotated_from_program"] == "chia_network"
    assert norot_c1["rotated_to_program"] == ""
    assert norot_c1["status"] == "no_eligible_programs"
    assert norot_c1["state"] == "STOPPED"
    assert hunter_norot._get_eligible_open_programs() == []


def test_run_forever_clean_non_hanging_exit_when_no_open_programs_or_targets(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    R1b acceptance test:
      - When all primary + fallback programs are Signal-blocked/paused, `run_forever()` exits
        cleanly without sleeping/hanging with `status == 'no_eligible_open_programs'` and `state == 'STOPPED'`.
      - When no eligible targets remain (`targets_dir` empty or explicit empty `targets_dir / <handle>`),
        `run_forever()` exits cleanly without hanging with `status == 'no_eligible_targets'` and `state == 'STOPPED'`.
    """
    monkeypatch.setenv("RFCHUNT_OFFLINE", "1")
    monkeypatch.delenv("RFCHUNT_HACKERONE_COOL_OFF", raising=False)

    targets_dir = tmp_path / "targets_empty"
    targets_dir.mkdir()

    # 1. All primary + fallback programs Signal-blocked/paused during run_forever(max_cycles=0)
    sleeps_called: List[float] = []
    cfg_all_blk = Autonomous24x7Config(
        output_dir=str(tmp_path / "auto_all_blk"),
        hackerone_output_dir=str(tmp_path / "h1_all_blk"),
        programs=["chia_network"],
        fallback_programs=["ibm"],
        targets_dir=str(targets_dir),
        env_local_path="none",
        max_cycles=0,
        cycle_interval_sec=300.0,
        heartbeat_interval_sec=0.0,
    )
    h_all_blk = Autonomous24x7Hunter(
        cfg_all_blk,
        memory_reclaimer=MemoryReclaimer(
            memory_probe_fn=lambda: (16.0, 10.0, 0.0),
            rss_probe_fn=lambda: 150.0,
            os_trim_fn=lambda: (True, "mock"),
        ),
        rl_sync_fn=lambda **_kw: {"status": "ok", "outcomes": [], "priors": {}},
        sleep_fn=lambda s: sleeps_called.append(s),
    )
    h_all_blk._record_signal_blocked_program("chia_network", reason="signal_requirement_not_met", source="test")
    h_all_blk._record_signal_blocked_program("ibm", reason="program_paused_or_closed", source="test")

    t0 = time.monotonic()
    res_blk = h_all_blk.run_forever()
    assert (time.monotonic() - t0) < 3.0
    assert sleeps_called == []
    assert res_blk["status"] == "no_eligible_open_programs"
    assert res_blk["state"]["state"] == "STOPPED"

    # 2a. Empty targets_dir -> exits cleanly without hanging with no_eligible_targets
    sleeps_empty: List[float] = []
    cfg_no_tgt = Autonomous24x7Config(
        output_dir=str(tmp_path / "auto_no_tgt"),
        hackerone_output_dir=str(tmp_path / "h1_no_tgt"),
        programs=["ibm"],
        targets_dir=str(targets_dir),
        env_local_path="none",
        max_cycles=0,
        cycle_interval_sec=300.0,
        heartbeat_interval_sec=0.0,
    )
    h_no_tgt = Autonomous24x7Hunter(
        cfg_no_tgt,
        memory_reclaimer=MemoryReclaimer(
            memory_probe_fn=lambda: (16.0, 10.0, 0.0),
            rss_probe_fn=lambda: 150.0,
            os_trim_fn=lambda: (True, "mock"),
        ),
        rl_sync_fn=lambda **_kw: {"status": "ok", "outcomes": [], "priors": {}},
        sleep_fn=lambda s: sleeps_empty.append(s),
    )
    t1 = time.monotonic()
    res_no_tgt = h_no_tgt.run_forever()
    assert (time.monotonic() - t1) < 3.0
    assert sleeps_empty == []
    assert res_no_tgt["status"] == "no_eligible_targets"
    assert res_no_tgt["state"]["state"] == "STOPPED"

    # 2b. Unrelated root repo exists in targets_dir, but explicit targets_dir/ibm is empty -> no_eligible_targets
    _init_git_repo(targets_dir / "unrelated_root_repo", "app.py", "x = 1\n")
    (targets_dir / "ibm").mkdir()
    h_empty_ibm = Autonomous24x7Hunter(
        Autonomous24x7Config(
            output_dir=str(tmp_path / "auto_empty_ibm"),
            hackerone_output_dir=str(tmp_path / "h1_empty_ibm"),
            programs=["ibm"],
            targets_dir=str(targets_dir),
            env_local_path="none",
            max_cycles=0,
            cycle_interval_sec=300.0,
            heartbeat_interval_sec=0.0,
        ),
        memory_reclaimer=MemoryReclaimer(
            memory_probe_fn=lambda: (16.0, 10.0, 0.0),
            rss_probe_fn=lambda: 150.0,
            os_trim_fn=lambda: (True, "mock"),
        ),
        rl_sync_fn=lambda **_kw: {"status": "ok", "outcomes": [], "priors": {}},
        sleep_fn=lambda s: None,
    )
    t2 = time.monotonic()
    res_empty_ibm = h_empty_ibm.run_forever()
    assert (time.monotonic() - t2) < 3.0
    assert res_empty_ibm["status"] == "no_eligible_targets"
    assert res_empty_ibm["state"]["state"] == "STOPPED"


def test_per_program_target_resolution_precedence_and_fallback(tmp_path: Path) -> None:
    """
    R2a acceptance test:
      - `targets_dir / <program_handle>` resolves first without mixing root repos.
      - Missing `targets_dir / <program_handle>` falls back to `targets_dir` root child repos.
      - Existing empty `targets_dir / <program_handle>` does NOT fall back to `targets_dir` root repos.
    """
    targets_dir = tmp_path / "targets"
    root_repo = targets_dir / "chia-blockchain"
    ibm_repo_1 = targets_dir / "ibm" / "mcp-context-forge"
    ibm_repo_2 = targets_dir / "ibm" / "python-sdk-core"
    empty_prog_dir = targets_dir / "empty_prog"

    _init_git_repo(root_repo, "chia.py", "x = 1\n")
    _init_git_repo(ibm_repo_1, "forge.py", "x = 2\n")
    _init_git_repo(ibm_repo_2, "sdk.py", "x = 3\n")
    empty_prog_dir.mkdir(parents=True, exist_ok=True)

    hunter = Autonomous24x7Hunter(
        Autonomous24x7Config(
            output_dir=str(tmp_path / "auto_r2a"),
            hackerone_output_dir=str(tmp_path / "h1_r2a"),
            programs=["chia_network"],
            fallback_programs=["ibm"],
            targets_dir=str(targets_dir),
            env_local_path="none",
            dry_run=True,
        )
    )

    ibm_repos = hunter._discover_repos_for_hunt("ibm")
    assert {Path(p).name for p in ibm_repos} == {"mcp-context-forge", "python-sdk-core"}
    assert all("chia-blockchain" not in p for p in ibm_repos)

    chia_repos = hunter._discover_repos_for_hunt("chia_network")
    assert [Path(p).name for p in chia_repos] == ["chia-blockchain"]

    empty_repos = hunter._discover_repos_for_hunt("empty_prog")
    assert empty_repos == []

    # Path traversal handle is rejected safely without returning root repos
    assert hunter._discover_repos_for_hunt("../ibm") == []


def test_opt_in_auto_clone_targets_allowlist_offline_skip_and_safe_subprocess(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    R2b acceptance test:
      - `auto_clone_targets` defaults to False and never clones during `dry_run=True` or when disabled.
      - `validate_github_clone_url()` accepts valid `https://github.com/owner/repo(.git)` and rejects
        `http://`, `file://`, `ssh://`, `gitlab.com`, `127.0.0.1`, `@`, queries, fragments, ports,
        extra segments, `%2e%2e`, and `-u` flag injection.
      - When `RFCHUNT_OFFLINE=1`, auto-clone skips cleanly without calling `subprocess.run`.
      - When `auto_clone_targets=True` and online (mocked `subprocess.run`), invokes `git clone` with
        `shell=False`, `CREATE_NO_WINDOW` (Windows), `stdin=subprocess.DEVNULL`, `GIT_TERMINAL_PROMPT=0`.
    """
    import engine.autonomous_24x7_hunter as hunter_mod

    # 1. Default False
    assert Autonomous24x7Config().auto_clone_targets is False

    # 2. URL allowlist validation
    assert validate_github_clone_url("https://github.com/IBM/mcp-context-forge") == "https://github.com/IBM/mcp-context-forge"
    assert validate_github_clone_url("https://github.com/IBM/mcp-context-forge.git") == "https://github.com/IBM/mcp-context-forge"

    bad_urls = [
        "http://github.com/IBM/mcp-context-forge",
        "file:///tmp/mcp-context-forge",
        "ssh://git@github.com/IBM/mcp-context-forge.git",
        "https://gitlab.com/IBM/mcp-context-forge",
        "https://127.0.0.1/IBM/mcp-context-forge",
        "https://user@github.com/IBM/mcp-context-forge",
        "https://github.com/IBM/mcp-context-forge?foo=bar",
        "https://github.com/IBM/mcp-context-forge#frag",
        "https://github.com:443/IBM/mcp-context-forge",
        "https://github.com/IBM/mcp-context-forge/extra",
        "https://github.com/IBM/%2e%2e",
        "https://github.com/-u/repo",
        "https://github.com/IBM/-uPayload",
    ]
    for bad in bad_urls:
        with pytest.raises((PermissionError, ValueError)):
            validate_github_clone_url(bad)

    targets_dir = tmp_path / "targets"
    targets_dir.mkdir()
    clone_calls: List[Dict[str, Any]] = []

    def _spy_subproc_run(cmd: Any, **kwargs: Any) -> Any:
        clone_calls.append({"cmd": list(cmd), "kwargs": dict(kwargs)})
        if len(cmd) >= 2 and cmd[0] == "git" and cmd[1] == "clone":
            dst = Path(cmd[-1])
            (dst / ".git").mkdir(parents=True, exist_ok=True)
            (dst / "app.py").write_text("print('cloned')\n", encoding="utf-8")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(hunter_mod.subprocess, "run", _spy_subproc_run)

    # 3. Never clones during dry_run=True (even if auto_clone_targets=True) or when auto_clone_targets=False
    monkeypatch.delenv("RFCHUNT_OFFLINE", raising=False)
    h_dry = Autonomous24x7Hunter(
        Autonomous24x7Config(
            output_dir=str(tmp_path / "auto_dry"),
            hackerone_output_dir=str(tmp_path / "h1_dry"),
            programs=["ibm"],
            targets_dir=str(targets_dir),
            auto_clone_targets=True,
            program_repo_urls={"ibm": ["https://github.com/IBM/mcp-context-forge"]},
            env_local_path="none",
            dry_run=True,
        ),
        rl_sync_fn=lambda **_kw: {"status": "ok", "outcomes": [], "priors": {}},
    )
    h_dry.build_dry_run_plan()
    assert clone_calls == []

    h_optout = Autonomous24x7Hunter(
        Autonomous24x7Config(
            output_dir=str(tmp_path / "auto_optout"),
            hackerone_output_dir=str(tmp_path / "h1_optout"),
            programs=["ibm"],
            targets_dir=str(targets_dir),
            auto_clone_targets=False,
            program_repo_urls={"ibm": ["https://github.com/IBM/mcp-context-forge"]},
            env_local_path="none",
        ),
        memory_reclaimer=MemoryReclaimer(
            memory_probe_fn=lambda: (16.0, 10.0, 0.0),
            rss_probe_fn=lambda: 150.0,
            os_trim_fn=lambda: (True, "mock"),
        ),
        rl_sync_fn=lambda **_kw: {"status": "ok", "outcomes": [], "priors": {}},
        repo_scan_fn=lambda **_kw: {"verified_exploits": []},
    )
    h_optout.run_once()
    assert not any(c["cmd"][:2] == ["git", "clone"] for c in clone_calls)

    # 4. RFCHUNT_OFFLINE=1 skips cloning cleanly
    monkeypatch.setenv("RFCHUNT_OFFLINE", "1")
    offline_logs: List[str] = []
    h_off = Autonomous24x7Hunter(
        Autonomous24x7Config(
            output_dir=str(tmp_path / "auto_off"),
            hackerone_output_dir=str(tmp_path / "h1_off"),
            programs=["ibm"],
            targets_dir=str(targets_dir),
            auto_clone_targets=True,
            program_repo_urls={"ibm": ["https://github.com/IBM/mcp-context-forge"]},
            env_local_path="none",
            heartbeat_interval_sec=0.0,
        ),
        memory_reclaimer=MemoryReclaimer(
            memory_probe_fn=lambda: (16.0, 10.0, 0.0),
            rss_probe_fn=lambda: 150.0,
            os_trim_fn=lambda: (True, "mock"),
        ),
        rl_sync_fn=lambda **_kw: {"status": "ok", "outcomes": [], "priors": {}},
        repo_scan_fn=lambda **_kw: {"verified_exploits": []},
        progress_fn=offline_logs.append,
    )
    r_off = h_off.run_once()
    assert r_off["auto_cloned_repos"] == []
    assert not any(c["cmd"][:2] == ["git", "clone"] for c in clone_calls)
    assert any("AUTO_CLONE_SKIPPED" in ln for ln in offline_logs)

    # 5. Online auto_clone_targets=True clones valid URL only, with safe subprocess flags
    monkeypatch.delenv("RFCHUNT_OFFLINE", raising=False)
    h_on = Autonomous24x7Hunter(
        Autonomous24x7Config(
            output_dir=str(tmp_path / "auto_on"),
            hackerone_output_dir=str(tmp_path / "h1_on"),
            programs=["ibm"],
            targets_dir=str(targets_dir),
            auto_clone_targets=True,
            program_repo_urls={
                "ibm": [
                    "https://github.com/IBM/mcp-context-forge.git",
                    "http://github.com/IBM/insecure-http",
                    "https://gitlab.com/IBM/wrong-host",
                    "https://github.com/IBM/-uFlagInjection",
                ]
            },
            env_local_path="none",
            heartbeat_interval_sec=0.0,
        ),
        memory_reclaimer=MemoryReclaimer(
            memory_probe_fn=lambda: (16.0, 10.0, 0.0),
            rss_probe_fn=lambda: 150.0,
            os_trim_fn=lambda: (True, "mock"),
        ),
        rl_sync_fn=lambda **_kw: {"status": "ok", "outcomes": [], "priors": {}},
        repo_scan_fn=lambda **_kw: {"verified_exploits": []},
    )
    r_on = h_on.run_once()
    git_clones = [c for c in clone_calls if c["cmd"][:2] == ["git", "clone"]]
    assert len(git_clones) == 1
    call_cmd = git_clones[0]["cmd"]
    call_kw = git_clones[0]["kwargs"]
    expected_dst = (targets_dir / "ibm" / "mcp-context-forge").resolve(strict=False)
    assert call_cmd == [
        "git",
        "clone",
        "--depth",
        "1",
        "--no-tags",
        "--",
        "https://github.com/IBM/mcp-context-forge",
        str(expected_dst),
    ]
    assert call_kw["shell"] is False
    assert call_kw["stdin"] is subprocess.DEVNULL
    assert call_kw["env"]["GIT_TERMINAL_PROMPT"] == "0"
    if sys.platform == "win32":
        assert call_kw["creationflags"] == getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
    assert r_on["auto_cloned_repos"] == [str(expected_dst)]
    assert r_on["local_repo"] == str(expected_dst)


def test_env_local_credential_hot_reload_and_secret_safety(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    R3 acceptance test:
      - `_refresh_env_local_credentials()` parses `export `, quotes, comments, blank lines, and missing files
        strictly scoped to `HACKERONE_API_USERNAME` and `HACKERONE_API_TOKEN` (zero arbitrary env injection).
      - Hot-reloads newly added credentials inside `check_post_readiness()`, `run_once()`, and before
        submission without restarting the daemon; clears stale credentials on comment-out/deletion;
        does not mutate `os.environ` when `dry_run=True`.
      - Never leaks secret token values into return dicts, progress logs, or status snapshots.
    """
    monkeypatch.setenv("RFCHUNT_OFFLINE", "1")
    monkeypatch.delenv("HACKERONE_API_USERNAME", raising=False)
    monkeypatch.delenv("HACKERONE_API_TOKEN", raising=False)
    monkeypatch.delenv("RFCHUNT_ENV_LOCAL", raising=False)
    monkeypatch.delenv("RFCHUNT_ARBITRARY_KEY_TEST", raising=False)

    env_file = tmp_path / ".env.local"
    orig_path = os.environ.get("PATH", "")

    repo_dir = tmp_path / "repo"
    _init_git_repo(repo_dir, "src/app.py", "def f(): pass\n")

    progress_lines: List[str] = []
    cfg = Autonomous24x7Config(
        output_dir=str(tmp_path / "auto_r3"),
        hackerone_output_dir=str(tmp_path / "h1_r3"),
        programs=["ibm"],
        local_repos=[str(repo_dir)],
        env_local_path=str(env_file),
        submission_mode="auto_submit_clean",
        pre_authorized_submit=True,
        delivery_mode="api",
        heartbeat_interval_sec=0.0,
    )
    hunter = Autonomous24x7Hunter(
        cfg,
        memory_reclaimer=MemoryReclaimer(
            memory_probe_fn=lambda: (16.0, 10.0, 0.0),
            rss_probe_fn=lambda: 150.0,
            os_trim_fn=lambda: (True, "mock"),
        ),
        rl_sync_fn=lambda **_kw: {"status": "ok", "outcomes": [], "priors": {}},
        repo_scan_fn=lambda **_kw: {"verified_exploits": []},
        progress_fn=progress_lines.append,
    )

    # 1. Missing .env.local -> unconfigured
    pr0 = hunter.check_post_readiness()
    assert pr0["hackerone_api_credentials_configured"] is False
    assert "missing_hackerone_api_credentials" in pr0["blockers"]

    # 2. Write .env.local with export, quotes, comments, blank lines, and non-allowlisted keys -> hot-reloads in check_post_readiness()
    secret_1 = "tok_secret_value_alpha_987654"
    env_file.write_text(
        "\n"
        "# HackerOne API credentials\n"
        'export HACKERONE_API_USERNAME="h1_live_user"  # inline comment\n'
        f"HACKERONE_API_TOKEN='{secret_1}'\n"
        "RFCHUNT_ARBITRARY_KEY_TEST=must_not_be_injected\n"
        "PATH=/tmp/hijack_path\n",
        encoding="utf-8",
    )
    pr1 = hunter.check_post_readiness()
    assert pr1["hackerone_api_credentials_configured"] is True
    assert "missing_hackerone_api_credentials" not in pr1["blockers"]
    assert hunter.porter.api_client.username == "h1_live_user"
    assert hunter.porter.api_client.api_token == secret_1
    assert "RFCHUNT_ARBITRARY_KEY_TEST" not in os.environ
    assert os.environ.get("PATH", "") == orig_path
    assert secret_1 not in json.dumps(pr1)

    # 3. Rotate token in .env.local and verify run_once() + post_ready_drafts() pick it up without secret leakage
    secret_2 = "tok_secret_rotated_beta_123456"
    env_file.write_text(
        'export HACKERONE_API_USERNAME="h1_live_user"\n'
        f'HACKERONE_API_TOKEN="{secret_2}"\n',
        encoding="utf-8",
    )
    c1 = hunter.run_once()
    assert hunter.porter.api_client.api_token == secret_2
    assert os.environ.get("HACKERONE_API_TOKEN") == secret_2
    st1 = hunter.get_status()
    pr_dry = hunter.post_ready_drafts(dry_run=True)
    assert pr_dry["post_readiness"]["hackerone_api_credentials_configured"] is True

    combined_outputs = "\n".join(
        [
            json.dumps(c1, default=str),
            json.dumps(st1, default=str),
            json.dumps(pr_dry, default=str),
            *progress_lines,
            hunter.activity_log_path.read_text(encoding="utf-8") if hunter.activity_log_path.is_file() else "",
            hunter.status_json_path.read_text(encoding="utf-8") if hunter.status_json_path.is_file() else "",
        ]
    )
    assert secret_1 not in combined_outputs
    assert secret_2 not in combined_outputs

    # 4. Commenting out token clears stale api_client credential; deleting file clears remaining credentials
    env_file.write_text(
        'export HACKERONE_API_USERNAME="h1_live_user"\n'
        "# HACKERONE_API_TOKEN=commented_out\n",
        encoding="utf-8",
    )
    ref_commented = hunter._refresh_env_local_credentials()
    assert ref_commented["token_configured"] is False
    assert ref_commented["credentials_configured"] is False
    assert hunter.porter.api_client.api_token == ""
    assert "HACKERONE_API_TOKEN" not in os.environ

    env_file.unlink()
    ref_deleted = hunter._refresh_env_local_credentials()
    assert ref_deleted["credentials_configured"] is False
    assert hunter.porter.api_client.username == ""
    assert "HACKERONE_API_USERNAME" not in os.environ

    # 5. dry_run=True reads into in-memory api_client WITHOUT mutating os.environ
    secret_3 = "tok_dry_run_only_777777"
    env_file.write_text(
        "HACKERONE_API_USERNAME=dry_user\n"
        f"HACKERONE_API_TOKEN={secret_3}\n",
        encoding="utf-8",
    )
    hunter_dry = Autonomous24x7Hunter(
        Autonomous24x7Config(
            output_dir=str(tmp_path / "auto_r3_dry"),
            hackerone_output_dir=str(tmp_path / "h1_r3_dry"),
            programs=["ibm"],
            env_local_path=str(env_file),
            dry_run=True,
        )
    )
    ref_dry = hunter_dry._refresh_env_local_credentials()
    assert ref_dry["credentials_configured"] is True
    assert hunter_dry.porter.api_client.api_token == secret_3
    assert "HACKERONE_API_USERNAME" not in os.environ
    assert "HACKERONE_API_TOKEN" not in os.environ
    assert secret_3 not in json.dumps(ref_dry)


def test_cli_flags_and_ide_task_wiring_for_failover_and_autoclone(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """
    R4 acceptance test:
      - `engine/cli_parser.py` & `cmd_hunt_24x7` dispatch `--fallback-programs`,
        `--no-auto-rotate-signal-block`, and `--auto-clone-targets` (plus defensive `SimpleNamespace`).
      - `scripts/setup_ide_autohunt.py` wires `fallback_programs="ibm"`, `auto_clone_targets`, preserves
        all 6 task labels, and `_check_or_scaffold_env_local` handles `export ` + quotes without leaking secrets.
    """
    from engine.cli_cmd_ops import cmd_hunt_24x7
    from scripts.setup_ide_autohunt import (
        _check_or_scaffold_env_local,
        build_ide_tasks,
        setup_ide_integration,
    )

    monkeypatch.setenv("RFCHUNT_OFFLINE", "1")
    targets_dir = tmp_path / "targets"
    targets_dir.mkdir()

    # 1. Explicit CLI flags (--fallback-programs, --no-auto-rotate-signal-block, --auto-clone-targets)
    argv_custom = [
        "--autohunt",
        "--hackerone-program",
        "chia_network",
        "--fallback-programs",
        "ibm,acme",
        "--no-auto-rotate-signal-block",
        "--auto-clone-targets",
        "--targets-dir",
        str(targets_dir),
        "--output-dir",
        str(tmp_path / "cli_r4_custom"),
        "--dry-run",
        "--json",
    ]
    parsed = parse_swarm_arguments(argv_custom)
    assert parsed.fallback_programs == "ibm,acme"
    assert parsed.auto_rotate_on_signal_block is False
    assert parsed.auto_clone_targets is True

    main_swarm(argv_custom)
    out_custom = json.loads(capsys.readouterr().out)
    assert out_custom["status"] == "dry_run_24x7_plan_ready"
    assert out_custom["fallback_programs"] == ["ibm", "acme"]
    assert out_custom["auto_rotate_on_signal_block"] is False
    assert out_custom["auto_clone_targets"] is True
    assert out_custom["surfaces"]["fallback_programs"] == ["ibm", "acme"]

    # 2. Defaults
    parsed_def = parse_swarm_arguments(["--autohunt", "--hackerone-program", "chia_network", "--dry-run"])
    assert parsed_def.fallback_programs is None
    assert parsed_def.auto_rotate_on_signal_block is True
    assert parsed_def.auto_clone_targets is False

    # 3. Defensive SimpleNamespace handling in cmd_hunt_24x7
    ns_min = SimpleNamespace(
        dry_run=True,
        output_dir=str(tmp_path / "cli_r4_ns"),
        hackerone_program="chia_network",
        fallback_programs=["ibm", "acme,beta"],
        auto_rotate_on_signal_block=None,
    )
    plan_ns = cmd_hunt_24x7(ns_min, return_dict_only=True)
    assert plan_ns["fallback_programs"] == ["ibm", "acme", "beta"]
    assert plan_ns["auto_rotate_on_signal_block"] is True
    assert plan_ns["auto_clone_targets"] is False

    # 4. IDE task generation & setup_ide_integration
    tasks_default = build_ide_tasks(
        python_exe="python.exe",
        program="chia_network",
        fallback_programs="ibm",
        auto_clone_targets=False,
        targets_dir=str(targets_dir),
        output_dir=str(tmp_path / "ide_out"),
    )
    assert len(tasks_default) == 6
    expected_labels = [
        "RFCHunt: Start Fast AutoHunt Swarm (Ready->Assess->Draft->Post)",
        "RFCHunt: AutoHunt Dry-Run & Post Readiness Check",
        "RFCHunt: Post Ready Completed Drafts (Dry-Run Preview)",
        "RFCHunt: Post Ready Completed Drafts (Live API)",
        "RFCHunt: Post Ready Completed Drafts (HITL Browser Assisted)",
        "RFCHunt: Reclaim Host RAM (--reclaim-memory)",
    ]
    assert [t["label"] for t in tasks_default] == expected_labels
    assert "--fallback-programs" in tasks_default[0]["args"]
    assert "ibm" in tasks_default[0]["args"]
    assert "--auto-clone-targets" not in tasks_default[0]["args"]

    tasks_clone = build_ide_tasks(
        python_exe="python.exe",
        program="chia_network",
        fallback_programs="ibm",
        auto_clone_targets=True,
        targets_dir=str(targets_dir),
        output_dir=str(tmp_path / "ide_out"),
    )
    assert "--auto-clone-targets" in tasks_clone[0]["args"]
    assert "--auto-clone-targets" in tasks_clone[1]["args"]

    ws = tmp_path / "ide_ws"
    ws.mkdir()
    ide_res = setup_ide_integration(
        workspace_root=ws,
        program="chia_network",
        fallback_programs="ibm",
        auto_clone_targets=True,
        targets_dir=str(targets_dir),
        output_dir=str(ws / "reports"),
        dry_run=False,
    )
    assert ide_res["status"] == "configured"
    assert ide_res["fallback_programs"] == ["ibm"]
    assert ide_res["auto_clone_targets"] is True

    # 5. _check_or_scaffold_env_local parses export + quotes without leaking secret value
    monkeypatch.delenv("HACKERONE_API_USERNAME", raising=False)
    monkeypatch.delenv("HACKERONE_API_TOKEN", raising=False)
    env_p = tmp_path / "ide_env.local"
    ide_secret = "tok_ide_secret_no_leak_555"
    env_p.write_text(
        'export HACKERONE_API_USERNAME="ide_user"\n'
        f"HACKERONE_API_TOKEN='{ide_secret}' # comment\n",
        encoding="utf-8",
    )
    env_res = _check_or_scaffold_env_local(env_p, dry_run=True)
    assert env_res["credentials_configured"] is True
    assert ide_secret not in json.dumps(env_res)


def test_all_autohunt_ensemble_dispatch_and_adaptive_project_flags(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Verifies:
      1. `--all --autohunt --ensemble` dispatches cleanly into `cmd_hunt_24x7` (both `--dry-run`
         and live dispatch) instead of silently dropping `--autohunt`, promoting full adaptive
         `--all` + `--ensemble` (`fast_race_mode=False`, `enable_ensemble=True`, `adaptive_project_flags=True`).
      2. `plan_adaptive_project_flags()` dynamically selects project-appropriate flags per repo:
         - Web/JS/OpenAPI/HAR repo + authorized URL -> `--rea`, `--ensemble`, `--proxy auto`,
           `--h2-desync`, `--import-openapi`, `--har` (skips Android & PHI).
         - Android Kotlin repo -> `--droid-llm-hunter` (skips PHI & REA).
         - Healthcare FHIR/HIPAA + Crypto repo -> `--phi` + `--pqc-cbom`.
         - AI/MCP/Skill repo -> `--arxiv-detect` + `--last30days-skills`.
      3. Strictly fail-closed: never arms live `--proxy auto` when `authorized=False`, and honors
         explicit `--no-ensemble` / `--no-phi` / `--no-rea` opt-outs.
      4. MCP `run_autonomous_24x7_cycle(enable_all_ensemble=True)` and `setup_ide_autohunt.py
         --adaptive-all-ensemble` expose full parity.
    """
    from engine.autonomous_24x7_hunter import plan_adaptive_project_flags
    from engine.cli_dispatcher import main_swarm
    from scripts.setup_ide_autohunt import build_ide_tasks

    # 1. Build real polyglot project fixtures (zero mocks)
    web_repo = tmp_path / "web_proxy_app"
    _init_git_repo(web_repo, "server.py", "from fastapi import FastAPI\napp = FastAPI()\n")
    (web_repo / "package.json").write_text('{"name":"web-app","dependencies":{"next":"15.0.0"}}', encoding="utf-8")
    (web_repo / "openapi.json").write_text('{"openapi":"3.0.0","paths":{"/api/health":{"get":{}}}}', encoding="utf-8")
    (web_repo / "sample.har").write_text('{"log":{"version":"1.2","entries":[]}}', encoding="utf-8")

    android_repo = tmp_path / "android_app"
    _init_git_repo(android_repo, "app/src/main/AndroidManifest.xml", "<manifest package='com.example.app'/>\n")
    (android_repo / "app" / "src" / "main" / "MainActivity.kt").write_text("class MainActivity\n", encoding="utf-8")

    health_crypto_repo = tmp_path / "fhir_wallet"
    _init_git_repo(
        health_crypto_repo,
        "patient_fhir.py",
        "import jwt\n# HIPAA FHIR patient_id and ML-KEM TLS crypto handler\n",
    )

    ai_repo = tmp_path / "mcp_agent_repo"
    _init_git_repo(ai_repo, "mcp_server.py", "from fastmcp import FastMCP\n# openai anthropic tool_use\n")
    (ai_repo / "SKILL.md").write_text("---\nname: test\n---\n", encoding="utf-8")

    # 2. Verify adaptive planner per archetype (authorized web vs unauthorized web)
    cfg_web_auth = Autonomous24x7Config(
        output_dir=str(tmp_path / "out_web"),
        local_repos=[str(web_repo)],
        target_urls=["http://127.0.0.1:8080"],
        authorized=True,
        fast_race_mode=False,
        adaptive_project_flags=True,
    )
    prof_web = plan_adaptive_project_flags(str(web_repo), config=cfg_web_auth, memory_tier="standard")
    assert "web_http_server_or_proxy" in prof_web["detected_archetypes"]
    assert "js_ts_frontend_or_electron" in prof_web["detected_archetypes"]
    assert "openapi_spec_artifacts" in prof_web["detected_archetypes"]
    assert "har_traffic_artifacts" in prof_web["detected_archetypes"]
    assert prof_web["effective_proxy_target"] == "auto"
    assert prof_web["adaptive_proxy_armed"] is True
    assert "--proxy auto" in prof_web["selected_cli_flags"]
    assert prof_web["unified_scan_kwargs"]["enable_rea"] is True
    assert prof_web["unified_scan_kwargs"]["enable_ensemble"] is True
    assert prof_web["unified_scan_kwargs"]["enable_h2_desync"] is True
    assert prof_web["unified_scan_kwargs"]["enable_droid_llm_hunter"] is False
    assert prof_web["unified_scan_kwargs"]["enable_phi_scan"] is False
    assert prof_web["unified_scan_kwargs"]["import_openapi"].endswith("openapi.json")
    assert prof_web["unified_scan_kwargs"]["import_har"].endswith("sample.har")

    # Unauthorized target MUST NOT arm live --proxy auto
    cfg_web_unauth = Autonomous24x7Config(
        output_dir=str(tmp_path / "out_web_unauth"),
        local_repos=[str(web_repo)],
        target_urls=["https://example.com"],
        authorized=False,
        fast_race_mode=False,
        adaptive_project_flags=True,
    )
    prof_unauth = plan_adaptive_project_flags(str(web_repo), config=cfg_web_unauth, memory_tier="standard")
    assert prof_unauth["effective_proxy_target"] is None
    assert prof_unauth["adaptive_proxy_armed"] is False

    # Android repo activates Droid-LLM-Hunter and skips PHI/REA
    cfg_and = Autonomous24x7Config(
        output_dir=str(tmp_path / "out_and"),
        local_repos=[str(android_repo)],
        fast_race_mode=False,
        adaptive_project_flags=True,
    )
    prof_and = plan_adaptive_project_flags(str(android_repo), config=cfg_and, memory_tier="standard")
    assert "android_mobile" in prof_and["detected_archetypes"]
    assert prof_and["unified_scan_kwargs"]["enable_droid_llm_hunter"] is True
    assert prof_and["unified_scan_kwargs"]["enable_phi_scan"] is False
    assert prof_and["unified_scan_kwargs"]["enable_rea"] is False

    # Healthcare + Crypto repo activates PHI + PQC-CBOM (and honors explicit enable_phi_scan=False)
    cfg_hc = Autonomous24x7Config(
        output_dir=str(tmp_path / "out_hc"),
        local_repos=[str(health_crypto_repo)],
        fast_race_mode=False,
        adaptive_project_flags=True,
        enable_phi_scan=True,
    )
    prof_hc = plan_adaptive_project_flags(str(health_crypto_repo), config=cfg_hc, memory_tier="standard")
    assert "healthcare_phi_pii" in prof_hc["detected_archetypes"]
    assert "crypto_tls_pqc_blockchain" in prof_hc["detected_archetypes"]
    assert prof_hc["unified_scan_kwargs"]["enable_phi_scan"] is True
    assert prof_hc["unified_scan_kwargs"]["enable_pqc_cbom"] is True

    cfg_hc_nophi = Autonomous24x7Config(
        output_dir=str(tmp_path / "out_hc_nophi"),
        local_repos=[str(health_crypto_repo)],
        fast_race_mode=False,
        adaptive_project_flags=True,
        enable_phi_scan=False,
    )
    assert plan_adaptive_project_flags(str(health_crypto_repo), config=cfg_hc_nophi)["unified_scan_kwargs"]["enable_phi_scan"] is False

    # AI/MCP/Skill repo activates arxiv_detect + last30days_skills; constrained RAM keeps use_fusion=False
    cfg_ai = Autonomous24x7Config(
        output_dir=str(tmp_path / "out_ai"),
        local_repos=[str(ai_repo)],
        fast_race_mode=False,
        adaptive_project_flags=True,
    )
    prof_ai = plan_adaptive_project_flags(str(ai_repo), config=cfg_ai, memory_tier="constrained")
    assert "ai_llm_mcp_agent" in prof_ai["detected_archetypes"]
    assert prof_ai["unified_scan_kwargs"]["enable_arxiv_detect"] is True
    assert prof_ai["unified_scan_kwargs"]["enable_last30days_skills"] is True
    assert prof_ai["unified_scan_kwargs"]["use_fusion"] is False

    # 3. Verify CLI `--all --autohunt --ensemble --dry-run --json` routes to autonomous_24x7_hunter (NOT dropped!)
    captured_out: List[str] = []
    monkeypatch.setattr("builtins.print", lambda *a, **kw: captured_out.append(" ".join(str(x) for x in a)))
    main_swarm(
        [
            "--all",
            "--autohunt",
            "--ensemble",
            "--repo",
            str(web_repo),
            "--hackerone-program",
            "chia_network",
            "--output-dir",
            str(tmp_path / "cli_all_auto"),
            "--dry-run",
            "--json",
        ]
    )
    dry_doc = json.loads("\n".join(captured_out))
    assert dry_doc["mode"] == "autonomous_24x7_hunter"
    assert dry_doc["fast_race_mode"] is False
    assert dry_doc["adaptive_project_flags"] is True
    assert "web_proxy_app" in dry_doc["adaptive_project_profiles"]
    assert dry_doc["adaptive_project_profiles"]["web_proxy_app"]["unified_scan_kwargs"]["enable_ensemble"] is True

    # 4. Verify MCP `run_autonomous_24x7_cycle(enable_all_ensemble=True)` parity
    with TerminatorMCPServer(db_path=str(tmp_path / "mcp_adapt.db")) as srv:
        mcp_res = srv._execute_tool(
            "run_autonomous_24x7_cycle",
            {
                "folder": str(web_repo),
                "programs": ["chia_network"],
                "fallback_programs": ["ibm"],
                "enable_all_ensemble": True,
                "adaptive_project_flags": True,
                "output_dir": str(tmp_path / "mcp_adapt_out"),
                "dry_run": True,
            },
        )
    assert mcp_res["mode"] == "autonomous_24x7_hunter"
    assert mcp_res["fast_race_mode"] is False
    assert mcp_res["adaptive_project_flags"] is True
    assert mcp_res["fallback_programs"] == ["ibm"]
    assert "web_proxy_app" in mcp_res["adaptive_project_profiles"]

    # 5. Verify opt-in `--adaptive-all-ensemble` IDE task builder preserves default 6 and adds 7th when opted in
    tasks_adaptive = build_ide_tasks(
        python_exe="python.exe",
        program="chia_network",
        fallback_programs="ibm",
        auto_clone_targets=True,
        adaptive_all_ensemble=True,
        targets_dir=str(tmp_path / "targets"),
        output_dir=str(tmp_path / "ide_adapt_out"),
    )
    assert len(tasks_adaptive) == 7
    t7 = tasks_adaptive[-1]
    assert "--all" in t7["args"]
    assert "--autohunt" in t7["args"]
    assert "--ensemble" in t7["args"]
    assert "--never-stop" in t7["args"]
    assert "--adaptive-flags" in t7["args"]
    assert "--auto-submit-clean" in t7["args"]
    assert "--pre-authorized-submit" in t7["args"]
    assert "--violation-cooldown" in t7["args"]


def test_hackerone_project_metadata_and_roe_dynamic_flag_selection(tmp_path: Path) -> None:
    """
    Verifies dynamic flag planning directly from HackerOne project metadata (handle,
    structured scopes, asset types, and RoE policy rules) even before/without local
    repo hints, plus full zero-shortcut depth=100 on capable hosts and Safe Harbor
    RoE live-probing suppression when automated scanning is prohibited.
    """
    from engine.autonomous_24x7_hunter import plan_adaptive_project_flags

    # 1. HackerOne Web/API project with live URL scope & RoE rate-limit/attribution
    cfg_live = Autonomous24x7Config(
        output_dir=str(tmp_path / "out_h1_web"),
        fast_race_mode=False,
        authorized=True,
        researcher_username="femi_sec",
        adaptive_project_flags=True,
    )
    prof_web_h1 = plan_adaptive_project_flags(
        None,
        config=cfg_live,
        memory_tier="standard",
        program_handle="acme_web_gateway",
        program_meta={
            "handle": "acme_web_gateway",
            "name": "Acme Cloud API Gateway",
            "policy_text": (
                "Automated scanners are allowed up to 5 requests per second. "
                "Please include header X-HackerOne: <username> on all traffic."
            ),
            "structured_scopes": [
                {
                    "asset_type": "URL",
                    "asset_identifier": "https://api.acme-example.test/v2",
                    "eligible_for_submission": True,
                }
            ],
        },
    )
    assert prof_web_h1["hackerone_program"] == "acme_web_gateway"
    assert "web_http_server_or_proxy" in prof_web_h1["hackerone_signals"]
    assert prof_web_h1["effective_proxy_target"] == "auto"
    assert prof_web_h1["adaptive_proxy_armed"] is True
    assert "--proxy auto" in prof_web_h1["selected_cli_flags"]
    assert "--embedded-proxy" in prof_web_h1["selected_cli_flags"]
    assert "--artex-multiturn" in prof_web_h1["selected_cli_flags"]
    assert "--h2-desync" in prof_web_h1["selected_cli_flags"]
    assert "--max-rps 5" in prof_web_h1["selected_cli_flags"]
    assert "--roe-headers" in prof_web_h1["selected_cli_flags"]
    ukw = prof_web_h1["unified_scan_kwargs"]
    assert ukw["depth"] == 100
    assert ukw["artex_rounds"] == 2
    assert ukw["artex_multiturn"] is True
    assert ukw["embedded_proxy"] is True
    assert ukw["enable_verification_inversion"] is True
    assert ukw["max_rps"] == 5.0
    assert any("femi_sec" in h for h in ukw["custom_headers"])
    for core_eng in ("mantis", "aiscan", "artex_dual_graph", "raptor", "verification_inversion", "formal_papers_lean4"):
        assert core_eng in prof_web_h1["engines_planned"]

    # 2. RoE explicitly prohibiting automated live scanning -> disables live proxy/H2, keeps full local engines
    prof_roe_block = plan_adaptive_project_flags(
        None,
        config=cfg_live,
        memory_tier="high_memory",
        program_handle="strict_bank",
        program_meta={
            "handle": "strict_bank",
            "policy_text": "Automated vulnerability scanning is strictly prohibited against all production domains.",
            "structured_scopes": [
                {"asset_type": "URL", "asset_identifier": "https://strict.example.test", "eligible_for_submission": True}
            ],
        },
    )
    assert prof_roe_block["roe_live_scanning_prohibited"] is True
    assert prof_roe_block["effective_proxy_target"] is None
    assert "--local-only-roe" in prof_roe_block["selected_cli_flags"]
    assert prof_roe_block["unified_scan_kwargs"]["enable_h2_desync"] is False
    assert prof_roe_block["unified_scan_kwargs"]["artex_live"] is False
    assert "mantis" in prof_roe_block["engines_planned"]
    assert "aiscan" in prof_roe_block["engines_planned"]

    # 3. Domain-specific HackerOne programs dynamically pick domain flags (Crypto/Blockchain, AI/LLM, Mobile, HIPAA)
    prof_chia = plan_adaptive_project_flags(None, config=cfg_live, memory_tier="standard", program_handle="chia_network")
    assert "crypto_tls_pqc_blockchain" in prof_chia["hackerone_signals"]
    assert prof_chia["unified_scan_kwargs"]["enable_pqc_cbom"] is True
    assert "--pqc-cbom" in prof_chia["selected_cli_flags"]

    prof_ibm = plan_adaptive_project_flags(None, config=cfg_live, memory_tier="constrained", program_handle="ibm")
    assert "ai_llm_mcp_agent" in prof_ibm["hackerone_signals"]
    assert prof_ibm["unified_scan_kwargs"]["enable_arxiv_detect"] is True
    assert prof_ibm["unified_scan_kwargs"]["enable_last30days_skills"] is True
    assert prof_ibm["unified_scan_kwargs"]["depth"] == 30
    assert prof_ibm["unified_scan_kwargs"]["use_fusion"] is False

    prof_mobile = plan_adaptive_project_flags(
        None,
        config=cfg_live,
        memory_tier="standard",
        program_handle="acme_mobile",
        program_meta={
            "handle": "acme_mobile",
            "structured_scopes": [
                {"asset_type": "GOOGLE_PLAY_APP_ID", "asset_identifier": "com.acme.wallet", "eligible_for_submission": True}
            ],
        },
    )
    assert "android_mobile" in prof_mobile["hackerone_signals"]
    assert prof_mobile["unified_scan_kwargs"]["enable_droid_llm_hunter"] is True
    assert "--droid-llm-hunter" in prof_mobile["selected_cli_flags"]

    prof_hipaa = plan_adaptive_project_flags(
        None,
        config=cfg_live,
        memory_tier="standard",
        program_handle="acme_hipaa_ehr",
    )
    assert "healthcare_phi_pii" in prof_hipaa["hackerone_signals"]
    assert prof_hipaa["unified_scan_kwargs"]["enable_phi_scan"] is True
    assert "--phi" in prof_hipaa["selected_cli_flags"]


def test_never_stop_mode_sleeps_and_continues_until_explicit_stop(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Verifies `--never-stop` / `never_stop=True` NEVER exits prematurely on empty targets,
    temporarily blocked programs, or transient errors — sleeping cleanly with live logs
    until `hunter.stop()` is explicitly called, and verifies CLI + MCP parity.
    """
    empty_targets = tmp_path / "empty_targets"
    empty_targets.mkdir()

    progress_lines: List[str] = []
    cycles_seen = {"count": 0}
    hunter_ref: Dict[str, Any] = {}

    def _rl_sync_and_stop_after_3(**_kw: Any) -> Dict[str, Any]:
        cycles_seen["count"] += 1
        if cycles_seen["count"] >= 3 and "hunter" in hunter_ref:
            hunter_ref["hunter"].stop()
        return {"status": "ok", "outcomes": [], "priors": {}}

    cfg = Autonomous24x7Config(
        output_dir=str(tmp_path / "auto_nonstop"),
        hackerone_output_dir=str(tmp_path / "h1_nonstop"),
        programs=["chia_network"],
        targets_dir=str(empty_targets),
        never_stop=True,
        max_cycles=0,
        cycle_interval_sec=0.0,
        heartbeat_interval_sec=0.0,
        verbose_progress=True,
    )
    hunter = Autonomous24x7Hunter(
        cfg,
        memory_reclaimer=MemoryReclaimer(
            memory_probe_fn=lambda: (16.0, 10.0, 0.0),
            rss_probe_fn=lambda: 120.0,
            os_trim_fn=lambda: (True, "mock"),
        ),
        rl_sync_fn=_rl_sync_and_stop_after_3,
        sleep_fn=lambda _s: None,
        progress_fn=progress_lines.append,
    )
    hunter_ref["hunter"] = hunter

    loop_res = hunter.run_forever()
    # Would have exited after cycle 1 with `no_eligible_targets` if never_stop=False!
    assert loop_res["cycles_executed"] == 3
    assert loop_res["status"] == "stopped"
    assert any("Never-stop mode: no eligible target repos/surfaces" in ln for ln in progress_lines)

    # CLI `--all --autohunt --ensemble --never-stop` and MCP `start_autohunt_daemon` parity
    out_buf: List[str] = []
    monkeypatch.setattr("builtins.print", lambda *a, **kw: out_buf.append(" ".join(str(x) for x in a)))
    main_swarm(
        [
            "--all",
            "--autohunt",
            "--ensemble",
            "--never-stop",
            "--hackerone-program",
            "chia_network",
            "--targets-dir",
            str(empty_targets),
            "--output-dir",
            str(tmp_path / "cli_nonstop"),
            "--dry-run",
            "--json",
        ]
    )
    cli_doc = json.loads("\n".join(out_buf))
    assert cli_doc["never_stop"] is True
    assert "chia_network" in cli_doc["adaptive_project_profiles"]
    assert "crypto_tls_pqc_blockchain" in cli_doc["adaptive_project_profiles"]["chia_network"]["hackerone_signals"]

    with TerminatorMCPServer(db_path=str(tmp_path / "mcp_nonstop.db")) as srv:
        mcp_doc = srv._execute_tool(
            "start_autohunt_daemon",
            {
                "programs": ["chia_network"],
                "targets_dir": str(empty_targets),
                "enable_all_ensemble": True,
                "max_cycles": 0,
                "output_dir": str(tmp_path / "mcp_nonstop_out"),
                "dry_run": True,
            },
        )
    assert mcp_doc["never_stop"] is True


def test_epistemic_monotonic_refuted_and_poc_verified_runtime_preserved_through_accuracy_gate() -> None:
    """
    Regression guard: ScanAccuracyGate must preserve monotonic REFUTED (never promote
    REFUTED -> UNRESOLVED), preserve PROVEN_RUNTIME for `poc_verified_runtime=True` +
    `poe_level>=3` with independent oracle, and still hard-cap LLM-only findings to UNRESOLVED.
    """
    from engine.scan_accuracy_gate import ScanAccuracyGate

    findings = [
        {
            "rule_id": "REF-1",
            "title": "Already Refuted Candidate",
            "severity": "CRITICAL",
            "cwe": "CWE-89",
            "file_path": "src/app.py",
            "line_number": 10,
            "scanner": "SemgrepOSS",
            "epistemic_status": EpistemicStatus.REFUTED.value,
            "independent_oracles": ["semgrep_native"],
        },
        _make_clean_runtime_finding("RT-1", "src/app.py", 22, "Verified Runtime SQLi"),
        {
            "rule_id": "LLM-ONLY-1",
            "title": "LLM Claimed Runtime Without Independent Oracle",
            "severity": "CRITICAL",
            "cwe": "CWE-89",
            "file_path": "src/app.py",
            "line_number": 30,
            "scanner": "ModelFusion",
            "evidence_lane": "LLM_HEURISTIC",
            "llm_only": True,
            "poe_level": 3,
            "poc_verified_runtime": True,
            "correlated_oracles": ["llm_qwen2.5", "llm_deepseek"],
        },
    ]
    gated = ScanAccuracyGate.apply_to_findings(findings, scan_profile="hackerone")["findings"]
    by_id = {f["rule_id"]: f for f in gated}
    assert by_id["REF-1"]["epistemic_status"] == EpistemicStatus.REFUTED.value
    assert by_id["RT-1"]["epistemic_status"] == EpistemicStatus.PROVEN_RUNTIME.value
    assert by_id["LLM-ONLY-1"]["epistemic_status"] == EpistemicStatus.UNRESOLVED.value



