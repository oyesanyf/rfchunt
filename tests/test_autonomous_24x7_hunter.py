"""
Comprehensive Tests for 24/7 Autonomous Hunt -> Violation Check -> Submit -> Cooldown ->
Auto-Free-Memory Engine (`engine/autonomous_24x7_hunter.py`), Mission Control Daemon APIs,
CLI `hunt-24x7` / `reclaim-memory`, and MCP Tools.
"""

from __future__ import annotations

import json
from pathlib import Path
import time
import urllib.error
import urllib.request
from typing import Any, Dict, List

import pytest

from engine.autonomous_24x7_hunter import (
    Autonomous24x7Config,
    Autonomous24x7Hunter,
    inspect_rl_sync_for_violations,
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
    repo_dir.mkdir()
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
    repo_dir.mkdir()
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
    srv = MissionControlServer(host="127.0.0.1", port=0, orchestrator=orch)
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

        # 5. Dry-run start returns 202 plan without launching background thread
        st_start, start_body = _http_json(
            f"{base}/api/daemon/start",
            method="POST",
            headers=tok_hdr,
            payload={"programs": ["acme"], "dry_run": True},
        )
        assert st_start == 202
        assert start_body["status"] == "dry_run_24x7_plan_ready"

        # 6. Stop endpoint succeeds cleanly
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
    repo_dir.mkdir()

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
