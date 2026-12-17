"""
Unit Tests for Automatic HackerOne Signal-Rebuild Mode, Live Signal Modal Detection,
TTL & Gmail RL Triage Auto-Reprobing, Continuous Local Draft Creation, CLI & MCP Parity
(`engine/autonomous_24x7_hunter.py`, `engine/hackerone_porter.py`, `engine/program_eligibility_db.py`).
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

import pytest

from engine.autonomous_24x7_hunter import (
    Autonomous24x7Config,
    Autonomous24x7Hunter,
    detect_signal_or_paused_program,
    extract_signal_threshold,
    inspect_rl_sync_for_signal_recovery,
)
from engine.cli_cmd_ops import cmd_hunt_24x7
from engine.cli_parser import parse_swarm_arguments
from engine.epistemic_state import EpistemicStatus
from engine.hackerone_porter import (
    HackerOneCampaign,
    HackerOneComputerUsePorter,
    HackerOnePorter,
    HackerOneReportDraft,
    detect_signal_requirement_modal,
    extract_unlocked_programs_and_repos_from_page_data,
)
from engine.program_eligibility_db import ProgramEligibilityDB
from mcp_server import TerminatorMCPServer


def _make_clean_runtime_finding(
    rule_id: str,
    file_path: str,
    line_number: int,
    title: str,
) -> Dict[str, Any]:
    return {
        "rule_id": rule_id,
        "title": title,
        "severity": "CRITICAL",
        "cwe": "CWE-89",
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
        "taint_path": f"req.query['input'] -> handler(user_input) -> {file_path}:{line_number}",
        "attacker_entry_point": "HTTP query req.query['input']",
        "trust_boundary": "untrusted HTTP input -> authz/query sink",
        "sink_expression": f"handler(user_input) @ {file_path}:{line_number}",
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


def _create_minimal_repo(repo_dir: Path, filename: str = "app.py") -> Path:
    repo_dir.mkdir(parents=True, exist_ok=True)
    (repo_dir / ".git").mkdir(exist_ok=True)
    (repo_dir / filename).write_text(
        "def handler(user_input: str) -> str:\n    return user_input\n",
        encoding="utf-8",
    )
    return repo_dir


def test_detect_signal_requirement_modal_and_threshold_extraction(tmp_path: Path) -> None:
    vercel_modal = (
        "Vercel has a Signal Requirement that you currently do not meet.\n"
        "Signal Required: 1.0\n"
        "Your past-year Signal: -3.00\n"
        "No trial reports left."
    )
    arc_modal = (
        "Arc has a Signal Requirement that you currently do not meet.\n"
        "Signal Required: 3.0\n"
        "Your past-year Signal: -3.00\n"
        "You have 0 trial reports left."
    )

    m_vercel = detect_signal_requirement_modal(vercel_modal)
    assert m_vercel is not None
    assert m_vercel["blocked"] is True
    assert m_vercel["reason"] == "signal_requirement_not_met"
    assert m_vercel["signal_required"] == pytest.approx(1.0)
    assert m_vercel["researcher_signal"] == pytest.approx(-3.0)
    assert m_vercel["no_trial_reports_left"] is True

    sig_req, res_sig = extract_signal_threshold(arc_modal)
    assert sig_req == pytest.approx(3.0)
    assert res_sig == pytest.approx(-3.0)
    assert detect_signal_or_paused_program(vercel_modal) == "signal_requirement_not_met"

    # Numeric minimum_signal comparison on HackerOneCampaign dataclass
    camp_blocked = HackerOneCampaign(
        handle="vercel",
        name="Vercel",
        url="https://hackerone.com/vercel",
        submit_url="https://hackerone.com/vercel/reports/new",
        submission_state="open",
        minimum_signal=1.0,
    )
    assert detect_signal_or_paused_program(camp_blocked, researcher_signal=-3.0) == "signal_requirement_not_met"
    assert detect_signal_or_paused_program(camp_blocked, researcher_signal=2.0) is None

    # extract_unlocked_programs_and_repos_from_page_data persists BLOCKED_SIGNAL & account state
    elig_path = tmp_path / "elig.sqlite3"
    page_res = extract_unlocked_programs_and_repos_from_page_data(
        hunt_url="https://hackerone.com/opportunities/all",
        program_cards=[
            {"handle": "vercel", "policy_text": vercel_modal},
            {
                "handle": "aws_vdp",
                "policy_text": "AWS Vulnerability Disclosure Program open source repositories.",
                "in_scope_repos": ["aws/s2n-tls"],
            },
        ],
        eligibility_db_path=elig_path,
    )
    assert page_res["signal_score"] == pytest.approx(-3.0)
    assert [p["handle"] for p in page_res["blocked_programs"]] == ["vercel"]
    assert [p["handle"] for p in page_res["unlocked_programs"]] == ["aws_vdp"]
    assert any(r["repo"] == "aws/s2n-tls" for r in page_res["discovered_repos"])

    db = ProgramEligibilityDB(elig_path)
    rec = db.get("vercel")
    assert rec is not None
    assert rec.status == "BLOCKED_SIGNAL"
    assert rec.signal_required == pytest.approx(1.0)
    acc = db.get_account_state()
    assert acc.signal_score == pytest.approx(-3.0)
    assert acc.trial_reports_remaining == 0

    # stage_draft_ready_to_submit dry_run plan preserves fail-closed HITL invariants
    cu_porter = HackerOneComputerUsePorter()
    draft = HackerOneReportDraft(
        draft_id="H1-VERCEL-SIG-1",
        fingerprint="fp-vercel-sig-1",
        program_handle="vercel",
        submit_url="https://hackerone.com/vercel/reports/new",
        title="SQL injection via req.query['id'] in workflow API",
        weakness_cwe="CWE-89",
        severity_rating="high",
        asset_identifier="workflow",
        evidence_lane="VERIFIED_EXPLOIT",
        poe_level=3,
        epistemic_status="PROVEN_RUNTIME",
        poc_verified_runtime=True,
        verification_backend="linux_poc_runner",
        poc_transcript="exit_code=0 stdout='RFCHUNT_SQLI_VERIFIED'",
        taint_path="req.query['id'] -> workflow_query(id) -> db.execute(sql)",
        attacker_entry_point="HTTP query req.query['id']",
        trust_boundary="untrusted HTTP query -> raw SQL execution",
        sink_expression="db.execute(f'SELECT * FROM workflows WHERE id={req.query[\"id\"]}')",
        vulnerability_information="## Summary\nUntrusted `req.query['id']` reaches `db.execute` without parameterization.\n\n## Runtime PoC\n`exit_code=0 stdout='RFCHUNT_SQLI_VERIFIED'`",
        impact="High impact",
        source_rule_id="TEST-1",
        source_scanner="RFCHunt",
    )
    stage_res = cu_porter.stage_draft_ready_to_submit(
        camp_blocked,
        draft,
        dry_run=True,
    )
    assert stage_res["status"] == "dry_run_draft_stage_planned"
    assert stage_res["auto_submit_forbidden"] is True
    assert stage_res["captcha_bypass_forbidden"] is True
    assert stage_res["auto_submitted"] is False


def test_program_eligibility_db_includes_aws_vdp_unlocked_and_ibb_paused(tmp_path: Path) -> None:
    db = ProgramEligibilityDB(tmp_path / "eligibility_v2.sqlite3")
    counts = db.seed_observed_hackerone_baseline(now=datetime(2026, 12, 8, 12, 0, 0, tzinfo=timezone.utc))

    assert counts["UNLOCKED"] >= 13
    assert counts["BLOCKED_SIGNAL"] >= 165
    assert counts["PAUSED"] >= 13

    assert db.is_eligible("aws_vdp") is True
    aws_rec = db.get("aws_vdp")
    assert aws_rec is not None
    assert "https://github.com/aws/s2n-tls" in aws_rec.in_scope_repos
    assert "https://github.com/aws/aws-sdk" in aws_rec.in_scope_repos

    assert db.is_eligible("rails") is True
    assert db.is_eligible("ruby") is True
    assert db.is_eligible("ibm") is True
    assert db.is_eligible("ibb") is False
    ibb_rec = db.get("ibb")
    assert ibb_rec is not None
    assert ibb_rec.status == "PAUSED"


def test_signal_rebuild_auto_discovers_unblocked_oss_programs_and_creates_local_drafts(tmp_path: Path) -> None:
    elig_path = tmp_path / "elig.sqlite3"
    db = ProgramEligibilityDB(elig_path)
    db.seed_observed_hackerone_baseline(now=datetime(2026, 12, 8, 12, 0, 0, tzinfo=timezone.utc))
    db.update_account_state(signal_score=-3.0, trial_reports_remaining=0)

    targets_root = tmp_path / "targets"
    aws_repo = _create_minimal_repo(targets_root / "aws_vdp" / "s2n-tls", "tls_handshake.py")
    _create_minimal_repo(targets_root / "rails" / "rails", "action_controller.py")

    scanned_programs: List[str] = []

    def fake_repo_scan(*, repo: str, program_handle: str, **kwargs: Any) -> Dict[str, Any]:
        scanned_programs.append(program_handle)
        return {
            "verified_exploits": [
                _make_clean_runtime_finding(
                    rule_id="RFCHUNT-SIG-REBUILD-001",
                    file_path=str(Path(repo) / "tls_handshake.py") if Path(repo) == aws_repo else str(Path(repo) / "action_controller.py"),
                    line_number=1,
                    title=f"Verified remote auth bypass in {program_handle}",
                )
            ],
            "deterministic_static_findings": [],
        }

    cfg = Autonomous24x7Config(
        output_dir=str(tmp_path / "autohunt_out"),
        hackerone_output_dir=str(tmp_path / "h1_out"),
        programs=["vercel", "arc-bbp"],
        targets_dir=str(targets_root),
        signal_rebuild_mode=True,
        auto_discover_unblocked_programs=True,
        eligibility_db_path=str(elig_path),
        researcher_signal=-3.0,
        submission_mode="draft_only",
        eager_drafts=True,
        enable_auto_triage=False,
        enable_rea=False,
        enable_har_llm=False,
        enable_deep_audit=False,
        enable_poe_local_fallback=False,
        max_cycles=1,
        cycle_interval_sec=0.0,
        heartbeat_interval_sec=0.0,
        dry_run=False,
    )
    hunter = Autonomous24x7Hunter(
        cfg,
        rl_sync_fn=lambda **kw: {"status": "clean", "outcomes": [], "priors": {}},
        repo_scan_fn=fake_repo_scan,
        clock_fn=lambda: 1_796_730_000.0,
    )

    res = hunter.run_once()
    assert res["status"] == "completed"
    assert res["signal_rebuild_mode"] is True
    assert "vercel" in res["signal_blocked_programs"]
    assert "arc-bbp" in res["signal_blocked_programs"]
    assert res["program_handle"] in ("aws_vdp", "rails")
    assert scanned_programs == [res["program_handle"]]
    assert res["auto_discovered_programs"]
    assert res["submitted_count"] == 0
    assert res["zero_violation_drafts_count"] >= 1
    assert res["draft_files_created"]
    assert all(Path(p).is_file() for p in res["draft_files_created"])

    st = hunter.get_status()
    assert st["signal_rebuild_mode"] is True
    assert st["signal_rebuild"]["effective_researcher_signal"] == pytest.approx(-3.0)
    assert res["program_handle"] in st["auto_discovered_programs"]


def test_signal_block_ttl_auto_reprobe_and_recovery_to_primary(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("RFCHUNT_OFFLINE", raising=False)
    now_box = [1_796_700_000.0]

    targets_root = tmp_path / "targets"
    _create_minimal_repo(targets_root / "vercel" / "workflow", "router.py")
    _create_minimal_repo(targets_root / "aws_vdp" / "s2n-tls", "tls.py")

    porter = HackerOnePorter(output_dir=str(tmp_path / "h1_out"))
    porter.api_client.username = "test_user"
    porter.api_client.api_token = "test_token"

    probe_calls: List[str] = []

    def fake_fetch_scope(handle: str, **kwargs: Any) -> HackerOneCampaign:
        probe_calls.append(handle)
        return HackerOneCampaign(
            handle=handle,
            name=handle,
            url=f"https://hackerone.com/{handle}",
            submit_url=f"https://hackerone.com/{handle}/reports/new",
            submission_state="open",
            offers_bounties=(handle == "vercel"),
            minimum_signal=-5.0 if handle == "vercel" else None,
        )

    monkeypatch.setattr(porter.api_client, "fetch_campaign_scope", fake_fetch_scope)

    cfg = Autonomous24x7Config(
        output_dir=str(tmp_path / "autohunt_out"),
        hackerone_output_dir=str(tmp_path / "h1_out"),
        programs=["vercel"],
        fallback_programs=["aws_vdp"],
        targets_dir=str(targets_root),
        use_api=True,
        researcher_signal=-3.0,
        signal_block_reprobe_sec=1800.0,
        submission_mode="draft_only",
        enable_auto_triage=False,
        enable_rea=False,
        enable_har_llm=False,
        enable_deep_audit=False,
        enable_poe_local_fallback=False,
        cycle_interval_sec=0.0,
        heartbeat_interval_sec=0.0,
        dry_run=False,
    )
    hunter = Autonomous24x7Hunter(
        cfg,
        porter=porter,
        rl_sync_fn=lambda **kw: {"status": "clean", "outcomes": [], "priors": {}},
        repo_scan_fn=lambda **kw: {"verified_exploits": [], "deterministic_static_findings": []},
        clock_fn=lambda: now_box[0],
    )
    hunter._record_signal_blocked_program(
        "vercel",
        reason="signal_requirement_not_met",
        source="live_modal",
        signal_required=1.0,
        researcher_signal=-3.0,
    )

    # Cycle 1: vercel blocked -> runs on fallback aws_vdp
    r1 = hunter.run_once()
    assert r1["program_handle"] == "aws_vdp"
    assert r1["signal_ttl_expired_programs"] == []

    # Cycle 2 (+600s < 1800s): still blocked -> remains on aws_vdp
    now_box[0] += 600.0
    r2 = hunter.run_once()
    assert r2["program_handle"] == "aws_vdp"
    assert r2["signal_ttl_expired_programs"] == []
    assert "vercel" not in probe_calls

    # Cycle 3 (+1300s -> total +1900s >= 1800s): TTL expires -> re-probes vercel and recovers primary!
    now_box[0] += 1300.0
    r3 = hunter.run_once()
    assert "vercel" in r3["signal_ttl_expired_programs"]
    assert "vercel" in probe_calls
    assert r3["program_handle"] == "vercel"
    assert "vercel" not in hunter.signal_blocked_programs


def test_rl_sync_positive_triage_unblocks_signal_programs_with_dedup_and_keeps_paused(tmp_path: Path) -> None:
    has_pos, info = inspect_rl_sync_for_signal_recovery(
        {"outcomes": [{"report_id": "4243918", "outcome": "triaged", "program": "ibm"}]}
    )
    assert has_pos is True
    assert info["positive_count"] == 1
    assert info["new_event_keys"] == ["4243918:triaged"]

    # Already acknowledged event is deduplicated
    has_pos_again, info_again = inspect_rl_sync_for_signal_recovery(
        {"outcomes": [{"report_id": "4243918", "outcome": "triaged", "program": "ibm"}]},
        already_acknowledged_events=set(info["new_event_keys"]),
    )
    assert has_pos_again is False
    assert info_again["positive_count"] == 0

    targets_root = tmp_path / "targets"
    _create_minimal_repo(targets_root / "vercel" / "workflow", "index.py")

    rl_calls = 0

    def fake_rl_sync(**kwargs: Any) -> Dict[str, Any]:
        nonlocal rl_calls
        rl_calls += 1
        return {
            "status": "synced",
            "outcomes": [{"report_id": "4243918", "outcome": "triaged", "program": "ibm"}],
            "priors": {},
        }

    cfg = Autonomous24x7Config(
        output_dir=str(tmp_path / "autohunt_out"),
        hackerone_output_dir=str(tmp_path / "h1_out"),
        programs=["vercel", "ibb"],
        targets_dir=str(targets_root),
        signal_block_reprobe_sec=0.0,
        auto_unblock_on_rl_triage=True,
        submission_mode="draft_only",
        enable_auto_triage=False,
        enable_rea=False,
        enable_har_llm=False,
        enable_deep_audit=False,
        enable_poe_local_fallback=False,
        cycle_interval_sec=0.0,
        heartbeat_interval_sec=0.0,
        dry_run=False,
    )
    hunter = Autonomous24x7Hunter(
        cfg,
        rl_sync_fn=fake_rl_sync,
        repo_scan_fn=lambda **kw: {"verified_exploits": [], "deterministic_static_findings": []},
        clock_fn=lambda: 1_796_700_000.0,
    )
    hunter._record_signal_blocked_program("vercel", reason="signal_requirement_not_met", source="test")
    hunter._record_signal_blocked_program("ibb", reason="program_paused_or_closed", source="test")

    # Cycle 1: new triaged report unblocks vercel, keeps ibb paused, calls rl_sync_fn ONLY ONCE
    r1 = hunter.run_once()
    assert rl_calls == 1
    assert r1["signal_recovery_reprobed_programs"] == ["vercel"]
    assert r1["program_handle"] == "vercel"
    assert "ibb" in hunter.signal_blocked_programs

    # Re-block vercel; Cycle 2 sees SAME historical triage event -> deduplicated, no infinite churn!
    hunter._record_signal_blocked_program("vercel", reason="signal_requirement_not_met", source="test")
    r2 = hunter.run_once()
    assert rl_calls == 2
    assert r2["signal_recovery_reprobed_programs"] == []
    assert r2["status"] == "no_eligible_programs"


def test_signal_rebuild_run_forever_never_exits_and_caps_sleep_to_reprobe_ttl(tmp_path: Path) -> None:
    # 1. Backward compatibility: default config (signal_rebuild_mode=False, never_stop=False) still exits cleanly
    sleeps_default: List[float] = []
    cfg_default = Autonomous24x7Config(
        output_dir=str(tmp_path / "def_out"),
        hackerone_output_dir=str(tmp_path / "def_h1"),
        programs=["vercel"],
        fallback_programs=["arc-bbp"],
        max_cycles=0,
        cycle_interval_sec=60.0,
        heartbeat_interval_sec=0.0,
        dry_run=False,
    )
    h_def = Autonomous24x7Hunter(
        cfg_default,
        rl_sync_fn=lambda **kw: {"status": "clean", "outcomes": [], "priors": {}},
        sleep_fn=lambda s: sleeps_default.append(s),
        clock_fn=lambda: 1_796_700_000.0,
    )
    h_def._record_signal_blocked_program("vercel", reason="signal_requirement_not_met", source="test")
    h_def._record_signal_blocked_program("arc-bbp", reason="signal_requirement_not_met", source="test")
    res_def = h_def.run_forever()
    assert res_def["status"] == "no_eligible_open_programs"
    assert sleeps_default == []

    # 2. Signal-rebuild mode with an empty EligibilityDB (pre-populated with only blocked entries)
    #    keeps running instead of exiting early and caps sleep to signal_block_reprobe_sec!
    empty_elig = tmp_path / "only_blocked.sqlite3"
    db = ProgramEligibilityDB(empty_elig)
    db.upsert("vercel", "BLOCKED_SIGNAL", signal_required=1.0)

    now_box = [1_796_700_000.0]
    sleeps_sr: List[float] = []

    def fake_sleep(sec: float) -> None:
        sleeps_sr.append(sec)
        now_box[0] += sec

    cfg_sr = Autonomous24x7Config(
        output_dir=str(tmp_path / "sr_out"),
        hackerone_output_dir=str(tmp_path / "sr_h1"),
        programs=["vercel"],
        signal_rebuild_mode=True,
        eligibility_db_path=str(empty_elig),
        signal_block_reprobe_sec=12.0,
        max_cycles=2,
        cycle_interval_sec=120.0,
        max_idle_interval_sec=600.0,
        heartbeat_interval_sec=0.0,
        enable_rea=False,
        enable_har_llm=False,
        enable_deep_audit=False,
        enable_poe_local_fallback=False,
        dry_run=False,
    )
    h_sr = Autonomous24x7Hunter(
        cfg_sr,
        rl_sync_fn=lambda **kw: {"status": "clean", "outcomes": [], "priors": {}},
        repo_scan_fn=lambda **kw: {"verified_exploits": [], "deterministic_static_findings": []},
        sleep_fn=fake_sleep,
        clock_fn=lambda: now_box[0],
    )
    h_sr._record_signal_blocked_program("vercel", reason="signal_requirement_not_met", source="test")
    res_sr = h_sr.run_forever()
    assert res_sr["status"] == "completed_max_cycles"
    assert res_sr["cycles_executed"] == 2
    assert len(sleeps_sr) == 1
    assert sleeps_sr[0] == pytest.approx(12.0)
    assert "vercel" in res_sr["recent_cycles"][-1]["signal_ttl_expired_programs"]


def test_cli_and_mcp_signal_rebuild_flags_and_dry_run_zero_side_effects(tmp_path: Path) -> None:
    out_dir = tmp_path / "cli_dry_out"
    elig_path = tmp_path / "nonexistent_elig.sqlite3"
    parsed = parse_swarm_arguments(
        [
            "--autohunt",
            "--signal-rebuild",
            "--auto-discover-unblocked",
            "--researcher-signal",
            "-3.0",
            "--signal-block-reprobe-sec",
            "900",
            "--no-auto-unblock-rl-triage",
            "--eligibility-db",
            str(elig_path),
            "--hackerone-program",
            "vercel",
            "--output-dir",
            str(out_dir),
            "--dry-run",
            "--json",
        ]
    )
    assert parsed.signal_rebuild_mode is True
    assert parsed.auto_discover_unblocked_programs is True
    assert parsed.researcher_signal == pytest.approx(-3.0)
    assert parsed.signal_block_reprobe_sec == pytest.approx(900.0)
    assert parsed.auto_unblock_on_rl_triage is False

    plan = cmd_hunt_24x7(parsed, return_dict_only=True)
    assert plan["status"] == "dry_run_24x7_plan_ready"
    assert plan["signal_rebuild_mode"] is True
    assert plan["signal_rebuild"]["effective_researcher_signal"] == pytest.approx(-3.0)
    assert plan["signal_rebuild"]["signal_block_reprobe_sec"] == pytest.approx(900.0)
    assert plan["signal_rebuild"]["auto_unblock_on_rl_triage"] is False
    # Zero disk mutations during dry_run=True
    assert not out_dir.exists()
    assert not elig_path.exists()

    # MCP tool parity check (dry_run=True -> zero side effects)
    mcp_out = tmp_path / "mcp_dry_out"
    srv = TerminatorMCPServer(db_path=str(tmp_path / "mcp_test.db"))
    try:
        mcp_res = srv._execute_tool(
            "run_autonomous_24x7_cycle",
            {
                "programs": ["vercel"],
                "signal_rebuild_mode": True,
                "use_api": True,
                "researcher_signal": -3.0,
                "signal_block_reprobe_sec": 1200.0,
                "auto_unblock_on_rl_triage": True,
                "eligibility_db_path": str(elig_path),
                "output_dir": str(mcp_out),
                "dry_run": True,
            },
        )
        assert mcp_res["status"] == "dry_run_24x7_plan_ready"
        assert mcp_res["signal_rebuild_mode"] is True
        assert mcp_res["config"]["use_api"] is True
        assert mcp_res["signal_rebuild"]["effective_researcher_signal"] == pytest.approx(-3.0)
        assert mcp_res["signal_rebuild"]["signal_block_reprobe_sec"] == pytest.approx(1200.0)
        assert not mcp_out.exists()
        assert not elig_path.exists()
    finally:
        srv.close()


def test_ttl_reprobe_without_live_api_keeps_known_signal_gate_blocked_and_rotates(tmp_path: Path) -> None:
    elig_path = tmp_path / "elig.sqlite3"
    db = ProgramEligibilityDB(elig_path)
    db.upsert("vercel", "BLOCKED_SIGNAL", signal_required=1.0)
    db.upsert("aws_vdp", "UNLOCKED", offers_bounties=False)

    targets_root = tmp_path / "targets"
    _create_minimal_repo(targets_root / "aws_vdp" / "s2n-tls", "tls.py")

    now_box = [1_796_700_000.0]
    cfg = Autonomous24x7Config(
        output_dir=str(tmp_path / "autohunt_out"),
        hackerone_output_dir=str(tmp_path / "h1_out"),
        programs=["vercel"],
        fallback_programs=["aws_vdp"],
        targets_dir=str(targets_root),
        use_api=False,
        signal_rebuild_mode=True,
        eligibility_db_path=str(elig_path),
        researcher_signal=-3.0,
        signal_block_reprobe_sec=1800.0,
        submission_mode="draft_only",
        enable_auto_triage=False,
        enable_rea=False,
        enable_har_llm=False,
        enable_deep_audit=False,
        enable_poe_local_fallback=False,
        cycle_interval_sec=0.0,
        heartbeat_interval_sec=0.0,
        dry_run=False,
    )
    hunter = Autonomous24x7Hunter(
        cfg,
        rl_sync_fn=lambda **kw: {"status": "clean", "outcomes": [], "priors": {}},
        repo_scan_fn=lambda **kw: {"verified_exploits": [], "deterministic_static_findings": []},
        clock_fn=lambda: now_box[0],
    )
    hunter._record_signal_blocked_program(
        "vercel",
        reason="signal_requirement_not_met",
        source="eligibility_db_preflight",
        signal_required=1.0,
        researcher_signal=-3.0,
    )

    # Advance past TTL with use_api=False: vercel MUST stay blocked via EligibilityDB and rotate to aws_vdp
    now_box[0] += 3600.0
    res = hunter.run_once()
    assert "vercel" in res["signal_ttl_expired_programs"]
    assert res["program_handle"] == "aws_vdp"
    assert "vercel" in hunter.signal_blocked_programs


def test_ttl_reprobe_inconclusive_api_scope_preserves_db_signal_threshold(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("RFCHUNT_OFFLINE", raising=False)
    elig_path = tmp_path / "elig.sqlite3"
    db = ProgramEligibilityDB(elig_path)
    db.upsert("vercel", "BLOCKED_SIGNAL", signal_required=1.0)
    db.upsert("aws_vdp", "UNLOCKED", offers_bounties=False)

    targets_root = tmp_path / "targets"
    _create_minimal_repo(targets_root / "aws_vdp" / "s2n-tls", "tls.py")

    porter = HackerOnePorter(output_dir=str(tmp_path / "h1_out"))
    porter.api_client.username = "test_user"
    porter.api_client.api_token = "test_token"

    # Simulate HackerOne API omitting minimum_signal (None) while program still enforces 1.0 on /reports/new
    monkeypatch.setattr(
        porter.api_client,
        "fetch_campaign_scope",
        lambda handle, **kw: HackerOneCampaign(
            handle=handle,
            name=handle,
            url=f"https://hackerone.com/{handle}",
            submit_url=f"https://hackerone.com/{handle}/reports/new",
            submission_state="open",
            offers_bounties=(handle == "vercel"),
            minimum_signal=None,
        ),
    )

    now_box = [1_796_700_000.0]
    cfg = Autonomous24x7Config(
        output_dir=str(tmp_path / "autohunt_out"),
        hackerone_output_dir=str(tmp_path / "h1_out"),
        programs=["vercel"],
        fallback_programs=["aws_vdp"],
        targets_dir=str(targets_root),
        use_api=True,
        signal_rebuild_mode=True,
        eligibility_db_path=str(elig_path),
        researcher_signal=-3.0,
        signal_block_reprobe_sec=1800.0,
        submission_mode="draft_only",
        enable_auto_triage=False,
        enable_rea=False,
        enable_har_llm=False,
        enable_deep_audit=False,
        enable_poe_local_fallback=False,
        cycle_interval_sec=0.0,
        heartbeat_interval_sec=0.0,
        dry_run=False,
    )
    hunter = Autonomous24x7Hunter(
        cfg,
        porter=porter,
        rl_sync_fn=lambda **kw: {"status": "clean", "outcomes": [], "priors": {}},
        repo_scan_fn=lambda **kw: {"verified_exploits": [], "deterministic_static_findings": []},
        clock_fn=lambda: now_box[0],
    )
    hunter._record_signal_blocked_program(
        "vercel",
        reason="signal_requirement_not_met",
        source="live_modal",
        signal_required=1.0,
        researcher_signal=-3.0,
    )

    now_box[0] += 3600.0
    res = hunter.run_once()
    assert "vercel" in res["signal_ttl_expired_programs"]
    assert res["program_handle"] == "aws_vdp"
    assert "vercel" in hunter.signal_blocked_programs
    reloaded = db.get("vercel")
    assert reloaded is not None
    assert reloaded.status == "BLOCKED_SIGNAL"
    assert reloaded.signal_required == pytest.approx(1.0)


def test_get_git_head_sha_pure_python_zero_subprocess(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import subprocess
    from engine.autonomous_24x7_hunter import _get_git_head_sha

    def _forbid_subprocess(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("subprocess should not be invoked when .git/HEAD resolves in pure Python")

    monkeypatch.setattr(subprocess, "Popen", _forbid_subprocess)
    monkeypatch.setattr(subprocess, "run", _forbid_subprocess)

    sha_a = "a" * 40
    sha_b = "b" * 40
    sha_c = "c" * 40

    # 1. Standard loose ref
    r1 = tmp_path / "repo_loose"
    (r1 / ".git" / "refs" / "heads").mkdir(parents=True)
    (r1 / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (r1 / ".git" / "refs" / "heads" / "main").write_text(sha_a + "\n", encoding="utf-8")
    assert _get_git_head_sha(r1) == sha_a

    # 2. Packed refs
    r2 = tmp_path / "repo_packed"
    (r2 / ".git").mkdir(parents=True)
    (r2 / ".git" / "HEAD").write_text("ref: refs/heads/master\n", encoding="utf-8")
    (r2 / ".git" / "packed-refs").write_text(f"# pack-refs\n{sha_b} refs/heads/master\n", encoding="utf-8")
    assert _get_git_head_sha(r2) == sha_b

    # 3. Detached HEAD
    r3 = tmp_path / "repo_detached"
    (r3 / ".git").mkdir(parents=True)
    (r3 / ".git" / "HEAD").write_text(sha_c.upper() + "\n", encoding="utf-8")
    assert _get_git_head_sha(r3) == sha_c


def test_local_draft_budget_decoupled_from_submission_cap(tmp_path: Path) -> None:
    """Regression: max_reports_per_cycle=5 previously truncated every repo to exactly 5 local drafts."""
    targets_root = tmp_path / "targets"
    repo = targets_root / "aws_vdp" / "s2n-tls"
    repo.mkdir(parents=True)
    (repo / ".git").mkdir()
    n_findings = 12
    for i in range(n_findings):
        (repo / f"handler_{i}.py").write_text(
            "def handler(user_input: str) -> str:\n    return user_input\n",
            encoding="utf-8",
        )

    def fake_repo_scan(*, repo: str, program_handle: str, **kwargs: Any) -> Dict[str, Any]:
        return {
            "verified_exploits": [
                _make_clean_runtime_finding(
                    rule_id=f"RFCHUNT-BUDGET-{i:03d}",
                    file_path=str(Path(repo) / f"handler_{i}.py"),
                    line_number=1,
                    title=f"Verified remote auth bypass variant {i} in {program_handle}",
                )
                for i in range(n_findings)
            ],
            "deterministic_static_findings": [],
        }

    def _run(max_local: int, out_name: str) -> Dict[str, Any]:
        cfg = Autonomous24x7Config(
            output_dir=str(tmp_path / f"{out_name}_auto"),
            hackerone_output_dir=str(tmp_path / f"{out_name}_h1"),
            programs=["aws_vdp"],
            targets_dir=str(targets_root),
            max_reports_per_cycle=5,
            max_local_drafts_per_cycle=max_local,
            submission_mode="draft_only",
            eager_drafts=True,
            enable_auto_triage=False,
            enable_rea=False,
            enable_har_llm=False,
            enable_deep_audit=False,
            enable_poe_local_fallback=False,
            max_cycles=1,
            cycle_interval_sec=0.0,
            heartbeat_interval_sec=0.0,
            dry_run=False,
        )
        assert cfg.effective_local_draft_cap == max(5, max_local)
        hunter = Autonomous24x7Hunter(
            cfg,
            rl_sync_fn=lambda **kw: {"status": "clean", "outcomes": [], "priors": {}},
            repo_scan_fn=fake_repo_scan,
            clock_fn=lambda: 1_796_730_000.0,
        )
        return hunter.run_once()

    res_big = _run(50, "big")
    assert res_big["status"] == "completed"
    assert res_big["submitted_count"] == 0
    assert len(res_big["draft_files_created"]) > 5
    assert len(res_big["draft_files_created"]) == n_findings

    # Lower local budget below max_reports_per_cycle never drops under the legacy floor of 5
    res_small = _run(2, "small")
    assert len(res_small["draft_files_created"]) == 5
