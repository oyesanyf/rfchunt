"""Tests for Stage 7 pipeline wiring (Bugs 2, 3, and 4)."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest

import bugbounty_mcp_server as bb
from engine.async_blackboard_runtime import SqliteBlackboard, run_local_rfchunt_async
from engine.epistemic_state import EpistemicStatus
from engine.fast_poe_escalator import (
    FastPoEEscalationReport,
    _apply_refutation,
    _apply_runtime_promotion,
)
from engine.program_eligibility_db import ProgramEligibilityDB


def _seed_elig(tmp_path: Path, handle: str = "anthropic") -> ProgramEligibilityDB:
    elig = ProgramEligibilityDB(tmp_path / "elig.sqlite3")
    elig.upsert(handle, "UNLOCKED", signal_required=0.0, offers_bounties=True)
    return elig


def test_per_target_default_blackboard_db_helper_and_explicit_override(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo_a = tmp_path / "repo_alpha"
    repo_b = tmp_path / "repo_beta"
    repo_a.mkdir()
    repo_b.mkdir()

    db_a = bb._default_per_target_blackboard_db(str(repo_a))
    db_b = bb._default_per_target_blackboard_db(str(repo_b))
    db_a_again = bb._default_per_target_blackboard_db(str(repo_a))

    assert db_a != db_b
    assert db_a == db_a_again
    assert db_a.startswith("reports/ensemble_hunt/blackboards/repo_alpha_")
    assert db_a.endswith(".sqlite3")
    assert db_b.startswith("reports/ensemble_hunt/blackboards/repo_beta_")

    # Weird characters sanitized and capped at 40 chars
    db_weird = bb._default_per_target_blackboard_db("https://example.com/" + ("x" * 60))
    slug_part = Path(db_weird).stem.rsplit("_", 1)[0]
    assert len(slug_part) <= 40

    # Verify bb_run_fast_ooda uses per-target default when blackboard_db is omitted
    # and respects explicit blackboard_db when provided.
    recorded_bb_dbs: list[str] = []

    class _FakeOrch:
        def __init__(self, **_kw: Any) -> None:
            pass

        def run_fast_parallel_ooda(self, target: str, **kw: Any) -> dict[str, Any]:
            recorded_bb_dbs.append(str(kw.get("blackboard_db") or ""))
            return {"status": "completed", "target": target, "blackboard_db": kw.get("blackboard_db")}

    import engine.ensemble_orchestrator as eo

    monkeypatch.setattr(eo, "EnsembleOrchestrator", _FakeOrch)
    srv = bb.BugBountyMCPServer()

    out_dir = tmp_path / "ooda_out"
    res_default = srv.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "bb_run_fast_ooda",
                "arguments": {"target": str(repo_a), "out_dir": str(out_dir)},
            },
        }
    )
    assert "error" not in res_default, res_default
    assert recorded_bb_dbs[-1] == db_a

    explicit_bb = str(tmp_path / "custom_bb.sqlite3")
    res_explicit = srv.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "bb_run_fast_ooda",
                "arguments": {
                    "target": str(repo_a),
                    "blackboard_db": explicit_bb,
                    "out_dir": str(out_dir),
                },
            },
        }
    )
    assert "error" not in res_explicit, res_explicit
    assert recorded_bb_dbs[-1] == explicit_bb


def test_cross_repo_blackboard_isolation_and_run_nonce_resume_semantics(tmp_path: Path) -> None:
    repo_a = tmp_path / "repo_a"
    repo_b = tmp_path / "repo_b"
    (repo_a / "src").mkdir(parents=True)
    (repo_b / "src").mkdir(parents=True)
    (repo_a / "src" / "a.py").write_text("x = 1\n", encoding="utf-8")
    (repo_b / "src" / "b.py").write_text("y = 2\n", encoding="utf-8")

    shared_db = tmp_path / "shared_blackboard.sqlite3"

    # Run 1 on repo_a writes a fact tagged with repo_a + run_nonce_1
    seed_a = [
        {
            "intent_type": "stage1_cpu",
            "lane": 2,
            "payload": {
                "repo_path": str(repo_a),
                "propagate_siblings": False,
                "no_external_scanners": True,
                "candidate_findings": [
                    {
                        "engine": "parity_auditor",
                        "rule_id": "REPO-A-001",
                        "title": "Finding in repo A",
                        "severity": "HIGH",
                        "confidence": 0.9,
                        "file_path": "src/a.py",
                        "line": 1,
                        "summary": "Repo A finding",
                    }
                ],
            },
        }
    ]
    res_a1 = asyncio.run(
        run_local_rfchunt_async(
            seed_a,
            repo_path=repo_a,
            db_path=shared_db,
            max_cpu_workers=1,
            resume=False,
        )
    )
    assert len(res_a1["facts"]) == 1
    assert res_a1["facts"][0]["title"] == "Finding in repo A"
    assert res_a1["facts"][0]["payload"]["repo_path"] == str(repo_a.resolve())
    nonce_1 = res_a1["facts"][0]["payload"]["run_nonce"]
    assert nonce_1

    # Run on repo_b sharing the SAME blackboard DB must NOT leak repo_a's fact
    seed_b = [
        {
            "intent_type": "stage1_cpu",
            "lane": 2,
            "payload": {
                "repo_path": str(repo_b),
                "propagate_siblings": False,
                "no_external_scanners": True,
                "candidate_findings": [
                    {
                        "engine": "parity_auditor",
                        "rule_id": "REPO-B-001",
                        "title": "Finding in repo B",
                        "severity": "HIGH",
                        "confidence": 0.9,
                        "file_path": "src/b.py",
                        "line": 1,
                        "summary": "Repo B finding",
                    }
                ],
            },
        }
    ]
    res_b = asyncio.run(
        run_local_rfchunt_async(
            seed_b,
            repo_path=repo_b,
            db_path=shared_db,
            max_cpu_workers=1,
            resume=False,
        )
    )
    b_titles = [f["title"] for f in res_b["facts"]]
    assert b_titles == ["Finding in repo B"]

    # Also verify pre-existing fact with target/repo_root metadata mismatch is excluded
    bb_raw = SqliteBlackboard(shared_db)
    try:
        bb_raw.add_fact(
            "Foreign target fact",
            domain="parity_auditor",
            payload={"target": str(repo_b), "rule_id": "FOREIGN-1"},
        )
    finally:
        bb_raw.close()

    # Run 2 on repo_a with resume=False must exclude stale facts from prior run_nonce
    res_a2 = asyncio.run(
        run_local_rfchunt_async(
            [
                {
                    "intent_type": "stage1_cpu",
                    "lane": 2,
                    "payload": {
                        "repo_path": str(repo_a),
                        "propagate_siblings": False,
                        "no_external_scanners": True,
                        "candidate_findings": [
                            {
                                "engine": "parity_auditor",
                                "rule_id": "REPO-A-002",
                                "title": "Finding in repo A run 2",
                                "severity": "HIGH",
                                "confidence": 0.9,
                                "file_path": "src/a.py",
                                "line": 1,
                                "summary": "Repo A run 2",
                            }
                        ],
                    },
                }
            ],
            repo_path=repo_a,
            db_path=shared_db,
            max_cpu_workers=1,
            resume=False,
        )
    )
    a2_titles = [f["title"] for f in res_a2["facts"]]
    assert a2_titles == ["Finding in repo A run 2"]
    assert res_a2["facts"][0]["payload"]["run_nonce"] != nonce_1

    # Run 3 on repo_a with resume=True reuses repo_a facts while still excluding repo_b
    res_a_resume = asyncio.run(
        run_local_rfchunt_async(
            None,
            repo_path=repo_a,
            db_path=shared_db,
            max_cpu_workers=1,
            resume=True,
        )
    )
    resumed_titles = [f["title"] for f in res_a_resume["facts"]]
    assert "Finding in repo A" in resumed_titles
    assert "Finding in repo A run 2" in resumed_titles
    assert "Finding in repo B" not in resumed_titles
    assert "Foreign target fact" not in resumed_titles


def test_resolve_honest_epistemic_grade_evidence_verifier_promotion_and_caps() -> None:
    static_meta = {
        "backend": "static_local_check",
        "status": "static_verified",
        "sandbox_attempted": False,
    }

    # 1. Genuine reproduced_counterexample with hypothesis_pbt + non-empty transcript promotes
    ep_ok = bb._resolve_honest_epistemic_grade(
        finding={
            "evidence_verifier_result": {
                "status": "reproduced_counterexample",
                "oracle_id": "hypothesis_pbt",
                "transcript": "Falsifying example: url='http://169.254.169.254/latest/meta-data/'",
            }
        },
        verification_meta=static_meta,
        poc_verified=True,
        poc_transcript="static check ok",
    )
    assert ep_ok["poe_level"] == 3
    assert ep_ok["epistemic_status"] == "PROVEN_RUNTIME"
    assert ep_ok["poc_verified_runtime"] is True
    assert ep_ok["verification_backend"] == "hypothesis_pbt"
    assert ep_ok["evidence_lane"] == "VERIFIED_EXPLOIT"

    # 2. unconfirmed_not_reproduced stays capped at <= 2
    ep_unconf = bb._resolve_honest_epistemic_grade(
        finding={
            "evidence_verifier_result": {
                "status": "unconfirmed_not_reproduced",
                "oracle_id": "hypothesis_pbt",
                "transcript": "100 examples passed",
            }
        },
        verification_meta=static_meta,
        poc_verified=True,
    )
    assert ep_unconf["poe_level"] <= 2
    assert ep_unconf["poc_verified_runtime"] is False

    # 3. flaky=True must NOT promote
    ep_flaky = bb._resolve_honest_epistemic_grade(
        finding={
            "evidence_verifier_result": {
                "status": "reproduced_counterexample",
                "oracle_id": "hypothesis_pbt",
                "transcript": "Falsifying example: x=1",
                "flaky": True,
            }
        },
        verification_meta=static_meta,
        poc_verified=True,
    )
    assert ep_flaky["poe_level"] <= 2
    assert ep_flaky["poc_verified_runtime"] is False

    # 4. Missing transcript must NOT promote
    ep_no_tx = bb._resolve_honest_epistemic_grade(
        finding={
            "evidence_verifier_result": {
                "status": "reproduced_counterexample",
                "oracle_id": "hypothesis_pbt",
                "transcript": "",
            }
        },
        verification_meta=static_meta,
        poc_verified=True,
    )
    assert ep_no_tx["poe_level"] <= 2
    assert ep_no_tx["poc_verified_runtime"] is False

    # 5. Static-only backend must NOT promote
    ep_static_backend = bb._resolve_honest_epistemic_grade(
        finding={
            "evidence_verifier_result": {
                "status": "reproduced_counterexample",
                "oracle_id": "static_local_check",
                "transcript": "ast ok",
            }
        },
        verification_meta=static_meta,
        poc_verified=True,
    )
    assert ep_static_backend["poe_level"] <= 2
    assert ep_static_backend["poc_verified_runtime"] is False

    # 6. explicit_rt_false (poc_verified_runtime=False) must NOT promote
    ep_explicit_false = bb._resolve_honest_epistemic_grade(
        finding={
            "poc_verified_runtime": False,
            "evidence_verifier_result": {
                "status": "reproduced_counterexample",
                "oracle_id": "hypothesis_pbt",
                "transcript": "Falsifying example: x=1",
            },
        },
        verification_meta=static_meta,
        poc_verified=True,
    )
    assert ep_explicit_false["poe_level"] <= 2
    assert ep_explicit_false["poc_verified_runtime"] is False


def test_synthesize_calls_fast_poe_escalator_before_gates_and_filters_telemetry(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    vuln_py = repo / "src" / "app.py"
    vuln_py.write_text(
        "import subprocess\n"
        "def run_cmd(req):\n"
        "    user_cmd = req.body.get('cmd')\n"
        "    return subprocess.run(user_cmd, shell=True)\n",
        encoding="utf-8",
    )
    safe_py = repo / "src" / "guarded.py"
    safe_py.write_text(
        "def handle(x):\n"
        "    return {'ok': True}\n",
        encoding="utf-8",
    )
    low_py = repo / "src" / "low.py"
    low_py.write_text("VAL = 1\n", encoding="utf-8")

    # Also create an out-of-repo file that must NOT be sent to escalate_candidates_fast
    outside_py = tmp_path / "outside.py"
    outside_py.write_text("x = 1\n", encoding="utf-8")

    # Track call order: escalate_candidates_fast MUST run BEFORE _classify_unsubstantiated_finding
    # and evaluate_taint_and_runtime_poc_gate.
    call_order: list[str] = []
    escalated_rules_seen: list[str] = []

    import engine.fast_poe_escalator as fpe

    def _fake_escalate(candidates: Any, **kwargs: Any) -> FastPoEEscalationReport:
        call_order.append("escalate_candidates_fast")
        assert Path(kwargs["repo_path"]).resolve() == repo.resolve()
        assert kwargs["scan_profile"] == "hackerone"
        promoted = 0
        refuted = 0
        unconf = 0
        for c in candidates:
            rid = str(c.get("rule_id") or "")
            escalated_rules_seen.append(rid)
            if rid == "PROMOTE-CMD-1":
                _apply_runtime_promotion(
                    c,
                    oracle_id="runtime_poe_local_sandbox",
                    verification_mode="local_isolated_sandbox",
                    evidence_note="uid=1000(sandbox) exit_code=0 reproduced subprocess.run(shell=True)",
                    poe_level=3,
                )
                promoted += 1
            elif rid == "REFUTE-GUARD-2":
                _apply_refutation(
                    c,
                    reason="guarded_sink_blocked",
                    oracle_id="runtime_poe_local_sandbox",
                )
                refuted += 1
            else:
                unconf += 1
        return FastPoEEscalationReport(
            status="completed",
            evaluated_count=len(candidates),
            promoted_runtime_count=promoted,
            refuted_fp_count=refuted,
            unconfirmed_count=unconf,
        )

    orig_classify = bb._classify_unsubstantiated_finding
    orig_r3_gate = bb.evaluate_taint_and_runtime_poc_gate

    def _spy_classify(finding: dict[str, Any], repo_root: Path | None = None) -> str | None:
        call_order.append("classify_unsubstantiated")
        return orig_classify(finding, repo_root)

    def _spy_r3(cand: Any, **kw: Any) -> dict[str, Any]:
        call_order.append("evaluate_r3_gate")
        return orig_r3_gate(cand, **kw)

    monkeypatch.setattr(fpe, "escalate_candidates_fast", _fake_escalate)
    monkeypatch.setattr(bb, "_classify_unsubstantiated_finding", _spy_classify)
    monkeypatch.setattr(bb, "evaluate_taint_and_runtime_poc_gate", _spy_r3)

    elig = _seed_elig(tmp_path, "anthropic")
    out_dir = tmp_path / "out_h1"
    scopes = [
        {
            "id": 1001,
            "asset_type": "SOURCE_CODE",
            "asset_identifier": "https://github.com/anthropics/demo",
            "eligible_for_bounty": True,
            "eligible_for_submission": True,
            "instruction": "",
        }
    ]

    # Case A: Promoted + Refuted + Telemetry + Out-of-repo + LOW
    findings_a = [
        {"candidate": "TRUFFLEHOG-abc", "status": "skipped_circuit_open", "findings": 0},
        {
            "rule_id": "OUTSIDE-1",
            "title": "Outside repo finding",
            "severity": "HIGH",
            "file_path": str(outside_py),
            "line_number": 1,
            "scanner": "SemgrepOSS",
        },
        {
            "rule_id": "LOW-1",
            "title": "Low severity finding",
            "severity": "LOW",
            "file_path": "src/low.py",
            "line_number": 1,
            "scanner": "SemgrepOSS",
        },
        {
            "rule_id": "REFUTE-GUARD-2",
            "title": "Refuted guarded finding",
            "severity": "HIGH",
            "cwe": "CWE-20",
            "file_path": "src/guarded.py",
            "line_number": 1,
            "scanner": "SemgrepOSS",
        },
        {
            "rule_id": "PROMOTE-CMD-1",
            "title": "Command injection via req.body.get('cmd') into subprocess.run",
            "severity": "HIGH",
            "cwe": "CWE-78",
            "file_path": "src/app.py",
            "line_number": 4,
            "scanner": "SemgrepOSS",
            "attacker_entry_point": "req.body.get('cmd')",
            "trust_boundary": "HTTP request handler -> subprocess.run",
            "taint_path": "req.body.get('cmd') -> user_cmd -> subprocess.run(user_cmd, shell=True)",
            "sink_expression": "subprocess.run(user_cmd, shell=True)",
            "github_url": "https://github.com/anthropics/demo",
            "evidence": "Untrusted req.body.get('cmd') reaches subprocess.run(user_cmd, shell=True).",
        },
    ]

    res_a = bb.synthesize_and_stage_drafts(
        findings=findings_a,
        program_handle="anthropic",
        repo_path=str(repo),
        out_dir=str(out_dir),
        max_drafts=5,
        dry_run=False,
        eligibility_db=elig,
        tickets_db_path=tmp_path / "tickets_a.db",
        structured_scopes=scopes,
        program_weaknesses=[{"id": "58", "name": "OS Command Injection", "external_id": "CWE-78"}],
        enforce_lean4_gate=False,
        enable_fast_poe_escalation=True,
    )

    assert call_order[0] == "escalate_candidates_fast"
    assert "classify_unsubstantiated" in call_order
    assert "evaluate_r3_gate" in call_order
    assert set(escalated_rules_seen) == {"REFUTE-GUARD-2", "PROMOTE-CMD-1"}
    assert "OUTSIDE-1" not in escalated_rules_seen
    assert "LOW-1" not in escalated_rules_seen
    assert res_a["poe_escalation"]["status"] == "completed"
    assert res_a["poe_escalation"]["promoted_runtime_count"] == 1
    assert res_a["poe_escalation"]["refuted_fp_count"] == 1
    assert any(r.startswith("filtered_noise_telemetry:") for r in res_a["rejected_reasons"])
    assert any(r.startswith("filtered_refuted_by_verifier:src/guarded.py:1") for r in res_a["rejected_reasons"])
    # Telemetry dict was filtered as noise before triaged_count
    assert res_a["filtered_noise_count"] >= 1
    assert res_a["triaged_count"] == 4
    assert res_a["staged_count"] == 1
    assert res_a["submission_allowed"] is False
    assert res_a["auto_submit_forbidden"] is True

    # Case B: Unconfirmed single-detector HIGH finding MUST STILL be rejected (qa_passed == 0, staged == 0)
    res_b = bb.synthesize_and_stage_drafts(
        findings=[
            {
                "rule_id": "UNCONF-HIGH-1",
                "title": "Unconfirmed single-detector HIGH finding",
                "severity": "HIGH",
                "cwe": "CWE-78",
                "file_path": "src/app.py",
                "line_number": 4,
                "scanner": "SemgrepOSS",
            }
        ],
        program_handle="anthropic",
        repo_path=str(repo),
        out_dir=str(tmp_path / "out_b"),
        dry_run=False,
        eligibility_db=elig,
        tickets_db_path=tmp_path / "tickets_b.db",
        structured_scopes=scopes,
        program_weaknesses=[{"id": "58", "name": "OS Command Injection", "external_id": "CWE-78"}],
        enforce_lean4_gate=False,
        enable_fast_poe_escalation=True,
    )
    assert res_b["qa_passed_count"] == 0
    assert res_b["staged_count"] == 0
    assert res_b["submission_allowed"] is False
    assert res_b["auto_submit_forbidden"] is True


def test_telemetry_dict_filtered_as_noise_in_bb_synthesize_and_stage_drafts(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    elig = _seed_elig(tmp_path, "anthropic")
    srv = bb.BugBountyMCPServer()
    resp = srv.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/call",
            "params": {
                "name": "bb_synthesize_and_stage_drafts",
                "arguments": {
                    "findings": [
                        {
                            "candidate": "TRUFFLEHOG-123",
                            "status": "skipped_circuit_open",
                            "findings": 0,
                        }
                    ],
                    "program_handle": "anthropic",
                    "repo_path": str(repo),
                    "out_dir": str(tmp_path / "out_tele"),
                    "tickets_db_path": str(tmp_path / "tele_tickets.db"),
                    "eligibility_db_path": str(elig.db_path),
                    "dry_run": True,
                },
            },
        }
    )
    assert "error" not in resp, resp
    payload = json.loads(resp["result"]["content"][0]["text"])
    assert payload["triaged_count"] == 0
    assert payload["filtered_noise_count"] == 1
    assert any(r.startswith("filtered_noise_telemetry:") for r in payload["rejected_reasons"])
    assert payload["staged_count"] == 0
    assert payload["submission_allowed"] is False
    assert payload["auto_submit_forbidden"] is True
