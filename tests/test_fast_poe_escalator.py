"""Unit tests for FastPoEEscalator (`engine/fast_poe_escalator.py`) and IDE integration script."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List

from engine.draft_triager import triage_stale_sql_tickets
from engine.epistemic_state import EpistemicStatus
from engine.fast_poe_escalator import escalate_candidates_fast
from engine.hackerone_porter import HackerOneCampaign, HackerOnePorter, build_hackerone_report_draft
from scripts.setup_ide_autohunt import setup_ide_integration


def test_fast_poe_escalator_writes_back_proven_runtime_and_refuted_statuses(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("def handle(x): return x\n", encoding="utf-8")

    cand_promote: Dict[str, Any] = {
        "rule_id": "SQLI-LIVE-1",
        "title": "SQL injection",
        "severity": "CRITICAL",
        "cwe": "CWE-89",
        "file_path": str(repo / "app.py"),
        "line_number": 1,
        "scanner": "SemgrepOSS",
        "evidence_lane": "DETERMINISTIC_STATIC",
        "poe_level": 1,
        "epistemic_status": EpistemicStatus.UNRESOLVED.value,
        "evidence": "static taint",
    }
    cand_refute: Dict[str, Any] = {
        "rule_id": "FP-GUARDED-2",
        "title": "Guarded sink",
        "severity": "HIGH",
        "cwe": "CWE-22",
        "file_path": str(repo / "app.py"),
        "line_number": 1,
        "scanner": "SemgrepOSS",
        "evidence_lane": "DETERMINISTIC_STATIC",
        "poe_level": 1,
        "epistemic_status": EpistemicStatus.UNRESOLVED.value,
        "evidence": "static path",
    }
    cand_unconfirmed: Dict[str, Any] = {
        "rule_id": "UNCONF-3",
        "title": "Needs manual PoC",
        "severity": "HIGH",
        "cwe": "CWE-287",
        "file_path": str(repo / "app.py"),
        "line_number": 1,
        "scanner": "SemgrepOSS",
        "evidence_lane": "DETERMINISTIC_STATIC",
        "poe_level": 1,
        "epistemic_status": EpistemicStatus.UNRESOLVED.value,
        "evidence": "static auth",
    }

    class _FakePoEVerifier:
        def verify_findings(self, findings: List[Dict[str, Any]], **_kw: Any) -> Any:
            return SimpleNamespace(
                results=[
                    SimpleNamespace(
                        verified=True,
                        poe_level=3,
                        false_positive=False,
                        status="verified",
                        verification_mode="local_isolated_sandbox",
                        evidence="3/3 deterministic sandbox echo marker",
                    ),
                    SimpleNamespace(
                        verified=False,
                        poe_level=1,
                        false_positive=True,
                        status="downgraded_false_positive",
                        verification_mode="local_isolated_sandbox",
                        evidence="strict allowlist blocked traversal",
                    ),
                    SimpleNamespace(
                        verified=False,
                        poe_level=1,
                        false_positive=False,
                        status="unconfirmed",
                        verification_mode="local_isolated_sandbox",
                        evidence="not reproduced",
                    ),
                ]
            )

    def _fake_ladder(findings: List[Dict[str, Any]], **_kw: Any) -> Dict[str, Any]:
        # Strictly verify "unconfirmed != false" (must stay UNRESOLVED, NOT promoted or refuted)
        return {
            "results": [
                {
                    "rule_id": "UNCONF-3",
                    "status": "unconfirmed_not_reproduced",
                    "oracle_id": "hypothesis_pbt",
                }
            ]
        }

    rep = escalate_candidates_fast(
        [cand_promote, cand_refute, cand_unconfirmed],
        repo_path=repo,
        poe_verifier=_FakePoEVerifier(),
        evidence_ladder_fn=_fake_ladder,
        free_ram_probe_fn=lambda: 4.0,
    )
    assert rep.status == "completed"
    assert rep.promoted_runtime_count == 1
    assert rep.refuted_fp_count == 1
    assert rep.unconfirmed_count == 1

    # Verify in-place write-back on promoted candidate
    assert cand_promote["epistemic_status"] == EpistemicStatus.PROVEN_RUNTIME.value
    assert cand_promote["poe_level"] == 3
    assert cand_promote["poc_verified_runtime"] is True
    assert cand_promote["evidence_lane"] == "VERIFIED_EXPLOIT"
    assert "runtime_poe_local_sandbox" in cand_promote["independent_oracles"]

    # Verify in-place refutation write-back
    assert cand_refute["epistemic_status"] == EpistemicStatus.REFUTED.value
    assert cand_refute["false_positive"] is True

    # Verify unconfirmed != false invariant
    assert cand_unconfirmed["epistemic_status"] == EpistemicStatus.UNRESOLVED.value
    assert not cand_unconfirmed.get("poc_verified_runtime")


def test_triage_stale_sql_tickets_cleans_legacy_phi_fixtures(tmp_path: Path) -> None:
    porter = HackerOnePorter(output_dir=str(tmp_path / "h1"))
    camp = HackerOneCampaign(
        handle="chia_network",
        name="Chia Network",
        url="https://hackerone.com/chia_network",
        submit_url="https://hackerone.com/chia_network/reports/new",
    )
    phi_draft = build_hackerone_report_draft(
        {
            "rule_id": "PHI-HIPAA-PAN",
            "title": "Exposed HIPAA PHI (PAN) in pool-2-1-0.txt",
            "severity": "HIGH",
            "cwe": "CWE-359",
            "scanner": "PHIComplianceScanner",
            "file_path": "generator-tests/pool-2-1-0.txt",
            "line_number": 1,
            "evidence": "1234567890123456",
        },
        camp,
        enable_intelligent_llm=False,
    )
    porter.ticket_store.upsert_draft(phi_draft, state="needs_live_poc")
    res = triage_stale_sql_tickets(porter.ticket_store, program_handle="chia_network")
    assert res["transitioned"] == 1
    tk = porter.ticket_store.get_ticket(phi_draft.draft_id)
    assert tk is not None and tk["state"] == "informative_prevented"


def test_ide_setup_script_creates_tasks_and_mcp_snippet_without_global_mutation(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / ".vscode").mkdir()
    (ws / ".vscode" / "tasks.json").write_text(
        json.dumps({"version": "2.0.0", "tasks": [{"label": "Custom User Task", "type": "shell", "command": "echo hi"}]}),
        encoding="utf-8",
    )
    # 1. Dry-run makes zero writes
    dry_res = setup_ide_integration(workspace_root=ws, output_dir=str(ws / "reports"), dry_run=True)
    assert dry_res["status"] == "dry_run_planned"
    assert dry_res["vscode_tasks"]["updated"] is False
    assert not (ws / "reports" / "ide_integration" / "mcp_rfchunt_snippet.json").exists()

    # 2. Apply merges RFCHunt tasks while preserving custom tasks, exports MCP snippet & .env.local template
    app_res = setup_ide_integration(workspace_root=ws, output_dir=str(ws / "reports"), dry_run=False)
    assert app_res["status"] == "configured"
    assert app_res["vscode_tasks"]["updated"] is True
    merged_tasks = json.loads((ws / ".vscode" / "tasks.json").read_text(encoding="utf-8"))["tasks"]
    labels = [t["label"] for t in merged_tasks]
    assert "Custom User Task" in labels
    assert any("Start Fast AutoHunt Swarm" in lb for lb in labels)
    assert any("Post Ready Completed Drafts" in lb for lb in labels)
    snippet_p = Path(app_res["mcp_snippet_path"])
    assert snippet_p.is_file()
    assert "rfchunt" in json.loads(snippet_p.read_text(encoding="utf-8"))["mcpServers"]
    assert (ws / ".env.local").is_file()
    assert "HACKERONE_API_USERNAME" in (ws / ".env.local").read_text(encoding="utf-8")


def test_fast_poe_escalator_stage3_reads_independent_oracle_id(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("def handle(x): return x\n", encoding="utf-8")

    cand: Dict[str, Any] = {
        "rule_id": "HYP-IND-1",
        "title": "Unchecked path join",
        "severity": "HIGH",
        "cwe": "CWE-22",
        "file_path": str(repo / "app.py"),
        "line_number": 1,
        "epistemic_status": EpistemicStatus.UNRESOLVED.value,
    }

    def _ladder_with_independent_oracle_id(findings: List[Dict[str, Any]], **_kw: Any) -> Dict[str, Any]:
        # Mirrors EvidenceVerificationResult.to_dict() which exposes `independent_oracle_id`,
        # NOT `oracle_id` (`tool` alone would be `"hypothesis"` rather than `"hypothesis_pbt"`).
        return {
            "results": [
                {
                    "rule_id": "HYP-IND-1",
                    "tool": "hypothesis",
                    "independent_oracle_id": "hypothesis_pbt",
                    "status": "reproduced_counterexample",
                    "evidence": "Falsifying example: '../escape'",
                }
            ]
        }

    rep = escalate_candidates_fast(
        [cand],
        repo_path=repo,
        enable_proof_oracle=False,
        enable_formal_provers=False,
        enable_poe_sandbox=False,
        enable_behavioral_reproducer=False,
        enable_evidence_ladder=True,
        evidence_ladder_fn=_ladder_with_independent_oracle_id,
        free_ram_probe_fn=lambda: 8.0,
    )
    assert rep.evidence_ladder_checked_count == 1
    assert rep.promoted_runtime_count == 1
    assert cand["epistemic_status"] == EpistemicStatus.PROVEN_RUNTIME.value
    assert "hypothesis_pbt" in cand["independent_oracles"]
