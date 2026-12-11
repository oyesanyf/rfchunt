"""
Gate 2 Challenger Regression Tests for Harness² & Google Skills Integration.

Captures reproducible boundary/runtime bugs uncovered during empirical Gate 2 probing:
  1. `EnsembleOrchestrator._scrub_h2` case-insensitive LeakFirewall marker scrubbing
  2. `QAFlywheelAutorater.evaluate_report_batch` non-numeric string finding IDs (`general` profile)
  3. `validate_script_references` handling of `./scripts/<name>.py` relative invocation
  4. `validate_tree` handling of unnormalized relative keys allowed by `is_allowed()` (e.g. `./AGENTS.md`)
  5. `Harness2SecurityHarnessEngine` / MCP `run_harness2_security_audit` when target folder name
     contains a `LeakFirewall` marker string
"""

from __future__ import annotations

from pathlib import Path

import pytest

from engine.draft_qa_checker import QAFlywheelAutorater
from engine.ensemble_orchestrator import EnsembleOrchestrator
from engine.harness2_engine import (
    RFCHUNT_AGENT_SURFACE,
    Harness2SecurityHarnessEngine,
    is_allowed,
    validate_script_references,
    validate_tree,
)
from mcp_server import TerminatorMCPServer


@pytest.fixture(autouse=True)
def _offline_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RFCHUNT_OFFLINE", "1")
    monkeypatch.setenv("PYTHONDONTWRITEBYTECODE", "1")


def test_ensemble_orchestrator_scrub_h2_is_case_insensitive(tmp_path: Path) -> None:
    """
    Reproduces case-sensitivity mismatch between `_scrub_h2` (`str.replace`) and
    `LeakFirewall.assert_tree_clean` (case-insensitive) when `target_root` or
    `rule_id` contains mixed-case/uppercase leak markers.
    """
    repo = tmp_path / "GROUND_TRUTH_VERDICT_repo"
    repo.mkdir(parents=True)
    (repo / "app.py").write_text("x = 1\n", encoding="utf-8")

    orch = EnsembleOrchestrator(reports_dir=tmp_path / "reports")
    raw_findings = [
        {
            "tool_id": "semgrep_native",
            "rule_id": "TEST_Bounty_Payout_USD",
            "severity": "MEDIUM",
            "title": "Sample boundary finding",
            "file": str(repo / "app.py"),
            "line": 1,
            "cwe": "CWE-284",
        }
    ]
    ensemble_run = {
        "target_path": str(repo),
        "scanner_statuses": {},
        "tool_registry": {},
        "findings": raw_findings,
        "total_findings": 1,
        "elapsed_sec": 0.01,
    }

    res = orch.finalize_lossless_artifacts(
        all_raw_findings=raw_findings,
        target_root=str(repo),
        ensemble_run=ensemble_run,
        enable_cloudflare_audit=False,
        enable_compliance_map=False,
        scan_profile="general",
        enable_harness2_reflection=True,
    )
    assert res["zero_findings_dropped"] is True
    assert res["accounting_proof"]["dropped_count"] == 0
    assert res["harness2_reflection"]["recorded"] is True
    assert res["harness2_reflection"]["leak_firewall_clean"] is True


def test_qa_flywheel_autorater_accepts_string_finding_ids_in_general_profile() -> None:
    """
    Reproduces `ValueError` in `QAFlywheelAutorater.evaluate_report_batch` when
    evaluating `general` audit findings that use non-numeric string IDs such as
    `SEM-PARITY-001`.
    """
    batch = [
        {
            "id": "SEM-PARITY-001",
            "title": "Missing auth middleware on admin route",
            "summary": "Secondary route skips auth guard.",
            "evidence": "routes.py:12",
            "impact": "Unauthorized route access.",
            "remediation": "Enforce require_auth middleware.",
        }
    ]
    out = QAFlywheelAutorater.evaluate_report_batch(batch, scan_profile="general")
    assert out["scan_profile"] == "general"
    assert out["total_evaluated"] == 1
    assert len(out["results"]) == 1


def test_validate_script_references_catches_dot_slash_prefix() -> None:
    """
    Reproduces `validate_script_references` failing to detect missing
    `./scripts/<name>.py` invocations even though `normalize_rel` resolves `./scripts/...`
    to `scripts/...`.
    """
    tree = {
        "AGENTS.md": "# Agent Rules\nLoad `my_skill`.\n",
        ".agents/skills/my_skill/SKILL.md": (
            "---\n"
            "name: my_skill\n"
            "description: check relative script reference\n"
            "---\n"
            "# Skill\n"
            "Run `python3 ./scripts/missing_rel.py`.\n"
        ),
    }
    errs = validate_script_references(RFCHUNT_AGENT_SURFACE, tree)
    assert any("scripts/missing_rel.py" in e for e in errs), f"Expected missing script error, got {errs!r}"

    with pytest.raises(ValueError, match="missing script"):
        validate_tree(RFCHUNT_AGENT_SURFACE, tree, check_script_refs=True)


def test_validate_tree_accepts_normalized_always_on_key() -> None:
    """
    Reproduces `validate_tree` rejecting `./AGENTS.md` as empty always-on content
    even though `is_allowed(RFCHUNT_AGENT_SURFACE, './AGENTS.md')` is True.
    """
    assert is_allowed(RFCHUNT_AGENT_SURFACE, "./AGENTS.md") is True
    tree = {"./AGENTS.md": "# Agent Rules\n- Preserve `dropped_count == 0`.\n"}
    validate_tree(RFCHUNT_AGENT_SURFACE, tree)


def test_harness2_security_engine_and_mcp_handle_leak_marker_in_folder_name(tmp_path: Path) -> None:
    """
    Reproduces `LeakFirewall` ValueError crash when `target_folder` directory name
    contains a forbidden marker string (e.g. `bounty_payout_usd_repo`) and is
    interpolated unscrubbed into `task_id` / `experience['cue']`.
    """
    repo = tmp_path / "bounty_payout_usd_repo"
    repo.mkdir(parents=True)
    (repo / "app.py").write_text("def ok():\n    return 1\n", encoding="utf-8")

    eng = Harness2SecurityHarnessEngine(
        runs_root=tmp_path / "runs",
        surface=RFCHUNT_AGENT_SURFACE,
        scan_profile="general",
        target_folder=repo,
    )
    res = eng.run_mode("parallel", f"SEC-{repo.name}-general", k=1)
    assert res.ok is True
    assert res.leak_firewall_clean is True

    srv = TerminatorMCPServer(db_path=str(tmp_path / "mcp.db"))
    try:
        mcp_res = srv._execute_tool(
            "run_harness2_security_audit",
            {
                "workspace_root": str(tmp_path),
                "folder": str(repo),
                "scan_profile": "general",
                "mode": "parallel",
                "k": 1,
                "dry_run": True,
            },
        )
        assert mcp_res["ok"] is True
        assert mcp_res["leak_firewall_clean"] is True
    finally:
        if hasattr(srv, "db") and srv.db is not None:
            srv.db.close()
