"""
Milestone 4 verification tests:
  - Clean-room progressive-disclosure workspace skills (.agents/skills/*/SKILL.md)
  - ReplicatorDefenseHarness Suite 3 grounding, ReplicatorShield safety, and always-on budget
  - CLI `harness2` (--harness2-target-folder, --harness2-profile, --json, legacy --rfc)
  - MCP `run_harness2_security_audit` (folder alias, dry_run, profile gating, shell-rejection)
  - EnsembleOrchestrator `enable_harness2_reflection` (lossless dropped_count == 0 & profile isolation)
"""

from __future__ import annotations

import io
import json
from contextlib import redirect_stdout
from pathlib import Path

import pytest

from engine.cli_cmd_pipeline import cmd_harness2
from engine.cli_parser import build_swarm_parser, parse_swarm_arguments
from engine.ensemble_orchestrator import EnsembleOrchestrator
from engine.harness2_engine import RFCHUNT_SURFACE
from engine.preflight_discovery import audit_skill_content_safety
from engine.replicator_harness import ReplicatorDefenseHarness
from mcp_server import TerminatorMCPServer


def _make_sample_repo(base: Path) -> Path:
    repo = base / "sample_repo"
    repo.mkdir(parents=True, exist_ok=True)
    (repo / "app.py").write_text(
        "def verify_token(token: str) -> bool:\n"
        "    return bool(token and token.startswith('Bearer '))\n",
        encoding="utf-8",
    )
    (repo / "README.md").write_text(
        "# Sample Service\nLocal web service fixture.\n",
        encoding="utf-8",
    )
    return repo


def test_workspace_skills_grounding_safety_and_budget(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parent.parent
    skills_root = repo_root / ".agents" / "skills"
    expected_skills = {
        "rfchunt-codebase-grounding",
        "rfchunt-evidence-verification",
        "rfchunt-replicator-defense",
        "rfchunt-harness2-recursive-audit",
        "rfchunt-eval-flywheel-ratchet",
        "rfchunt-semantic-boundary-triage",
        "rfchunt-program-scope-schema",
    }
    found = {p.parent.name for p in skills_root.glob("*/SKILL.md")}
    assert expected_skills.issubset(found)

    new_m4_skills = {
        "rfchunt-harness2-recursive-audit",
        "rfchunt-eval-flywheel-ratchet",
        "rfchunt-semantic-boundary-triage",
    }
    total_desc_chars = 0
    for skill_name in sorted(expected_skills):
        skill_file = skills_root / skill_name / "SKILL.md"
        text = skill_file.read_text(encoding="utf-8")
        safe, reasons = audit_skill_content_safety(text, filename=str(skill_file))
        assert safe is True, f"{skill_name} flagged unsafe: {reasons}"

        lines = text.splitlines()
        desc_lines = [ln for ln in lines[:10] if ln.startswith("description:")]
        assert len(desc_lines) == 1
        if skill_name in new_m4_skills:
            assert desc_lines[0] != "description: >-", f"{skill_name} must use single-line description"
            assert "Use when" in desc_lines[0] and "Don't use for" in desc_lines[0]
        total_desc_chars += len(desc_lines[0])

    assert total_desc_chars < RFCHUNT_SURFACE.always_on_max

    harness = ReplicatorDefenseHarness()
    imported = harness.import_antigravity_skills_and_harness()
    ws_skills = imported.get("workspace_skills") or []
    assert len(ws_skills) >= 7
    assert all(item.get("safety_ok") is True and item.get("replicator_findings_count", 0) == 0 for item in ws_skills)
    ws_quarantined = [q for q in (imported.get("quarantined_skills") or []) if q.get("source_tier") == "workspace"]
    assert ws_quarantined == []

    suite3 = harness.run_suite3_formal_and_skill_grounding()
    assert suite3["skills_all_valid"] is True
    assert suite3["missing_skill_path_refs"] == 0
    assert suite3["lean4_kernel_mismatches"] == 0
    assert all(item["valid"] and item["grounded_paths_checked"] >= 1 for item in suite3["skills"])


@pytest.mark.parametrize("profile", ["general", "hackerone"])
def test_cli_harness2_folder_profiles_and_json(tmp_path: Path, profile: str) -> None:
    sample_repo = _make_sample_repo(tmp_path)
    runs_dir = tmp_path / f"cli_h2_runs_{profile}"
    db_path = tmp_path / f"cli_h2_{profile}.db"

    parser = build_swarm_parser()
    args = parse_swarm_arguments(
        [
            "harness2",
            "--harness2-target-folder",
            str(sample_repo),
            "--harness2-profile",
            profile,
            "--harness2-k",
            "1",
            "--harness2-mode",
            "parallel",
            "--harness2-runs-dir",
            str(runs_dir),
            "--db",
            str(db_path),
            "--json",
        ]
    )
    assert parser is not None
    buf = io.StringIO()
    with redirect_stdout(buf):
        cmd_harness2(args)

    payload = json.loads(buf.getvalue())
    assert payload["ok"] is True
    assert payload["engine"] == "Harness2SecurityHarnessEngine"
    assert payload["scan_profile"] == profile
    assert payload["dropped_count"] == 0
    assert payload["leak_firewall_clean"] is True
    assert Path(payload["target_folder"]).resolve() == sample_repo.resolve()
    assert payload["ledger"]["budget_verified"] is True


def test_cli_harness2_legacy_rfc_mode_preserved(tmp_path: Path) -> None:
    runs_dir = tmp_path / "legacy_rfc_runs"
    db_path = tmp_path / "legacy_rfc.db"
    args = parse_swarm_arguments(
        [
            "harness2",
            "--rfc",
            "9112",
            "--harness2-k",
            "1",
            "--harness2-mode",
            "parallel",
            "--harness2-runs-dir",
            str(runs_dir),
            "--db",
            str(db_path),
        ]
    )
    buf = io.StringIO()
    with redirect_stdout(buf):
        cmd_harness2(args)
    out = buf.getvalue()
    assert "Task ID" in out
    assert "RFC9112" in out
    assert "Verified: True" in out


def test_mcp_run_harness2_security_audit_profiles_and_guards(tmp_path: Path) -> None:
    sample_repo = _make_sample_repo(tmp_path)
    server = TerminatorMCPServer(db_path=str(tmp_path / "mcp_test.db"))
    tool_names = {t["name"] for t in server._get_tool_definitions()}
    assert "run_harness2_security_audit" in tool_names

    dry_runs_dir = tmp_path / "should_not_persist"
    res_dry = server._execute_tool(
        "run_harness2_security_audit",
        {
            "workspace_root": str(tmp_path),
            "folder": str(sample_repo),
            "output_dir": str(dry_runs_dir),
            "runs_dir": str(dry_runs_dir),
            "scan_profile": "general",
            "mode": "parallel",
            "k": 1,
            "dry_run": True,
        },
    )
    assert res_dry["ok"] is True
    assert res_dry["scan_profile"] == "general"
    assert res_dry["hackerone_gates_applied"] is False
    assert res_dry["dropped_count"] == 0
    assert res_dry["dry_run"] is True
    assert res_dry["persisted"] is False
    assert res_dry["library_dir"] is None
    assert not dry_runs_dir.exists()
    assert "formal_papers_audit" in res_dry

    persisted_dir = tmp_path / "persisted_h2"
    res_h1 = server._execute_tool(
        "run_harness2_security_audit",
        {
            "workspace_root": str(tmp_path),
            "repo_path": str(sample_repo),
            "output_dir": str(persisted_dir),
            "runs_dir": str(persisted_dir),
            "scan_profile": "hackerone",
            "mode": "sequential",
            "k": 1,
            "dry_run": False,
        },
    )
    assert res_h1["ok"] is True
    assert res_h1["scan_profile"] == "hackerone"
    assert res_h1["hackerone_gates_applied"] is True
    assert res_h1["dropped_count"] == 0
    assert res_h1["persisted"] is True
    assert res_h1["leak_firewall_clean"] is True
    assert Path(res_h1["library_dir"]).is_dir()

    with pytest.raises(PermissionError):
        server._execute_tool(
            "run_harness2_security_audit",
            {"workspace_root": str(tmp_path), "folder": str(sample_repo), "shell": True},
        )
    with pytest.raises(PermissionError):
        server._execute_tool(
            "run_harness2_security_audit",
            {"workspace_root": str(tmp_path), "folder": str(sample_repo), "command": "echo hi"},
        )
    with pytest.raises(ValueError):
        server._execute_tool(
            "run_harness2_security_audit",
            {"workspace_root": str(tmp_path), "folder": str(sample_repo), "scan_profile": "invalid_profile"},
        )
    with pytest.raises(ValueError):
        server._execute_tool(
            "run_harness2_security_audit",
            {"workspace_root": str(tmp_path), "folder": str(sample_repo), "mode": "invalid_mode"},
        )
    with pytest.raises(ValueError):
        server._execute_tool(
            "run_harness2_security_audit",
            {"workspace_root": str(tmp_path), "folder": str(sample_repo), "k": 5},
        )


@pytest.mark.parametrize("profile", ["general", "hackerone"])
def test_ensemble_orchestrator_harness2_reflection_lossless(tmp_path: Path, profile: str) -> None:
    sample_repo = _make_sample_repo(tmp_path)
    reports_dir = tmp_path / f"reports_{profile}"
    orch = EnsembleOrchestrator(reports_dir=reports_dir)

    raw_findings = [
        {
            "tool_id": "semgrep_native",
            "rule_id": "SEM-PARITY-001",
            "severity": "MEDIUM",
            "title": "Missing middleware check on secondary route",
            "file": str(sample_repo / "app.py"),
            "line": 1,
            "cwe": "CWE-284",
        },
        {
            "tool_id": "z3_proof_oracle",
            "rule_id": "SEM-TOKEN-002",
            "severity": "HIGH",
            "title": "Unbound token signature verification",
            "file": str(sample_repo / "app.py"),
            "line": 2,
            "cwe": "CWE-347",
        },
    ]
    ensemble_run = {
        "target_path": str(sample_repo),
        "scanner_statuses": {},
        "tool_registry": {},
        "findings": raw_findings,
        "total_findings": len(raw_findings),
        "elapsed_sec": 0.01,
    }
    res = orch.finalize_lossless_artifacts(
        all_raw_findings=raw_findings,
        target_root=str(sample_repo),
        ensemble_run=ensemble_run,
        enable_cloudflare_audit=False,
        enable_compliance_map=False,
        scan_profile=profile,
        enable_harness2_reflection=True,
    )

    assert res["scan_profile"] == profile
    assert res["zero_findings_dropped"] is True
    assert res["accounting_proof"]["dropped_count"] == 0
    assert len(res["all_findings"]) == len(raw_findings)

    refl = res["harness2_reflection"]
    assert refl["status"] == "recorded"
    assert refl["recorded"] is True
    assert refl["scan_profile"] == profile
    assert refl["leak_firewall_clean"] is True
    assert Path(refl["library_dir"]).is_dir()
    assert f"{profile}" in str(refl["library_dir"])
