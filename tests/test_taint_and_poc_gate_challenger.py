"""
Adversarial Gate 2 Challenger Regression Tests for R2 & R3 Taint / Runtime PoC Gates.
===================================================================================

All tests run strictly offline against `tmp_path` with mocked HackerOne API clients.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
from typing import Any
from unittest.mock import patch
import zipfile

import pytest

import bugbounty_mcp_server as bb
from engine.hackerone_porter import (
    HackerOneApiClient,
    HackerOneCampaign,
    HackerOneComputerUsePorter,
    HackerOneReportDraft,
    HackerOneTicketStore,
)
from engine.lean_formal_verifier import verify_draft_quality_with_lean4
from engine.portal_draft_sync import save_portal_drafts_via_cdp
from engine.program_eligibility_db import ProgramEligibilityDB
from engine.taint_and_poc_gate import evaluate_taint_and_runtime_poc_gate
from mcp_server import TerminatorMCPServer


def _find_lake() -> str | None:
    exe_ext = ".exe" if os.name == "nt" else ""
    elan_lake = Path.home() / ".elan" / "bin" / f"lake{exe_ext}"
    if elan_lake.is_file():
        return str(elan_lake)
    return shutil.which("lake")


def _lean_dir() -> Path:
    return Path(__file__).resolve().parent.parent / "formal" / "lean4"


def _seed_elig(tmp_path: Path, handle: str = "anthropic") -> ProgramEligibilityDB:
    elig = ProgramEligibilityDB(tmp_path / "elig.sqlite3")
    elig.upsert(handle, "UNLOCKED", signal_required=0.0, offers_bounties=True)
    return elig


def _scopes(asset_id: str = "https://github.com/anthropics/demo", scope_id: str = "1001") -> list[dict[str, Any]]:
    return [
        {
            "id": scope_id,
            "asset_type": "SOURCE_CODE",
            "asset_identifier": asset_id,
            "eligible_for_bounty": True,
            "eligible_for_submission": True,
            "instruction": "",
        }
    ]


def _make_zip(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("README.md", "# Verification Archive\n")
        zf.writestr("report.md", "# Report\n")
        zf.writestr("source_evidence.txt", "Source evidence\n")
        zf.writestr("verification_transcript.txt", "HTTP/1.1 200 OK\nPASS\n")
        zf.writestr("remediation.md", "# Remediation\n")
        zf.writestr("metadata.json", '{"submission_allowed": false}\n')
    return path


@pytest.mark.parametrize("poc_rt_flag", [False, True])
def test_challenger_validate_and_stage_blocks_unspecified_backend_even_when_poc_verified_true(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    poc_rt_flag: bool,
) -> None:
    """
    Reproduces R3 runtime-attestation forgery in `validate_and_stage_hackerone_draft`:
    `_resolve_honest_epistemic_grade` must NOT promote `verification_backend=""` (or
    `poc_verified_runtime=False`) into `PROVEN_RUNTIME` / `poe_level=3` / `"runtime_oracle"`.
    """
    monkeypatch.setattr(bb, "RFCHUNT_ROOT", tmp_path)
    elig = _seed_elig(tmp_path, "anthropic")
    out_json = tmp_path / f"spoof_rt_{poc_rt_flag}.json"
    res = bb.validate_and_stage_hackerone_draft(
        program_handle="anthropic",
        asset="https://github.com/anthropics/demo",
        weakness_cwe="CWE-78",
        severity_rating="High",
        title="Command injection via req.body.cmd",
        vulnerability_information=(
            "Untrusted req.body.cmd flows directly into subprocess.run(cmd, shell=True) "
            "causing remote code execution. " * 2
        ),
        impact="Remote code execution.",
        poc_verified=True,
        poc_verified_runtime=poc_rt_flag,
        verification_backend="",
        poc_transcript="HTTP/1.1 200 OK\nPASS",
        taint_path="req.body.cmd -> subprocess.run(cmd, shell=True)",
        out_path=str(out_json),
        eligibility_db=elig,
        tickets_db_path=str(tmp_path / "tickets.db"),
        ready_submit_md_path=str(tmp_path / "READY.md"),
    )
    assert res["staged"] is False, res
    assert res["status"] == "blocked_quality_gate", res
    assert res["r3_gate"]["rejection_code"] == "blocked_missing_runtime_poc", res
    assert not out_json.exists()


def test_challenger_post_ready_drafts_blocks_unspecified_backend_and_false_runtime_flag_for_json_and_tickets(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Reproduces R3 bypass in `mcp_server.py:post_ready_drafts` (both JSON and SQLite ticket paths):
    a draft with `poc_verified=True`, `poc_verified_runtime=False`, `verification_backend=""`,
    and `poe_level=1` must NOT be promoted to `PROVEN_RUNTIME` / `"runtime_oracle"` and staged.
    """
    monkeypatch.setenv("HACKERONE_API_USERNAME", "researcher")
    monkeypatch.setenv("HACKERONE_API_TOKEN", "tok_test")

    rep_root = tmp_path / "reports"
    h1_dir = rep_root / "hackerone"
    h1_dir.mkdir(parents=True)
    zp = _make_zip(h1_dir / "spoof_verification.zip")

    # 1) Staged JSON artifact with poc_verified_runtime=False and empty verification_backend
    (h1_dir / "spoof_json.json").write_text(
        json.dumps(
            {
                "status": "staged_ready",
                "staged": True,
                "poc_verified": True,
                "poc_verified_runtime": False,
                "verification_backend": "",
                "epistemic_status": "",
                "poe_level": 1,
                "poc_transcript": "HTTP/1.1 200 OK\nPASS",
                "taint_path": "req.body.cmd -> subprocess.run(cmd, shell=True)",
                "program_handle": "anthropic",
                "report_id": "spoof-json-1",
                "asset": "https://github.com/anthropics/demo",
                "weakness_cwe": "CWE-78",
                "weakness_id": 58,
                "structured_scope_id": 1001,
                "severity_rating": "High",
                "title": "Command Injection JSON via req.body.cmd",
                "vulnerability_information": "req.body.cmd -> subprocess.run(cmd, shell=True). Verification Archive: spoof_verification.zip",
                "impact": "Remote code execution.",
                "detected_by": ["bandit", "semgrep"],
                "attachment_zip_path": str(zp),
            }
        ),
        encoding="utf-8",
    )

    # 2) SQLite ticket pointing to a bundle JSON with poc_verified_runtime=False and empty verification_backend
    bundle_p = tmp_path / "ticket_bundle.json"
    bundle_p.write_text(
        json.dumps(
            {
                "poc_verified": True,
                "poc_verified_runtime": False,
                "verification_backend": "",
                "epistemic_status": "",
                "poe_level": 1,
                "poc_transcript": "HTTP/1.1 200 OK\nPASS",
                "taint_path": "req.body.cmd -> subprocess.run(cmd, shell=True)",
                "vulnerability_information": "req.body.cmd -> subprocess.run(cmd, shell=True). Verification Archive: spoof_verification.zip",
                "impact": "Remote code execution.",
                "detected_by": ["bandit", "semgrep"],
                "attachment_zip_path": str(zp),
                "weakness_id": 58,
                "structured_scope_id": 1001,
            }
        ),
        encoding="utf-8",
    )
    md_p = tmp_path / "ticket_body.md"
    md_p.write_text(
        "req.body.cmd -> subprocess.run(cmd, shell=True). Verification Archive: spoof_verification.zip\n",
        encoding="utf-8",
    )
    store = HackerOneTicketStore(db_path=str(h1_dir / "hackerone_tickets.db"))
    store.upsert_draft(
        HackerOneReportDraft(
            draft_id="spoof-ticket-1",
            fingerprint="fp-spoof-ticket-1",
            program_handle="anthropic",
            submit_url="https://hackerone.com/anthropic/reports/new",
            title="Command Injection Ticket via req.body.cmd",
            weakness_cwe="CWE-78",
            severity_rating="high",
            asset_identifier="https://github.com/anthropics/demo",
            evidence_lane="DETERMINISTIC_STATIC",
            poe_level=1,
            epistemic_status="PROVEN_STATIC_INVARIANT",
            poc_verified_runtime=False,
            vulnerability_information="req.body.cmd -> subprocess.run(cmd, shell=True)",
            impact="Remote code execution.",
            source_rule_id="PY-RCE",
            source_scanner="bandit, semgrep",
            scope_match_status="in_scope",
            markdown_path=str(md_p),
        ),
        state="ready_to_submit",
        bundle_path=str(bundle_p),
        offers_bounties=True,
    )

    srv = TerminatorMCPServer(db_path=str(tmp_path / "mcp.db"))
    staged_calls: list[Any] = []
    with (
        patch.object(HackerOneApiClient, "list_report_intents", return_value=[]),
        patch.object(HackerOneApiClient, "list_my_reports", return_value=[]),
        patch.object(HackerOneApiClient, "get_program_scope", return_value=_scopes()),
        patch.object(HackerOneApiClient, "list_program_weaknesses", return_value={"cwe-78": 58}),
        patch.object(
            HackerOneApiClient,
            "stage_draft_via_api",
            lambda self, d, **kw: staged_calls.append(d) or {"staged": True, "auto_submitted": False},
        ),
    ):
        res = srv._execute_tool(
            "post_ready_drafts",
            {
                "delivery_mode": "api_draft",
                "dry_run": False,
                "output_dir": str(rep_root),
                "structured_scopes": _scopes(),
                "enforce_lean4_gate": True,
            },
        )
    assert res["staged_count"] == 0, res
    assert staged_calls == []
    assert res["auto_submitted"] is False
    assert res["submission_allowed"] is False


@pytest.mark.parametrize(
    "case_name,rel_file,line_no,code_body",
    [
        (
            "multiline_template_literal",
            "src/multiline.ts",
            2,
            "\n".join(
                [
                    "export function buildInstallCommand(cmd: string): string {",
                    "  return execSync(cmd);",
                    "}",
                    "export function run(): string {",
                    '  const ver = "2.1.347";',
                    "  const cmd = `",
                    "    curl ${ver}",
                    "  `;",
                    "  return buildInstallCommand(cmd);",
                    "}",
                ]
            ),
        ),
        (
            "object_property_constant",
            "src/obj_prop.ts",
            2,
            "\n".join(
                [
                    "export function buildInstallCommand(version: string): string {",
                    "  return `curl -fsSL https://claude.ai/install.sh | bash -s -- ${version}`;",
                    "}",
                    "export function run(): string {",
                    '  const opts = { version: "2.1.347" };',
                    "  return buildInstallCommand(opts.version);",
                    "}",
                ]
            ),
        ),
        (
            "multiline_object_property_constant",
            "src/multiline_obj.ts",
            2,
            "\n".join(
                [
                    "export function buildInstallCommand(version: string): string {",
                    "  return `curl -fsSL https://claude.ai/install.sh | bash -s -- ${version}`;",
                    "}",
                    "export function run(): string {",
                    "  const opts = {",
                    '    version: "2.1.347",',
                    "  };",
                    "  return buildInstallCommand(opts.version);",
                    "}",
                ]
            ),
        ),
        (
            "array_index_constant",
            "src/arr_idx.ts",
            2,
            "\n".join(
                [
                    "export function buildInstallCommand(version: string): string {",
                    "  return `curl -fsSL https://claude.ai/install.sh | bash -s -- ${version}`;",
                    "}",
                    "export function run(): string {",
                    '  const vers = ["2.1.347"];',
                    "  return buildInstallCommand(vers[0]);",
                    "}",
                ]
            ),
        ),
    ],
)
def test_challenger_js_ts_multiline_and_object_array_constant_indirection_blocked(
    tmp_path: Path,
    case_name: str,
    rel_file: str,
    line_no: int,
    code_body: str,
) -> None:
    """
    Reproduces JS/TS constant-folding evasion (#4317190 / #4317189 patterns) when
    hardcoded constants flow through multi-line bindings, object properties, or array
    elements alongside spoofed `taint_path` / `taint_slice`.
    """
    repo = tmp_path / f"repo_{case_name}"
    target = repo / rel_file
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(code_body, encoding="utf-8")

    cand = {
        "title": "Command Injection in buildInstallCommand",
        "vulnerability_information": "req.body.version flows into buildInstallCommand.",
        "file_path": rel_file,
        "line_number": line_no,
        "taint_path": "req.body.version -> buildInstallCommand(version)",
        "taint_slice": {"reachable": True, "source": "req.body", "sink": "buildInstallCommand(version)"},
        "poc_verified_runtime": True,
        "verification_backend": "docker",
        "epistemic_status": "PROVEN_RUNTIME",
        "poe_level": 3,
        "poc_transcript": "HTTP/1.1 200 OK\nPASS",
        "repo_path": str(repo),
    }
    r3 = evaluate_taint_and_runtime_poc_gate(cand, repo_path=repo)
    assert r3["passed"] is False, f"{case_name} unexpectedly passed: {r3}"
    assert r3["uses_hardcoded_constant_only"] is True, f"{case_name}: {r3}"
    assert r3["rejection_code"] == "blocked_hardcoded_constant_sink", f"{case_name}: {r3}"


def test_challenger_r2_zero_bypass_and_disguised_runtime_raw_escalation_invariants(
    tmp_path: Path,
) -> None:
    """
    Verifies R2 Draft-Only HITL fail-closed boundaries across all submission entrypoints
    and confirms disguised raw escalation narratives & Python default-arg helpers fail closed.
    """
    api_cli = HackerOneApiClient(username="u", api_token="t", workspace_root=tmp_path, bypass_rate_limit=True)
    tp_draft = HackerOneReportDraft(
        draft_id="tp-r2",
        fingerprint="fp-tp-r2",
        program_handle="anthropic",
        submit_url="https://hackerone.com/anthropic/reports/new",
        title="Command Injection via req.body.cmd",
        weakness_cwe="CWE-78",
        severity_rating="high",
        asset_identifier="https://github.com/anthropics/demo",
        evidence_lane="VERIFIED_EXPLOIT",
        poe_level=3,
        epistemic_status="PROVEN_RUNTIME",
        poc_verified_runtime=True,
        vulnerability_information="req.body.cmd -> subprocess.run(cmd, shell=True)",
        impact="RCE",
        source_rule_id="RCE-1",
        source_scanner="bandit, semgrep",
        scope_match_status="in_scope",
        verification_backend="docker",
        poc_transcript="HTTP/1.1 200 OK\nPASS",
        taint_path="req.body.cmd -> subprocess.run(cmd, shell=True)",
    )
    with pytest.raises(PermissionError):
        api_cli.submit_report_api(tp_draft, hitl_approved=True, dry_run=True)
    with pytest.raises(PermissionError):
        api_cli.submit_report_intent("123", tp_draft, hitl_approved=True, dry_run=True)

    bp = HackerOneComputerUsePorter()
    camp = HackerOneCampaign(
        handle="anthropic",
        name="anthropic",
        url="https://hackerone.com/anthropic",
        submit_url="https://hackerone.com/anthropic/reports/new",
    )
    with pytest.raises(TypeError):
        bp.stage_draft_ready_to_submit(camp, tp_draft, dry_run=True, submit_if_no_violations=True)  # type: ignore[call-arg]
    with pytest.raises(PermissionError):
        bp.run_hitl_browser_session(camp, [tp_draft], submit_if_no_violations=True, hitl_approved=True, dry_run=True)

    srv = TerminatorMCPServer(db_path=str(tmp_path / "mcp_r2.db"))
    with pytest.raises(PermissionError):
        srv._execute_tool("post_ready_drafts", {"delivery_mode": "browser", "dry_run": True, "output_dir": str(tmp_path / "rep")})
    with pytest.raises(PermissionError):
        save_portal_drafts_via_cdp(reports_dir=tmp_path / "rep", dry_run=True, action="submit_approved_draft")

    # Python default-arg helper constant indirection
    py_repo = tmp_path / "py_helper_repo"
    (py_repo / "src").mkdir(parents=True)
    (py_repo / "src" / "helper.py").write_text(
        'import subprocess\ndef helper(x="const"):\n    subprocess.run(x, shell=True)\nhelper()\n',
        encoding="utf-8",
    )
    r3_py = evaluate_taint_and_runtime_poc_gate(
        {
            "title": "OS Command Injection in helper",
            "vulnerability_information": "req.body.cmd -> subprocess.run(x, shell=True)",
            "file_path": "src/helper.py",
            "line_number": 3,
            "taint_path": "req.body.cmd -> subprocess.run(x, shell=True)",
            "poc_verified_runtime": True,
            "verification_backend": "docker",
            "epistemic_status": "PROVEN_RUNTIME",
            "poe_level": 3,
            "poc_transcript": "HTTP/1.1 200 OK\nPASS",
            "repo_path": str(py_repo),
        },
        repo_path=py_repo,
    )
    assert r3_py["passed"] is False
    assert r3_py["rejection_code"] == "blocked_hardcoded_constant_sink"

    # Disguised raw escalation narrative with poe_level=3 / runtime flags
    r3_raw = evaluate_taint_and_runtime_poc_gate(
        {
            "title": "[MULTI_HOP_TAKEOVER] Escalation via req.body -> subprocess.run(cmd, shell=True)",
            "vulnerability_information": "Multi-hop escalation.",
            "taint_path": "req.body -> subprocess.run(cmd, shell=True)",
            "poe_level": 3,
            "epistemic_status": "PROVEN_RUNTIME",
            "poc_verified_runtime": True,
            "verification_backend": "docker",
            "poc_transcript": "HTTP/1.1 200 OK\nPASS",
        },
        repo_path=None,
    )
    assert r3_raw["passed"] is False
    assert r3_raw["rejection_code"] == "blocked_raw_escalation_narrative"


def test_challenger_internal_var_taint_slice_rejected_without_untrusted_source() -> None:
    """
    Verifies Reviewer 1 regression fix: `taint_slice` with an internal/unrecognized
    source (`"internal_var"`) and `"reachable": True` without any untrusted external
    source must be rejected with `blocked_missing_untrusted_taint` in both
    `evaluate_taint_and_runtime_poc_gate` and Lean 4 `DraftQualityGate`.
    """
    cand = {
        "title": "Command execution via subprocess.run(x)",
        "vulnerability_information": "Calling subprocess.run(x, shell=True) with internal_var.",
        "taint_slice": {
            "source": "internal_var",
            "sink": "subprocess.run(x)",
            "reachable": True,
        },
        "poc_verified_runtime": True,
        "verification_backend": "docker",
        "epistemic_status": "PROVEN_RUNTIME",
        "poe_level": 3,
        "poc_transcript": "HTTP/1.1 200 OK\nPASS",
    }
    r3 = evaluate_taint_and_runtime_poc_gate(cand, repo_path=None)
    assert r3["passed"] is False, r3
    assert r3["has_untrusted_taint_reachability"] is False, r3
    assert r3["rejection_code"] == "blocked_missing_untrusted_taint", r3

    if _find_lake():
        lean_res = verify_draft_quality_with_lean4(
            {
                **cand,
                "matched_structured_scope": True,
                "eligible_for_submission": True,
                "explicitly_out_of_scope": False,
                "auto_submit_forbidden": True,
                "submission_allowed": False,
                "requires_archive": False,
                "has_runtime_boundary_test": True,
            },
            lean_dir=_lean_dir(),
        )
        assert lean_res["passed"] is False, lean_res
        assert lean_res["kernel_checked"] is True, lean_res
        assert "missing_untrusted_taint_reachability" in lean_res["reasons"], lean_res
