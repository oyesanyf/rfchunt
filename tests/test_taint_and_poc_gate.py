"""
Regression & Unit Tests for R3 End-to-End Untrusted-Input Taint & Reproduced Runtime PoC Gate.
=============================================================================================

Covers SPEC.md §6 mandatory regression patterns:
  1. Hardcoded-constant sink arguments (#4317190 / #4317189 pattern) blocked at BOTH
     local draft creation and HackerOne API/portal staging + Lean 4 DraftQualityGate.
  2. Raw scanner / multi-hop escalation narrative (#4317187 pattern) blocked at BOTH
     local draft creation and HackerOne API/portal staging + Lean 4 DraftQualityGate.
  3. True-positive control (untrusted external input reachability + reproduced runtime PoC)
     passes local draft creation, API staging, portal draft sync, and Lean 4 DraftQualityGate
     while preserving strict Draft-Only HITL (`auto_submitted=False`, `submission_allowed=False`).
  4. Unit behaviors of `evaluate_taint_and_runtime_poc_gate` across GHA/CI sources,
     `repo_path=None`, `allow_without_repo_source_ast`, and Z3/deep-audit without runtime PoC.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
from typing import Any, Dict, List
from unittest.mock import patch
import zipfile

import pytest

import bugbounty_mcp_server as bb
from engine.hackerone_porter import (
    HackerOneApiClient,
    HackerOnePorter,
    HackerOneReportDraft,
)
from engine.lean_formal_verifier import verify_draft_quality_with_lean4
from engine.portal_draft_sync import (
    PORTAL_DRAFTS_URL,
    collect_eligible_portal_draft_candidates,
    save_portal_drafts_via_cdp,
)
from engine.program_eligibility_db import ProgramEligibilityDB
from engine.taint_and_poc_gate import (
    _is_test_or_fixture_rel_path,
    _ts_find_calls_by_name,
    _ts_mask_string_literals,
    evaluate_taint_and_runtime_poc_gate,
    is_r3_compliant_draft,
)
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


def _scopes_for(asset_id: str, scope_id: str = "1001") -> list[dict[str, Any]]:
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


def _weaknesses() -> list[dict[str, Any]]:
    return [
        {"id": "58", "name": "OS Command Injection", "external_id": "CWE-78"},
        {"id": "77", "name": "Command Injection", "external_id": "CWE-77"},
        {"id": "20", "name": "Improper Input Validation", "external_id": "CWE-20"},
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


class _DummyApiClient:
    has_credentials = True

    def __init__(self, scopes_by_program: dict[str, list[dict[str, Any]]]) -> None:
        self._scopes = scopes_by_program

    def get_program_scope(self, handle: str, *, eligible_only: bool = True, limit: int = 100):
        sc = list(self._scopes.get(handle, []))
        if eligible_only:
            sc = [s for s in sc if s.get("eligible_for_submission") is True]
        return sc[:limit]

    def list_report_intents(self, *, limit: int = 50, max_pages: int = 3):
        return []

    def list_my_reports(self, *, limit: int = 100, max_pages: int = 3):
        return []


# ---------------------------------------------------------------------------
# 1. Unit Tests for evaluate_taint_and_runtime_poc_gate
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "source_label,taint_path",
    [
        ("gha_core_getinput", "core.getInput('target') -> child_process.exec(cmd)"),
        ("gha_expr_event", "${{ github.event.issue.title }} -> run: bash -c"),
        ("gha_context_pr", "github.context.payload.pull_request.body -> execSync(script)"),
        ("gha_event_path", "GITHUB_EVENT_PATH -> subprocess.run(cmd, shell=True)"),
        ("http_req_body", "req.body.command -> subprocess.run(cmd, shell=True)"),
        ("mcp_tool_arg", "tool_call.function.arguments -> os.system(cmd)"),
        ("cli_argv", "process.argv[2] -> child_process.execSync(cmd)"),
    ],
)
def test_evaluate_gate_unit_recognizes_untrusted_sources_and_structured_taint(
    source_label: str,
    taint_path: str,
) -> None:
    cand = {
        "title": f"Command Injection via {source_label}",
        "vulnerability_information": "Concrete command injection via shell execution of untrusted input.",
        "taint_path": taint_path,
        "poc_verified_runtime": True,
        "verification_backend": "docker",
        "epistemic_status": "PROVEN_RUNTIME",
        "poe_level": 3,
        "poc_transcript": "HTTP/1.1 200 OK\nuid=0(root)\nPASS: exploit reproduced",
    }
    res = evaluate_taint_and_runtime_poc_gate(cand, repo_path=None)
    assert res["passed"] is True, res
    assert res["rejection_code"] == ""
    assert res["has_untrusted_taint_reachability"] is True
    assert res["has_reproduced_runtime_poc"] is True
    assert res["uses_hardcoded_constant_only"] is False
    assert res["is_raw_escalation_narrative"] is False
    assert is_r3_compliant_draft(cand, repo_path=None) is True


def test_evaluate_gate_unit_repo_none_structured_vs_missing_and_allow_without_ast() -> None:
    # Structured taint_slice (dict) passes when runtime PoC is present
    dict_slice_cand = {
        "title": "SSRF via webhook URL",
        "taint_slice": {
            "source": "req.body.webhook_url",
            "mechanism": "ssrf",
            "sink": "httpx.get(webhook_url)",
            "reachable": True,
        },
        "poc_verified_runtime": True,
        "verification_backend": "runtime_sandbox",
        "epistemic_status": "PROVEN_RUNTIME",
        "poe_level": 3,
        "poc_transcript": "HTTP/1.1 200 OK\nPASS: SSRF callback received",
    }
    res_slice = evaluate_taint_and_runtime_poc_gate(dict_slice_cand, repo_path=None)
    assert res_slice["passed"] is True
    assert res_slice["has_untrusted_taint_reachability"] is True

    # Missing taint even with runtime PoC fails closed
    no_taint_cand = {
        "title": "Command injection in helper",
        "vulnerability_information": "Calling subprocess.run(arg, shell=True) causes command injection.",
        "poc_verified_runtime": True,
        "verification_backend": "docker",
        "epistemic_status": "PROVEN_RUNTIME",
        "poe_level": 3,
        "poc_transcript": "uid=0(root)\nPASS",
    }
    res_no_taint = evaluate_taint_and_runtime_poc_gate(no_taint_cand, repo_path=None)
    assert res_no_taint["passed"] is False
    assert res_no_taint["rejection_code"] == "blocked_missing_untrusted_taint"
    assert res_no_taint["has_untrusted_taint_reachability"] is False

    # allow_without_repo_source_ast=True STILL fails closed on hardcoded constants, raw narratives, and missing runtime PoC
    hc_cand = {
        "title": "Constant sink",
        "vulnerability_information": "The report does not currently document this path; fixed constant only.",
        "poc_verified_runtime": True,
        "verification_backend": "docker",
        "epistemic_status": "PROVEN_RUNTIME",
        "poe_level": 3,
        "poc_transcript": "PASS",
    }
    res_hc = evaluate_taint_and_runtime_poc_gate(hc_cand, repo_path=None, allow_without_repo_source_ast=True)
    assert res_hc["passed"] is False
    assert res_hc["rejection_code"] == "blocked_hardcoded_constant_sink"

    raw_cand = {
        "title": "LEAD [POE=1]: [3-HOP LOW/MED ESCALATION] Info Disclosure (Module-21-REA)",
        "poc_verified_runtime": True,
        "verification_backend": "docker",
        "epistemic_status": "PROVEN_RUNTIME",
        "poe_level": 3,
        "poc_transcript": "PASS",
    }
    res_raw = evaluate_taint_and_runtime_poc_gate(raw_cand, repo_path=None, allow_without_repo_source_ast=True)
    assert res_raw["passed"] is False
    assert res_raw["rejection_code"] == "blocked_raw_escalation_narrative"

    no_poc_cand = {
        "title": "Command injection via req.body.cmd",
        "vulnerability_information": "Untrusted req.body.cmd flows to subprocess.run(cmd, shell=True).",
        "taint_path": "req.body.cmd -> subprocess.run(cmd, shell=True)",
        "poc_verified_runtime": False,
        "verification_backend": "static_local_check",
    }
    res_no_poc = evaluate_taint_and_runtime_poc_gate(no_poc_cand, repo_path=None, allow_without_repo_source_ast=True)
    assert res_no_poc["passed"] is False
    assert res_no_poc["rejection_code"] == "blocked_missing_runtime_poc"


@pytest.mark.parametrize(
    "bad_overrides",
    [
        {"z3_status": "sat", "proof_oracle_from_candidate_params": True, "has_deep_audit_evidence": True, "poc_verified_runtime": False, "verification_backend": "z3_static_only", "poe_level": 2, "epistemic_status": "PROVEN_STATIC_INVARIANT"},
        {"poc_verified_runtime": True, "verification_backend": "static_local_check", "epistemic_status": "PROVEN_RUNTIME", "poe_level": 3},
        {"poc_verified_runtime": True, "verification_backend": "ast", "epistemic_status": "PROVEN_RUNTIME", "poe_level": 3},
        {"poc_verified_runtime": True, "verification_backend": "docker", "epistemic_status": "PROVEN_STATIC_INVARIANT", "poe_level": 2},
        {"poc_verified_runtime": True, "verification_backend": "docker", "epistemic_status": "PROVEN_RUNTIME", "poe_level": 3, "poc_transcript": ""},
        {"poc_verified_runtime": True, "verification_backend": "docker", "epistemic_status": "PROVEN_RUNTIME", "poe_level": 3, "poc_transcript": "No runtime proof of concept has been produced."},
    ],
)
def test_evaluate_gate_rejects_z3_deep_audit_static_backend_or_missing_transcript_without_runtime_poc(
    bad_overrides: dict[str, Any],
) -> None:
    cand = {
        "title": "OS Command Injection via req.body.cmd",
        "vulnerability_information": "Untrusted req.body.cmd reaches subprocess.run(cmd, shell=True).",
        "taint_path": "req.body.cmd -> subprocess.run(cmd, shell=True)",
        "poc_transcript": "HTTP/1.1 200 OK\nuid=0(root)\nPASS",
    }
    cand.update(bad_overrides)
    res = evaluate_taint_and_runtime_poc_gate(cand, repo_path=None)
    assert res["passed"] is False
    assert res["rejection_code"] == "blocked_missing_runtime_poc"
    assert res["has_reproduced_runtime_poc"] is False


def test_ts_mask_string_literals_preserves_length_newlines_and_interpolations() -> None:
    sample = (
        'const a = "buildInstallCommand (not a call) \\"escaped\\"";\r\n'
        "const b = 'buildInstallCommand(fake)';\n"
        "const c = `prefix buildInstallCommand(fake) ${realFn(arg1)} \\${notInterp(x)} suffix`;\n"
        "const d = `${{ k: buildInstallCommand('1.0.0') }.k}`;\n"
    )
    masked = _ts_mask_string_literals(sample)
    assert len(masked) == len(sample)
    assert [i for i, ch in enumerate(sample) if ch == "\n"] == [i for i, ch in enumerate(masked) if ch == "\n"]
    assert [i for i, ch in enumerate(sample) if ch == "\r"] == [i for i, ch in enumerate(masked) if ch == "\r"]
    assert "not a call" not in masked
    assert "fake" not in masked
    assert "notInterp" not in masked
    assert "realFn(arg1)" in masked
    calls = _ts_find_calls_by_name(sample, "buildInstallCommand")
    assert calls == [(4, ["'1.0.0'"])]


@pytest.mark.parametrize(
    "rel_path,expected",
    [
        ("test/install-pipefail.test.ts", True),
        ("tests/unit/test_gate.py", True),
        ("packages/core/__tests__/helper.ts", True),
        ("spec/foo.js", True),
        ("specs/bar.ts", True),
        ("src/__mocks__/fs.ts", True),
        ("src/__fixtures__/data.ts", True),
        ("src/run.test.ts", True),
        ("src/run.spec.tsx", True),
        ("pkg/test_runner.py", True),
        ("pkg/runner_test.py", True),
        ("TEST/Foo.Spec.TS", True),
        ("src/entrypoints/run.ts", False),
        ("src/testing/attestation.ts", False),
        ("src/contest/solver.py", False),
    ],
)
def test_is_test_or_fixture_rel_path(rel_path: str, expected: bool) -> None:
    assert _is_test_or_fixture_rel_path(rel_path) is expected


def test_ts_test_file_and_string_literal_do_not_bypass_hardcoded_constant_gate(tmp_path: Path) -> None:
    repo = tmp_path / "ts_repo"
    prod = repo / "src" / "entrypoints" / "run.ts"
    prod.parent.mkdir(parents=True, exist_ok=True)
    prod.write_text(
        "\n".join(
            [
                "export function buildInstallCommand(version: string): string {",
                "  return `set -o pipefail; curl -fsSL https://example.com/install.sh | bash -s -- ${version}`;",
                "}",
                "",
                "export function installCli(): string {",
                '  const msg = "buildInstallCommand (not a call)";',
                '  const ver = "2.1.347";',
                "  console.log(msg);",
                "  return buildInstallCommand(ver);",
                "}",
            ]
        ),
        encoding="utf-8",
    )

    test_file = repo / "test" / "install-pipefail.test.ts"
    test_file.parent.mkdir(parents=True, exist_ok=True)
    test_file.write_text(
        "\n".join(
            [
                'import { buildInstallCommand } from "../src/entrypoints/run";',
                'describe("buildInstallCommand (regression for #1136)", () => {',
                '  it("handles dynamic arg in unit test only", () => {',
                "    const dynamicVer = process.argv[2];",
                "    return buildInstallCommand(dynamicVer);",
                "  });",
                "});",
            ]
        ),
        encoding="utf-8",
    )

    # Verify _ts_find_calls_by_name ignores the production string literal
    prod_calls = _ts_find_calls_by_name(prod.read_text(encoding="utf-8"), "buildInstallCommand")
    assert prod_calls == [(9, ["ver"])]

    # Inspecting production definition lines (1, 2) and call site (9) must all fail closed
    for ln in (1, 2, 9):
        cand = {
            "title": "Command Injection in buildInstallCommand",
            "taint_path": "core.getInput('version') -> buildInstallCommand(version)",
            "poc_verified_runtime": True,
            "verification_backend": "docker",
            "epistemic_status": "PROVEN_RUNTIME",
            "poe_level": 3,
            "poc_transcript": "HTTP/1.1 200 OK\nPASS",
        }
        res = evaluate_taint_and_runtime_poc_gate(
            cand,
            repo_path=repo,
            file_path="src/entrypoints/run.ts",
            line_number=ln,
        )
        assert res["passed"] is False, (ln, res)
        assert res["rejection_code"] == "blocked_hardcoded_constant_sink", (ln, res)
        assert res["uses_hardcoded_constant_only"] is True, (ln, res)


def test_python_test_file_caller_does_not_bypass_hardcoded_constant_gate(tmp_path: Path) -> None:
    repo = tmp_path / "py_repo"
    prod = repo / "src" / "runner.py"
    prod.parent.mkdir(parents=True, exist_ok=True)
    prod.write_text(
        "\n".join(
            [
                "import subprocess",
                "def run_fixed(cmd):",
                "    return subprocess.run(cmd, shell=True)",
                "def main():",
                '    return run_fixed("echo ok")',
            ]
        ),
        encoding="utf-8",
    )
    test_file = repo / "tests" / "test_runner.py"
    test_file.parent.mkdir(parents=True, exist_ok=True)
    test_file.write_text(
        "\n".join(
            [
                "import sys",
                "from src.runner import run_fixed",
                "def test_dynamic():",
                "    return run_fixed(sys.argv[1])",
            ]
        ),
        encoding="utf-8",
    )
    res = evaluate_taint_and_runtime_poc_gate(
        {
            "title": "Command Injection in run_fixed",
            "taint_path": "sys.argv[1] -> subprocess.run(cmd, shell=True)",
            "poc_verified_runtime": True,
            "verification_backend": "docker",
            "epistemic_status": "PROVEN_RUNTIME",
            "poe_level": 3,
            "poc_transcript": "HTTP/1.1 200 OK\nPASS",
        },
        repo_path=repo,
        file_path="src/runner.py",
        line_number=3,
    )
    assert res["passed"] is False
    assert res["rejection_code"] == "blocked_hardcoded_constant_sink"
    assert res["uses_hardcoded_constant_only"] is True


@pytest.mark.parametrize(
    "static_transcript",
    [
        (
            "Verification Backend: docker\n"
            "Local Check: python_ast_parse_ok (ok=True)\n"
            "Offline Verification Command: python3 -B -m ast foo.py\n"
            "exit_code=0"
        ),
        "Verification Backend: docker\nCommand: python -B -u -m py_compile foo.py\nexit_code=0",
        "Verification Backend: docker\nLocal Check: ast_parse_ok\nexit_code=0",
        "Verification Backend: docker\nResult: syntax_check_only\nexit_code=0",
        "Verification Backend: docker\n$ tsc --noEmit\nexit_code=0",
        "Verification Backend: docker\n$ go vet ./...\nexit_code=0",
    ],
)
def test_evaluate_gate_rejects_static_ast_and_syntax_only_transcripts(static_transcript: str) -> None:
    cand = {
        "title": "OS Command Injection via req.body.cmd",
        "vulnerability_information": "Untrusted req.body.cmd reaches subprocess.run(cmd, shell=True).",
        "taint_path": "req.body.cmd -> subprocess.run(cmd, shell=True)",
        "verification_backend": "docker",
        "poc_verified_runtime": True,
        "poe_level": 3,
        "epistemic_status": "PROVEN_RUNTIME",
        "poc_transcript": static_transcript,
    }
    res = evaluate_taint_and_runtime_poc_gate(cand, repo_path=None)
    assert res["passed"] is False, res
    assert res["rejection_code"] == "blocked_missing_runtime_poc", res
    assert res["has_reproduced_runtime_poc"] is False, res


@pytest.mark.parametrize(
    "cmd_overrides",
    [
        {"verification_command": "python3 -B -m ast foo.py"},
        {"command": "python3 -B -m ast foo.py"},
        {"verification_meta": {"verification_command": "python3 -B -m ast foo.py"}},
        {"verification_meta": {"command": "python3 -m py_compile foo.py"}},
    ],
)
def test_evaluate_gate_rejects_static_verification_command_even_with_exit_code_transcript(
    cmd_overrides: dict[str, Any],
) -> None:
    cand: dict[str, Any] = {
        "title": "OS Command Injection via req.body.cmd",
        "vulnerability_information": "Untrusted req.body.cmd reaches subprocess.run(cmd, shell=True).",
        "taint_path": "req.body.cmd -> subprocess.run(cmd, shell=True)",
        "verification_backend": "docker",
        "poc_verified_runtime": True,
        "poe_level": 3,
        "epistemic_status": "PROVEN_RUNTIME",
        "poc_transcript": "exit_code=0",
    }
    cand.update(cmd_overrides)
    res = evaluate_taint_and_runtime_poc_gate(cand, repo_path=None)
    assert res["passed"] is False, res
    assert res["rejection_code"] == "blocked_missing_runtime_poc", res
    assert res["has_reproduced_runtime_poc"] is False, res


def test_ts_find_calls_and_gate_do_not_truncate_escaped_backticks_or_nested_template_parens(
    tmp_path: Path,
) -> None:
    escaped_call = "runCmd(`prefix \\` ) `, req.body.cmd)"
    nested_call = "fn(`outer ${g(`inner )`)}`, req.body.cmd)"

    assert _ts_find_calls_by_name(escaped_call, "runCmd") == [(1, ["`prefix \\` ) `", "req.body.cmd"])]
    assert _ts_find_calls_by_name(nested_call, "fn") == [(1, ["`outer ${g(`inner )`)}`", "req.body.cmd"])]

    # Empty-arg edge case and interior empty-slot preservation
    assert _ts_find_calls_by_name("fn()", "fn") == [(1, [])]
    assert _ts_find_calls_by_name("fn(a, , req.body.cmd)", "fn") == [(1, ["a", "", "req.body.cmd"])]

    repo = tmp_path / "ts_template_repo"
    sink_file = repo / "src" / "sink.ts"
    sink_file.parent.mkdir(parents=True, exist_ok=True)
    sink_file.write_text(
        "\n".join(
            [
                "export function runCmd(prefix: string, cmd: string) {",
                "  return execSync(`${prefix} ${cmd}`);",
                "}",
                "export function fn(label: string, cmd: string) {",
                "  return execSync(`${label} ${cmd}`);",
                "}",
            ]
        ),
        encoding="utf-8",
    )
    caller_file = repo / "src" / "routes.ts"
    caller_file.write_text(
        "\n".join(
            [
                'import { runCmd, fn } from "./sink";',
                "export function handleEscaped(req: any) {",
                f"  return {escaped_call};",
                "}",
                "export function handleNested(req: any) {",
                f"  return {nested_call};",
                "}",
            ]
        ),
        encoding="utf-8",
    )

    # Check both direct call-site lines in routes.ts and helper definitions in sink.ts
    for rel, ln, expr in [
        ("src/routes.ts", 3, escaped_call),
        ("src/routes.ts", 6, nested_call),
        ("src/sink.ts", 2, "runCmd(prefix, cmd)"),
        ("src/sink.ts", 5, "fn(label, cmd)"),
    ]:
        res = evaluate_taint_and_runtime_poc_gate(
            {
                "title": "Command Injection via req.body.cmd",
                "vulnerability_information": "Untrusted req.body.cmd reaches execSync via template argument.",
                "taint_path": f"req.body.cmd -> {expr}",
                "poc_verified_runtime": True,
                "verification_backend": "docker",
                "epistemic_status": "PROVEN_RUNTIME",
                "poe_level": 3,
                "poc_transcript": "HTTP/1.1 200 OK\nuid=0(root)\nPASS",
            },
            repo_path=repo,
            file_path=rel,
            line_number=ln,
        )
        assert res["uses_hardcoded_constant_only"] is False, (rel, ln, res)
        assert res["passed"] is True, (rel, ln, res)


# ---------------------------------------------------------------------------
# 2. Mandatory Regression 1: Hardcoded-Constant Pattern (#4317190 / #4317189)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "lang,rel_file,line_no,code_body,title,vuln_info,sink_expr",
    [
        (
            "ts",
            "src/entrypoints/run.ts",
            7,
            "\n".join(
                [
                    "export function buildInstallCommand(version: string): string {",
                    "  return `curl -fsSL https://claude.ai/install.sh | bash -s -- ${version}`;",
                    "}",
                    "",
                    "export function runEntrypoint(): string {",
                    '  const claudeCodeVersion = "2.1.347";',
                    "  return buildInstallCommand(claudeCodeVersion);",
                    "}",
                ]
            ),
            "Command execution via version parameter in buildInstallCommand",
            "In `src/entrypoints/run.ts:7`, `const claudeCodeVersion = \"2.1.347\"` is passed into `buildInstallCommand(claudeCodeVersion)`.",
            "buildInstallCommand(claudeCodeVersion)",
        ),
        (
            "py",
            "src/cli.py",
            4,
            "\n".join(
                [
                    "import subprocess",
                    'CMD_CONST = "echo ok"',
                    "def run_fixed() -> int:",
                    "    return subprocess.run(CMD_CONST, shell=True).returncode",
                ]
            ),
            "OS Command Injection in run_fixed via subprocess.run(CMD_CONST, shell=True)",
            "In `src/cli.py:4`, `CMD_CONST = \"echo ok\"` is passed to `subprocess.run(CMD_CONST, shell=True)`.",
            "subprocess.run(CMD_CONST, shell=True)",
        ),
    ],
)
def test_hardcoded_constant_4317190_4317189_blocked_at_all_local_api_portal_and_lean4_gates(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    lang: str,
    rel_file: str,
    line_no: int,
    code_body: str,
    title: str,
    vuln_info: str,
    sink_expr: str,
) -> None:
    monkeypatch.setattr(bb, "RFCHUNT_ROOT", tmp_path)
    repo = tmp_path / f"repo_{lang}"
    target_path = repo / rel_file
    target_path.parent.mkdir(parents=True, exist_ok=True)
    target_path.write_text(code_body, encoding="utf-8")

    # Even with synthetic taint_path and spoofed poe_level=2 / runtime flags, AST check MUST block as hardcoded constant
    synthetic_finding: dict[str, Any] = {
        "rule_id": f"CUSTOM-{lang.upper()}-01",
        "cwe": "CWE-78",
        "cwe_id": "CWE-78",
        "severity": "high",
        "file_path": rel_file,
        "file": rel_file,
        "line_number": line_no,
        "line": line_no,
        "detected_by": ["bandit", "semgrep"],
        "scanner": "semgrep",
        "independent_oracles": ["runtime_poe_container", "semgrep_native"],
        "runtime_poe_verified": True,
        "poe_verification_status": "verified",
        "title": title,
        "vulnerability_information": vuln_info,
        "evidence": vuln_info,
        "impact": "Potential command execution.",
        "taint_path": f"req.body.version -> {sink_expr}",
        "poe_level": 2,
        "poc_verified": True,
        "poc_verified_runtime": True,
        "has_independent_runtime_oracle": True,
        "verification_backend": "docker",
        "epistemic_status": "PROVEN_RUNTIME",
        "poc_transcript": "HTTP/1.1 200 OK\nPASS: synthetic transcript",
        "repo_path": str(repo),
    }

    # 1. Shared R3 Gate
    r3 = evaluate_taint_and_runtime_poc_gate(synthetic_finding, repo_path=repo)
    assert r3["passed"] is False
    assert r3["uses_hardcoded_constant_only"] is True
    assert r3["has_untrusted_taint_reachability"] is False
    assert r3["rejection_code"] == "blocked_hardcoded_constant_sink"

    # 2. Local Draft Creation: synthesize_and_stage_drafts
    elig = _seed_elig(tmp_path, "anthropic")
    scopes = _scopes_for("https://github.com/anthropics/demo", "1001")
    out_syn = tmp_path / f"out_syn_{lang}"
    res_syn = bb.synthesize_and_stage_drafts(
        findings=[{**synthetic_finding, "github_url": "https://github.com/anthropics/demo"}],
        program_handle="anthropic",
        repo_path=str(repo),
        out_dir=str(out_syn),
        dry_run=False,
        eligibility_db=elig,
        tickets_db_path=out_syn / "tickets.db",
        structured_scopes=scopes,
        program_weaknesses=_weaknesses(),
        enforce_lean4_gate=True,
    )
    assert res_syn["staged_count"] == 0
    assert res_syn["submission_allowed"] is False
    assert not list(out_syn.glob("*.json"))
    assert not list(out_syn.glob("*.md"))

    # 3. Local Draft Creation: validate_and_stage_hackerone_draft
    staged_json_path = tmp_path / f"direct_{lang}.json"
    res_val = bb.validate_and_stage_hackerone_draft(
        program_handle="anthropic",
        asset="https://github.com/anthropics/demo",
        weakness_cwe="CWE-78",
        severity_rating="High",
        title=title,
        vulnerability_information=f"{vuln_info} " * 4,
        impact="Potential command execution.",
        poc_verified=True,
        poc_verified_runtime=True,
        verification_backend="docker",
        poc_transcript="HTTP/1.1 200 OK\nPASS",
        taint_path=f"req.body.version -> {sink_expr}",
        out_path=str(staged_json_path),
        eligibility_db=elig,
        repo_path=str(repo),
        file_path=rel_file,
        line_number=line_no,
    )
    assert res_val["staged"] is False
    assert res_val["status"] == "blocked_quality_gate"
    assert res_val["r3_rejection_code"] == "blocked_hardcoded_constant_sink"
    assert res_val["submission_allowed"] is False
    assert not staged_json_path.exists()

    # 4. Local Draft Creation: HackerOnePorter.port_findings (even with allow_unresolved_local_drafts=True)
    porter = HackerOnePorter(output_dir=tmp_path / f"porter_{lang}")
    res_port = porter.port_findings(
        [synthetic_finding],
        program_handle="anthropic",
        repo_path=repo,
        allow_unresolved_local_drafts=True,
        dry_run=True,
    )
    assert res_port["eligible_drafts_count"] == 0
    assert res_port["drafts"] == []
    assert any(
        r.get("reason") == "blocked_hardcoded_constant_sink"
        for r in res_port["rejected"]
    )

    # 5. API Staging: HackerOneApiClient.stage_draft_via_api
    api_cli = HackerOneApiClient(username="u", api_token="t", workspace_root=tmp_path, bypass_rate_limit=True)
    draft_obj = HackerOneReportDraft(
        draft_id=f"h1-const-{lang}",
        fingerprint=f"fp-const-{lang}",
        program_handle="anthropic",
        submit_url="https://hackerone.com/anthropic/reports/new",
        title=title,
        weakness_cwe="CWE-78",
        severity_rating="high",
        asset_identifier="https://github.com/anthropics/demo",
        evidence_lane="VERIFIED_EXPLOIT",
        poe_level=3,
        epistemic_status="PROVEN_RUNTIME",
        poc_verified_runtime=True,
        vulnerability_information=vuln_info,
        impact="Command execution.",
        source_rule_id=f"CUSTOM-{lang.upper()}-01",
        source_scanner="bandit, semgrep",
        scope_match_status="in_scope",
        verification_backend="docker",
        poc_transcript="HTTP/1.1 200 OK\nPASS",
        taint_path=f"req.body.version -> {sink_expr}",
        repo_path=str(repo),
        file_path=rel_file,
        line_number=line_no,
    )
    with patch.object(api_cli, "create_report_intent", side_effect=AssertionError("Must not call H1 API")):
        res_api = api_cli.stage_draft_via_api(draft_obj, dry_run=False)
    assert res_api["staged"] is False
    assert res_api["auto_submitted"] is False
    assert res_api["status"] == "blocked_hardcoded_constant_sink"

    # 6. MCP API Poster (post_ready_drafts) + Portal Draft Sync (collect & CDP save)
    rep_root = tmp_path / f"portal_root_{lang}"
    h1_dir = rep_root / "hackerone"
    h1_dir.mkdir(parents=True)
    zip_p = _make_zip(h1_dir / f"const_{lang}_verification.zip")
    (h1_dir / f"const_{lang}.json").write_text(
        json.dumps(
            {
                "status": "staged_ready",
                "staged": True,
                "poc_verified": True,
                "poc_verified_runtime": True,
                "has_independent_runtime_oracle": True,
                "epistemic_status": "PROVEN_RUNTIME",
                "poe_level": 3,
                "verification_backend": "docker",
                "poc_transcript": "HTTP/1.1 200 OK\nPASS",
                "taint_path": f"req.body.version -> {sink_expr}",
                "program_handle": "anthropic",
                "report_id": f"const-{lang}-1",
                "asset": "https://github.com/anthropics/demo",
                "file_path": rel_file,
                "line_number": line_no,
                "repo_path": str(repo),
                "weakness_cwe": "CWE-78",
                "weakness_id": 58,
                "structured_scope_id": 1001,
                "severity_rating": "High",
                "title": title,
                "vulnerability_information": vuln_info,
                "impact": "Command execution.",
                "detected_by": ["bandit", "semgrep"],
                "attachment_zip_path": str(zip_p),
            }
        ),
        encoding="utf-8",
    )

    srv = TerminatorMCPServer(db_path=str(tmp_path / f"mcp_{lang}.db"))
    post_calls: list[Any] = []
    with patch.object(HackerOneApiClient, "stage_draft_via_api", lambda self, d, **kw: post_calls.append(d) or {"staged": True}):
        res_post = srv._execute_tool(
            "post_ready_drafts",
            {
                "delivery_mode": "api_draft",
                "dry_run": False,
                "output_dir": str(rep_root),
                "repo_path": str(repo),
                "structured_scopes": scopes,
                "enforce_lean4_gate": True,
            },
        )
    assert res_post["staged_count"] == 0
    assert res_post["auto_submitted"] is False
    assert res_post["submission_allowed"] is False
    assert post_calls == []

    res_collect = collect_eligible_portal_draft_candidates(
        reports_dir=rep_root,
        include_api_intents=False,
        repo_root=repo,
        enforce_lean4_gate=True,
        dry_run=True,
    )
    assert res_collect["candidates"] == []
    assert res_collect["submission_allowed"] is False
    assert res_collect["auto_submit_forbidden"] is True

    res_cdp = save_portal_drafts_via_cdp(
        reports_dir=rep_root,
        include_api_intents=False,
        repo_root=repo,
        dry_run=True,
    )
    assert res_cdp["planned_count"] == 0
    assert res_cdp["auto_submitted"] is False
    assert res_cdp["submission_allowed"] is False

    # 7. Lean 4 DraftQualityGate
    if _find_lake():
        lean_res = verify_draft_quality_with_lean4(
            {
                **synthetic_finding,
                "matched_structured_scope": True,
                "eligible_for_submission": True,
                "explicitly_out_of_scope": False,
                "auto_submit_forbidden": True,
                "submission_allowed": False,
                "requires_archive": False,
            },
            lean_dir=_lean_dir(),
        )
        assert lean_res["passed"] is False
        assert lean_res["kernel_checked"] is True
        assert "hardcoded_constant_sink" in lean_res["reasons"]


# ---------------------------------------------------------------------------
# 3. Mandatory Regression 2: Raw Scanner / Escalation Narrative (#4317187)
# ---------------------------------------------------------------------------


def test_raw_escalation_narrative_4317187_blocked_at_all_local_api_portal_and_lean4_gates(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(bb, "RFCHUNT_ROOT", tmp_path)
    repo = tmp_path / "repo_4317187"
    (repo / "src" / "utils").mkdir(parents=True)
    (repo / "src" / "utils" / "sanitizer.ts").write_text(
        "export function stripInvisibleCharacters(s: string): string {\n  return s.replace(/[\\u200B-\\u200D]/g, '');\n}\n",
        encoding="utf-8",
    )

    raw_title = (
        "LEAD [POE=1]: [3-HOP LOW/MED ESCALATION] Info Disclosure (Module-21-REA) "
        "-> MISCONFIG_SURFACE (Module-15-RAPTOR) -> AUTH_SECRET (TruffleHog)"
    )
    raw_body = (
        "Multi-hop escalation chain flagged across stripInvisibleCharacters in src/utils/sanitizer.ts "
        "without concrete untrusted input or runtime PoC."
    )
    # Include spoofed poe_level=2 + has_deep_audit_evidence=True without reproduced runtime PoC
    lead_finding: dict[str, Any] = {
        "rule_id": "ARTEX-3HOP-01",
        "cwe": "CWE-200",
        "cwe_id": "CWE-200",
        "severity": "high",
        "file_path": "src/utils/sanitizer.ts",
        "file": "src/utils/sanitizer.ts",
        "line_number": 1,
        "line": 1,
        "detected_by": ["rea_analyze_surface", "raptor_scan_project", "trufflehog"],
        "title": raw_title,
        "vulnerability_information": raw_body,
        "evidence": raw_body,
        "impact": "Potential secret exposure.",
        "poe_level": 2,
        "has_deep_audit_evidence": True,
        "has_z3_sat_witness": True,
        "poc_verified": True,
        "poc_verified_runtime": False,
        "repo_path": str(repo),
    }

    # 1. Shared R3 Gate
    r3 = evaluate_taint_and_runtime_poc_gate(lead_finding, repo_path=repo)
    assert r3["passed"] is False
    assert r3["is_raw_escalation_narrative"] is True
    assert r3["has_untrusted_taint_reachability"] is False
    assert r3["rejection_code"] == "blocked_raw_escalation_narrative"

    # 2. Local Draft Creation: synthesize_and_stage_drafts
    elig = _seed_elig(tmp_path, "anthropic")
    scopes = _scopes_for("https://github.com/anthropics/demo", "1001")
    out_syn = tmp_path / "out_syn_4317187"
    res_syn = bb.synthesize_and_stage_drafts(
        findings=[{**lead_finding, "github_url": "https://github.com/anthropics/demo"}],
        program_handle="anthropic",
        repo_path=str(repo),
        out_dir=str(out_syn),
        dry_run=False,
        eligibility_db=elig,
        tickets_db_path=out_syn / "tickets.db",
        structured_scopes=scopes,
        program_weaknesses=_weaknesses(),
        enforce_lean4_gate=True,
    )
    assert res_syn["staged_count"] == 0
    assert res_syn["submission_allowed"] is False
    assert not list(out_syn.glob("*.json"))
    assert not list(out_syn.glob("*.md"))

    # 3. Local Draft Creation: validate_and_stage_hackerone_draft
    staged_json_path = tmp_path / "direct_4317187.json"
    res_val = bb.validate_and_stage_hackerone_draft(
        program_handle="anthropic",
        asset="https://github.com/anthropics/demo",
        weakness_cwe="CWE-20",
        severity_rating="High",
        title=raw_title,
        vulnerability_information=raw_body,
        impact="Potential secret exposure.",
        poc_verified=True,
        poc_verified_runtime=False,
        poe_level=2,
        out_path=str(staged_json_path),
        eligibility_db=elig,
        repo_path=str(repo),
        file_path="src/utils/sanitizer.ts",
        line_number=1,
    )
    assert res_val["staged"] is False
    assert res_val["status"] == "blocked_quality_gate"
    assert res_val["r3_rejection_code"] == "blocked_raw_escalation_narrative"
    assert not staged_json_path.exists()

    # 4. Local Draft Creation: HackerOnePorter.port_findings
    porter = HackerOnePorter(output_dir=tmp_path / "porter_4317187")
    res_port = porter.port_findings(
        [lead_finding],
        program_handle="anthropic",
        repo_path=repo,
        allow_unresolved_local_drafts=True,
        dry_run=True,
    )
    assert res_port["eligible_drafts_count"] == 0
    assert res_port["drafts"] == []
    assert any(
        r.get("reason") == "blocked_raw_escalation_narrative"
        for r in res_port["rejected"]
    )

    # 5. API Staging: HackerOneApiClient.stage_draft_via_api
    api_cli = HackerOneApiClient(username="u", api_token="t", workspace_root=tmp_path, bypass_rate_limit=True)
    draft_obj = HackerOneReportDraft(
        draft_id="h1-4317187",
        fingerprint="fp-4317187",
        program_handle="anthropic",
        submit_url="https://hackerone.com/anthropic/reports/new",
        title=raw_title,
        weakness_cwe="CWE-20",
        severity_rating="high",
        asset_identifier="https://github.com/anthropics/demo",
        evidence_lane="DETERMINISTIC_STATIC",
        poe_level=2,
        epistemic_status="PROVEN_STATIC_INVARIANT",
        poc_verified_runtime=False,
        vulnerability_information=raw_body,
        impact="Potential secret exposure.",
        source_rule_id="ARTEX-3HOP-01",
        source_scanner="rea, raptor, trufflehog",
        scope_match_status="in_scope",
        repo_path=str(repo),
        file_path="src/utils/sanitizer.ts",
        line_number=1,
    )
    with patch.object(api_cli, "create_report_intent", side_effect=AssertionError("Must not call H1 API")):
        res_api = api_cli.stage_draft_via_api(draft_obj, dry_run=False)
    assert res_api["staged"] is False
    assert res_api["auto_submitted"] is False
    assert res_api["status"] == "blocked_raw_escalation_narrative"

    # 6. MCP API Poster (post_ready_drafts) + Portal Draft Sync (collect & CDP save)
    rep_root = tmp_path / "portal_root_4317187"
    h1_dir = rep_root / "hackerone"
    h1_dir.mkdir(parents=True)
    zip_p = _make_zip(h1_dir / "4317187_verification.zip")
    (h1_dir / "4317187.json").write_text(
        json.dumps(
            {
                "status": "staged_ready",
                "staged": True,
                "poc_verified": True,
                "poc_verified_runtime": False,
                "has_deep_audit_evidence": True,
                "has_z3_sat_witness": True,
                "epistemic_status": "PROVEN_STATIC_INVARIANT",
                "poe_level": 2,
                "program_handle": "anthropic",
                "report_id": "4317187",
                "asset": "https://github.com/anthropics/demo",
                "file_path": "src/utils/sanitizer.ts",
                "line_number": 1,
                "repo_path": str(repo),
                "weakness_cwe": "CWE-20",
                "weakness_id": 20,
                "structured_scope_id": 1001,
                "severity_rating": "High",
                "title": raw_title,
                "vulnerability_information": raw_body,
                "impact": "Potential secret exposure.",
                "detected_by": ["rea", "raptor", "trufflehog"],
                "attachment_zip_path": str(zip_p),
            }
        ),
        encoding="utf-8",
    )

    srv = TerminatorMCPServer(db_path=str(tmp_path / "mcp_4317187.db"))
    post_calls: list[Any] = []
    with patch.object(HackerOneApiClient, "stage_draft_via_api", lambda self, d, **kw: post_calls.append(d) or {"staged": True}):
        res_post = srv._execute_tool(
            "post_ready_drafts",
            {
                "delivery_mode": "api_draft",
                "dry_run": False,
                "output_dir": str(rep_root),
                "repo_path": str(repo),
                "structured_scopes": scopes,
                "enforce_lean4_gate": True,
            },
        )
    assert res_post["staged_count"] == 0
    assert res_post["auto_submitted"] is False
    assert res_post["submission_allowed"] is False
    assert post_calls == []

    res_collect = collect_eligible_portal_draft_candidates(
        reports_dir=rep_root,
        include_api_intents=False,
        repo_root=repo,
        enforce_lean4_gate=True,
        dry_run=True,
    )
    assert res_collect["candidates"] == []

    res_cdp = save_portal_drafts_via_cdp(
        reports_dir=rep_root,
        include_api_intents=False,
        repo_root=repo,
        dry_run=True,
    )
    assert res_cdp["planned_count"] == 0
    assert res_cdp["auto_submitted"] is False

    # 7. Lean 4 DraftQualityGate
    if _find_lake():
        lean_res = verify_draft_quality_with_lean4(
            {
                **lead_finding,
                "matched_structured_scope": True,
                "eligible_for_submission": True,
                "explicitly_out_of_scope": False,
                "auto_submit_forbidden": True,
                "submission_allowed": False,
                "requires_archive": False,
            },
            lean_dir=_lean_dir(),
        )
        assert lean_res["passed"] is False
        assert lean_res["kernel_checked"] is True
        assert "raw_escalation_narrative" in lean_res["reasons"]


# ---------------------------------------------------------------------------
# 4. Mandatory Regression 3: True-Positive Control (Untrusted Taint + Runtime PoC)
# ---------------------------------------------------------------------------


def test_true_positive_control_with_untrusted_taint_and_runtime_poc_passes_all_gates_hitl_enforced(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(bb, "RFCHUNT_ROOT", tmp_path)
    repo = tmp_path / "repo_tp"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "runner.py").write_text(
        "\n".join(
            [
                "import subprocess",
                "",
                "def handle_webhook(req):",
                "    user_cmd = req.body.get('cmd', '')",
                "    return subprocess.run(user_cmd, shell=True, check=False)",
                "",
            ]
        ),
        encoding="utf-8",
    )

    tp_transcript = (
        "POST /webhook HTTP/1.1\n"
        "HTTP/1.1 200 OK\n"
        "uid=0(root) gid=0(root)\n"
        "PASS: arbitrary OS command executed via req.body.cmd"
    )
    tp_finding: dict[str, Any] = {
        "rule_id": "PY-SUBPROCESS-SHELL-01",
        "cwe": "CWE-78",
        "cwe_id": "CWE-78",
        "severity": "critical",
        "file_path": "src/runner.py",
        "file": "src/runner.py",
        "line_number": 5,
        "line": 5,
        "detected_by": ["bandit", "semgrep"],
        "scanner": "semgrep",
        "independent_oracles": ["runtime_poe_container", "semgrep_native"],
        "runtime_poe_verified": True,
        "poe_verification_status": "verified",
        "title": "OS Command Injection in handle_webhook via req.body.cmd",
        "vulnerability_information": (
            "## Executive Summary\n"
            "Untrusted HTTP request parameter `req.body.cmd` in `src/runner.py:5` flows directly into "
            "`subprocess.run(user_cmd, shell=True)` without sanitization, enabling remote code execution.\n\n"
            "## Steps to Reproduce\n"
            "1. Send `POST /webhook` with JSON body `{\"cmd\": \"id\"}`.\n\n"
            "## Verification Transcript\n"
            f"{tp_transcript}\n"
        ),
        "evidence": "req.body.get('cmd') reaches subprocess.run(user_cmd, shell=True)",
        "impact": "Unauthenticated remote code execution on the server.",
        "taint_path": "req.body.cmd -> subprocess.run(user_cmd, shell=True)",
        "attacker_entry_point": "POST /webhook req.body.cmd",
        "trust_boundary": "HTTP webhook body -> OS shell execution",
        "sink_expression": "subprocess.run(user_cmd, shell=True)",
        "poc_verified": True,
        "poc_verified_runtime": True,
        "has_independent_runtime_oracle": True,
        "verification_backend": "docker",
        "epistemic_status": "PROVEN_RUNTIME",
        "evidence_lane": "VERIFIED_EXPLOIT",
        "poe_level": 3,
        "poc_transcript": tp_transcript,
        "repo_path": str(repo),
        "github_url": "https://github.com/acme/webhook-runner",
    }

    # 1. Shared R3 Gate
    r3 = evaluate_taint_and_runtime_poc_gate(tp_finding, repo_path=repo)
    assert r3["passed"] is True, r3
    assert r3["has_untrusted_taint_reachability"] is True
    assert r3["has_reproduced_runtime_poc"] is True
    assert r3["uses_hardcoded_constant_only"] is False
    assert r3["is_raw_escalation_narrative"] is False

    # 2. Local Draft Creation: synthesize_and_stage_drafts
    elig = _seed_elig(tmp_path, "acme")
    scopes = _scopes_for("https://github.com/acme/webhook-runner", "5001")
    out_syn = tmp_path / "reports" / "hackerone"
    res_syn = bb.synthesize_and_stage_drafts(
        findings=[tp_finding],
        program_handle="acme",
        repo_path=str(repo),
        out_dir=str(out_syn),
        dry_run=False,
        eligibility_db=elig,
        tickets_db_path=out_syn / "hackerone_tickets.db",
        structured_scopes=scopes,
        program_weaknesses=_weaknesses(),
        enforce_lean4_gate=True,
    )
    assert res_syn["staged_count"] == 1, res_syn
    assert res_syn["submission_allowed"] is False
    assert res_syn["draft_only_hitl_enforced"] is True
    staged_item = res_syn["staged_drafts"][0]
    assert staged_item["epistemic_status"] == "PROVEN_RUNTIME"
    assert staged_item["poe_level"] == 3
    assert staged_item["lean4_quality_gate"]["passed"] is True

    # 3. Local Draft Creation: validate_and_stage_hackerone_draft
    direct_json = tmp_path / "direct_tp.json"
    res_val = bb.validate_and_stage_hackerone_draft(
        program_handle="acme",
        asset="https://github.com/acme/webhook-runner",
        weakness_cwe="CWE-78",
        severity_rating="Critical",
        title=tp_finding["title"],
        vulnerability_information=tp_finding["vulnerability_information"],
        impact=tp_finding["impact"],
        poc_verified=True,
        poc_verified_runtime=True,
        verification_backend="docker",
        poc_transcript=tp_transcript,
        taint_path=tp_finding["taint_path"],
        attacker_entry_point=tp_finding["attacker_entry_point"],
        trust_boundary=tp_finding["trust_boundary"],
        sink_expression=tp_finding["sink_expression"],
        out_path=str(direct_json),
        eligibility_db=elig,
        tickets_db_path=tmp_path / "direct_tp.db",
        ready_submit_md_path=tmp_path / "DIRECT_READY.md",
        repo_path=str(repo),
        file_path="src/runner.py",
        line_number=5,
    )
    assert res_val["staged"] is True, res_val
    assert res_val["status"] == "staged_ready"
    assert res_val["submission_allowed"] is False
    assert res_val["auto_submit_forbidden"] is True

    # 4. Local Draft Creation: HackerOnePorter.port_findings
    porter = HackerOnePorter(output_dir=tmp_path / "porter_tp")
    res_port = porter.port_findings(
        [tp_finding],
        program_handle="acme",
        repo_path=repo,
        draft_only=True,
        dry_run=True,
    )
    assert res_port["eligible_drafts_count"] == 1, res_port
    assert res_port["drafts"][0]["poc_verified_runtime"] is True
    assert res_port["drafts"][0]["taint_path"] == tp_finding["taint_path"]
    assert res_port["api_submissions"] == []

    # 5. API Staging: HackerOneApiClient.stage_draft_via_api (mocked network)
    api_cli = HackerOneApiClient(username="u", api_token="t", workspace_root=tmp_path, bypass_rate_limit=True)
    draft_obj = HackerOneReportDraft(
        draft_id="h1-tp-001",
        fingerprint="fp-tp-001",
        program_handle="acme",
        submit_url="https://hackerone.com/acme/reports/new",
        title=tp_finding["title"],
        weakness_cwe="CWE-78",
        severity_rating="critical",
        asset_identifier="https://github.com/acme/webhook-runner",
        evidence_lane="VERIFIED_EXPLOIT",
        poe_level=3,
        epistemic_status="PROVEN_RUNTIME",
        poc_verified_runtime=True,
        vulnerability_information=tp_finding["vulnerability_information"],
        impact=tp_finding["impact"],
        source_rule_id="PY-SUBPROCESS-SHELL-01",
        source_scanner="bandit, semgrep",
        scope_match_status="in_scope",
        verification_backend="docker",
        poc_transcript=tp_transcript,
        taint_path=tp_finding["taint_path"],
        attacker_entry_point=tp_finding["attacker_entry_point"],
        trust_boundary=tp_finding["trust_boundary"],
        sink_expression=tp_finding["sink_expression"],
        repo_path=str(repo),
        file_path="src/runner.py",
        line_number=5,
    )
    with (
        patch.object(api_cli, "list_program_scope_exclusions", return_value=[]),
        patch.object(api_cli, "list_report_intents", return_value=[]),
        patch.object(api_cli, "list_my_reports", return_value=[]),
        patch.object(api_cli, "resolve_weakness_id", return_value=58),
        patch.object(api_cli, "resolve_structured_scope_id", return_value=5001),
        patch.object(api_cli, "get_program_info", return_value={"handle": "acme"}),
        patch.object(api_cli, "create_report_intent", return_value={"data": {"id": "88001"}}),
        patch.object(api_cli, "update_report_intent", return_value={"data": {"id": "88001"}}),
    ):
        res_api = api_cli.stage_draft_via_api(draft_obj, dry_run=False)
    assert res_api["staged"] is True, res_api
    assert res_api["auto_submitted"] is False
    assert res_api["status"] == "api_draft_staged"

    # 6. MCP API Poster (post_ready_drafts)
    monkeypatch.setenv("HACKERONE_API_USERNAME", "researcher")
    monkeypatch.setenv("HACKERONE_API_TOKEN", "tok_tp")
    srv = TerminatorMCPServer(db_path=str(tmp_path / "mcp_tp.db"))
    with (
        patch.object(HackerOneApiClient, "list_report_intents", return_value=[]),
        patch.object(HackerOneApiClient, "list_my_reports", return_value=[]),
        patch.object(HackerOneApiClient, "get_program_scope", return_value=scopes),
        patch.object(HackerOneApiClient, "list_program_weaknesses", return_value={"cwe-78": 58}),
        patch.object(
            HackerOneApiClient,
            "stage_draft_via_api",
            lambda self, d, **kw: {"status": "api_draft_staged", "staged": True, "auto_submitted": False, "program_handle": d.program_handle, "draft_id": d.draft_id},
        ),
    ):
        res_post = srv._execute_tool(
            "post_ready_drafts",
            {
                "delivery_mode": "api_draft",
                "dry_run": False,
                "output_dir": str(tmp_path / "reports"),
                "repo_path": str(repo),
                "structured_scopes": scopes,
                "enforce_lean4_gate": True,
            },
        )
    assert res_post["staged_count"] == 1, res_post
    assert res_post["auto_submitted"] is False
    assert res_post["submission_allowed"] is False

    # 7. Portal Draft Sync (collect + save_portal_drafts_via_cdp dry_run)
    dummy_api = _DummyApiClient(scopes_by_program={"acme": scopes})
    res_collect = collect_eligible_portal_draft_candidates(
        program_handle="acme",
        reports_dir=tmp_path / "reports",
        include_api_intents=False,
        api_client=dummy_api,
        repo_root=repo,
        enforce_lean4_gate=True,
        dry_run=True,
    )
    assert len(res_collect["candidates"]) == 1, res_collect
    assert res_collect["submission_allowed"] is False
    assert res_collect["auto_submit_forbidden"] is True
    assert res_collect["candidates"][0]["lean4_quality_gate"]["passed"] is True

    res_cdp = save_portal_drafts_via_cdp(
        program_handle="acme",
        reports_dir=tmp_path / "reports",
        include_api_intents=False,
        api_client=dummy_api,
        repo_root=repo,
        dry_run=True,
    )
    assert res_cdp["planned_count"] == 1
    assert res_cdp["auto_submitted"] is False
    assert res_cdp["submission_allowed"] is False
    assert res_cdp["draft_only_hitl_enforced"] is True

    # 8. Lean 4 DraftQualityGate
    if _find_lake():
        staged_payload = json.loads(Path(staged_item["json_path"]).read_text(encoding="utf-8"))
        lean_res = verify_draft_quality_with_lean4(
            {
                **staged_payload,
                "matched_structured_scope": True,
                "eligible_for_submission": True,
                "explicitly_out_of_scope": False,
                "auto_submit_forbidden": True,
                "submission_allowed": False,
                "requires_archive": True,
            },
            lean_dir=_lean_dir(),
        )
        assert lean_res["passed"] is True, lean_res
        assert lean_res["kernel_checked"] is True
        assert lean_res["reasons"] == []
