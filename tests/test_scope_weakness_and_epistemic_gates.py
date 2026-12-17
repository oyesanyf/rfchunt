"""
Milestone M1 regression suite:
  1. Cross-cycle deduplication (`engine.dedup_gate.build_finding_dedup_keys`).
  2. Fail-closed structured scope matching (`match_repo_or_url_to_structured_scope`,
     `get_program_scope`, `resolve_structured_scope_id`) including `instruction` matching,
     Core > Non-Core precedence, and explicit out-of-scope rejection.
  3. Weakness resolution (`get_program_weaknesses`, `resolve_weakness_id`) via exact
     `external_id` and curated CWE-to-name / related-CWE fallback.
  4. Fail-closed `create_report_intent` and `stage_draft_via_api` scope gates while
     preserving the `medium` severity zero-network-call pre-check.
  5. Honest epistemic rendering, anti-boilerplate (`hypothesis`), scanner-artifact
     stripping (`draft_intel=...`, `RFCHUNT-SEC-001`, raw AST dumps, false `poe_level=3`),
     and `## Verification Archive Contents` 6-file listing.
"""

from __future__ import annotations

import json
import urllib.request
from pathlib import Path
from typing import Any, Dict, List

import pytest

from engine.dedup_gate import (
    build_finding_dedup_keys,
    dedup_key_strings,
    matches_dedup_keys,
)
from engine.epistemic_state import EpistemicStatus
from engine.hackerone_porter import (
    HackerOneApiClient,
    HackerOneCampaign,
    HackerOneReportDraft,
    build_hackerone_report_draft,
    match_repo_or_url_to_structured_scope,
)


class _FakeHTTPResponse:
    def __init__(self, payload: Dict[str, Any], status: int = 200) -> None:
        self._raw = json.dumps(payload).encode("utf-8")
        self.status = status

    def read(self) -> bytes:
        return self._raw

    def __enter__(self) -> "_FakeHTTPResponse":
        return self

    def __exit__(self, *_exc: Any) -> bool:
        return False


def _anthropic_like_scopes() -> List[Dict[str, Any]]:
    return [
        {
            "id": "104",
            "type": "structured-scope",
            "attributes": {
                "asset_type": "SOURCE_CODE",
                "asset_identifier": "https://github.com/modelcontextprotocol",
                "eligible_for_submission": False,
                "eligible_for_bounty": False,
                "instruction": "Model Context Protocol repositories under github.com/modelcontextprotocol are ineligible.",
            },
        },
        {
            "id": "103",
            "type": "structured-scope",
            "attributes": {
                "asset_type": "SOURCE_CODE",
                "asset_identifier": "https://github.com/anthropics",
                "eligible_for_submission": True,
                "eligible_for_bounty": False,
                "instruction": "[Non-Core] Open source repositories under github.com/anthropics.",
            },
        },
        {
            "id": "101",
            "type": "structured-scope",
            "attributes": {
                "asset_type": "OTHER",
                "asset_identifier": "Claude Code",
                "eligible_for_submission": True,
                "eligible_for_bounty": True,
                "instruction": "[Core] Includes Claude Code CLI and https://github.com/anthropics/claude-code-action.",
            },
        },
        {
            "id": "102",
            "type": "structured-scope",
            "attributes": {
                "asset_type": "API",
                "asset_identifier": "API & SDKs",
                "eligible_for_submission": True,
                "eligible_for_bounty": True,
                "instruction": "[Core] Anthropic API, claude-agent-sdk-python, anthropic-sdk-python, anthropic-sdk-typescript.",
            },
        },
    ]


def test_build_finding_dedup_keys_normalizes_paths_lines_cwes_and_rephrased_titles() -> None:
    keys_cycle1 = build_finding_dedup_keys(
        "Anthropic",
        r".\src\auth\session.py:42",
        weakness_cwe="cwe-287",
        symbol="verify_session",
        title="Missing signature check in verify_session",
    )
    keys_cycle2 = build_finding_dedup_keys(
        "anthropic",
        "src/auth/session.py#L40-L49",
        weakness_cwe="CWE 287",
        symbol="",
        title="Authentication bypass via verify_session()",
    )
    assert ("anthropic", "src/auth/session.py", "verify_session") in keys_cycle1
    assert ("anthropic", "src/auth/session.py", "CWE-287") in keys_cycle1
    assert ("anthropic", "session.py", "verify_session") in keys_cycle1
    assert matches_dedup_keys(keys_cycle2, keys_cycle1) is True

    # String-serialized keys work interchangeably
    str_keys = dedup_key_strings("anthropic", "session.py", "CWE-287", title="Bypass in verify_session")
    assert matches_dedup_keys(str_keys, keys_cycle1) is True

    # Different CWEs on the same file without shared symbol must NOT collide
    keys_cmd = build_finding_dedup_keys("anthropic", "src/server.py:10", weakness_cwe="CWE-78")
    keys_trav = build_finding_dedup_keys("anthropic", "src/server.py:90", weakness_cwe="CWE-22")
    assert matches_dedup_keys(keys_cmd, keys_trav) is False

    # URLs do not emit bogus file_base entries, and completely empty inputs emit []
    url_keys = build_finding_dedup_keys(
        "vercel",
        "https://github.com/vercel/next.js/blob/main/packages/next/server.ts#L10-L20",
        weakness_cwe="CWE-918",
    )
    assert url_keys == [
        ("vercel", "https://github.com/vercel/next.js/blob/main/packages/next/server.ts", "CWE-918")
    ]
    assert build_finding_dedup_keys("vercel", "", weakness_cwe="", symbol="", title="") == []


def test_match_repo_or_url_to_structured_scope_precedence_and_fail_closed_ineligible() -> None:
    scopes = _anthropic_like_scopes()

    # 1. Exact repo URL in [Core] instruction beats [Non-Core] org wildcard
    m_cc = match_repo_or_url_to_structured_scope(
        scopes,
        github_url="https://github.com/anthropics/claude-code-action",
    )
    assert m_cc is not None
    assert m_cc["id"] == 101
    assert m_cc["asset_identifier"] == "Claude Code"

    # 2. Repo name in [Core] instruction beats [Non-Core] org wildcard (both via URL and repo_path)
    m_sdk_url = match_repo_or_url_to_structured_scope(
        scopes,
        github_url="https://github.com/anthropics/claude-agent-sdk-python",
    )
    assert m_sdk_url is not None
    assert m_sdk_url["id"] == 102
    assert m_sdk_url["asset_identifier"] == "API & SDKs"

    m_sdk_path = match_repo_or_url_to_structured_scope(
        scopes,
        repo_path=r"C:\repos\claude-agent-sdk-python",
    )
    assert m_sdk_path is not None
    assert m_sdk_path["id"] == 102

    # 3. Unlisted anthropics repo falls back to eligible [Non-Core] org wildcard
    m_other = match_repo_or_url_to_structured_scope(
        scopes,
        github_url="https://github.com/anthropics/anthropic-cookbook",
    )
    assert m_other is not None
    assert m_other["id"] == 103
    assert m_other["asset_identifier"] == "https://github.com/anthropics"

    # 4. Ineligible scope MUST fail closed BEFORE any wildcard match
    assert (
        match_repo_or_url_to_structured_scope(
            scopes,
            github_url="https://github.com/modelcontextprotocol/servers",
        )
        is None
    )
    assert (
        match_repo_or_url_to_structured_scope(
            scopes,
            asset_identifier="https://github.com/modelcontextprotocol",
        )
        is None
    )

    # 5. Unrelated repo or raw file:line path returns None (fail-closed)
    assert match_repo_or_url_to_structured_scope(scopes, github_url="https://github.com/other/repo") is None
    assert match_repo_or_url_to_structured_scope(scopes, asset_identifier="src/auth.py:10") is None

    # 6. Same-org repo-specific ineligible scope must NOT block an eligible sibling repo in the same org
    same_org_scopes = [
        {
            "id": "201",
            "type": "structured-scope",
            "attributes": {
                "asset_type": "SOURCE_CODE",
                "asset_identifier": "https://github.com/acme/out-of-scope-repo",
                "eligible_for_submission": False,
                "eligible_for_bounty": False,
                "instruction": "Deprecated repo out of scope.",
            },
        },
        {
            "id": "202",
            "type": "structured-scope",
            "attributes": {
                "asset_type": "SOURCE_CODE",
                "asset_identifier": "https://github.com/acme/in-scope-repo",
                "eligible_for_submission": True,
                "eligible_for_bounty": True,
                "instruction": "[Core] Primary production repository.",
            },
        },
    ]
    matched_same_org = match_repo_or_url_to_structured_scope(
        same_org_scopes,
        github_url="https://github.com/acme/in-scope-repo",
    )
    assert matched_same_org is not None
    assert matched_same_org["id"] == 202
    assert matched_same_org["asset_identifier"] == "https://github.com/acme/in-scope-repo"
    assert (
        match_repo_or_url_to_structured_scope(
            same_org_scopes,
            github_url="https://github.com/acme/out-of-scope-repo",
        )
        is None
    )


def test_get_program_scope_weaknesses_and_cwe_name_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    def _fake_urlopen(req: urllib.request.Request, timeout: float = 12.0) -> _FakeHTTPResponse:
        url = req.full_url
        if url.endswith("/hackers/programs/anthropic"):
            return _FakeHTTPResponse(
                {
                    "id": "1",
                    "type": "program",
                    "attributes": {"handle": "anthropic", "name": "Anthropic", "submission_state": "open"},
                }
            )
        if "/structured_scopes" in url:
            return _FakeHTTPResponse({"data": _anthropic_like_scopes()})
        if "/weaknesses" in url:
            return _FakeHTTPResponse(
                {
                    "data": [
                        {"id": "58", "type": "weakness", "attributes": {"external_id": "cwe-78", "name": "OS Command Injection"}},
                        {"id": "55", "type": "weakness", "attributes": {"external_id": "", "name": "Insecure Direct Object Reference (IDOR)"}},
                        {"id": "27", "type": "weakness", "attributes": {"external_id": "", "name": "Improper Authentication - Generic"}},
                        {"id": "68", "type": "weakness", "attributes": {"external_id": "cwe-918", "name": "Server-Side Request Forgery (SSRF)"}},
                    ]
                }
            )
        raise AssertionError(f"Unexpected URL: {url}")

    monkeypatch.setattr(urllib.request, "urlopen", _fake_urlopen)
    cli = HackerOneApiClient(username="u", api_token="t", bypass_rate_limit=True)

    elig_scopes = cli.get_program_scope("anthropic", eligible_only=True)
    assert all(s["eligible_for_submission"] is True for s in elig_scopes)
    assert len(elig_scopes) == 3
    assert any("claude-code-action" in s["instruction"] for s in elig_scopes)

    all_scopes = cli.get_program_scope("anthropic", eligible_only=False)
    assert len(all_scopes) == 4

    assert cli.resolve_structured_scope_id("anthropic", "https://github.com/anthropics/claude-code-action") == 101
    assert cli.resolve_structured_scope_id("anthropic", "https://github.com/modelcontextprotocol/python-sdk") is None

    weaknesses = cli.get_program_weaknesses("anthropic")
    assert len(weaknesses) == 4
    assert cli.resolve_weakness_id("anthropic", "CWE-78") == 58
    assert cli.resolve_weakness_id("anthropic", "CWE-639") == 55
    assert cli.resolve_weakness_id("anthropic", "CWE-287") == 27
    assert cli.resolve_weakness_id("anthropic", "cwe-918") == 68


def test_create_report_intent_and_stage_draft_via_api_fail_closed_scope_gate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: List[tuple[str, str, Any]] = []

    def _fake_urlopen(req: urllib.request.Request, timeout: float = 12.0) -> _FakeHTTPResponse:
        url = req.full_url
        method = req.get_method()
        body = json.loads((req.data or b"").decode("utf-8")) if req.data else None
        calls.append((method, url, body))
        if method == "GET" and "/hackers/report_intents" in url:
            return _FakeHTTPResponse({"data": []})
        if method == "GET" and "/hackers/me/reports" in url:
            return _FakeHTTPResponse({"data": []})
        if method == "GET" and "/scope_exclusions" in url:
            return _FakeHTTPResponse({"data": []})
        if method == "GET" and url.endswith("/hackers/programs/anthropic"):
            return _FakeHTTPResponse({"id": "1", "type": "program", "attributes": {"handle": "anthropic", "name": "Anthropic"}})
        if method == "GET" and "/structured_scopes" in url:
            return _FakeHTTPResponse({"data": _anthropic_like_scopes()})
        if method == "GET" and "/weaknesses" in url:
            return _FakeHTTPResponse(
                {"data": [{"id": "58", "type": "weakness", "attributes": {"external_id": "cwe-78", "name": "OS Command Injection"}}]}
            )
        if method == "POST" and url.endswith("/hackers/report_intents"):
            return _FakeHTTPResponse({"data": {"id": "777001", "type": "report-intent"}})
        if method == "PATCH" and url.endswith("/hackers/report_intents/777001"):
            return _FakeHTTPResponse({"data": {"id": "777001", "type": "report-intent"}})
        raise AssertionError(f"Unexpected call: {method} {url}")

    monkeypatch.setattr(urllib.request, "urlopen", _fake_urlopen)
    cli = HackerOneApiClient(username="u", api_token="t", bypass_rate_limit=True)

    # 1. Direct create_report_intent without structured_scope_id fails closed
    with pytest.raises(ValueError, match="fail_closed_missing_structured_scope_id"):
        cli.create_report_intent("anthropic", title="Test", description="Detailed description")
    assert calls == []

    def _make_draft(**overrides: Any) -> HackerOneReportDraft:
        base = dict(
            draft_id="H1-ANTHROPIC-001",
            fingerprint="abcd1234abcd1234",
            program_handle="anthropic",
            submit_url="https://hackerone.com/anthropic/reports/new",
            title="Command injection in workflow action input parser",
            weakness_cwe="CWE-78",
            severity_rating="high",
            asset_identifier="https://github.com/anthropics/claude-code-action",
            evidence_lane="VERIFIED_EXPLOIT",
            poe_level=3,
            epistemic_status=EpistemicStatus.PROVEN_RUNTIME.value,
            poc_verified_runtime=True,
            verification_backend="linux_poc_runner",
            poc_transcript="Reproduced runtime execution: exit_code=0 stdout='RFCHUNT_RCE_VERIFIED'",
            taint_path="github.event.pull_request.title -> action runner -> subprocess.run(user_cmd, shell=True)",
            attacker_entry_point="github.event.pull_request.title",
            trust_boundary="untrusted PR payload -> GitHub Actions runner process",
            sink_expression="subprocess.run(user_cmd, shell=True)",
            vulnerability_information=(
                "## Executive Summary\nUntrusted workflow input `github.event.pull_request.title` reaches `subprocess.run(user_cmd, shell=True)`.\n\n"
                "## Steps to Reproduce (PoC)\n1. Pass unsanitized `github.event.pull_request.title` to action runner.\n"
                "2. Observe runtime output:\n```text\nexit_code=0 stdout='RFCHUNT_RCE_VERIFIED'\n```\n\n"
                "## Impact\nArbitrary command execution in CI runner.\n\n"
                "## Recommended Fix\nUse parameterized process arguments with shell=False.\n"
            ),
            impact="Arbitrary command execution.",
            source_rule_id="CMD-INJ-01",
            scope_match_status="in_scope",
        )
        base.update(overrides)
        return HackerOneReportDraft(**base)

    # 2. Medium severity is blocked BEFORE any API call
    med_res = cli.stage_draft_via_api(_make_draft(severity_rating="medium"), dry_run=False)
    assert med_res["status"] == "blocked_below_hackerone_high_critical_floor"
    assert calls == []

    # 2b. Static-only poe_level=2 without reproduced runtime PoC fails closed BEFORE any API call
    static_res = cli.stage_draft_via_api(
        _make_draft(
            evidence_lane="DETERMINISTIC_STATIC",
            poe_level=2,
            epistemic_status=EpistemicStatus.PROVEN_STATIC_INVARIANT.value,
            poc_verified_runtime=False,
            verification_backend="static_local_check",
            poc_transcript="",
        ),
        dry_run=False,
    )
    assert static_res["status"] == "blocked_missing_runtime_poc"
    assert static_res["staged"] is False
    assert static_res["auto_submitted"] is False
    assert calls == []

    # 3. Ineligible asset (modelcontextprotocol) fails closed without calling POST /report_intents
    bad_res = cli.stage_draft_via_api(
        _make_draft(asset_identifier="https://github.com/modelcontextprotocol/servers"),
        dry_run=False,
    )
    assert bad_res["status"] == "blocked_ineligible_structured_scope"
    assert bad_res["staged"] is False
    assert bad_res["auto_submitted"] is False
    assert bad_res["error"] == "fail_closed_ineligible_structured_scope"
    assert not any(m == "POST" for m, _u, _b in calls)

    # 4. Raw file:line asset fails closed without calling POST /report_intents
    raw_file_res = cli.stage_draft_via_api(_make_draft(asset_identifier="src/action.py:12"), dry_run=False)
    assert raw_file_res["status"] == "blocked_ineligible_structured_scope"
    assert not any(m == "POST" for m, _u, _b in calls)

    # 5. Eligible Core repo stages cleanly with structured_scope_id=101 and weakness_id=58
    ok_res = cli.stage_draft_via_api(_make_draft(), dry_run=False)
    assert ok_res["status"] == "api_draft_staged"
    assert ok_res["staged"] is True
    assert ok_res["auto_submitted"] is False
    assert ok_res["structured_scope_id"] == 101
    assert ok_res["weakness_id"] == 58


def test_build_hackerone_report_draft_strips_noise_and_lists_zip_contents(tmp_path: Path) -> None:
    repo = tmp_path / "claude-code-action"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "runner.py").write_text(
        "import subprocess\n"
        "def run_action(user_cmd: str) -> None:\n"
        "    subprocess.run(user_cmd, shell=True)\n",
        encoding="utf-8",
    )

    camp = HackerOneCampaign(
        handle="anthropic",
        name="Anthropic",
        url="https://hackerone.com/anthropic",
        submit_url="https://hackerone.com/anthropic/reports/new",
        in_scope_assets=["Claude Code"],
    )
    finding = {
        "rule_id": "RFCHUNT-SEC-001",
        "title": "Unsanitized workflow input reaches shell sink in run_action",
        "severity": "HIGH",
        "cwe": "CWE-78",
        "weakness_id": 58,
        "scanner": "SemanticBoundary",
        "evidence_lane": "DETERMINISTIC_STATIC",
        "epistemic_status": "PROVEN_STATIC_INVARIANT",
        "poe_level": 1,
        "file_path": "src/runner.py",
        "line_number": 3,
        "attacker_entry_point": "GitHub workflow input `user_cmd`",
        "trust_boundary": "untrusted PR input -> action runner process",
        "evidence": (
            "Module(body=[FunctionDef(name='run_action')])\n"
            "VERIFIED_EXPLOIT (poe_level=3)\n"
            "subprocess.run(user_cmd, shell=True) executes unsanitized argument."
        ),
    }

    draft = build_hackerone_report_draft(
        finding,
        camp,
        asset_override="Claude Code",
        repo_path=repo,
        enable_intelligent_llm=False,
        dry_run=True,
    )
    body = draft.vulnerability_information

    assert "draft_intel=" not in body
    assert "RFCHUNT-SEC-001" not in body
    assert "Module(body=" not in body
    assert "VERIFIED_EXPLOIT (poe_level=3)" not in body
    assert "Validate locally using `hypothesis`" not in body
    assert "Static source & AST verification" in body
    assert "Claude Code" in body
    assert "CWE-78" in body
    assert "weakness_id=58" in body
    assert "GitHub workflow input" in body

    assert "## Verification Archive Contents" in body
    for arc_file in (
        "README.md",
        "report.md",
        "source_evidence.txt",
        "verification_transcript.txt",
        "remediation.md",
        "metadata.json",
    ):
        assert arc_file in body
