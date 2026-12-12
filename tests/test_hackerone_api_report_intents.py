"""
tests/test_hackerone_api_report_intents.py

Offline unit & regression tests for HackerOne Hacker API v1 upgrades:
  1. `_load_dotenv_credentials()` loads `.env.local` with precedence over `.env`.
  2. `fetch_campaign_scope()` parses both live top-level `{"id", "type", "attributes"}`
     and wrapped `{"data": {"attributes": ...}}` responses and caches structured scope IDs.
  3. `resolve_weakness_id()` & `resolve_structured_scope_id()` map CWEs & assets to integer IDs.
  4. `stage_draft_via_api()` stages server-side Report Intents (`POST/PATCH /v1/hackers/report_intents`
     + multipart attachments), deduplicates against live intents/reports, blocks <HIGH / critical QA
     defects, and NEVER submits a live report (`auto_submitted=False`).
  5. `submit_report_api()` & `submit_report_intent()` populate resolved `weakness_id` and
     `structured_scope_id` while enforcing fail-closed Signal-protection & HITL gates.
  6. CLI (`--stage-drafts-api`) and MCP (`post_ready_drafts` with `delivery_mode="api_draft"`) parity.
"""

from __future__ import annotations

import json
import urllib.request
from pathlib import Path
from typing import Any

import pytest

from engine.epistemic_state import EpistemicStatus
from engine.hackerone_porter import (
    HackerOneApiClient,
    HackerOneReportDraft,
    _load_dotenv_credentials,
)


class _FakeHTTPResponse:
    def __init__(self, body_dict: dict[str, Any], status: int = 200) -> None:
        self._raw = json.dumps(body_dict).encode("utf-8")
        self.status = status

    def read(self) -> bytes:
        return self._raw

    def __enter__(self) -> "_FakeHTTPResponse":
        return self

    def __exit__(self, *_exc: Any) -> bool:
        return False


def _make_sample_draft(**overrides: Any) -> HackerOneReportDraft:
    base = {
        "draft_id": "H1-CHIA-001",
        "fingerprint": "deadbeef12345678",
        "program_handle": "chia_network",
        "submit_url": "https://hackerone.com/chia_network/reports/new",
        "title": "Remote Unauthenticated Path Traversal in Chia Node RPC",
        "weakness_cwe": "CWE-22",
        "severity_rating": "high",
        "asset_identifier": "https://github.com/Chia-Network/chia_rs",
        "evidence_lane": "LANE_1_POC",
        "poe_level": 3,
        "vulnerability_information": (
            "# Summary\nRemote unauthenticated path traversal in `crates/node/src/rpc.rs:42`.\n\n"
            "## Steps to Reproduce\n1. Send crafted RPC frame to loopback node.\n"
            "2. Observe verbatim trace:\n```text\nHTTP/1.1 200 OK\n```\n\n"
            "## Remediation\nCanonicalize path segments before opening files.\n"
        ),
        "impact": "An unauthenticated remote peer can read arbitrary files from the validator host.",
        "source_rule_id": "PATH-TRAV-001",
        "source_scanner": "parity_auditor",
        "scope_match_status": "in_scope",
        "epistemic_status": EpistemicStatus.PROVEN_RUNTIME.value,
    }
    base.update(overrides)
    return HackerOneReportDraft(**base)


def test_load_dotenv_credentials_prefers_env_local_over_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("HACKERONE_API_USERNAME", raising=False)
    monkeypatch.delenv("HACKERONE_API_TOKEN", raising=False)

    (tmp_path / ".env").write_text(
        "HACKERONE_API_USERNAME=fallback_user\nHACKERONE_API_TOKEN=fallback_tok\n",
        encoding="utf-8",
    )
    (tmp_path / ".env.local").write_text(
        "HACKERONE_API_USERNAME=local_user\nHACKERONE_API_TOKEN=local_tok\n",
        encoding="utf-8",
    )

    user, tok = _load_dotenv_credentials(tmp_path)
    assert user == "local_user"
    assert tok == "local_tok"

    # Explicit environment variables override file values
    monkeypatch.setenv("HACKERONE_API_USERNAME", "env_user")
    monkeypatch.setenv("HACKERONE_API_TOKEN", "env_tok")
    assert _load_dotenv_credentials(tmp_path) == ("env_user", "env_tok")


def test_fetch_campaign_scope_handles_live_top_level_shape_and_resolves_ids(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _fake_urlopen(req: urllib.request.Request, timeout: float = 12.0) -> _FakeHTTPResponse:
        url = req.full_url
        if url.endswith("/hackers/programs/chia_network"):
            # Actual live HackerOne Hacker API v1 top-level shape (no outer `data` key)
            return _FakeHTTPResponse(
                {
                    "id": "99999",
                    "type": "program",
                    "attributes": {
                        "handle": "chia_network",
                        "name": "Chia Network",
                        "state": "public_mode",
                        "submission_state": "open",
                        "offers_bounties": True,
                        "minimum_signal": 0.0,
                        "policy": "Test policy text.",
                    },
                }
            )
        if "/structured_scopes" in url:
            return _FakeHTTPResponse(
                {
                    "data": [
                        {
                            "id": "610594",
                            "type": "structured-scope",
                            "attributes": {
                                "asset_type": "SOURCE_CODE",
                                "asset_identifier": "https://github.com/Chia-Network/chia_rs",
                                "eligible_for_submission": True,
                                "eligible_for_bounty": True,
                            },
                        },
                        {
                            "id": "610595",
                            "type": "structured-scope",
                            "attributes": {
                                "asset_type": "URL",
                                "asset_identifier": "*.chia.net",
                                "eligible_for_submission": True,
                                "eligible_for_bounty": True,
                            },
                        },
                    ]
                }
            )
        if "/weaknesses" in url:
            return _FakeHTTPResponse(
                {
                    "data": [
                        {
                            "id": "19",
                            "type": "weakness",
                            "attributes": {"external_id": "cwe-22", "name": "Path Traversal"},
                        }
                    ]
                }
            )
        raise AssertionError(f"Unexpected URL: {url}")

    monkeypatch.setattr(urllib.request, "urlopen", _fake_urlopen)

    cli = HackerOneApiClient(username="researcher", api_token="tok_unit_test")
    camp = cli.fetch_campaign_scope("chia_network")
    assert camp.name == "Chia Network"
    assert camp.offers_bounties is True
    assert camp.minimum_signal == 0.0
    assert "https://github.com/Chia-Network/chia_rs" in camp.in_scope_assets

    assert cli.resolve_structured_scope_id("chia_network", "https://github.com/Chia-Network/chia_rs") == 610594
    assert cli.resolve_structured_scope_id("chia_network", "api.chia.net") == 610595
    assert cli.resolve_weakness_id("chia_network", "CWE-22") == 19


def test_stage_draft_via_api_creates_report_intent_and_uploads_attachment_never_submits(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[tuple[str, str, Any]] = []

    def _fake_urlopen(req: urllib.request.Request, timeout: float = 12.0) -> _FakeHTTPResponse:
        url = req.full_url
        method = req.get_method()
        raw_data = req.data or b""
        if "multipart/form-data" in (req.get_header("Content-type") or ""):
            calls.append((method, url, "multipart_bytes:" + str(len(raw_data))))
            return _FakeHTTPResponse({"data": {"id": "att-1", "type": "attachment"}})

        parsed_body = json.loads(raw_data.decode("utf-8")) if raw_data else None
        calls.append((method, url, parsed_body))

        if method == "GET" and "/hackers/report_intents" in url:
            return _FakeHTTPResponse({"data": []})
        if method == "GET" and "/hackers/me/reports" in url:
            return _FakeHTTPResponse({"data": []})
        if method == "GET" and url.endswith("/hackers/programs/chia_network"):
            return _FakeHTTPResponse(
                {"id": "1", "type": "program", "attributes": {"handle": "chia_network", "name": "Chia Network"}}
            )
        if method == "GET" and "/structured_scopes" in url:
            return _FakeHTTPResponse(
                {
                    "data": [
                        {
                            "id": "610594",
                            "attributes": {
                                "asset_identifier": "https://github.com/Chia-Network/chia_rs",
                                "eligible_for_submission": True,
                            },
                        }
                    ]
                }
            )
        if method == "GET" and "/weaknesses" in url:
            return _FakeHTTPResponse(
                {"data": [{"id": "19", "attributes": {"external_id": "cwe-22"}}]}
            )
        if method == "POST" and url.endswith("/hackers/report_intents"):
            return _FakeHTTPResponse({"data": {"id": "551234", "type": "report-intent"}})
        if method == "PATCH" and url.endswith("/hackers/report_intents/551234"):
            return _FakeHTTPResponse({"data": {"id": "551234", "type": "report-intent"}})
        raise AssertionError(f"Unexpected call: {method} {url}")

    monkeypatch.setattr(urllib.request, "urlopen", _fake_urlopen)

    cli = HackerOneApiClient(username="researcher", api_token="tok_unit_test")
    draft = _make_sample_draft()

    # 1. Dry-run performs zero network calls
    dry_res = cli.stage_draft_via_api(draft, dry_run=True)
    assert dry_res["status"] == "dry_run_would_stage_api_draft"
    assert dry_res["auto_submitted"] is False
    assert calls == []

    # 2. Below HIGH severity is hard-blocked before any network call
    med_draft = _make_sample_draft(severity_rating="medium")
    med_res = cli.stage_draft_via_api(med_draft, dry_run=False)
    assert med_res["status"] == "blocked_below_hackerone_high_critical_floor"
    assert calls == []

    # 3. Live API draft staging creates Report Intent + PATCHes + uploads attachment, NEVER calls /submit or /hackers/reports
    poc_file = tmp_path / "poc_trace.txt"
    poc_file.write_text("HTTP/1.1 200 OK\nverified trace\n", encoding="utf-8")
    staged = cli.stage_draft_via_api(draft, attachments=[poc_file], dry_run=False)
    assert staged["status"] == "api_draft_staged"
    assert staged["staged"] is True
    assert staged["auto_submitted"] is False
    assert staged["report_intent_id"] == "551234"
    assert staged["weakness_id"] == 19
    assert staged["structured_scope_id"] == 610594
    assert staged["uploaded_attachments"] == ["poc_trace.txt"]

    assert not any(url.endswith("/submit") or url.endswith("/hackers/reports") for _m, url, _b in calls)
    patch_calls = [b for m, url, b in calls if m == "PATCH" and url.endswith("/hackers/report_intents/551234")]
    assert len(patch_calls) == 1
    patch_attrs = patch_calls[0]["data"]["attributes"]
    assert patch_attrs["weakness_id"] == 19
    assert patch_attrs["structured_scope_id"] == 610594
    assert patch_attrs["severity_rating"] == "high"


def test_submit_report_api_and_intent_enforce_hitl_and_populate_ids(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    posted: list[tuple[str, dict[str, Any]]] = []

    def _fake_urlopen(req: urllib.request.Request, timeout: float = 12.0) -> _FakeHTTPResponse:
        url = req.full_url
        body = json.loads(req.data.decode("utf-8")) if req.data else {}
        posted.append((url, body))
        if url.endswith("/hackers/reports"):
            return _FakeHTTPResponse({"data": {"id": "998877", "type": "report"}})
        if url.endswith("/hackers/report_intents/551234/submit"):
            return _FakeHTTPResponse({"data": {"id": "998878", "type": "report"}})
        raise AssertionError(f"Unexpected URL: {url}")

    monkeypatch.setattr(urllib.request, "urlopen", _fake_urlopen)
    monkeypatch.delenv("RFCHUNT_HACKERONE_COOL_OFF", raising=False)
    monkeypatch.delenv("HACKERONE_COOL_OFF", raising=False)

    cli = HackerOneApiClient(username="researcher", api_token="tok_unit_test")
    draft = _make_sample_draft()

    # Without hitl_approved=True, BOTH live submit methods MUST fail closed with zero network traffic
    with pytest.raises(PermissionError, match="human-in-the-loop"):
        cli.submit_report_api(draft, hitl_approved=False, weakness_id=19, structured_scope_id=610594, resolve_ids=False)
    with pytest.raises(PermissionError, match="human-in-the-loop"):
        cli.submit_report_intent("551234", draft, hitl_approved=False)
    assert posted == []

    # With explicit hitl_approved=True + verified PoE + HIGH severity -> populates weakness_id & structured_scope_id
    resp = cli.submit_report_api(
        draft,
        hitl_approved=True,
        require_runtime_poc=False,
        weakness_id=19,
        structured_scope_id=610594,
        resolve_ids=False,
    )
    assert resp["report_id"] == "998877"
    assert posted[0][1]["data"]["attributes"]["weakness_id"] == 19
    assert posted[0][1]["data"]["attributes"]["structured_scope_id"] == 610594

    # Dry-run submit_report_intent never posts
    dry_sub = cli.submit_report_intent("551234", draft, require_runtime_poc=False, dry_run=True)
    assert dry_sub["dry_run"] is True
    assert dry_sub["submitted"] is False
    assert len(posted) == 1


def test_cli_and_mcp_expose_stage_drafts_api_and_api_draft_delivery_mode() -> None:
    import rfc_hunt_swarm
    from bugbounty_mcp_server import TOOLS_SCHEMA
    from mcp_server import TerminatorMCPServer
    from scripts.autonomous_hunt import build_parser

    # 1. autonomous_hunt.py accepts --stage-drafts-api
    ns = build_parser().parse_args(["--stage-drafts-api", "--dry-run"])
    assert ns.stage_drafts_api is True

    # 2. rfc_hunt_swarm.py forwards --stage-drafts-api
    parsed_swarm = rfc_hunt_swarm.parse_swarm_arguments(["--hunt", "--stage-drafts-api", "--dry-run"])
    fwd = rfc_hunt_swarm.build_autonomous_hunt_argv(parsed_swarm)
    assert "--stage-drafts-api" in fwd

    # 3. BugBounty MCP schema exposes stage_drafts_api on bb_run_autonomous_hunt
    bb_auto = next(t for t in TOOLS_SCHEMA if t["name"] == "bb_run_autonomous_hunt")
    assert "stage_drafts_api" in bb_auto["inputSchema"]["properties"]

    # 4. Core MCP server exposes delivery_mode='api_draft' on post_ready_drafts
    srv = TerminatorMCPServer()
    tools = srv.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})["result"]["tools"]
    prd = next(t for t in tools if t["name"] == "post_ready_drafts")
    assert "api_draft" in prd["inputSchema"]["properties"]["delivery_mode"]["enum"]


def test_program_flag_orchestrator_routes_per_program_and_pauses_on_violations(tmp_path: Path) -> None:
    from engine.program_flag_orchestrator import evaluate_violation_pause, orchestrate_program_flags
    from engine.program_eligibility_db import ProgramEligibilityDB

    db_path = tmp_path / "elig_router.sqlite3"
    db = ProgramEligibilityDB(db_path=db_path)
    db.upsert(
        "chia_network",
        "UNLOCKED",
        signal_required=0.0,
        offers_bounties=True,
        in_scope_repos=["Chia-Network/chia_rs"],
        source_repo_count=1,
    )
    db.upsert(
        "kucoin_bbp",
        "UNLOCKED",
        signal_required=0.0,
        offers_bounties=True,
        in_scope_assets=["*.kucoin.com"],
        wildcard_count=1,
        roe_max_rps=2.0,
        roe_required_headers=["X-HackerOne-Research: oyesanyf"],
    )
    db.upsert(
        "agoda_strict",
        "UNLOCKED",
        signal_required=0.0,
        in_scope_assets=["*.agoda.com"],
        wildcard_count=1,
        roe_automation_tier="explicitly_prohibited",
        roe_automated_prohibited=True,
    )
    db.upsert(
        "aveva",
        "BLOCKED_SIGNAL",
        signal_required=1.0,
        is_vdp=True,
    )

    # 1. Source-code program routes --all --ensemble --hackerone --stage-drafts-api (no unnecessary HTTP proxy)
    p_chia = orchestrate_program_flags(
        "chia_network",
        eligibility_db_path=str(db_path),
        live_signal_score=0.33,
        has_api_credentials=True,
        offline=True,
    )
    assert p_chia.paused is False
    assert p_chia.proxy_mode == "none"
    assert "--all" in p_chia.routed_cli_flags
    assert "--ensemble" in p_chia.routed_cli_flags
    assert "--hackerone" in p_chia.routed_cli_flags
    assert "--stage-drafts-api" in p_chia.routed_cli_flags

    # 2. Web/API program routes --proxy auto with RoE headers & RPS cap
    p_kucoin = orchestrate_program_flags(
        "kucoin_bbp",
        eligibility_db_path=str(db_path),
        live_signal_score=0.33,
        has_api_credentials=True,
        offline=True,
    )
    assert p_kucoin.paused is False
    assert p_kucoin.proxy_mode == "auto"
    assert p_kucoin.max_rps == 2.0
    assert "--proxy" in p_kucoin.routed_cli_flags
    assert p_kucoin.required_headers == ["X-HackerOne-Research: oyesanyf"]

    # 3. Tier-1 explicitly_prohibited RoE disables active proxy & appends --no-external-scanners
    p_agoda = orchestrate_program_flags(
        "agoda_strict",
        eligibility_db_path=str(db_path),
        live_signal_score=0.33,
        has_api_credentials=True,
        offline=True,
    )
    assert p_agoda.paused is False
    assert p_agoda.proxy_mode == "disabled_by_roe"
    assert p_agoda.automated_active_allowed is False
    assert "--no-external-scanners" in p_agoda.routed_cli_flags
    assert "--proxy" not in p_agoda.routed_cli_flags

    # 4. Unmet Signal pauses automatically and clears routed flags
    p_aveva = orchestrate_program_flags(
        "aveva",
        eligibility_db_path=str(db_path),
        live_signal_score=0.33,
        has_api_credentials=True,
        offline=True,
    )
    assert p_aveva.paused is True
    assert p_aveva.status == "paused_signal_requirement"
    assert p_aveva.routed_cli_flags == []

    # 5. Violation Pause Gate halts on critical secret/RoE/Signal violation and writes sentinel
    sentinel = tmp_path / ".pause_scheduled_hunt"
    gate = evaluate_violation_pause(
        program_plan=p_chia,
        draft_violations=[{"file": "draft.md", "violations": [{"code": "SECRET_LEAK:github_pat", "severity": "CRITICAL"}]}],
        pause_sentinel_path=sentinel,
        dry_run=False,
    )
    assert gate["paused"] is True
    assert gate["quality_gates_passed"] is False
    assert gate["action"] == "PAUSE_AND_HOLD"
    assert gate["pause_sentinel_written"] is True
    assert sentinel.is_file()

