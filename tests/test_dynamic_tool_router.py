"""Unit and integration tests for engine.dynamic_tool_router."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from engine.dynamic_tool_router import (
    ALLOWED_ACTIVE_SCAN_TOOLS,
    DEFAULT_ALLOWLIST_REL_PATH,
    LIVE_ASSET_TYPES,
    _get_free_ram_gb,
    _is_private_or_loopback_host,
    evaluate_live_active_scan_policy,
    plan_dynamic_tool_routing,
    route_heavy_local_tools,
)


def test_constants_and_free_ram_fail_closed(monkeypatch):
    assert DEFAULT_ALLOWLIST_REL_PATH == "config/approved_live_hosts.json"
    assert "nuclei" in ALLOWED_ACTIVE_SCAN_TOOLS
    assert "owasp_zap" in ALLOWED_ACTIVE_SCAN_TOOLS
    assert "SOURCE_CODE" not in LIVE_ASSET_TYPES
    assert {"URL", "WILDCARD", "API", "IP_ADDRESS", "CIDR"} == LIVE_ASSET_TYPES

    fake_psutil = SimpleNamespace(virtual_memory=lambda: SimpleNamespace(available=12 * (1024 ** 3)))
    monkeypatch.setitem(__import__("sys").modules, "psutil", fake_psutil)
    assert _get_free_ram_gb() == pytest.approx(12.0)

    # Fail-closed when psutil and OS probes fail
    broken_psutil = SimpleNamespace(virtual_memory=MagicMock(side_effect=RuntimeError("no mem")))
    monkeypatch.setitem(__import__("sys").modules, "psutil", broken_psutil)
    with patch("engine.dynamic_tool_router.os.name", "posix"), patch(
        "engine.dynamic_tool_router.os.path.isfile", return_value=False
    ):
        assert _get_free_ram_gb() == 0.0


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("localhost", True),
        ("api.localhost", True),
        ("svc.local", True),
        ("db.internal", True),
        ("127.0.0.1", True),
        ("10.1.2.3", True),
        ("172.16.5.4", True),
        ("192.168.1.10", True),
        ("169.254.169.254", True),
        ("0.0.0.0", True),
        ("224.0.0.1", True),
        ("::1", True),
        ("::ffff:127.0.0.1", True),
        ("", True),
        ("93.184.216.34", False),
        ("api.example.com", False),
    ],
)
def test_private_or_loopback_host_detection(host: str, expected: bool):
    assert _is_private_or_loopback_host(host) is expected


def test_route_heavy_local_tools_resource_and_cli_gates():
    all_clis = {"codeql": True, "codex": True, "claude": True, "strix": True}

    # Low RAM (<8GB): disables CodeQL & Strix, allows codex + diff_review when CPU < 80 & diff present
    res_low_ram = route_heavy_local_tools(
        free_ram_gb=6.5,
        cpu_busy_pct=20.0,
        docker_running=True,
        cli_overrides=all_clis,
        has_git_diff_override=True,
    )
    assert res_low_ram["enable_codeql"] is False
    assert res_low_ram["enable_strix"] is False
    assert res_low_ram["enable_diff_review"] is True
    assert res_low_ram["enable_codex_review"] is True
    assert "insufficient_free_ram" in res_low_ram["reasons"]["enable_codeql"]

    # Mid RAM (8.5GB): CodeQL OK, Strix blocked (<10GB)
    res_mid_ram = route_heavy_local_tools(
        free_ram_gb=8.5,
        cpu_busy_pct=30.0,
        docker_running=True,
        cli_overrides=all_clis,
        has_git_diff_override=False,
    )
    assert res_mid_ram["enable_codeql"] is True
    assert res_mid_ram["enable_strix"] is False
    assert res_mid_ram["enable_diff_review"] is False
    assert "no_git_diff" in res_mid_ram["reasons"]["enable_diff_review"]

    # High CPU (82%): only diff_review survives (<85%), codex/codeql/strix disabled
    res_high_cpu = route_heavy_local_tools(
        free_ram_gb=32.0,
        cpu_busy_pct=82.0,
        docker_running=True,
        cli_overrides=all_clis,
        has_git_diff_override=True,
    )
    assert res_high_cpu["enable_diff_review"] is True
    assert res_high_cpu["enable_codex_review"] is False
    assert res_high_cpu["enable_codeql"] is False
    assert res_high_cpu["enable_strix"] is False

    # Extreme CPU (90%): all disabled
    res_max_cpu = route_heavy_local_tools(
        free_ram_gb=32.0,
        cpu_busy_pct=90.0,
        docker_running=True,
        cli_overrides=all_clis,
        has_git_diff_override=True,
    )
    assert not any(
        res_max_cpu[k]
        for k in ("enable_diff_review", "enable_codeql", "enable_strix", "enable_codex_review")
    )

    # Docker off blocks Strix
    res_no_docker = route_heavy_local_tools(
        free_ram_gb=16.0,
        cpu_busy_pct=15.0,
        docker_running=False,
        cli_overrides=all_clis,
        has_git_diff_override=True,
    )
    assert res_no_docker["enable_strix"] is False
    assert "docker_not_running" in res_no_docker["reasons"]["enable_strix"]

    # StrixAdapter eligible True vs False vs Exception fail-closed
    with patch("engine.ensemble_orchestrator.StrixAdapter.evaluate_resources", return_value={"eligible": True, "reasons": []}):
        res_strix_ok = route_heavy_local_tools(
            free_ram_gb=16.0,
            cpu_busy_pct=15.0,
            docker_running=True,
            cli_overrides=all_clis,
            has_git_diff_override=True,
        )
    assert res_strix_ok["enable_strix"] is True

    with patch("engine.ensemble_orchestrator.StrixAdapter.evaluate_resources", side_effect=RuntimeError("boom")):
        res_strix_err = route_heavy_local_tools(
            free_ram_gb=16.0,
            cpu_busy_pct=15.0,
            docker_running=True,
            cli_overrides=all_clis,
            has_git_diff_override=True,
        )
    assert res_strix_err["enable_strix"] is False
    assert "strix_adapter_error" in res_strix_err["reasons"]["enable_strix"]

    # Missing CLIs
    res_no_cli = route_heavy_local_tools(
        free_ram_gb=32.0,
        cpu_busy_pct=5.0,
        docker_running=True,
        cli_overrides={"codeql": False, "codex": False, "claude": False, "strix": False},
        has_git_diff_override=True,
    )
    assert not any(
        res_no_cli[k]
        for k in ("enable_diff_review", "enable_codeql", "enable_strix", "enable_codex_review")
    )


def _write_allowlist(path: Path, entries: list) -> Path:
    path.write_text(json.dumps({"entries": entries}), encoding="utf-8")
    return path


def test_live_policy_passive_only_and_gateway_and_global_ban(tmp_path: Path):
    now = datetime(2026, 12, 17, 12, 0, 0, tzinfo=timezone.utc)
    allowlist = _write_allowlist(
        tmp_path / "approved.json",
        [
            {
                "program_handle": "acme",
                "host": "api.acme.example",
                "approved_by": "operator",
                "approved_at_utc": "2026-12-17T00:00:00Z",
                "expires_at_utc": "2026-12-24T00:00:00Z",
                "max_rps": 3.0,
                "allowed_tools": ["httpx", "nuclei"],
            }
        ],
    )
    live_scopes = [
        {
            "asset_type": "URL",
            "asset_identifier": "https://api.acme.example/v1",
            "eligible_for_submission": True,
            "eligible_for_bounty": True,
        }
    ]

    # Source-code only -> passive_only
    res_passive = evaluate_live_active_scan_policy(
        "acme",
        [{"asset_type": "SOURCE_CODE", "asset_identifier": "https://github.com/acme/app", "eligible_for_submission": True, "eligible_for_bounty": True}],
        allowlist_path=allowlist,
        now_utc=now,
    )
    assert res_passive["decision"] == "passive_only"
    assert res_passive["authorized"] is False
    assert res_passive["submission_allowed"] is False
    assert res_passive["auto_submit_forbidden"] is True
    assert res_passive["draft_only_hitl_enforced"] is True

    # Gateway required overrides allowlist
    res_gw = evaluate_live_active_scan_policy(
        "acme",
        live_scopes,
        gateway_required=True,
        allowlist_path=allowlist,
        now_utc=now,
    )
    assert res_gw["decision"] == "blocked_gateway_vpn_required"
    assert res_gw["authorized"] is False

    # Global policy prohibition overrides allowlist
    res_ban = evaluate_live_active_scan_policy(
        "acme",
        live_scopes,
        policy_text="Automated scanning is strictly prohibited. No OWASP ZAP or Nuclei.",
        allowlist_path=allowlist,
        now_utc=now,
    )
    assert res_ban["decision"] == "blocked_policy_automated_scanning_forbidden"
    assert res_ban["authorized"] is False
    assert len(res_ban["matched_policy_rules"]) >= 2


def test_live_policy_per_scope_ban_and_hitl_ready_with_hints(tmp_path: Path):
    now = datetime(2026, 12, 17, 12, 0, 0, tzinfo=timezone.utc)
    # All live scopes banned by instruction -> blocked_policy_automated_scanning_forbidden
    res_all_banned = evaluate_live_active_scan_policy(
        "acme",
        [
            {
                "attributes": {
                    "asset_type": "URL",
                    "asset_identifier": "https://staging.acme.example",
                    "eligible_for_submission": True,
                    "eligible_for_bounty": True,
                    "instruction": "Do not fuzz or run automated scanners on this endpoint.",
                }
            }
        ],
        allowlist_path=tmp_path / "missing.json",
        now_utc=now,
    )
    assert res_all_banned["decision"] == "blocked_policy_automated_scanning_forbidden"
    assert res_all_banned["authorized"] is False

    # Excluded + partial instruction ban + ready_for_hitl_approval with hints
    res_hitl = evaluate_live_active_scan_policy(
        "acme",
        [
            {
                "asset_type": "URL",
                "asset_identifier": "https://excluded.acme.example",
                "eligible_for_submission": True,
                "eligible_for_bounty": True,
            },
            {
                "asset_type": "URL",
                "asset_identifier": "https://banned.acme.example",
                "eligible_for_submission": True,
                "eligible_for_bounty": True,
                "instruction": "No automated scanning permitted.",
            },
            {
                "attributes": {
                    "asset_type": "API",
                    "asset_identifier": "https://api.acme.example/graphql",
                    "eligible_for_submission": True,
                    "eligible_for_bounty": True,
                    "instruction": "Limit to 60 requests per minute and include X-HackerOne-Research header.",
                }
            },
        ],
        policy_text="Testing allowed up to 5 requests per second. Send X-Bug-Bounty header.",
        scope_exclusions=["excluded.acme.example"],
        allowlist_path=tmp_path / "missing.json",
        now_utc=now,
    )
    assert res_hitl["decision"] == "ready_for_hitl_approval"
    assert res_hitl["authorized"] is False
    assert res_hitl["candidate_hosts"] == ["api.acme.example"]
    assert res_hitl["rate_limit_hint"]["max_rps"] == pytest.approx(1.0)
    assert "X-HackerOne-Research" in res_hitl["required_headers_hint"]
    assert "X-Bug-Bounty" in res_hitl["required_headers_hint"]
    assert "--host api.acme.example" in res_hitl["recommended_command"]


def test_live_policy_allowlist_matching_and_fail_closed_rejections(tmp_path: Path):
    now = datetime(2026, 12, 17, 12, 0, 0, tzinfo=timezone.utc)
    scopes = [
        {
            "asset_type": "WILDCARD",
            "asset_identifier": "*.example.com",
            "eligible_for_submission": True,
            "eligible_for_bounty": True,
        },
        {
            "asset_type": "CIDR",
            "asset_identifier": "198.51.100.0/24",
            "eligible_for_submission": True,
            "eligible_for_bounty": True,
        },
    ]

    # Malformed JSON fails closed
    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not valid json", encoding="utf-8")
    res_bad = evaluate_live_active_scan_policy("prog", scopes, allowlist_path=bad_json, now_utc=now)
    assert res_bad["decision"] == "ready_for_hitl_approval"
    assert res_bad["authorized"] is False
    assert res_bad["allowlist_error"] is not None

    # Comprehensive allowlist validation (1 valid + 9 rejected)
    valid_approved = (now - timedelta(hours=2)).isoformat()
    valid_expires = (now + timedelta(days=5)).isoformat()
    expired_at = (now - timedelta(minutes=1)).isoformat()

    entries = [
        # Valid wildcard subdomain + clamped max_rps (50 -> 20, capped by hint 5.0)
        {
            "program_handle": "prog",
            "host": "a.b.example.com",
            "approved_by": "sec-lead",
            "approved_at_utc": valid_approved,
            "expires_at_utc": valid_expires,
            "max_rps": 50.0,
            "required_headers": {"X-HackerOne-Research": "user1"},
            "allowed_tools": ["httpx", "nuclei", "unknown_tool"],
        },
        # Invalid: looks like suffix attack evil-example.com
        {
            "program_handle": "prog",
            "host": "evil-example.com",
            "approved_by": "sec-lead",
            "approved_at_utc": valid_approved,
            "expires_at_utc": valid_expires,
            "allowed_tools": ["httpx"],
        },
        # Invalid: bare example.com does not match *.example.com
        {
            "program_handle": "prog",
            "host": "example.com",
            "approved_by": "sec-lead",
            "approved_at_utc": valid_approved,
            "expires_at_utc": valid_expires,
            "allowed_tools": ["httpx"],
        },
        # Invalid: wildcard in allowlist rejected
        {
            "program_handle": "prog",
            "host": "*.example.com",
            "approved_by": "sec-lead",
            "approved_at_utc": valid_approved,
            "expires_at_utc": valid_expires,
            "allowed_tools": ["httpx"],
        },
        # Invalid: private/metadata IP rejected
        {
            "program_handle": "prog",
            "host": "169.254.169.254",
            "approved_by": "sec-lead",
            "approved_at_utc": valid_approved,
            "expires_at_utc": valid_expires,
            "allowed_tools": ["httpx"],
        },
        # Invalid: expired
        {
            "program_handle": "prog",
            "host": "sub.example.com",
            "approved_by": "sec-lead",
            "approved_at_utc": valid_approved,
            "expires_at_utc": expired_at,
            "allowed_tools": ["httpx"],
        },
        # Invalid: empty allowed_tools
        {
            "program_handle": "prog",
            "host": "sub2.example.com",
            "approved_by": "sec-lead",
            "approved_at_utc": valid_approved,
            "expires_at_utc": valid_expires,
            "allowed_tools": [],
        },
    ]
    good_json = _write_allowlist(tmp_path / "good.json", entries)

    res_ok = evaluate_live_active_scan_policy(
        "prog",
        scopes,
        policy_text="Rate limit 5 requests per second.",
        latest_policy_version_at=(now - timedelta(days=1)).isoformat(),
        allowlist_path=good_json,
        now_utc=now,
    )
    assert res_ok["decision"] == "approved_allowlist"
    assert res_ok["authorized"] is True
    assert len(res_ok["approved_entries"]) == 1
    approved = res_ok["approved_entries"][0]
    assert approved["host"] == "a.b.example.com"
    assert approved["max_rps"] == pytest.approx(5.0)
    assert approved["allowed_tools"] == ["httpx", "nuclei"]
    assert len(res_ok["invalidated_allowlist_entries"]) == 6
    reasons = {e["host"]: e["reason"] for e in res_ok["invalidated_allowlist_entries"]}
    assert reasons["evil-example.com"] == "host_not_in_eligible_live_scope"
    assert reasons["example.com"] == "host_not_in_eligible_live_scope"
    assert reasons["*.example.com"] == "invalid_or_wildcard_host"
    assert reasons["169.254.169.254"] == "private_or_loopback_host_rejected"
    assert reasons["sub.example.com"] == "approval_expired"
    assert reasons["sub2.example.com"] == "empty_or_invalid_allowed_tools"

    # Policy updated AFTER approval invalidates previously valid entry
    res_stale = evaluate_live_active_scan_policy(
        "prog",
        scopes,
        latest_policy_version_at=(now - timedelta(minutes=10)).isoformat(),
        allowlist_path=good_json,
        now_utc=now,
    )
    assert res_stale["decision"] == "ready_for_hitl_approval"
    assert res_stale["authorized"] is False
    assert any(
        e["host"] == "a.b.example.com" and e["reason"] == "policy_updated_after_approval"
        for e in res_stale["invalidated_allowlist_entries"]
    )


def test_mcp_and_mantis_integration_dynamic_router(tmp_path: Path):
    from mcp_server import TerminatorMCPServer

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("print('ok')\n", encoding="utf-8")

    srv = TerminatorMCPServer(db_path=str(tmp_path / "mcp.db"), workspace_root=tmp_path)
    try:
        tool_names = [t["name"] for t in srv._get_tool_definitions()]
        assert "plan_dynamic_tool_routing" in tool_names

        out = srv._execute_tool(
            "plan_dynamic_tool_routing",
            {
                "target_path": str(repo),
                "program_handle": "acme",
                "structured_scopes": [
                    {
                        "asset_type": "URL",
                        "asset_identifier": "https://api.acme.example",
                        "eligible_for_submission": True,
                        "eligible_for_bounty": True,
                    }
                ],
                "free_ram_gb": 4.0,
                "cpu_busy_pct": 10.0,
                "docker_running": False,
                "allowlist_path": str(tmp_path / "nonexistent_allowlist.json"),
            },
        )
        assert out["status"] == "ok"
        assert out["submission_allowed"] is False
        assert out["auto_submit_forbidden"] is True
        assert out["draft_only_hitl_enforced"] is True
        assert out["heavy_local"]["enable_codeql"] is False
        assert out["heavy_local"]["enable_strix"] is False
        assert out["live_active"]["decision"] == "ready_for_hitl_approval"

        with pytest.raises(PermissionError):
            srv._execute_tool("plan_dynamic_tool_routing", {"shell": True})

        with pytest.raises(PermissionError):
            srv._execute_tool(
                "plan_dynamic_tool_routing",
                {"allowlist_path": str(tmp_path.parent / "outside.json")},
            )
    finally:
        srv.db.close()

    # Verify plan_dynamic_tool_routing direct helper
    combined = plan_dynamic_tool_routing(
        str(repo),
        "acme",
        [],
        free_ram_gb=2.0,
        cpu_busy_pct=95.0,
        docker_running=False,
        allowlist_path=tmp_path / "none.json",
    )
    assert combined["submission_allowed"] is False
    assert combined["live_active"]["decision"] == "passive_only"

    # Verify run_unified_all_scans(..., auto_route_heavy_local=True) passes routed flags
    from engine.mantis_integrator import run_unified_all_scans

    captured_kwargs = {}

    class _FakeOrchestrator:
        def __init__(self, *args, **kwargs):
            pass

        def run_free_scanners(self, scan_root, **kwargs):
            captured_kwargs.update(kwargs)
            return {
                "status": "ok",
                "runtime_capabilities": {},
                "planner": {},
                "scanners": {},
                "total_findings": 0,
                "findings": [],
            }

    routed_stub = {
        "enable_diff_review": True,
        "enable_codeql": False,
        "enable_strix": True,
        "enable_codex_review": True,
        "free_ram_gb": 12.0,
        "cpu_busy_pct": 15.0,
        "docker_running": True,
        "reasons": {"enable_codeql": "disabled: test"},
    }

    with (
        patch("engine.dynamic_tool_router.route_heavy_local_tools", return_value=routed_stub),
        patch("engine.ensemble_orchestrator.EnsembleOrchestrator", _FakeOrchestrator),
        patch("engine.mantis_integrator.MantisIntegrator.run_scan", return_value={"total_findings": 0, "findings": [], "report_files": {}}),
        patch("engine.aiscan_integrator.AiscanIntegrator.scan_target", return_value={"total_findings": 0, "findings": [], "endpoints": []}),
        patch("engine.rea_integrator.ReaIntegrator.analyze", return_value=SimpleNamespace(to_dict=lambda: {"status": "ok", "findings": [], "discovered_endpoints": [], "ai_sinks": [], "ipc_channels": []})),
    ):
        scan_res = run_unified_all_scans(
            repo=str(repo),
            reports_dir=str(tmp_path / "reports"),
            enable_preflight=False,
            enable_pqc_cbom=False,
            enable_pe_audit=False,
            enable_arxiv_detect=False,
            enable_last30days_skills=False,
            enable_verification_inversion=False,
            enable_droid_llm_hunter=False,
            enable_har_hunt=False,
            enable_rea=False,
            enable_exhaustive_local=False,
            use_fusion=False,
            mantis_mode="fast",
            auto_route_heavy_local=True,
        )

    assert scan_res["heavy_local_routing"] == routed_stub
    assert captured_kwargs["enable_diff_review"] is True
    assert captured_kwargs["enable_codeql"] is False
    assert captured_kwargs["enable_strix"] is True
    assert captured_kwargs["enable_codex_review"] is True
