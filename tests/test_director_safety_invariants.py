"""
Milestone M1 Safety Invariants & Hardening Regression Suite
==========================================================
Verifies all unconditional safety invariants across the hardened `rfchunt` modules:
  1. Unconditional code-level Draft-Only HITL enforcement (MCP, CLI, Hunter, Porter, BugBounty MCP).
  2. JSON-RPC stdout framing isolation in `bugbounty_mcp_server.serve_stdio()`.
  3. Strictly read-only Gmail sync (`gmail.readonly` across file tokens, OAuth refresh, env-var `tokeninfo`)
     and zero-write `dry_run=True` for `art_sync_gmail_hackerone_rl`.
  4. Proxy parsing parity (`socks5://`, portless scheme defaults, `"none"` disable).
  5. `autoprovision.py` atomic `O_CREAT|O_EXCL` lockfile, live-holder dedup, 45s/dead-PID stale recovery,
     parent-PID watchdog, and read-only `tools/toolchains/` discovery.
  6. `hunt.py:manage_os_schedule` deprecation notice without `schtasks`.
  7. Static AST + code scan across all 13 modified M1 files asserting zero `winget`, `OllamaSetup.exe`,
     `schtasks`, `powershell.exe` / `powershell -Command`, `shell=True`, `os.system`, or `winreg`.
"""

from __future__ import annotations

import ast
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import threading
import time
from types import SimpleNamespace
from typing import Any, Dict, List
from unittest.mock import MagicMock, patch

import pytest

RFCHUNT_ROOT = Path(__file__).resolve().parent.parent

M1_OWNED_PRODUCTION_FILES: List[Path] = [
    RFCHUNT_ROOT / "autoprovision.py",
    RFCHUNT_ROOT / "ollama_manager.py",
    RFCHUNT_ROOT / "engine" / "tool_provisioner.py",
    RFCHUNT_ROOT / "mcp_server.py",
    RFCHUNT_ROOT / "bugbounty_mcp_server.py",
    RFCHUNT_ROOT / "engine" / "cli_parser.py",
    RFCHUNT_ROOT / "engine" / "cli_cmd_ops.py",
    RFCHUNT_ROOT / "engine" / "hackerone_porter.py",
    RFCHUNT_ROOT / "engine" / "autonomous_24x7_hunter.py",
    RFCHUNT_ROOT / "engine" / "gmail_h1_rl_ingester.py",
    RFCHUNT_ROOT / "engine" / "deep_repo_audit.py",
    RFCHUNT_ROOT / "engine" / "cli_cmd_scanners.py",
    RFCHUNT_ROOT / "hunt.py",
]


def _make_sample_draft(tmp_path: Path) -> Any:
    from engine.epistemic_state import EpistemicStatus
    from engine.hackerone_porter import HackerOneReportDraft

    return HackerOneReportDraft(
        draft_id="draft_m1_001",
        fingerprint="fp_m1_001",
        program_handle="shopify",
        submit_url="https://hackerone.com/shopify/reports/new",
        title="Verified Auth Bypass in Demo Endpoint",
        weakness_cwe="CWE-287",
        severity_rating="high",
        asset_identifier="https://github.com/Shopify/demo",
        evidence_lane="LANE_1_PROVEN",
        poe_level=3,
        epistemic_status=EpistemicStatus.PROVEN_RUNTIME.value,
        poc_verified_runtime=1,
        vulnerability_information="Detailed verified PoC output " * 10,
        impact="Unauthorized administrative access.",
        source_rule_id="AUTH-001",
        source_scanner="deep_audit",
        scope_match_status="in_scope",
        markdown_path=str(tmp_path / "draft_m1_001.md"),
    )


# ---------------------------------------------------------------------------
# 1. Unconditional Draft-Only HITL Enforcement
# ---------------------------------------------------------------------------


def test_mcp_build_autohunt_config_forces_draft_only_regardless_of_args(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from mcp_server import TerminatorMCPServer

    monkeypatch.setenv("RFCHUNT_HACKERONE_COOL_OFF", "0")
    srv = TerminatorMCPServer(db_path=str(tmp_path / "t.db"))
    cfg, _out = srv._build_autohunt_config(
        {
            "submission_mode": "auto_submit_clean",
            "pre_authorized_submit": True,
            "delivery_mode": "api",
            "dry_run": False,
            "output_dir": str(tmp_path / "reports"),
        }
    )
    assert cfg.submission_mode == "draft_only"
    assert cfg.pre_authorized_submit is False


def test_mcp_post_ready_drafts_locks_delivery_mode_to_api_draft(tmp_path: Path) -> None:
    from mcp_server import TerminatorMCPServer

    srv = TerminatorMCPServer(db_path=str(tmp_path / "t.db"))
    resp = srv.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "post_ready_drafts",
                "arguments": {
                    "delivery_mode": "api",
                    "dry_run": False,
                    "output_dir": str(tmp_path / "reports"),
                },
            },
        }
    )
    assert "error" not in resp
    data = json.loads(resp["result"]["content"][0]["text"])
    assert data["delivery_mode"] == "api_draft"
    assert data["auto_submitted"] is False
    assert data["submission_allowed"] is False
    assert data["draft_only_hitl_enforced"] is True

    err_resp = srv.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "post_ready_drafts",
                "arguments": {
                    "delivery_mode": "browser",
                    "dry_run": False,
                    "output_dir": str(tmp_path / "reports"),
                },
            },
        }
    )
    assert "error" in err_resp
    assert "Draft-Only HITL" in err_resp["error"]["message"]


def test_bugbounty_mcp_rejects_submit_approved_draft_and_hides_from_schema(tmp_path: Path) -> None:
    from bugbounty_mcp_server import TOOLS_SCHEMA, BugBountyMCPServer, build_browser_handoff_spec

    handoff_schema = next(t for t in TOOLS_SCHEMA if t["name"] == "bb_browser_handoff_spec")
    assert "submit_approved_draft" not in handoff_schema["inputSchema"]["properties"]["action"]["enum"]

    with pytest.raises(PermissionError, match="Draft-Only HITL"):
        build_browser_handoff_spec(
            platform="hackerone",
            program_handle="shopify",
            action="submit_approved_draft",
        )

    srv = BugBountyMCPServer()
    resp = srv.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {
                "name": "bb_browser_handoff_spec",
                "arguments": {
                    "platform": "hackerone",
                    "program_handle": "shopify",
                    "action": "submit_approved_draft",
                },
            },
        }
    )
    assert resp["result"]["isError"] is True
    assert "draft_only_hitl_enforced" in resp["result"]["content"][0]["text"]

    safe_spec = build_browser_handoff_spec(
        platform="hackerone",
        program_handle="shopify",
        action="stage_draft",
        staged_draft_path=str(tmp_path / "d.json"),
    )
    assert safe_spec["submission_allowed"] is False
    assert safe_spec["draft_only_hitl_enforced"] is True


def test_cli_cmd_ops_unconditionally_refuses_submit_flags(tmp_path: Path) -> None:
    from engine.cli_cmd_ops import cmd_hackerone, cmd_hunt_24x7

    with pytest.raises(PermissionError, match="Draft-Only HITL"):
        cmd_hackerone(
            SimpleNamespace(
                output_dir=str(tmp_path),
                hackerone_submit_api=True,
                hackerone_submit_on_clean=False,
                dry_run=False,
            )
        )

    with pytest.raises(PermissionError, match="Draft-Only HITL"):
        cmd_hackerone(
            SimpleNamespace(
                output_dir=str(tmp_path),
                hackerone_submit_api=False,
                hackerone_submit_on_clean=True,
                dry_run=True,
            )
        )

    with pytest.raises(PermissionError, match="Draft-Only HITL"):
        cmd_hunt_24x7(
            SimpleNamespace(
                output_dir=str(tmp_path),
                auto_submit_clean=True,
                pre_authorized_submit=True,
                dry_run=False,
            )
        )

    with pytest.raises(PermissionError, match="Draft-Only HITL"):
        cmd_hunt_24x7(
            SimpleNamespace(
                output_dir=str(tmp_path),
                auto_submit_clean=False,
                pre_authorized_submit=False,
                post_ready=True,
                dry_run=False,
            )
        )


def test_hackerone_porter_unconditionally_refuses_all_submit_entrypoints(tmp_path: Path) -> None:
    from engine.hackerone_porter import (
        HackerOneApiClient,
        HackerOneCampaign,
        HackerOneComputerUsePorter,
        HackerOnePorter,
    )

    draft = _make_sample_draft(tmp_path)
    api = HackerOneApiClient(workspace_root=tmp_path)
    with pytest.raises(PermissionError, match="Draft-Only HITL"):
        api.submit_report_intent("12345", draft, hitl_approved=True, dry_run=False)
    with pytest.raises(PermissionError, match="Draft-Only HITL"):
        api.submit_report_api(draft, hitl_approved=True, dry_run=False)

    porter = HackerOnePorter(output_dir=tmp_path)
    with pytest.raises(PermissionError, match="Draft-Only HITL"):
        porter.submit_draft_if_clean(draft, hitl_approved=True, dry_run=False)

    browser = HackerOneComputerUsePorter()
    camp = HackerOneCampaign(
        handle="shopify",
        name="Shopify",
        url="https://hackerone.com/shopify",
        submit_url="https://hackerone.com/shopify/reports/new",
    )
    with pytest.raises(PermissionError, match="Draft-Only HITL"):
        browser.run_hitl_browser_session(camp, [draft], submit_if_no_violations=True, hitl_approved=True, dry_run=True)


def test_autonomous_24x7_hunter_enforces_draft_only_hitl(tmp_path: Path) -> None:
    from engine.autonomous_24x7_hunter import Autonomous24x7Config, Autonomous24x7Hunter, VALID_SUBMISSION_MODES

    assert VALID_SUBMISSION_MODES == ("draft_only",)
    cfg = Autonomous24x7Config(
        output_dir=str(tmp_path / "auto"),
        hackerone_output_dir=str(tmp_path / "h1"),
        submission_mode="auto_submit_clean",
        pre_authorized_submit=True,
        dry_run=True,
    )
    assert cfg.submission_mode == "draft_only"
    assert cfg.pre_authorized_submit is False

    hunter = Autonomous24x7Hunter(cfg)
    readiness = hunter.check_post_readiness()
    assert readiness["can_post_now"] is False
    assert "draft_only_hitl_enforced" in readiness["blockers"]

    plan = hunter.build_dry_run_plan()
    assert plan["auto_submit_armed"] is False
    assert plan["submission_mode"] == "draft_only"
    assert plan["pre_authorized_submit"] is False
    assert plan["draft_only_hitl_enforced"] is True

    with pytest.raises(PermissionError, match="Draft-Only HITL"):
        hunter.post_ready_drafts(dry_run=False)

    draft = _make_sample_draft(tmp_path)
    assert (
        hunter._try_post_completed_draft_immediately(
            draft,
            None,
            None,
            cycle_no=1,
            stage_label="stage",
            repo_path=str(tmp_path),
            eager_ctx={},
        )
        is None
    )


# ---------------------------------------------------------------------------
# 2. bugbounty_mcp_server.serve_stdio() Stdout JSON-RPC Isolation
# ---------------------------------------------------------------------------


def test_bugbounty_serve_stdio_routes_stray_prints_to_stderr(monkeypatch: pytest.MonkeyPatch) -> None:
    import bugbounty_mcp_server as bb

    fake_stdin = io.StringIO(
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}) + "\n"
        + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "bb_noisy_test", "arguments": {}}}) + "\n"
    )
    fake_stdout = io.StringIO()
    fake_stderr = io.StringIO()

    def _noisy_dispatch(self: Any, name: str, args: dict) -> dict:
        print("STRAY_OODA_BANNER_SHOULD_GO_TO_STDERR")
        return {"ok": True, "tool": name}

    monkeypatch.setattr(sys, "stdin", fake_stdin)
    monkeypatch.setattr(sys, "stdout", fake_stdout)
    monkeypatch.setattr(sys, "stderr", fake_stderr)
    monkeypatch.setattr(bb.BugBountyMCPServer, "_dispatch_tool", _noisy_dispatch)

    bb.serve_stdio()

    out_lines = [line for line in fake_stdout.getvalue().splitlines() if line.strip()]
    assert len(out_lines) == 2
    for line in out_lines:
        frame = json.loads(line)
        assert frame["jsonrpc"] == "2.0"
    assert "STRAY_OODA_BANNER_SHOULD_GO_TO_STDERR" not in fake_stdout.getvalue()
    assert "STRAY_OODA_BANNER_SHOULD_GO_TO_STDERR" in fake_stderr.getvalue()


# ---------------------------------------------------------------------------
# 3. Strictly Read-Only Gmail Sync & Dry-Run Immutability
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_scope",
    [
        None,
        "",
        "https://www.googleapis.com/auth/gmail.send",
        "https://www.googleapis.com/auth/gmail.modify",
        "https://www.googleapis.com/auth/gmail.compose",
        "https://mail.google.com/",
        "https://www.googleapis.com/auth/gmail.insert",
        "https://www.googleapis.com/auth/gmail.readonly https://www.googleapis.com/auth/gmail.modify",
    ],
)
def test_gmail_token_bundle_rejects_missing_or_non_readonly_scopes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    bad_scope: Any,
) -> None:
    from engine.gmail_h1_rl_ingester import _load_gmail_api_token_bundle

    for k in (
        "RFCHUNT_GMAIL_ACCESS_TOKEN",
        "RFCHUNT_GMAIL_REFRESH_TOKEN",
        "RFCHUNT_GMAIL_CLIENT_ID",
        "RFCHUNT_GMAIL_CLIENT_SECRET",
    ):
        monkeypatch.delenv(k, raising=False)

    tok_file = tmp_path / "gmail_tok.json"
    payload: Dict[str, Any] = {"access_token": "tok_abc", "refresh_token": "ref_abc"}
    if bad_scope is not None:
        payload["scope"] = bad_scope
    tok_file.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(PermissionError):
        _load_gmail_api_token_bundle(token_file=tok_file)


def test_gmail_token_bundle_accepts_strict_readonly_scope(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from engine.gmail_h1_rl_ingester import GMAIL_READONLY_SCOPE, _load_gmail_api_token_bundle

    for k in (
        "RFCHUNT_GMAIL_ACCESS_TOKEN",
        "RFCHUNT_GMAIL_REFRESH_TOKEN",
        "RFCHUNT_GMAIL_CLIENT_ID",
        "RFCHUNT_GMAIL_CLIENT_SECRET",
    ):
        monkeypatch.delenv(k, raising=False)

    tok_file = tmp_path / "gmail_tok_ok.json"
    tok_file.write_text(
        json.dumps({"access_token": "tok_ok", "scope": GMAIL_READONLY_SCOPE}),
        encoding="utf-8",
    )
    bundle = _load_gmail_api_token_bundle(token_file=tok_file)
    assert bundle["access_token"] == "tok_ok"
    assert bundle["scope"] == GMAIL_READONLY_SCOPE


def test_gmail_refresh_response_rejects_non_readonly_scope(monkeypatch: pytest.MonkeyPatch) -> None:
    import urllib.request
    from engine.gmail_h1_rl_ingester import GMAIL_READONLY_SCOPE, _refresh_gmail_api_access_token

    bundle = {
        "client_id": "cid",
        "client_secret": "csec",
        "refresh_token": "rtok",
        "token_uri": "https://oauth2.googleapis.com/token",
    }

    def _mock_urlopen(payload_dict: Dict[str, Any]):
        class _Resp:
            def __enter__(self):
                return self

            def __exit__(self, *args: Any):
                return False

            def read(self) -> bytes:
                return json.dumps(payload_dict).encode("utf-8")

        return lambda req, timeout=20.0: _Resp()

    # Missing scope -> fail closed
    monkeypatch.setattr(urllib.request, "urlopen", _mock_urlopen({"access_token": "new_tok"}))
    tok, err = _refresh_gmail_api_access_token(bundle)
    assert tok == ""
    assert err and "missing required scope" in err.lower()

    # Write scope -> fail closed
    monkeypatch.setattr(
        urllib.request,
        "urlopen",
        _mock_urlopen({"access_token": "new_tok", "scope": "https://www.googleapis.com/auth/gmail.modify"}),
    )
    tok2, err2 = _refresh_gmail_api_access_token(bundle)
    assert tok2 == ""
    assert err2 and "non-readonly" in err2.lower()

    # Strictly readonly -> succeeds
    monkeypatch.setattr(
        urllib.request,
        "urlopen",
        _mock_urlopen({"access_token": "new_tok_ro", "scope": GMAIL_READONLY_SCOPE}),
    )
    tok3, err3 = _refresh_gmail_api_access_token(bundle)
    assert tok3 == "new_tok_ro"
    assert err3 is None


def test_gmail_env_var_token_verified_via_tokeninfo_get_only(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import urllib.request
    from engine.gmail_h1_rl_ingester import GMAIL_READONLY_SCOPE, fetch_hackerone_emails_via_gmail_api

    monkeypatch.setenv("RFCHUNT_GMAIL_ACCESS_TOKEN", "env_tok_123")
    monkeypatch.delenv("RFCHUNT_GMAIL_REFRESH_TOKEN", raising=False)
    monkeypatch.delenv("RFCHUNT_GMAIL_CLIENT_ID", raising=False)
    monkeypatch.delenv("RFCHUNT_GMAIL_CLIENT_SECRET", raising=False)

    seen_requests: List[Any] = []

    def _make_urlopen(tokeninfo_payload: Dict[str, Any]):
        def _fake_open(req: Any, timeout: float = 20.0):
            seen_requests.append((req.get_method(), req.full_url))

            class _Resp:
                def __enter__(self):
                    return self

                def __exit__(self, *args: Any):
                    return False

                def read(self) -> bytes:
                    if "oauth2.googleapis.com/tokeninfo" in req.full_url:
                        return json.dumps(tokeninfo_payload).encode("utf-8")
                    return json.dumps({"messages": []}).encode("utf-8")

            return _Resp()

        return _fake_open

    # Non-readonly env token rejected before touching Gmail API
    monkeypatch.setattr(
        urllib.request,
        "urlopen",
        _make_urlopen({"scope": "https://www.googleapis.com/auth/gmail.send"}),
    )
    msgs_bad, err_bad = fetch_hackerone_emails_via_gmail_api(token_file=tmp_path / "missing.json")
    assert msgs_bad == []
    assert err_bad and "non-readonly" in err_bad.lower()
    assert all(m == "GET" for m, _u in seen_requests)
    assert not any("gmail.googleapis.com" in u for _m, u in seen_requests)

    # Strictly readonly env token verified via tokeninfo -> executes GET-only Gmail REST call
    seen_requests.clear()
    monkeypatch.setattr(urllib.request, "urlopen", _make_urlopen({"scope": GMAIL_READONLY_SCOPE}))
    msgs_ok, err_ok = fetch_hackerone_emails_via_gmail_api(token_file=tmp_path / "missing.json")
    assert err_ok is None
    assert msgs_ok == []
    assert len(seen_requests) == 2
    assert all(m == "GET" for m, _u in seen_requests)
    assert "oauth2.googleapis.com/tokeninfo" in seen_requests[0][1]
    assert "gmail.googleapis.com/gmail/v1/users/me/messages" in seen_requests[1][1]


def test_gmail_sync_dry_run_leaves_state_and_artifacts_untouched(tmp_path: Path) -> None:
    from engine.gmail_h1_rl_ingester import GmailHackerOneRLFeedbackEngine
    from mcp_server import TerminatorMCPServer

    srv = TerminatorMCPServer(db_path=str(tmp_path / "t.db"))
    gmail_tool = next(t for t in srv._get_tool_definitions() if t["name"] == "art_sync_gmail_hackerone_rl")
    assert "dry_run" in gmail_tool["inputSchema"]["properties"]

    eng = GmailHackerOneRLFeedbackEngine(reports_dir=tmp_path)
    res = eng.sync_and_export(
        messages_override=[
            {
                "id": "m_dry_1",
                "threadId": "t_dry_1",
                "from": "no-reply@hackerone.com",
                "subject": "[shopify] #999999: Test Report",
                "body": "closed your report #999999 as Triaged.",
            }
        ],
        write_artifacts=False,
    )
    assert res["status"] == "completed"
    assert not eng.state_path.exists()
    assert not eng.art_dir.exists()

    # Verify MCP tool forwards dry_run=True -> write_artifacts=False
    with patch("engine.gmail_h1_rl_ingester.GmailHackerOneRLFeedbackEngine.sync_and_export", return_value={"status": "ok"}) as m_sync:
        srv._execute_tool("art_sync_gmail_hackerone_rl", {"dry_run": True, "offline": True})
        assert m_sync.call_args.kwargs["write_artifacts"] is False


# ---------------------------------------------------------------------------
# 4. Proxy Parsing & hunt.py schtasks Removal
# ---------------------------------------------------------------------------


def test_parse_proxy_target_schemes_portless_and_none() -> None:
    from engine.deep_repo_audit import parse_proxy_target, parse_proxy_target_with_scheme

    assert parse_proxy_target("socks5://127.0.0.1:9050") == ("127.0.0.1", 9050, None, False)
    assert parse_proxy_target_with_scheme("socks5://127.0.0.1:9050") == ("socks5", "127.0.0.1", 9050, None, False)
    assert parse_proxy_target_with_scheme("socks5h://localhost") == ("socks5h", "localhost", 1080, None, False)
    assert parse_proxy_target("http://127.0.0.1") == ("127.0.0.1", 8080, None, False)
    assert parse_proxy_target("https://127.0.0.1") == ("127.0.0.1", 8443, None, False)
    assert parse_proxy_target("socks5://127.0.0.1") == ("127.0.0.1", 1080, None, False)
    assert parse_proxy_target("none") == ("127.0.0.1", None, None, False)
    assert parse_proxy_target_with_scheme("none") == ("", "127.0.0.1", None, None, False)

    with pytest.raises(PermissionError):
        parse_proxy_target("socks5://example.com:1080")


def test_hunt_manage_os_schedule_returns_deprecation_without_schtasks(capsys: pytest.CaptureFixture[str]) -> None:
    import hunt

    ns = SimpleNamespace(task_name="TestTask", uninstall_schedule=False)
    with patch("subprocess.run", side_effect=AssertionError("subprocess.run must not be called")):
        res = hunt.manage_os_schedule(ns)

    assert isinstance(res, dict)
    assert res["status"] == "deprecated"
    assert res["deprecated"] is True
    assert "@director /start" in res["replacement"]
    captured = capsys.readouterr()
    assert "@director /start" in captured.out


# ---------------------------------------------------------------------------
# 5. autoprovision.py Lockfile, Watchdog & Read-Only Toolchains
# ---------------------------------------------------------------------------


def test_autoprovision_atomic_lock_dedup_and_stale_recovery(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import autoprovision

    lock_file = tmp_path / "tools" / ".autoprovision.lock"
    acquired, payload = autoprovision.acquire_autoprovision_lock(lock_file, now_ts=1000.0)
    assert acquired is True
    assert payload["pid"] == os.getpid()
    assert payload["owner"] == "autoprovision"

    # Live holder within 45s blocks second acquisition
    acquired2, holder = autoprovision.acquire_autoprovision_lock(lock_file, now_ts=1010.0)
    assert acquired2 is False
    assert holder["pid"] == os.getpid()

    # Stale heartbeat (>45s) is recovered atomically even if PID matches
    acquired3, payload3 = autoprovision.acquire_autoprovision_lock(lock_file, now_ts=1060.0)
    assert acquired3 is True
    assert payload3["pid"] == os.getpid()

    # Dead PID is recovered atomically even with fresh timestamp
    lock_file.write_text(
        json.dumps({"pid": 99999999, "started_at": 2000.0, "heartbeat_at": 2000.0, "owner": "other"}),
        encoding="utf-8",
    )
    monkeypatch.setattr(autoprovision, "is_pid_alive", lambda pid: int(pid) == os.getpid())
    acquired4, payload4 = autoprovision.acquire_autoprovision_lock(lock_file, now_ts=2001.0)
    assert acquired4 is True
    assert payload4["pid"] == os.getpid()

    autoprovision.release_autoprovision_lock(lock_file)
    assert not lock_file.exists()


def test_autoprovision_main_exits_zero_when_lock_held(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    import autoprovision

    lock_file = tmp_path / "tools" / ".autoprovision.lock"
    ok, _ = autoprovision.acquire_autoprovision_lock(lock_file)
    assert ok is True
    monkeypatch.setattr(autoprovision, "DEFAULT_AUTOPROVISION_LOCK_PATH", lock_file)
    rc = autoprovision.main(["--no-models", "--no-docker", "--json-stream"])
    assert rc == 0
    out_data = json.loads(capsys.readouterr().out.strip())
    assert out_data["status"] == "already_running"
    autoprovision.release_autoprovision_lock(lock_file)


def test_autoprovision_parent_watchdog_triggers_on_dead_parent(monkeypatch: pytest.MonkeyPatch) -> None:
    import autoprovision

    stop_ev = threading.Event()
    triggered = threading.Event()
    monkeypatch.setattr(autoprovision, "is_pid_alive", lambda _pid: False)
    t = autoprovision.start_parent_watchdog(
        424242,
        stop_ev,
        poll_interval_sec=0.05,
        on_parent_dead=triggered.set,
    )
    assert triggered.wait(timeout=2.0)
    stop_ev.set()
    t.join(timeout=1.0)


def test_autoprovision_portable_toolchains_and_ollama_readonly(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import autoprovision
    from ollama_manager import OllamaLifecycleManager

    portable_node = tmp_path / "tools" / "toolchains" / "node-portable" / "bin"
    portable_node.mkdir(parents=True)
    exe_name = "node.exe" if os.name == "nt" else "node"
    (portable_node / exe_name).write_bytes(b"stub")
    monkeypatch.setenv("PATH", "")

    with patch("subprocess.run", side_effect=AssertionError("No installer subprocess allowed")):
        found = autoprovision.ensure_host_toolchains(tools_dir=tmp_path / "tools")
    assert found["node"] is not None
    assert str(portable_node) in os.environ["PATH"]

    # Ollama install_ollama_if_missing is strictly read-only
    with patch("subprocess.run", side_effect=AssertionError("No Ollama installer allowed")), patch.object(
        OllamaLifecycleManager, "find_ollama_binary", return_value=None
    ), patch.object(OllamaLifecycleManager, "probe_ollama", return_value=None):
        assert OllamaLifecycleManager.install_ollama_if_missing(allow_in_tests=True) is None


# ---------------------------------------------------------------------------
# 6. Static AST & Code Scan Across All 13 M1 Files
# ---------------------------------------------------------------------------


def test_static_ast_and_code_scan_forbids_host_mutators_and_shell_true() -> None:
    banned_code_patterns = [
        ("winget", re.compile(r"\bwinget\b", re.IGNORECASE)),
        ("OllamaSetup.exe", re.compile(r"OllamaSetup\.exe", re.IGNORECASE)),
        ("schtasks", re.compile(r"\bschtasks\b", re.IGNORECASE)),
        ("powershell.exe", re.compile(r"powershell\.exe", re.IGNORECASE)),
        ("powershell -Command", re.compile(r"\bpowershell(?:\.exe)?\s+[^\n]*-Command\b", re.IGNORECASE)),
    ]

    for path in M1_OWNED_PRODUCTION_FILES:
        src = path.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=str(path))

        # 1. AST checks: no winreg imports, no os.system calls, no shell=True kwargs
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name != "winreg", f"Banned winreg import in {path}"
            elif isinstance(node, ast.ImportFrom):
                assert node.module != "winreg", f"Banned winreg import in {path}"
            elif isinstance(node, ast.Call):
                if (
                    isinstance(node.func, ast.Attribute)
                    and isinstance(node.func.value, ast.Name)
                    and node.func.value.id == "os"
                    and node.func.attr == "system"
                ):
                    raise AssertionError(f"Banned os.system() call at {path}:{node.lineno}")
                for kw in node.keywords:
                    if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        raise AssertionError(f"Banned shell=True argument at {path}:{node.lineno}")

        # 2. Non-comment line regex scan for banned binaries/tools
        for lineno, line in enumerate(src.splitlines(), 1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            for label, pat in banned_code_patterns:
                assert not pat.search(line), f"Banned token {label!r} found at {path}:{lineno}: {stripped}"


# ---------------------------------------------------------------------------
# 7. Staged Draft -> Markdown / TicketStore / post_ready_drafts(api_draft) Flow
# ---------------------------------------------------------------------------


def test_validate_and_stage_hackerone_draft_writes_markdown_and_registers_ticket(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import bugbounty_mcp_server as bb
    from engine.hackerone_porter import HackerOneTicketStore
    from engine.program_eligibility_db import ProgramEligibilityDB

    fake_root = tmp_path / "rfchunt_root"
    monkeypatch.setattr(bb, "RFCHUNT_ROOT", fake_root)

    elig = ProgramEligibilityDB(tmp_path / "elig.sqlite3")
    elig.seed_observed_hackerone_baseline()

    raw_secret = "ghp_" + "A1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8"
    blocked_out = fake_root / "reports" / "hackerone" / "blocked_draft.json"
    blocked_res = bb.validate_and_stage_hackerone_draft(
        program_handle="anthropic",
        asset="src/api/auth.py",
        weakness_cwe="CWE-347",
        severity_rating="High",
        title="Unverified PoC draft should not register ticket",
        vulnerability_information="Detailed description exceeding 100 chars " * 4,
        impact="Unauthorized administrative API access.",
        poc_verified=False,
        out_path=str(blocked_out),
        eligibility_db=elig,
        poc_transcript=f"token={raw_secret}",
    )
    assert blocked_res["status"] == "blocked_quality_gate"
    assert blocked_res["ticket_registered"] is False
    assert blocked_res["markdown_path"] == ""
    assert blocked_res["submission_allowed"] is False
    assert blocked_res["draft_only_hitl_enforced"] is True
    assert not blocked_out.with_suffix(".md").exists()
    assert not (fake_root / "reports" / "hackerone" / "hackerone_tickets.db").exists()
    assert not (fake_root / "out" / "autonomous_hunt" / "READY_TO_CLICK_SUBMIT.md").exists()

    staged_out = fake_root / "reports" / "hackerone" / "verified_draft.json"
    res = bb.validate_and_stage_hackerone_draft(
        program_handle="anthropic",
        asset="src/api/auth.py",
        weakness_cwe="CWE-347",
        severity_rating="High",
        title="JWT alg:none signature bypass in API gateway",
        vulnerability_information=(
            "The API gateway accepts unsigned JWTs with alg=none during bearer token verification, "
            "allowing an unauthenticated attacker to forge arbitrary claims and access protected endpoints."
        ),
        impact="Full authentication bypass across protected API routes.",
        poc_verified=True,
        out_path=str(staged_out),
        eligibility_db=elig,
        poc_transcript=f"HTTP/1.1 200 OK\nAuthorization: Bearer {raw_secret}\nPASS: bypass confirmed",
        report_id="draft-m2-001",
    )
    assert res["status"] == "staged_ready"
    assert res["ticket_registered"] is True
    assert res["submission_allowed"] is False
    assert res["draft_only_hitl_enforced"] is True
    assert staged_out.is_file()

    md_path = Path(res["markdown_path"])
    assert md_path.is_file()
    assert md_path == staged_out.with_suffix(".md")
    md_text = md_path.read_text(encoding="utf-8")
    assert "JWT alg:none signature bypass in API gateway" in md_text
    assert "## Vulnerability Information" in md_text
    assert "## Impact" in md_text
    assert "## Proof of Concept Transcript" in md_text
    assert raw_secret not in md_text
    assert raw_secret not in staged_out.read_text(encoding="utf-8")

    store = HackerOneTicketStore(db_path=fake_root / "reports" / "hackerone" / "hackerone_tickets.db")
    ticket = store.get_ticket("draft-m2-001")
    assert ticket is not None
    assert ticket["state"] == "ready_to_submit"
    assert ticket["program_handle"] == "anthropic"
    assert ticket["poc_verified_runtime"] == 1
    assert ticket["local_markdown_path"] == str(md_path)

    ready_md = fake_root / "out" / "autonomous_hunt" / "READY_TO_CLICK_SUBMIT.md"
    assert ready_md.is_file()
    ready_text = ready_md.read_text(encoding="utf-8")
    assert "https://hackerone.com/anthropic/reports/new" in ready_text
    assert "Draft-Only HITL" in ready_text
    assert "manual review & manual Submit click only" in ready_text

    # Best-effort DB upsert failure still keeps staging successful and submission_allowed=False
    custom_db = tmp_path / "custom_tickets.db"
    with patch("engine.hackerone_porter.HackerOneTicketStore.upsert_draft", side_effect=OSError("read-only")):
        res_err_db = bb.validate_and_stage_hackerone_draft(
            program_handle="anthropic",
            asset="src/api/auth.py",
            weakness_cwe="CWE-347",
            severity_rating="High",
            title="Resilient staging on DB failure",
            vulnerability_information="Detailed verified vulnerability description exceeding 100 characters cleanly." * 2,
            impact="Auth bypass impact.",
            poc_verified=True,
            out_path=str(tmp_path / "resilient.json"),
            eligibility_db=elig,
            tickets_db_path=str(custom_db),
            ready_submit_md_path=str(tmp_path / "READY.md"),
        )
    assert res_err_db["status"] == "staged_ready"
    assert res_err_db["ticket_registered"] is False
    assert res_err_db["submission_allowed"] is False
    assert res_err_db["draft_only_hitl_enforced"] is True
    assert Path(res_err_db["markdown_path"]).is_file()


def test_mcp_post_ready_drafts_scans_tickets_and_staged_json_drafts(tmp_path: Path) -> None:
    from engine.epistemic_state import EpistemicStatus
    from engine.hackerone_porter import HackerOneApiClient, HackerOneReportDraft, HackerOneTicketStore
    from mcp_server import TerminatorMCPServer

    reports_dir = tmp_path / "reports"
    h1_dir = reports_dir / "hackerone"
    h1_dir.mkdir(parents=True)

    # 1. Ticket registered in HackerOneTicketStore (ready_to_submit)
    ticket_md = h1_dir / "ticket_only.md"
    ticket_md.write_text(
        "# Ticket Store Verified Finding\n\nDetailed verified runtime finding from HackerOneTicketStore.\n\n## Impact\n\nHigh impact.\n",
        encoding="utf-8",
    )
    store = HackerOneTicketStore(db_path=h1_dir / "hackerone_tickets.db")
    store.upsert_draft(
        HackerOneReportDraft(
            draft_id="draft-db-001",
            fingerprint="fp_db_001",
            program_handle="anthropic",
            submit_url="https://hackerone.com/anthropic/reports/new",
            title="Ticket Store Verified Finding",
            weakness_cwe="CWE-287",
            severity_rating="high",
            asset_identifier="src/auth.py",
            evidence_lane="LANE_1_PROVEN",
            poe_level=3,
            epistemic_status=EpistemicStatus.PROVEN_RUNTIME.value,
            poc_verified_runtime=True,
            vulnerability_information=ticket_md.read_text(encoding="utf-8"),
            impact="High impact.",
            source_rule_id="CWE-287",
            source_scanner="deep_audit",
            scope_match_status="in_scope",
            markdown_path=str(ticket_md),
        ),
        state="ready_to_submit",
        poc_verified_runtime=True,
    )

    # 2. Staged JSON draft in reports/hackerone/*.json (NOT in SQLite store)
    (h1_dir / "director_staged.json").write_text(
        json.dumps(
            {
                "status": "staged_ready",
                "staged": True,
                "poc_verified": True,
                "program_handle": "anthropic",
                "report_id": "draft-json-002",
                "asset": "src/router.py",
                "weakness_cwe": "CWE-918",
                "severity_rating": "High",
                "title": "SSRF via unvalidated webhook URL",
                "vulnerability_information": "Verified SSRF allowing internal metadata access with full runtime trace.",
                "impact": "Server-side request forgery against internal services.",
                "poc_transcript": "PASS: 169.254.169.254 reachable via webhook callback",
            }
        ),
        encoding="utf-8",
    )

    # 3. Duplicate staged JSON matching DB ticket ID (must be deduplicated)
    (h1_dir / "dup_ticket.json").write_text(
        json.dumps(
            {
                "status": "staged_ready",
                "staged": True,
                "poc_verified": True,
                "program_handle": "anthropic",
                "report_id": "draft-db-001",
                "title": "Ticket Store Verified Finding",
                "vulnerability_information": "Duplicate copy of DB ticket.",
            }
        ),
        encoding="utf-8",
    )

    # 4. Blocked/unverified staged JSON (must be ignored)
    (h1_dir / "blocked.json").write_text(
        json.dumps(
            {
                "status": "blocked_quality_gate",
                "staged": False,
                "poc_verified": False,
                "program_handle": "anthropic",
                "report_id": "draft-blocked-003",
                "title": "Blocked unverified finding",
                "vulnerability_information": "Unverified",
            }
        ),
        encoding="utf-8",
    )

    captured_calls: List[Dict[str, Any]] = []

    def _fake_stage_draft_via_api(self: Any, draft: HackerOneReportDraft, *, dry_run: bool = False, **kwargs: Any) -> Dict[str, Any]:
        captured_calls.append(
            {
                "draft_id": draft.draft_id,
                "program_handle": draft.program_handle,
                "title": draft.title,
                "dry_run": dry_run,
            }
        )
        return {
            "status": "api_draft_staged",
            "staged": True,
            "auto_submitted": False,
            "program_handle": draft.program_handle,
            "draft_id": draft.draft_id,
            "draft_url": f"https://hackerone.com/{draft.program_handle}/reports/new",
        }

    srv = TerminatorMCPServer(db_path=str(tmp_path / "t.db"))
    with patch.object(HackerOneApiClient, "stage_draft_via_api", _fake_stage_draft_via_api):
        resp = srv.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 201,
                "method": "tools/call",
                "params": {
                    "name": "post_ready_drafts",
                    "arguments": {
                        "delivery_mode": "api_draft",
                        "dry_run": False,
                        "output_dir": str(reports_dir),
                    },
                },
            }
        )

    assert "error" not in resp
    data = json.loads(resp["result"]["content"][0]["text"])
    assert data["delivery_mode"] == "api_draft"
    assert data["auto_submitted"] is False
    assert data["submission_allowed"] is False
    assert data["draft_only_hitl_enforced"] is True
    assert data["staged_json_drafts_scanned"] == 3
    assert data["staged_count"] == 2
    assert data["draft_urls"] == ["https://hackerone.com/anthropic/reports/new"]
    assert {c["draft_id"] for c in captured_calls} == {"draft-db-001", "draft-json-002"}
    assert all(c["dry_run"] is False for c in captured_calls)

    # Browser and live submit modes must unconditionally fail with PermissionError (Draft-Only HITL)
    for bad_mode in ("browser", "live", "submit", "auto_submit"):
        with pytest.raises(PermissionError, match="Draft-Only HITL"):
            srv._execute_tool(
                "post_ready_drafts",
                {"delivery_mode": bad_mode, "dry_run": False, "output_dir": str(reports_dir)},
            )


def test_cli_scanners_and_mantis_honor_abliterated_model_and_disable_fusion(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from engine.cli_cmd_scanners import _resolve_cli_model_and_fusion
    from engine.mantis_integrator import DEFAULT_ABLITERATED_MODEL, MantisIntegrator

    ablit = "huihui_ai/foundation-sec-abliterated:8b"
    monkeypatch.delenv("RFCHUNT_OLLAMA_MODEL", raising=False)
    monkeypatch.delenv("RFCHUNT_DISABLE_FUSION", raising=False)

    # 1. Explicit/passed --model with "abliterated" is honored instead of falling back to 12B
    model1, fusion1 = _resolve_cli_model_and_fusion(
        SimpleNamespace(model=ablit, mantis_model=None, no_llm=False),
        DEFAULT_ABLITERATED_MODEL,
    )
    assert model1 == ablit
    assert fusion1 is True

    # 2. RFCHUNT_OLLAMA_MODEL is honored when --model is only the parser default (not explicit)
    monkeypatch.setenv("RFCHUNT_OLLAMA_MODEL", ablit)
    monkeypatch.setenv("RFCHUNT_DISABLE_FUSION", "1")
    model2, fusion2 = _resolve_cli_model_and_fusion(
        SimpleNamespace(
            model=DEFAULT_ABLITERATED_MODEL,
            mantis_model=None,
            no_llm=False,
            _explicit_cli_dests=set(),
        ),
        DEFAULT_ABLITERATED_MODEL,
    )
    assert model2 == ablit
    assert fusion2 is False

    # 3. --no-llm also disables fusion even when RFCHUNT_DISABLE_FUSION != "1"
    monkeypatch.setenv("RFCHUNT_DISABLE_FUSION", "0")
    model3, fusion3 = _resolve_cli_model_and_fusion(
        SimpleNamespace(model="qwen2.5:7b", mantis_model=None, no_llm=True, _explicit_cli_dests={"model"}),
        DEFAULT_ABLITERATED_MODEL,
    )
    assert model3 == "qwen2.5:7b"
    assert fusion3 is False

    # 4. MantisIntegrator honors RFCHUNT_DISABLE_FUSION=1 and RFCHUNT_OLLAMA_MODEL
    monkeypatch.setenv("RFCHUNT_DISABLE_FUSION", "1")
    monkeypatch.setenv("RFCHUNT_OLLAMA_MODEL", ablit)
    mi = MantisIntegrator(reports_dir=str(tmp_path / "mantis_rep"), use_fusion=True, preferred_model=None)
    assert mi.use_fusion is False
    assert mi.preferred_model == ablit
    assert mi.fusion_models == [ablit]


def test_mcp_post_ready_drafts_caches_dedup_fetches_and_caps_max_drafts(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from engine.epistemic_state import EpistemicStatus
    from engine.hackerone_porter import HackerOneApiClient, HackerOneReportDraft, HackerOneTicketStore
    from mcp_server import TerminatorMCPServer

    reports_dir = tmp_path / "reports"
    h1_dir = reports_dir / "hackerone"
    h1_dir.mkdir(parents=True)
    store = HackerOneTicketStore(db_path=h1_dir / "hackerone_tickets.db")

    # Ticket missing markdown_path / empty body -> skipped cleanly without API call
    store.upsert_draft(
        HackerOneReportDraft(
            draft_id="draft-missing-md",
            fingerprint="fp_missing_md",
            program_handle="anthropic",
            submit_url="https://hackerone.com/anthropic/reports/new",
            title="Ticket Without Markdown File",
            weakness_cwe="CWE-20",
            severity_rating="high",
            asset_identifier="src/a.py",
            evidence_lane="LANE_1_PROVEN",
            poe_level=3,
            epistemic_status=EpistemicStatus.PROVEN_RUNTIME.value,
            poc_verified_runtime=True,
            vulnerability_information="Placeholder",
            impact="Placeholder",
            source_rule_id="CWE-20",
            source_scanner="deep_audit",
            scope_match_status="in_scope",
            markdown_path=str(h1_dir / "nonexistent.md"),
        ),
        state="ready_to_submit",
        poc_verified_runtime=True,
    )

    # 1 intent-duplicate + 1 submitted-report-duplicate + 4 genuinely new drafts (total 6 valid)
    titles = [
        "Already Staged Intent Finding",
        "Already Submitted Report Finding",
        "New Finding Alpha",
        "New Finding Beta",
        "New Finding Gamma",
        "New Finding Delta",
    ]
    for idx, t_str in enumerate(titles):
        md_p = h1_dir / f"t_{idx}.md"
        md_p.write_text(f"# {t_str}\n\nVerified PoC output {idx}.\n\n## Impact\n\nHigh impact.\n", encoding="utf-8")
        store.upsert_draft(
            HackerOneReportDraft(
                draft_id=f"draft-cap-{idx}",
                fingerprint=f"fp_cap_{idx}",
                program_handle="anthropic",
                submit_url="https://hackerone.com/anthropic/reports/new",
                title=t_str,
                weakness_cwe="CWE-287",
                severity_rating="high",
                asset_identifier=f"src/f{idx}.py",
                evidence_lane="LANE_1_PROVEN",
                poe_level=3,
                epistemic_status=EpistemicStatus.PROVEN_RUNTIME.value,
                poc_verified_runtime=True,
                vulnerability_information=md_p.read_text(encoding="utf-8"),
                impact="High impact.",
                source_rule_id="CWE-287",
                source_scanner="deep_audit",
                scope_match_status="in_scope",
                markdown_path=str(md_p),
            ),
            state="ready_to_submit",
            poc_verified_runtime=True,
        )

    monkeypatch.setenv("HACKERONE_API_USERNAME", "researcher")
    monkeypatch.setenv("HACKERONE_API_TOKEN", "tok_test_123")

    intent_calls = 0
    report_calls = 0
    stage_calls: List[Dict[str, Any]] = []

    def _fake_list_intents(self: Any, *, limit: int = 50, max_pages: int = 3) -> List[Dict[str, Any]]:
        nonlocal intent_calls
        intent_calls += 1
        return [{"id": "9001", "title": "Already Staged Intent Finding"}]

    def _fake_list_reports(self: Any, *, limit: int = 50, max_pages: int = 3) -> List[Dict[str, Any]]:
        nonlocal report_calls
        report_calls += 1
        return [{"id": "777777", "title": "Already Submitted Report Finding"}]

    def _fake_stage(
        self: Any,
        draft: HackerOneReportDraft,
        *,
        check_duplicates: bool = True,
        dry_run: bool = False,
        **kwargs: Any,
    ) -> Dict[str, Any]:
        stage_calls.append(
            {
                "draft_id": draft.draft_id,
                "title": draft.title,
                "check_duplicates": check_duplicates,
                "dry_run": dry_run,
            }
        )
        return {
            "status": "api_draft_staged",
            "staged": True,
            "auto_submitted": False,
            "program_handle": draft.program_handle,
            "draft_id": draft.draft_id,
            "draft_url": f"https://hackerone.com/{draft.program_handle}/reports/new",
        }

    srv = TerminatorMCPServer(db_path=str(tmp_path / "t.db"))
    with (
        patch.object(HackerOneApiClient, "list_report_intents", _fake_list_intents),
        patch.object(HackerOneApiClient, "list_my_reports", _fake_list_reports),
        patch.object(HackerOneApiClient, "stage_draft_via_api", _fake_stage),
    ):
        resp = srv.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 301,
                "method": "tools/call",
                "params": {
                    "name": "post_ready_drafts",
                    "arguments": {
                        "delivery_mode": "api_draft",
                        "dry_run": False,
                        "max_drafts": 2,
                        "output_dir": str(reports_dir),
                    },
                },
            }
        )

    assert "error" not in resp
    data = json.loads(resp["result"]["content"][0]["text"])
    assert intent_calls == 1
    assert report_calls == 1
    assert data["max_drafts"] == 2
    assert len(stage_calls) == 2
    assert all(c["check_duplicates"] is False for c in stage_calls)
    assert data["delivery_mode"] == "api_draft"
    assert data["auto_submitted"] is False
    assert data["submission_allowed"] is False


def test_fusion_arbiter_and_cmd_all_lock_to_single_8b_model_without_12b_30b_leak(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from engine.cli_cmd_scanners import _resolve_cli_model_and_fusion, cmd_all
    from engine.cli_parser import parse_swarm_arguments
    from engine.mantis_integrator import DEFAULT_ABLITERATED_MODEL, MantisThreatModeler
    from fusion_engine import FusionArbiter

    ablit = "huihui_ai/foundation-sec-abliterated:8b"
    monkeypatch.setenv("RFCHUNT_DISABLE_FUSION", "1")
    monkeypatch.setenv("RFCHUNT_OLLAMA_MODEL", ablit)

    # 1. Parsed CLI args with --model huihui_ai/foundation-sec-abliterated:8b must NOT be hijacked by --mantis-model default
    parsed = parse_swarm_arguments(
        ["--all", "--ensemble", "--model", ablit, "--quorum", "1", "--swarm-workers", "1", str(tmp_path)]
    )
    assert parsed.mantis_model == DEFAULT_ABLITERATED_MODEL
    resolved_model, resolved_fusion = _resolve_cli_model_and_fusion(parsed, DEFAULT_ABLITERATED_MODEL)
    assert resolved_model == ablit
    assert resolved_fusion is False

    # 2. FusionArbiter locks strictly to [ablit] even when 12B/30B tags exist in Ollama and preferred_model=None/12B
    with (
        patch.object(
            FusionArbiter,
            "_fetch_available_tags",
            return_value=[
                "hf.co/OBLITERATUS/Gemma-4-12B-OBLITERATED:Q4_K_M",
                "huihui_ai/glm-4.7-flash-abliterated:latest",
                ablit,
            ],
        ),
        patch("fusion_engine.FusionArbiter._get_free_memory_gb", return_value=32.0),
        patch("fusion_engine.FusionArbiter._get_free_vram_mb", return_value=0.0),
    ):
        arb = FusionArbiter(preferred_model=DEFAULT_ABLITERATED_MODEL, quiet=True, force_ollama=True)
    assert arb.panel_models == [ablit]
    assert arb.specialist_models == [ablit]
    assert arb.gemma_model == ablit
    assert arb.sec_model == ablit
    assert arb.arbiter_model == ablit

    # 3. MantisThreatModeler also locks fusion_models strictly to [ablit]
    tm = MantisThreatModeler()
    assert tm.fusion_models == [ablit]

    # 4. cmd_all forwards preferred_model=ablit, use_fusion=False, and ensemble model=ablit
    captured_unified: Dict[str, Any] = {}
    captured_ens: Dict[str, Any] = {}

    def _fake_unified(**kwargs: Any) -> Dict[str, Any]:
        captured_unified.update(kwargs)
        return {
            "target_path": str(tmp_path),
            "mode": "local",
            "elapsed_sec": 0.1,
            "fusion_enabled": kwargs.get("use_fusion"),
            "fusion_models": [kwargs.get("preferred_model")],
            "total_aggregated_findings": 0,
            "severity_counts": {},
            "findings": [],
            "report_files": {"combined_json": str(tmp_path / "reports" / "combined.json")},
        }

    class _FakeEnsOrch:
        def __init__(self, **kwargs: Any) -> None:
            captured_ens.update(kwargs)
            self.lean_dir = tmp_path
            self.last_telemetry = {}

        @staticmethod
        def run_exhaustive_local_engines(*args: Any, **kwargs: Any) -> tuple:
            captured_ens["local_engines_model"] = kwargs.get("model")
            return [], {}

        def run(self, *args: Any, **kwargs: Any) -> Any:
            return SimpleNamespace(
                to_dict=lambda: {"status": "ok", "clusters": [], "report_files": {}},
                clusters=[],
                counts_by_disposition={},
                report_files={},
            )

    (tmp_path / "reports").mkdir(parents=True, exist_ok=True)
    parsed_cmd = parse_swarm_arguments(
        [
            "--all",
            "--ensemble",
            "--model",
            ablit,
            "--quorum",
            "1",
            "--output-dir",
            str(tmp_path / "reports"),
            "--db",
            str(tmp_path / "t.db"),
            str(tmp_path),
        ]
    )
    with (
        patch("engine.mantis_integrator.run_unified_all_scans", _fake_unified),
        patch("engine.ensemble_orchestrator.EnsembleOrchestrator", _FakeEnsOrch),
    ):
        cmd_all(parsed_cmd)

    assert captured_unified["preferred_model"] == ablit
    assert captured_unified["use_fusion"] is False
    assert captured_ens["model"] == ablit
    assert captured_ens["local_engines_model"] == ablit
