"""
Black-Box Acceptance & Regression Tests for R4: CLI, `--all`, MCP & Execution Standards
=======================================================================================

Verifies:
- CLI parser, dispatcher, `main.py`, and `rfc_hunt_swarm.py` parity for `kitesurf`,
  `har-hunt`, `--har`, `--kitesurf-cdp`, and `--dry-run --json` (Case A `DeepRepoAudit` vs
  Case B `ProxyHarCapture+HarThreatHunter`, zero side effects).
- `cmd_all` / `run_unified_all_scans` with HAR / Kitesurf / `--proxy` (Case C) produces
  lossless `dropped_count == 0` results and preserves `har_session` auth profile visibility.
- MCP tools `kitesurf_cdp_crawl` and `har_threat_hunt` via `TerminatorMCPServer.handle_request`
  and `invoke_tool_standalone`, including `_reject_shell_execution` and `folder` aliases.
- Static AST/source verification confirming zero `shell=True` was introduced in any
  new or modified product module.
"""

from __future__ import annotations

import ast
import asyncio
import contextlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
from pathlib import Path
import threading
import time
from typing import Any, Dict, List, Optional

import pytest
import websockets.asyncio.server as ws_server

import main as rfchunt_main
import rfc_hunt_swarm
from database import Database
from engine.cli_dispatcher import main_swarm
from engine.cli_parser import parse_swarm_arguments
from engine.execution_policy import ExecutionPolicy
from engine.mantis_integrator import run_unified_all_scans
from engine.standalone_runtime import invoke_tool_standalone
from mcp_server import TargetAuthorizationGate, TerminatorMCPServer


_REPO_ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(autouse=True)
def _reset_env_and_gates(monkeypatch: pytest.MonkeyPatch):
    orig_targets = set(TargetAuthorizationGate.ALLOWED_TARGETS)
    ExecutionPolicy.reset_instance()
    TargetAuthorizationGate.ALLOWED_TARGETS = {"127.0.0.1", "localhost", "::1", "[::1]"}
    TargetAuthorizationGate._request_history.clear()
    monkeypatch.setenv("RFCHUNT_OFFLINE", "1")
    monkeypatch.setenv("CI", "true")
    monkeypatch.setenv("ARTEX_SECRET_KEY", "0123456789abcdef" * 4)
    monkeypatch.delenv("RFCHUNT_KITESURF_CDP_URL", raising=False)
    monkeypatch.delenv("KITESURF_CDP_URL", raising=False)
    try:
        yield
    finally:
        ExecutionPolicy.reset_instance()
        TargetAuthorizationGate.ALLOWED_TARGETS = orig_targets
        TargetAuthorizationGate._request_history.clear()


_SYNTH_AWS_KEY = "AKIA" + "445566778899AABB"


def _sample_har_doc(base_url: str = "https://example.test.local") -> Dict[str, Any]:
    js_body = f"const k = '{_SYNTH_AWS_KEY}'; fetch('/api/me');\n"
    return {
        "log": {
            "version": "1.2",
            "creator": {"name": "RFCHuntTest", "version": "1.0"},
            "entries": [
                {
                    "startedDateTime": "2026-12-04T00:00:00Z",
                    "time": 10.0,
                    "request": {
                        "method": "GET",
                        "url": f"{base_url}/static/main.js",
                        "headers": [{"name": "Authorization", "value": "Bearer sess_tok_har_9911"}],
                    },
                    "response": {
                        "status": 200,
                        "statusText": "OK",
                        "headers": [{"name": "Content-Type", "value": "application/javascript"}],
                        "content": {"size": len(js_body), "mimeType": "application/javascript", "text": js_body},
                    },
                    "cache": {},
                    "timings": {"wait": 10.0},
                }
            ],
        }
    }


class _MiniAppServer:
    def __init__(self) -> None:
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_GET(self) -> None:
                path = self.path.split("?", 1)[0]
                if path == "/":
                    body = (
                        b"<!doctype html><html><head><title>Mini App</title></head>"
                        b"<body><h1>Hi</h1><script src='/app.js'></script></body></html>"
                    )
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                elif path == "/app.js":
                    body = f"window.KEY = '{_SYNTH_AWS_KEY}';".encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/javascript")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = int(self._httpd.server_address[1])
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    def __enter__(self) -> "_MiniAppServer":
        self._thread.start()
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()


class _MiniCdpServer:
    def __init__(self, app_base_url: str) -> None:
        self.app_base_url = app_base_url.rstrip("/")
        self.port = 0
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._stop_future: Optional[asyncio.Future[None]] = None
        self._ready = threading.Event()
        self._thread = threading.Thread(target=lambda: asyncio.run(self._serve()), daemon=True)

    @property
    def ws_url(self) -> str:
        return f"ws://127.0.0.1:{self.port}/devtools/browser"

    async def _handler(self, websocket: Any) -> None:
        sid = "sess-mini-1"
        async for raw in websocket:
            msg = json.loads(raw)
            cid = msg.get("id")
            method = msg.get("method")
            params = msg.get("params") or {}
            if method == "Target.createBrowserContext":
                await websocket.send(json.dumps({"id": cid, "result": {"browserContextId": "ctx-1"}}))
            elif method == "Target.createTarget":
                await websocket.send(json.dumps({"id": cid, "result": {"targetId": "tgt-1"}}))
            elif method == "Target.attachToTarget":
                await websocket.send(json.dumps({"id": cid, "result": {"sessionId": sid}}))
            elif method == "Page.navigate":
                nav_u = str(params.get("url") or f"{self.app_base_url}/")
                await websocket.send(json.dumps({"id": cid, "result": {"frameId": "f1"}}))
                now_wall = time.time()
                await websocket.send(
                    json.dumps(
                        {
                            "method": "Network.requestWillBeSent",
                            "sessionId": sid,
                            "params": {
                                "requestId": "r1",
                                "timestamp": 1.0,
                                "wallTime": now_wall,
                                "request": {"url": nav_u, "method": "GET", "headers": {}},
                            },
                        }
                    )
                )
                await websocket.send(
                    json.dumps(
                        {
                            "method": "Network.responseReceived",
                            "sessionId": sid,
                            "params": {
                                "requestId": "r1",
                                "timestamp": 1.02,
                                "response": {
                                    "url": nav_u,
                                    "status": 200,
                                    "mimeType": "text/html",
                                    "headers": {"Content-Type": "text/html"},
                                },
                            },
                        }
                    )
                )
                await websocket.send(
                    json.dumps(
                        {
                            "method": "Network.loadingFinished",
                            "sessionId": sid,
                            "params": {"requestId": "r1", "timestamp": 1.03, "encodedDataLength": 100},
                        }
                    )
                )
                await websocket.send(
                    json.dumps(
                        {
                            "method": "Page.loadEventFired",
                            "sessionId": sid,
                            "params": {"timestamp": 1.05},
                        }
                    )
                )
            elif method == "Network.getResponseBody":
                await websocket.send(
                    json.dumps(
                        {
                            "id": cid,
                            "result": {
                                "body": f"<html><script>const k='{_SYNTH_AWS_KEY}';</script></html>",
                                "base64Encoded": False,
                            },
                        }
                    )
                )
            elif method == "Runtime.evaluate":
                await websocket.send(
                    json.dumps(
                        {
                            "id": cid,
                            "result": {
                                "result": {
                                    "type": "object",
                                    "value": {
                                        "title": "Mini App",
                                        "finalUrl": f"{self.app_base_url}/",
                                        "html": "<html><body><h1>Hi</h1></body></html>",
                                        "scriptSrcs": [f"{self.app_base_url}/app.js"],
                                        "inlineScripts": [],
                                        "links": [],
                                    },
                                }
                            },
                        }
                    )
                )
            else:
                await websocket.send(json.dumps({"id": cid, "result": {}}))

    async def _serve(self) -> None:
        self._loop = asyncio.get_running_loop()
        self._stop_future = self._loop.create_future()
        async with ws_server.serve(self._handler, "127.0.0.1", 0) as srv:
            sock = next(iter(srv.sockets))
            self.port = int(sock.getsockname()[1])
            self._ready.set()
            await self._stop_future

    def __enter__(self) -> "_MiniCdpServer":
        self._thread.start()
        assert self._ready.wait(timeout=5.0)
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        if self._loop is not None and self._stop_future is not None and not self._stop_future.done():
            self._loop.call_soon_threadsafe(self._stop_future.set_result, None)
        self._thread.join(timeout=5.0)


def test_cli_parser_dispatcher_main_and_swarm_parity(tmp_path) -> None:
    # 1. Re-export parity between main.py and rfc_hunt_swarm.py
    assert rfchunt_main.cmd_kitesurf is rfc_hunt_swarm.cmd_kitesurf
    assert rfchunt_main.cmd_har_hunt is rfc_hunt_swarm.cmd_har_hunt

    # 2. Parser handles new modes & flags cleanly
    parsed = parse_swarm_arguments(
        [
            "kitesurf",
            "--host",
            "127.0.0.1",
            "--port",
            "8080",
            "--kitesurf-cdp",
            "ws://127.0.0.1:8787/devtools/browser?token=secret_tok",
            "--har-out",
            str(tmp_path / "out.har"),
        ]
    )
    assert parsed.command == "kitesurf"
    assert parsed.kitesurf_cdp.startswith("ws://127.0.0.1:8787")

    # 3. --dry-run --json: Case A (DeepRepoAudit) vs Case B (ProxyHarCapture) vs kitesurf vs har-hunt
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    buf_a = io.StringIO()
    with contextlib.redirect_stdout(buf_a):
        main_swarm(["--repo", str(repo_dir), "--proxy", "auto", "--dry-run", "--json"], caller_profile="main")
    plan_a = json.loads(buf_a.getvalue().strip())
    assert plan_a["dry_run"] is True
    assert "DeepRepoAudit(TrustBoundary+LoopbackProxy+CoverageFuzz)" in plan_a["planned_modules"]
    assert plan_a["side_effects"]["network_packets_sent"] == 0
    assert plan_a["side_effects"]["filesystem_mutations"] == 0

    buf_b = io.StringIO()
    with contextlib.redirect_stdout(buf_b):
        main_swarm(["--proxy", "auto", "--host", "127.0.0.1", "--port", "8080", "--dry-run", "--json"], caller_profile="main")
    plan_b = json.loads(buf_b.getvalue().strip())
    assert plan_b["dry_run"] is True
    assert "ProxyHarCapture+HarThreatHunter" in plan_b["planned_modules"]
    assert plan_b["side_effects"]["browser_launched"] is False

    buf_ks = io.StringIO()
    with contextlib.redirect_stdout(buf_ks):
        main_swarm(
            [
                "kitesurf",
                "--host",
                "127.0.0.1",
                "--port",
                "8080",
                "--kitesurf-cdp",
                "ws://127.0.0.1:8787/devtools/browser?token=leak_check",
                "--dry-run",
                "--json",
            ],
            caller_profile="main",
        )
    plan_ks = json.loads(buf_ks.getvalue().strip())
    assert "KitesurfCDPClient(StatelessCDP+HAR)" in plan_ks["planned_modules"]
    assert "leak_check" not in str(plan_ks["kitesurf_cdp"] or "")

    har_file = tmp_path / "sample.har"
    har_file.write_text(json.dumps(_sample_har_doc()), encoding="utf-8")
    buf_hh = io.StringIO()
    with contextlib.redirect_stdout(buf_hh):
        main_swarm(["--har", str(har_file), "--dry-run", "--json"], caller_profile="main")
    plan_hh = json.loads(buf_hh.getvalue().strip())
    assert plan_hh["active_mode"] == "har-hunt"
    assert "HarThreatHunter(Deterministic+REA+OptionalRedactedLLM)" in plan_hh["planned_modules"]

    # 4. Execute `--har <path> --json` via `main.main(...)` shim
    buf_main = io.StringIO()
    with contextlib.redirect_stdout(buf_main):
        rfchunt_main.main(
            [
                "--har",
                str(har_file),
                "--output-dir",
                str(tmp_path / "reports_main"),
                "--db",
                str(tmp_path / "main_har.db"),
                "--json",
            ]
        )
    main_res = json.loads(buf_main.getvalue().strip())
    assert main_res["status"] == "completed"
    assert main_res["accounting_proof"]["dropped_count"] == 0
    assert any(f["rule_id"] == "HAR-SECRET-AWS" for f in main_res["findings"])


def test_cli_kitesurf_command_live_mock_cdp(tmp_path) -> None:
    with _MiniAppServer() as app:
        base_url = f"http://127.0.0.1:{app.port}"
        with _MiniCdpServer(base_url) as cdp:
            har_out = tmp_path / "cli_ks.har"
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                main_swarm(
                    [
                        "kitesurf",
                        "--kitesurf-url",
                        f"{base_url}/",
                        "--kitesurf-cdp",
                        cdp.ws_url,
                        "--har-out",
                        str(har_out),
                        "--output-dir",
                        str(tmp_path / "reports_ks"),
                        "--db",
                        str(tmp_path / "ks.db"),
                        "--json",
                    ],
                    caller_profile="main",
                )
            res = json.loads(buf.getvalue().strip())
            assert res["status"] == "completed"
            assert res["local_browser_launched"] is False
            assert res["entries_captured"] == 1
            assert har_out.is_file()
            assert res["har_threat_hunt"]["status"] == "completed"
            assert res["har_threat_hunt"]["accounting_proof"]["dropped_count"] == 0


def test_run_unified_all_scans_with_har_kitesurf_and_case_c_proxy_lossless(tmp_path) -> None:
    har_file = tmp_path / "unified_in.har"
    har_file.write_text(json.dumps(_sample_har_doc("http://127.0.0.1:8080")), encoding="utf-8")
    db_path = tmp_path / "unified.db"
    db = Database(str(db_path), secret_key_path=str(tmp_path / "keys" / "sec.key"))
    try:
        res = run_unified_all_scans(
            host="127.0.0.1",
            port=8080,
            use_tls=False,
            authorized=True,
            db=db,
            reports_dir=str(tmp_path / "reports_unified"),
            import_har=str(har_file),
            har_path=str(har_file),
            enable_har_hunt=True,
            enable_ensemble=False,
            enable_pqc_cbom=False,
            enable_external_scanners=False,
            enable_preflight=False,
            enable_arxiv_detect=False,
            enable_last30days_skills=False,
            enable_h2_desync=False,
            enable_verification_inversion=False,
            enable_rea=True,
            artex_live=False,
            auto_proxy=False,
            quiet=True,
        )
        assert res["ensemble"]["zero_findings_dropped"] is True
        assert (res["ensemble"]["accounting_proof"] or {}).get("dropped_count", 0) == 0
        # har_threat_hunter engine summary is populated
        hh_eng = res["engines"]["har_threat_hunter"]
        assert hh_eng["status"] == "completed"
        assert hh_eng["total_findings"] >= 1
        # HAR findings propagated to unified findings list
        assert any(f.get("rule_id") == "HAR-SECRET-AWS" for f in res["findings"])
        # import_har populated surface_imports['har'] while redacting raw extracted_auth_headers
        har_imp = (res["engines"]["artex_dual_graph"].get("surface_imports") or {}).get("har") or {}
        assert har_imp.get("entries_processed") == 1
        assert har_imp.get("endpoints_imported") == 1
        assert "extracted_auth_headers" not in har_imp
    finally:
        db.close()

    # Case C: `--all --host 127.0.0.1 --port <p> --proxy auto --json` captures HAR & does NOT run DeepRepoAudit on "."
    with _MiniAppServer() as app:
        har_out_c = tmp_path / "case_c.har"
        buf_c = io.StringIO()
        with contextlib.redirect_stdout(buf_c):
            main_swarm(
                [
                    "--all",
                    "--host",
                    "127.0.0.1",
                    "--port",
                    str(app.port),
                    "--proxy",
                    "auto",
                    "--har-out",
                    str(har_out_c),
                    "--no-ensemble",
                    "--no-pqc-cbom",
                    "--no-external-scanners",
                    "--no-preflight",
                    "--no-arxiv-detect",
                    "--no-last30days-skills",
                    "--no-artex-live",
                    "--output-dir",
                    str(tmp_path / "reports_c"),
                    "--db",
                    str(tmp_path / "case_c.db"),
                    "--json",
                ],
                caller_profile="main",
            )
        res_c = json.loads(buf_c.getvalue().strip())
        assert "deep_audit" not in res_c
        assert har_out_c.is_file()
        assert res_c["engines"]["har_threat_hunter"]["status"] == "completed"
        assert (res_c["ensemble"]["accounting_proof"] or {}).get("dropped_count", 0) == 0


def test_mcp_tools_kitesurf_and_har_hunt_handle_request_and_standalone(tmp_path) -> None:
    har_file = tmp_path / "mcp_vuln.har"
    har_file.write_text(json.dumps(_sample_har_doc()), encoding="utf-8")
    db_path = tmp_path / "mcp_test.db"

    with TerminatorMCPServer(db_path=str(db_path)) as srv:
        # 1. tools/list advertises both new tools
        list_resp = srv.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
        tool_names = {t["name"] for t in list_resp["result"]["tools"]}
        assert "kitesurf_cdp_crawl" in tool_names
        assert "har_threat_hunt" in tool_names

        # 2. har_threat_hunt via `folder` alias
        hunt_resp = srv.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "har_threat_hunt",
                    "arguments": {
                        "folder": str(har_file),
                        "reports_dir": str(tmp_path / "mcp_reports"),
                        "write_reports": True,
                    },
                },
            }
        )
        assert "result" in hunt_resp
        hunt_data = json.loads(hunt_resp["result"]["content"][0]["text"])
        assert hunt_data["status"] == "completed"
        assert hunt_data["accounting_proof"]["dropped_count"] == 0
        assert any(f["rule_id"] == "HAR-SECRET-AWS" for f in hunt_data["findings"])

        # 3. kitesurf_cdp_crawl against live mock CDP server
        with _MiniAppServer() as app:
            base_url = f"http://127.0.0.1:{app.port}"
            with _MiniCdpServer(base_url) as cdp:
                ks_har_out = tmp_path / "mcp_ks.har"
                ks_resp = srv.handle_request(
                    {
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {
                            "name": "kitesurf_cdp_crawl",
                            "arguments": {
                                "target_url": f"{base_url}/",
                                "cdp_url": cdp.ws_url,
                                "har_output_path": str(ks_har_out),
                                "run_har_hunt": True,
                                "output_dir": str(tmp_path / "mcp_ks_reports"),
                            },
                        },
                    }
                )
                assert "result" in ks_resp
                ks_data = json.loads(ks_resp["result"]["content"][0]["text"])
                assert ks_data["status"] == "completed"
                assert ks_data["local_browser_launched"] is False
                assert ks_har_out.is_file()
                assert ks_data["har_threat_hunt"]["status"] == "completed"

        # 4. _reject_shell_execution fail-closed enforcement
        bad_shell = srv.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "har_threat_hunt",
                    "arguments": {"har_path": str(har_file), "shell": True},
                },
            }
        )
        assert "error" in bad_shell or bad_shell["result"].get("isError") is True

        bad_cmd = srv.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "kitesurf_cdp_crawl",
                    "arguments": {"target_url": "http://127.0.0.1:8080/", "command": "calc.exe"},
                },
            }
        )
        assert "error" in bad_cmd or bad_cmd["result"].get("isError") is True

    # 5. invoke_tool_standalone parity
    standalone_out = invoke_tool_standalone(
        "har_threat_hunt",
        {"har_path": str(har_file), "write_reports": False},
        db_path=str(db_path),
    )
    assert standalone_out["status"] == "completed"
    assert standalone_out["result"]["status"] == "completed"
    assert standalone_out["result"]["accounting_proof"]["dropped_count"] == 0


def test_static_zero_shell_true_across_new_and_modified_modules() -> None:
    target_files = [
        _REPO_ROOT / "engine" / "har_capture.py",
        _REPO_ROOT / "engine" / "kitesurf_cdp.py",
        _REPO_ROOT / "engine" / "har_threat_hunter.py",
        _REPO_ROOT / "engine" / "execution_policy.py",
        _REPO_ROOT / "engine" / "artex_bridge.py",
        _REPO_ROOT / "engine" / "local_mitm_proxy.py",
        _REPO_ROOT / "engine" / "deep_repo_audit.py",
        _REPO_ROOT / "engine" / "rea_integrator.py",
        _REPO_ROOT / "engine" / "cli_parser.py",
        _REPO_ROOT / "engine" / "cli_dispatcher.py",
        _REPO_ROOT / "engine" / "cli_cmd_scanners.py",
        _REPO_ROOT / "engine" / "cli_cmd_pipeline.py",
        _REPO_ROOT / "engine" / "cli_cmd_ops.py",
        _REPO_ROOT / "engine" / "mantis_integrator.py",
        _REPO_ROOT / "mcp_server.py",
    ]
    for path in target_files:
        src = path.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.keyword) and node.arg == "shell":
                if isinstance(node.value, ast.Constant) and node.value.value is True:
                    raise AssertionError(f"Forbidden shell=True found in {path}:{node.lineno}")


def test_mcp_and_unified_all_scans_ssrf_kitesurf_cdp_fail_closed(tmp_path) -> None:
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    (repo_dir / "app.py").write_text("print('ok')\n", encoding="utf-8")
    db_path = tmp_path / "ssrf_unified.db"

    # 1. Direct run_unified_all_scans with SSRF kitesurf_cdp_url MUST fail closed (both with host and repo-only)
    db = Database(str(db_path), secret_key_path=str(tmp_path / "keys" / "sec.key"))
    try:
        for extra_kw in (
            {"host": "127.0.0.1", "port": 8080},
            {"repo": str(repo_dir)},
        ):
            with pytest.raises((PermissionError, ValueError)):
                run_unified_all_scans(
                    kitesurf_cdp_url="ws://169.254.169.254/devtools/browser",
                    db=db,
                    reports_dir=str(tmp_path / "reports_u"),
                    enable_ensemble=False,
                    enable_pqc_cbom=False,
                    enable_external_scanners=False,
                    enable_preflight=False,
                    enable_arxiv_detect=False,
                    enable_last30days_skills=False,
                    enable_h2_desync=False,
                    enable_verification_inversion=False,
                    enable_rea=False,
                    artex_live=False,
                    auto_proxy=False,
                    quiet=True,
                    **extra_kw,
                )
    finally:
        db.close()

    # 2. MCP handle_request boundary probes across run_ensemble_scan, run_all_scans, kitesurf_cdp_crawl, har_threat_hunt
    with TerminatorMCPServer(db_path=str(tmp_path / "mcp_boundary.db")) as srv:
        boundary_cases = [
            ("kitesurf_cdp_crawl", {"target_url": "http://169.254.169.254/", "cdp_url": "ws://127.0.0.1:8787/devtools/browser"}),
            ("kitesurf_cdp_crawl", {"target_url": "http://0x7f000001/", "cdp_url": "ws://127.0.0.1:8787/devtools/browser"}),
            ("kitesurf_cdp_crawl", {"target_url": "http://127.0.0.1:8080/", "timeout_sec": 99999}),
            ("har_threat_hunt", {"har_path": "../../etc/passwd"}),
            ("run_ensemble_scan", {"repo": str(repo_dir), "shell": True}),
            ("run_all_scans", {"host": "169.254.169.254"}),
            ("run_all_scans", {"repo": str(repo_dir), "shell": True}),
            (
                "run_all_scans",
                {
                    "repo": str(repo_dir),
                    "kitesurf_cdp_url": "ws://169.254.169.254/devtools/browser",
                    "enable_ensemble": False,
                    "enable_pqc_cbom": False,
                    "enable_preflight": False,
                    "artex_live": False,
                },
            ),
        ]
        for tool_name, args in boundary_cases:
            resp = srv.handle_request(
                {
                    "jsonrpc": "2.0",
                    "id": f"bnd-{tool_name}",
                    "method": "tools/call",
                    "params": {"name": tool_name, "arguments": args},
                }
            )
            assert ("error" in resp) or bool((resp.get("result") or {}).get("isError")), (
                f"Expected fail-closed error for {tool_name}({args}), got: {resp}"
            )


def test_ipv6_loopback_proxy_spec_in_case_b_and_case_c_and_proxy_hackerone_profile(tmp_path) -> None:
    import socket
    import httpx
    from engine.deep_repo_audit import parse_proxy_target

    assert parse_proxy_target("[::1]:8080") == ("::1", 8080, None, False)

    class _DummyV6ForwardProxy:
        def __init__(self) -> None:
            class Handler(BaseHTTPRequestHandler):
                def log_message(self, format: str, *args: Any) -> None:
                    return

                def do_GET(self) -> None:
                    with httpx.Client(trust_env=False, timeout=5.0) as client:
                        resp = client.get(self.path)
                    self.send_response(resp.status_code)
                    for k, v in resp.headers.items():
                        if k.lower() not in ("transfer-encoding", "connection", "content-length", "content-encoding"):
                            self.send_header(k, v)
                    self.send_header("Content-Length", str(len(resp.content)))
                    self.end_headers()
                    self.wfile.write(resp.content)

            class V6Server(ThreadingHTTPServer):
                address_family = socket.AF_INET6

            self._httpd = V6Server(("::1", 0), Handler)
            self.port = int(self._httpd.server_address[1])
            self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

        def __enter__(self) -> "_DummyV6ForwardProxy":
            self._thread.start()
            return self

        def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
            self._httpd.shutdown()
            self._httpd.server_close()

    with _MiniAppServer() as app, _DummyV6ForwardProxy() as v6p:
        # Case B with [::1]:port
        har_b = tmp_path / "v6_case_b.har"
        buf_b = io.StringIO()
        with contextlib.redirect_stdout(buf_b):
            main_swarm(
                [
                    "--proxy", f"[::1]:{v6p.port}",
                    "--host", "127.0.0.1",
                    "--port", str(app.port),
                    "--har-out", str(har_b),
                    "--output-dir", str(tmp_path / "rep_v6_b"),
                    "--db", str(tmp_path / "v6_b.db"),
                    "--json",
                ],
                caller_profile="main",
            )
        res_b = json.loads(buf_b.getvalue().strip())
        assert res_b["proxy_url"] == f"http://[::1]:{v6p.port}"
        assert res_b["entries_captured"] >= 1
        assert har_b.is_file()

        # Case C (`--all --proxy [::1]:port`) must bracket IPv6 proxy URL and complete HAR capture
        har_c = tmp_path / "v6_case_c.har"
        buf_c = io.StringIO()
        with contextlib.redirect_stdout(buf_c):
            main_swarm(
                [
                    "--all",
                    "--host", "127.0.0.1",
                    "--port", str(app.port),
                    "--proxy", f"[::1]:{v6p.port}",
                    "--har-out", str(har_c),
                    "--no-ensemble",
                    "--no-pqc-cbom",
                    "--no-external-scanners",
                    "--no-preflight",
                    "--no-arxiv-detect",
                    "--no-last30days-skills",
                    "--no-artex-live",
                    "--no-h2-desync",
                    "--output-dir", str(tmp_path / "rep_v6_c"),
                    "--db", str(tmp_path / "v6_c.db"),
                    "--json",
                ],
                caller_profile="main",
            )
        res_c = json.loads(buf_c.getvalue().strip())
        artex_err = (res_c.get("engines") or {}).get("artex_dual_graph", {}).get("error")
        assert not artex_err, f"Unexpected ARTEX proxy error for [::1]: {artex_err}"
        assert har_c.is_file()
        assert res_c["engines"]["har_threat_hunter"]["status"] == "completed"

    # `proxy` subcommand with `--scan-profile hackerone` must enforce HackerOne gating
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        proxy_port = int(s.getsockname()[1])

    with _MiniAppServer() as app:
        def _drive() -> None:
            deadline = time.monotonic() + 8.0
            while time.monotonic() < deadline:
                try:
                    with socket.create_connection(("127.0.0.1", proxy_port), timeout=0.4):
                        break
                except OSError:
                    time.sleep(0.05)
            with httpx.Client(proxy=f"http://127.0.0.1:{proxy_port}", trust_env=False, timeout=2.0) as client:
                client.get(f"http://127.0.0.1:{app.port}/")
                client.get(f"http://127.0.0.1:{app.port}/app.js")

        driver = threading.Thread(target=_drive, daemon=True)
        driver.start()
        buf_h1 = io.StringIO()
        with contextlib.redirect_stdout(buf_h1):
            main_swarm(
                [
                    "proxy",
                    "--host", "127.0.0.1",
                    "--port", str(proxy_port),
                    "--har-out", str(tmp_path / "subcmd_h1.har"),
                    "--duration", "2.0",
                    "--scan-profile", "hackerone",
                    "--output-dir", str(tmp_path / "rep_subcmd_h1"),
                    "--db", str(tmp_path / "subcmd_h1.db"),
                    "--json",
                ],
                caller_profile="main",
            )
        driver.join(timeout=2.0)
        res_h1 = json.loads(buf_h1.getvalue().strip())
        hunt = res_h1["har_threat_hunt"]
        assert hunt["scan_profile"] == "hackerone"
        assert hunt["accounting_proof"]["hackerone_gates_applied"] is True
        low_findings = [f for f in hunt["findings"] if str(f.get("severity", "")).upper() in ("INFO", "LOW", "MEDIUM")]
        assert low_findings
        assert all(f["accuracy_tier"] == "HARDENING_OR_NON_BOUNDARY" for f in low_findings)


def test_mcp_run_ensemble_scan_regression_no_typeerror(tmp_path) -> None:
    """Regression test: MCP `run_ensemble_scan` executes cleanly without unexpected-kwarg TypeError."""
    repo_dir = tmp_path / "ens_repo"
    repo_dir.mkdir()
    (repo_dir / "app.py").write_text("def ok():\n    return 1\n", encoding="utf-8")

    with TerminatorMCPServer(db_path=str(tmp_path / "mcp_ens_reg.db")) as srv:
        resp = srv.handle_request(
            {
                "jsonrpc": "2.0",
                "id": "reg-ens-1",
                "method": "tools/call",
                "params": {
                    "name": "run_ensemble_scan",
                    "arguments": {
                        "folder": str(repo_dir),
                        "ensemble_tools": [],
                        "enable_diff_review": False,
                        "enable_strix": False,
                        "enable_droid_llm_hunter": False,
                        "enable_compliance_map": False,
                        "scan_profile": "general",
                        "output_dir": str(tmp_path / "reports_ens"),
                    },
                },
            }
        )
        assert "error" not in resp, f"Unexpected JSON-RPC error: {resp}"
        res_obj = resp.get("result") or {}
        assert res_obj.get("isError") is not True, f"Tool execution failed: {res_obj}"
        payload = json.loads(res_obj["content"][0]["text"])
        assert payload.get("zero_findings_dropped") is True
        assert (payload.get("accounting_proof") or {}).get("dropped_count") == 0


