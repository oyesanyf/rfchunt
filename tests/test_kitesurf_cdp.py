"""
Black-Box Acceptance & Regression Tests for R1: Stateless Kitesurf CDP Client
==============================================================================

Verifies:
- `KitesurfClient` connecting to a local mock CDP WebSocket endpoint (and HTTP `/json/version`
  discovery) against a local `ThreadingHTTPServer` serving JS-rendered HTML, external JS,
  redirect hops, 204 empty bodies, and API routes.
- Stateless execution without launching local Playwright/Chromium (`local_browser_launched is False`),
  safe both synchronously and inside a running asyncio event loop.
- Clean fallback when `cdp_url` is unset (`status="disabled"`) or points to a closed loopback
  port (`status="unavailable"`).
- Fail-closed SSRF / `ExecutionPolicy` / scheme validation on `169.254.169.254`, `file://`,
  unauthorized non-loopback hosts, and malicious `/json/version` redirecting to metadata IP.
- Sanitization of `cdp_endpoint` (stripping query tokens and userinfo).
"""

from __future__ import annotations

import asyncio
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import subprocess
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

import pytest
import websockets.asyncio.server as ws_server
import websockets.exceptions

from engine.execution_policy import ExecutionPolicy
from engine.har_capture import validate_har_structure
from engine.kitesurf_cdp import (
    KitesurfClient,
    KitesurfConfig,
    crawl_with_kitesurf,
    sanitize_cdp_endpoint,
)


@pytest.fixture(autouse=True)
def _reset_policy_and_offline(monkeypatch: pytest.MonkeyPatch):
    ExecutionPolicy.reset_instance()
    monkeypatch.setenv("RFCHUNT_OFFLINE", "1")
    monkeypatch.setenv("CI", "true")
    monkeypatch.delenv("RFCHUNT_KITESURF_CDP_URL", raising=False)
    monkeypatch.delenv("KITESURF_CDP_URL", raising=False)
    try:
        yield
    finally:
        ExecutionPolicy.reset_instance()


class _LocalTestAppServer:
    """Ephemeral loopback HTTP server serving HTML, JS, redirects, 204, and JSON API."""

    def __init__(self) -> None:
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_GET(self) -> None:
                path = self.path.split("?", 1)[0]
                if path == "/":
                    body = (
                        b"<!doctype html><html><head><title>Kitesurf Test App</title></head>"
                        b"<body><div id='app'>Rendered</div>"
                        b"<script>window.__BOOT = true;</script>"
                        b"<script src='/app.js'></script>"
                        b"<a href='/dashboard'>Dashboard</a></body></html>"
                    )
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                elif path == "/old-app.js":
                    self.send_response(302)
                    self.send_header("Location", "/app.js")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                elif path == "/app.js":
                    body = b"fetch('/api/secret-config').then(r => r.json());"
                    self.send_response(200)
                    self.send_header("Content-Type", "application/javascript")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                elif path == "/api/empty":
                    self.send_response(204)
                    self.end_headers()
                elif path == "/api/secret-config":
                    body = json.dumps({"status": "ok", "feature": "kitesurf"}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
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

    def __enter__(self) -> "_LocalTestAppServer":
        self._thread.start()
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()


class _MockCdpServer:
    """
    Lightweight mock Kitesurf CDP WebSocket server on 127.0.0.1:0.
    Supports Target.*, Page.*, Network.*, Runtime.*, redirectResponse hops, and 204 bodies.
    """

    def __init__(self, *, app_base_url: str, expected_bearer: Optional[str] = None) -> None:
        self.app_base_url = app_base_url.rstrip("/")
        self.expected_bearer = expected_bearer
        self.received_methods: List[str] = []
        self.received_headers: List[Dict[str, str]] = []
        self.port: int = 0
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._stop_future: Optional[asyncio.Future[None]] = None
        self._ready = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    @property
    def ws_url(self) -> str:
        return f"ws://127.0.0.1:{self.port}/devtools/browser"

    def _run(self) -> None:
        asyncio.run(self._serve())

    async def _handler(self, websocket: Any) -> None:
        hdrs = {k.lower(): v for k, v in websocket.request.headers.items()}
        self.received_headers.append(hdrs)
        if self.expected_bearer:
            if hdrs.get("authorization") != f"Bearer {self.expected_bearer}":
                await websocket.close(code=4001, reason="Unauthorized")
                return

        session_id = "sess-ks-1"
        async for raw in websocket:
            msg = json.loads(raw)
            cid = msg.get("id")
            method = msg.get("method")
            params = msg.get("params") or {}
            msg_sid = msg.get("sessionId")
            self.received_methods.append(method)

            if method == "Target.createBrowserContext":
                await websocket.send(json.dumps({"id": cid, "result": {"browserContextId": "ctx-1"}}))
            elif method == "Target.createTarget":
                await websocket.send(json.dumps({"id": cid, "result": {"targetId": "tgt-1"}}))
            elif method == "Target.attachToTarget":
                await websocket.send(json.dumps({"id": cid, "result": {"sessionId": session_id}}))
            elif method in ("Page.enable", "Network.enable", "Runtime.enable"):
                await websocket.send(json.dumps({"id": cid, "result": {}}))
            elif method == "Page.navigate":
                nav_url = str(params.get("url") or f"{self.app_base_url}/")
                await websocket.send(json.dumps({"id": cid, "result": {"frameId": "frame-1"}}))
                now_wall = time.time()
                # 1. Main document request
                await websocket.send(
                    json.dumps(
                        {
                            "method": "Network.requestWillBeSent",
                            "sessionId": msg_sid or session_id,
                            "params": {
                                "requestId": "req-doc",
                                "timestamp": 100.0,
                                "wallTime": now_wall,
                                "type": "Document",
                                "request": {"url": nav_url, "method": "GET", "headers": {"Accept": "text/html"}},
                            },
                        }
                    )
                )
                await websocket.send(
                    json.dumps(
                        {
                            "method": "Network.responseReceived",
                            "sessionId": msg_sid or session_id,
                            "params": {
                                "requestId": "req-doc",
                                "timestamp": 100.05,
                                "type": "Document",
                                "response": {
                                    "url": nav_url,
                                    "status": 200,
                                    "statusText": "OK",
                                    "mimeType": "text/html",
                                    "headers": {"Content-Type": "text/html; charset=utf-8"},
                                },
                            },
                        }
                    )
                )
                await websocket.send(
                    json.dumps(
                        {
                            "method": "Network.loadingFinished",
                            "sessionId": msg_sid or session_id,
                            "params": {"requestId": "req-doc", "timestamp": 100.06, "encodedDataLength": 240},
                        }
                    )
                )

                # 2. Redirect chain: /old-app.js -> 302 -> /app.js
                await websocket.send(
                    json.dumps(
                        {
                            "method": "Network.requestWillBeSent",
                            "sessionId": msg_sid or session_id,
                            "params": {
                                "requestId": "req-js",
                                "timestamp": 100.1,
                                "wallTime": now_wall + 0.1,
                                "type": "Script",
                                "request": {"url": f"{self.app_base_url}/old-app.js", "method": "GET", "headers": {}},
                            },
                        }
                    )
                )
                await websocket.send(
                    json.dumps(
                        {
                            "method": "Network.requestWillBeSent",
                            "sessionId": msg_sid or session_id,
                            "params": {
                                "requestId": "req-js",
                                "timestamp": 100.14,
                                "wallTime": now_wall + 0.14,
                                "type": "Script",
                                "request": {"url": f"{self.app_base_url}/app.js", "method": "GET", "headers": {}},
                                "redirectResponse": {
                                    "url": f"{self.app_base_url}/old-app.js",
                                    "status": 302,
                                    "statusText": "Found",
                                    "headers": {"Location": "/app.js"},
                                    "mimeType": "text/plain",
                                },
                            },
                        }
                    )
                )
                await websocket.send(
                    json.dumps(
                        {
                            "method": "Network.responseReceived",
                            "sessionId": msg_sid or session_id,
                            "params": {
                                "requestId": "req-js",
                                "timestamp": 100.18,
                                "type": "Script",
                                "response": {
                                    "url": f"{self.app_base_url}/app.js",
                                    "status": 200,
                                    "statusText": "OK",
                                    "mimeType": "application/javascript",
                                    "headers": {"Content-Type": "application/javascript"},
                                },
                            },
                        }
                    )
                )
                await websocket.send(
                    json.dumps(
                        {
                            "method": "Network.loadingFinished",
                            "sessionId": msg_sid or session_id,
                            "params": {"requestId": "req-js", "timestamp": 100.19, "encodedDataLength": 48},
                        }
                    )
                )

                # 3. Empty 204 API request
                await websocket.send(
                    json.dumps(
                        {
                            "method": "Network.requestWillBeSent",
                            "sessionId": msg_sid or session_id,
                            "params": {
                                "requestId": "req-204",
                                "timestamp": 100.22,
                                "wallTime": now_wall + 0.22,
                                "type": "XHR",
                                "request": {"url": f"{self.app_base_url}/api/empty", "method": "GET", "headers": {}},
                            },
                        }
                    )
                )
                await websocket.send(
                    json.dumps(
                        {
                            "method": "Network.responseReceived",
                            "sessionId": msg_sid or session_id,
                            "params": {
                                "requestId": "req-204",
                                "timestamp": 100.24,
                                "type": "XHR",
                                "response": {
                                    "url": f"{self.app_base_url}/api/empty",
                                    "status": 204,
                                    "statusText": "No Content",
                                    "mimeType": "",
                                    "headers": {},
                                },
                            },
                        }
                    )
                )
                await websocket.send(
                    json.dumps(
                        {
                            "method": "Network.loadingFinished",
                            "sessionId": msg_sid or session_id,
                            "params": {"requestId": "req-204", "timestamp": 100.25, "encodedDataLength": 0},
                        }
                    )
                )

                # 4. Async fetch /api/secret-config
                await websocket.send(
                    json.dumps(
                        {
                            "method": "Network.requestWillBeSent",
                            "sessionId": msg_sid or session_id,
                            "params": {
                                "requestId": "req-api",
                                "timestamp": 100.30,
                                "wallTime": now_wall + 0.30,
                                "type": "Fetch",
                                "request": {
                                    "url": f"{self.app_base_url}/api/secret-config",
                                    "method": "GET",
                                    "headers": {"X-Requested-With": "Kitesurf"},
                                },
                            },
                        }
                    )
                )
                await websocket.send(
                    json.dumps(
                        {
                            "method": "Network.responseReceived",
                            "sessionId": msg_sid or session_id,
                            "params": {
                                "requestId": "req-api",
                                "timestamp": 100.35,
                                "type": "Fetch",
                                "response": {
                                    "url": f"{self.app_base_url}/api/secret-config",
                                    "status": 200,
                                    "statusText": "OK",
                                    "mimeType": "application/json",
                                    "headers": {"Content-Type": "application/json"},
                                },
                            },
                        }
                    )
                )
                await websocket.send(
                    json.dumps(
                        {
                            "method": "Network.loadingFinished",
                            "sessionId": msg_sid or session_id,
                            "params": {"requestId": "req-api", "timestamp": 100.36, "encodedDataLength": 42},
                        }
                    )
                )
                await websocket.send(
                    json.dumps(
                        {
                            "method": "Page.loadEventFired",
                            "sessionId": msg_sid or session_id,
                            "params": {"timestamp": 100.40},
                        }
                    )
                )
            elif method == "Network.getResponseBody":
                rid = params.get("requestId")
                bodies = {
                    "req-doc": (
                        "<html><head><title>Kitesurf Test App</title></head>"
                        "<body><div id='app'>Rendered</div><script src='/app.js'></script></body></html>",
                        False,
                    ),
                    "req-js": ("fetch('/api/secret-config').then(r => r.json());", False),
                    "req-api": (json.dumps({"status": "ok", "feature": "kitesurf"}), False),
                }
                if rid in bodies:
                    b_text, b64 = bodies[rid]
                    await websocket.send(
                        json.dumps({"id": cid, "result": {"body": b_text, "base64Encoded": b64}})
                    )
                else:
                    await websocket.send(
                        json.dumps({"id": cid, "error": {"code": -32000, "message": "No resource with given identifier"}})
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
                                        "title": "Kitesurf Test App",
                                        "finalUrl": f"{self.app_base_url}/",
                                        "html": "<html><head><title>Kitesurf Test App</title></head><body><div id='app'>Rendered</div></body></html>",
                                        "scriptSrcs": [f"{self.app_base_url}/app.js"],
                                        "inlineScripts": ["window.__BOOT = true;"],
                                        "links": [f"{self.app_base_url}/dashboard"],
                                    },
                                }
                            },
                        }
                    )
                )
            elif method in ("Target.closeTarget", "Target.disposeBrowserContext"):
                await websocket.send(json.dumps({"id": cid, "result": {"success": True}}))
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

    def __enter__(self) -> "_MockCdpServer":
        self._thread.start()
        assert self._ready.wait(timeout=5.0), "Mock CDP server failed to start"
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        if self._loop is not None and self._stop_future is not None and not self._stop_future.done():
            self._loop.call_soon_threadsafe(self._stop_future.set_result, None)
        self._thread.join(timeout=5.0)


def _find_unused_loopback_port() -> int:
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_kitesurf_stateless_cdp_crawl_sync_captures_dom_scripts_redirects_and_har(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Ensure local Playwright / Chromium / subprocesses are NEVER launched
    monkeypatch.setattr(
        subprocess,
        "Popen",
        lambda *a, **kw: (_ for _ in ()).throw(AssertionError("Local browser/subprocess must not be launched")),
    )
    try:
        import playwright.sync_api as pw_sync

        monkeypatch.setattr(
            pw_sync,
            "sync_playwright",
            lambda *a, **kw: (_ for _ in ()).throw(AssertionError("Playwright must not be launched")),
        )
    except ImportError:
        pass

    with _LocalTestAppServer() as app:
        base_url = f"http://127.0.0.1:{app.port}"
        with _MockCdpServer(app_base_url=base_url, expected_bearer="ks-secret-token") as cdp:
            har_out = tmp_path / "kitesurf_capture.har"
            noisy_cdp_url = f"ws://user:pass@127.0.0.1:{cdp.port}/devtools/browser?token=leakme"
            # sanitize_cdp_endpoint strips query tokens & userinfo
            assert sanitize_cdp_endpoint(noisy_cdp_url) == f"ws://127.0.0.1:{cdp.port}/devtools/browser"

            cfg = KitesurfConfig(
                cdp_url=f"{cdp.ws_url}?token=query_secret_xyz",
                auth_token="ks-secret-token",
                settle_ms=100,
                capture_har=True,
                har_output_path=str(har_out),
            )
            res = KitesurfClient(cfg).crawl(f"{base_url}/")

            assert res.status == "completed"
            assert res.local_browser_launched is False
            assert res.cdp_endpoint == f"ws://127.0.0.1:{cdp.port}/devtools/browser"
            assert "query_secret_xyz" not in res.cdp_endpoint
            assert "ks-secret-token" not in res.cdp_endpoint
            assert res.title == "Kitesurf Test App"
            assert res.final_url == f"{base_url}/"
            assert "Rendered" in res.dom_html
            assert f"{base_url}/app.js" in res.script_srcs
            assert "window.__BOOT = true;" in res.inline_scripts
            assert f"{base_url}/dashboard" in res.discovered_links

            # Auth header sent on WS upgrade
            assert cdp.received_headers
            assert cdp.received_headers[0].get("authorization") == "Bearer ks-secret-token"

            # Protocol flow & cleanup exercised
            for expected_method in (
                "Target.createBrowserContext",
                "Target.createTarget",
                "Target.attachToTarget",
                "Page.enable",
                "Network.enable",
                "Runtime.enable",
                "Page.navigate",
                "Network.getResponseBody",
                "Runtime.evaluate",
                "Target.closeTarget",
                "Target.disposeBrowserContext",
            ):
                assert expected_method in cdp.received_methods

            # HAR 1.2 validation including redirect hop (302), 204 empty body, and response bodies
            assert res.har_dict is not None
            ok, reason = validate_har_structure(res.har_dict)
            assert ok, reason
            assert har_out.is_file()
            entries = res.har_dict["log"]["entries"]
            # 1 doc + 2 hops for /old-app.js -> /app.js + 1 204 + 1 fetch = 5 entries
            assert res.entries_captured == 5
            assert len(entries) == 5

            urls = [e["request"]["url"] for e in entries]
            assert f"{base_url}/old-app.js" in urls
            assert f"{base_url}/app.js" in urls
            assert f"{base_url}/api/empty" in urls
            assert f"{base_url}/api/secret-config" in urls

            redirect_entry = next(e for e in entries if e["request"]["url"].endswith("/old-app.js"))
            assert redirect_entry["response"]["status"] == 302
            assert redirect_entry["response"]["redirectURL"].endswith("/app.js")

            api_entry = next(e for e in entries if e["request"]["url"].endswith("/api/secret-config"))
            assert api_entry["response"]["status"] == 200
            assert "kitesurf" in api_entry["response"]["content"]["text"]


def test_kitesurf_http_json_version_discovery_and_inside_running_event_loop(tmp_path) -> None:
    with _LocalTestAppServer() as app:
        base_url = f"http://127.0.0.1:{app.port}"
        with _MockCdpServer(app_base_url=base_url) as cdp:
            # Spin up /json/version discovery HTTP server pointing to mock WS server
            class DiscoveryHandler(BaseHTTPRequestHandler):
                def log_message(self, format: str, *args: Any) -> None:
                    return

                def do_GET(self) -> None:
                    if self.path == "/json/version":
                        payload = json.dumps({"Browser": "Kitesurf/1.0", "webSocketDebuggerUrl": cdp.ws_url}).encode("utf-8")
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(payload)))
                        self.end_headers()
                        self.wfile.write(payload)
                    else:
                        self.send_response(404)
                        self.end_headers()

            disc_srv = ThreadingHTTPServer(("127.0.0.1", 0), DiscoveryHandler)
            disc_port = int(disc_srv.server_address[1])
            t = threading.Thread(target=disc_srv.serve_forever, daemon=True)
            t.start()
            try:
                async def _run_inside_loop() -> Tuple[Any, Any]:
                    client = KitesurfClient(
                        KitesurfConfig(
                            cdp_url=f"http://127.0.0.1:{disc_port}",
                            settle_ms=80,
                            capture_har=True,
                        )
                    )
                    # Calling BOTH sync crawl() inside a running asyncio event loop AND acrawl()
                    sync_res = client.crawl(f"{base_url}/")
                    async_res = await client.acrawl(f"{base_url}/")
                    return sync_res, async_res

                sync_res, async_res = asyncio.run(_run_inside_loop())
                assert sync_res.status == "completed"
                assert async_res.status == "completed"
                assert sync_res.local_browser_launched is False
                assert async_res.local_browser_launched is False
                assert sync_res.entries_captured == 5
                assert async_res.entries_captured == 5
            finally:
                disc_srv.shutdown()
                disc_srv.server_close()


def test_kitesurf_fallback_disabled_and_unavailable() -> None:
    # 1. Unset CDP URL -> status="disabled", zero network I/O
    res_disabled = crawl_with_kitesurf("http://127.0.0.1:8080/", cdp_url=None)
    assert res_disabled.status == "disabled"
    assert res_disabled.local_browser_launched is False
    assert res_disabled.cdp_endpoint == ""

    # 2. Closed loopback port -> status="unavailable", no local browser launched
    closed_port = _find_unused_loopback_port()
    res_unavail = crawl_with_kitesurf(
        "http://127.0.0.1:8080/",
        cdp_url=f"ws://127.0.0.1:{closed_port}/devtools/browser",
        timeout_sec=1.5,
    )
    assert res_unavail.status == "unavailable"
    assert res_unavail.local_browser_launched is False


def test_kitesurf_ssrf_and_authorization_fail_closed() -> None:
    # Metadata IP as crawl target
    with pytest.raises((PermissionError, ValueError)):
        crawl_with_kitesurf(
            "http://169.254.169.254/latest/meta-data/",
            cdp_url="ws://127.0.0.1:8787/devtools/browser",
        )

    # Metadata IP as CDP endpoint
    with pytest.raises((PermissionError, ValueError)):
        crawl_with_kitesurf(
            "http://127.0.0.1:8080/",
            cdp_url="ws://169.254.169.254/devtools/browser",
        )

    # file:// target scheme rejected
    with pytest.raises((PermissionError, ValueError)):
        crawl_with_kitesurf(
            "file:///etc/passwd",
            cdp_url="ws://127.0.0.1:8787/devtools/browser",
        )

    # Unauthorized non-loopback target & non-loopback CDP rejected
    with pytest.raises((PermissionError, ValueError)):
        crawl_with_kitesurf(
            "https://example.com/",
            cdp_url="ws://127.0.0.1:8787/devtools/browser",
            authorized=False,
        )
    with pytest.raises((PermissionError, ValueError)):
        crawl_with_kitesurf(
            "http://127.0.0.1:8080/",
            cdp_url="wss://remote-kitesurf.example.com/devtools/browser",
            authorized=False,
        )

    # Malicious /json/version redirecting webSocketDebuggerUrl to cloud metadata IP 169.254.169.254
    class EvilDiscoveryHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            payload = json.dumps(
                {"webSocketDebuggerUrl": "ws://169.254.169.254/devtools/browser"}
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), EvilDiscoveryHandler)
    port = int(srv.server_address[1])
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        with pytest.raises((PermissionError, ValueError)):
            crawl_with_kitesurf(
                "http://127.0.0.1:8080/",
                cdp_url=f"http://127.0.0.1:{port}",
            )
    finally:
        srv.shutdown()
        srv.server_close()


def test_kitesurf_ssrf_obfuscated_ipv4_ipv6_and_authority_evasion() -> None:
    evasion_targets = (
        "http://2852039166/",
        "http://0x7f000001/",
        "http://0177.0.0.1/",
        "http://127.1/",
        "http://[::ffff:169.254.169.254]/",
        "http://[::ffff:a9fe:a9fe]/",
        "http://[::ffff:127.0.0.1]/",
        "http://0.0.0.0/",
        "http://[::]/",
        "http://user@127.0.0.1/",
        "http://127.0.0.1\\@evil.com/",
        "javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
    )
    for bad_target in evasion_targets:
        with pytest.raises((PermissionError, ValueError)):
            crawl_with_kitesurf(
                bad_target,
                cdp_url="ws://127.0.0.1:8787/devtools/browser",
                authorized=True,
            )

    evasion_cdps = (
        "ws://2852039166/devtools/browser",
        "ws://0x7f000001/devtools/browser",
        "ws://0177.0.0.1/devtools/browser",
        "ws://[::ffff:169.254.169.254]/devtools/browser",
        "ws://[::ffff:127.0.0.1]/devtools/browser",
        "ws://0.0.0.0:8787/devtools/browser",
        "ws://user@127.0.0.1:8787/devtools/browser",
        "ws://127.0.0.1\\@evil.com:8787/devtools/browser",
        "javascript:alert(1)",
        "file:///etc/passwd",
    )
    for bad_cdp in evasion_cdps:
        with pytest.raises((PermissionError, ValueError)):
            crawl_with_kitesurf("http://127.0.0.1:8080/", cdp_url=bad_cdp, authorized=True)


def test_kitesurf_slow_timeout_runtime_exception_and_malformed_json_frame() -> None:
    class EdgeCdpServer:
        def __init__(self, mode: str) -> None:
            self.mode = mode
            self.port = 0
            self._loop: Optional[asyncio.AbstractEventLoop] = None
            self._stop_future: Optional[asyncio.Future[None]] = None
            self._ready = threading.Event()
            self._thread = threading.Thread(target=lambda: asyncio.run(self._serve()), daemon=True)

        async def _handler(self, websocket: Any) -> None:
            try:
                async for raw in websocket:
                    msg = json.loads(raw)
                    cid = msg.get("id")
                    method = msg.get("method")
                    if self.mode == "hang":
                        await asyncio.sleep(3.0)
                        return
                    if self.mode == "malformed_frame":
                        await websocket.send("<<<NOT_VALID_JSON>>>")
                        await websocket.send(json.dumps({"id": cid, "result": {}}))
                        if method == "Page.navigate":
                            await websocket.send(
                                json.dumps({"method": "Page.loadEventFired", "params": {"timestamp": 1.0}})
                            )
                    elif self.mode == "runtime_exception":
                        if method == "Page.navigate":
                            await websocket.send(json.dumps({"id": cid, "result": {"frameId": "f1"}}))
                            await websocket.send(
                                json.dumps({"method": "Page.loadEventFired", "params": {"timestamp": 1.0}})
                            )
                        elif method == "Runtime.evaluate":
                            await websocket.send(
                                json.dumps(
                                    {
                                        "id": cid,
                                        "result": {"exceptionDetails": {"text": "Uncaught ReferenceError"}},
                                    }
                                )
                            )
                        else:
                            await websocket.send(json.dumps({"id": cid, "result": {}}))
            except websockets.exceptions.ConnectionClosed:
                return

        async def _serve(self) -> None:
            self._loop = asyncio.get_running_loop()
            self._stop_future = self._loop.create_future()
            async with ws_server.serve(self._handler, "127.0.0.1", 0) as srv:
                self.port = int(next(iter(srv.sockets)).getsockname()[1])
                self._ready.set()
                await self._stop_future

        def __enter__(self) -> "EdgeCdpServer":
            self._thread.start()
            assert self._ready.wait(timeout=5.0)
            return self

        def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
            if self._loop and self._stop_future and not self._stop_future.done():
                self._loop.call_soon_threadsafe(self._stop_future.set_result, None)
            self._thread.join(timeout=5.0)

    # 1. Slow/hanging CDP server respects timeout_sec and returns status="unavailable"
    with EdgeCdpServer("hang") as cdp_hang:
        res_hang = crawl_with_kitesurf(
            "http://127.0.0.1:8080/",
            cdp_url=f"ws://127.0.0.1:{cdp_hang.port}/devtools/browser",
            timeout_sec=1.0,
            settle_ms=20,
        )
        assert res_hang.status == "unavailable"
        assert res_hang.local_browser_launched is False

    # 2. Runtime.evaluate exception in page completes without crashing
    with EdgeCdpServer("runtime_exception") as cdp_exc:
        res_exc = crawl_with_kitesurf(
            "http://127.0.0.1:8080/",
            cdp_url=f"ws://127.0.0.1:{cdp_exc.port}/devtools/browser",
            timeout_sec=2.0,
            settle_ms=20,
        )
        assert res_exc.status == "completed"
        assert res_exc.local_browser_launched is False

    # 3. Malformed non-JSON frames from CDP server during command wait must be skipped cleanly
    with EdgeCdpServer("malformed_frame") as cdp_bad:
        ws_u = f"ws://127.0.0.1:{cdp_bad.port}/devtools/browser"
        res_sync = crawl_with_kitesurf("http://127.0.0.1:8080/", cdp_url=ws_u, timeout_sec=2.0, settle_ms=20)
        assert res_sync.status == "completed"

        async def _concurrent_acrawl() -> List[Any]:
            client = KitesurfClient(KitesurfConfig(cdp_url=ws_u, timeout_sec=2.0, settle_ms=20))
            return await asyncio.gather(
                client.acrawl("http://127.0.0.1:8080/a"),
                client.acrawl("http://127.0.0.1:8080/b"),
            )

        res_async = asyncio.run(_concurrent_acrawl())
        assert all(r.status == "completed" for r in res_async)

