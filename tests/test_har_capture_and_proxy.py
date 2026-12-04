"""
Black-Box Acceptance & Regression Tests for R2: DevTools CDP & `--proxy` HAR 1.2 Capture
=======================================================================================

Verifies:
- `CdpHarRecorder`, `exchanges_to_har_dict`, `validate_har_structure`, and `write_har_file`
  produce valid HAR 1.2 JSON (including redirect hops, 204 empty bodies, and binary base64).
- `LocalRecordingMITMProxy` + `TrafficCaptureSession.export_har(...)` capture proxied HTTP
  traffic into a valid HAR 1.2 file on `stop()` with zero duplicate entries.
- `run_live_proxy_fuzz(..., har_output_path=...)` exports valid HAR 1.2 JSON without
  breaking existing loopback fuzzing behavior.
- RFCHunt CLI Case B (`--proxy auto --host 127.0.0.1 --port <target_port> --har-out <path> --json`)
  and `proxy` subcommand (`proxy --host 127.0.0.1 --port <p> --har-out <path> --duration ... --json`)
  capture proxied traffic into a valid HAR 1.2 file without duplicate entries, trigger
  `HarThreatHunter`, and emit strictly single-document JSON on stdout.
"""

from __future__ import annotations

import base64
import contextlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import socket
import threading
import time
from typing import Any, Dict, List

import httpx
import pytest

from database import Database
from engine.artex_bridge import TrafficCaptureSession
from engine.cli_dispatcher import main_swarm
from engine.deep_repo_audit import run_live_proxy_fuzz
from engine.execution_policy import ExecutionPolicy
from engine.har_capture import (
    CdpHarRecorder,
    exchanges_to_har_dict,
    validate_har_structure,
    write_har_file,
)
from engine.local_mitm_proxy import LocalRecordingMITMProxy


@pytest.fixture(autouse=True)
def _reset_env(monkeypatch: pytest.MonkeyPatch):
    ExecutionPolicy.reset_instance()
    monkeypatch.setenv("RFCHUNT_OFFLINE", "1")
    monkeypatch.setenv("CI", "true")
    monkeypatch.setenv("ARTEX_SECRET_KEY", "0123456789abcdef" * 4)
    try:
        yield
    finally:
        ExecutionPolicy.reset_instance()


class _SampleWebApp:
    """Local HTTP target serving HTML + JS + seeded security issues for proxy HAR capture."""

    def __init__(self) -> None:
        self.paths_requested: List[str] = []
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_GET(self) -> None:
                path = self.path.split("?", 1)[0]
                parent.paths_requested.append(path)
                if path == "/":
                    body = (
                        b"<!doctype html><html><head><title>Proxy Target</title></head>"
                        b"<body><h1>Welcome</h1><script src='/bundle.js'></script>"
                        b"<a href='/api/config'>Config</a></body></html>"
                    )
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Set-Cookie", "sid=secret_session_value_999; Path=/")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                elif path == "/bundle.js":
                    body = b"const awsKey = 'AKIA1234567890ABCDEF'; fetch('/api/config');"
                    self.send_response(200)
                    self.send_header("Content-Type", "application/javascript")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                elif path == "/api/config":
                    body = json.dumps({"env": "test", "ok": True}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Access-Control-Allow-Origin", "*")
                    self.send_header("Access-Control-Allow-Credentials", "true")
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

    def __enter__(self) -> "_SampleWebApp":
        self._thread.start()
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()


class _RejectingDummyProxy:
    """Minimal loopback HTTP server acting as a strict proxy that returns 400 Bad Request."""

    def __init__(self) -> None:
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def _reject(self) -> None:
                body = b"Bad Request"
                self.send_response(400)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:
                self._reject()

            def do_POST(self) -> None:
                self._reject()

            def do_HEAD(self) -> None:
                self._reject()

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = int(self._httpd.server_address[1])
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    def __enter__(self) -> "_RejectingDummyProxy":
        self._thread.start()
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _assert_valid_har_entry_fields(entry: Dict[str, Any]) -> None:
    for required_key in ("startedDateTime", "time", "request", "response", "cache", "timings"):
        assert required_key in entry
    assert isinstance(entry["startedDateTime"], str) and entry["startedDateTime"]
    assert isinstance(entry["time"], (int, float))
    assert "method" in entry["request"] and "url" in entry["request"] and "headers" in entry["request"]
    assert "status" in entry["response"] and "headers" in entry["response"] and "content" in entry["response"]


def test_cdp_har_recorder_writes_valid_har_12_with_redirects_and_binary(tmp_path) -> None:
    rec = CdpHarRecorder()
    # Hop 0 -> 301 redirect -> Hop 1 200 OK
    rec.on_request_will_be_sent(
        {
            "requestId": "r1",
            "timestamp": 10.0,
            "wallTime": 1700000000.0,
            "request": {"url": "http://127.0.0.1:8080/start?a=1", "method": "GET", "headers": {"Cookie": "c=1"}},
        }
    )
    rec.on_request_will_be_sent(
        {
            "requestId": "r1",
            "timestamp": 10.05,
            "wallTime": 1700000000.05,
            "request": {"url": "http://127.0.0.1:8080/final", "method": "GET", "headers": {}},
            "redirectResponse": {
                "url": "http://127.0.0.1:8080/start?a=1",
                "status": 301,
                "statusText": "Moved Permanently",
                "headers": {"Location": "/final"},
                "mimeType": "text/plain",
            },
        }
    )
    rec.on_response_received(
        {
            "requestId": "r1",
            "timestamp": 10.12,
            "response": {
                "url": "http://127.0.0.1:8080/final",
                "status": 200,
                "statusText": "OK",
                "headers": {"Content-Type": "text/html", "Set-Cookie": "sid=abc; HttpOnly; Secure"},
                "mimeType": "text/html",
            },
        }
    )
    rec.on_loading_finished({"requestId": "r1", "timestamp": 10.13, "encodedDataLength": 25})
    rec.attach_response_body("r1", "<html><body>Hi</body></html>", base64_encoded=False)

    # Binary response
    png_b64 = base64.b64encode(b"\x89PNG\r\n\x1a\n\x00\x00").decode("ascii")
    rec.on_request_will_be_sent(
        {
            "requestId": "r2",
            "timestamp": 10.2,
            "wallTime": 1700000000.2,
            "request": {"url": "http://127.0.0.1:8080/logo.png", "method": "GET", "headers": {}},
        }
    )
    rec.on_response_received(
        {
            "requestId": "r2",
            "timestamp": 10.22,
            "response": {"status": 200, "headers": {"Content-Type": "image/png"}, "mimeType": "image/png"},
        }
    )
    rec.on_loading_finished({"requestId": "r2", "timestamp": 10.23, "encodedDataLength": 10})
    rec.attach_response_body("r2", png_b64, base64_encoded=True)

    har_out = tmp_path / "cdp.har"
    written = rec.write_har(har_out, page_url="http://127.0.0.1:8080/final", page_title="Test")
    assert written.is_file()

    doc = json.loads(written.read_text(encoding="utf-8"))
    ok, reason = validate_har_structure(doc)
    assert ok, reason
    assert doc["log"]["version"] == "1.2"
    assert doc["log"]["creator"]["name"] == "RFCHunt"
    assert len(doc["log"]["entries"]) == 3
    for e in doc["log"]["entries"]:
        _assert_valid_har_entry_fields(e)

    assert doc["log"]["entries"][0]["response"]["status"] == 301
    assert doc["log"]["entries"][1]["response"]["content"]["text"] == "<html><body>Hi</body></html>"
    assert doc["log"]["entries"][2]["response"]["content"]["encoding"] == "base64"


def test_local_recording_mitm_proxy_and_session_export_har_on_stop(tmp_path) -> None:
    db = Database(str(tmp_path / "mitm.db"), secret_key_path=str(tmp_path / "keys" / "sec.key"))
    har_path = tmp_path / "mitm_stop.har"
    with _SampleWebApp() as app:
        session = TrafficCaptureSession(db=db, task_id="MITM-HAR-1")
        proxy = LocalRecordingMITMProxy(
            host="127.0.0.1",
            port=0,
            keys_dir=tmp_path / "ca",
            traffic_session=session,
            authorized=True,
            har_output_path=har_path,
        )
        proxy.start()
        try:
            with httpx.Client(proxy=proxy.proxy_url, trust_env=False, timeout=8.0) as client:
                r1 = client.get(f"http://127.0.0.1:{app.port}/")
                r2 = client.get(f"http://127.0.0.1:{app.port}/bundle.js")
                assert r1.status_code == 200
                assert r2.status_code == 200
        finally:
            proxy.stop()

        assert har_path.is_file()
        har_doc = json.loads(har_path.read_text(encoding="utf-8"))
        ok, reason = validate_har_structure(har_doc)
        assert ok, reason
        entries = har_doc["log"]["entries"]
        assert len(entries) == 2
        for entry in entries:
            _assert_valid_har_entry_fields(entry)
        assert "AKIA1234567890ABCDEF" in entries[1]["response"]["content"]["text"]

        # Explicit TrafficCaptureSession.export_har produces identical count
        har_path_2 = tmp_path / "session_export.har"
        session.export_har(har_path_2)
        har_doc_2 = json.loads(har_path_2.read_text(encoding="utf-8"))
        assert len(har_doc_2["log"]["entries"]) == 2
    db.close()


def test_run_live_proxy_fuzz_exports_valid_har_without_breaking_existing_behavior(tmp_path) -> None:
    repo_dir = tmp_path / "dummy_repo"
    repo_dir.mkdir()
    har_out = tmp_path / "fuzz_capture.har"
    db = Database(str(tmp_path / "fuzz.db"), secret_key_path=str(tmp_path / "keys" / "sec.key"))
    try:
        with _RejectingDummyProxy() as proxy:
            res = run_live_proxy_fuzz(
                repo_path=str(repo_dir),
                proxy_host="127.0.0.1",
                proxy_port=proxy.port,
                run_docker_matrix=False,
                db=db,
                task_id="FUZZ-HAR-1",
                har_output_path=str(har_out),
            )
        assert res["status"] == "completed"
        assert res["probes_sent"] > 0
        assert res["har_path"] == str(har_out)
        assert res["har_entries"] == res["probes_sent"]
        assert har_out.is_file()
        doc = json.loads(har_out.read_text(encoding="utf-8"))
        ok, reason = validate_har_structure(doc)
        assert ok, reason
        assert len(doc["log"]["entries"]) == res["probes_sent"]
    finally:
        db.close()


def test_cli_case_b_proxy_captures_har_without_duplicates_and_hunts_single_json(tmp_path) -> None:
    har_out = tmp_path / "cli_case_b.har"
    reports_dir = tmp_path / "reports_b"
    db_path = tmp_path / "cli_case_b.db"
    with _SampleWebApp() as app:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            main_swarm(
                [
                    "--proxy",
                    "auto",
                    "--host",
                    "127.0.0.1",
                    "--port",
                    str(app.port),
                    "--har-out",
                    str(har_out),
                    "--output-dir",
                    str(reports_dir),
                    "--db",
                    str(db_path),
                    "--json",
                ],
                caller_profile="main",
            )

        raw_stdout = buf.getvalue().strip()
        # Strictly single-document JSON on stdout
        payload = json.loads(raw_stdout)
        assert payload["status"] == "completed"
        assert payload["mode"] == "proxy_har_capture"
        assert payload["har_path"] == str(har_out)
        assert har_out.is_file()

        har_doc = json.loads(har_out.read_text(encoding="utf-8"))
        ok, reason = validate_har_structure(har_doc)
        assert ok, reason
        entries = har_doc["log"]["entries"]
        # Target serves /, /bundle.js, /api/config -> 3 unique URLs, zero duplicates
        entry_urls = [e["request"]["url"] for e in entries]
        assert len(entry_urls) == len(set(entry_urls))
        assert payload["entries_captured"] == len(entries)
        assert len(entries) >= 3

        hunt = payload["har_threat_hunt"]
        assert isinstance(hunt, dict)
        assert hunt["status"] == "completed"
        assert hunt["total_findings"] >= 1
        assert hunt["accounting_proof"]["dropped_count"] == 0
        rule_ids = {f["rule_id"] for f in hunt["findings"]}
        # Seeded AWS key in /bundle.js and wildcard+creds CORS in /api/config
        assert "HAR-SECRET-AWS" in rule_ids
        assert "HAR-CORS-WILDCARD-CREDS" in rule_ids


def test_cli_proxy_subcommand_captures_har_and_hunts_with_single_json(tmp_path) -> None:
    proxy_port = _pick_free_port()
    har_out = tmp_path / "subcmd_proxy.har"
    reports_dir = tmp_path / "reports_subcmd"
    db_path = tmp_path / "subcmd_proxy.db"

    with _SampleWebApp() as app:
        client_errors: List[str] = []

        def _drive_traffic() -> None:
            deadline = time.monotonic() + 8.0
            while time.monotonic() < deadline:
                try:
                    with socket.create_connection(("127.0.0.1", proxy_port), timeout=0.5):
                        break
                except OSError:
                    time.sleep(0.05)
            while time.monotonic() < deadline:
                try:
                    with httpx.Client(proxy=f"http://127.0.0.1:{proxy_port}", trust_env=False, timeout=2.0) as c:
                        r1 = c.get(f"http://127.0.0.1:{app.port}/")
                        r2 = c.get(f"http://127.0.0.1:{app.port}/bundle.js")
                        if r1.status_code == 200 and r2.status_code == 200:
                            return
                except Exception as exc:
                    client_errors.append(str(exc))
                    time.sleep(0.1)

        driver = threading.Thread(target=_drive_traffic, daemon=True)
        driver.start()

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            main_swarm(
                [
                    "proxy",
                    "--host",
                    "127.0.0.1",
                    "--port",
                    str(proxy_port),
                    "--har-out",
                    str(har_out),
                    "--duration",
                    "2.5",
                    "--output-dir",
                    str(reports_dir),
                    "--db",
                    str(db_path),
                    "--json",
                ],
                caller_profile="main",
            )
        driver.join(timeout=2.0)

        payload = json.loads(buf.getvalue().strip())
        assert payload["status"] == "completed"
        assert payload["har_path"] == str(har_out)
        assert har_out.is_file()
        assert payload["entries_captured"] == 2

        har_doc = json.loads(har_out.read_text(encoding="utf-8"))
        ok, reason = validate_har_structure(har_doc)
        assert ok, reason
        assert len(har_doc["log"]["entries"]) == 2

        hunt = payload["har_threat_hunt"]
        assert isinstance(hunt, dict)
        assert hunt["status"] == "completed"
        assert hunt["total_findings"] >= 1
        rule_ids = {f["rule_id"] for f in hunt["findings"]}
        assert "HAR-SECRET-AWS" in rule_ids


def test_exchanges_to_har_dict_and_write_har_file_rejects_invalid_and_unsafe(tmp_path) -> None:
    har_doc = exchanges_to_har_dict(
        [
            {
                "method": "POST",
                "url": "http://127.0.0.1:8080/login?next=%2Fhome",
                "request_headers": {"Content-Type": "application/x-www-form-urlencoded", "Cookie": "a=1"},
                "request_body": "user=alice&pass=123",
                "status_code": 200,
                "response_headers": {"Content-Type": "application/json", "Set-Cookie": "sid=xyz; HttpOnly"},
                "response_body_bytes": b'{"ok":true}',
                "elapsed_ms": 12.5,
            }
        ]
    )
    ok, reason = validate_har_structure(har_doc)
    assert ok, reason
    entry = har_doc["log"]["entries"][0]
    assert entry["request"]["postData"]["params"] == [
        {"name": "user", "value": "alice"},
        {"name": "pass", "value": "123"},
    ]

    with pytest.raises(ValueError):
        write_har_file({"log": {"version": "0.9", "entries": []}}, tmp_path / "bad.har")
    with pytest.raises(PermissionError):
        write_har_file(har_doc, tmp_path / "model.safetensors")


def test_local_mitm_proxy_non_utf8_bytes_and_ipv6_proxy_url(tmp_path) -> None:
    raw_blob = b"\xff\xfe\x80\x81\x90\x00\x01\x02binarypayload"

    class BinaryAppHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(raw_blob)))
            self.end_headers()
            self.wfile.write(raw_blob)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), BinaryAppHandler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    db = Database(str(tmp_path / "bin_mitm.db"), secret_key_path=str(tmp_path / "keys" / "sec.key"))
    har_out = tmp_path / "bin_mitm.har"
    try:
        proxy = LocalRecordingMITMProxy(
            host="127.0.0.1",
            port=0,
            keys_dir=tmp_path / "ca",
            db=db,
            authorized=True,
            har_output_path=har_out,
        )
        proxy.start()
        try:
            with httpx.Client(proxy=proxy.proxy_url, trust_env=False, timeout=5.0) as client:
                r = client.get(f"http://127.0.0.1:{srv.server_address[1]}/blob")
                assert r.status_code == 200
                assert r.content == raw_blob
        finally:
            proxy.stop()

        har_doc = json.loads(har_out.read_text(encoding="utf-8"))
        ok, reason = validate_har_structure(har_doc)
        assert ok, reason
        content = har_doc["log"]["entries"][0]["response"]["content"]
        assert content.get("encoding") == "base64"
        assert base64.b64decode(content["text"]) == raw_blob

        v6_proxy = LocalRecordingMITMProxy(
            host="::1",
            port=8788,
            keys_dir=tmp_path / "ca_v6",
            db=db,
            authorized=True,
        )
        try:
            assert v6_proxy.proxy_url == "http://[::1]:8788"
        finally:
            v6_proxy.ca.cleanup()
    finally:
        db.close()
        srv.shutdown()
        srv.server_close()


def test_cdp_har_recorder_redirect_loop_and_304_204_empty_bodies() -> None:
    rec = CdpHarRecorder()
    rec.on_request_will_be_sent(
        {"requestId": "loop", "timestamp": 1.0, "wallTime": 1700000000.0, "request": {"url": "http://127.0.0.1/a", "method": "GET"}}
    )
    rec.on_request_will_be_sent(
        {
            "requestId": "loop",
            "timestamp": 1.1,
            "wallTime": 1700000000.1,
            "request": {"url": "http://127.0.0.1/b", "method": "GET"},
            "redirectResponse": {"url": "http://127.0.0.1/a", "status": 302, "headers": {"Location": "/b"}},
        }
    )
    rec.on_request_will_be_sent(
        {
            "requestId": "loop",
            "timestamp": 1.2,
            "wallTime": 1700000000.2,
            "request": {"url": "http://127.0.0.1/a", "method": "GET"},
            "redirectResponse": {"url": "http://127.0.0.1/b", "status": 307, "headers": {"Location": "/a"}},
        }
    )
    rec.on_loading_failed({"requestId": "loop", "timestamp": 1.3, "errorText": "net::ERR_TOO_MANY_REDIRECTS"})

    rec.on_request_will_be_sent(
        {"requestId": "r304", "timestamp": 2.0, "wallTime": 1700000001.0, "request": {"url": "http://127.0.0.1/app.js", "method": "GET"}}
    )
    rec.on_response_received({"requestId": "r304", "timestamp": 2.01, "response": {"status": 304, "headers": {}}})
    rec.on_loading_finished({"requestId": "r304", "timestamp": 2.02})

    rec.on_request_will_be_sent(
        {"requestId": "r204", "timestamp": 3.0, "wallTime": 1700000002.0, "request": {"url": "http://127.0.0.1/ping", "method": "GET"}}
    )
    rec.on_response_received({"requestId": "r204", "timestamp": 3.01, "response": {"status": 204, "headers": {}}})
    rec.on_loading_finished({"requestId": "r204", "timestamp": 3.02})

    assert rec.body_eligible_request_ids() == []
    har_doc = rec.to_har_dict(page_url="http://127.0.0.1/a")
    ok, reason = validate_har_structure(har_doc)
    assert ok, reason
    assert len(har_doc["log"]["entries"]) == 5

