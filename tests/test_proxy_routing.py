"""Unit, security, and live loopback HAR tests for unified outbound proxy routing."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import sys
import threading

import pytest

RFCHUNT_ROOT = Path(__file__).resolve().parent.parent
if str(RFCHUNT_ROOT) not in sys.path:
    sys.path.insert(0, str(RFCHUNT_ROOT))

from engine.external_scanners import (
    ExternalScannerConfig,
    HttpxScannerAdapter,
    KatanaScannerAdapter,
    NucleiScannerAdapter,
)
from engine.h2_live_authz import TwoAccountAuthzDiffer
from engine.kitesurf_cdp import KitesurfConfig
from engine.local_mitm_proxy import LocalRecordingMITMProxy
from engine.proxy_routing import (
    build_proxy_env,
    build_urllib_opener,
    cdp_browser_context_proxy_params,
    get_active_outbound_proxy,
    httpx_client_proxy_kwargs,
    outbound_proxy_context,
    playwright_proxy_dict,
    projectdiscovery_proxy_args,
    set_active_outbound_proxy,
    validate_outbound_proxy_url,
)


def test_validate_outbound_proxy_url_accepts_loopback_and_normalizes() -> None:
    assert validate_outbound_proxy_url(None) is None
    assert validate_outbound_proxy_url("") is None
    assert validate_outbound_proxy_url("off") is None
    assert validate_outbound_proxy_url("http://127.0.0.1:8080") == "http://127.0.0.1:8080"
    assert validate_outbound_proxy_url("https://localhost:8443") == "https://localhost:8443"
    assert validate_outbound_proxy_url("socks5://[::1]:1080") == "socks5://[::1]:1080"
    assert validate_outbound_proxy_url("socks5h://127.0.0.1") == "socks5h://127.0.0.1:1080"


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://169.254.169.254:8080",
        "http://192.168.1.10:8080",
        "http://evil.example.com:8080",
        "http://user:pass@127.0.0.1:8080",
        "http://127.0.0.1:8080;id",
        "http://127.0.0.1:8080\r\nX-Injected: 1",
        "http://127.0.0.1:8080`whoami`",
        "ftp://127.0.0.1:21",
        "file:///etc/passwd",
        "http://127.0.0.1:99999",
    ],
)
def test_validate_outbound_proxy_url_rejects_unsafe_inputs(bad_url: str) -> None:
    with pytest.raises((PermissionError, ValueError)):
        validate_outbound_proxy_url(bad_url)


def test_outbound_proxy_context_propagates_to_adapters_and_restores(monkeypatch: pytest.MonkeyPatch) -> None:
    import engine.external_scanners as ext_mod

    monkeypatch.setattr(ext_mod, "_resolve_host_binary", lambda _bp, tool: f"{tool}.exe")
    set_active_outbound_proxy(None)
    assert get_active_outbound_proxy() is None

    with outbound_proxy_context("http://127.0.0.1:8899") as active:
        assert active == "http://127.0.0.1:8899"
        assert get_active_outbound_proxy() == "http://127.0.0.1:8899"
        assert projectdiscovery_proxy_args("httpx") == ["-http-proxy", "http://127.0.0.1:8899"]
        assert projectdiscovery_proxy_args("katana") == ["-proxy", "http://127.0.0.1:8899"]
        assert projectdiscovery_proxy_args("nuclei") == ["-proxy", "http://127.0.0.1:8899"]
        assert projectdiscovery_proxy_args("ffuf") == ["-proxy", "http://127.0.0.1:8899"]
        assert projectdiscovery_proxy_args("dalfox") == ["--proxy", "http://127.0.0.1:8899"]

        env = build_proxy_env(base_env={"EXISTING": "1"})
        assert env["HTTP_PROXY"] == "http://127.0.0.1:8899"
        assert env["HTTPS_PROXY"] == "http://127.0.0.1:8899"
        assert env["ALL_PROXY"] == "http://127.0.0.1:8899"
        assert env["RFCHUNT_OUTBOUND_PROXY"] == "http://127.0.0.1:8899"
        assert env["EXISTING"] == "1"

        assert httpx_client_proxy_kwargs() == {"proxy": "http://127.0.0.1:8899", "trust_env": False}
        assert cdp_browser_context_proxy_params() == {
            "disposeOnDetach": True,
            "proxyServer": "http://127.0.0.1:8899",
        }
        assert playwright_proxy_dict() == {"server": "http://127.0.0.1:8899"}

        # Scanner adapters propagate proxy flags into argv cleanly
        cfg = ExternalScannerConfig(enabled=True, outbound_proxy="http://127.0.0.1:8899")
        httpx_cmd = HttpxScannerAdapter(cfg)._build_argv("https://example.com")
        katana_cmd = KatanaScannerAdapter(cfg)._build_argv("https://example.com")
        nuclei_cmd = NucleiScannerAdapter(cfg)._build_argv("https://example.com")
        assert "-http-proxy" in httpx_cmd and "http://127.0.0.1:8899" in httpx_cmd
        assert "-proxy" in katana_cmd and "http://127.0.0.1:8899" in katana_cmd
        assert "-proxy" in nuclei_cmd and "http://127.0.0.1:8899" in nuclei_cmd

        # Kitesurf & TwoAccountAuthzDiffer inherit active outbound proxy
        kcfg = KitesurfConfig(authorized=True, outbound_proxy="http://127.0.0.1:8899")
        assert kcfg.outbound_proxy == "http://127.0.0.1:8899"
        assert cdp_browser_context_proxy_params(kcfg.outbound_proxy)["proxyServer"] == "http://127.0.0.1:8899"
        differ = TwoAccountAuthzDiffer(
            host="example.com",
            port=443,
            use_tls=True,
            endpoints=["/api/v1/profile"],
            authorized=True,
            outbound_proxy="http://127.0.0.1:8899",
        )
        assert differ.outbound_proxy == "http://127.0.0.1:8899"

    # Context exit restores cleanly to None
    assert get_active_outbound_proxy() is None
    assert httpx_client_proxy_kwargs() == {"trust_env": False}
    assert playwright_proxy_dict() is None


def test_live_loopback_mitm_proxy_records_har_through_outbound_proxy(tmp_path: Path) -> None:
    """Live E2E test: route real HTTP traffic through LocalRecordingMITMProxy and verify HAR capture."""

    class _EchoHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            body = json.dumps({"ok": True, "path": self.path, "source": "loopback_target"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return None

    target_srv = HTTPServer(("127.0.0.1", 0), _EchoHandler)
    target_port = target_srv.server_address[1]
    srv_thread = threading.Thread(target=target_srv.serve_forever, daemon=True)
    srv_thread.start()

    har_out = tmp_path / "live_outbound_proxy.har"
    mitm = LocalRecordingMITMProxy(
        host="127.0.0.1",
        port=0,
        authorized=True,
        keys_dir=tmp_path / "keys",
        har_output_path=har_out,
    )
    try:
        mitm.start()
        proxy_url = mitm.proxy_url
        assert proxy_url.startswith("http://127.0.0.1:")

        with outbound_proxy_context(proxy_url):
            opener = build_urllib_opener()
            with opener.open(f"http://127.0.0.1:{target_port}/api/v1/health?proxy_test=1", timeout=5) as resp:
                assert resp.status == 200
                data = json.loads(resp.read().decode("utf-8"))
                assert data["ok"] is True
                assert data["path"] == "/api/v1/health?proxy_test=1"

        written_har = mitm.export_har()
        assert written_har is not None and written_har.is_file()
        har_data = json.loads(written_har.read_text(encoding="utf-8"))
        entries = har_data.get("log", {}).get("entries", [])
        assert len(entries) >= 1
        assert any("/api/v1/health?proxy_test=1" in str(e.get("request", {}).get("url", "")) for e in entries)
    finally:
        mitm.stop()
        target_srv.shutdown()
        target_srv.server_close()
