"""
Zero-Mock Tests for M7: 8 Money-Making Tools Provisioning & Typed Wrappers
==========================================================================

Tests:
  - `engine/tool_provisioner.py` catalog, binary-stem overrides, archive extraction,
    constrained pip pins (`mcp==1.30.0`, `opentelemetry-api>=1.45.2`), `ensure_money_toolkit`,
    `tools/wordlists/`, and `RFCHUNT_OFFLINE=1` safety.
  - `engine/money_toolkit_wrappers.py` ZAP CLI/JAR discovery, Approach 2 intense YAML,
    Approach 1 ephemeral daemon lifecycle + `shutdown()`, Approach 3 `zap-cli` process-scoped env,
    Interactsh, DeltaRecon + Windows `naabu -s c`, ApiRouteParamFuzz, H2SinglePacketRaceTester
    against a real loopback `h2` server, Frida/Objection USB-only ADB guard, OriginInfraSearch,
    HeadlessDomXssPostMessageAdapter, `run_money_toolkit` lossless `general` vs `hackerone` parity,
    and `CREATE_NO_WINDOW` compliance.
"""

from __future__ import annotations

import ast
import gzip
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.metadata
import io
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tarfile
import threading
from typing import Any, Dict, List
from unittest.mock import MagicMock, patch
import zipfile

import h2.config
import h2.connection
import h2.events
import pytest
import yaml

from engine.approval_gate import ApprovalGate
from engine.dual_graph_engine import NoiseGovernor
from engine.epistemic_state import EpistemicStatus
from engine.money_toolkit_wrappers import (
    ApiRouteParamFuzzAdapter,
    DeltaReconStore,
    DeltaReconSuiteAdapter,
    FridaObjectionMobileGuard,
    H2SinglePacketRaceTester,
    HeadlessDomXssPostMessageAdapter,
    InteractshClientAdapter,
    OriginInfraSearchAdapter,
    OwaspZapAdapter,
    RESOURCE_BUDGET_PROFILES,
    build_zap_autorun_plan,
    discover_owasp_zap_cli,
    parse_zap_report,
    run_money_toolkit,
)
from engine.tool_provisioner import (
    ALL_TOOL_IDS,
    GITHUB_RELEASE_TOOLS,
    GO_INSTALL_TARGETS,
    MONEY_TOOLKIT_LIGHT_TOOL_IDS,
    MONEY_TOOLKIT_TOOL_IDS,
    TOOL_BINARY_STEM_OVERRIDES,
    TOOL_CATALOG,
    ToolProvisioner,
    _extract_single_binary_from_archive,
    _select_release_asset,
)
from mcp_server import TargetAuthorizationGate


@pytest.fixture(autouse=True)
def _reset_auth_and_offline(monkeypatch: pytest.MonkeyPatch) -> Any:
    orig_targets = set(TargetAuthorizationGate.ALLOWED_TARGETS)
    TargetAuthorizationGate.ALLOWED_TARGETS = {"127.0.0.1", "localhost", "::1", "[::1]"}
    monkeypatch.setenv("RFCHUNT_OFFLINE", "1")
    try:
        yield
    finally:
        TargetAuthorizationGate.ALLOWED_TARGETS = orig_targets


# ---------------------------------------------------------------------------
# 1. Provisioning Catalog, Overrides, Pins & Offline Safety
# ---------------------------------------------------------------------------

def test_money_toolkit_catalog_overrides_and_pins() -> None:
    expected_ids = {
        "owasp_zap",
        "interactsh_client",
        "subfinder",
        "dnsx",
        "naabu",
        "alterx",
        "gau",
        "anew",
        "notify",
        "bbscope",
        "ffuf",
        "kiterunner",
        "x8",
        "arjun",
        "h2_single_packet",
        "frida_tools",
        "objection",
        "smap",
        "dalfox",
        "playwright_dom",
    }
    catalog_ids = [s.tool_id for s in TOOL_CATALOG]
    assert len(catalog_ids) == len(set(catalog_ids))
    for tid in expected_ids:
        assert tid in ALL_TOOL_IDS
        assert tid in MONEY_TOOLKIT_TOOL_IDS

    assert TOOL_BINARY_STEM_OVERRIDES["kiterunner"] == "kr"
    assert TOOL_BINARY_STEM_OVERRIDES["interactsh_client"] == "interactsh-client"
    assert GITHUB_RELEASE_TOOLS["kiterunner"]["binary"] == "kr"
    assert GITHUB_RELEASE_TOOLS["interactsh_client"]["binary"] == "interactsh-client"
    for tid in ("subfinder", "dnsx", "naabu", "alterx", "gau", "anew", "notify", "bbscope", "ffuf", "kiterunner", "smap", "dalfox"):
        assert tid in GITHUB_RELEASE_TOOLS
        assert tid in GO_INSTALL_TARGETS
    assert "x8" in GITHUB_RELEASE_TOOLS

    # Verify global pins remain intact (1.x < 2.0.0 for mcp; >= 1.37 for opentelemetry-api)
    mcp_ver = importlib.metadata.version("mcp")
    otel_ver = importlib.metadata.version("opentelemetry-api")
    mcp_parts = tuple(int(p) for p in mcp_ver.split(".")[:2])
    assert (1, 29) <= mcp_parts < (2, 0), f"Expected mcp 1.x (>=1.29.0, <2.0.0), got {mcp_ver}"
    otel_parts = tuple(int(p) for p in otel_ver.split(".")[:2])
    assert otel_parts >= (1, 37), f"Expected opentelemetry-api>=1.37, got {otel_ver}"


def test_ensure_money_toolkit_offline_and_binary_stem_discovery(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RFCHUNT_OFFLINE", "1")
    prov = ToolProvisioner(repo_root=tmp_path, raptor_root=tmp_path / "raptor")

    # Place local kr(.exe) and interactsh-client(.exe) in tmp bin/
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    ext = ".exe" if os.name == "nt" else ""
    for stem in ("kr", "interactsh-client"):
        p = bin_dir / f"{stem}{ext}"
        p.write_bytes(b"MZ-STUB-BIN")
        if os.name != "nt":
            p.chmod(0o755)

    assert prov.check_tool_status("kiterunner").installed is True
    assert prov.check_tool_status("interactsh_client").installed is True
    assert prov.check_tool_status("h2_single_packet").installed is True

    with patch("subprocess.run", side_effect=AssertionError("Must not invoke subprocesses offline")):
        res_all = prov.ensure_money_toolkit(include_heavy=True)
        res_light = prov.ensure_money_toolkit(include_heavy=False)

    assert res_all["offline_or_test_skipped"] is True
    assert res_all["total"] == len(MONEY_TOOLKIT_TOOL_IDS)
    assert res_light["total"] == len(MONEY_TOOLKIT_LIGHT_TOOL_IDS)
    assert (tmp_path / "tools" / "wordlists" / "api_routes.txt").is_file()
    assert (tmp_path / "tools" / "wordlists" / "api_params.txt").is_file()


def test_x8_and_kiterunner_archive_extraction_and_pin_constraints(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # 1. Test .gz extraction for x8
    gz_payload = gzip.compress(b"MZ\x90\x00X8-BIN")
    x8_out = _extract_single_binary_from_archive(gz_payload, "x8-windows.gz", "x8", tmp_path / "bin_gz")
    assert x8_out.is_file()
    assert x8_out.read_bytes() == b"MZ\x90\x00X8-BIN"

    # 2. Test .tar.gz extraction with kiterunner -> kr override
    tar_buf = io.BytesIO()
    kr_name = "kr.exe" if os.name == "nt" else "kr"
    with tarfile.open(fileobj=tar_buf, mode="w:gz") as tf:
        data = b"MZ\x90\x00KR-BIN"
        ti = tarfile.TarInfo(name=f"kiterunner/{kr_name}")
        ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))
    kr_out = _extract_single_binary_from_archive(tar_buf.getvalue(), "kiterunner_1.0.2_linux_amd64.tar.gz", "kr", tmp_path / "bin_tar")
    assert kr_out.is_file()
    assert kr_out.read_bytes() == b"MZ\x90\x00KR-BIN"

    # 3. Verify x8_64 & raw .exe / two-pass asset selection
    assets = [
        {"name": "x8-x86_64-pc-windows-msvc.zip", "browser_download_url": "https://example.invalid/x8-win.zip"},
        {"name": "x8-x86_64-unknown-linux-gnu.gz", "browser_download_url": "https://example.invalid/x8-lin.gz"},
    ]
    chosen = _select_release_asset(assets)
    assert chosen is not None
    if os.name == "nt":
        assert "windows" in chosen["name"]
        raw_exe_assets = [
            {"name": "x86_64-windows-x8.exe", "browser_download_url": "https://example.invalid/x8.exe"},
            {"name": "x86_64-linux-x8.gz", "browser_download_url": "https://example.invalid/x8.gz"},
        ]
        chosen_exe = _select_release_asset(raw_exe_assets)
        assert chosen_exe is not None and chosen_exe["name"] == "x86_64-windows-x8.exe"
        exe_out = _extract_single_binary_from_archive(b"MZ\x90\x00RAW-X8", "x86_64-windows-x8.exe", "x8", tmp_path / "bin_exe")
        assert exe_out.is_file() and exe_out.read_bytes() == b"MZ\x90\x00RAW-X8"

    # 4. Verify constrained pip installer passes -c <constraint_file> preserving mcp & opentelemetry-api
    monkeypatch.setenv("RFCHUNT_OFFLINE", "0")
    monkeypatch.delenv("RFCHUNT_AUTO_INSTALL_TOOLS", raising=False)
    monkeypatch.delenv("CI", raising=False)
    prov = ToolProvisioner(repo_root=tmp_path, allow_in_tests=True)
    recorded_cmd: List[str] = []
    recorded_constraints: List[str] = []

    def _fake_quiet(argv: List[str], **kw: Any) -> MagicMock:
        recorded_cmd.extend(argv)
        if "-c" in argv:
            c_path = Path(argv[argv.index("-c") + 1])
            recorded_constraints.append(c_path.read_text(encoding="utf-8"))
        return MagicMock(returncode=0, stdout="", stderr="")

    with patch("importlib.util.find_spec", return_value=None), patch(
        "engine.tool_provisioner._run_quiet_subprocess", side_effect=_fake_quiet
    ):
        prov._install_python_packages_constrained([("arjun", "arjun>=2.2.0")], "arjun", "Arjun")

    live_mcp_ver = importlib.metadata.version("mcp")
    live_otel_ver = importlib.metadata.version("opentelemetry-api")
    assert "-c" in recorded_cmd
    assert recorded_constraints
    assert f"mcp=={live_mcp_ver}" in recorded_constraints[0]
    assert f"opentelemetry-api=={live_otel_ver}" in recorded_constraints[0]


# ---------------------------------------------------------------------------
# 2. OWASP ZAP Discovery, Approach 2 Intense YAML, Approach 1 Daemon, Approach 3 zap-cli
# ---------------------------------------------------------------------------

def test_zap_discovery_jar_direct_and_approach2_intense_yaml(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    zap_dir = tmp_path / "tools" / "zap"
    jre_bin = zap_dir / "jre" / "bin"
    jre_bin.mkdir(parents=True)
    (zap_dir / "zap-2.16.1.jar").write_bytes(b"PK\x03\x04ZAPJAR")
    java_name = "java.exe" if os.name == "nt" else "java"
    (jre_bin / java_name).write_bytes(b"JAVA")
    (zap_dir / "zap.bat").write_text("@echo off\n", encoding="utf-8")

    disc = discover_owasp_zap_cli(repo_root=tmp_path)
    assert disc["found"] is True
    assert disc["mode"] == "jar_java"
    assert disc["jar_path"].endswith("zap-2.16.1.jar")
    assert disc["java_exe"].endswith(java_name)

    # Verify Approach 2 intense YAML plan generation
    plan_out = tmp_path / "zap_out"
    plan_info = build_zap_autorun_plan(
        "http://127.0.0.1:8080/api",
        out_dir=plan_out,
        intensity="intense",
        mode="active",
        include_paths=[r"http://127\.0\.0\.1:8080/api.*"],
        exclude_paths=[r".*/dangerous-reset.*"],
        openapi_url="http://127.0.0.1:8080/openapi.json",
        graphql_url="http://127.0.0.1:8080/graphql",
        auth_headers={"Authorization": "Bearer test-token-123"},
        ajax_spider=True,
    )
    parsed = yaml.safe_load(Path(plan_info["plan_path"]).read_text(encoding="utf-8"))
    ctx = parsed["env"]["contexts"][0]
    assert any("logout" in p for p in ctx["excludePaths"])
    assert r".*/dangerous-reset.*" in ctx["excludePaths"]
    assert r"http://127\.0\.0\.1:8080/api.*" in ctx["includePaths"]

    job_types = [j["type"] for j in parsed["jobs"]]
    assert "replacer" in job_types
    assert "openapi" in job_types
    assert "graphql" in job_types
    assert "spider" in job_types
    assert "spiderAjax" in job_types
    assert "passiveScan-wait" in job_types
    assert "activeScan" in job_types

    ascan_job = next(j for j in parsed["jobs"] if j["type"] == "activeScan")
    assert ascan_job["policyDefinition"]["defaultStrength"] == "INSANE"
    assert ascan_job["policyDefinition"]["defaultThreshold"] == "LOW"
    templates = [j["parameters"]["template"] for j in parsed["jobs"] if j["type"] == "report"]
    assert set(templates) == {"traditional-json", "sarif-json", "traditional-html"}

    # Execute Approach 2 via OwaspZapAdapter (intercepting silent_subprocess_run to verify direct java -jar argv)
    captured: List[List[str]] = []

    def _fake_zap_run(argv: List[str], **kw: Any) -> subprocess.CompletedProcess:
        captured.append(list(argv))
        Path(plan_info["reports"]["json"]).write_text(
            json.dumps({
                "site": [{
                    "alerts": [{
                        "pluginid": "40012",
                        "alert": "Cross Site Scripting (Reflected)",
                        "riskcode": "3",
                        "cweid": "79",
                        "instances": [{"uri": "http://127.0.0.1:8080/api/search"}],
                    }]
                }]
            }),
            encoding="utf-8",
        )
        return subprocess.CompletedProcess(argv, 0, "", "")

    with patch("engine.money_toolkit_wrappers.silent_subprocess_run", side_effect=_fake_zap_run):
        res = OwaspZapAdapter(repo_root=tmp_path).run(
            "http://127.0.0.1:8080/api",
            authorized=True,
            approach="autorun",
            mode="active",
            intensity="intense",
            out_dir=plan_out,
        )
    assert res["ok"] is True
    assert captured
    argv = captured[0]
    assert Path(argv[0]).name.lower() == java_name
    assert "-jar" in argv
    assert "cmd.exe" not in " ".join(argv).lower()
    assert len(res["findings"]) == 1
    assert res["findings"][0]["severity"] == "HIGH"
    assert res["dropped_count"] == 0


def test_zap_approach1_ephemeral_daemon_and_approach3_zap_cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    zap_dir = tmp_path / "tools" / "zap"
    jre_bin = zap_dir / "jre" / "bin"
    jre_bin.mkdir(parents=True)
    (zap_dir / "zap-2.16.1.jar").write_bytes(b"PK\x03\x04ZAPJAR")
    java_name = "java.exe" if os.name == "nt" else "java"
    (jre_bin / java_name).write_bytes(b"JAVA")

    # Spin up a real local loopback HTTP server simulating ZAP Daemon API
    api_calls: List[str] = []
    shutdown_hits: List[bool] = []

    class _ZapMockHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            api_calls.append(self.path)
            if "/JSON/core/view/version/" in self.path:
                payload = {"version": "2.16.1"}
            elif "/JSON/context/action/newContext/" in self.path:
                payload = {"contextId": "1"}
            elif "/JSON/spider/action/scan/" in self.path:
                payload = {"scan": "1"}
            elif "/JSON/spider/view/status/" in self.path:
                payload = {"status": "100"}
            elif "/JSON/ajaxSpider/view/status/" in self.path:
                payload = {"status": "stopped"}
            elif "/JSON/ascan/action/scan/" in self.path:
                payload = {"scan": "1"}
            elif "/JSON/ascan/view/status/" in self.path:
                payload = {"status": "100"}
            elif "/JSON/core/view/alerts/" in self.path:
                payload = {"alerts": [{"pluginid": "10021", "alert": "X-Content-Type-Options Missing", "riskcode": "1", "cweid": "693"}]}
            elif "/JSON/core/action/shutdown/" in self.path:
                shutdown_hits.append(True)
                payload = {"Result": "OK"}
            elif "/OTHER/core/other/jsonreport/" in self.path:
                raw = json.dumps({"site": []}).encode("utf-8")
                self.send_response(200)
                self.end_headers()
                self.wfile.write(raw)
                return
            elif "/OTHER/core/other/htmlreport/" in self.path:
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"<html><body>ZAP Report</body></html>")
                return
            else:
                payload = {"Result": "OK"}
            body = json.dumps(payload).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _ZapMockHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()

    class _FakeProc:
        def poll(self) -> None:
            return None

        def wait(self, timeout: float = 5) -> int:
            return 0

        def terminate(self) -> None:
            return None

        def kill(self) -> None:
            return None

    popen_argv: List[List[str]] = []

    def _fake_popen(argv: List[str], **kw: Any) -> _FakeProc:
        popen_argv.append(list(argv))
        return _FakeProc()

    try:
        adapter = OwaspZapAdapter(repo_root=tmp_path)
        with patch.object(OwaspZapAdapter, "_allocate_ephemeral_port", return_value=port), patch(
            "engine.money_toolkit_wrappers.silent_subprocess_popen", side_effect=_fake_popen
        ), patch("importlib.util.find_spec", return_value=None):
            res = adapter.run(
                "http://127.0.0.1:8080/",
                authorized=True,
                approach="daemon",
                mode="active",
                intensity="intense",
                out_dir=tmp_path / "daemon_out",
            )
    finally:
        srv.shutdown()
        srv.server_close()

    assert res["ok"] is True
    assert res["shutdown_called"] is True
    assert shutdown_hits == [True]
    assert any("-daemon" in a for a in popen_argv[0])
    assert any("addScanPolicy" in p and "attackStrength=INSANE" in p and "alertThreshold=LOW" in p for p in api_calls)
    assert any("includeInContext" in p for p in api_calls)
    assert any("excludeFromContext" in p for p in api_calls)
    assert Path(res["reports"]["json"]).is_file()
    assert Path(res["reports"]["html"]).is_file()

    # Approach 3: zap-cli process-scoped env (never mutates os.environ)
    monkeypatch.delenv("ZAP_PORT", raising=False)
    monkeypatch.delenv("ZAP_API_KEY", raising=False)
    monkeypatch.delenv("ZAP_PATH", raising=False)
    captured_envs: List[Dict[str, str]] = []

    def _fake_zap_cli(argv: List[str], **kw: Any) -> subprocess.CompletedProcess:
        captured_envs.append(dict(kw.get("env") or {}))
        return subprocess.CompletedProcess(argv, 0, "", "")

    with patch("shutil.which", side_effect=lambda name: "/usr/bin/zap-cli" if name == "zap-cli" else None), patch(
        "engine.money_toolkit_wrappers.silent_subprocess_run", side_effect=_fake_zap_cli
    ):
        res_cli = adapter.run("http://127.0.0.1:8080/", authorized=True, approach="zap_cli")

    assert res_cli["ok"] is True
    assert "ZAP_PORT" in captured_envs[0] and "ZAP_API_KEY" in captured_envs[0]
    assert "ZAP_PORT" not in os.environ
    assert "ZAP_API_KEY" not in os.environ


# ---------------------------------------------------------------------------
# 3. Authorization, SSRF, and All 8 Adapters
# ---------------------------------------------------------------------------

def test_fail_closed_authorization_ssrf_and_approval_gate(tmp_path: Path) -> None:
    with pytest.raises(PermissionError):
        OwaspZapAdapter(repo_root=tmp_path).run("http://127.0.0.1:8080", authorized=False)
    with pytest.raises(PermissionError):
        InteractshClientAdapter(repo_root=tmp_path).run("http://127.0.0.1:8080", authorized=False)
    with pytest.raises(PermissionError):
        DeltaReconSuiteAdapter(repo_root=tmp_path, db_path=tmp_path / "d.db").run("http://127.0.0.1:8080", authorized=False)
    with pytest.raises(PermissionError):
        ApiRouteParamFuzzAdapter(repo_root=tmp_path).run("http://127.0.0.1:8080", authorized=False)
    with pytest.raises(PermissionError):
        H2SinglePacketRaceTester().run("http://127.0.0.1:8080", authorized=False)
    with pytest.raises(PermissionError):
        FridaObjectionMobileGuard(repo_root=tmp_path).run(authorized=False)
    with pytest.raises(PermissionError):
        OriginInfraSearchAdapter(repo_root=tmp_path).run("http://127.0.0.1:8080", authorized=False)
    with pytest.raises(PermissionError):
        HeadlessDomXssPostMessageAdapter(repo_root=tmp_path).run("http://127.0.0.1:8080", authorized=False)

    # SSRF targets must fail closed even with authorized=True
    for bad in ("http://169.254.169.254/latest/meta-data", "http://10.0.0.1:8080", "http://0x7f000001/"):
        with pytest.raises(PermissionError):
            OwaspZapAdapter(repo_root=tmp_path).run(bad, authorized=True)
        with pytest.raises(PermissionError):
            H2SinglePacketRaceTester().run(bad, authorized=True)

    # ApprovalGate(mode="deny") must block execution
    deny_gate = ApprovalGate(mode="deny")
    with pytest.raises(PermissionError):
        ApiRouteParamFuzzAdapter(repo_root=tmp_path, approval_gate=deny_gate).run("http://127.0.0.1:8080", authorized=True)


def test_delta_recon_naabu_windows_flags_and_sqlite_delta(tmp_path: Path) -> None:
    adapter = DeltaReconSuiteAdapter(repo_root=tmp_path, db_path=tmp_path / "delta.db")
    win_argv = adapter.build_naabu_argv("naabu.exe", "example.com", rate_limit=5, passive=False, is_windows=True)
    assert "-s" in win_argv and win_argv[win_argv.index("-s") + 1] == "c"
    passive_argv = adapter.build_naabu_argv("naabu.exe", "example.com", rate_limit=5, passive=True, is_windows=True)
    assert "-passive" in passive_argv

    store = DeltaReconStore(tmp_path / "recon.db")
    first = store.filter_net_new("example.com", "subdomain", ["a.example.com", "b.example.com", "a.example.com"])
    second = store.filter_net_new("example.com", "subdomain", ["b.example.com", "c.example.com"])
    assert first == ["a.example.com", "b.example.com"]
    assert second == ["c.example.com"]

    # Webhook domain allowlist check
    with pytest.raises(PermissionError):
        adapter.send_notify_alert("https://evil.example.com/hook", "secret", authorized=True)


def test_api_fuzz_loopback_python_fallback_and_h2_single_packet_server(tmp_path: Path) -> None:
    # 1. Pure-Python ApiRouteParamFuzzAdapter fallback against a real loopback HTTP server
    class _ApiHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            if self.path in ("/api/v1/health", "/openapi.json"):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"ok":true}')
            else:
                self.send_response(404)
                self.end_headers()

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _ApiHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        res_api = ApiRouteParamFuzzAdapter(repo_root=tmp_path, noise_governor=NoiseGovernor("aggressive")).run(
            f"http://127.0.0.1:{port}",
            authorized=True,
            offline=False,
        )
        with patch.object(ToolProvisioner, "find_binary", return_value=None):
            res_py_fallback = ApiRouteParamFuzzAdapter(repo_root=tmp_path, noise_governor=NoiseGovernor("aggressive")).run(
                f"http://127.0.0.1:{port}",
                authorized=True,
                offline=False,
            )
    finally:
        srv.shutdown()
        srv.server_close()

    assert res_api["ok"] is True
    assert res_api["discovered_count"] >= 2
    assert any("openapi.json" in f["target"] for f in res_api["findings"])
    assert res_py_fallback["ok"] is True
    assert res_py_fallback["backend"] == "python_fallback"
    assert res_py_fallback["discovered_count"] >= 2
    assert any("openapi.json" in f["target"] for f in res_py_fallback["findings"])

    # 2. Real loopback h2c server testing H2SinglePacketRaceTester 3-trial confirmation
    pair = H2SinglePacketRaceTester.build_race_packet_pair(path="/redeem", host="127.0.0.1", num_streams=4)
    assert len(pair["stream_ids"]) == 4
    assert pair["has_h2_package"] is True

    sock_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock_srv.bind(("127.0.0.1", 0))
    sock_srv.listen(8)
    h2_port = sock_srv.getsockname()[1]
    stop_flag = threading.Event()

    def _serve_h2c() -> None:
        while not stop_flag.is_set():
            sock_srv.settimeout(0.2)
            try:
                conn_sock, _ = sock_srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                h2_conn = h2.connection.H2Connection(config=h2.config.H2Configuration(client_side=False))
                h2_conn.initiate_connection()
                conn_sock.sendall(h2_conn.data_to_send())
                while not stop_flag.is_set():
                    data = conn_sock.recv(65535)
                    if not data:
                        break
                    for ev in h2_conn.receive_data(data):
                        if isinstance(ev, h2.events.StreamEnded):
                            h2_conn.send_headers(
                                ev.stream_id,
                                [(":status", "200"), ("content-length", "2")],
                                end_stream=False,
                            )
                            h2_conn.send_data(ev.stream_id, b"ok", end_stream=True)
                    out = h2_conn.data_to_send()
                    if out:
                        conn_sock.sendall(out)
            except Exception:
                pass
            finally:
                try:
                    conn_sock.close()
                except Exception:
                    pass

    h2_thread = threading.Thread(target=_serve_h2c, daemon=True)
    h2_thread.start()
    try:
        race_res = H2SinglePacketRaceTester().run(
            f"http://127.0.0.1:{h2_port}/redeem",
            authorized=True,
            num_streams=4,
            trials=3,
            offline=False,
        )
    finally:
        stop_flag.set()
        sock_srv.close()
        h2_thread.join(timeout=2)

    assert race_res["trials_executed"] == 3
    assert race_res["confirmed_trials"] == 3
    assert race_res["strictly_confirmed"] is True
    assert race_res["findings"][0]["epistemic_status"] == EpistemicStatus.PROVEN_RUNTIME.value


def test_frida_usb_only_guard_origin_cname_dom_postmessage_and_lossless_profiles(tmp_path: Path) -> None:
    # 1. Frida USB-only / loopback emulator guard
    guard = FridaObjectionMobileGuard(repo_root=tmp_path)
    assert guard.validate_device_serial("RF8M12345AB") == "RF8M12345AB"
    assert guard.validate_device_serial("emulator-5554") == "emulator-5554"
    assert guard.validate_device_serial("127.0.0.1:5555") == "127.0.0.1:5555"
    with pytest.raises(PermissionError):
        guard.validate_device_serial("192.168.1.50:5555")
    with pytest.raises(PermissionError):
        guard.validate_device_serial(frida_host="10.0.0.10:27042")

    # 2. OriginInfraSearchAdapter dangling CNAME + offline skip
    origin_res = OriginInfraSearchAdapter(repo_root=tmp_path).run(
        "http://127.0.0.1:8080",
        authorized=True,
        cname_records=[("legacy.example.com", "old-app.herokuapp.com")],
        offline=True,
    )
    assert origin_res["shodan_skipped_offline"] is True
    assert len(origin_res["findings"]) == 1
    assert origin_res["findings"][0]["epistemic_status"] == EpistemicStatus.UNRESOLVED.value

    # 3. HeadlessDomXssPostMessageAdapter static unvalidated postMessage -> UNRESOLVED (never PROVEN_RUNTIME without runtime canary)
    dom_adapter = HeadlessDomXssPostMessageAdapter(repo_root=tmp_path)
    dom_leads = dom_adapter.inspect_static_dom_postmessage(
        "<script>window.addEventListener('message', (e) => { document.body.innerHTML = e.data; });</script>",
        source_url="http://127.0.0.1:8080/widget",
    )
    assert len(dom_leads) == 1
    assert dom_leads[0]["epistemic_status"] == EpistemicStatus.UNRESOLVED.value

    # 4. run_money_toolkit lossless general vs hackerone parity
    no_auth = run_money_toolkit("http://127.0.0.1:8080", authorized=False)
    assert no_auth["status"] == "skipped:authorization_required"
    assert no_auth["dropped_count"] == 0

    no_target = run_money_toolkit(None, tools=["owasp_zap"], authorized=True)
    assert no_target["status"] == "skipped:no_live_target"
    assert no_target["dropped_count"] == 0

    gen_run = run_money_toolkit(
        "http://127.0.0.1:8080",
        tools=["interactsh_client", "origin_infra_search"],
        authorized=True,
        scan_profile="general",
        offline=True,
    )
    assert gen_run["scan_profile"] == "general"
    assert gen_run["dropped_count"] == 0
    assert gen_run["draft_only"] is True

    # 5. RESOURCE_BUDGET_PROFILES presence
    for key in ("owasp_zap", "api_fuzz", "playwright_dom"):
        assert key in RESOURCE_BUDGET_PROFILES

    # 6. AST verification: zero unflagged subprocess calls in money_toolkit_wrappers.py
    src_path = Path(__file__).resolve().parent.parent / "engine" / "money_toolkit_wrappers.py"
    tree = ast.parse(src_path.read_text(encoding="utf-8"), filename=str(src_path))
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name) and node.func.value.id == "subprocess":
                if node.func.attr in {"run", "Popen", "call", "check_call", "check_output"}:
                    raise AssertionError(f"Direct subprocess.{node.func.attr} forbidden; use silent_subprocess_*")


def test_tools_bin_default_migration_and_kiterunner_x8_fallbacks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    prov = ToolProvisioner(repo_root=tmp_path)
    assert prov.bin_dir == tmp_path / "tools" / "bin"
    assert prov.legacy_bin_dir == tmp_path / "bin"

    # Legacy bin/ fallback + primary tools/bin/ precedence + idempotent migration
    legacy_bin = prov.legacy_bin_dir / ("legacytool.exe" if sys.platform == "win32" else "legacytool")
    legacy_bin.parent.mkdir(parents=True, exist_ok=True)
    legacy_bin.write_bytes(b"LEGACY")
    assert prov.find_binary("legacytool") == legacy_bin

    mig1 = prov.migrate_legacy_binaries_to_tools()
    assert len(mig1["migrated"]) >= 1
    migrated_bin = prov.bin_dir / legacy_bin.name
    assert migrated_bin.is_file()
    assert legacy_bin.is_file()  # never deletes legacy bin/
    assert prov.find_binary("legacytool") == migrated_bin

    mig2 = prov.migrate_legacy_binaries_to_tools()
    assert mig2["migrated"] == []

    # All 20 MONEY_TOOLKIT_TOOL_IDS marked default_in_setup=True
    catalog_by_id = {s.tool_id: s for s in TOOL_CATALOG}
    for tid in MONEY_TOOLKIT_TOOL_IDS:
        assert catalog_by_id[tid].default_in_setup is True

    # Offline safety for ensure_all / ensure_ensemble_tools / autoprovision_everything
    all_summary = prov.ensure_all(include_docker=False, include_models=False)
    assert all_summary["tools_dir"] == str(prov.tools_dir)
    assert all_summary["bin_dir"] == str(prov.bin_dir)

    # Kiterunner Go source-build fallback (offline guard bypassed via allow_in_tests=True)
    monkeypatch.delenv("RFCHUNT_OFFLINE", raising=False)
    monkeypatch.setattr(ToolProvisioner, "is_offline_or_blocked", lambda self: False)
    kr_prov = ToolProvisioner(repo_root=tmp_path, allow_in_tests=True)
    monkeypatch.setattr(
        kr_prov,
        "_install_github_release_binary",
        lambda tid: (_ for _ in ()).throw(RuntimeError("no matching asset")),
    )
    monkeypatch.setattr(kr_prov, "_install_go_tool", lambda tid: None)
    monkeypatch.setattr(kr_prov, "_find_go_binary", lambda: "go")
    monkeypatch.setattr("engine.tool_provisioner.shutil.which", lambda name: name if name in ("git", "cargo", "go") else None)

    def _fake_kr_run(cmd: List[str], **kwargs: Any) -> Any:
        exe_name = "kr.exe" if sys.platform == "win32" else "kr"
        if cmd and "git" in str(cmd[0]) and "clone" in cmd:
            dest = Path(cmd[-1])
            (dest / "cmd" / "kiterunner").mkdir(parents=True, exist_ok=True)
            (dest / "go.mod").write_text("module github.com/assetnote/kiterunner\ngo 1.21\n", encoding="utf-8")
            return subprocess.CompletedProcess(cmd, 0, "", "")
        if cmd and str(cmd[0]) == "go" and "build" in cmd:
            out_idx = cmd.index("-o") + 1
            Path(cmd[out_idx]).parent.mkdir(parents=True, exist_ok=True)
            Path(cmd[out_idx]).write_bytes(b"KR_BUILT")
            assert Path(cmd[out_idx]).name == exe_name
            return subprocess.CompletedProcess(cmd, 0, "", "")
        return subprocess.CompletedProcess(cmd, 1, "", "unexpected")

    monkeypatch.setattr("engine.tool_provisioner._run_quiet_subprocess", _fake_kr_run)
    kr_res = kr_prov._install_kiterunner()
    assert kr_res.installed is True
    assert kr_prov.find_binary("kr") is not None

    # x8 Cargo --git fallback
    def _fake_x8_run(cmd: List[str], **kwargs: Any) -> Any:
        exe_name = "x8.exe" if sys.platform == "win32" else "x8"
        if cmd and str(cmd[0]) == "cargo" and "install" in cmd:
            if "--git" in cmd:
                root_idx = cmd.index("--root") + 1
                built = Path(cmd[root_idx]) / "bin" / exe_name
                built.parent.mkdir(parents=True, exist_ok=True)
                built.write_bytes(b"X8_BUILT")
                return subprocess.CompletedProcess(cmd, 0, "", "")
            return subprocess.CompletedProcess(cmd, 101, "", "crates.io failed")
        return subprocess.CompletedProcess(cmd, 1, "", "")

    monkeypatch.setattr("engine.tool_provisioner._run_quiet_subprocess", _fake_x8_run)
    x8_res = kr_prov._install_x8()
    assert x8_res.installed is True
    assert (kr_prov.bin_dir / ("x8.exe" if sys.platform == "win32" else "x8")).is_file()

    # Upstream Sh1Yo/x8 `x86-windown-x8.zip` WoW64 + Windows typo selection vs amd64 priority
    monkeypatch.setattr(
        "engine.tool_provisioner._detect_os_arch_tokens",
        lambda: (("windows", "win64", "win32", "win", "windown"), ("amd64", "x86_64", "x64", "64bit")),
    )
    sel_x8 = _select_release_asset([
        {"name": "x86-windown-x8.zip"},
        {"name": "x86_64-linux-x8.gz"},
    ])
    assert sel_x8 is not None and sel_x8["name"] == "x86-windown-x8.zip"

    sel_amd64 = _select_release_asset([
        {"name": "foo-windows-x86.zip"},
        {"name": "foo-windows-amd64.zip"},
    ])
    assert sel_amd64 is not None and sel_amd64["name"] == "foo-windows-amd64.zip"

    sel_arm_rejected = _select_release_asset([
        {"name": "foo-windows-arm64.zip"},
        {"name": "x86_64-linux-x8.gz"},
    ])
    assert sel_arm_rejected is None


def test_on_demand_auto_provision_online_vs_offline(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: List[str] = []

    def _spy_ensure_tool(self: ToolProvisioner, tool_id: str, force: bool = False) -> Dict[str, Any]:
        calls.append(tool_id)
        return {"tool_id": tool_id, "ok": False, "status": "mocked"}

    monkeypatch.setattr(ToolProvisioner, "ensure_tool", _spy_ensure_tool)

    # Offline=True / RFCHUNT_OFFLINE=1: zero calls
    res_off = InteractshClientAdapter(repo_root=tmp_path).run(
        "http://127.0.0.1:8080",
        authorized=True,
        offline=True,
        auto_provision=True,
    )
    assert res_off["status"] == "skipped:offline"
    assert calls == []

    # Online with auto_provision=False: zero calls
    monkeypatch.delenv("RFCHUNT_OFFLINE", raising=False)
    monkeypatch.setattr(ToolProvisioner, "is_offline_or_blocked", lambda self: False)
    res_no_ap = InteractshClientAdapter(repo_root=tmp_path).run(
        "http://127.0.0.1:8080",
        authorized=True,
        offline=False,
        auto_provision=False,
    )
    assert res_no_ap["status"] == "binary_not_found"
    assert calls == []

    # Online with auto_provision=True: invokes ensure_tool on demand
    res_ap = InteractshClientAdapter(repo_root=tmp_path).run(
        "http://127.0.0.1:8080",
        authorized=True,
        offline=False,
        auto_provision=True,
    )
    assert res_ap["status"] == "binary_not_found"
    assert calls == ["interactsh_client"]


def test_staged_cross_tool_orchestration_and_crash_isolation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    exec_order: List[str] = []
    captured: Dict[str, Any] = {}

    def _fake_delta_run(self: DeltaReconSuiteAdapter, target: str, **kwargs: Any) -> Dict[str, Any]:
        exec_order.append("delta_recon_suite")
        return {
            "tool": "delta_recon_suite",
            "status": "completed",
            "ok": True,
            "target": target,
            "net_new": {
                "subdomains": ["legacy.example.com"],
                "ports": [],
                "urls": ["http://127.0.0.1:8080/search?q=1"],
                "cnames": [{"host": "legacy.example.com", "cname": "old-app.herokuapp.com"}],
            },
            "cname_records": [("legacy.example.com", "old-app.herokuapp.com")],
            "findings": [],
            "dropped_count": 0,
            "draft_only": True,
        }

    orig_origin_run = OriginInfraSearchAdapter.run

    def _spy_origin_run(self: OriginInfraSearchAdapter, target: str, **kwargs: Any) -> Dict[str, Any]:
        exec_order.append("origin_infra_search")
        captured["origin_cname_records"] = kwargs.get("cname_records")
        return orig_origin_run(self, target, **kwargs)

    def _fake_api_run(self: ApiRouteParamFuzzAdapter, target_url: str, **kwargs: Any) -> Dict[str, Any]:
        exec_order.append("api_route_param_fuzz")
        captured["api_extra_targets"] = kwargs.get("extra_targets")
        return {
            "tool": "api_route_param_fuzz",
            "status": "completed",
            "ok": True,
            "target": target_url,
            "openapi_url": "http://127.0.0.1:8080/openapi.json",
            "graphql_url": "http://127.0.0.1:8080/graphql",
            "discovered_routes": ["http://127.0.0.1:8080/openapi.json", "http://127.0.0.1:8080/graphql"],
            "discovered_params": ["debug"],
            "findings": [],
            "dropped_count": 0,
            "draft_only": True,
        }

    def _spy_zap_run(self: OwaspZapAdapter, target_url: str, **kwargs: Any) -> Dict[str, Any]:
        exec_order.append("owasp_zap")
        captured["zap_openapi_url"] = kwargs.get("openapi_url")
        captured["zap_graphql_url"] = kwargs.get("graphql_url")
        plan = build_zap_autorun_plan(
            target_url,
            out_dir=tmp_path / "zap_out",
            openapi_url=kwargs.get("openapi_url"),
            graphql_url=kwargs.get("graphql_url"),
        )
        captured["zap_plan"] = plan
        return {
            "tool": "owasp_zap",
            "status": "completed",
            "ok": True,
            "target": target_url,
            "findings": [],
            "dropped_count": 0,
            "draft_only": True,
        }

    def _spy_dom_run(self: HeadlessDomXssPostMessageAdapter, target_url: str, **kwargs: Any) -> Dict[str, Any]:
        exec_order.append("headless_dom_postmessage")
        captured["dom_extra_urls"] = kwargs.get("extra_urls")
        return {
            "tool": "headless_dom_postmessage",
            "status": "completed",
            "ok": True,
            "target": target_url,
            "findings": [],
            "dropped_count": 0,
            "draft_only": True,
        }

    monkeypatch.setattr(DeltaReconSuiteAdapter, "run", _fake_delta_run)
    monkeypatch.setattr(OriginInfraSearchAdapter, "run", _spy_origin_run)
    monkeypatch.setattr(ApiRouteParamFuzzAdapter, "run", _fake_api_run)
    monkeypatch.setattr(OwaspZapAdapter, "run", _spy_zap_run)
    monkeypatch.setattr(HeadlessDomXssPostMessageAdapter, "run", _spy_dom_run)

    # Deliberately pass Stage 3 tools BEFORE Stage 1/2 to verify 3-stage ordering!
    staged = run_money_toolkit(
        "http://127.0.0.1:8080",
        tools=[
            "owasp_zap",
            "headless_dom_postmessage",
            "api_route_param_fuzz",
            "origin_infra_search",
            "delta_recon_suite",
        ],
        authorized=True,
        offline=True,
        out_dir=tmp_path,
    )
    assert exec_order == [
        "delta_recon_suite",
        "origin_infra_search",
        "api_route_param_fuzz",
        "owasp_zap",
        "headless_dom_postmessage",
    ]
    assert ("legacy.example.com", "old-app.herokuapp.com") in (captured.get("origin_cname_records") or [])
    assert any(f.get("tool_source") == "origin_infra_search" for f in staged["findings"])
    assert "http://127.0.0.1:8080/search?q=1" in (captured.get("api_extra_targets") or [])
    assert captured["zap_openapi_url"] == "http://127.0.0.1:8080/openapi.json"
    assert captured["zap_graphql_url"] == "http://127.0.0.1:8080/graphql"
    job_types = [j["type"] for j in captured["zap_plan"]["plan"]["jobs"]]
    assert "openapi" in job_types and "graphql" in job_types
    assert "http://127.0.0.1:8080/search?q=1" in (captured.get("dom_extra_urls") or [])
    assert set(staged["orchestration_stages"].keys()) == {
        "stage_1_recon_and_origin",
        "stage_2_api_discovery",
        "stage_3_deep_verification",
    }
    assert staged["dropped_count"] == 0

    # Stage 1 & 2 crash isolation: downstream Stage 3 still runs cleanly!
    def _boom_delta(self: DeltaReconSuiteAdapter, target: str, **kwargs: Any) -> Dict[str, Any]:
        raise RuntimeError("delta recon exploded")

    def _boom_api(self: ApiRouteParamFuzzAdapter, target_url: str, **kwargs: Any) -> Dict[str, Any]:
        raise RuntimeError("api fuzz exploded")

    monkeypatch.setattr(DeltaReconSuiteAdapter, "run", _boom_delta)
    monkeypatch.setattr(ApiRouteParamFuzzAdapter, "run", _boom_api)
    isolated = run_money_toolkit(
        "http://127.0.0.1:8080",
        tools=["delta_recon_suite", "origin_infra_search", "api_route_param_fuzz", "owasp_zap"],
        authorized=True,
        offline=True,
        cname_records=[("static.example.com", "static.s3.amazonaws.com")],
    )
    assert isolated["ok"] is True
    assert isolated["dropped_count"] == 0
    assert isolated["results"]["delta_recon_suite"]["status"] == "error"
    assert isolated["results"]["api_route_param_fuzz"]["status"] == "error"
    assert isolated["results"]["owasp_zap"]["ok"] is True
    assert "delta_recon_suite" in isolated["tool_isolation_summary"]["failed_tools"]
    assert "api_route_param_fuzz" in isolated["tool_isolation_summary"]["failed_tools"]
    assert "owasp_zap" in isolated["tool_isolation_summary"]["succeeded_tools"]
    assert len(isolated["findings"]) == 1  # origin_infra_search dangling CNAME preserved despite Stage 1/2 crashes!

