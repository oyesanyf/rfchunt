"""
Unit and stdio integration tests for the dedicated `raptor_mcp_server.py`
and extended `RaptorIntegrator` methods.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from engine.host_containment import get_silent_subprocess_kwargs
from engine.raptor_integrator import RaptorIntegrator
from mcp_server import TargetAuthorizationGate
from raptor_mcp_server import RaptorMCPServer


@pytest.fixture(autouse=True)
def _reset_rate_limit_and_targets():
    orig_allowed = set(TargetAuthorizationGate.ALLOWED_TARGETS)
    TargetAuthorizationGate._request_history.pop("raptor_mcp", None)
    yield
    TargetAuthorizationGate._request_history.pop("raptor_mcp", None)
    TargetAuthorizationGate.ALLOWED_TARGETS.clear()
    TargetAuthorizationGate.ALLOWED_TARGETS.update(orig_allowed)

REPO_ROOT = Path(__file__).resolve().parent.parent

EXPECTED_16_TOOLS = [
    "raptor_status",
    "raptor_doctor",
    "raptor_describe_target",
    "raptor_scan_folder",
    "raptor_scan_project",
    "raptor_scan_all",
    "raptor_scan_url",
    "raptor_scan_host",
    "raptor_agentic",
    "raptor_codeql",
    "raptor_sca",
    "raptor_crypto",
    "raptor_openant",
    "raptor_analyze_sarif",
    "raptor_binary",
    "raptor_list_findings",
]


def _make_mock_core(tmp_path: Path) -> MagicMock:
    core = MagicMock()
    core._reject_shell_execution = MagicMock(return_value=None)
    core._resolve_mcp_workspace_root = MagicMock(return_value=tmp_path)
    core._validate_mcp_scan_path = MagicMock(side_effect=lambda raw, **kw: str(Path(raw)))
    core._attach_formal_papers = MagicMock(side_effect=lambda payload, **kw: payload)
    core.raptor = MagicMock()
    core.raptor.check_status.return_value = {"raptor_available": True, "docker_ready": True}
    core.raptor.run_doctor.return_value = {"status": "ok", "returncode": 0, "stdout": "ok", "stderr": "", "duration_sec": 0.1, "backend": "docker"}
    core.raptor.describe_target.return_value = {"target": str(tmp_path), "returncode": 0}
    core.raptor.run_scan.return_value = {"target": str(tmp_path), "mode": "scan", "returncode": 0, "findings": [], "total_findings": 0}
    core.raptor.run_url_scan.return_value = {"url": "https://example.com", "returncode": 0, "findings": [], "total_findings": 0}
    core.raptor.run_host_scan.return_value = {"host": "example.com", "port": 443, "returncode": 0, "findings": [], "total_findings": 0}
    core.raptor.run_codeql.return_value = {"target": str(tmp_path), "mode": "codeql", "returncode": 0, "findings": [], "total_findings": 0}
    core.raptor.run_analyze_sarif.return_value = {"sarif_path": str(tmp_path / "r.sarif"), "mode": "analyze", "returncode": 0, "findings": [], "total_findings": 0}
    core.raptor.run_binary_investigate.return_value = {"binary_path": str(tmp_path / "app.exe"), "mode": "binary", "returncode": 0, "findings": [], "total_findings": 0}
    core.raptor.list_all_findings.return_value = [{"rule_id": "test.rule", "severity": "HIGH"}]
    return core


def test_tools_list_exposes_exact_16_tools_without_instantiating_core(tmp_path: Path):
    server = RaptorMCPServer(db_path=str(tmp_path / "nonexistent.db"))
    with patch("mcp_server.TerminatorMCPServer", side_effect=AssertionError("Must not instantiate TerminatorMCPServer on tools/list")):
        init_resp = server.handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        assert init_resp["result"]["serverInfo"]["name"] == "raptor"
        ping_resp = server.handle_request({"jsonrpc": "2.0", "id": 2, "method": "ping", "params": {}})
        assert ping_resp["result"] == {}
        notif_resp = server.handle_request({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}})
        assert notif_resp == {}
        list_resp = server.handle_request({"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}})

    tools = list_resp["result"]["tools"]
    names = [t["name"] for t in tools]
    assert len(tools) == 16
    assert names == EXPECTED_16_TOOLS
    assert server._core is None

    # Ensure no tool schema exposes exploit generation flags
    for t in tools:
        props = (t.get("inputSchema") or {}).get("properties") or {}
        assert "exploits" not in props
        assert "generate_exploits" not in props
        assert "no_exploits" not in props


@pytest.mark.parametrize(
    "bad_val",
    [
        "crypto; rm -rf /",
        "$(whoami)",
        "`id`",
        "python' --evil",
        'python" --evil',
        "a|b",
        "a&b",
        "a\nb",
        "x" * 201,
    ],
)
def test_option_sanitization_rejects_shell_metacharacters(tmp_path: Path, bad_val: str):
    target = tmp_path / "repo"
    target.mkdir()
    server = RaptorMCPServer(db_path=str(tmp_path / "db.sqlite"))
    server._core = _make_mock_core(tmp_path)

    for tool_name, field in [
        ("raptor_scan_folder", "policy_groups"),
        ("raptor_scan_folder", "model"),
        ("raptor_codeql", "languages"),
        ("raptor_agentic", "policy_groups"),
        ("raptor_agentic", "model"),
    ]:
        resp = server.handle_request({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": {"target_path": str(target), field: bad_val}},
        })
        assert resp["result"]["isError"] is True
        payload = json.loads(resp["result"]["content"][0]["text"])
        assert "error" in payload


def test_url_and_host_fail_closed_ssrf_and_scheme_checks(tmp_path: Path):
    integrator = RaptorIntegrator(raptor_root=tmp_path / "raptor_root")
    server = RaptorMCPServer(db_path=str(tmp_path / "db.sqlite"))
    core = _make_mock_core(tmp_path)
    # Use real run_url_scan / run_host_scan for security gate verification
    core.raptor.run_url_scan = integrator.run_url_scan
    core.raptor.run_host_scan = integrator.run_host_scan
    server._core = core

    # 1. Default authorized=False and string authorized="false" must fail closed
    for auth_val in (False, "false", "true", 1):
        resp_url = server.handle_request({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "raptor_scan_url", "arguments": {"url": "https://example.com/app", "authorized": auth_val}},
        })
        assert resp_url["result"]["isError"] is True
        body_url = json.loads(resp_url["result"]["content"][0]["text"])
        assert body_url.get("authorization_required") is True

        resp_host = server.handle_request({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "raptor_scan_host", "arguments": {"host": "example.com", "authorized": auth_val}},
        })
        assert resp_host["result"]["isError"] is True
        body_host = json.loads(resp_host["result"]["content"][0]["text"])
        assert body_host.get("authorization_required") is True

    # 2. SSRF metadata / private targets fail closed even with authorized=True
    for ssrf_url in ("http://169.254.169.254/latest/meta-data/", "http://10.0.0.1/admin", "http://192.168.1.1/"):
        resp = server.handle_request({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "raptor_scan_url", "arguments": {"url": ssrf_url, "authorized": True}},
        })
        assert resp["result"]["isError"] is True
        assert json.loads(resp["result"]["content"][0]["text"]).get("authorization_required") is True

    resp_host_ssrf = server.handle_request({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {"name": "raptor_scan_host", "arguments": {"host": "169.254.169.254", "authorized": True}},
    })
    assert resp_host_ssrf["result"]["isError"] is True

    # 3. Non-HTTP schemes, embedded credentials, and control chars rejected
    for bad_url in (
        "file:///etc/passwd",
        "ftp://example.com/file",
        "https://user:pass@example.com/path",
        "https://example.com/\nfoo",
    ):
        resp_bad = server.handle_request({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {"name": "raptor_scan_url", "arguments": {"url": bad_url, "authorized": True}},
        })
        assert resp_bad["result"]["isError"] is True

    # 4. Passing an http(s) URL into raptor_scan_folder must route through URL authorization gate
    resp_folder_url = server.handle_request({
        "jsonrpc": "2.0",
        "id": 6,
        "method": "tools/call",
        "params": {"name": "raptor_scan_folder", "arguments": {"target_path": "https://example.com/path"}},
    })
    assert resp_folder_url["result"]["isError"] is True
    assert json.loads(resp_folder_url["result"]["content"][0]["text"]).get("authorization_required") is True


def test_agentic_and_all_always_pass_no_exploits_and_reject_exploit_flags(tmp_path: Path):
    raptor_root = tmp_path / "raptor_root"
    raptor_root.mkdir()
    (raptor_root / "raptor.py").write_text("print('ok')\n", encoding="utf-8")
    target = tmp_path / "target_repo"
    target.mkdir()

    integrator = RaptorIntegrator(raptor_root=raptor_root)
    seen_cmds = []

    def fake_silent_run(cmd, **kwargs):
        seen_cmds.append(list(cmd))
        return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="ok", stderr="")

    # Docker mode: agentic & all must pass --no-exploits
    with patch.object(integrator, "_is_docker_ready", return_value=True), \
         patch("engine.raptor_integrator.silent_subprocess_run", side_effect=fake_silent_run):
        integrator.run_scan(target, mode="agentic")
        integrator.run_scan(target, mode="all")

    assert len(seen_cmds) == 2
    for cmd in seen_cmds:
        bash_script = cmd[-1]
        assert "--no-exploits" in bash_script

    # Non-Docker fallback mode: agentic, all, crypto, sca, openant, codeql
    seen_cmds.clear()
    with patch.object(integrator, "_is_docker_ready", return_value=False), \
         patch("engine.raptor_integrator.silent_subprocess_run", side_effect=fake_silent_run):
        integrator.run_scan(target, mode="agentic")
        integrator.run_scan(target, mode="all")
        integrator.run_scan(target, mode="crypto")
        integrator.run_scan(target, mode="sca")
        integrator.run_scan(target, mode="openant")
        integrator.run_codeql(target, languages="python", extended=True)

    # agentic (1) + all (5) + crypto (1) + sca (1) + openant (1) + codeql (1) = 10 calls
    assert len(seen_cmds) == 10
    assert "--no-exploits" in seen_cmds[0]
    assert "--no-exploits" in seen_cmds[5]
    assert "--policy-groups" in seen_cmds[6] and "crypto" in seen_cmds[6]
    assert seen_cmds[7][2] == "sca"
    assert seen_cmds[8][2] == "openant" and "--forecast" in seen_cmds[8]
    assert seen_cmds[9][2] == "codeql" and "--languages" in seen_cmds[9] and "--extended" in seen_cmds[9]

    # Server rejects explicit exploit flags
    server = RaptorMCPServer(db_path=str(tmp_path / "db.sqlite"))
    server._core = _make_mock_core(tmp_path)
    for bad_flag in ({"exploits": True}, {"generate_exploits": True}, {"no_exploits": False}):
        resp = server.handle_request({
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/call",
            "params": {"name": "raptor_agentic", "arguments": {"target_path": str(target), **bad_flag}},
        })
        assert resp["result"]["isError"] is True
        assert json.loads(resp["result"]["content"][0]["text"]).get("authorization_required") is True


def test_dispatch_routing_for_all_16_tools(tmp_path: Path):
    target = tmp_path / "repo"
    target.mkdir()
    sarif_file = tmp_path / "scan.sarif"
    sarif_file.write_text("{}", encoding="utf-8")
    bin_file = tmp_path / "app.exe"
    bin_file.write_bytes(b"MZ")

    server = RaptorMCPServer(db_path=str(tmp_path / "db.sqlite"))
    core = _make_mock_core(tmp_path)
    server._core = core

    calls = [
        ("raptor_status", {}),
        ("raptor_doctor", {"timeout_sec": 30}),
        ("raptor_describe_target", {"target_path": str(target)}),
        ("raptor_scan_folder", {"target_path": str(target), "mode": "scan", "policy_groups": "secrets"}),
        ("raptor_scan_project", {"folder": str(target), "mode": "crypto"}),
        ("raptor_scan_all", {"target_path": str(target), "include_codeql": True}),
        ("raptor_scan_url", {"url": "https://example.com/api?a=1", "authorized": True}),
        ("raptor_scan_host", {"host": "example.com", "port": 8443, "use_tls": True, "authorized": True}),
        ("raptor_agentic", {"target_path": str(target), "model": "qwen2.5:14b"}),
        ("raptor_codeql", {"target_path": str(target), "languages": "python,javascript", "extended": True}),
        ("raptor_sca", {"target_path": str(target)}),
        ("raptor_crypto", {"target_path": str(target)}),
        ("raptor_openant", {"target_path": str(target)}),
        ("raptor_analyze_sarif", {"sarif_path": str(sarif_file), "target_path": str(target)}),
        ("raptor_binary", {"binary_path": str(bin_file)}),
        ("raptor_list_findings", {"max_items": 25}),
    ]
    for idx, (tool_name, arguments) in enumerate(calls, start=1):
        resp = server.handle_request({
            "jsonrpc": "2.0",
            "id": idx,
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": arguments},
        })
        assert resp["result"]["isError"] is False, f"{tool_name} failed: {resp}"

    core.raptor.check_status.assert_called_once()
    core.raptor.run_doctor.assert_called_once_with(timeout_sec=30)
    core.raptor.describe_target.assert_called_once()
    core.raptor.run_url_scan.assert_called_once_with(url="https://example.com/api?a=1", authorized=True, timeout_sec=600)
    core.raptor.run_host_scan.assert_called_once_with(host="example.com", port=8443, use_tls=True, timeout_sec=600, authorized=True)
    core.raptor.run_codeql.assert_called_once_with(target_path=str(target), languages="python,javascript", extended=True, timeout_sec=1800)
    core.raptor.run_analyze_sarif.assert_called_once()
    core.raptor.run_binary_investigate.assert_called_once_with(binary_path=str(bin_file), timeout_sec=600)
    core.raptor.list_all_findings.assert_called_once_with(max_items=25)


def test_docker_slug_sanitization_and_new_modes_commands(tmp_path: Path):
    raptor_root = tmp_path / "raptor_root"
    raptor_root.mkdir()
    weird_target = tmp_path / "weird 'repo';$(id)"
    weird_target.mkdir()
    sarif_file = tmp_path / "my 'scan'.sarif"
    sarif_file.write_text("{}", encoding="utf-8")
    bin_file = tmp_path / "my 'bin'.exe"
    bin_file.write_bytes(b"MZ")

    integrator = RaptorIntegrator(raptor_root=raptor_root)
    seen_cmds = []

    def fake_silent_run(cmd, **kwargs):
        seen_cmds.append(list(cmd))
        return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="ok", stderr="")

    with patch("engine.raptor_integrator.silent_subprocess_run", side_effect=fake_silent_run):
        integrator._run_raptor_docker(mode="codeql", target_path=weird_target, languages="python", extended=True)
        integrator._run_raptor_docker(mode="analyze", target_path=weird_target, sarif_path=sarif_file, cli_model="ollama/qwen2.5:14b")
        integrator._run_raptor_docker(mode="binary", binary_path=bin_file)
        integrator._run_raptor_docker(mode="doctor")

    assert len(seen_cmds) == 4

    cql_script = seen_cmds[0][-1]
    assert "python3 raptor.py codeql --repo" in cql_script
    assert "--languages python" in cql_script
    assert "--extended" in cql_script
    assert "$(id)" not in cql_script
    assert "';'" not in cql_script

    ana_cmd = seen_cmds[1]
    assert any(arg.endswith(":/workspaces/sarif:ro") for arg in ana_cmd)
    ana_script = ana_cmd[-1]
    assert "python3 raptor.py analyze --sarif" in ana_script
    assert "--no-exploits" in ana_script

    bin_cmd = seen_cmds[2]
    assert any(arg.endswith(":/workspaces/binary:ro") for arg in bin_cmd)
    bin_script = bin_cmd[-1]
    assert "python3 raptor.py binary investigate" in bin_script

    doc_script = seen_cmds[3][-1]
    assert doc_script == "python3 raptor.py doctor"


def test_live_stdio_jsonrpc_roundtrip(tmp_path: Path):
    db_file = tmp_path / "test_terminator.db"
    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}},
        {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}},
        {"jsonrpc": "2.0", "id": 2, "method": "ping", "params": {}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}},
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "raptor_scan_url", "arguments": {"url": "https://example.com"}},
        },
    ]
    stdin_payload = "\n".join(json.dumps(r) for r in requests) + "\n"

    env = os.environ.copy()
    env["PYTHONPATH"] = str(REPO_ROOT)
    env["PYTHONUTF8"] = "1"

    kw = get_silent_subprocess_kwargs(stdin=None)
    proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "raptor_mcp_server.py"), "--db", str(db_file)],
        input=stdin_payload,
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
        creationflags=kw.get("creationflags", 0),
        startupinfo=kw.get("startupinfo"),
    )
    assert proc.returncode == 0, f"stderr={proc.stderr}"

    lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
    assert len(lines) == 4, f"Expected 4 JSON-RPC responses (notification silent), got {len(lines)}: {lines}"

    parsed = [json.loads(ln) for ln in lines]
    assert parsed[0]["id"] == 1
    assert parsed[0]["result"]["serverInfo"]["name"] == "raptor"
    assert parsed[1]["id"] == 2
    assert parsed[1]["result"] == {}
    assert parsed[2]["id"] == 3
    tool_names = [t["name"] for t in parsed[2]["result"]["tools"]]
    assert len(tool_names) == 16
    assert tool_names == EXPECTED_16_TOOLS

    assert parsed[3]["id"] == 4
    assert parsed[3]["result"]["isError"] is True
    err_body = json.loads(parsed[3]["result"]["content"][0]["text"])
    assert err_body.get("authorization_required") is True
    assert "error" in err_body
