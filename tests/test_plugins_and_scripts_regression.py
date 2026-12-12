"""
tests/test_plugins_and_scripts_regression.py

Deterministic offline unit & regression coverage for:
  - Caldera / Terminator plugins (`plugins/terminator/`, `caldera_plugin/`,
    `caldera_export/plugins/terminator/`): drift parity, `WireSocketClient` live
    loopback HTTP framing, async `TerminatorService`, and `hook.enable()`.
  - `scripts/setup_antigravity_rfchunt_ide.py` (isolated strictly inside `tmp_path`).
  - `scripts/run_hidden_watchdog.pyw` (AST, `CREATE_NO_WINDOW`, `shell=False`, pause sentinel).
  - All PowerShell scripts under `scripts/*.ps1` (native PowerShell 5.1 AST syntax parser
    and zero `setx` / Registry write guardrails).
"""

from __future__ import annotations

import ast
import asyncio
import hashlib
import importlib.util
import json
import os
import socket
import subprocess
import sys
import threading
import types
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000) if os.name == "nt" else 0


def _load_mod(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    try:
        spec.loader.exec_module(mod)
    except Exception:
        sys.modules.pop(name, None)
        raise
    return mod


# ---------------------------------------------------------------------------
# 1. Caldera / Terminator Plugin Parity, WireSocketClient, Service & Hook
# ---------------------------------------------------------------------------


def test_terminator_plugin_three_copies_are_byte_identical_and_shell_safe() -> None:
    bases = [
        REPO_ROOT / "plugins" / "terminator",
        REPO_ROOT / "caldera_plugin",
        REPO_ROOT / "caldera_export" / "plugins" / "terminator",
    ]
    for rel in ("hook.py", "app/terminator_svc.py", "payloads/terminator_runner.py"):
        digests = []
        for base in bases:
            fp = base / rel
            assert fp.is_file(), f"Missing plugin file: {fp}"
            src = fp.read_text(encoding="utf-8")
            tree = ast.parse(src, filename=str(fp))
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    for kw in node.keywords:
                        assert not (
                            kw.arg == "shell"
                            and isinstance(kw.value, ast.Constant)
                            and kw.value.value is True
                        ), f"Forbidden shell=True in {fp}"
            digests.append(hashlib.sha256(fp.read_bytes()).hexdigest())
        assert len(set(digests)) == 1, f"Plugin drift detected across 3 copies of {rel}: {digests}"


def _serve_single_http_response(raw_response: bytes) -> tuple[int, threading.Thread, threading.Event]:
    ready = threading.Event()
    port_holder: list[int] = []

    def _run() -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(("127.0.0.1", 0))
            port_holder.append(srv.getsockname()[1])
            srv.listen(1)
            srv.settimeout(5.0)
            ready.set()
            try:
                conn, _ = srv.accept()
                with conn:
                    conn.settimeout(3.0)
                    _ = conn.recv(4096)
                    conn.sendall(raw_response)
            except OSError:
                pass

    t = threading.Thread(target=_run, daemon=True)
    t.start()
    assert ready.wait(timeout=3.0)
    return port_holder[0], t, ready


def test_wire_socket_client_framing_and_unconnected_guards() -> None:
    runner_path = REPO_ROOT / "plugins" / "terminator" / "payloads" / "terminator_runner.py"
    mod = _load_mod(runner_path, "_rfchunt_reg_terminator_runner")
    try:
        WireSocketClient = mod.WireSocketClient

        # Unconnected client fails closed
        unconnected = WireSocketClient("127.0.0.1", 9, timeout=1.0)
        with pytest.raises(RuntimeError, match="Socket not connected"):
            unconnected.send_all(b"GET / HTTP/1.1\r\n\r\n")
        with pytest.raises(RuntimeError, match="Socket not connected"):
            unconnected.read_http_response()

        # 1. Content-Length framed response
        port_cl, t_cl, _ = _serve_single_http_response(
            b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nX-Test: yes\r\n\r\nhello-world"
        )
        client = WireSocketClient("127.0.0.1", port_cl, timeout=3.0)
        client.connect()
        try:
            client.send_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            raw_hdrs, hdrs, body = client.read_http_response()
        finally:
            client.close()
        t_cl.join(timeout=3.0)
        assert b"200 OK" in raw_hdrs
        assert hdrs["x-test"] == "yes"
        assert body == b"hello-world"

        # 2. Chunked Transfer-Encoding response
        port_ch, t_ch, _ = _serve_single_http_response(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
        )
        client2 = WireSocketClient("127.0.0.1", port_ch, timeout=3.0)
        client2.connect()
        try:
            client2.send_all(b"GET /chunked HTTP/1.1\r\nHost: localhost\r\n\r\n")
            _raw2, hdrs2, body2 = client2.read_http_response()
        finally:
            client2.close()
        t_ch.join(timeout=3.0)
        assert hdrs2["transfer-encoding"] == "chunked"
        assert b"hello" in body2 and b"0\r\n\r\n" in body2

        # 3. 204 No Content empty-body framing
        port_204, t_204, _ = _serve_single_http_response(b"HTTP/1.1 204 No Content\r\nX-Empty: 1\r\n\r\n")
        client3 = WireSocketClient("127.0.0.1", port_204, timeout=3.0)
        client3.connect()
        try:
            client3.send_all(b"GET /empty HTTP/1.1\r\nHost: localhost\r\n\r\n")
            raw3, hdrs3, body3 = client3.read_http_response()
        finally:
            client3.close()
        t_204.join(timeout=3.0)
        assert b"204 No Content" in raw3
        assert hdrs3["x-empty"] == "1"
        assert body3 == b""
    finally:
        sys.modules.pop("_rfchunt_reg_terminator_runner", None)


def test_terminator_service_and_caldera_hook_enable(monkeypatch: pytest.MonkeyPatch) -> None:
    svc_mod = _load_mod(
        REPO_ROOT / "plugins" / "terminator" / "app" / "terminator_svc.py",
        "_rfchunt_reg_terminator_svc",
    )
    try:
        svc = svc_mod.TerminatorService(services={})
        out = asyncio.run(svc.ingest_finding({"vuln_id": "RFC9112-DESYNC-01"}))
        assert out == {"status": "INGESTED", "id": "RFC9112-DESYNC-01"}
    finally:
        sys.modules.pop("_rfchunt_reg_terminator_svc", None)

    # Provide lightweight stub for Caldera's external `app.utility.base_world.BaseWorld`
    fake_app = types.ModuleType("app")
    fake_util = types.ModuleType("app.utility")
    fake_bw = types.ModuleType("app.utility.base_world")

    class _FakeBaseWorld:
        @staticmethod
        def create_tactic(name: str) -> dict[str, str]:
            return {"tactic": name}

    fake_bw.BaseWorld = _FakeBaseWorld
    monkeypatch.setitem(sys.modules, "app", fake_app)
    monkeypatch.setitem(sys.modules, "app.utility", fake_util)
    monkeypatch.setitem(sys.modules, "app.utility.base_world", fake_bw)

    hook_mod = _load_mod(REPO_ROOT / "plugins" / "terminator" / "hook.py", "_rfchunt_reg_terminator_hook")
    try:
        stored: list[dict[str, str]] = []

        class _FakeDataSvc:
            async def store(self, obj: dict[str, str]) -> None:
                stored.append(obj)

        class _FakeAuthSvc:
            app = object()

        asyncio.run(hook_mod.enable({"auth_svc": _FakeAuthSvc(), "terminator_svc": object(), "data_svc": _FakeDataSvc()}))
        assert [s["tactic"] for s in stored] == [
            "protocol-framing",
            "queue-poisoning",
            "metamorphic-divergence",
            "parser-differential",
        ]
    finally:
        sys.modules.pop("_rfchunt_reg_terminator_hook", None)


# ---------------------------------------------------------------------------
# 2. scripts/setup_antigravity_rfchunt_ide.py (strictly tmp_path isolated)
# ---------------------------------------------------------------------------


def test_setup_antigravity_ide_writes_isolated_configs_and_preserves_existing_mcp(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    setup_mod = _load_mod(
        REPO_ROOT / "scripts" / "setup_antigravity_rfchunt_ide.py",
        "_rfchunt_reg_setup_ide",
    )
    try:
        cfg_dir = tmp_path / ".gemini" / "config"
        rules_dir = cfg_dir / "rules"
        models_path = cfg_dir / "local_models.json"
        mcp_path = cfg_dir / "mcp_config.json"

        monkeypatch.setattr(setup_mod, "GEMINI_CONFIG_DIR", cfg_dir)
        monkeypatch.setattr(setup_mod, "RULES_DIR", rules_dir)
        monkeypatch.setattr(setup_mod, "LOCAL_MODELS_PATH", models_path)
        monkeypatch.setattr(setup_mod, "MCP_CONFIG_PATH", mcp_path)

        # Pre-seed an existing MCP server to guarantee idempotent non-destructive merge
        cfg_dir.mkdir(parents=True, exist_ok=True)
        mcp_path.write_text(
            json.dumps({"mcpServers": {"modelfusion": {"command": "climcp.exe"}}}),
            encoding="utf-8",
        )

        rule_p = setup_mod.write_global_rule()
        assert rule_p.is_file()
        assert "Program Eligibility Gate" in rule_p.read_text(encoding="utf-8")

        models_p = setup_mod.write_local_models_config()
        models_doc = json.loads(models_p.read_text(encoding="utf-8"))
        assert models_doc["schema_version"] == 1
        assert "ollama" in models_doc and len(models_doc["ollama"]["preferred_security_models"]) >= 5

        out_mcp = setup_mod.register_mcp_server(sys.executable)
        mcp_doc = json.loads(out_mcp.read_text(encoding="utf-8"))
        assert "modelfusion" in mcp_doc["mcpServers"], "Existing MCP server entry was clobbered!"
        assert "rfchunt-bugbounty" in mcp_doc["mcpServers"]
        assert mcp_doc["mcpServers"]["rfchunt-bugbounty"]["command"] == sys.executable

        # Helper checks: Python httpx console script wrapper vs Go binary
        fake_py_httpx = tmp_path / "httpx"
        fake_py_httpx.write_text("#!/usr/bin/env python3\nfrom httpx import main\nmain()\n", encoding="utf-8")
        fake_go_httpx = tmp_path / "httpx_go.exe"
        fake_go_httpx.write_bytes(b"MZ" + b"\x00" * 64 + b"projectdiscovery/httpx")
        assert setup_mod._is_python_httpx_binary(str(fake_py_httpx)) is True
        assert setup_mod._is_python_httpx_binary(str(fake_go_httpx)) is False
        assert isinstance(setup_mod._process_tool_search_dirs(), list)

        # Seeding eligibility DB isolated to tmp_path via env var
        elig_db_file = tmp_path / "elig_seed.sqlite3"
        monkeypatch.setenv("RFCHUNT_ELIGIBILITY_DB", str(elig_db_file))
        setup_mod.seed_eligibility_db()
        assert elig_db_file.is_file()
    finally:
        sys.modules.pop("_rfchunt_reg_setup_ide", None)


# ---------------------------------------------------------------------------
# 3. scripts/run_hidden_watchdog.pyw
# ---------------------------------------------------------------------------


def test_run_hidden_watchdog_pyw_ast_and_pause_sentinel(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pyw_path = REPO_ROOT / "scripts" / "run_hidden_watchdog.pyw"
    src = pyw_path.read_text(encoding="utf-8")
    tree = ast.parse(src, filename=str(pyw_path))
    assert "CREATE_NO_WINDOW" in src
    assert "shell=False" in src
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            for kw in node.keywords:
                assert not (kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True)

    mod = _load_mod(pyw_path, "_rfchunt_reg_hidden_watchdog")
    try:
        # Respect pause sentinel cleanly without spawning powershell
        fake_root = tmp_path / "repo"
        (fake_root / "out").mkdir(parents=True)
        (fake_root / "out" / ".pause_deadlock_watchdog").write_text("paused", encoding="utf-8")
        (fake_root / "scripts").mkdir(parents=True)
        fake_pyw = fake_root / "scripts" / "run_hidden_watchdog.pyw"
        fake_pyw.write_text("# stub", encoding="utf-8")
        monkeypatch.setattr(mod, "__file__", str(fake_pyw))
        monkeypatch.delenv("RFCHUNT_IGNORE_WATCHDOG_PAUSE", raising=False)
        assert mod.main([]) == 0
    finally:
        sys.modules.pop("_rfchunt_reg_hidden_watchdog", None)


# ---------------------------------------------------------------------------
# 4. All PowerShell Scripts (`scripts/*.ps1`) Syntax & Safety Guardrails
# ---------------------------------------------------------------------------


PS1_SCRIPTS = sorted((REPO_ROOT / "scripts").glob("*.ps1"))


def test_ps1_inventory_non_empty() -> None:
    assert len(PS1_SCRIPTS) >= 9, f"Expected >=9 PowerShell scripts under scripts/, got {len(PS1_SCRIPTS)}"


@pytest.mark.skipif(os.name != "nt", reason="Windows PowerShell 5.1 AST parser check runs on Windows")
def test_all_powershell_scripts_parse_cleanly_and_avoid_registry_or_setx_mutations() -> None:
    # Single fast powershell.exe invocation parsing every scripts/*.ps1 via native AST parser
    ps_code = r"""
$files = Get-ChildItem -Path 'scripts' -Filter '*.ps1' -File | Sort-Object Name
$errors = @()
foreach ($f in $files) {
    $tokens = $null
    $parseErrors = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$tokens, [ref]$parseErrors)
    if ($parseErrors -and $parseErrors.Count -gt 0) {
        foreach ($pe in $parseErrors) {
            $errors += "$($f.Name):$($pe.Extent.StartLineNumber): $($pe.Message)"
        }
    }
}
if ($errors.Count -gt 0) {
    $errors | ForEach-Object { Write-Error $_ }
    exit 1
}
Write-Output ("PARSED_OK:" + $files.Count)
"""
    proc = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps_code],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
        shell=False,
        creationflags=CREATE_NO_WINDOW,
        check=False,
    )
    assert proc.returncode == 0, f"PowerShell syntax errors:\n{proc.stderr}\n{proc.stdout}"
    assert f"PARSED_OK:{len(PS1_SCRIPTS)}" in proc.stdout

    # Static hygiene check: zero `setx` or Registry HKLM/HKCU mutations in scripts/*.ps1
    for ps1 in PS1_SCRIPTS:
        text = ps1.read_text(encoding="utf-8", errors="ignore")
        low = text.lower()
        assert "setx " not in low and "setx.exe" not in low, f"Forbidden setx call in {ps1.name}"
        assert "set-itemproperty" not in low or ("hklm:" not in low and "hkcu:" not in low), (
            f"Forbidden Registry write in {ps1.name}"
        )
