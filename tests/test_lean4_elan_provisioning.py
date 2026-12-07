"""
Unit tests for Milestone 1 (R1): Official `elan` & Lean 4 (`v4.36.0`) discovery,
non-interactive auto-provisioning (`-y --no-modify-path`), temp-script cleanup,
`shell=False` + `CREATE_NO_WINDOW`, zero Registry/`PATH`/`setx` mutations,
and `RFCHUNT_OFFLINE=1` gating.
"""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
from types import SimpleNamespace
from typing import Any, Dict, List
from unittest.mock import MagicMock, patch

import pytest

from engine.ensemble_orchestrator import RuntimeCapabilityProbe
from engine.formal_verifier import (
    discover_lean4_toolchain,
    find_elan_binary,
    find_lake_binary,
    find_lean4_binary,
)
from engine.standalone_runtime import StandaloneCliDoctor
from engine.tool_provisioner import (
    CREATE_NO_WINDOW,
    ELAN_INIT_PS1_URLS,
    ELAN_INIT_SH_URLS,
    LEAN4_PINNED_TOOLCHAIN,
    ToolProvisioner,
)


def _os_proxy_with_name(name: str) -> Any:
    """Module-scoped `os` proxy overriding only `os.name` without breaking `pathlib.Path`."""
    class _OsProxy:
        def __getattr__(self, attr: str) -> Any:
            if attr == "name":
                return name
            return getattr(os, attr)

    return _OsProxy()


def _touch_exe(path: Path, content: bytes = b"MZstub") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
    if os.name != "nt":
        path.chmod(0o755)
    return path


def test_discover_lean4_toolchain_from_elan_and_portable_tools(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_home = tmp_path / "home"
    elan_bin_dir = fake_home / ".elan" / "bin"
    repo_root = tmp_path / "repo"
    (repo_root / "formal" / "lean4").mkdir(parents=True)

    ext = ".exe" if os.name == "nt" else ""
    elan_exe = _touch_exe(elan_bin_dir / f"elan{ext}")
    lake_exe = _touch_exe(elan_bin_dir / f"lake{ext}")
    elan_lean_exe = _touch_exe(elan_bin_dir / f"lean{ext}")
    portable_lean_exe = _touch_exe(repo_root / "tools" / "lean4" / "lean-4.36.0-windows" / "bin" / f"lean{ext}")

    monkeypatch.setattr(Path, "home", staticmethod(lambda: fake_home))
    monkeypatch.delenv("ELAN_HOME", raising=False)
    monkeypatch.setenv("PATH", "")

    assert find_elan_binary(repo_root) == elan_exe.resolve()
    assert find_lake_binary(repo_root) == lake_exe.resolve()
    # Portable tools/lean4/*/bin takes precedence for `lean` while ~/.elan/bin is still discovered
    assert find_lean4_binary(repo_root) == portable_lean_exe.resolve()

    tc = discover_lean4_toolchain(repo_root)
    assert tc["elan"] == str(elan_exe.resolve())
    assert tc["lake"] == str(lake_exe.resolve())
    assert tc["lean"] == str(portable_lean_exe.resolve())
    assert tc["elan_home"] == str((fake_home / ".elan").resolve())

    # Without portable tools/lean4, `find_lean4_binary` resolves ~/.elan/bin/lean(.exe)
    portable_lean_exe.unlink()
    assert find_lean4_binary(repo_root) == elan_lean_exe.resolve()


def test_standalone_doctor_and_capability_probe_report_elan_lake_lean4(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_home = tmp_path / "home"
    elan_bin_dir = fake_home / ".elan" / "bin"
    ext = ".exe" if os.name == "nt" else ""
    elan_exe = _touch_exe(elan_bin_dir / f"elan{ext}")
    lake_exe = _touch_exe(elan_bin_dir / f"lake{ext}")
    lean_exe = _touch_exe(elan_bin_dir / f"lean{ext}")

    monkeypatch.setattr(Path, "home", staticmethod(lambda: fake_home))
    monkeypatch.delenv("ELAN_HOME", raising=False)
    monkeypatch.setenv("RFCHUNT_OFFLINE", "1")

    diag = StandaloneCliDoctor.run_diagnostics(probe_endpoints=False)
    tc = diag["toolchains"]
    assert tc["lean4"]
    assert tc["elan"] == str(elan_exe.resolve())
    assert tc["lake"] == str(lake_exe.resolve())

    caps = RuntimeCapabilityProbe.probe(allow_daemon_probes=False)
    assert caps.binaries["elan"] == str(elan_exe.resolve())
    assert caps.binaries["lake"] == str(lake_exe.resolve())
    assert caps.binaries["lean4"] is not None
    assert Path(caps.binaries["lean4"]).name.lower().startswith("lean")
    assert lean_exe.exists()


def test_lean4_offline_guard_blocks_downloads_and_subprocesses(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_home = tmp_path / "empty_home"
    fake_home.mkdir()
    monkeypatch.setattr(Path, "home", staticmethod(lambda: fake_home))
    monkeypatch.delenv("ELAN_HOME", raising=False)
    monkeypatch.setenv("PATH", "")
    monkeypatch.setenv("RFCHUNT_OFFLINE", "1")

    repo_root = tmp_path / "repo"
    (repo_root / "formal" / "lean4").mkdir(parents=True)
    prov = ToolProvisioner(repo_root=repo_root, raptor_root=tmp_path / "raptor")

    dl_calls: List[str] = []
    sub_calls: List[Any] = []
    with patch.object(ToolProvisioner, "_http_download_bytes", side_effect=lambda u, **kw: dl_calls.append(u)), patch(
        "subprocess.run", side_effect=lambda *a, **kw: sub_calls.append((a, kw))
    ):
        st_status = prov.check_tool_status("lean4")
        st_install = prov.ensure_tool("lean4", force=True)

    assert st_status.installed is False
    assert st_install.installed is False
    assert dl_calls == []
    assert sub_calls == []


def test_lean4_elan_init_windows_param_and_cli_modes_cleanup_and_safety(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_home = tmp_path / "win_home"
    fake_home.mkdir()
    repo_root = tmp_path / "repo"
    (repo_root / "formal" / "lean4").mkdir(parents=True)

    monkeypatch.setattr(Path, "home", staticmethod(lambda: fake_home))
    monkeypatch.delenv("ELAN_HOME", raising=False)
    monkeypatch.setenv("PATH", "")
    monkeypatch.setenv("RFCHUNT_OFFLINE", "0")
    monkeypatch.delenv("RFCHUNT_AUTO_INSTALL_TOOLS", raising=False)
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)

    prov = ToolProvisioner(repo_root=repo_root, raptor_root=tmp_path / "raptor", allow_in_tests=True)

    # 1. Official elan-init.ps1 param signature (`$NoPrompt`, `$NoModifyPath`, `$DefaultToolchain`)
    ps1_official = (
        "param([bool] $Verbose = 0, [bool] $NoPrompt = 0, [bool] $NoModifyPath = 0, "
        "[string] $DefaultToolchain = '')\n"
    ).encode("utf-8")

    observed_calls: List[Dict[str, Any]] = []
    created_scripts: List[Path] = []
    ext = ".exe" if os.name == "nt" else ""

    def _fake_subproc_run(argv: List[str], **kwargs: Any) -> MagicMock:
        observed_calls.append({"argv": list(argv), "kwargs": dict(kwargs)})
        if any("powershell" in str(a).lower() or "pwsh" in str(a).lower() for a in argv[:1]):
            # Record temp script path & verify it exists during execution
            cmd_str = " ".join(str(a) for a in argv)
            for token in cmd_str.split("'"):
                if token.endswith(".ps1"):
                    created_scripts.append(Path(token))
                    assert Path(token).is_file()
            # Simulate elan-init installing elan(.exe) only first (without lean yet -> triggers fallback install/default)
            _touch_exe(fake_home / ".elan" / "bin" / f"elan{ext}")
            _touch_exe(fake_home / ".elan" / "bin" / f"lake{ext}")
            return MagicMock(returncode=0, stdout="", stderr="")
        exe_name = Path(argv[0]).name.lower()
        if exe_name.startswith("elan") and len(argv) >= 2 and argv[1] == "show":
            return MagicMock(returncode=0, stdout="no active toolchain", stderr="")
        if exe_name.startswith("elan") and len(argv) >= 3 and argv[1] == "toolchain" and argv[2] == "install":
            _touch_exe(fake_home / ".elan" / "bin" / f"lean{ext}")
            return MagicMock(returncode=0, stdout="installed", stderr="")
        if exe_name.startswith("elan") and len(argv) >= 2 and argv[1] == "default":
            return MagicMock(returncode=0, stdout="default set", stderr="")
        return MagicMock(returncode=0, stdout="", stderr="")

    with patch("engine.tool_provisioner.os", _os_proxy_with_name("nt")), patch("engine.tool_provisioner.shutil.which", return_value=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"), patch.object(
        ToolProvisioner, "_http_download_bytes", return_value=ps1_official
    ) as mock_dl, patch("engine.tool_provisioner.subprocess.run", side_effect=_fake_subproc_run):
        res = prov._install_lean4()

    mock_dl.assert_called_once()
    assert mock_dl.call_args[0][0] == ELAN_INIT_PS1_URLS[0]
    assert res.installed is True
    assert res.installed_now is True
    assert res.version == LEAN4_PINNED_TOOLCHAIN
    assert len(created_scripts) == 1
    assert not created_scripts[0].exists(), "Temp elan-init.ps1 script must be removed in finally:"

    ps_call = observed_calls[0]
    assert ps_call["kwargs"]["shell"] is False
    assert ps_call["kwargs"]["stdin"] is subprocess.DEVNULL
    if os.name == "nt":
        assert ps_call["kwargs"]["creationflags"] == CREATE_NO_WINDOW
    ps_cmd_joined = " ".join(ps_call["argv"])
    assert "-NoPrompt $true" in ps_cmd_joined
    assert "-NoModifyPath $true" in ps_cmd_joined
    assert LEAN4_PINNED_TOOLCHAIN in ps_cmd_joined
    assert not any("setx" in " ".join(c["argv"]).lower() or "reg" == Path(c["argv"][0]).name.lower() for c in observed_calls)
    assert any(c["argv"][1:4] == ["toolchain", "install", LEAN4_PINNED_TOOLCHAIN] for c in observed_calls)
    assert any(c["argv"][1:3] == ["default", LEAN4_PINNED_TOOLCHAIN] for c in observed_calls)
    assert str((fake_home / ".elan" / "bin").resolve()) in os.environ["PATH"]

    # 2. CLI-flag forwarding PS1 (`-y --no-modify-path --default-toolchain ...`) when `$NoPrompt` absent
    #    + verify temp script cleanup even when subprocess.run raises an exception!
    fake_home_cli = tmp_path / "win_home_cli"
    fake_home_cli.mkdir()
    monkeypatch.setattr(Path, "home", staticmethod(lambda: fake_home_cli))
    cli_calls: List[List[str]] = []
    cli_scripts: List[Path] = []

    def _fake_cli_ps1_fail(argv: List[str], **kwargs: Any) -> MagicMock:
        cli_calls.append(list(argv))
        assert kwargs["shell"] is False
        assert kwargs["stdin"] is subprocess.DEVNULL
        for a in argv:
            if str(a).endswith(".ps1"):
                cli_scripts.append(Path(a))
                assert Path(a).is_file()
        raise RuntimeError("simulated installer error")

    with patch("engine.tool_provisioner.os", _os_proxy_with_name("nt")), patch("engine.tool_provisioner.shutil.which", return_value="powershell.exe"), patch.object(
        ToolProvisioner, "_http_download_bytes", return_value=b"# @args forwarding ps1\n"
    ), patch("engine.tool_provisioner.subprocess.run", side_effect=_fake_cli_ps1_fail):
        res_err = prov._install_lean4()

    assert res_err.installed is False
    assert "simulated installer error" in (res_err.error or "")
    assert len(cli_calls) == 1
    assert "-File" in cli_calls[0]
    assert "-y" in cli_calls[0]
    assert "--no-modify-path" in cli_calls[0]
    assert "--default-toolchain" in cli_calls[0]
    assert LEAN4_PINNED_TOOLCHAIN in cli_calls[0]
    assert len(cli_scripts) == 1 and not cli_scripts[0].exists()


def test_lean4_elan_init_posix_sh_invocation_and_cleanup(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_home = tmp_path / "posix_home"
    fake_home.mkdir()
    repo_root = tmp_path / "repo"
    (repo_root / "formal" / "lean4").mkdir(parents=True)

    monkeypatch.setattr(Path, "home", staticmethod(lambda: fake_home))
    monkeypatch.delenv("ELAN_HOME", raising=False)
    monkeypatch.setenv("PATH", "")
    monkeypatch.setenv("RFCHUNT_OFFLINE", "0")
    monkeypatch.delenv("RFCHUNT_AUTO_INSTALL_TOOLS", raising=False)
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)

    prov = ToolProvisioner(repo_root=repo_root, raptor_root=tmp_path / "raptor", allow_in_tests=True)
    calls: List[Dict[str, Any]] = []
    scripts_seen: List[Path] = []

    def _fake_posix_run(argv: List[str], **kwargs: Any) -> MagicMock:
        calls.append({"argv": list(argv), "kwargs": dict(kwargs)})
        if Path(argv[0]).name == "sh":
            sp = Path(argv[1])
            scripts_seen.append(sp)
            assert sp.is_file()
            _touch_exe(fake_home / ".elan" / "bin" / "elan")
            _touch_exe(fake_home / ".elan" / "bin" / "lake")
            _touch_exe(fake_home / ".elan" / "bin" / "lean")
            return MagicMock(returncode=0, stdout="", stderr="")
        if Path(argv[0]).name.lower().startswith("elan") and len(argv) >= 2 and argv[1] == "show":
            return MagicMock(returncode=0, stdout=f"{LEAN4_PINNED_TOOLCHAIN} (default)\n", stderr="")
        return MagicMock(returncode=0, stdout="", stderr="")

    with patch("engine.tool_provisioner.os", _os_proxy_with_name("posix")), patch("engine.tool_provisioner.shutil.which", return_value="/bin/sh"), patch.object(
        ToolProvisioner, "_http_download_bytes", return_value=b"#!/bin/sh\necho ok\n"
    ) as mock_dl, patch("engine.tool_provisioner.subprocess.run", side_effect=_fake_posix_run):
        res = prov._install_lean4()

    mock_dl.assert_called_once()
    assert mock_dl.call_args[0][0] == ELAN_INIT_SH_URLS[0]
    assert res.installed is True
    assert res.installed_now is True
    assert len(scripts_seen) == 1
    assert not scripts_seen[0].exists()
    sh_argv = calls[0]["argv"]
    assert sh_argv[0] == "/bin/sh"
    assert "-y" in sh_argv
    assert "--no-modify-path" in sh_argv
    assert "--default-toolchain" in sh_argv
    assert LEAN4_PINNED_TOOLCHAIN in sh_argv
    assert calls[0]["kwargs"]["shell"] is False
    assert calls[0]["kwargs"]["stdin"] is subprocess.DEVNULL
