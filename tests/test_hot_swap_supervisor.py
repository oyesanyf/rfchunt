"""Unit tests for Windows-safe, IDE-pipe-safe cycle-boundary hot-swap supervisor."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from scripts import autonomous_hunt


def test_code_fingerprint_and_diff_detect_changes_and_ignore_out(tmp_path: Path) -> None:
    (tmp_path / "hunt.py").write_text("print('v1')\n", encoding="utf-8")
    (tmp_path / "revenue_cli.py").write_text("print('rev')\n", encoding="utf-8")
    (tmp_path / "rfc_hunt_swarm.py").write_text("print('swarm')\n", encoding="utf-8")
    (tmp_path / "scripts").mkdir()
    (tmp_path / "scripts" / "autonomous_hunt.py").write_text("# auto\n", encoding="utf-8")
    (tmp_path / "engine").mkdir()
    (tmp_path / "engine" / "mod_a.py").write_text("A = 1\n", encoding="utf-8")
    (tmp_path / "engine" / "nested").mkdir()
    (tmp_path / "engine" / "nested" / "ignored.py").write_text("X = 1\n", encoding="utf-8")
    (tmp_path / "out").mkdir()
    (tmp_path / "out" / "artifact.py").write_text("OUT = 1\n", encoding="utf-8")

    fp1 = autonomous_hunt.compute_rfchunt_code_fingerprint(tmp_path)
    assert set(fp1.keys()) == {
        "hunt.py",
        "revenue_cli.py",
        "rfc_hunt_swarm.py",
        "scripts/autonomous_hunt.py",
        "engine/mod_a.py",
    }
    assert "out/artifact.py" not in fp1
    assert "engine/nested/ignored.py" not in fp1
    assert autonomous_hunt.diff_code_fingerprints(fp1, fp1) == []

    # Modify one file, add an engine module, remove revenue_cli.py, touch out/ (must stay ignored)
    (tmp_path / "engine" / "mod_a.py").write_text("A = 12345\n", encoding="utf-8")
    (tmp_path / "engine" / "mod_b.py").write_text("B = 2\n", encoding="utf-8")
    (tmp_path / "revenue_cli.py").unlink()
    (tmp_path / "out" / "artifact.py").write_text("OUT = 999\n", encoding="utf-8")

    fp2 = autonomous_hunt.compute_rfchunt_code_fingerprint(tmp_path)
    changed = autonomous_hunt.diff_code_fingerprints(fp1, fp2)
    assert changed == ["engine/mod_a.py", "engine/mod_b.py", "revenue_cli.py"]


def test_should_use_isolated_supervisor_matrix(monkeypatch: pytest.MonkeyPatch) -> None:
    parser = autonomous_hunt.build_parser()

    # Default --watch (non-embedded) enables cycle-isolated hot-swap supervisor
    args_watch = parser.parse_args(["--watch"])
    assert autonomous_hunt.should_use_isolated_supervisor(args_watch, env={}) is True

    # Disabled cases
    assert autonomous_hunt.should_use_isolated_supervisor(parser.parse_args([]), env={}) is False
    assert autonomous_hunt.should_use_isolated_supervisor(parser.parse_args(["--watch", "--dry-run"]), env={}) is False
    assert (
        autonomous_hunt.should_use_isolated_supervisor(
            parser.parse_args(["--watch", "--single-cycle-worker"]), env={}
        )
        is False
    )
    assert (
        autonomous_hunt.should_use_isolated_supervisor(
            parser.parse_args(["--watch", "--no-isolate-cycle-process"]), env={}
        )
        is False
    )
    assert autonomous_hunt.should_use_isolated_supervisor(parser.parse_args(["--watch", "--embedded"]), env={}) is False

    # Explicit --isolate-cycle-process overrides --embedded and RFCHUNT_HOT_SWAP=0
    args_explicit = parser.parse_args(["--watch", "--embedded", "--isolate-cycle-process"])
    assert autonomous_hunt.should_use_isolated_supervisor(args_explicit, env={"RFCHUNT_HOT_SWAP": "0"}) is True

    # RFCHUNT_HOT_SWAP=0 falls back to compute_adaptive_memory_profile().get("isolate_cycle_process", False)
    import ollama_manager

    monkeypatch.setattr(ollama_manager, "compute_adaptive_memory_profile", lambda: {"isolate_cycle_process": False})
    assert (
        autonomous_hunt.should_use_isolated_supervisor(args_watch, env={"RFCHUNT_HOT_SWAP": "0"}) is False
    )
    monkeypatch.setattr(ollama_manager, "compute_adaptive_memory_profile", lambda: {"isolate_cycle_process": True})
    assert (
        autonomous_hunt.should_use_isolated_supervisor(args_watch, env={"RFCHUNT_HOT_SWAP": "false"}) is True
    )


def test_compute_isolated_worker_timeout_sec_scales_and_clamps(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("RFCHUNT_STAGE3_ENSEMBLE_RETRIES", raising=False)

    # Zero-timeout supervisor default when no explicit positive timeout override is given
    ns_unbounded = SimpleNamespace(max_repos=2, ensemble_timeout_sec=None, step_timeout_sec=None)
    assert autonomous_hunt.compute_isolated_worker_timeout_sec(ns_unbounded) is None

    # Explicit positive step_timeout_sec (1 retry): (1800 + min(3600, 1800 * 1.5) + 1200) * 2 + 900 = 12300.0
    ns_default = SimpleNamespace(max_repos=2, ensemble_timeout_sec=None, step_timeout_sec=600.0)
    assert autonomous_hunt.compute_isolated_worker_timeout_sec(ns_default) == 12300.0

    # Explicit 0 retries: (1800 + 1200) * 2 + 900 = 6900.0
    ns_no_retry = SimpleNamespace(
        max_repos=2, ensemble_timeout_sec=None, step_timeout_sec=600.0, ensemble_retries=0
    )
    assert autonomous_hunt.compute_isolated_worker_timeout_sec(ns_no_retry) == 6900.0

    # Lower clamp (3600.0)
    ns_small = SimpleNamespace(max_repos=1, ensemble_timeout_sec=100.0, step_timeout_sec=100.0)
    assert autonomous_hunt.compute_isolated_worker_timeout_sec(ns_small) == 3600.0

    # Upper clamp (21600.0)
    ns_huge = SimpleNamespace(max_repos=20, ensemble_timeout_sec=3600.0, step_timeout_sec=1800.0)
    assert autonomous_hunt.compute_isolated_worker_timeout_sec(ns_huge) == 21600.0


def test_supervisor_watch_hot_swap_and_reload_sentinel_smoke(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    fake_root = tmp_path / "rfchunt_root"
    (fake_root / "scripts").mkdir(parents=True)
    (fake_root / "engine").mkdir(parents=True)
    (fake_root / "hunt.py").write_text("# v1\n", encoding="utf-8")
    (fake_root / "scripts" / "autonomous_hunt.py").write_text("# v1\n", encoding="utf-8")
    (fake_root / "engine" / "ranker.py").write_text("SCORE = 1\n", encoding="utf-8")

    out_dir = tmp_path / "out_hunt"
    out_dir.mkdir(parents=True)
    reload_sentinel = out_dir / ".reload_now"

    monkeypatch.setattr(autonomous_hunt, "RFCHUNT_ROOT", fake_root)
    monkeypatch.delenv("RFCHUNT_HOT_SWAP", raising=False)

    def _forbid_execv(*_a: Any, **_kw: Any) -> None:
        raise AssertionError("os.execv must never be called by the Windows-safe supervisor")

    monkeypatch.setattr(os, "execv", _forbid_execv)

    spawned: list[dict[str, Any]] = []

    class _FakeProc:
        def __init__(self, cmd: list[str], kwargs: dict[str, Any], cycle_idx: int) -> None:
            self.pid = 90000 + cycle_idx
            self.returncode = 0
            self._cmd = cmd
            self._kwargs = kwargs

        def poll(self) -> int:
            return 0

    def _fake_popen(cmd: list[str], **kwargs: Any) -> _FakeProc:
        idx = len(spawned) + 1
        spawned.append({"cmd": list(cmd), "kwargs": dict(kwargs)})
        if idx == 1:
            # Simulate code edit + .reload_now touched during Cycle 1
            (fake_root / "engine" / "ranker.py").write_text("SCORE = 999\n", encoding="utf-8")
            reload_sentinel.write_text("reload\n", encoding="utf-8")
        return _FakeProc(list(cmd), dict(kwargs), idx)

    monkeypatch.setattr(subprocess, "Popen", _fake_popen)

    rc = autonomous_hunt.main(
        [
            "--out",
            str(out_dir),
            "--watch",
            "--interval-minutes",
            "0.05",
            "--max-cycles",
            "2",
        ]
    )
    assert rc == 0
    assert len(spawned) == 2

    # Verify worker argv pins --single-cycle-worker and incrementing --worker-cycle-num
    for idx, call in enumerate(spawned, start=1):
        cmd = call["cmd"]
        kw = call["kwargs"]
        assert "--single-cycle-worker" in cmd
        assert "--watch" not in cmd
        num_pos = cmd.index("--worker-cycle-num")
        assert cmd[num_pos + 1] == str(idx)
        assert kw["stdin"] == subprocess.DEVNULL
        # stdout/stderr must remain unset so child inherits parent IDE pipe cleanly
        assert "stdout" not in kw
        assert "stderr" not in kw
        if os.name == "nt":
            assert (kw["creationflags"] & subprocess.CREATE_NO_WINDOW) == subprocess.CREATE_NO_WINDOW
            si = kw["startupinfo"]
            assert si is not None
            assert (si.dwFlags & subprocess.STARTF_USESHOWWINDOW) == subprocess.STARTF_USESHOWWINDOW
            assert si.wShowWindow == subprocess.SW_HIDE

    # .reload_now sentinel was consumed when waking from Cycle 1 cooldown
    assert not reload_sentinel.exists()

    stdout = capsys.readouterr().out
    assert f"supervisor PID={os.getpid()}" in stdout
    assert "Cycle-isolated hot-swap mode active" in stdout
    assert "Reload sentinel detected during cooldown" in stdout
    assert "Hot-swap detected (1 file(s) updated: engine/ranker.py)" in stdout
    assert "launching Cycle #2 worker with updated code" in stdout
