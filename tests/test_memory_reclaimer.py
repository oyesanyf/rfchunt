"""
Tests for Adaptive Auto-Free-Memory & Ollama Reclamation Engine
(`engine/memory_reclaimer.py` and `ollama_manager.py`).
"""

from __future__ import annotations

import gc
import json
import os
from pathlib import Path
import sqlite3
import time
from typing import Any, Dict, List

import pytest

from engine.memory_reclaimer import (
    MemoryReclaimer,
    ReclaimPolicy,
    get_process_rss_mb,
    prune_cycle_directories,
    prune_ephemeral_artifacts,
    prune_repos_cache,
    shrink_sqlite_db,
    terminate_process_tree,
)
from ollama_manager import (
    OllamaLifecycleManager,
    compute_adaptive_memory_profile,
)


def test_adaptive_memory_profile_scales_from_8gb_laptop_to_128gb_workstation() -> None:
    prof_8 = compute_adaptive_memory_profile(total_ram_gb=8.0, free_ram_gb=3.0, free_vram_mb=0.0)
    assert prof_8["tier"] == "constrained"
    assert prof_8["unload_ollama_after_cycle"] is True
    assert prof_8["max_loaded_models"] == 1
    assert prof_8["ollama_keep_alive"] == "0"

    prof_16 = compute_adaptive_memory_profile(total_ram_gb=16.0, free_ram_gb=10.0, free_vram_mb=0.0)
    assert prof_16["tier"] == "standard"
    assert prof_16["unload_ollama_after_cycle"] is False
    assert prof_16["unload_ollama_on_cooldown"] is True
    assert prof_16["max_loaded_models"] == 2

    prof_32 = compute_adaptive_memory_profile(total_ram_gb=32.0, free_ram_gb=24.0, free_vram_mb=0.0)
    assert prof_32["tier"] == "high_memory"
    assert prof_32["max_loaded_models"] == 3
    assert prof_32["num_parallel"] == 3
    assert prof_32["recommended_qwen_model"] == "qwen2.5:14b"

    prof_128 = compute_adaptive_memory_profile(total_ram_gb=128.0, free_ram_gb=96.0, free_vram_mb=24576.0)
    assert prof_128["tier"] == "workstation"
    assert prof_128["max_loaded_models"] == 3
    assert prof_128["num_parallel"] == 4
    assert prof_128["recommended_qwen_model"] == "qwen2.5:32b"
    assert prof_128["unload_ollama_after_cycle"] is False
    assert prof_128["unload_ollama_on_cooldown"] is True
    assert prof_128["max_retained_har_files"] == 50
    assert prof_128["max_process_rss_mb"] >= 4096.0


def test_smart_ollama_unload_policy_for_high_memory_vs_constrained() -> None:
    # 64 GB workstation with abundant free RAM
    ws_unloads: List[str] = []
    ws_reclaimer = MemoryReclaimer(
        memory_probe_fn=lambda: (64.0, 48.0, 24576.0),
        rss_probe_fn=lambda: 512.0,
        os_trim_fn=lambda: (True, "mock_trim"),
        ollama_unload_fn=lambda ep: (ws_unloads.append(ep) or {"status": "unloaded", "unloaded_models": ["qwen2.5:32b"]}),
    )
    assert ws_reclaimer.policy.tier == "workstation"
    snap_normal = ws_reclaimer.inspect_memory()
    assert snap_normal.pressure_level == "normal"
    # Rapid back-to-back cycle on workstation keeps models warm
    assert ws_reclaimer.should_unload_ollama(snap_normal, entering_cooldown=False) is False
    # Entering cooldown sleep unloads models to keep 24/7 workstation clean
    assert ws_reclaimer.should_unload_ollama(snap_normal, entering_cooldown=True) is True

    # Under elevated RSS pressure on workstation -> auto-unloads!
    ws_pressure = MemoryReclaimer(
        memory_probe_fn=lambda: (64.0, 5.0, 0.0),
        rss_probe_fn=lambda: 2048.0,
        os_trim_fn=lambda: (True, "mock_trim"),
        ollama_unload_fn=lambda ep: {"status": "unloaded", "unloaded_models": ["gemma"]},
    )
    snap_elev = ws_pressure.inspect_memory()
    assert snap_elev.pressure_level == "elevated"
    assert ws_pressure.should_unload_ollama(snap_elev, entering_cooldown=False) is True

    # 8 GB constrained laptop -> unloads after every single cycle
    low_reclaimer = MemoryReclaimer(
        memory_probe_fn=lambda: (8.0, 3.2, 0.0),
        rss_probe_fn=lambda: 220.0,
        os_trim_fn=lambda: (True, "mock_trim"),
    )
    assert low_reclaimer.policy.tier == "constrained"
    snap_low = low_reclaimer.inspect_memory()
    assert low_reclaimer.should_unload_ollama(snap_low, entering_cooldown=False) is True

    # Explicit "never" policy suppresses non-forced unload
    never_rec = MemoryReclaimer(
        memory_probe_fn=lambda: (8.0, 3.0, 0.0),
        rss_probe_fn=lambda: 200.0,
        ollama_unload_policy="never",
    )
    assert never_rec.should_unload_ollama(never_rec.inspect_memory(), entering_cooldown=True) is False
    assert never_rec.should_unload_ollama(never_rec.inspect_memory(), force=True) is True


def test_reclaim_full_pipeline_gc_caches_sqlite_pruning_and_os_trim(tmp_path: Path) -> None:
    # Create a real WAL SQLite DB
    db_file = tmp_path / "state.db"
    conn = sqlite3.connect(str(db_file))
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, val TEXT)")
    conn.executemany("INSERT INTO items (val) VALUES (?)", [("x" * 512,) for _ in range(50)])
    conn.commit()
    conn.close()

    # Create stale & fresh temp dirs + unrelated dir
    t_root = tmp_path / "tmp_root"
    t_root.mkdir()
    stale_dir = t_root / "rfchunt_h1_old_clone"
    stale_dir.mkdir()
    (stale_dir / "a.txt").write_text("old", encoding="utf-8")
    old_ts = time.time() - 7200.0
    os.utime(stale_dir, (old_ts, old_ts))

    fresh_dir = t_root / "rfchunt_h1_fresh"
    fresh_dir.mkdir()
    unrelated_dir = t_root / "user_important_folder"
    unrelated_dir.mkdir()
    os.utime(unrelated_dir, (old_ts, old_ts))

    # Create 5 HAR files, retain only 2
    har_dir = tmp_path / "hars"
    har_dir.mkdir()
    base_t = time.time() - 1000.0
    for idx in range(5):
        hp = har_dir / f"cap_{idx}.har"
        hp.write_text(json.dumps({"log": {"version": "1.2", "entries": []}}), encoding="utf-8")
        os.utime(hp, (base_t + idx * 10, base_t + idx * 10))

    rss_readings = iter([920.0, 610.0])
    cleared_flag = {"hit": False}
    ollama_calls: List[str] = []

    def _clear_ok() -> None:
        cleared_flag["hit"] = True

    def _clear_broken() -> None:
        raise RuntimeError("boom cache")

    # Create cyclic garbage to verify GC runs
    a: List[Any] = []
    b: List[Any] = [a]
    a.append(b)
    del a, b

    pol = ReclaimPolicy.for_hardware(
        total_ram_gb=32.0,
        free_ram_gb=20.0,
        max_retained_har_files=2,
    )
    reclaimer = MemoryReclaimer(
        policy=pol,
        temp_root=t_root,
        sqlite_paths=(db_file,),
        har_dir=har_dir,
        memory_probe_fn=lambda: (32.0, 20.0, 8192.0),
        rss_probe_fn=lambda: next(rss_readings, 610.0),
        os_trim_fn=lambda: (True, "mock_win32_trim"),
        ollama_unload_fn=lambda ep: (ollama_calls.append(ep) or {"status": "unloaded", "unloaded_models": ["gemma4:12b"]}),
    )
    reclaimer.register_cache_clearer("ok_cache", _clear_ok)
    reclaimer.register_cache_clearer("broken_cache", _clear_broken)

    # Dry run first -> zero mutations!
    dry_rep = reclaimer.reclaim(reason="test_dry", entering_cooldown=True, dry_run=True)
    assert dry_rep.status == "dry_run"
    assert stale_dir.exists()
    assert len(list(har_dir.glob("*.har"))) == 5
    assert cleared_flag["hit"] is False
    assert ollama_calls == []

    # Real reclaim -> frees everything cleanly!
    rss_readings = iter([920.0, 610.0])
    rep = reclaimer.reclaim(reason="test_real", entering_cooldown=True, dry_run=False)
    assert rep.status == "reclaimed"
    assert rep.reclaimed_rss_mb == pytest.approx(310.0, abs=0.1)
    assert rep.os_trim_applied is True
    assert rep.os_trim_method == "mock_win32_trim"
    assert cleared_flag["hit"] is True
    assert "ok_cache" in rep.caches_cleared
    assert str(db_file) in rep.sqlite_dbs_trimmed
    assert rep.ollama_unload_triggered is True
    assert len(ollama_calls) == 1
    assert rep.temp_items_pruned == 1
    assert not stale_dir.exists()
    assert fresh_dir.exists()
    assert unrelated_dir.exists()
    assert rep.har_files_pruned == 3
    remaining_hars = sorted(p.name for p in har_dir.glob("*.har"))
    assert remaining_hars == ["cap_3.har", "cap_4.har"]
    assert shrink_sqlite_db(tmp_path / "does_not_exist.db") is False
    assert get_process_rss_mb() >= 0.0


def test_prune_ephemeral_artifacts_refuses_system_dirs() -> None:
    sys_path = Path("C:/Windows") if os.name == "nt" else Path("/etc")
    t_cnt, h_cnt = prune_ephemeral_artifacts(temp_root=sys_path, har_dir=sys_path, max_retained_har=0, dry_run=False)
    assert t_cnt == 0
    assert h_cnt == 0


def test_preflight_self_heals_and_detects_persistent_critical_pressure() -> None:
    # Case A: starts elevated, recovers to normal after reclaim
    ram_seq = iter([(16.0, 2.8, 0.0), (16.0, 2.8, 0.0), (16.0, 9.5, 0.0)])
    rec_heal = MemoryReclaimer(
        tier_override="standard",
        memory_probe_fn=lambda: next(ram_seq, (16.0, 9.5, 0.0)),
        rss_probe_fn=lambda: 300.0,
        os_trim_fn=lambda: (True, "mock_trim"),
        ollama_unload_fn=lambda ep: {"status": "unloaded", "unloaded_models": ["qwen2.5:7b"]},
    )
    pf_ok = rec_heal.preflight_check()
    assert pf_ok["status"] == "reclaimed_ok"
    assert pf_ok["can_proceed"] is True
    assert pf_ok["reclaim_report"] is not None

    # Case B: remains critically low even after forced Ollama unload -> pause cleanly!
    forced_calls: List[str] = []
    rec_crit = MemoryReclaimer(
        tier_override="workstation",
        memory_probe_fn=lambda: (64.0, 1.2, 0.0),
        rss_probe_fn=lambda: 6000.0,
        os_trim_fn=lambda: (True, "mock_trim"),
        ollama_unload_fn=lambda ep: (forced_calls.append(ep) or {"status": "unloaded", "unloaded_models": ["m1"]}),
    )
    pf_crit = rec_crit.preflight_check()
    assert pf_crit["status"] == "pressure_critical"
    assert pf_crit["can_proceed"] is False
    assert len(forced_calls) == 1


def test_cycle_guard_reclaims_even_on_exception() -> None:
    trimmed = {"count": 0}
    rec = MemoryReclaimer(
        memory_probe_fn=lambda: (32.0, 24.0, 0.0),
        rss_probe_fn=lambda: 200.0,
        os_trim_fn=lambda: (trimmed.__setitem__("count", trimmed["count"] + 1) or True, "mock_trim"),
    )
    with pytest.raises(ValueError, match="cycle exploded"):
        with rec.cycle_guard(reason="test_boom"):
            raise ValueError("cycle exploded")
    assert trimmed["count"] == 1
    assert rec.get_status()["reclaim_count"] == 1


def test_ollama_unload_models_respects_offline_and_sends_keep_alive_zero(monkeypatch: pytest.MonkeyPatch) -> None:
    # Offline -> zero network calls
    monkeypatch.setenv("RFCHUNT_OFFLINE", "1")
    assert OllamaLifecycleManager.list_running_models(allow_in_tests=True) == []
    res_off = OllamaLifecycleManager.unload_all_models(allow_in_tests=True)
    assert res_off["status"] == "skipped_offline_or_test"

    # Online mocked HTTP -> verifies GET /api/ps + POST /api/generate keep_alive=0
    monkeypatch.delenv("RFCHUNT_OFFLINE", raising=False)
    monkeypatch.delenv("RFCHUNT_AUTO_PULL_MODELS", raising=False)
    posted_payloads: List[Dict[str, Any]] = []

    class _FakeResp:
        def __init__(self, status_code: int, data: Dict[str, Any]) -> None:
            self.status_code = status_code
            self._data = data

        def json(self) -> Dict[str, Any]:
            return self._data

    def _fake_get(url: str, timeout: float = 0.4) -> _FakeResp:
        assert url.endswith("/api/ps")
        return _FakeResp(
            200,
            {
                "models": [
                    {"name": "qwen2.5:32b", "size": 20 * 1024 ** 3, "size_vram": 18 * 1024 ** 3},
                    {"name": "huihui_ai/foundation-sec-abliterated:8b", "size": 5 * 1024 ** 3, "size_vram": 5 * 1024 ** 3},
                ]
            },
        )

    def _fake_post(url: str, json: Dict[str, Any], timeout: float = 5.0) -> _FakeResp:  # noqa: A002
        assert url.endswith("/api/generate")
        posted_payloads.append(dict(json))
        return _FakeResp(200, {"done": True})

    import httpx

    monkeypatch.setattr(httpx, "get", _fake_get)
    monkeypatch.setattr(httpx, "post", _fake_post)

    res = OllamaLifecycleManager.unload_all_models(endpoint="http://127.0.0.1:11434", allow_in_tests=True)
    assert res["status"] == "unloaded"
    assert len(res["unloaded_models"]) == 2
    assert all(p.get("keep_alive") == 0 for p in posted_payloads)
    assert res["reclaimed_vram_estimate_mb"] > 20000.0
    gc.collect()


def test_real_os_rss_and_trim_do_not_crash() -> None:
    """Executes real OS RSS probe and process working-set/heap trim without mocks."""
    reclaimer = MemoryReclaimer()
    snap = reclaimer.inspect_memory()
    assert snap.total_ram_gb > 0.0
    assert snap.free_ram_gb >= 0.0
    assert snap.process_rss_mb > 0.0
    rep = reclaimer.reclaim(reason="real_os_smoke", entering_cooldown=False, dry_run=False)
    assert rep.status == "reclaimed"
    assert rep.after.process_rss_mb >= 0.0
    assert rep.duration_ms >= 0.0


def test_prune_cycle_directories_bounded_tier_retention_symlinks_and_dry_run(tmp_path: Path) -> None:
    # 1. Verify tier-adaptive cycle dir retention scales up on high-memory workstations
    assert compute_adaptive_memory_profile(total_ram_gb=8.0, free_ram_gb=3.0)["max_retained_cycle_dirs"] == 5
    assert compute_adaptive_memory_profile(total_ram_gb=16.0, free_ram_gb=10.0)["max_retained_cycle_dirs"] == 12
    assert compute_adaptive_memory_profile(total_ram_gb=32.0, free_ram_gb=24.0)["max_retained_cycle_dirs"] == 25
    assert compute_adaptive_memory_profile(total_ram_gb=128.0, free_ram_gb=96.0)["max_retained_cycle_dirs"] == 40

    out_dir = tmp_path / "auto24"
    out_dir.mkdir()
    same_ts = time.time() - 100.0
    # Create cycle_1..cycle_12 with identical mtime to test numeric cycle index tie-breaking (cycle_12 > cycle_2)
    for idx in range(1, 13):
        cdir = out_dir / f"cycle_{idx}_acme"
        cdir.mkdir()
        (cdir / "report.json").write_text("{}", encoding="utf-8")
        os.utime(cdir, (same_ts, same_ts))

    # Non-cycle directories and matching-prefix regular files must never be touched
    for keep_sub in ("captured_hars", "queued_drafts", "har_reports"):
        d = out_dir / keep_sub
        d.mkdir()
        (d / "keep.txt").write_text("ok", encoding="utf-8")
    cycle_file = out_dir / "cycle_99_not_a_dir.txt"
    cycle_file.write_text("keep", encoding="utf-8")

    # Symlink refusal test (best-effort on Windows without SeCreateSymbolicLinkPrivilege)
    external_target = tmp_path / "external_secret_dir"
    external_target.mkdir()
    (external_target / "important.txt").write_text("do-not-delete", encoding="utf-8")
    symlink_created = False
    symlink_path = out_dir / "cycle_0_symlink"
    try:
        os.symlink(external_target, symlink_path, target_is_directory=True)
        symlink_created = True
    except (OSError, NotImplementedError):
        symlink_created = False

    # Protected OS dirs & traversal prefixes always refused
    sys_path = Path("C:/Windows") if os.name == "nt" else Path("/etc")
    assert prune_cycle_directories(sys_path, max_retained_dirs=0, dry_run=False) == 0
    assert prune_cycle_directories(out_dir, max_retained_dirs=0, prefix="../", dry_run=False) == 0

    # Dry-run counts 9 excess dirs without deleting anything
    pol = ReclaimPolicy.for_hardware(total_ram_gb=32.0, free_ram_gb=24.0, max_retained_cycle_dirs=3)
    rec = MemoryReclaimer(
        policy=pol,
        cycle_output_dir=out_dir,
        memory_probe_fn=lambda: (32.0, 24.0, 0.0),
        rss_probe_fn=lambda: 200.0,
        os_trim_fn=lambda: (True, "mock"),
    )
    dry_rep = rec.reclaim(reason="test_cycle_dry", dry_run=True)
    assert dry_rep.cycle_dirs_pruned == 9
    assert len([p for p in out_dir.iterdir() if p.is_dir() and p.name.startswith("cycle_") and not p.is_symlink()]) == 12

    # Real reclaim prunes oldest 9 and retains cycle_10, cycle_11, cycle_12
    real_rep = rec.reclaim(reason="test_cycle_real", dry_run=False)
    assert real_rep.cycle_dirs_pruned == 9
    remaining = sorted(p.name for p in out_dir.iterdir() if p.is_dir() and p.name.startswith("cycle_") and not p.is_symlink())
    assert remaining == ["cycle_10_acme", "cycle_11_acme", "cycle_12_acme"]
    for keep_sub in ("captured_hars", "queued_drafts", "har_reports"):
        assert (out_dir / keep_sub / "keep.txt").is_file()
    assert cycle_file.is_file()
    if symlink_created:
        assert symlink_path.is_symlink()
        assert (external_target / "important.txt").is_file()


def test_preflight_check_forwards_sqlite_har_and_cycle_output_dir(tmp_path: Path) -> None:
    db_file = tmp_path / "pf.db"
    conn = sqlite3.connect(str(db_file))
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("CREATE TABLE t (x TEXT)")
    conn.execute("INSERT INTO t VALUES ('a')")
    conn.commit()
    conn.close()

    har_dir = tmp_path / "hars"
    har_dir.mkdir()
    for i in range(4):
        p = har_dir / f"h{i}.har"
        p.write_text("{}", encoding="utf-8")
        os.utime(p, (1000 + i * 10, 1000 + i * 10))

    cycle_root = tmp_path / "cycles"
    cycle_root.mkdir()
    for i in range(1, 5):
        d = cycle_root / f"cycle_{i}_prog"
        d.mkdir()
        os.utime(d, (1000 + i * 10, 1000 + i * 10))

    pol = ReclaimPolicy.for_hardware(
        total_ram_gb=16.0,
        free_ram_gb=10.0,
        max_retained_har_files=2,
        max_retained_cycle_dirs=2,
    )
    ram_seq = iter([(16.0, 2.6, 0.0), (16.0, 2.6, 0.0), (16.0, 9.0, 0.0)])
    rec = MemoryReclaimer(
        policy=pol,
        memory_probe_fn=lambda: next(ram_seq, (16.0, 9.0, 0.0)),
        rss_probe_fn=lambda: 250.0,
        os_trim_fn=lambda: (True, "mock"),
        ollama_unload_fn=lambda ep: {"status": "unloaded", "unloaded_models": []},
    )
    pf = rec.preflight_check(sqlite_paths=(db_file,), har_dir=har_dir, cycle_output_dir=cycle_root)
    assert pf["status"] == "reclaimed_ok"
    assert pf["can_proceed"] is True
    rep = pf["reclaim_report"]
    assert str(db_file) in rep["sqlite_dbs_trimmed"]
    assert rep["har_files_pruned"] == 2
    assert rep["cycle_dirs_pruned"] == 2


def test_prune_cycle_directories_refuses_symlinks_ntfs_junctions_and_removes_readonly_files(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import stat
    from engine.memory_reclaimer import _is_protected_system_path

    # 1. All Windows drive roots (F:/, Z:/) must be protected
    assert _is_protected_system_path(Path("F:/")) is True
    assert _is_protected_system_path(Path("Z:/")) is True

    out_dir = tmp_path / "auto24_guard"
    out_dir.mkdir()
    queued_dir = out_dir / "queued_drafts"
    queued_dir.mkdir()
    (queued_dir / "keep_draft.json").write_text('{"ok": true}', encoding="utf-8")

    # 2. Stale cycle dir with a read-only file on Windows must still prune cleanly
    c1 = out_dir / "cycle_1_acme"
    c1.mkdir()
    ro_file = c1 / "readonly_report.json"
    ro_file.write_text('{"findings": []}', encoding="utf-8")
    os.chmod(ro_file, stat.S_IREAD)
    os.utime(c1, (1000.0, 1000.0))

    c2 = out_dir / "cycle_2_acme"
    c2.mkdir()
    os.utime(c2, (2000.0, 2000.0))

    # 3. Simulated symlink refusal (executes deterministically even on non-elevated Windows)
    fake_symlink_dir = out_dir / "cycle_0_mock_symlink"
    fake_symlink_dir.mkdir()
    (fake_symlink_dir / "secret.txt").write_text("do-not-delete", encoding="utf-8")
    os.utime(fake_symlink_dir, (500.0, 500.0))

    # 4. Real Windows NTFS directory junction pointing INSIDE cycle_root (to queued_drafts)
    junc_path = out_dir / "cycle_0_ntfs_junction"
    junc_created = False
    if os.name == "nt":
        import _winapi

        _winapi.CreateJunction(str(queued_dir), str(junc_path))
        junc_created = True

    orig_is_symlink = Path.is_symlink

    def _patched_is_symlink(self_p: Path) -> bool:
        if self_p.name == "cycle_0_mock_symlink":
            return True
        return orig_is_symlink(self_p)

    monkeypatch.setattr(Path, "is_symlink", _patched_is_symlink)
    try:
        pruned = prune_cycle_directories(out_dir, max_retained_dirs=1, dry_run=False)
        assert pruned == 1
        assert not c1.exists()
        assert c2.is_dir()
        # Mocked symlink was refused and untouched
        assert (fake_symlink_dir / "secret.txt").is_file()
        # Real Windows NTFS junction was refused and target queued_drafts untouched
        if junc_created:
            assert junc_path.is_junction()
            assert (queued_dir / "keep_draft.json").is_file()
    finally:
        monkeypatch.undo()
        if junc_created and junc_path.exists():
            os.rmdir(junc_path)
        if ro_file.exists():
            os.chmod(ro_file, stat.S_IWRITE | stat.S_IREAD)


def test_prune_readonly_har_temp_files_har_reports_and_cli_on_pressure_policy(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import stat
    from types import SimpleNamespace
    import engine.memory_reclaimer as mr
    from engine.cli_cmd_ops import cmd_reclaim_memory
    from engine.memory_reclaimer import prune_har_reports

    # 1. Read-only expired temp file & read-only stale .har file prune cleanly on Windows
    temp_root = tmp_path / "ro_tmp"
    temp_root.mkdir()
    ro_tmp_file = temp_root / "rfchunt_har_stale.tmp"
    ro_tmp_file.write_text("stale", encoding="utf-8")
    os.utime(ro_tmp_file, (1000.0, 1000.0))
    os.chmod(ro_tmp_file, stat.S_IREAD)

    har_dir = tmp_path / "ro_hars"
    har_dir.mkdir()
    ro_har_old = har_dir / "old.har"
    har_new = har_dir / "new.har"
    ro_har_old.write_text("{}", encoding="utf-8")
    har_new.write_text("{}", encoding="utf-8")
    os.utime(ro_har_old, (1000.0, 1000.0))
    os.utime(har_new, (2000.0, 2000.0))
    os.chmod(ro_har_old, stat.S_IREAD)

    t_pruned, h_pruned = prune_ephemeral_artifacts(
        temp_root=temp_root,
        temp_max_age_sec=60.0,
        har_dir=har_dir,
        max_retained_har=1,
        now_ts=5000.0,
        dry_run=False,
    )
    assert t_pruned == 1
    assert h_pruned == 1
    assert not ro_tmp_file.exists()
    assert not ro_har_old.exists()
    assert har_new.is_file()

    # 2. prune_har_reports bounds har_reports/ and clears read-only files while respecting dry_run
    out_dir = tmp_path / "auto24_reports"
    har_rep_dir = out_dir / "har_reports"
    har_rep_dir.mkdir(parents=True)
    for idx in range(1, 5):
        jp = har_rep_dir / f"har_threat_report_20260101_00000{idx}.json"
        sp = har_rep_dir / f"har_threat_report_20260101_00000{idx}.sarif"
        jp.write_text("{}", encoding="utf-8")
        sp.write_text("{}", encoding="utf-8")
        os.utime(jp, (1000.0 * idx, 1000.0 * idx))
        os.utime(sp, (1000.0 * idx, 1000.0 * idx))
        if idx == 1:
            os.chmod(jp, stat.S_IREAD)
    unrelated = har_rep_dir / "notes.txt"
    unrelated.write_text("keep", encoding="utf-8")

    assert prune_har_reports(har_rep_dir, max_retained_reports=4, dry_run=True) == 4
    assert len(list(har_rep_dir.glob("har_threat_report_*"))) == 8

    rec = MemoryReclaimer(
        tier_override="workstation",
        cycle_output_dir=out_dir,
        memory_probe_fn=lambda: (64.0, 48.0, 0.0),
        rss_probe_fn=lambda: 200.0,
        os_trim_fn=lambda: (True, "mock"),
    )
    rec.policy.max_retained_har_files = 2  # retains 2 * 2 = 4 report files
    rep = rec.reclaim(reason="bound_har_reports", dry_run=False)
    assert rep.har_reports_pruned == 4
    assert len(list(har_rep_dir.glob("har_threat_report_*"))) == 4
    assert unrelated.is_file()

    # 3. CLI cmd_reclaim_memory honors --ollama-unload-policy on_pressure (no unload when pressure==normal)
    monkeypatch.setattr(mr, "get_total_memory_gb", lambda: 64.0)
    monkeypatch.setattr(mr, "get_free_memory_gb", lambda: 48.0)
    monkeypatch.setattr(mr, "get_free_vram_mb", lambda **kw: 0.0)
    monkeypatch.setattr(mr, "get_process_rss_mb", lambda: 200.0)
    res_norm = cmd_reclaim_memory(
        SimpleNamespace(
            dry_run=True,
            as_json=True,
            memory_tier="workstation",
            ollama_unload_policy="on_pressure",
            output_dir=str(tmp_path / "cli_onp"),
            db=str(tmp_path / "none.db"),
        ),
        return_dict_only=True,
    )
    assert res_norm["report"]["before"]["pressure_level"] == "normal"
    assert res_norm["report"]["ollama_unload_triggered"] is False

    # Under elevated pressure, --ollama-unload-policy on_pressure DOES trigger unload
    monkeypatch.setattr(mr, "get_free_memory_gb", lambda: 5.0)
    res_elev = cmd_reclaim_memory(
        SimpleNamespace(
            dry_run=True,
            as_json=True,
            memory_tier="workstation",
            ollama_unload_policy="on_pressure",
            output_dir=str(tmp_path / "cli_onp"),
            db=str(tmp_path / "none.db"),
        ),
        return_dict_only=True,
    )
    assert res_elev["report"]["before"]["pressure_level"] in ("elevated", "critical")
    assert res_elev["report"]["ollama_unload_triggered"] is True


def test_prune_repos_cache_enforces_lru_count_and_mb_while_protecting_pinned_targets(tmp_path: Path) -> None:
    rc_dir = tmp_path / "repos_cache"
    rc_dir.mkdir()

    base_t = time.time() - 5000.0
    pinned = rc_dir / "IBM__pinned-repo"
    pinned.mkdir()
    (pinned / "payload.bin").write_bytes(b"A" * (600 * 1024))  # 0.6 MB, oldest but PROTECTED
    os.utime(pinned, (base_t, base_t))

    repo_names = ["IBM__old1", "IBM__old2", "IBM__mid3", "IBM__new4"]
    for idx, name in enumerate(repo_names, start=1):
        d = rc_dir / name
        d.mkdir()
        git_obj = d / ".git" / "objects" / "pack"
        git_obj.mkdir(parents=True)
        ro_file = git_obj / "pack.idx"
        ro_file.write_bytes(b"B" * (600 * 1024))  # ~0.6 MB each
        os.chmod(ro_file, 0o444)  # Windows read-only git packfile simulation
        os.utime(d, (base_t + idx * 100, base_t + idx * 100))

    # 1. Dry-run counts evictions without deleting any files
    dry_cnt, dry_mb = prune_repos_cache(
        rc_dir,
        max_retained_repos=3,
        max_cache_mb=1.5,
        protected_paths=[pinned],
        dry_run=True,
    )
    assert dry_cnt >= 2
    assert dry_mb > 0.5
    assert (rc_dir / "IBM__old1").is_dir()

    # 2. Live prune evicts oldest non-protected clones (even with read-only .git files) and keeps pinned + newest
    pruned_cnt, freed_mb = prune_repos_cache(
        rc_dir,
        max_retained_repos=3,
        max_cache_mb=1.5,
        protected_paths=[pinned],
        dry_run=False,
    )
    assert pruned_cnt >= 3
    assert freed_mb >= 1.5
    assert pinned.is_dir()  # Protected target NEVER deleted even though oldest!
    assert (rc_dir / "IBM__new4").is_dir()
    assert not (rc_dir / "IBM__old1").exists()
    assert not (rc_dir / "IBM__old2").exists()


def test_reclaim_node_boundary_normal_vs_elevated_escalation_and_process_tree_kill(tmp_path: Path) -> None:
    import subprocess
    import sys

    trim_calls = {"n": 0}
    unload_calls = {"n": 0}
    db_file = tmp_path / "node_state.db"
    conn = sqlite3.connect(str(db_file))
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("CREATE TABLE t (x TEXT)")
    conn.execute("INSERT INTO t VALUES ('abc')")
    conn.commit()
    conn.close()

    # Normal RAM -> fast trim only (no OS trim or Ollama unload)
    rec_norm = MemoryReclaimer(
        memory_probe_fn=lambda: (16.0, 10.0, 0.0),
        rss_probe_fn=lambda: 180.0,
        os_trim_fn=lambda: (trim_calls.__setitem__("n", trim_calls["n"] + 1) or True, "mock"),
        ollama_unload_fn=lambda ep: (unload_calls.__setitem__("n", unload_calls["n"] + 1) or {"status": "unloaded"}),
    )
    r_norm = rec_norm.reclaim_node_boundary("audit_targets_node", sqlite_paths=[db_file])
    assert r_norm["escalated"] is False
    assert trim_calls["n"] == 0
    assert unload_calls["n"] == 0

    # Elevated RAM pressure on 8 GB laptop -> auto-escalates to OS trim + SQLite shrink + Ollama unload!
    rec_elev = MemoryReclaimer(
        memory_probe_fn=lambda: (8.0, 1.8, 0.0),
        rss_probe_fn=lambda: 420.0,
        os_trim_fn=lambda: (trim_calls.__setitem__("n", trim_calls["n"] + 1) or True, "mock"),
        ollama_unload_fn=lambda ep: (unload_calls.__setitem__("n", unload_calls["n"] + 1) or {"status": "unloaded"}),
    )
    r_elev = rec_elev.reclaim_node_boundary("audit_targets_node", sqlite_paths=[db_file])
    assert r_elev["escalated"] is True
    assert r_elev["os_trim_applied"] is True
    assert r_elev["sqlite_trimmed"] == 1
    assert trim_calls["n"] == 1
    assert unload_calls["n"] == 1

    # Process-tree termination cleans up parent + grandchild subprocess cleanly
    child_code = (
        "import subprocess, sys, time; "
        "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']); "
        "print(p.pid, flush=True); time.sleep(30)"
    )
    win_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000) if os.name == "nt" else 0
    parent_proc = subprocess.Popen(
        [sys.executable, "-c", child_code],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        creationflags=win_flags,
    )
    try:
        gc_line = parent_proc.stdout.readline().strip() if parent_proc.stdout else ""
        grandchild_pid = int(gc_line)
        killed = terminate_process_tree(parent_proc.pid, timeout_sec=2.0)
        parent_proc.wait(timeout=3.0)
        assert killed >= 1
        try:
            import psutil  # type: ignore[import-untyped]

            assert not psutil.pid_exists(grandchild_pid)
        except ImportError:
            pass
    finally:
        if parent_proc.poll() is None:
            parent_proc.kill()
            parent_proc.wait(timeout=2.0)
