from __future__ import annotations

import concurrent.futures
import http.server
import inspect
import json
import subprocess
import sys
import threading
import time
import urllib.error
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

RFCHUNT_ROOT = Path(__file__).resolve().parent.parent
if str(RFCHUNT_ROOT) not in sys.path:
    sys.path.insert(0, str(RFCHUNT_ROOT))


def test_run_step_emits_start_heartbeat_child_line_and_done(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from scripts import autonomous_hunt as ah

    env = ah.build_process_env(
        modelfusion_endpoint="http://127.0.0.1:5000",
        ollama_endpoint="http://127.0.0.1:11434",
        use_modelfusion=False,
        model_override="huihui_ai/glm-4.7-flash-abliterated:latest",
    )
    assert env["PYTHONUNBUFFERED"] == "1"
    assert env["RFCHUNT_OLLAMA_MODEL"] == "huihui_ai/glm-4.7-flash-abliterated:latest"
    env["RFCHUNT_PROGRESS_LOG"] = "1"
    env["RFCHUNT_HEARTBEAT_SEC"] = "1.0"

    script = (
        "import sys, time; "
        "sys.stderr.write('[*] sample progress line\\n'); sys.stderr.flush(); "
        "time.sleep(1.3); "
        "sys.stdout.write('ok-payload\\n'); sys.stdout.flush()"
    )
    res = ah.run_step(
        "unit_hb_step",
        [sys.executable, "-c", script],
        cwd=tmp_path,
        env=env,
        timeout_sec=15.0,
    )
    captured = capsys.readouterr().out
    assert res["status"] == "ok"
    assert "ok-payload" in res["stdout_tail"]
    assert "-> starting unit_hb_step" in captured
    assert "sample progress line" in captured
    assert "still running" in captured
    assert "<- unit_hb_step ok" in captured


def test_run_step_silent_when_progress_flag_disabled(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from scripts import autonomous_hunt as ah

    env = {"RFCHUNT_PROGRESS_LOG": "0", "PATH": ""}
    res = ah.run_step(
        "unit_quiet_step",
        [sys.executable, "-c", "print('quiet')"],
        cwd=tmp_path,
        env=env,
        timeout_sec=10.0,
    )
    assert res["status"] == "ok"
    assert capsys.readouterr().out == ""


def test_sync_cached_git_repo_cleans_untracked_reports_only_inside_cache(tmp_path: Path) -> None:
    from scripts import autonomous_hunt as ah

    def _git(cwd: Path, *args: str) -> None:
        subprocess.run(["git", *args], cwd=str(cwd), check=True, capture_output=True, text=True)

    bare = tmp_path / "up.git"
    bare.mkdir()
    _git(bare, "init", "--bare")
    work = tmp_path / "work"
    _git(tmp_path, "clone", str(bare), str(work))
    _git(work, "config", "user.email", "t@example.com")
    _git(work, "config", "user.name", "T")
    (work / "README.md").write_text("hi\n", encoding="utf-8")
    _git(work, "add", "README.md")
    _git(work, "commit", "-m", "init")
    _git(work, "branch", "-M", "main")
    _git(work, "push", "-u", "origin", "main")
    _git(bare, "symbolic-ref", "HEAD", "refs/heads/main")

    cache = tmp_path / "repos_cache"
    cache.mkdir()
    cached = cache / "org__repo"
    _git(tmp_path, "clone", "--depth", "1", f"file://{bare.as_posix()}", str(cached))
    stale_dir = cached / "reports"
    stale_dir.mkdir()
    stale_file = stale_dir / "dual_graph_report_20261216_123819.json"
    stale_file.write_text('{"stale": true}\n', encoding="utf-8")

    res = ah.sync_cached_git_repo(cached, cache, label="git_pull:org/repo", env={})
    assert res["status"] == "ok"
    assert not stale_file.exists()


def test_silent_subprocess_run_defaults_utf8_replace_on_text_mode() -> None:
    from engine.host_containment import get_silent_subprocess_kwargs, silent_subprocess_run

    kw = get_silent_subprocess_kwargs(text=True)
    assert kw["encoding"] == "utf-8"
    assert kw["errors"] == "replace"

    proc = silent_subprocess_run(
        [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'ok\\x90end\\n')"],
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert proc.returncode == 0
    assert "ok" in proc.stdout and "end" in proc.stdout


def test_ollama_guard_helpers_exclude_vision_and_disable_thinking_for_glm() -> None:
    from engine.ollama_concurrency_guard import (
        OllamaConcurrencyGuard,
        is_vision_only_model,
        should_disable_thinking_for_json,
    )

    assert is_vision_only_model("moondream:latest") is True
    assert is_vision_only_model("llava:7b") is True
    assert is_vision_only_model("huihui_ai/glm-4.7-flash-abliterated:latest") is False

    assert should_disable_thinking_for_json("huihui_ai/glm-4.7-flash-abliterated:latest") is True
    assert should_disable_thinking_for_json("hf.co/OBLITERATUS/Gemma-4-12B-OBLITERATED:Q4_K_M") is True
    assert should_disable_thinking_for_json("deepseek-r1:8b") is False
    assert should_disable_thinking_for_json("qwen2.5:7b") is False

    guard = OllamaConcurrencyGuard()
    cands = guard.downshift_candidates(
        "huihui_ai/glm-4.7-flash-abliterated:latest",
        ["moondream:latest", "qwen2.5:7b", "nomic-embed-text:latest"],
    )
    assert cands == ["qwen2.5:7b"]


def test_model_adapter_honors_disable_fusion_and_prefers_orchestrate_route(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from model_adapter import ModelFusionAdapter

    monkeypatch.setenv("RFCHUNT_DISABLE_FUSION", "1")
    monkeypatch.delenv("USE_MODEL_FUSION", raising=False)
    monkeypatch.setattr(ModelFusionAdapter, "_fetch_available_tags", lambda self: ["huihui_ai/glm-4.7-flash-abliterated:latest", "moondream:latest"])
    monkeypatch.setattr(ModelFusionAdapter, "_probe_modelfusion_server", lambda self, timeout_sec=0.4: True)

    seen_paths: list[str] = []
    seen_bodies: list[dict] = []

    class _FakeResp:
        def __init__(self, code: int, payload: dict):
            self.status_code = code
            self._payload = payload
            self.text = json.dumps(payload)

        def json(self) -> dict:
            return self._payload

    adapter = ModelFusionAdapter(
        preferred_model="huihui_ai/glm-4.7-flash-abliterated:latest",
        use_fusion=True,
        force_ollama=False,
        use_modelfusion_server=True,
    )
    assert adapter.use_fusion is False
    adapter.modelfusion_server_ready = True

    def _fake_post(url: str, json: dict | None = None, timeout=None):  # noqa: A002
        seen_paths.append(url)
        seen_bodies.append(dict(json or {}))
        return _FakeResp(200, {"content": '[{"id": "HYP-1", "priority_note": "top"}]'})

    adapter.client = SimpleNamespace(post=_fake_post)
    out = adapter._query_modelfusion_server("sys", "user", schema_hint="[{id}]", num_predict=64)
    assert out and out[0]["id"] == "HYP-1"
    assert seen_paths[0].endswith("/orchestrate")
    assert seen_bodies[0]["fusion"] is False
    assert seen_bodies[0]["fusion_models"] == 1
    assert seen_bodies[0]["ollama"] is True


def test_hackerone_non_program_paths_exclude_hacker_dashboard() -> None:
    from engine.hackerone_porter import _NON_PROGRAM_H1_PATHS

    for bad in ("hacker_dashboard", "opportunities", "engagements", "invitations", "programs", "dashboard"):
        assert bad in _NON_PROGRAM_H1_PATHS


def test_freshness_watcher_short_circuits_after_rate_limit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from engine.freshness_watcher import FreshnessWatcher

    watcher = FreshnessWatcher(token="", state_db=tmp_path / "fw.sqlite3")
    url_cached = f"{watcher.api_base}/repos/org/cached/releases"
    watcher.store.set_cached_response(url_cached, 'W/"etag1"', [{"tag_name": "v1.0.0"}])

    calls = [0]

    def _fail_429(req, timeout=None):
        calls[0] += 1
        raise urllib.error.HTTPError(
            req.full_url,
            429,
            "Too Many Requests",
            hdrs={"Retry-After": "120", "X-RateLimit-Remaining": "0"},
            fp=None,
        )

    monkeypatch.setattr("urllib.request.urlopen", _fail_429)
    try:
        payload1, hit1, err1 = watcher._get_json("/repos/org/new/releases", max_retries=0)
        assert payload1 is None and hit1 is False and "429" in (err1 or "")
        assert calls[0] == 1

        # Subsequent call during cooldown must NOT hit network; returns cached payload when present
        payload2, hit2, err2 = watcher._get_json("/repos/org/cached/releases", max_retries=0)
        assert calls[0] == 1
        assert hit2 is True and err2 is None and payload2 == [{"tag_name": "v1.0.0"}]

        # Uncached call during cooldown returns skipped:rate_limited without HTTP call
        payload3, hit3, err3 = watcher._get_json("/repos/org/other/releases", max_retries=0)
        assert calls[0] == 1
        assert payload3 is None and hit3 is False and "skipped:rate_limited" in (err3 or "")
    finally:
        watcher.close()


def test_semantic_boundary_detector_ignores_startswith_with_regex_sep_check(tmp_path: Path) -> None:
    from engine.semantic_boundary_detectors import scan_repository_semantic_boundaries

    ts_file = tmp_path / "roots-below-of.ts"
    ts_file.write_text(
        """
export function rootsBelowOf(top: string, folder: string): boolean {
  const pathCheck = folder.startsWith(top) && /^[\\\\/]/.test(folder.slice(top.length));
  return pathCheck;
}
""".strip()
        + "\n",
        encoding="utf-8",
    )
    res = scan_repository_semantic_boundaries(tmp_path, scan_profile="hackerone")
    findings = res.get("findings") or []
    assert not any(
        f.get("rule_id") == "SEM-TAINT-PATH-017" and "roots-below-of.ts" in str(f.get("file_path") or "")
        for f in findings
    )

    # Confirm an unguarded startsWith(top) still triggers SEM-TAINT-PATH-017
    bad_dir = tmp_path / "bad"
    bad_dir.mkdir()
    (bad_dir / "unsafe.ts").write_text(
        """
export function unsafeBelowOf(top: string, folder: string): boolean {
  const pathCheck = folder.startsWith(top);
  return pathCheck;
}
""".strip()
        + "\n",
        encoding="utf-8",
    )
    bad_res = scan_repository_semantic_boundaries(bad_dir, scan_profile="hackerone")
    assert any(f.get("rule_id") == "SEM-TAINT-PATH-017" for f in (bad_res.get("findings") or []))


def test_ensemble_orchestrator_normalizes_absolute_paths_before_clustering(tmp_path: Path) -> None:
    from engine.ensemble_orchestrator import EngineFinding, EnsembleOrchestrator

    wf = tmp_path / ".github" / "workflows" / "ci.yml"
    wf.parent.mkdir(parents=True)
    wf.write_text("name: CI\non: push\n", encoding="utf-8")

    orch = EnsembleOrchestrator(embedded=True, enable_whiteboard=False, enable_stride=False)
    f_abs = EngineFinding(
        engine="raptor",
        title="Unpinned action",
        file_path=str(wf.resolve()),
        line=10,
        cwe="CWE-829",
        severity="MEDIUM",
        confidence=0.6,
        summary="abs path",
        rule_id="yaml.gha.unpinned",
    )
    f_rel = EngineFinding(
        engine="zizmor",
        title="Unpinned action",
        file_path=".github/workflows/ci.yml",
        line=10,
        cwe="CWE-829",
        severity="MEDIUM",
        confidence=0.7,
        summary="rel path",
        rule_id="ZIZMOR-UNPINNED",
    )
    rep = orch.run(str(tmp_path), [f_abs, f_rel], out_dir=tmp_path / "out", refresh_stix=False)
    assert len(rep.clusters) == 1
    assert rep.clusters[0].file_path == ".github/workflows/ci.yml"
    assert set(rep.clusters[0].engines) == {"raptor", "zizmor"}


def test_fusion_arbiter_sets_think_false_and_skips_moondream_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from fusion_engine import FusionArbiter

    monkeypatch.setenv("RFCHUNT_OLLAMA_MODEL", "huihui_ai/glm-4.7-flash-abliterated:latest")
    monkeypatch.setattr(FusionArbiter, "_get_free_memory_gb", lambda self: 40.0)
    monkeypatch.setattr(FusionArbiter, "_get_free_vram_mb", lambda self: 0.0)
    monkeypatch.setattr(
        FusionArbiter,
        "_fetch_available_tags",
        lambda self: ["huihui_ai/glm-4.7-flash-abliterated:latest", "moondream:latest"],
    )

    arb = FusionArbiter(quiet=True, force_ollama=True)
    assert arb.max_concurrent_queries == 1

    posted: list[dict] = []

    class _MockResp:
        status_code = 200
        text = '{"message":{"content":"{\\"ok\\":true}"}}'

        def json(self):
            return {"message": {"content": '{"ok":true}'}}

    mock_client = MagicMock()

    def _post(url, json=None, timeout=None):  # noqa: A002
        posted.append(dict(json or {}))
        return _MockResp()

    mock_client.post.side_effect = _post
    arb.client = mock_client
    out = arb._query_model("huihui_ai/glm-4.7-flash-abliterated:latest", "hi", "sys", num_predict=16)
    assert out == '{"ok":true}'
    assert posted[0].get("think") is False
    assert posted[0].get("format") == "json"

    # Now simulate primary failure: moondream must never be tried as fallback
    posted.clear()
    mock_client.post.side_effect = RuntimeError("boom")
    out2 = arb._query_model("huihui_ai/glm-4.7-flash-abliterated:latest", "hi", "sys", num_predict=16)
    assert out2 == ""
    assert all("moondream" not in str(p.get("model", "")).lower() for p in posted)


def test_semantic_boundary_detector_not_suppressed_by_unrelated_regex_and_accepts_startswith(tmp_path: Path) -> None:
    from engine.semantic_boundary_detectors import scan_repository_semantic_boundaries

    # Unrelated regexes MUST NOT suppress SEM-TAINT-PATH-017 (previously `/` delimiter matched)
    for idx, expr in enumerate((
        "folder.startsWith(top) && /^foo/.test(folder.slice(top.length))",
        "folder.startsWith(top) && /\\.txt$/.test(folder.slice(top.length))",
    )):
        d = tmp_path / f"bad_{idx}"
        d.mkdir()
        (d / "unsafe.ts").write_text(
            f"export function checkPath(top: string, folder: string): boolean {{\n  return {expr};\n}}\n",
            encoding="utf-8",
        )
        res = scan_repository_semantic_boundaries(d, scan_profile="hackerone")
        assert any(f.get("rule_id") == "SEM-TAINT-PATH-017" for f in (res.get("findings") or [])), expr

    # Explicit slice(...).startsWith("/") IS a valid trailing-separator check
    good_dir = tmp_path / "good_sw"
    good_dir.mkdir()
    (good_dir / "safe.ts").write_text(
        'export function checkPath(top: string, folder: string): boolean {\n  return folder.startsWith(top) && folder.slice(top.length).startsWith("/");\n}\n',
        encoding="utf-8",
    )
    good_res = scan_repository_semantic_boundaries(good_dir, scan_profile="hackerone")
    assert not any(f.get("rule_id") == "SEM-TAINT-PATH-017" for f in (good_res.get("findings") or []))


def test_map_scanner_to_ensemble_engine_prevents_semantic_boundary_double_count(tmp_path: Path) -> None:
    from engine.ensemble_orchestrator import EngineFinding, EnsembleOrchestrator
    from revenue_cli import _map_scanner_to_ensemble_engine

    assert _map_scanner_to_ensemble_engine("RFCHunt-SemanticBoundaryDetector") == "semantic_boundaries"
    assert _map_scanner_to_ensemble_engine("Trivy") == "trivy"
    assert _map_scanner_to_ensemble_engine("TruffleHog") == "trufflehog"
    assert _map_scanner_to_ensemble_engine("replicator_shield") == "replicator_shield"

    src = tmp_path / "app.ts"
    src.write_text("export const x = 1;\n", encoding="utf-8")
    orch = EnsembleOrchestrator(embedded=True, enable_whiteboard=False, enable_stride=False)
    f1 = EngineFinding(
        engine=_map_scanner_to_ensemble_engine("RFCHunt-SemanticBoundaryDetector"),
        title="Path check",
        file_path="app.ts",
        line=1,
        cwe="CWE-22",
        severity="HIGH",
        confidence=0.68,
        summary="from unified",
        rule_id="SEM-TAINT-PATH-017",
    )
    f2 = EngineFinding(
        engine="semantic_boundaries",
        title="Path check",
        file_path="app.ts",
        line=1,
        cwe="CWE-22",
        severity="HIGH",
        confidence=0.65,
        summary="from adapter",
        rule_id="SEM-TAINT-PATH-017",
    )
    rep = orch.run(str(tmp_path), [f1, f2], out_dir=tmp_path / "out", refresh_stix=False)
    assert len(rep.clusters) == 1
    assert rep.clusters[0].engine_count == 1
    assert rep.clusters[0].engines == ["semantic_boundaries"]


def test_run_step_timeout_preserves_tails_and_build_env_without_model(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from scripts import autonomous_hunt as ah

    assert inspect.signature(ah.run_step).parameters["timeout_sec"].default is None

    monkeypatch.delenv("RFCHUNT_DISABLE_FUSION", raising=False)
    monkeypatch.delenv("USE_MODEL_FUSION", raising=False)
    import ollama_manager

    monkeypatch.setattr(
        ollama_manager,
        "get_runtime_system_resources",
        lambda: SimpleNamespace(free_vram_mb=0.0, free_ram_gb=32.0),
    )
    env = ah.build_process_env(
        modelfusion_endpoint="http://127.0.0.1:5000",
        ollama_endpoint="http://127.0.0.1:11434",
        use_modelfusion=False,
        model_override=None,
    )
    assert env["RFCHUNT_DISABLE_FUSION"] == "1"
    assert env["USE_MODEL_FUSION"] == "0"
    env["RFCHUNT_PROGRESS_LOG"] = "1"
    env["RFCHUNT_HEARTBEAT_SEC"] = "60.0"

    # 1. Default zero-timeout execution runs unbounded and reports timeout=unbounded
    unbounded_res = ah.run_step(
        "unit_unbounded_step",
        [sys.executable, "-c", "print('unbounded-ok')"],
        cwd=tmp_path,
        env=env,
    )
    assert unbounded_res["status"] == "ok"
    assert "unbounded-ok" in unbounded_res["stdout_tail"]
    assert "timeout=unbounded" in capsys.readouterr().out

    # 2. Pause-sentinel cancellation aborts unbounded step cleanly with status='paused'
    pause_flag = {"paused": False}
    paused_res = ah.run_step(
        "unit_pause_step",
        [sys.executable, "-c", "import time; time.sleep(30)"],
        cwd=tmp_path,
        env=env,
        is_paused_fn=lambda: (pause_flag.update({"paused": True}) or True) if pause_flag["paused"] else (pause_flag.update({"paused": True}) or False),
    )
    assert paused_res["status"] == "paused"
    assert paused_res["exit_code"] == 0

    # 3. Explicit positive timeout_sec override still enforces deadline and preserves tails
    script = (
        "import sys, time; "
        "sys.stdout.write('before-timeout-stdout\\n'); sys.stdout.flush(); "
        "sys.stderr.write('[*] before-timeout-stderr\\n'); sys.stderr.flush(); "
        "time.sleep(30)"
    )
    res = ah.run_step(
        "unit_timeout_step",
        [sys.executable, "-c", script],
        cwd=tmp_path,
        env=env,
        timeout_sec=5.0,
    )
    assert res["status"] == "timeout"
    assert "before-timeout-stdout" in res["stdout_tail"]
    assert "before-timeout-stderr" in res["stderr_tail"]
    assert "Timed out after" in res["stderr_tail"]


def test_blackboard_recoverable_and_budget_exhausted_empty_helpers(tmp_path: Path) -> None:
    import sqlite3
    from scripts import autonomous_hunt as ah

    bb = tmp_path / "dir with space" / "bb.sqlite3"
    bb.parent.mkdir(parents=True)
    assert ah._blackboard_has_recoverable_intents(bb) is False

    conn = sqlite3.connect(str(bb))
    conn.execute("CREATE TABLE intents (id TEXT, status TEXT)")
    conn.execute("INSERT INTO intents VALUES ('1', 'DONE')")
    conn.commit()
    conn.close()
    assert ah._blackboard_has_recoverable_intents(bb) is False

    conn = sqlite3.connect(str(bb))
    conn.execute("INSERT INTO intents VALUES ('2', 'PENDING')")
    conn.commit()
    conn.close()
    assert ah._blackboard_has_recoverable_intents(bb) is True

    empty_partial = tmp_path / "ep.json"
    empty_partial.write_text(
        json.dumps({"total_clusters": 0, "clusters": [], "stride_threat_model": {"status": "budget_exhausted_partial"}}),
        encoding="utf-8",
    )
    assert ah._is_budget_exhausted_empty_ensemble(empty_partial) is True

    empty_clean = tmp_path / "ec.json"
    empty_clean.write_text(json.dumps({"total_clusters": 0, "clusters": []}), encoding="utf-8")
    assert ah._is_budget_exhausted_empty_ensemble(empty_clean) is False

    nonempty_partial = tmp_path / "np.json"
    nonempty_partial.write_text(
        json.dumps({"total_clusters": 1, "clusters": [{"id": "1"}], "stride_threat_model": {"status": "budget_exhausted_partial"}}),
        encoding="utf-8",
    )
    assert ah._is_budget_exhausted_empty_ensemble(nonempty_partial) is False


def test_stage3_poe_escalation_persists_promoted_and_extract_prefers_runtime_proof(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import engine.fast_poe_escalator as fpe
    from scripts import autonomous_hunt as ah

    t_out = tmp_path / "target_out"
    ens_dir = t_out / "ensemble_audit"
    ens_dir.mkdir(parents=True)
    (ens_dir / "ensemble_report.json").write_text(
        json.dumps({
            "clusters": [
                {
                    "cluster_id": "ENS-1",
                    "severity": "HIGH",
                    "file_path": "src/auth.py",
                    "line": 42,
                    "cwe_family": "CWE-287",
                    "disposition": "ENSEMBLE_CORROBORATED_STATIC",
                    "poc_verified": False,
                    "member_findings": [{"rule_id": "AUTH-001"}],
                },
                {
                    "cluster_id": "ENS-2",
                    "severity": "HIGH",
                    "file_path": "src/refuted.py",
                    "line": 10,
                    "cwe_family": "CWE-79",
                    "disposition": "ENSEMBLE_CORROBORATED_STATIC",
                    "poc_verified": False,
                    "member_findings": [{"rule_id": "XSS-001"}],
                },
            ]
        }),
        encoding="utf-8",
    )

    def _fake_escalate(candidates, **kwargs):
        for c in candidates:
            if c.get("file_path") == "src/auth.py":
                c["epistemic_status"] = "PROVEN_RUNTIME"
                c["poc_verified_runtime"] = True
                c["poe_level"] = 3
                c["evidence_lane"] = "VERIFIED_EXPLOIT"
                c["poc_transcript"] = "EXIT=0"
            elif c.get("file_path") == "src/refuted.py":
                c["epistemic_status"] = "REFUTED"
                c["false_positive"] = True
        return SimpleNamespace(to_dict=lambda: {"status": "completed", "evaluated_count": 2, "promoted_runtime_count": 1, "refuted_fp_count": 1})

    monkeypatch.setattr(fpe, "escalate_candidates_fast", _fake_escalate)
    rep = ah._run_stage3_poe_escalation(t_out, target_dir=tmp_path, env={"RFCHUNT_PROGRESS_LOG": "0"})
    assert rep["promoted_runtime_count"] == 1
    assert rep["persisted_promoted_count"] == 1
    out_file = t_out / "poe_escalated_findings.json"
    assert out_file.is_file()

    # Add an already-refuted finding file and confirm extract_verified_findings_from_cycle excludes it
    (t_out / "extra_refuted.json").write_text(
        json.dumps({"findings": [{"file_path": "src/fp.py", "line": 5, "rule_id": "FP-1", "confirmed": True, "epistemic_status": "REFUTED"}]}),
        encoding="utf-8",
    )
    extracted = ah.extract_verified_findings_from_cycle(t_out)
    assert len(extracted) == 1
    assert extracted[0]["file_path"] == "src/auth.py"
    assert extracted[0]["poc_verified"] is True
    assert extracted[0]["poc_verified_runtime"] is True


def test_async_freshness_poller_short_circuits_after_rate_limit(tmp_path: Path) -> None:
    import asyncio
    from engine.freshness_watcher import AsyncFreshnessPoller

    poller = AsyncFreshnessPoller(token="", state_db=tmp_path / "afw.sqlite3")
    url_cached = f"{poller.api_base}/repos/org/cached/commits"
    poller.store.set_cached_response(url_cached, 'W/"e1"', [{"sha": "abc"}])
    calls = [0]

    async def _fake_get(url: str, headers: dict):
        calls[0] += 1
        return 429, {"Retry-After": "120", "X-RateLimit-Remaining": "0"}, "{}"

    async def _run():
        p1, h1, e1 = await poller._get_json_async("/repos/org/a/commits", http_get=_fake_get)
        assert p1 is None and h1 is False and "429" in (e1 or "")
        assert calls[0] == 1
        p2, h2, e2 = await poller._get_json_async("/repos/org/cached/commits", http_get=_fake_get)
        assert calls[0] == 1 and h2 is True and e2 is None and p2 == [{"sha": "abc"}]
        p3, h3, e3 = await poller._get_json_async("/repos/org/b/commits", http_get=_fake_get)
        assert calls[0] == 1 and p3 is None and h3 is False and "skipped:rate_limited" in (e3 or "")

    try:
        asyncio.run(_run())
    finally:
        poller.close()


def test_resolve_model_and_filter_generative_exclude_vision_and_orchestrate_payload(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from model_adapter import ModelFusionAdapter
    from ollama_manager import OllamaLifecycleManager

    tags = ["moondream:latest", "llava:7b", "nomic-embed-text:latest", "huihui_ai/glm-4.7-flash-abliterated:latest"]
    assert OllamaLifecycleManager.filter_generative_tags(tags) == ["huihui_ai/glm-4.7-flash-abliterated:latest"]

    monkeypatch.setenv("RFCHUNT_DISABLE_FUSION", "1")
    monkeypatch.delenv("USE_MODEL_FUSION", raising=False)
    monkeypatch.setattr(ModelFusionAdapter, "_fetch_available_tags", lambda self: list(tags))
    monkeypatch.setattr(ModelFusionAdapter, "_probe_modelfusion_server", lambda self, timeout_sec=0.4: True)
    adapter = ModelFusionAdapter(preferred_model="nonexistent:latest", use_modelfusion_server=True)
    assert adapter.active_model == "huihui_ai/glm-4.7-flash-abliterated:latest"

    seen: list[dict] = []

    class _FakeResp:
        status_code = 200
        text = '{"content":"[{\\"id\\":\\"1\\"}]"}'

        def json(self):
            return {"content": '[{"id":"1"}]'}

    adapter.modelfusion_server_ready = True
    adapter.client = SimpleNamespace(post=lambda url, json=None, timeout=None: (seen.append(dict(json or {})), _FakeResp())[1])
    out = adapter._query_modelfusion_server("sys-inst", "user-body", schema_hint="[{id}]", num_predict=64)
    assert len(out) == 1 and out[0]["id"] == "1"
    assert seen[0]["system"] == "sys-inst"
    assert seen[0]["format"] == "json"
    assert seen[0]["slash_commands"] is False
    assert seen[0]["think"] is False


def test_gha_llm_verifier_orchestrate_payload_and_timeout_break(monkeypatch: pytest.MonkeyPatch) -> None:
    import httpx
    from engine import gha_llm_verifier as glv
    from engine.ollama_concurrency_guard import OllamaConcurrencyGuard

    # Zero-timeout defaults across gha_llm_verifier entrypoints & guard
    assert inspect.signature(glv.verify_gha_findings_with_llm).parameters["request_timeout_sec"].default is None
    assert inspect.signature(glv._call_ollama_chat).parameters["timeout_sec"].default is None
    assert inspect.signature(glv._call_modelfusion_orchestrate).parameters["timeout_sec"].default is None
    assert OllamaConcurrencyGuard().acquire_timeout_sec is None

    monkeypatch.setenv("RFCHUNT_DISABLE_FUSION", "1")
    monkeypatch.delenv("USE_MODEL_FUSION", raising=False)
    calls: list[tuple[str, dict]] = []

    def _fake_post(url: str, json=None, timeout=None):  # noqa: A002
        calls.append((url, dict(json or {})))
        raise httpx.ReadTimeout("timed out")

    monkeypatch.setattr(httpx, "post", _fake_post)
    guard = OllamaConcurrencyGuard(failure_threshold=2, cooldown_sec=60.0)
    res = glv._call_modelfusion_orchestrate(
        "http://127.0.0.1:5000",
        "huihui_ai/glm-4.7-flash-abliterated:latest",
        "sys-gha",
        "user-gha",
        timeout_sec=5.0,
        guard=guard,
    )
    assert res == ""
    assert len(calls) == 1
    assert calls[0][0].endswith("/orchestrate")
    assert calls[0][1]["system"] == "sys-gha"
    assert calls[0][1]["format"] == "json"
    assert calls[0][1]["slash_commands"] is False
    assert calls[0][1]["think"] is False
    # Slow inference / timeout must NOT open the circuit breaker
    assert guard.is_circuit_open() is False

    # Genuine connection / HTTP errors DO trip circuit breaker for cooldown_sec
    def _fake_connect_err(url: str, json=None, timeout=None):  # noqa: A002
        raise httpx.ConnectError("connection refused")

    monkeypatch.setattr(httpx, "post", _fake_connect_err)
    glv._call_modelfusion_orchestrate(
        "http://127.0.0.1:5000",
        "huihui_ai/glm-4.7-flash-abliterated:latest",
        "sys-gha",
        "user-gha",
        guard=guard,
    )
    assert guard.is_circuit_open() is True


def test_mantis_hypothesis_generator_applies_generate_json_ordering(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from engine import mantis_integrator as mi

    sample_py = tmp_path / "app.py"
    sample_py.write_text("x = 1\n", encoding="utf-8")
    h1 = mi.MantisHypothesis(
        hypothesis_id="HYP-LOW",
        rule_id="R1",
        title="First",
        cwe="CWE-20",
        category="input",
        file_path=str(sample_py),
        line_number=1,
        function_name="f",
        sink="eval",
        source_hint="req",
        code_snippet="x = 1",
        raw_severity="HIGH",
        confidence=0.9,
        description="d1",
        remediation="r1",
    )
    h2 = mi.MantisHypothesis(
        hypothesis_id="HYP-PROMOTED",
        rule_id="R2",
        title="Second",
        cwe="CWE-78",
        category="cmd",
        file_path=str(sample_py),
        line_number=1,
        function_name="g",
        sink="system",
        source_hint="req",
        code_snippet="x = 1",
        raw_severity="MEDIUM",
        confidence=0.5,
        description="d2",
        remediation="r2",
    )

    monkeypatch.setenv("RFCHUNT_OFFLINE", "0")
    monkeypatch.setattr(
        mi,
        "compute_depth_profile",
        lambda _d: {"coverage_ratio": 1.0, "allowed_tiers": {"T1"}, "passes": 1, "use_fusion_confirmation": True},
    )
    monkeypatch.setattr(mi.MantisHypothesisGenerator, "_scan_file_ast_and_rules", lambda *a, **kw: [h1, h2])
    fake_adapter = SimpleNamespace(generate_json=lambda **kw: [{"id": "HYP-PROMOTED", "priority_note": "first"}])
    gen = mi.MantisHypothesisGenerator(model_adapter=fake_adapter)
    tm = SimpleNamespace(risk_ranked_files=[{"file_path": str(sample_py)}])
    ordered = gen.generate_hypotheses([str(sample_py)], tm, depth=80)
    assert [h.hypothesis_id for h in ordered] == ["HYP-PROMOTED", "HYP-LOW"]


def test_freshness_watcher_handles_403_without_headers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from engine.freshness_watcher import FreshnessWatcher

    watcher = FreshnessWatcher(token="", state_db=tmp_path / "fw403.sqlite3")
    monkeypatch.setattr(
        "urllib.request.urlopen",
        lambda req, timeout=None: (_ for _ in ()).throw(urllib.error.HTTPError(req.full_url, 403, "Forbidden", None, None)),
    )
    try:
        payload, hit, err = watcher._get_json("/repos/org/priv/commits", max_retries=0)
        assert payload is None and hit is False and "HTTP 403" in (err or "")
    finally:
        watcher.close()


def test_all_five_ollama_selectors_avoid_heavy_glm47_on_cpu_only_while_honoring_explicit_and_gpu(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import httpx
    import ollama_manager
    from engine import atlas_llm_evaluator as ale
    from engine import autoresearch_detector_ratchet as adr
    from engine import ensemble_orchestrator as eo
    from engine import program_flag_orchestrator as pfo
    from model_adapter import ModelFusionAdapter

    installed_tags = [
        "huihui_ai/glm-4.7-flash-abliterated:latest",
        "moondream:latest",
        "huihui_ai/foundation-sec-abliterated:8b",
        "hf.co/OBLITERATUS/Gemma-4-12B-OBLITERATED:Q4_K_M",
    ]
    heavy_glm = "huihui_ai/glm-4.7-flash-abliterated:latest"
    compact_sec = "huihui_ai/foundation-sec-abliterated:8b"
    gemma12 = "hf.co/OBLITERATUS/Gemma-4-12B-OBLITERATED:Q4_K_M"

    monkeypatch.delenv("RFCHUNT_OLLAMA_MODEL", raising=False)
    monkeypatch.delenv("RFCHUNT_OFFLINE", raising=False)
    monkeypatch.setattr(ollama_manager, "get_free_vram_mb", lambda **_kw: 0.0)
    monkeypatch.setattr(ModelFusionAdapter, "_fetch_available_tags", lambda self: list(installed_tags))
    monkeypatch.setattr(
        ollama_manager.OllamaLifecycleManager,
        "ensure_panel_models_installed",
        staticmethod(lambda **kw: list(kw.get("available_tags") or [])),
    )

    # 1. ModelFusionAdapter._resolve_model & _run_panel_fusion on CPU-only
    adapter_auto = ModelFusionAdapter(preferred_model="auto", use_fusion=False, force_ollama=True)
    assert adapter_auto.active_model == compact_sec

    adapter_gemma2 = ModelFusionAdapter(preferred_model="gemma2:2b", use_fusion=False, force_ollama=True)
    assert adapter_gemma2.active_model == compact_sec

    # Explicit request for heavy GLM-4.7 MUST still be honored
    adapter_explicit = ModelFusionAdapter(preferred_model=heavy_glm, use_fusion=False, force_ollama=True)
    assert adapter_explicit.active_model == heavy_glm

    # RFCHUNT_OLLAMA_MODEL override honored when preferred is auto/gemma2:2b
    monkeypatch.setenv("RFCHUNT_OLLAMA_MODEL", gemma12)
    adapter_env = ModelFusionAdapter(preferred_model="auto", use_fusion=False, force_ollama=True)
    assert adapter_env.active_model == gemma12
    monkeypatch.delenv("RFCHUNT_OLLAMA_MODEL", raising=False)

    # Panel on CPU-only excludes heavy GLM-4.7 (both primary panel and rescue)
    cpu_queried: list[str] = []
    adapter_panel_cpu = ModelFusionAdapter(preferred_model="auto", use_fusion=True, force_ollama=True)
    adapter_panel_cpu.free_vram_mb = 0.0
    monkeypatch.setattr(
        adapter_panel_cpu,
        "_query_ollama",
        lambda model, *_a, **_kw: (cpu_queried.append(model), [])[1],
    )
    adapter_panel_cpu._run_panel_fusion("sys", "prompt")
    assert cpu_queried
    assert heavy_glm not in cpu_queried
    assert compact_sec in cpu_queried

    # Panel on GPU (>= 14 GB VRAM) preserves full GLM-4.7 support
    gpu_queried: list[str] = []
    adapter_panel_gpu = ModelFusionAdapter(preferred_model=gemma12, use_fusion=True, force_ollama=True)
    adapter_panel_gpu.free_vram_mb = 16384.0
    monkeypatch.setattr(
        adapter_panel_gpu,
        "_query_ollama",
        lambda model, *_a, **_kw: (gpu_queried.append(model), [])[1],
    )
    adapter_panel_gpu._run_panel_fusion("sys", "prompt")
    assert heavy_glm in gpu_queried

    # 2. LocalDiffSecurityReviewer passes preferred_model="auto" (or RFCHUNT_OLLAMA_MODEL)
    repo = tmp_path / "diff_repo"
    repo.mkdir()
    (repo / "src").mkdir()
    (repo / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")
    monkeypatch.setattr(eo.shutil, "which", lambda cmd: "git" if cmd == "git" else None)
    monkeypatch.setattr(
        eo,
        "_run_safe_subprocess",
        lambda *_a, **_kw: SimpleNamespace(
            returncode=0,
            stdout="diff --git a/src/app.py b/src/app.py\n+eval(user_input)\n",
            stderr="",
        ),
    )
    seen_diff_models: list[str] = []
    monkeypatch.setattr(
        ModelFusionAdapter,
        "generate_json",
        lambda self, *_a, **_kw: (seen_diff_models.append(self.active_model), [])[1],
    )
    monkeypatch.setattr(eo, "_is_offline_or_test_env", lambda: False)
    monkeypatch.setenv("RFCHUNT_FORCE_OLLAMA", "1")
    eo.LocalDiffSecurityReviewer.run(str(repo), offline=False)
    assert seen_diff_models == [compact_sec]

    # 3. program_flag_orchestrator._probe_local_llm_focus
    seen_pfo_models: list[str] = []

    class _FakePfoResp:
        def __init__(self, body: dict, status: int = 200) -> None:
            self.status = status
            self._raw = json.dumps(body).encode("utf-8")

        def read(self) -> bytes:
            return self._raw

        def __enter__(self) -> "_FakePfoResp":
            return self

        def __exit__(self, *_a) -> None:
            return None

    def _fake_pfo_urlopen(req, timeout=None):
        url = str(getattr(req, "full_url", req))
        if url.endswith("/api/tags"):
            return _FakePfoResp({"models": [{"name": t} for t in installed_tags]})
        body = json.loads(req.data.decode("utf-8"))
        seen_pfo_models.append(body["model"])
        return _FakePfoResp({"response": json.dumps({"focus_surfaces": ["jwt_auth_parity"], "rationale": "ok"})})

    monkeypatch.setattr(pfo.urllib.request, "urlopen", _fake_pfo_urlopen)
    ok_pfo, _focus, _note = pfo._probe_local_llm_focus("acme", "python service")
    assert ok_pfo is True
    assert seen_pfo_models == [compact_sec]

    # 4. atlas_llm_evaluator._probe_ollama_model
    class _FakeHttpxClient:
        def __init__(self, *a, **kw) -> None:
            pass

        def __enter__(self) -> "_FakeHttpxClient":
            return self

        def __exit__(self, *_a) -> None:
            return None

        def get(self, url: str) -> SimpleNamespace:
            return SimpleNamespace(
                status_code=200,
                raise_for_status=lambda: None,
                json=lambda: {"models": [{"name": t} for t in installed_tags]},
            )

    monkeypatch.setattr(ale.httpx, "Client", _FakeHttpxClient)
    atlas_target = ale.LLMTargetAdapter(target="ollama")
    assert atlas_target._probe_ollama_model("http://127.0.0.1:11434") == compact_sec
    atlas_explicit = ale.LLMTargetAdapter(target="ollama", model=heavy_glm)
    assert atlas_explicit._probe_ollama_model("http://127.0.0.1:11434") == heavy_glm

    # 5. autoresearch_detector_ratchet._select_compact_ollama_model & propose_rule_mutation_ollama
    assert adr._select_compact_ollama_model(installed_tags) == compact_sec
    assert adr._select_compact_ollama_model(installed_tags, explicit_model=heavy_glm) == heavy_glm
    monkeypatch.setenv("RFCHUNT_OLLAMA_MODEL", gemma12)
    assert adr._select_compact_ollama_model(installed_tags) == gemma12
    monkeypatch.delenv("RFCHUNT_OLLAMA_MODEL", raising=False)


def test_gha_select_preferred_ollama_security_model_excludes_heavy_fallbacks_on_cpu_only(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from engine.gha_llm_verifier import select_preferred_ollama_security_model

    installed_tags = [
        "huihui_ai/glm-4.7-flash-abliterated:latest",
        "moondream:latest",
        "huihui_ai/foundation-sec-abliterated:8b",
        "hf.co/OBLITERATUS/Gemma-4-12B-OBLITERATED:Q4_K_M",
    ]
    heavy_glm = "huihui_ai/glm-4.7-flash-abliterated:latest"
    compact_sec = "huihui_ai/foundation-sec-abliterated:8b"
    gemma12 = "hf.co/OBLITERATUS/Gemma-4-12B-OBLITERATED:Q4_K_M"

    monkeypatch.delenv("RFCHUNT_FORCE_HEAVY_CPU_MODEL", raising=False)

    # 1. Explicit compact primary on CPU-only MUST exclude heavy GLM-4.7 from fallbacks
    pri_cpu_exp, fb_cpu_exp = select_preferred_ollama_security_model(
        installed_tags,
        explicit_model=compact_sec,
        free_ram_gb=32.0,
        free_vram_mb=0.0,
        prefer_compact_on_cpu=True,
    )
    assert pri_cpu_exp == compact_sec
    assert heavy_glm not in fb_cpu_exp
    assert fb_cpu_exp == [gemma12]

    # 2. Auto selection on CPU-only MUST exclude heavy GLM-4.7 from fallbacks
    pri_cpu_auto, fb_cpu_auto = select_preferred_ollama_security_model(
        installed_tags,
        free_ram_gb=32.0,
        free_vram_mb=0.0,
        prefer_compact_on_cpu=True,
    )
    assert pri_cpu_auto == compact_sec
    assert heavy_glm not in fb_cpu_auto
    assert fb_cpu_auto == [gemma12]

    # 3. GPU host preserves heavy GLM-4.7 in fallbacks
    pri_gpu, fb_gpu = select_preferred_ollama_security_model(
        installed_tags,
        explicit_model=compact_sec,
        free_ram_gb=32.0,
        free_vram_mb=16384.0,
        prefer_compact_on_cpu=True,
    )
    assert pri_gpu == compact_sec
    assert heavy_glm in fb_gpu

    # 4. RFCHUNT_FORCE_HEAVY_CPU_MODEL=1 preserves heavy GLM-4.7 in fallbacks
    monkeypatch.setenv("RFCHUNT_FORCE_HEAVY_CPU_MODEL", "1")
    pri_force, fb_force = select_preferred_ollama_security_model(
        installed_tags,
        explicit_model=compact_sec,
        free_ram_gb=32.0,
        free_vram_mb=0.0,
        prefer_compact_on_cpu=True,
    )
    assert pri_force == compact_sec
    assert heavy_glm in fb_force


def test_verify_gha_findings_with_llm_skips_workflows_for_prod_and_filters_gha_workflows(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from engine import gha_llm_verifier as glv
    from engine.ensemble_orchestrator import EngineFinding
    from engine.ollama_concurrency_guard import OllamaConcurrencyGuard

    wf_dir = tmp_path / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    for name in ("ci.yml", "release.yml", "lint.yml", "docs.yml", "nightly.yml"):
        (wf_dir / name).write_text(f"name: {name}\non: push\njobs:\n  job_{name[:-4]}:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo WORKFLOW_MARKER_{name}\n", encoding="utf-8")
    (wf_dir / "deploy.yml").write_text(
        "name: deploy\non: pull_request_target\njobs:\n  deploy:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo DEPLOY_TARGET_MARKER\n",
        encoding="utf-8",
    )

    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "auth.py").write_text(
        "def verify_token(tok: str) -> bool:\n"
        "    # PROD_SNIPPET_MARKER_LINE\n"
        "    return tok == 'secret'\n",
        encoding="utf-8",
    )

    captured_calls: list[tuple[str, str]] = []

    monkeypatch.setattr(
        glv,
        "resolve_gha_llm_backend",
        lambda **_kw: glv.GhaLlmResolution(
            backend="ollama",
            status="ready",
            model="huihui_ai/foundation-sec-abliterated:8b",
            endpoint="http://127.0.0.1:11434",
            available_models=["huihui_ai/foundation-sec-abliterated:8b"],
        ),
    )

    def _fake_chat(_ep, _model, sys_prompt, user_prompt, **_kw) -> str:
        captured_calls.append((sys_prompt, user_prompt))
        return json.dumps({"findings": []})

    monkeypatch.setattr(glv, "_call_ollama_chat", _fake_chat)
    guard = OllamaConcurrencyGuard(lock_path=tmp_path / "gha_prompt.lock")

    # 1. Production finding -> _PROD_LLM_SYSTEM_PROMPT, zero workflow YAML, includes sanitized src/auth.py snippet
    prod_finding = EngineFinding(
        engine="semgrep",
        rule_id="PY-AUTH-1",
        title="Hardcoded token comparison",
        severity="HIGH",
        file_path="src/auth.py",
        line=2,
        cwe="CWE-798",
        summary="Token compared literally.",
    )
    glv.verify_gha_findings_with_llm(tmp_path, [prod_finding], guard=guard)
    assert len(captured_calls) == 1
    sys_p, usr_p = captured_calls[-1]
    assert sys_p == glv._PROD_LLM_SYSTEM_PROMPT
    assert "WORKFLOW_MARKER_" not in usr_p
    assert "DEPLOY_TARGET_MARKER" not in usr_p
    assert "PROD_SNIPPET_MARKER_LINE" in usr_p
    assert "src/auth.py" in usr_p

    # 2. GHA finding referencing .github/workflows/deploy.yml -> injects ONLY deploy.yml (not the 5 unrelated workflows)
    gha_finding = EngineFinding(
        engine="zizmor",
        rule_id="GHA-PWN",
        title="Untrusted PR trigger",
        severity="HIGH",
        file_path=".github/workflows/deploy.yml",
        line=2,
        cwe="CWE-94",
        summary="pull_request_target checkout",
        metadata={"gha_class": "pwn_request"},
    )
    glv.verify_gha_findings_with_llm(tmp_path, [gha_finding], guard=guard)
    assert len(captured_calls) == 2
    sys_g, usr_g = captured_calls[-1]
    assert sys_g == glv._GHA_LLM_SYSTEM_PROMPT
    assert "DEPLOY_TARGET_MARKER" in usr_g
    assert "WORKFLOW_MARKER_ci.yml" not in usr_g
    assert "WORKFLOW_MARKER_nightly.yml" not in usr_g

    # 3. static_findings=[] -> backward-compatible workflow discovery still injects .github/workflows/*.yml
    glv.verify_gha_findings_with_llm(tmp_path, [], guard=guard)
    assert len(captured_calls) == 3
    sys_e, usr_e = captured_calls[-1]
    assert sys_e == glv._GHA_LLM_SYSTEM_PROMPT
    assert "WORKFLOW_MARKER_ci.yml" in usr_e
    assert "DEPLOY_TARGET_MARKER" in usr_e


def test_gha_call_ollama_chat_uses_structured_verdict_schema_and_batch_num_predict(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import httpx
    from engine import gha_llm_verifier as glv
    from engine.ensemble_orchestrator import EngineFinding
    from engine.ollama_concurrency_guard import OllamaConcurrencyGuard

    posted_payloads: list[dict] = []

    class _FakeResp:
        status_code = 200
        text = ""

        def json(self) -> dict:
            return {
                "message": {
                    "content": json.dumps(
                        {
                            "verdicts": [
                                {
                                    "gha_class": "",
                                    "file_path": "src/auth.py",
                                    "line": 2,
                                    "confirmed": True,
                                    "confidence": 0.9,
                                    "severity": "HIGH",
                                    "false_positive_reason": "",
                                    "attack_chain_steps": ["input", "cmp"],
                                    "recommended_fix": "use hmac.compare_digest",
                                }
                            ],
                            "attack_chains": [],
                        }
                    )
                }
            }

    def _fake_post(url: str, json=None, timeout=None):  # noqa: A002
        posted_payloads.append(dict(json or {}))
        return _FakeResp()

    monkeypatch.setattr(httpx, "post", _fake_post)
    monkeypatch.delattr(httpx, "stream", raising=False)
    guard = OllamaConcurrencyGuard(lock_path=tmp_path / "gha_schema.lock")

    # 1. Direct _call_ollama_chat uses structured verdict JSON schema and default num_predict=512
    raw_out = glv._call_ollama_chat(
        "http://127.0.0.1:11434",
        "huihui_ai/foundation-sec-abliterated:8b",
        glv._PROD_LLM_SYSTEM_PROMPT,
        "test prompt",
        guard=guard,
    )
    assert posted_payloads[-1]["format"] == glv._GHA_VERDICT_JSON_SCHEMA
    assert posted_payloads[-1]["options"]["num_predict"] == 512
    assert json.loads(raw_out)["verdicts"][0]["confirmed"] is True

    # 2. verify_gha_findings_with_llm passes num_predict=384 for single-finding batches and parses verdicts
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "auth.py").write_text("def verify(t):\n    return t == 'x'\n", encoding="utf-8")
    monkeypatch.setattr(
        glv,
        "resolve_gha_llm_backend",
        lambda **_kw: glv.GhaLlmResolution(
            backend="ollama",
            status="ready",
            model="huihui_ai/foundation-sec-abliterated:8b",
            endpoint="http://127.0.0.1:11434",
            available_models=["huihui_ai/foundation-sec-abliterated:8b"],
        ),
    )
    findings, tele = glv.verify_gha_findings_with_llm(
        tmp_path,
        [
            EngineFinding(
                engine="semgrep",
                rule_id="PY-AUTH-1",
                title="Hardcoded secret",
                severity="HIGH",
                file_path="src/auth.py",
                line=2,
                cwe="CWE-798",
                summary="Literal comparison",
            )
        ],
        guard=guard,
    )
    assert tele["status"] == "completed"
    assert posted_payloads[-1]["format"] == glv._GHA_VERDICT_JSON_SCHEMA
    assert posted_payloads[-1]["options"]["num_predict"] == 384
    assert len(findings) == 1
    assert findings[0].file_path == "src/auth.py"

    # 3. Larger batch (>2 findings) uses num_predict=768
    batch_findings = [
        EngineFinding(
            engine="semgrep",
            rule_id=f"PY-AUTH-{i}",
            title="Hardcoded secret",
            severity="HIGH",
            file_path="src/auth.py",
            line=i,
            cwe="CWE-798",
            summary="Literal comparison",
        )
        for i in range(1, 4)
    ]
    glv.verify_gha_findings_with_llm(tmp_path, batch_findings, guard=guard)
    assert posted_payloads[-1]["options"]["num_predict"] == 768

