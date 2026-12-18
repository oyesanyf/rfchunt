from __future__ import annotations

import concurrent.futures
import http.server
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
