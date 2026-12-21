"""Regression tests for PoEContainerVerifier import/ranking/budget, ensemble deadline enforcement, and supervisor retry timeout."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any
import time

import pytest


def test_poe_container_verifier_alias_and_fast_escalator_invocation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from engine import poe_container_verifier as pcv
    from engine.epistemic_state import EpistemicStatus
    from engine.fast_poe_escalator import escalate_candidates_fast

    assert pcv.PoEContainerVerifier is pcv.ContainerPOEVerifier

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "vuln_paths.py").write_text(
        "import os\n"
        "def resolve_sandbox_path(root_dir, user_path):\n"
        "    return os.path.join(root_dir, user_path)\n",
        encoding="utf-8",
    )

    # Force local isolated sandbox fallback (no Docker CLI needed in unit test)
    monkeypatch.setattr(pcv.ContainerPOEVerifier, "resolve_docker_bin", lambda self: None)

    cand: dict[str, Any] = {
        "finding_id": "F-PATH-1",
        "rule_id": "TB-PATH-UNCONFINED",
        "title": "Unconfined path join in vuln_paths.py",
        "severity": "HIGH",
        "cwe": "CWE-22",
        "file_path": "vuln_paths.py",
        "function_name": "resolve_sandbox_path",
        "scanner": "SemgrepOSS",
        "evidence_lane": "DETERMINISTIC_STATIC",
        "poe_level": 1,
        "epistemic_status": EpistemicStatus.UNRESOLVED.value,
    }

    rep = escalate_candidates_fast(
        [cand],
        repo_path=repo,
        scan_profile="hackerone",
        max_candidates=4,
        time_budget_sec=30.0,
        enable_proof_oracle=False,
        enable_behavioral_reproducer=False,
        enable_evidence_ladder=False,
    )
    assert rep.status == "completed"
    assert rep.poe_sandbox_checked_count > 0
    assert rep.promoted_runtime_count == 1
    assert cand["epistemic_status"] == EpistemicStatus.PROVEN_RUNTIME.value
    assert cand["poc_verified_runtime"] is True


def test_stage3_poe_escalation_filters_lockfiles_and_ranks_corroborated_prod_first(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from engine import fast_poe_escalator as fpe
    from scripts import autonomous_hunt as ah

    t_out = tmp_path / "target_out"
    (t_out / "ensemble_audit").mkdir(parents=True)

    # Deliberately place low-signal lockfile Lean framing witnesses, workflow hygiene, and
    # abstract Lean witnesses BEFORE real corroborated production vulnerabilities.
    clusters = [
        {
            "cluster_id": "C-LOCK-1",
            "title": "Lean 4 http_framing counterexample on go.mod",
            "severity": "CRITICAL",
            "file_path": "go.mod",
            "line": 1,
            "cwe_family": "CWE-444",
            "disposition": "SINGLE_ENGINE_LEAD",
            "engines": ["lean4"],
            "member_findings": [{"rule_id": "LEAN-HTTP-FRAMING", "engine": "lean4"}],
        },
        {
            "cluster_id": "C-LOCK-2",
            "title": "Lean 4 differential_witness on pnpm-lock.yaml",
            "severity": "HIGH",
            "file_path": "pnpm-lock.yaml",
            "line": 1,
            "cwe_family": "CWE-444",
            "disposition": "SINGLE_ENGINE_LEAD",
            "engines": ["lean4"],
            "member_findings": [{"rule_id": "LEAN-DIFF-WITNESS", "engine": "lean4"}],
        },
        {
            "cluster_id": "C-WF-HYG",
            "title": "Workflow action missing @ref pin in release.yml",
            "severity": "HIGH",
            "file_path": ".github/workflows/release.yml",
            "line": 12,
            "cwe_family": "CWE-829",
            "disposition": "SINGLE_ENGINE_LEAD",
            "engines": ["zizmor"],
            "member_findings": [{"rule_id": "", "engine": "zizmor"}],
        },
        {
            "cluster_id": "C-LEAN-PROD",
            "title": "Lean 4 http_framing witness in proxy.go",
            "severity": "CRITICAL",
            "file_path": "pkg/proxy.go",
            "line": 44,
            "cwe_family": "CWE-444",
            "disposition": "SINGLE_ENGINE_LEAD",
            "engines": ["lean4"],
            "member_findings": [{"rule_id": "LEAN-HTTP-FRAMING", "engine": "lean4"}],
        },
        {
            "cluster_id": "C-SINGLE-HIGH",
            "title": "Potential SSRF in webhook client",
            "severity": "HIGH",
            "file_path": "src/webhook.py",
            "line": 31,
            "cwe_family": "CWE-918",
            "disposition": "SINGLE_ENGINE_LEAD",
            "engines": ["semgrep"],
            "member_findings": [{"rule_id": "PY-SSRF-1", "engine": "semgrep"}],
        },
        {
            "cluster_id": "C-CORR-CRIT",
            "title": "Corroborated command injection in runner.py",
            "severity": "CRITICAL",
            "file_path": "src/runner.py",
            "line": 88,
            "cwe_family": "CWE-78",
            "disposition": "ENSEMBLE_CORROBORATED_STATIC",
            "engines": ["semgrep", "mantis", "bandit"],
            "member_findings": [{"rule_id": "CMD-INJ-001", "engine": "semgrep"}],
        },
    ]
    (t_out / "ensemble_audit" / "ensemble_report.json").write_text(
        json.dumps({"clusters": clusters}),
        encoding="utf-8",
    )

    captured: dict[str, Any] = {}

    def _fake_escalate(candidates: list[dict[str, Any]], **kwargs: Any) -> Any:
        captured["candidates"] = list(candidates)
        captured["kwargs"] = dict(kwargs)
        return SimpleNamespace(
            to_dict=lambda: {
                "status": "completed",
                "evaluated_count": len(candidates),
                "promoted_runtime_count": 0,
                "refuted_fp_count": 0,
            }
        )

    monkeypatch.setattr(fpe, "escalate_candidates_fast", _fake_escalate)
    rep = ah._run_stage3_poe_escalation(t_out, target_dir=tmp_path, env={})
    assert rep["status"] == "completed"

    cands = captured["candidates"]
    files_ordered = [c["file_path"] for c in cands]
    # Lockfiles and workflow hygiene must be filtered out
    assert "go.mod" not in files_ordered
    assert "pnpm-lock.yaml" not in files_ordered
    assert ".github/workflows/release.yml" not in files_ordered
    # Corroborated CRITICAL production finding must rank ahead of single-engine and Lean witnesses
    assert files_ordered == ["src/runner.py", "src/webhook.py", "pkg/proxy.go"]
    # Default max_candidates=10 and unbounded zero-timeout time_budget_sec=None
    assert captured["kwargs"]["max_candidates"] == 10
    assert captured["kwargs"]["time_budget_sec"] is None

    # Explicit positive override via argument or env remains honored
    captured.clear()
    rep_ov = ah._run_stage3_poe_escalation(t_out, target_dir=tmp_path, env={"RFCHUNT_STAGE3_POE_BUDGET_SEC": "45"})
    assert rep_ov["status"] == "completed"
    assert captured["kwargs"]["time_budget_sec"] == 45.0


def test_run_unified_all_scans_skips_stage2_and_stage3_when_deadline_exhausted(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from engine import dual_graph_engine, mantis_integrator, prompt_smuggling_synthesizer

    repo = tmp_path / "mini_repo"
    repo.mkdir()
    (repo / "app.py").write_text("def ok():\n    return 1\n", encoding="utf-8")
    out_dir = tmp_path / "unified_out"

    # Simulate immediate deadline expiry after t0 is captured
    tick = {"n": 0}

    def _advancing_monotonic() -> float:
        tick["n"] += 1
        return 1000.0 if tick["n"] == 1 else 2000.0

    monkeypatch.setattr(mantis_integrator.time, "monotonic", _advancing_monotonic)

    def _forbid_smuggle(*_a: Any, **_kw: Any) -> Any:
        raise AssertionError("PromptSmugglingSynthesizer must be skipped when deadline is exhausted")

    def _forbid_artex_cycle(*_a: Any, **_kw: Any) -> Any:
        raise AssertionError("DualGraphAttackEngine.run_attack_chain_cycle must be skipped when deadline is exhausted")

    monkeypatch.setattr(
        prompt_smuggling_synthesizer.PromptSmugglingSynthesizer,
        "synthesize_probes_for_endpoint",
        _forbid_smuggle,
    )
    monkeypatch.setattr(
        dual_graph_engine.DualGraphAttackEngine,
        "run_attack_chain_cycle",
        _forbid_artex_cycle,
    )

    res = mantis_integrator.run_unified_all_scans(
        str(repo),
        reports_dir=str(out_dir),
        use_fusion=False,
        enable_external_scanners=False,
        enable_verification_inversion=False,
        enable_arxiv_detect=False,
        enable_last30days_skills=False,
        enable_preflight=False,
        enable_phi_scan=False,
        enable_pe_audit=False,
        enable_ensemble=False,
        enable_rea=False,
        enable_h2_desync=False,
        enable_droid_llm_hunter=False,
        enable_pqc_cbom=False,
        enable_har_hunt=False,
        enable_exhaustive_local=False,
        _skip_pre_hunt_rl_sync=True,
        max_duration_sec=1.0,
    )
    assert isinstance(res, dict)
    assert res["engines"]["prompt_smuggling"]["status"] == "skipped_budget_exhausted"
    assert res["engines"]["artex_dual_graph"]["status"] == "skipped_budget_exhausted"


def test_ensemble_orchestrator_run_enforces_deadline_for_llm_and_lean_and_exports_report(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from engine import ensemble_orchestrator as eo
    from engine import gha_llm_verifier, lean_formal_verifier

    repo = tmp_path / "wf_repo"
    (repo / ".github" / "workflows").mkdir(parents=True)
    (repo / ".github" / "workflows" / "ci.yml").write_text(
        "name: CI\non: [push]\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "ens_out"

    seen_deadlines: list[Any] = []
    orig_exhaustive = eo.EnsembleOrchestrator.run_exhaustive_local_engines

    def _spy_exhaustive(repo_path: Any, **kwargs: Any) -> Any:
        seen_deadlines.append(kwargs.get("deadline"))
        # Force remaining time < 15.0s for gha_llm check
        kwargs["deadline"] = time.monotonic() + 0.001
        return orig_exhaustive(repo_path, **kwargs)

    monkeypatch.setattr(eo.EnsembleOrchestrator, "run_exhaustive_local_engines", staticmethod(_spy_exhaustive))
    monkeypatch.setattr(
        gha_llm_verifier,
        "verify_gha_findings_with_llm",
        lambda *_a, **_kw: (_ for _ in ()).throw(AssertionError("LLM verifier must be skipped when < 15s left")),
    )
    monkeypatch.setattr(
        lean_formal_verifier,
        "evaluate_lean_domains",
        lambda *_a, **_kw: (_ for _ in ()).throw(AssertionError("Native Lean CLI must be skipped when deadline expired")),
    )

    orch = eo.EnsembleOrchestrator(
        reports_dir=str(out_dir),
        embedded=False,
        exhaustive_default=True,
        enable_llm_verify=True,
        no_external_scanners=True,
        enable_stride=False,
    )
    rep = orch.run(
        repo,
        out_dir=out_dir,
        refresh_stix=False,
        max_duration_sec=0.001,
    )
    assert rep is not None
    assert len(seen_deadlines) == 1 and seen_deadlines[0] is not None
    assert orch.last_telemetry["gha_llm"]["status"] == "skipped_budget_exhausted"
    assert orch.last_telemetry["llm_status"] == "skipped_budget_exhausted"
    assert (out_dir / "ensemble_report.json").is_file()
    assert (out_dir / "ensemble_findings.sarif").is_file()


def test_compute_isolated_worker_timeout_accounts_for_ensemble_retries(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from scripts import autonomous_hunt as ah

    monkeypatch.delenv("RFCHUNT_STAGE3_ENSEMBLE_RETRIES", raising=False)

    ns_unbounded = SimpleNamespace(max_repos=2, ensemble_timeout_sec=None, step_timeout_sec=None)
    assert ah.compute_isolated_worker_timeout_sec(ns_unbounded) is None

    ns_default = SimpleNamespace(max_repos=2, ensemble_timeout_sec=None, step_timeout_sec=600.0)
    assert ah.compute_isolated_worker_timeout_sec(ns_default) == 12300.0

    ns_zero = SimpleNamespace(
        max_repos=2, ensemble_timeout_sec=None, step_timeout_sec=600.0, ensemble_retries=0
    )
    assert ah.compute_isolated_worker_timeout_sec(ns_zero) == 6900.0

    ns_min = SimpleNamespace(max_repos=1, ensemble_timeout_sec=60.0, step_timeout_sec=60.0, ensemble_retries=0)
    assert ah.compute_isolated_worker_timeout_sec(ns_min) == 3600.0

    ns_max = SimpleNamespace(max_repos=10, ensemble_timeout_sec=3600.0, step_timeout_sec=1800.0, ensemble_retries=1)
    assert ah.compute_isolated_worker_timeout_sec(ns_max) == 21600.0


def test_extract_harness_code_from_llm_handles_think_unclosed_fences_prose_and_nested_quotes() -> None:
    import ast
    from engine.poe_container_verifier import (
        _attempt_deterministic_python_syntax_repair,
        _extract_harness_code_from_llm,
        validate_generated_harness_safety,
    )

    # 1. Closed <think>...</think> + closed fence
    raw1 = "<think>let me reason about setup.py</think>\n```python\nimport json\nprint('JSON: ' + json.dumps({'reproduced': True}))\n```\n"
    ex1 = _extract_harness_code_from_llm(raw1)
    assert ex1.startswith("import json")
    assert "<think>" not in ex1
    assert "```" not in ex1

    # 2. Unclosed <think> + unclosed ```python fence truncated at EOF
    raw2 = "<think>still thinking...\n```python\nimport sys\nprint('JSON: {\"reproduced\": false}')\n"
    ex2 = _extract_harness_code_from_llm(raw2)
    assert ex2.startswith("import sys")
    assert "<think>" not in ex2
    assert "```" not in ex2

    # 3. Leading non-code prose + trailing backticks + nested-quote `print("JSON: {...}")`
    raw3 = (
        "Here is a minimal offline test script:\n\n"
        "import os\n"
        "val = 'ok'\n"
        'print("JSON: {"reproduced": True, "guard_blocked": False, "evidence": "ok"}")\n'
        "```\n"
    )
    ex3 = _extract_harness_code_from_llm(raw3)
    assert "Here is a minimal" not in ex3
    assert "```" not in ex3
    ast.parse(ex3)
    ok3, viols3 = validate_generated_harness_safety(ex3, language="python")
    assert ok3 is True, f"Unexpected violations: {viols3}"

    # 4. Truncated trailing fragment repaired deterministically
    truncated = (
        "import json\n"
        'print("JSON: " + json.dumps({"reproduced": True, "guard_blocked": False, "evidence": "ok"}))\n'
        'extra = "unterminated string literal\n'
    )
    rep = _attempt_deterministic_python_syntax_repair(truncated)
    ast.parse(rep)


def test_synthesize_safe_unit_reproducer_num_predict_prompt_repair_and_dedup(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import ast
    from engine import poe_container_verifier as pcv

    repo = tmp_path / "chiavdf_like"
    repo.mkdir()
    (repo / "setup.py").write_text(
        "def build_ext(arg):\n    return str(arg)\n",
        encoding="utf-8",
    )

    chat_requests: list[dict[str, Any]] = []

    class _FakeResp:
        def __init__(self, body: dict[str, Any]) -> None:
            self._raw = json.dumps(body).encode("utf-8")

        def read(self) -> bytes:
            return self._raw

        def __enter__(self) -> "_FakeResp":
            return self

        def __exit__(self, *_a: Any) -> None:
            return None

    class _FakeOpener:
        def open(self, req: Any, timeout: Any = None) -> _FakeResp:
            url = str(getattr(req, "full_url", req))
            if url.endswith("/api/tags"):
                return _FakeResp({"models": [{"name": "huihui_ai/foundation-sec-abliterated:8b"}]})
            body = json.loads(req.data.decode("utf-8"))
            chat_requests.append(body)
            return _FakeResp(
                {
                    "message": {
                        "content": (
                            "<think>checking setup.py</think>\n"
                            "```python\n"
                            "import setup\n"
                            "res = setup.build_ext('canary')\n"
                            'print("JSON: {"reproduced": True, "guard_blocked": False, "evidence": "canary"}")\n'
                        )
                    }
                }
            )

    monkeypatch.setattr(pcv.urllib_request, "build_opener", lambda *_a, **_kw: _FakeOpener())
    with pcv._LLM_SYNTHESIS_LOCK:
        pcv._LLM_SYNTHESIS_CACHE.clear()

    finding = {
        "finding_id": "F-SETUP-1",
        "rule_id": "PY-SETUP-TEST",
        "file_path": "setup.py",
        "line": 1,
        "function_name": "build_ext",
        "cwe": "CWE-20",
        "title": "Unchecked arg in build_ext",
    }

    res1 = pcv.synthesize_safe_unit_reproducer(
        finding,
        repo_path=repo,
        ollama_endpoint="http://127.0.0.1:11434",
        allow_non_production=True,
    )
    assert res1 is not None
    lang1, script1, meta1 = res1
    assert lang1 == "python"
    ast.parse(script1)
    assert len(chat_requests) == 1
    assert chat_requests[0]["options"]["num_predict"] == 384
    assert "json.dumps(" in chat_requests[0]["messages"][0]["content"]
    assert meta1["llm_model"] == "huihui_ai/foundation-sec-abliterated:8b"

    # Repeat call for exact same (repo_root, rel_file, line_no, rule_id) must be deduplicated
    finding_dup = dict(finding, finding_id="F-SETUP-2")
    res2 = pcv.synthesize_safe_unit_reproducer(
        finding_dup,
        repo_path=repo,
        ollama_endpoint="http://127.0.0.1:11434",
        allow_non_production=True,
    )
    assert res2 is not None
    assert res2[1] == script1
    assert len(chat_requests) == 1

    # Different rule_id triggers a fresh synthesis call
    finding_diff = dict(finding, finding_id="F-SETUP-3", rule_id="PY-SETUP-OTHER")
    res3 = pcv.synthesize_safe_unit_reproducer(
        finding_diff,
        repo_path=repo,
        ollama_endpoint="http://127.0.0.1:11434",
        allow_non_production=True,
    )
    assert res3 is not None
    assert len(chat_requests) == 2


def test_is_non_production_synthesis_path_skips_fuzz_test_vendor_with_zero_ollama_calls(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from engine import poe_container_verifier as pcv

    # Non-production paths must be skipped
    for bad_rel in (
        "vendors/lib/helper.py",
        "tests/unit/test_auth.py",
        "clvm-fuzzing/benchmark-clvm-fuzzer.py",
        "tools/generate-keccak-tests.py",
        "benchmarks/perf_suite.py",
        "examples/demo_client.py",
        "documents/spec.py",
        "op-tests/runner.py",
        "setup.py",
        "conftest.py",
        "noxfile.py",
        "sdk_example/main.py",
        "api-examples/call.py",
        "unit-tests/helper.py",
        "unit_tests/helper.py",
    ):
        assert pcv._is_non_production_synthesis_path(bad_rel) is True, bad_rel

    # Production paths must be allowed
    for prod_rel in (
        "src/auth.py",
        "packages/gui/src/electron/preloadDialog.ts",
        "src/server.py",
    ):
        assert pcv._is_non_production_synthesis_path(prod_rel) is False, prod_rel

    repo = tmp_path / "clvm_like"
    for bad_rel in (
        "vendors/helper.py",
        "tests/test_sample.py",
        "clvm-fuzzing/benchmark-clvm-fuzzer.py",
        "tools/generate-keccak-tests.py",
        "documents/guide.py",
        "op-tests/case.py",
        "setup.py",
        "conftest.py",
        "noxfile.py",
        "foo_example/demo.py",
        "bar-tests/helper.py",
    ):
        p = repo / bad_rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("def run():\n    return 1\n", encoding="utf-8")

    def _forbid_ollama(*_a: Any, **_kw: Any) -> Any:
        raise AssertionError("Ollama must NOT be called for non-production paths")

    monkeypatch.setattr(pcv.urllib_request, "build_opener", _forbid_ollama)
    with pcv._LLM_SYNTHESIS_LOCK:
        pcv._LLM_SYNTHESIS_CACHE.clear()

    for bad_rel in (
        "vendors/helper.py",
        "tests/test_sample.py",
        "clvm-fuzzing/benchmark-clvm-fuzzer.py",
        "tools/generate-keccak-tests.py",
        "documents/guide.py",
        "op-tests/case.py",
        "setup.py",
        "conftest.py",
        "noxfile.py",
        "foo_example/demo.py",
        "bar-tests/helper.py",
    ):
        out = pcv.synthesize_safe_unit_reproducer(
            {"file_path": bad_rel, "line": 1, "rule_id": "R-NONPROD"},
            repo_path=repo,
            ollama_endpoint="http://127.0.0.1:11434",
        )
        assert out is None


def test_synthesize_safe_unit_reproducer_enforces_json_schema_and_spec_from_file_location(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import ast
    from engine import poe_container_verifier as pcv

    repo = tmp_path / "hyphen_repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "my-handler.py").write_text(
        "def handle(x):\n    return str(x)\n",
        encoding="utf-8",
    )

    chat_requests: list[dict[str, Any]] = []

    class _FakeResp:
        def __init__(self, body: dict[str, Any]) -> None:
            self._raw = json.dumps(body).encode("utf-8")

        def read(self) -> bytes:
            return self._raw

        def __enter__(self) -> "_FakeResp":
            return self

        def __exit__(self, *_a: Any) -> None:
            return None

    class _FakeOpener:
        def open(self, req: Any, timeout: Any = None) -> _FakeResp:
            url = str(getattr(req, "full_url", req))
            if url.endswith("/api/tags"):
                return _FakeResp({"models": [{"name": "huihui_ai/foundation-sec-abliterated:8b"}]})
            body = json.loads(req.data.decode("utf-8"))
            chat_requests.append(body)
            script_src = (
                "import importlib.util, json, os\n"
                'p = os.path.join(os.environ.get("RFCHUNT_POE_WORKSPACE", "."), "src/my-handler.py")\n'
                'spec = importlib.util.spec_from_file_location("target", p)\n'
                "mod = importlib.util.module_from_spec(spec)\n"
                "spec.loader.exec_module(mod)\n"
                'res = mod.handle("canary")\n'
                'print("JSON: " + json.dumps({"reproduced": True, "guard_blocked": False, "evidence": res}))\n'
            )
            return _FakeResp({"message": {"content": json.dumps({"script": script_src})}})

    monkeypatch.setattr(pcv.urllib_request, "build_opener", lambda *_a, **_kw: _FakeOpener())
    with pcv._LLM_SYNTHESIS_LOCK:
        pcv._LLM_SYNTHESIS_CACHE.clear()

    res = pcv.synthesize_safe_unit_reproducer(
        {"file_path": "src/my-handler.py", "line": 1, "rule_id": "R-HYPHEN", "function_name": "handle"},
        repo_path=repo,
        ollama_endpoint="http://127.0.0.1:11434",
    )
    assert res is not None
    lang, script, _meta = res
    assert lang == "python"
    ast.parse(script)
    assert "importlib.util.spec_from_file_location" in script
    assert len(chat_requests) == 1
    req_body = chat_requests[0]
    assert req_body["format"] == {
        "type": "object",
        "properties": {"script": {"type": "string"}},
        "required": ["script"],
    }
    assert req_body["options"]["num_predict"] == 384
    sys_msg = req_body["messages"][0]["content"]
    assert "importlib.util.spec_from_file_location" in sys_msg
    assert "One statement per line, no conversational text, no semicolons" in sys_msg
    assert "try:" in sys_msg and "except Exception as exc:" in sys_msg


def test_attempt_deterministic_python_syntax_repair_indents_body_and_rejects_missing_json_marker(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import ast
    from engine import poe_container_verifier as pcv

    # 1. Repair `expected an indented block` right after a `:` header
    unindented = (
        "import json\n"
        "def run_check():\n"
        'print("JSON: " + json.dumps({"reproduced": True, "guard_blocked": False, "evidence": "ok"}))\n'
        "run_check()\n"
    )
    repaired = pcv._attempt_deterministic_python_syntax_repair(unindented)
    ast.parse(repaired)
    assert "    print(" in repaired

    # 2. Reject degenerate no-op script missing `"JSON:"` marker
    repo = tmp_path / "noop_repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "worker.py").write_text("def work(x):\n    return x\n", encoding="utf-8")

    class _FakeResp:
        def __init__(self, body: dict[str, Any]) -> None:
            self._raw = json.dumps(body).encode("utf-8")

        def read(self) -> bytes:
            return self._raw

        def __enter__(self) -> "_FakeResp":
            return self

        def __exit__(self, *_a: Any) -> None:
            return None

    class _FakeOpener:
        def open(self, req: Any, timeout: Any = None) -> _FakeResp:
            url = str(getattr(req, "full_url", req))
            if url.endswith("/api/tags"):
                return _FakeResp({"models": [{"name": "huihui_ai/foundation-sec-abliterated:8b"}]})
            return _FakeResp({"message": {"content": json.dumps({"script": "print('hello')"})}})

    monkeypatch.setattr(pcv.urllib_request, "build_opener", lambda *_a, **_kw: _FakeOpener())
    with pcv._LLM_SYNTHESIS_LOCK:
        pcv._LLM_SYNTHESIS_CACHE.clear()

    res = pcv.synthesize_safe_unit_reproducer(
        {"file_path": "src/worker.py", "line": 1, "rule_id": "R-NOOP"},
        repo_path=repo,
        ollama_endpoint="http://127.0.0.1:11434",
    )
    assert res is None

    # 3. Skip bump-version.py and generate_type_stubs.py as non-production paths
    assert pcv._is_non_production_synthesis_path("scripts/bump-version.py") is True
    assert pcv._is_non_production_synthesis_path("bump_version.py") is True
    assert pcv._is_non_production_synthesis_path("tools/generate_type_stubs.py") is True
    assert pcv._is_non_production_synthesis_path("generator-tests/case1.py") is True

    # 4. Recover truncated JSON {"script": "..."} including trailing lone backslash cleanly
    truncated_json = (
        '{\n  "script": "import json\\n'
        'res = \\"ok\\"\\n'
        'print(\\"JSON: \\" + json.dumps({\\"reproduced\\": True, \\"guard_blocked\\": False, \\"evidence\\": res}))\\n\\'
    )
    extracted = pcv._extract_harness_code_from_llm(truncated_json)
    assert extracted.startswith("import json")
    assert '"script"' not in extracted
    repaired_trunc = pcv._attempt_deterministic_python_syntax_repair(extracted)
    ast.parse(repaired_trunc)


def test_simulator_skip_static_secret_skip_and_tight_requests_regex(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from engine import poe_container_verifier as pcv

    repo = tmp_path / "chia_sim_repo"
    (repo / "chia" / "simulator").mkdir(parents=True)
    (repo / "chia" / "simulator" / "ssl_certs_1.py").write_text("KEY = 'pem'\n", encoding="utf-8")
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "creds.py").write_text("PEM = '-----BEGIN PRIVATE KEY-----'\n", encoding="utf-8")

    def _boom_opener(*_a: Any, **_kw: Any) -> Any:
        raise AssertionError("Ollama must NOT be called for simulator paths or static secret findings")

    monkeypatch.setattr(pcv.urllib_request, "build_opener", _boom_opener)
    with pcv._LLM_SYNTHESIS_LOCK:
        pcv._LLM_SYNTHESIS_CACHE.clear()

    # 1. simulator/mock/build_scripts/.github scripts paths skip LLM synthesis with zero Ollama calls
    assert pcv._is_non_production_synthesis_path("chia/simulator/ssl_certs_1.py") is True
    assert pcv._is_non_production_synthesis_path("src/mocks/cert_fixture.py") is True
    assert pcv._is_non_production_synthesis_path("build_scripts/check_dependency_artifacts.py") is True
    assert pcv._is_non_production_synthesis_path(".github/scripts/dcr_fetch.py") is True
    assert pcv._is_non_production_synthesis_path("installhelper.py") is True
    assert pcv._is_non_production_synthesis_path("poetry-check.py") is True
    assert pcv.synthesize_safe_unit_reproducer(
        {"file_path": "chia/simulator/ssl_certs_1.py", "line": 1, "rule_id": "R1"},
        repo_path=repo,
        ollama_endpoint="http://127.0.0.1:11434",
    ) is None

    # 2. Static PEM/secret/PHI findings skip LLM synthesis with zero Ollama calls
    assert pcv.synthesize_safe_unit_reproducer(
        {
            "file_path": "src/creds.py",
            "line": 1,
            "rule_id": "GEN-SECRET",
            "title": "Exposed PEM Private Key Header",
        },
        repo_path=repo,
        ollama_endpoint="http://127.0.0.1:11434",
    ) is None
    assert pcv.synthesize_safe_unit_reproducer(
        {"file_path": "src/creds.py", "line": 1, "rule_id": "PEM-001", "title": "Private key"},
        repo_path=repo,
        ollama_endpoint="http://127.0.0.1:11434",
    ) is None

    # 3. validate_generated_harness_safety allows comment/var mention of `requests` while blocking real imports/calls
    safe_comment_script = (
        "import json\n"
        "# handles requests safely\n"
        "pending_requests = 1\n"
        'print("JSON: " + json.dumps({"reproduced": True, "guard_blocked": False, "evidence": "ok"}))\n'
    )
    ok_safe, viols_safe = pcv.validate_generated_harness_safety(safe_comment_script, language="python")
    assert ok_safe is True and viols_safe == []

    for bad_req in (
        "import requests\nprint('x')\n",
        "from requests import Session\n",
        "requests.get('http://127.0.0.1:8080')\n",
    ):
        ok_bad, viols_bad = pcv.validate_generated_harness_safety(bad_req, language="python")
        assert ok_bad is False and any("requests" in v for v in viols_bad)

    # 4. Compact code-capable models (qwen2.5-coder:7b) preferred cleanly over foundation-sec when installed
    coder_models_seen: list[str] = []

    class _CoderResp:
        def __init__(self, body: dict[str, Any]) -> None:
            self._raw = json.dumps(body).encode("utf-8")

        def read(self) -> bytes:
            return self._raw

        def __enter__(self) -> "_CoderResp":
            return self

        def __exit__(self, *_a: Any) -> None:
            return None

    class _CoderOpener:
        def open(self, req: Any, timeout: Any = None) -> _CoderResp:
            url = str(getattr(req, "full_url", req))
            if url.endswith("/api/tags"):
                return _CoderResp(
                    {
                        "models": [
                            {"name": "huihui_ai/foundation-sec-abliterated:8b"},
                            {"name": "qwen2.5-coder:7b"},
                        ]
                    }
                )
            body = json.loads(req.data.decode("utf-8"))
            coder_models_seen.append(body["model"])
            return _CoderResp(
                {
                    "message": {
                        "content": json.dumps(
                            {
                                "script": (
                                    "import json\n"
                                    'print("JSON: " + json.dumps({"reproduced": True, "guard_blocked": False, "evidence": "ok"}))\n'
                                )
                            }
                        )
                    }
                }
            )

    (repo / "src" / "parser.py").write_text("def parse(x):\n    return x\n", encoding="utf-8")
    monkeypatch.setattr(pcv.urllib_request, "build_opener", lambda *_a, **_kw: _CoderOpener())
    with pcv._LLM_SYNTHESIS_LOCK:
        pcv._LLM_SYNTHESIS_CACHE.clear()
    coder_res = pcv.synthesize_safe_unit_reproducer(
        {"file_path": "src/parser.py", "line": 1, "rule_id": "R-CODER", "function_name": "parse"},
        repo_path=repo,
        ollama_endpoint="http://127.0.0.1:11434",
    )
    assert coder_res is not None
    assert coder_models_seen == ["qwen2.5-coder:7b"]


def test_docker_workspace_env_missing_dep_stub_and_env_error_early_return(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import subprocess
    import sys
    from engine import poe_container_verifier as pcv

    repo = tmp_path / "dep_repo"
    (repo / "pkg").mkdir(parents=True)
    (repo / "pkg" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "pkg" / "service.py").write_text(
        "import nonexistent_third_party_pkg_xyz\n"
        "from nonexistent_third_party_pkg_xyz.sub import Decorator, BaseCls\n"
        "\n"
        "class SubModel(BaseCls):\n"
        "    pass\n"
        "\n"
        "@Decorator\n"
        "def run_action(user_val):\n"
        "    return 'VULN:' + str(user_val)\n",
        encoding="utf-8",
    )

    harness_dir = tmp_path / "harness"
    harness_dir.mkdir()
    verifier = pcv.ContainerPOEVerifier(docker_bin="docker", enable_llm_harness=True)

    # 1. build_docker_command includes workspace env vars and passes validate_poe_docker_command
    cmd = verifier.build_docker_command(harness_dir, mode="docker_network_none", repo_path=repo)
    assert "-e" in cmd
    assert "PYTHONPATH=/workspace" in cmd
    assert "RFCHUNT_POE_WORKSPACE=/workspace" in cmd
    assert "PYTHONDONTWRITEBYTECODE=1" in cmd
    assert "RFCHUNT_OFFLINE=1" in cmd
    ok_cmd, reason_cmd = pcv.validate_poe_docker_command(cmd, mode="docker_network_none")
    assert ok_cmd is True, reason_cmd

    # 2. Executing a local Python harness with _PYTHON_MISSING_DEP_STUB_PREAMBLE reaches the real target function
    user_harness = (
        "import importlib.util, json, os\n"
        'p = os.path.join(os.environ.get("RFCHUNT_POE_WORKSPACE", "."), "pkg/service.py")\n'
        'spec = importlib.util.spec_from_file_location("target", p)\n'
        "mod = importlib.util.module_from_spec(spec)\n"
        "spec.loader.exec_module(mod)\n"
        'out = mod.run_action("canary")\n'
        'print("JSON: " + json.dumps({"reproduced": True, "guard_blocked": False, "evidence": out}))\n'
    )
    ok_safe, viols_safe = pcv.validate_generated_harness_safety(user_harness, language="python")
    assert ok_safe is True and viols_safe == []
    runner_script = tmp_path / "verify_poe.py"
    runner_script.write_text(pcv._prepend_python_missing_dep_stub_preamble(user_harness), encoding="utf-8")
    env = {"RFCHUNT_POE_WORKSPACE": str(repo), "PYTHONPATH": str(repo)}
    proc = subprocess.run(
        [sys.executable, "-I", str(runner_script)],
        cwd=str(tmp_path),
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert proc.returncode == 0, proc.stderr
    parsed = pcv.parse_poe_container_output(proc.stdout)
    assert parsed is not None
    assert parsed["reproduced"] is True
    assert parsed["evidence"] == "VULN:canary"

    # 3. _try_llm_unit_reproducer returns None on Trial #1 (1 call, NOT 3!) for harness/env errors
    for err_ev in (
        "No module named 'foo'",
        "target_fn() missing 1 required positional argument: 'x'",
    ):
        call_count = 0

        def _fake_synth(*_a: Any, **_kw: Any) -> tuple[str, str, dict[str, Any]]:
            return (
                "python",
                "import json\nprint('JSON: ' + json.dumps({'reproduced': False, 'guard_blocked': True, 'evidence': 'stub'}))\n",
                {"file_path": "pkg/service.py"},
            )

        def _fake_local_run(*_a: Any, **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal call_count
            call_count += 1
            return subprocess.CompletedProcess(
                args=["python"],
                returncode=0,
                stdout="JSON: " + json.dumps({"reproduced": False, "guard_blocked": True, "evidence": err_ev}),
                stderr="",
            )

        monkeypatch.setattr(pcv, "synthesize_safe_unit_reproducer", _fake_synth)
        monkeypatch.setattr(verifier, "_run_local_sandbox_subprocess", _fake_local_run)
        res = verifier._try_llm_unit_reproducer(
            finding={"file_path": "pkg/service.py", "line": 8, "rule_id": "R-ENV"},
            finding_id="R-ENV",
            title="Test env error",
            orig_sev="HIGH",
            existing_poe=1,
            repo_path=repo,
            docker_ok=False,
            docker_info="no docker",
            img_ok=False,
            img_info="no image",
            db=None,
            task_id="t1",
            t0=0.0,
        )
        assert res is None
        assert call_count == 1


