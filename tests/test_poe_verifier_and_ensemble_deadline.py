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
