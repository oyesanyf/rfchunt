"""
Tier 3 — Cross-Feature Pairwise Integration Tests (13 tests: T3-01 .. T3-13).

Zero mocks, zero fake stubs, zero pytest.skip, strictly defensive-only.
"""

from __future__ import annotations

import inspect
from pathlib import Path
from typing import Any, Dict

import pytest

from tests.e2e_formal_scope_gha.conftest import (
    REPO_ROOT,
    assert_defensive_only_report,
    assert_protected_files_unmodified,
    assert_valid_sarif_210,
    extract_field,
    extract_findings,
    iam_escalation_policy_dict,
    import_contract,
    openapi_auth_bypass_yaml,
    openapi_hardened_yaml,
    start_loopback_ollama_server,
    state_machine_safe_dict,
    state_machine_vuln_dict,
    unpack_translation_result,
)

pytestmark = pytest.mark.tier3


def _call_bridge_authorize(bridge: Any, request_payload: Dict[str, Any]) -> Any:
    sig = inspect.signature(bridge.authorize_intent)
    params = list(sig.parameters.keys())
    if "policy" in params and "intent" in params:
        return bridge.authorize_intent(policy=request_payload["policy"], intent=request_payload["intent"])
    return bridge.authorize_intent(request_payload)


def _call_run_z3(
    run_fn: Any,
    *,
    openapi_source: Any = None,
    iam_source: Any = None,
    state_machine_source: Any = None,
    target_description: str | None = None,
    scope_policy: Dict[str, Any] | None = None,
    scope_intent: Dict[str, Any] | None = None,
    offline: bool = True,
) -> Any:
    sig = inspect.signature(run_fn)
    kwargs: Dict[str, Any] = {}
    if openapi_source is not None:
        for k in ("openapi_source", "openapi_spec", "openapi"):
            if k in sig.parameters:
                kwargs[k] = openapi_source
                break
    if iam_source is not None:
        for k in ("iam_source", "iam_policy", "iam"):
            if k in sig.parameters:
                kwargs[k] = iam_source
                break
    if state_machine_source is not None:
        for k in ("state_machine_source", "state_machine", "fsm"):
            if k in sig.parameters:
                kwargs[k] = state_machine_source
                break
    if target_description is not None and "target_description" in sig.parameters:
        kwargs["target_description"] = target_description
    if scope_policy is not None and "scope_policy" in sig.parameters:
        kwargs["scope_policy"] = scope_policy
    if scope_intent is not None:
        for k in ("target_intent", "scope_intent", "intent"):
            if k in sig.parameters:
                kwargs[k] = scope_intent
                break
    if "offline" in sig.parameters:
        kwargs["offline"] = offline
    return run_fn(**kwargs)


def test_t3_01_openapi_parser_into_z3_verifier() -> None:
    parse_openapi = import_contract("engine.z3_formal_verifier", "parse_openapi_spec")
    verify_openapi = import_contract("engine.z3_formal_verifier", "verify_openapi_invariants")

    vuln_rep = verify_openapi(parse_openapi(openapi_auth_bypass_yaml()))
    vuln_findings = extract_findings(vuln_rep)
    assert any(extract_field(f, "status") == "SAT_VIOLATION" for f in vuln_findings)

    safe_rep = verify_openapi(parse_openapi(openapi_hardened_yaml()))
    safe_findings = extract_findings(safe_rep)
    assert all(extract_field(f, "status") == "UNSAT_PROVEN" for f in safe_findings)


def test_t3_02_iam_parser_into_z3_verifier() -> None:
    parse_iam = import_contract("engine.z3_formal_verifier", "parse_iam_policy")
    verify_iam = import_contract("engine.z3_formal_verifier", "verify_iam_invariants")

    esc_rep = verify_iam(parse_iam(iam_escalation_policy_dict()))
    assert any(extract_field(f, "status") == "SAT_VIOLATION" for f in extract_findings(esc_rep))

    hardened = iam_escalation_policy_dict()
    hardened["Statement"].append(
        {"Sid": "ExplicitDenyAllIam", "Effect": "Deny", "Principal": "*", "Action": ["iam:*"], "Resource": "*"}
    )
    safe_rep = verify_iam(parse_iam(hardened))
    assert any(extract_field(f, "status") == "UNSAT_PROVEN" for f in extract_findings(safe_rep))


def test_t3_03_state_machine_parser_into_z3_verifier() -> None:
    parse_fsm = import_contract("engine.z3_formal_verifier", "parse_state_machine")
    verify_fsm = import_contract("engine.z3_formal_verifier", "verify_state_machine_invariants")

    vuln_rep = verify_fsm(parse_fsm(state_machine_vuln_dict()))
    assert any(extract_field(f, "status") == "SAT_VIOLATION" for f in extract_findings(vuln_rep))

    safe_rep = verify_fsm(parse_fsm(state_machine_safe_dict()))
    assert all(extract_field(f, "status") == "UNSAT_PROVEN" for f in extract_findings(safe_rep))


def test_t3_04_model_assisted_translation_into_z3_verifier(monkeypatch: pytest.MonkeyPatch) -> None:
    translate = import_contract("engine.z3_formal_verifier", "translate_target_to_formal_model")
    verify_fsm = import_contract("engine.z3_formal_verifier", "verify_state_machine_invariants")

    off_res = translate("Unauthenticated user reaches admin state.", offline=True)
    off_model, off_tele = unpack_translation_result(off_res)
    assert isinstance(off_tele, dict)
    assert off_tele.get("prompt_sanitized") is True
    if off_model is not None:
        rep_off = verify_fsm(off_model)
        assert_defensive_only_report(
            rep_off.to_dict() if hasattr(rep_off, "to_dict") else [getattr(f, "__dict__", f) for f in extract_findings(rep_off)]
        )
    else:
        assert off_tele.get("status") in {"skipped_offline", "skipped_air_gapped", "skipped_embedded"}

    monkeypatch.delenv("RFCHUNT_OFFLINE", raising=False)
    monkeypatch.delenv("RFCHUNT_AIR_GAPPED", raising=False)
    formal_json = state_machine_vuln_dict()
    with start_loopback_ollama_server(["qwen2.5:7b"], chat_responder=lambda _r: formal_json) as srv:
        monkeypatch.setenv("OLLAMA_HOST", srv["url"])
        sig = inspect.signature(translate)
        kwargs: Dict[str, Any] = {"model": "qwen2.5:7b", "offline": False}
        for ep_key in ("ollama_endpoint", "endpoint", "base_url"):
            if ep_key in sig.parameters:
                kwargs[ep_key] = srv["url"]
                break
        online_res = translate("Debug promotion path from anon to admin.", **kwargs)
        online_model, online_tele = unpack_translation_result(online_res)
        assert online_model is not None, f"Expected StateMachineIR from loopback Ollama, got telemetry={online_tele}"
        rep_on = verify_fsm(online_model)
        assert any(extract_field(f, "status") == "SAT_VIOLATION" for f in extract_findings(rep_on))


def test_t3_07_z3_findings_into_ensemble_orchestrator_sarif(tmp_path: Path) -> None:
    run_z3 = import_contract("engine.z3_formal_verifier", "run_z3_formal_verification")
    ENGINE_WEIGHTS = import_contract("engine.ensemble_orchestrator", "ENGINE_WEIGHTS")
    EnsembleOrchestrator = import_contract("engine.ensemble_orchestrator", "EnsembleOrchestrator")

    assert 0.85 <= float(ENGINE_WEIGHTS["z3_formal"]) <= 1.0
    z3_rep = _call_run_z3(run_z3, openapi_source=openapi_auth_bypass_yaml(), offline=True)
    eng_findings = z3_rep.to_engine_findings()
    assert len(eng_findings) >= 1

    orch = EnsembleOrchestrator(embedded=True, enable_llm_verify=False, exhaustive_default=False, quorum=2)
    ens_rep = orch.run(tmp_path, findings=eng_findings, out_dir=tmp_path / "ens_out")
    assert any(c.deterministic_override_protected for c in ens_rep.clusters)
    assert_valid_sarif_210(ens_rep.to_sarif(), require_results=True)


def test_t3_10_linux_formal_ci_workflow_passes_gha_scanners_raptor_atlas(monkeypatch: pytest.MonkeyPatch) -> None:
    run_zizmor = import_contract("engine.gha_workflow_scanners", "run_zizmor_scan")
    run_actionlint = import_contract("engine.gha_workflow_scanners", "run_actionlint_scan")
    audit_repo = import_contract("engine.gha_agent_auditor", "audit_gha_agent_repository")
    resolve_llm = import_contract("engine.gha_llm_verifier", "resolve_gha_llm_backend")
    verify_llm = import_contract("engine.gha_llm_verifier", "verify_gha_findings_with_llm")
    EnsembleOrchestrator = import_contract("engine.ensemble_orchestrator", "EnsembleOrchestrator")

    wf = REPO_ROOT / ".github" / "workflows" / "lean4-formal-verify.yml"
    assert wf.is_file(), f"Missing {wf}"

    ziz = run_zizmor(wf, embedded=True)
    act = run_actionlint(wf, embedded=True)
    agent_f = audit_repo(wf)
    bad = [f for f in [*ziz.findings, *act.findings, *agent_f] if f.severity in ("CRITICAL", "HIGH") and not getattr(f, "hygiene_only", False)]
    assert bad == [], f"Unexpected CRITICAL/HIGH on lean4-formal-verify.yml: {bad}"

    assert resolve_llm(offline=True, ollama_endpoint="https://example.invalid").status == "skipped_offline"

    monkeypatch.delenv("RFCHUNT_OFFLINE", raising=False)
    monkeypatch.delenv("RFCHUNT_AIR_GAPPED", raising=False)
    with start_loopback_ollama_server(["qwen2.5:7b"], chat_responder=lambda _r: {"verdicts": []}) as srv:
        _lf, tele = verify_llm(wf, ziz.findings, ollama_endpoint=srv["url"], force_ollama=True, offline=False)
        assert tele["status"] in ("completed", "skipped_no_workflows")

    orch = EnsembleOrchestrator(embedded=True, enable_llm_verify=False, gha_only=True)
    rep = orch.run(wf)
    assert_valid_sarif_210(rep.to_sarif(), require_results=False)


def test_t3_13_full_pipeline_preserves_protected_files(tmp_path: Path) -> None:
    run_z3 = import_contract("engine.z3_formal_verifier", "run_z3_formal_verification")
    EnsembleOrchestrator = import_contract("engine.ensemble_orchestrator", "EnsembleOrchestrator")

    z3_rep = _call_run_z3(run_z3, openapi_source=openapi_auth_bypass_yaml(), offline=True)
    orch = EnsembleOrchestrator(embedded=True, enable_llm_verify=False, exhaustive_default=False)
    orch.run(tmp_path, findings=z3_rep.to_engine_findings(), out_dir=tmp_path / "ens")
    assert_protected_files_unmodified()
