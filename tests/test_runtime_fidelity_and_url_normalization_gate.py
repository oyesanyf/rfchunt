"""
Regression & Formal Verification Suite for RuntimeFidelityGate and WHATWG URL
Canonicalization Oracles (Post-Mortem Calibration on Cloudflare `#4337618`).
===============================================================================

Verifies across Python, Z3 SMT, and Lean 4's kernel (`DraftQualityGate.lean` &
`EvidenceVerifierInvariants.lean`):
  1. Substitute-runtime mock harnesses (e.g. running `@cloudflare/containers`
     `ContainerProxy.fetch` under plain Node.js `undici` with mocked `WorkerEntrypoint`
     and `request.redirect === "follow"` instead of `workerd`'s incoming `"manual"` mode)
     are capped at Level 2 (`LEVEL_2_MOCK_HARNESS`), blocked by R3
     (`blocked_unfaithful_substitute_runtime`), capped at `UNRESOLVED` in
     `derive_verifier_epistemic_status`, and rejected by Lean 4's kernel
     (`unfaithful_substitute_runtime_harness`).
  2. Authentic `workerd` / `@cloudflare/vitest-pool-workers` reproducers preserving
     `request.redirect === "manual"` pass cleanly (`zero false blocks`).
  3. Browser CSP (`jsdom` shim vs Playwright Chromium) and Next.js Edge Middleware
     (`class NextRequest` shim vs `@edge-runtime/vm`) runtime-fidelity rules hold.
  4. Z3 `"whatwg_url_hostname_case_fold"` proves `UNSAT_REFUTED` against canonical
     lowercase `deniedHosts` and flags `requires_developer_policy_misconfig=True`
     only when developer-configured `deniedHosts` contains uppercase ASCII letters;
     2-copy `"developer_policy_pattern_casing"` proves `NON_INTERFERING`.
  5. `ScanAccuracyGate` enforces both gates under `scan_profile="hackerone"`, applies
     zero HackerOne demotions under `scan_profile="general"`, and preserves
     `dropped_count == 0` everywhere.
  6. `GmailHackerOneRLFeedbackEngine` classifies `#4337618` triager feedback under
     `substitute_runtime_redirect_mode_mismatch`.
"""

from __future__ import annotations

import os
import shutil
from pathlib import Path

from engine.epistemic_state import EpistemicStatus
from engine.evidence_standard_gate import EvidenceLevel, EvidenceStandardGate
from engine.evidence_verifiers import (
    VerifierClass,
    VerifierOutcomeStatus,
    derive_verifier_epistemic_status,
)
from engine.gmail_h1_rl_ingester import (
    classify_h1_email_outcome,
    parse_gmail_h1_message,
)
from engine.lean_formal_verifier import (
    _python_draft_gate_reasons,
    audit_lean_file,
    build_draft_gate_facts,
    verify_draft_quality_with_lean4,
)
from engine.proof_oracle_suite import (
    STATUS_NON_INTERFERING,
    STATUS_SAT_WITNESS,
    STATUS_UNSAT_REFUTED,
    ProofOracleSuite,
)
from engine.runtime_fidelity_gate import (
    RUNTIME_BROWSER_CHROMIUM_DOM,
    RUNTIME_CLOUDFLARE_WORKERD,
    RUNTIME_NEXTJS_EDGE_MIDDLEWARE,
    VERDICT_FAITHFUL_RUNTIME,
    VERDICT_SUBSTITUTE_MOCK_SHIM,
    RuntimeFidelityGate,
)
from engine.scan_accuracy_gate import (
    SCAN_PROFILE_GENERAL,
    SCAN_PROFILE_HACKERONE,
    TIER_ACTIONABLE_NEEDS_RUNTIME_PROOF,
    TIER_HARDENING_OR_NON_BOUNDARY,
    TIER_REFUTED_INACCURATE,
    ScanAccuracyGate,
)
from engine.taint_and_poc_gate import evaluate_taint_and_runtime_poc_gate

REPO_ROOT = Path(__file__).resolve().parent.parent
LEAN4_DIR = REPO_ROOT / "formal" / "lean4"


def _has_lake_binary() -> bool:
    exe_ext = ".exe" if os.name == "nt" else ""
    if (Path.home() / ".elan" / "bin" / f"lake{exe_ext}").is_file():
        return True
    if (REPO_ROOT / "tools" / "lean4" / "lean-4.36.0-windows" / "bin" / f"lake{exe_ext}").is_file():
        return True
    return shutil.which("lake") is not None


def _base_valid_workerd_candidate() -> dict:
    """Valid authentic `workerd` candidate used as a baseline for controlled mutations."""
    return {
        "title": "SSRF Host Validation Bypass via Malformed Authority in Custom Worker Proxy (@cloudflare/containers)",
        "program_handle": "cloudflare_security",
        "asset_identifier": "github.com/cloudflare/containers",
        "matched_structured_scope": True,
        "eligible_for_submission": True,
        "explicitly_out_of_scope": False,
        "program_schema_parsed": True,
        "violates_program_schema_rule": False,
        "target_synced_to_latest_upstream": True,
        "severity": "HIGH",
        "file_path": "src/lib/container.ts",
        "line_number": 142,
        "cwe": "CWE-918",
        "attacker_entry_point": "HTTP query parameter req.query.target",
        "trust_boundary": "unauthenticated HTTP edge to internal container boundary",
        "taint_path": "req.query.target -> ContainerProxy.fetch() -> fetch(request)",
        "taint_source": "req.query.target",
        "vulnerable_mechanism": "SSRF authority parsing mismatch before outbound fetch()",
        "sink_expression": "fetch(request)",
        "vulnerability_information": (
            "Untrusted HTTP query parameter req.query.target flows through ContainerProxy "
            "authority parsing into outbound fetch(request) SSRF sink (CWE-918)."
        ),
        "verification_kind": "runtimeExploit",
        "verification_backend": "@cloudflare/vitest-pool-workers",
        "verification_command": "npx vitest run --config vitest.workers.config.ts test/proxy.spec.ts",
        "poe_level": 3,
        "claimed_poe_level": 3,
        "epistemic_status": "PROVEN_RUNTIME",
        "claims_proven_runtime": True,
        "poc_verified_runtime": True,
        "runtime_poe_verified": True,
        "has_runtime_boundary_test": True,
        "has_reproduced_runtime_poc": True,
        "has_untrusted_taint_reachability": True,
        "poc_transcript": (
            "workerd v1.20261220.0 (@cloudflare/vitest-pool-workers)\n"
            "original_request_redirect: manual\n"
            "HTTP/1.1 200 OK\n"
            "1 passed in 0.42s\n"
        ),
        "poc_output": "workerd v1.20261220.0 HTTP/1.1 200 OK (original_request_redirect: manual)",
        "auto_submit_forbidden": True,
        "submission_allowed": False,
        "requires_archive": False,
        "archive_present": True,
        "archive_referenced_in_body": True,
        "is_duplicate_intent": False,
    }


def test_4337618_half_a_workerd_vs_node_undici_substitute_runtime_blocked() -> None:
    """
    Half A of #4337618: `ContainerProxy.fetch` executed in plain Node.js (`undici`)
    with a stubbed `class WorkerEntrypoint` shim and `new Request(url)` (`redirect === 'follow'`)
    must NEVER reach Level 3 / `PROVEN_RUNTIME` or pass R3 / Lean 4 `DraftQualityGate`.
    """
    cand = _base_valid_workerd_candidate()
    cand.update(
        {
            "title": (
                "Egress Allowlist/Denylist Bypass via Unchecked HTTP Redirects in "
                "ContainerProxy.fetch (cloudflare/containers)"
            ),
            "description": (
                "ContainerProxy.fetch validates the initial URL against deniedHosts and calls "
                "fetch(request), which follows 302 Location redirects to denied hosts."
            ),
            "verification_backend": "node_poc",
            "verification_command": "node --input-type=module repro_container_proxy.mjs",
            "generated_test_code": (
                "class WorkerEntrypoint { constructor(ctx, env) { this.ctx = ctx; this.env = env; } }\n"
                "const req = new Request('http://127.0.0.1:18080/redirect-to-denied');\n"
                "// Node undici default: request.redirect === 'follow'\n"
                "const resp = await ContainerProxy.prototype.fetch.call(proxy, req);\n"
            ),
            "poc_transcript": (
                "Node.js v22.12.0 (undici)\n"
                "request.redirect === 'follow'\n"
                "302 Found -> Location: http://denied.internal:18081/secret\n"
                "HTTP/1.1 200 OK (destination_hits=1)\n"
            ),
            "poc_output": "Node.js undici HTTP/1.1 200 OK via 302 Location redirect",
        }
    )

    assert RuntimeFidelityGate.detect_required_target_runtime(cand) == RUNTIME_CLOUDFLARE_WORKERD
    rf_v = RuntimeFidelityGate.evaluate_runtime_fidelity(cand)
    assert rf_v.verdict == VERDICT_SUBSTITUTE_MOCK_SHIM
    assert rf_v.runtime_environment_faithful is False
    assert rf_v.max_evidence_level == 2
    assert "cloudflare:workers" in rf_v.mocked_platform_modules
    assert "missing_workerd_runtime_executed_in_substitute_harness" in rf_v.semantic_drift_flags
    assert "workerd_incoming_request_redirect_manual_vs_node_follow_drift" in rf_v.semantic_drift_flags

    # EvidenceStandardGate caps at Level 2 Mock Harness
    assert EvidenceStandardGate.detect_finding_evidence_level(cand) == EvidenceLevel.LEVEL_2_MOCK_HARNESS
    ev_v = EvidenceStandardGate.evaluate(cand)
    assert ev_v.is_eligible is False
    assert ev_v.verdict == "EVIDENCE_STANDARD_UNMET"
    assert ev_v.finding_evidence_level == EvidenceLevel.LEVEL_2_MOCK_HARNESS
    assert ev_v.recommended_route == "RUN_LIVE_POC_FIRST"
    assert ev_v.target_ticket_state == "needs_live_poc"

    # R3 Taint & Runtime PoC Gate blocks with blocked_unfaithful_substitute_runtime
    r3 = evaluate_taint_and_runtime_poc_gate(cand)
    assert r3["passed"] is False
    assert r3["rejection_code"] == "blocked_unfaithful_substitute_runtime"
    assert r3["runtime_environment_faithful"] is False
    assert r3["has_reproduced_runtime_poc"] is False

    # Pure Epistemic Verifier Kernel (1-to-1 with Lean 4 Theorem 16)
    ep = derive_verifier_epistemic_status(
        verifier_class=VerifierClass.DYNAMIC_RUNTIME_PBT.value,
        outcome=VerifierOutcomeStatus.REPRODUCED_COUNTEREXAMPLE.value,
        preconditions_valid=True,
        runtime_environment_faithful=False,
    )
    assert ep == EpistemicStatus.UNRESOLVED.value

    # Lean 4 DraftQualityGate kernel verification rejects deterministically
    facts = build_draft_gate_facts(cand)
    assert facts["runtime_environment_faithful"] is False
    py_reasons = _python_draft_gate_reasons(facts)
    assert "unfaithful_substitute_runtime_harness" in py_reasons

    lean_res = verify_draft_quality_with_lean4(cand, lean_dir=LEAN4_DIR, timeout_seconds=60.0)
    assert lean_res["passed"] is False
    assert "unfaithful_substitute_runtime_harness" in lean_res["reasons"]
    if _has_lake_binary():
        assert lean_res["kernel_checked"] is True
        assert lean_res["reasons"] == py_reasons
    else:
        assert lean_res["kernel_checked"] is False
        assert "lean4_lake_unavailable" in lean_res["reasons"]


def test_authentic_workerd_vitest_pool_workers_reproducer_passes_fidelity_gate() -> None:
    """
    Positive control: an authentic `workerd` (`@cloudflare/vitest-pool-workers`) reproducer
    using the real package without shims and preserving `request.redirect === 'manual'`
    passes RuntimeFidelityGate, EvidenceStandardGate, R3, and Lean 4 DraftQualityGate.
    """
    cand = _base_valid_workerd_candidate()

    rf_v = RuntimeFidelityGate.evaluate_runtime_fidelity(cand)
    assert rf_v.verdict == VERDICT_FAITHFUL_RUNTIME
    assert rf_v.runtime_environment_faithful is True
    assert rf_v.max_evidence_level == 4

    ev_v = EvidenceStandardGate.evaluate(cand)
    assert ev_v.is_eligible is True
    assert ev_v.finding_evidence_level == EvidenceLevel.LEVEL_3_LIVE_RUNTIME_POE

    r3 = evaluate_taint_and_runtime_poc_gate(cand)
    assert r3["passed"] is True
    assert r3["runtime_environment_faithful"] is True
    assert r3["has_reproduced_runtime_poc"] is True

    facts = build_draft_gate_facts(cand)
    assert facts["runtime_environment_faithful"] is True
    assert _python_draft_gate_reasons(facts) == []

    lean_res = verify_draft_quality_with_lean4(cand, lean_dir=LEAN4_DIR, timeout_seconds=60.0)
    if _has_lake_binary():
        assert lean_res["passed"] is True
        assert lean_res["kernel_checked"] is True
        assert lean_res["reasons"] == []
    else:
        assert lean_res["passed"] is False
        assert lean_res["reasons"] == ["lean4_lake_unavailable"]


def test_browser_dom_jsdom_shim_and_edge_middleware_next_shim_capped_at_level_2() -> None:
    """Verifies table-driven Browser DOM (`jsdom`) and Edge Middleware (`next/server` mock) rules."""
    csp_jsdom = {
        "title": "Content-Security-Policy bypass via injected script nonce attribute",
        "description": "Demonstrates CSP enforcement bypass in DOM parser.",
        "verification_backend": "vitest_jsdom",
        "generated_test_code": "import { JSDOM } from 'jsdom'; globalThis.chrome = {};",
        "poc_transcript": "jsdom simulated DOM render: inline script tag present",
        "poc_verified_runtime": True,
        "poe_level": 3,
        "epistemic_status": "PROVEN_RUNTIME",
    }
    rf_dom = RuntimeFidelityGate.evaluate_runtime_fidelity(csp_jsdom)
    assert rf_dom.required_runtime == RUNTIME_BROWSER_CHROMIUM_DOM
    assert rf_dom.runtime_environment_faithful is False
    assert rf_dom.max_evidence_level == 2

    csp_playwright = dict(
        csp_jsdom,
        verification_backend="playwright_chromium",
        generated_test_code="import { chromium } from 'playwright';",
        poc_transcript="Playwright headless Chromium 133.0: pageerror=0, CSP violation=0, HTTP/1.1 200 OK",
    )
    rf_pw = RuntimeFidelityGate.evaluate_runtime_fidelity(csp_playwright)
    assert rf_pw.required_runtime == RUNTIME_BROWSER_CHROMIUM_DOM
    assert rf_pw.runtime_environment_faithful is True

    edge_shim = {
        "title": "Auth Bypass in Edge Middleware via NextRequest pathname header",
        "code_snippet": "export const config = { runtime: 'edge' }; export function middleware(req: NextRequest) {}",
        "verification_backend": "node_unit",
        "generated_test_code": "class NextRequest { constructor(u) { this.url = u; } }",
        "poc_transcript": "unit test passed with mocked class NextRequest",
        "poc_verified_runtime": True,
        "poe_level": 3,
        "epistemic_status": "PROVEN_RUNTIME",
    }
    rf_edge = RuntimeFidelityGate.evaluate_runtime_fidelity(edge_shim)
    assert rf_edge.required_runtime == RUNTIME_NEXTJS_EDGE_MIDDLEWARE
    assert rf_edge.runtime_environment_faithful is False
    assert rf_edge.max_evidence_level == 2


def test_4337618_half_b_z3_whatwg_url_hostname_case_fold_and_non_interference() -> None:
    """
    Half B of #4337618:
      1. Canonical lowercase `deniedHosts` (`policy_is_canonical_lowercase=True`) -> Z3 proves
         `UNSAT_REFUTED` because WHATWG `new URL(request.url).hostname` folds `[A-Z] -> [a-z]`.
      2. Mixed-case developer `deniedHosts` (`policy_is_canonical_lowercase=False`) -> Z3 proves
         mismatch is satisfiable ONLY when `policy_pattern` itself contains uppercase `[A-Z]`,
         marking `requires_developer_policy_misconfig=True`.
      3. 2-copy relational non-interference (`developer_policy_pattern_casing`) proves attacker
         URL casing has zero effect on policy decisions (`STATUS_NON_INTERFERING`).
    """
    res_canon = ProofOracleSuite.verify_string_encoder_reachability(
        "whatwg_url_hostname_case_fold",
        params={"policy_is_canonical_lowercase": True, "host_len": 4},
    )
    assert res_canon.status == STATUS_UNSAT_REFUTED
    assert res_canon.epistemic_effect == "FORCE_REFUTED"

    res_mixed = ProofOracleSuite.verify_string_encoder_reachability(
        "whatwg_url_hostname_case_fold",
        params={"policy_is_canonical_lowercase": False, "host_len": 4},
    )
    assert res_mixed.status == STATUS_SAT_WITNESS
    assert res_mixed.witness["requires_developer_policy_misconfig"] is True
    assert any("A" <= ch <= "Z" for ch in res_mixed.witness["policy_pattern"])
    assert res_mixed.witness["normalized_url_hostname"] == res_mixed.witness["normalized_url_hostname"].lower()

    res_ni = ProofOracleSuite.verify_non_interference("developer_policy_pattern_casing")
    assert res_ni.status == STATUS_NON_INTERFERING
    assert res_ni.epistemic_effect == "FORCE_REFUTED"


def test_4337618_scan_accuracy_gate_hackerone_vs_general_profile_and_lossless_accounting() -> None:
    """
    Verifies strict `general` vs `hackerone` scan profile separation and `dropped_count == 0`
    lossless accounting across all three #4337618 variants.
    """
    f_redirect_node = {
        "id": "cf-4337618-a",
        "title": "Egress Denylist Bypass via Unchecked HTTP Redirects in ContainerProxy.fetch",
        "severity": "HIGH",
        "file_path": "src/lib/container.ts",
        "code_snippet": "import { WorkerEntrypoint } from 'cloudflare:workers';",
        "description": "ContainerProxy.fetch follows 302 Location redirects when tested in Node.js.",
        "verification_backend": "node_poc",
        "generated_test_code": "class WorkerEntrypoint {} const r = new Request('http://127.0.0.1/');",
        "poc_output": "Node undici request.redirect === 'follow' HTTP/1.1 200 OK",
        "poc_verified_runtime": 1,
        "poe_level": 3,
        "epistemic_status": "PROVEN_RUNTIME",
    }
    f_case_canonical = {
        "id": "cf-4337618-b1",
        "title": "Case-Sensitive Glob Matching Bypass via Uppercase Hostname in simpleGlobMatch",
        "severity": "HIGH",
        "file_path": "src/lib/container.ts",
        "code_snippet": "const hostname = normalizeHostname(new URL(request.url).hostname); simpleGlobMatch(pat, hostname);",
        "description": "Case-sensitive hostname glob matching in matchesHostList downstream of new URL(request.url).hostname.",
    }
    f_case_mixed_policy = {
        "id": "cf-4337618-b2",
        "title": "Case-Sensitive deniedHosts Mismatch When Developer Configures Mixed-Case Pattern",
        "severity": "HIGH",
        "file_path": "src/lib/container.ts",
        "code_snippet": "const hostname = new URL(request.url).hostname; // deniedHosts: ['Internal.Corp']",
        "description": "Case-sensitive glob matching fails to match mixed-case deniedHosts pattern against new URL(request.url).hostname.",
        "policy_pattern_has_uppercase": True,
    }

    batch = [dict(f_redirect_node), dict(f_case_canonical), dict(f_case_mixed_policy)]

    # 1. Default `scan_profile="general"` -> ZERO HackerOne demotions, lossless accounting
    gen_out = ScanAccuracyGate.apply_to_findings(
        batch,
        scan_profile=SCAN_PROFILE_GENERAL,
        skip_formal_papers=True,
    )
    assert gen_out["summary"]["dropped_count"] == 0
    assert len(gen_out["findings"]) == 3
    for gf in gen_out["findings"]:
        assert gf["scan_profile"] == SCAN_PROFILE_GENERAL
        assert gf["hackerone_gates_applied"] is False
        assert gf["severity"] == "HIGH"

    # 2. Explicit `scan_profile="hackerone"` -> all three variants intercepted losslessly
    h1_out = ScanAccuracyGate.apply_to_findings(
        [dict(f_redirect_node), dict(f_case_canonical), dict(f_case_mixed_policy)],
        scan_profile=SCAN_PROFILE_HACKERONE,
        skip_formal_papers=True,
    )
    assert h1_out["summary"]["dropped_count"] == 0
    assert len(h1_out["findings"]) == 3

    out_a, out_b1, out_b2 = h1_out["findings"]
    assert out_a["accuracy_tier"] == TIER_ACTIONABLE_NEEDS_RUNTIME_PROOF
    assert "runtime_fidelity:substitute_runtime_mock_shim" in out_a["scan_accuracy_gate"]["accuracy_flags"]

    assert out_b1["accuracy_tier"] == TIER_REFUTED_INACCURATE
    assert out_b1["epistemic_status"] == EpistemicStatus.REFUTED.value

    assert out_b2["accuracy_tier"] == TIER_HARDENING_OR_NON_BOUNDARY
    assert out_b2["scan_accuracy_gate"]["recommended_action"] == "github_hardening_pr"
    assert out_b2["requires_developer_policy_misconfig"] is True

    # Also verify Lean 4 DraftQualityGate rejects developer-policy-misconfig-only candidates
    misconfig_cand = _base_valid_workerd_candidate()
    misconfig_cand["requires_developer_policy_misconfig"] = True
    lean_misconfig = verify_draft_quality_with_lean4(misconfig_cand, lean_dir=LEAN4_DIR, timeout_seconds=60.0)
    assert lean_misconfig["passed"] is False
    assert "requires_developer_policy_misconfiguration" in lean_misconfig["reasons"]
    if _has_lake_binary():
        assert lean_misconfig["kernel_checked"] is True
        assert lean_misconfig["reasons"] == ["requires_developer_policy_misconfiguration"]
    else:
        assert "lean4_lake_unavailable" in lean_misconfig["reasons"]


def test_lean4_proof_integrity_and_gmail_rl_4337618_taxonomy() -> None:
    """
    Verifies zero `sorry` / zero custom axioms in both updated Lean 4 modules and
    deterministic Gmail HackerOne RL classification of Cloudflare's #4337618 feedback.
    """
    dqg_audit = audit_lean_file(LEAN4_DIR / "DraftQualityGate.lean")
    assert dqg_audit.clean_proofs is True
    assert dqg_audit.has_sorry is False
    assert dqg_audit.has_custom_axiom is False
    assert "unfaithful_runtime_harness_rejected" in dqg_audit.theorems
    assert "developer_policy_misconfig_only_rejected" in dqg_audit.theorems

    evi_audit = audit_lean_file(LEAN4_DIR / "EvidenceVerifierInvariants.lean")
    assert evi_audit.clean_proofs is True
    assert evi_audit.has_sorry is False
    assert evi_audit.has_custom_axiom is False
    assert "substitute_runtime_never_proven_runtime" in evi_audit.theorems

    subject = (
        "[cloudflare_security] requested more information about your report #4337618 "
        "Egress Allowlist/Denylist Bypass via Unchecked HTTP Redirects and Case-Sensitive Glob Matching"
    )
    body = (
        "Our security review confirms that the host checks use case-sensitive patterns. "
        "The redirect result needs clarification. Workers documentation states that a request "
        "that arrives uses `manual` redirects. `fetch(request)` preserves the request mode. "
        "Supply complete, readable test code for one reported bypass through the documented "
        "Containers interception flow. Use the reported released package without changes. "
        "Include the test configuration, runtime version, original `request.redirect` value."
    )
    outcome, bounty_usd, _reward, quarantined, tags = classify_h1_email_outcome(subject, body)
    assert outcome == "needs_more_info"
    assert bounty_usd == 0.0
    assert quarantined is False
    assert "substitute_runtime_redirect_mode_mismatch" in tags

    parsed_evt = parse_gmail_h1_message(
        {
            "id": "msg_cf_4337618",
            "threadId": "thr_cf_4337618",
            "from": "HackerOne <notifications@hackerone.com>",
            "subject": subject,
            "body": body,
            "internalDate": "1798620000000",
        }
    )
    assert parsed_evt is not None
    assert parsed_evt.report_id == "4337618"
    assert "substitute_runtime_redirect_mode_mismatch" in parsed_evt.failure_tags
    assert parsed_evt.recommended_action == "enforce_target_runtime_fidelity_gate"
