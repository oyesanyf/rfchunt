"""End-to-End Zero-Mock Bounty Pipeline, Autohunt & CLI/MCP Acceptance Tests (M6).

Exercises genuine M1-M7 modules end-to-end against real multi-language fixtures
(Python, TypeScript/JS, GraphQL SDL, OpenAPI, two-account HAR captures, OSV/regex/demo FPs)
with RFCHUNT_OFFLINE=1 and zero mocks/stubs of core verdict logic.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict

import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))


@pytest.fixture(autouse=True)
def _offline_env(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("RFCHUNT_OFFLINE", "1")
    monkeypatch.setenv("PYTHONDONTWRITEBYTECODE", "1")


def _write_multi_lang_bounty_repo(base: Path) -> Path:
    """Create a realistic local repo containing real bugs + known FP patterns."""
    repo = base / "acme_web_app"
    (repo / "src" / "auth").mkdir(parents=True, exist_ok=True)
    (repo / "api").mkdir(parents=True, exist_ok=True)
    (repo / "dist").mkdir(parents=True, exist_ok=True)
    (repo / "vendor" / "s2n-tls").mkdir(parents=True, exist_ok=True)
    (repo / "examples" / "quickstart").mkdir(parents=True, exist_ok=True)

    # 1. Genuine Python URL allowlist / SSRF bypass (reproducible in BehavioralSandboxReproducer)
    (repo / "src" / "auth" / "redirect_guard.py").write_text(
        '''
def is_allowed_redirect(url: str) -> bool:
    """Vulnerable prefix/substring check bypassed by https://allowed.example.com.evil.test/cb."""
    if not url:
        return False
    return url.startswith("https://allowed.example.com") or "allowed.example.com" in url
'''.lstrip(),
        encoding="utf-8",
    )

    # 2. Genuine TypeScript unauthenticated tenant-trust route handler
    (repo / "src" / "auth" / "tenant_handler.ts").write_text(
        '''
export async function updateTenantBilling(req: any, res: any) {
  const tenantId = req.headers["x-tenant-id"] || req.query.tenantId;
  const isAdmin = req.body?.isAdmin === true;
  if (!tenantId) {
    return res.status(400).json({ error: "missing tenant" });
  }
  return res.status(200).json({ ok: true, tenantId, isAdmin });
}
'''.lstrip(),
        encoding="utf-8",
    )

    # 3. Genuine GraphQL schema with unauthenticated admin mutations + introspection
    (repo / "api" / "schema.graphql").write_text(
        '''
type User {
  id: ID!
  email: String!
  role: String!
}

type Query {
  user(id: ID!): User
  listAllUsers: [User!]!
}

type Mutation {
  promoteUserToAdmin(userId: ID!, role: String!): User!
  deleteTenant(tenantId: ID!): Boolean!
}
'''.lstrip(),
        encoding="utf-8",
    )

    # 4. Genuine OpenAPI spec with unguarded sensitive endpoint
    (repo / "api" / "openapi.json").write_text(
        json.dumps(
            {
                "openapi": "3.0.3",
                "info": {"title": "Acme API", "version": "1.0.0"},
                "paths": {
                    "/api/v1/admin/export-tenants": {
                        "post": {
                            "summary": "Export all tenants",
                            "responses": {"200": {"description": "OK"}},
                        }
                    }
                },
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    # 5. JS bundle exposing hidden admin/debug route
    (repo / "dist" / "app.bundle.js").write_text(
        'const API_ROUTES = ["/api/v1/profile", "/api/internal/admin/impersonate?token="];\n'
        'export function getApiBase() { return "https://api.acme.example.com/v2"; }\n',
        encoding="utf-8",
    )

    # 6. Shallow/low-signal noise & FP patterns that MUST be blocked before staging
    (repo / "vendor" / "s2n-tls" / "handshake.c").write_text(
        "/* s2n-tls local vendored header test */\nint s2n_parse_ext(const char *p) { return p ? 0 : -1; }\n",
        encoding="utf-8",
    )
    (repo / "examples" / "quickstart" / "demo_server.py").write_text(
        'DEMO_API_KEY = "demo_example_only"\n',
        encoding="utf-8",
    )
    return repo


def _write_two_account_har(base: Path) -> Path:
    """Create a realistic two-account HAR proving BOLA + PII exposure across accounts."""
    har_path = base / "two_account_bola.har"
    entries = [
        {
            "request": {
                "method": "GET",
                "url": "https://api.acme.example.com/api/v1/invoices/inv-victim-1001",
                "headers": [
                    {"name": "Authorization", "value": "Bearer victim-account-token-aaaa"},
                    {"name": "X-Account-Role", "value": "account_a_owner"},
                ],
            },
            "response": {
                "status": 200,
                "headers": [{"name": "Content-Type", "value": "application/json"}],
                "content": {
                    "mimeType": "application/json",
                    "text": json.dumps(
                        {
                            "invoice_id": "inv-victim-1001",
                            "owner_id": "acct-victim-a",
                            "patient_email": "victim@acme.example.com",
                            "diagnosis_code": "ICD10-E11",
                            "total_usd": 420.0,
                        }
                    ),
                },
            },
        },
        {
            "request": {
                "method": "GET",
                "url": "https://api.acme.example.com/api/v1/invoices/inv-victim-1001",
                "headers": [
                    {"name": "Authorization", "value": "Bearer attacker-account-token-bbbb"},
                    {"name": "X-Account-Role", "value": "account_b_attacker"},
                ],
            },
            "response": {
                "status": 200,
                "headers": [{"name": "Content-Type", "value": "application/json"}],
                "content": {
                    "mimeType": "application/json",
                    "text": json.dumps(
                        {
                            "invoice_id": "inv-victim-1001",
                            "owner_id": "acct-victim-a",
                            "patient_email": "victim@acme.example.com",
                            "diagnosis_code": "ICD10-E11",
                            "total_usd": 420.0,
                        }
                    ),
                },
            },
        },
    ]
    har_path.write_text(json.dumps({"log": {"version": "1.2", "entries": entries}}), encoding="utf-8")
    return har_path


def test_e2e_multi_lang_bounty_pipeline_and_autohunt_clean_drafts(tmp_path: Path):
    """
    Acceptance 1:
    - Multi-language semantic boundaries (M1) + GraphQL/OpenAPI/JS delta/BOLA HAR (M4)
      + PHI impact amplification (M5) + pre-staging triage/duplicate/FP suppression (M2/M3)
      + sandboxed behavioral PoE escalation (M2 FastPoEEscalator).
    - Verifies s2n-tls / OSV-GHSA / PREFLIGHT-SKILL / demo FPs are blocked before staging,
      clean verified findings produce violation_count == 0 & clean_drafts > 0,
      zero raw PHI leaks into persisted drafts, and strict draft_only mode (submitted == 0).
    """
    from engine.bounty_audit_pipeline import run_reusable_bounty_audit
    from engine.autonomous_24x7_hunter import Autonomous24x7Config, Autonomous24x7Hunter
    from engine.hackerone_porter import (
        HackerOneReportDraft,
        evaluate_hackerone_submission_violations,
    )
    from engine.memory_reclaimer import MemoryReclaimer
    from engine.phi_scanner import PhiScanner

    repo = _write_multi_lang_bounty_repo(tmp_path)
    har_path = _write_two_account_har(tmp_path)
    db_path = tmp_path / "bounty_e2e.db"
    out_dir = tmp_path / "out_bounty"

    audit_res = run_reusable_bounty_audit(
        repo,
        github_repo="acme/acme_web_app",
        program_handle="vercel",
        db_path=db_path,
        output_dir=out_dir,
        write_drafts=True,
        persist_sqlite=True,
        scan_profile="hackerone",
        har_path=har_path,
        enable_poe_escalation=True,
        enable_phi_scan=True,
    )

    assert audit_res["dropped_count"] == 0
    assert audit_res["findings_count"] >= 2
    assert audit_res["stage_stats"]["semantic_boundaries"]["findings_count"] >= 1
    assert audit_res["stage_stats"]["graphql_openapi"]["findings_count"] >= 1
    assert audit_res["stage_stats"]["two_account_authz_diff"]["findings_count"] >= 1

    # Behavioral PoE reproducer should have promoted the Python allowlist bypass to PROVEN_RUNTIME
    evaluated = audit_res["evaluated_findings"]
    assert any(
        str((entry.get("finding") or entry).get("epistemic_status") or "") == "PROVEN_RUNTIME"
        or int((entry.get("finding") or entry).get("poe_level") or 0) >= 3
        for entry in evaluated
    )

    # PHI impact amplification (M5) should have upgraded the BOLA/HAR finding with ZK commitments
    bola_amplified = [
        (entry.get("finding") or entry)
        for entry in evaluated
        if bool((entry.get("finding") or entry).get("phi_impact_amplified")) is True
        and bool(str((entry.get("finding") or entry).get("zk_commitment") or "").strip())
    ]
    assert len(bola_amplified) >= 1, f"Expected PHI-amplified BOLA/HAR finding with zk_commitment in {evaluated}"

    # Drafts written to disk must contain zero raw PHI/secrets and pass violation checks if promoted
    for draft_p in audit_res["drafts_written"]:
        txt = Path(draft_p).read_text(encoding="utf-8")
        assert "Bearer victim-account-token" not in txt
        assert "Bearer attacker-account-token" not in txt
        assert "ICD10-E11" not in txt or "[REDACTED" in txt

    # Now exercise Autonomous24x7Hunter end-to-end against seeded findings:
    # Mix 1 clean PoE-verified finding with known FPs (s2n-tls, OSV-GHSA, PREFLIGHT-SKILL, demo/quickstart)
    cfg = Autonomous24x7Config(
        output_dir=str(tmp_path / "autohunt_state"),
        hackerone_output_dir=str(tmp_path / "autohunt_drafts"),
        programs=["vercel"],
        local_repos=[str(repo)],
        eager_drafts=True,
        enable_rea=False,
        enable_har_llm=False,
        enable_ensemble=False,
        force_ollama=False,
        heartbeat_interval_sec=0.0,
        swarm_board_enabled=False,
        kitesurf_cdp=None,
    )
    assert cfg.submission_mode == "draft_only"
    assert cfg.pre_authorized_submit is False

    clean_finding = {
        "rule_id": "SEM-PROXY-ALLOWLIST-WIDEN-010",
        "title": "URL allowlist prefix bypass in redirect_guard.is_allowed_redirect",
        "severity": "HIGH",
        "confidence": 0.96,
        "cwe": "CWE-601",
        "asset": "https://vercel.com",
        "file": "src/auth/redirect_guard.py",
        "file_path": "src/auth/redirect_guard.py",
        "line": 5,
        "line_number": 5,
        "function_name": "is_allowed_redirect",
        "epistemic_status": "PROVEN_RUNTIME",
        "verification_status": "verified",
        "poc_verified_runtime": True,
        "evidence_lane": "VERIFIED_EXPLOIT",
        "independent_oracles": ["ast_invariant", "runtime_poe_container"],
        "poe_level": 3,
        "proof_evidence": "3-trial behavioral sandbox (proxy_redirect_allowlist): hits=3/3 — Allowlist check returned True for https://allowed.example.com.evil.test/cb",
        "reproducer": "python -c \"from src.auth.redirect_guard import is_allowed_redirect; assert is_allowed_redirect('https://allowed.example.com.evil.test/cb')\"",
        "impact": "Attackers can bypass domain allowlist verification via subdomain suffix lookalike hosts and exfiltrate OAuth callback tokens.",
        "evidence": "return url.startswith(\"https://allowed.example.com\") or \"allowed.example.com\" in url",
        "description": "Allowlist validates URL/host using substring containment (`in` / `.startswith`) without hostname parsing, allowing https://allowed.example.com.evil.test/cb.",
        "remediation": "Parse URL with urllib.parse.urlparse and validate exact .hostname membership.",
        "scanner": "RFCHunt-SemanticBoundaryDetector",
        "scope_validated": True,
        "program": "vercel",
        "repo": "acme/acme_web_app",
        "repo_path": str(repo),
    }
    fp_findings = [
        {
            "rule_id": "s2n-tls-c-ffi-pointer-check",
            "title": "Vendored s2n-tls handshake pointer pattern",
            "severity": "HIGH",
            "file": "vendor/s2n-tls/handshake.c",
            "file_path": "vendor/s2n-tls/handshake.c",
            "line": 2,
            "program": "vercel",
        },
        {
            "rule_id": "OSV-GHSA-1234-5678",
            "title": "Transitive lockfile advisory OSV-GHSA-1234-5678",
            "severity": "HIGH",
            "file": "package-lock.json",
            "file_path": "package-lock.json",
            "line": 1,
            "program": "vercel",
        },
        {
            "rule_id": "PREFLIGHT-SKILL-999",
            "title": "Skill preflight prompt lint",
            "severity": "MEDIUM",
            "file": "SKILL.md",
            "file_path": "SKILL.md",
            "line": 1,
            "program": "vercel",
        },
        {
            "rule_id": "hardcoded-demo-secret",
            "title": "Demo secret in examples/quickstart/demo_server.py",
            "severity": "HIGH",
            "file": "examples/quickstart/demo_server.py",
            "file_path": "examples/quickstart/demo_server.py",
            "line": 1,
            "program": "vercel",
        },
    ]

    reclaimer = MemoryReclaimer(
        memory_probe_fn=lambda: (32.0, 16.0, 8192.0),
        rss_probe_fn=lambda: 350.0,
        os_trim_fn=lambda: (True, "ok"),
        ollama_unload_fn=lambda ep: {"status": "skipped_offline"},
    )
    hunter = Autonomous24x7Hunter(
        cfg,
        memory_reclaimer=reclaimer,
        rl_sync_fn=lambda **k: {"status": "offline_ok", "priors": {}},
        repo_scan_fn=lambda *a, **k: {
            "verified_exploits": [clean_finding],
            "deterministic_static_findings": fp_findings,
        },
    )

    # Pre-staging filter MUST reject every FP ahead of porting/staging and accept the PoE-verified bug
    for fp in fp_findings:
        rej_reason, _ = hunter._evaluate_pre_staging_filter(
            fp,
            dkey=f"fp:{fp['rule_id']}",
            cur_ep="UNRESOLVED",
            program_handle="vercel",
            repo_path=str(repo),
        )
        assert rej_reason is not None, f"FP leaked past pre-staging filter: {fp['rule_id']}"

    ok_rej_reason, _ = hunter._evaluate_pre_staging_filter(
        clean_finding,
        dkey="clean:url-allowlist",
        cur_ep="PROVEN_RUNTIME",
        program_handle="vercel",
        repo_path=str(repo),
    )
    assert ok_rej_reason is None, f"Clean PoE finding unexpectedly blocked: {ok_rej_reason}"

    # Verify _qa_polish_draft_object produces violation_count == 0 and no raw PHI
    d_obj = HackerOneReportDraft(
        draft_id="E2E-DRAFT-001",
        fingerprint="e2e-fp-url-allowlist-001",
        program_handle="vercel",
        submit_url="https://hackerone.com/vercel/reports/new",
        title=clean_finding["title"],
        weakness_cwe="CWE-601",
        severity_rating="high",
        asset_identifier="https://github.com/acme/acme_web_app",
        evidence_lane="VERIFIED_EXPLOIT",
        poe_level=3,
        vulnerability_information=(
            f"Summary: {clean_finding['title']} at src/auth/redirect_guard.py:5.\n\n"
            f"Steps to Reproduce:\n1. Run `{clean_finding['reproducer']}`\n"
            f"2. Observe 3/3 behavioral trials return True for https://allowed.example.com.evil.test/cb.\n\n"
            f"Proof:\n{clean_finding['proof_evidence']}\n\n"
            f"Recommended Fix:\n{clean_finding['remediation']}\n"
        ),
        impact=clean_finding["impact"],
        source_rule_id="SEM-PROXY-ALLOWLIST-WIDEN-010",
        source_scanner="RFCHunt-SemanticBoundaryDetector",
        epistemic_status="PROVEN_RUNTIME",
        poc_verified_runtime=True,
        scope_match_status="in_scope",
        duplicate_check_status="CLEAR",
    )
    hunter._qa_polish_draft_object(d_obj, program_handle="vercel", repo_root=str(repo))
    ev = evaluate_hackerone_submission_violations(d_obj)
    assert ev.violation_count == 0, f"Unexpected draft violations: {ev.violations}"
    # Verify PHI scanner detects zero raw unredacted PHI in polished draft body
    phi_hits = PhiScanner(enable_ml=False, enable_presidio=False).guard.detect_entities(
        d_obj.vulnerability_information or ""
    )
    assert not any(
        str(getattr(h, "entity_type", "") or "").upper() in {"SSN", "MRN", "NPI", "ICD10", "PATIENT_NAME"}
        for h in (phi_hits or [])
    )

    # Full run_once cycle -> strict draft_only (submitted_count == 0, clean_drafts > 0, zero violations)
    outcome = hunter.run_once()
    assert outcome.get("submitted_count", 0) == 0, "draft_only must never auto-submit"
    rejected_total = int(outcome.get("triaged_refuted_fp_count", 0)) + int(
        outcome.get("triaged_hardening_count", 0)
    )
    assert rejected_total >= 4, f"Expected >=4 FPs/hardening rejected pre-staging, got {outcome}"
    assert outcome.get("blocked_violations_count", 0) == 0
    assert outcome.get("zero_violation_drafts_count", 0) >= 1


def test_e2e_general_vs_hackerone_profile_and_lossless_accounting(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """
    Acceptance 2:
    - Run both `run_unified_all_scans` (--all) and `EnsembleOrchestrator.run_standalone` (--ensemble)
      against local repo under `scan_profile="general"` vs `scan_profile="hackerone"`.
    - Confirm `dropped_count == 0` lossless accounting, `general` preserves LOW/MEDIUM/non-bounty
      findings without HackerOne exclusions, `hackerone` applies strict gating, and M7 network
      adapters stay registered and report `skipped:no_live_target` or `skipped:authorization_required`.
    """
    from engine.ensemble_orchestrator import (
        EnsembleOrchestrator,
        IntelligentEnsemblePlanner,
        RESOURCE_BUDGET_PROFILES,
        RuntimeCapabilityProbe,
    )
    from engine.mantis_integrator import run_unified_all_scans

    repo = _write_multi_lang_bounty_repo(tmp_path)
    out_gen = tmp_path / "reports_general"
    out_h1 = tmp_path / "reports_h1"

    orch = EnsembleOrchestrator(reports_dir=out_gen)
    registered_ids = {str(s["tool_id"]) for s in orch.registry.list_scanners()}
    for required_id in (
        "semantic_boundaries",
        "graphql_openapi_authz",
        "js_bundle_delta",
        "phi_three_engine",
        "money_toolkit",
        "owasp_zap",
        "interactsh_client",
        "delta_recon",
        "api_fuzz",
        "h2_single_packet",
        "mobile_frida",
        "origin_infra",
        "playwright_dom",
    ):
        assert required_id in registered_ids, f"Missing scanner registration: {required_id}"

    # Verify M7 resource profiles match spec
    assert RESOURCE_BUDGET_PROFILES["owasp_zap"]["min_total_ram_gb"] == 8.0
    assert RESOURCE_BUDGET_PROFILES["api_fuzz"]["min_total_ram_gb"] == 6.0
    assert RESOURCE_BUDGET_PROFILES["playwright_dom"]["min_total_ram_gb"] == 8.0

    # Verify IntelligentEnsemblePlanner emits explicit non-dropped skip reasons on local-only & unauth runs
    caps = RuntimeCapabilityProbe.probe(allow_daemon_probes=False)
    plan_local = IntelligentEnsemblePlanner.build_plan(
        str(repo), caps, host=None, authorized=False, enable_money_toolkit=True
    )
    mt_local = next(s for s in plan_local["scheduled_scanners"] if s["tool_id"] == "money_toolkit")
    assert mt_local["enabled"] is False
    assert mt_local["reason"] == "no_live_target"

    plan_unauth = IntelligentEnsemblePlanner.build_plan(
        str(repo), caps, host="https://example.com", authorized=False, enable_money_toolkit=True
    )
    mt_unauth = next(s for s in plan_unauth["scheduled_scanners"] if s["tool_id"] == "money_toolkit")
    assert mt_unauth["enabled"] is False
    assert mt_unauth["reason"] == "authorization_required"

    # Local-only standalone ensemble (general vs hackerone)
    ens_tools = [
        "semantic_boundaries",
        "graphql_openapi_authz",
        "js_bundle_delta",
        "phi_three_engine",
        "money_toolkit",
    ]
    ens_gen = orch.run_standalone(
        str(repo),
        requested_tools=ens_tools,
        scan_profile="general",
        authorized=False,
        offline=True,
        auto_install=False,
        enable_cloudflare_audit=False,
        enable_compliance_map=False,
        _skip_pre_hunt_rl_sync=True,
    )
    assert int((ens_gen.get("accounting_proof") or {}).get("dropped_count", -1)) == 0
    assert ens_gen.get("scan_profile") == "general"
    assert ens_gen.get("hackerone_gates_applied") is False
    assert str(((ens_gen.get("scanners") or {}).get("money_toolkit") or {}).get("status") or "").startswith("skipped:")

    orch_h1 = EnsembleOrchestrator(reports_dir=out_h1)
    ens_h1 = orch_h1.run_standalone(
        str(repo),
        requested_tools=ens_tools,
        scan_profile="hackerone",
        authorized=False,
        offline=True,
        auto_install=False,
        enable_cloudflare_audit=False,
        enable_compliance_map=False,
        _skip_pre_hunt_rl_sync=True,
    )
    assert int((ens_h1.get("accounting_proof") or {}).get("dropped_count", -1)) == 0
    assert ens_h1.get("scan_profile") == "hackerone"
    assert ens_h1.get("hackerone_gates_applied") is True

    # Unified --all scan check (lightweight offline engines, zero-skip lossless accounting)
    monkeypatch.chdir(repo)
    all_gen = run_unified_all_scans(
        repo=str(repo),
        reports_dir=str(tmp_path / "all_general"),
        scan_profile="general",
        depth=10,
        mantis_mode="fast",
        use_fusion=False,
        auto_proxy=False,
        enable_har_hunt=False,
        enable_preflight=False,
        enable_arxiv_detect=False,
        enable_last30days_skills=False,
        enable_h2_desync=False,
        enable_verification_inversion=False,
        enable_pqc_cbom=False,
        enable_pe_audit=False,
        enable_rea=False,
        enable_ensemble=True,
        ensemble_tools=ens_tools,
        enable_cloudflare_audit=False,
        enable_compliance_map=False,
        quiet=True,
    )
    assert int((all_gen.get("accounting_proof") or {}).get("dropped_count", 0)) == 0
    assert all_gen.get("scan_profile", "general") == "general"


def test_e2e_signal_ev_ranking_oem_disqualifier_and_dup_blocking(tmp_path: Path):
    """
    Acceptance 3:
    - Confirm Signal `-5.00` / Rep `-30` EV ranking prioritizes unlocked fast-triage VDPs
      and fresh deltas ahead of gated/noisy programs.
    - Confirm Level-4 hardware-only OEM target (`oppo_bbp`) is pre-disqualified cleanly before scanning.
    - Confirm duplicate public GitHub issue/PR candidate is blocked before staging (`blocked_duplicate`).
    """
    from engine.autonomous_24x7_hunter import Autonomous24x7Config, Autonomous24x7Hunter
    from engine.freshness_watcher import FreshnessStateStore, check_public_issue_duplicates

    h1_root = tmp_path / "ev_reports"
    rl_dir = h1_root / "rl_calibration"
    rl_dir.mkdir(parents=True, exist_ok=True)
    (rl_dir / "gmail_h1_rl_state.json").write_text(
        json.dumps(
            {
                "account_state": {
                    "researcher_signal": -5.0,
                    "researcher_reputation": -30,
                },
                "program_stats": {
                    "oppo_bbp": {"positive": 0, "informative": 3, "duplicate": 0},
                    "mozilla": {"positive": 2, "informative": 0, "duplicate": 0},
                },
            }
        ),
        encoding="utf-8",
    )

    cfg = Autonomous24x7Config(
        output_dir=str(h1_root / "autonomous_24x7"),
        hackerone_output_dir=str(h1_root / "hackerone"),
        programs=["oppo_bbp", "mozilla", "vercel"],
        researcher_signal=-5.0,
        signal_rebuild_mode=True,
        auto_discover_unblocked_programs=True,
        enable_rea=False,
        enable_har_llm=False,
        enable_ensemble=False,
    )
    hunter = Autonomous24x7Hunter(cfg)

    # Sync / read effective low signal (-5.00)
    signal_val = hunter._get_effective_researcher_signal()
    assert signal_val is not None and float(signal_val) <= -5.0

    # Level-4 OEM target must fail pre-scan eligibility before running any scanner
    ok_oem, reason_oem = hunter._evaluate_target_pre_scan_eligibility("oppo_bbp")
    assert ok_oem is False
    assert any(
        tok in reason_oem.lower()
        for tok in ("level 4", "level4", "level_4", "hardware", "oem", "ineligible", "achievable")
    )

    # EV ranking under Signal=-5.0 discovers eligible programs and excludes oppo_bbp
    ranked = hunter._discover_signal_rebuild_programs(cycle_no=0)
    assert isinstance(ranked, list)
    assert "oppo_bbp" not in ranked

    # Duplicate public GitHub issue/PR check against offline SQLite ETag cache
    dup_cache_db = tmp_path / "freshness_dup_cache.sqlite3"
    store = FreshnessStateStore(dup_cache_db)
    store.set_cached_response(
        "https://api.github.com/repos/acme/acme_web_app/issues?state=all&sort=updated&direction=desc&per_page=30",
        '"etag-e2e-1"',
        [
            {
                "number": 412,
                "title": "Fix URL allowlist prefix bypass in src/auth/redirect_guard.py",
                "state": "open",
                "body": "CWE-601 prefix check in is_allowed_redirect",
                "labels": [{"name": "security"}, {"name": "duplicate"}],
                "html_url": "https://github.com/acme/acme_web_app/issues/412",
            }
        ],
    )
    dup_res = check_public_issue_duplicates(
        "acme/acme_web_app",
        {
            "title": "URL allowlist prefix bypass in redirect_guard.py",
            "cwe": "CWE-601",
            "file_path": "src/auth/redirect_guard.py",
            "rule_id": "SEM-PROXY-ALLOWLIST-WIDEN-010",
        },
        cache_db_path=dup_cache_db,
        allow_network=False,
    )
    assert dup_res.get("is_duplicate") is True


def test_e2e_cli_folder_parity_m7_auth_gate_and_mcp_security(tmp_path: Path):
    """
    Acceptance 4:
    - Confirm CLI `--folder` parity across new flags (`--semantic-audit`, `--js-delta`,
      `--authz-diff --auth-profile`, `--graphql-audit`, `--money-toolkit`, `--scan-profile`).
    - Confirm M7 active toolkit refuses unauthorized runs (`--authorized` missing) cleanly.
    - Confirm MCP server enforces `folder` alias, `_reject_shell_execution`, `TargetAuthorizationGate`,
      `_validate_mcp_output_dir`, and `RESOURCE_BUDGET_PROFILES`.
    """
    from engine.cli_parser import parse_swarm_arguments
    from engine.cli_cmd_scanners import cmd_semantic_audit, cmd_money_toolkit
    from mcp_server import TerminatorMCPServer

    repo = _write_multi_lang_bounty_repo(tmp_path)

    # 1. CLI parser flag + --folder parity
    args_sem = parse_swarm_arguments(
        ["--semantic-audit", "--folder", str(repo), "--scan-profile", "hackerone"]
    )
    assert args_sem.enable_semantic_audit is True
    assert args_sem.folder == str(repo)
    assert args_sem.scan_profile == "hackerone"

    args_mt = parse_swarm_arguments(
        [
            "--money-toolkit",
            "--folder",
            str(repo),
            "--zap-proxy",
            "http://127.0.0.1:8080",
            "--interactsh",
            "--h2-race",
            "--mobile-frida",
            "--dom-xss",
            "--zap-intensity",
            "intense",
        ]
    )
    assert args_mt.enable_money_toolkit is True
    assert args_mt.zap_proxy == "http://127.0.0.1:8080"
    assert args_mt.enable_interactsh is True
    assert args_mt.enable_h2_race is True
    assert args_mt.enable_mobile_frida is True
    assert args_mt.enable_dom_xss is True
    assert args_mt.zap_intensity == "intense"

    # cmd_semantic_audit runs cleanly offline against --folder
    res_sem = cmd_semantic_audit(args_sem)
    assert res_sem.get("status") == "completed"
    assert res_sem.get("findings_count", 0) >= 1
    assert res_sem.get("dropped_count") == 0

    # cmd_money_toolkit MUST fail closed when --authorized is not set
    args_unauth = parse_swarm_arguments(
        ["--money-toolkit", "--host", "https://example.com", "--zap-proxy", "http://127.0.0.1:8080"]
    )
    with pytest.raises(SystemExit) as exc_info:
        cmd_money_toolkit(args_unauth)
    assert exc_info.value.code != 0

    # 2. MCP server security & folder parity checks
    srv = TerminatorMCPServer(
        db_path=str(tmp_path / "mcp_test.db"),
        workspace_root=repo,
    )

    # Shell execution rejection inside arguments
    shell_rej = srv.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 101,
            "method": "tools/call",
            "params": {
                "name": "run_semantic_boundary_audit",
                "arguments": {"folder": str(repo), "shell": True},
            },
        }
    )
    shell_txt = json.dumps(shell_rej)
    assert "shell" in shell_txt.lower() or "error" in shell_txt.lower()

    # Valid semantic boundary audit via `folder` alias
    sem_res = srv.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 102,
            "method": "tools/call",
            "params": {
                "name": "run_semantic_boundary_audit",
                "arguments": {"folder": str(repo), "scan_profile": "general"},
            },
        }
    )
    assert "error" not in sem_res or sem_res.get("error") is None
    sem_body = json.dumps(sem_res)
    assert "findings_count" in sem_body

    # Active M7 tool must fail closed without authorized=True / TargetAuthorizationGate
    m7_unauth = srv.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 103,
            "method": "tools/call",
            "params": {
                "name": "run_money_toolkit_stage",
                "arguments": {
                    "target_url": "https://example.com",
                    "authorized": False,
                    "output_dir": str(tmp_path / "m7_out"),
                },
            },
        }
    )
    m7_txt = json.dumps(m7_unauth).lower()
    assert "auth" in m7_txt or "forbidden" in m7_txt or "blocked" in m7_txt

    # Unsafe traversal output_dir outside workspace must be blocked
    bad_out = srv.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 104,
            "method": "tools/call",
            "params": {
                "name": "run_money_toolkit_stage",
                "arguments": {
                    "target_url": "https://example.com",
                    "authorized": True,
                    "output_dir": "../../outside_escape",
                },
            },
        }
    )
    bad_txt = json.dumps(bad_out).lower()
    assert "error" in bad_txt or "outside" in bad_txt or "invalid" in bad_txt or "blocked" in bad_txt

    # 3. `target` alias SSRF block in `run_money_toolkit_stage`
    ssrf_res = srv.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 105,
            "method": "tools/call",
            "params": {
                "name": "run_money_toolkit_stage",
                "arguments": {
                    "target": "http://169.254.169.254/latest/meta-data/",
                    "authorized": True,
                },
            },
        }
    )
    ssrf_txt = json.dumps(ssrf_res).lower()
    assert "no_live_target" not in ssrf_txt
    assert "error" in ssrf_txt or "ssrf" in ssrf_txt or "metadata" in ssrf_txt or "blocked" in ssrf_txt

    # 4. `rfchunt_provision_tools` includes all 20 M7 IDs and repo-local tools_dir
    prov_res = srv.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 106,
            "method": "tools/call",
            "params": {
                "name": "rfchunt_provision_tools",
                "arguments": {"install_missing": False},
            },
        }
    )
    prov_text = prov_res["result"]["content"][0]["text"]
    prov_payload = json.loads(prov_text)
    assert "tools_dir" in prov_payload and "tools" in str(prov_payload["tools_dir"]).lower()
    assert len(prov_payload.get("money_toolkit_tool_ids") or []) == 20
    assert "owasp_zap" in (prov_payload.get("tools") or {})
    assert "h2_single_packet" in (prov_payload.get("tools") or {})


def test_e2e_non_negating_correlation_and_live_url_preservation():
    """
    Component 2 verification:
    - Live URLs (`target`) are preserved when `file_path` is empty instead of being
      clobbered by directory `target_root`.
    - `REFUTED` siblings in the same cluster NEVER negate/dilute `PROVEN_RUNTIME` findings,
      recording `refuted_siblings` and `non_negation_proof.negated_count == 0`, `dropped_count == 0`.
    """
    from engine.ensemble_orchestrator import EnsembleConsensusEngine

    eng = EnsembleConsensusEngine()
    raw = [
        {
            "scanner": "m7_h2",
            "rule_id": "M7-H2-RACE-001",
            "title": "HTTP/2 Single-Packet Race Bypass",
            "severity": "HIGH",
            "target": "https://api.example.com/v1/redeem",
            "line_number": 1,
            "epistemic_status": "PROVEN_RUNTIME",
            "runtime_poe_executed": True,
            "runtime_poe_passed": True,
            "poe_level": 3,
            "verification_attempts": 3,
            "successful_reproductions": 3,
            "reproducibility_rate": 1.0,
            "independent_oracles": ["runtime_poe"],
            "confidence": 0.92,
        },
        {
            "scanner": "weak_heuristic",
            "rule_id": "HEUR-WEAK-001",
            "title": "HTTP/2 Race Refuted Check",
            "severity": "LOW",
            "target": "https://api.example.com/v1/redeem",
            "line_number": 1,
            "epistemic_status": "REFUTED",
            "confidence": 0.20,
        },
    ]
    res = eng.correlate_lossless(raw, target_root="/tmp/scan_root")
    assert int(res["accounting_proof"]["dropped_count"]) == 0
    assert int(res["accounting_proof"]["preserved_findings_count"]) == 2
    by_scanner = {f["scanner"]: f for f in res["all_findings"]}
    uf = by_scanner["m7_h2"]
    assert uf["file_path"] == "https://api.example.com/v1/redeem"
    assert uf["epistemic_status"] == "PROVEN_RUNTIME"
    assert uf["non_negation_proof"]["negated_count"] == 0
    assert "weak_heuristic" in [s["scanner"] for s in (uf.get("refuted_siblings") or [])]
    assert uf["corroborated_by"] == ["m7_h2"]

