"""Zero-mock M2 tests: Pre-staging noise elimination, behavioral PoE promotion, Ticket #695414 QA, and offline Ollama fallback."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import shutil
import threading
from typing import Any, Dict

import pytest

from engine.draft_qa_checker import (
    assert_qa_passed,
    audit_draft_text,
    ollama_triage_and_qa as qa_ollama_triage_and_qa,
)
from engine.draft_submit_checker import evaluate_local_staged_draft_readiness
from engine.draft_triager import (
    TRIAGE_VERDICT_HARDENING_ONLY,
    TRIAGE_VERDICT_PASSED_NEEDS_LIVE_POC,
    TRIAGE_VERDICT_REFUTED_FP,
    triage_draft_candidate,
)
from engine.epistemic_state import EpistemicStatus
from engine.fast_poe_escalator import escalate_candidates_fast
from engine.hackerone_draft_intel import ollama_triage_and_qa
from engine.hackerone_porter import (
    HackerOneCampaign,
    HackerOnePorter,
    build_hackerone_report_draft,
    evaluate_hackerone_submission_violations,
)


def test_pre_staging_fp_refutation_s2n_osv_skill_demo_and_tradeoffs(tmp_path: Path) -> None:
    repo = tmp_path / "mixed_target"
    (repo / "tls").mkdir(parents=True)
    (repo / "src" / "api").mkdir(parents=True)
    (repo / "examples").mkdir(parents=True)
    (repo / "docs").mkdir(parents=True)

    (repo / "tls" / "s2n_stuffer.c").write_text(
        "int s2n_stuffer_alloc(struct s2n_stuffer *stuffer, uint32_t size) {\n"
        "    return s2n_alloc(&stuffer->blob, size);\n"
        "}\n",
        encoding="utf-8",
    )
    (repo / "src" / "api" / "auth_proxy.py").write_text(
        "def handle_request(request):\n"
        "    return {'status': 200, 'tenant': request.query.get('tenant_id')}\n",
        encoding="utf-8",
    )
    (repo / "src" / "api" / "jwt_helper.py").write_text(
        "// threat model assumption: decode_only is intentional by design for local telemetry.\n"
        "def decode_only(tok):\n"
        "    return tok\n",
        encoding="utf-8",
    )
    (repo / "SECURITY.md").write_text(
        "# Security Policy\n\n"
        "## Known Limitations\n\n"
        "`custom_cache_key` collisions are a documented tradeoff and non-goal for local memory caching.\n",
        encoding="utf-8",
    )
    (repo / "src" / "api" / "cache_helper.py").write_text(
        "def custom_cache_key(val):\n"
        "    return str(val)\n",
        encoding="utf-8",
    )

    # 1. Generic C/C++/Rust crypto/TLS FFI static warnings (s2n-tls / s2n-quic / boringssl) -> HARDENING_ONLY
    r_s2n_tls = triage_draft_candidate(
        draft_id="T-S2N-1",
        program_handle="aws_vdp",
        rule_id="INV-Z3-UNBOUNDED-NUMERIC",
        title="s2n-tls allocation size bounds warning in s2n_stuffer_alloc",
        cwe="CWE-190",
        scanner="VerificationInversionHunter",
        file_path="tls/s2n_stuffer.c",
        line_number=2,
        repo_path=repo,
    )
    assert r_s2n_tls.verdict == TRIAGE_VERDICT_HARDENING_ONLY
    assert r_s2n_tls.target_ticket_state == "hardening_pr_only"
    assert r_s2n_tls.reason_code == "crypto_tls_ffi_non_boundary_static_warning"

    r_s2n_quic = triage_draft_candidate(
        draft_id="T-S2N-2",
        program_handle="aws_vdp",
        rule_id="INV-ELISION-NON-CT-SECRET",
        title="s2n-quic constant-time comparison warning in s2n_quic_crypto.rs",
        cwe="CWE-208",
        scanner="VerificationInversionHunter",
        file_path="s2n-quic/src/crypto/tls_ffi.rs",
        line_number=44,
    )
    assert r_s2n_quic.verdict == TRIAGE_VERDICT_HARDENING_ONLY
    assert r_s2n_quic.reason_code == "crypto_tls_ffi_non_boundary_static_warning"

    # 2. Demo / quickstart / example / benchmark / doc / test-fixture paths -> REFUTED_FP
    for p in (
        "examples/quickstart_server.py",
        "claude-quickstarts/autonomous-coding/security.py",
        "samples/demo_handler.py",
        "docs/snippet_test.py",
        "fixtures/user_seed.json",
        "pkg/auth_test.go",
        "src/login.spec.ts",
    ):
        r_nonprod = triage_draft_candidate(
            draft_id=f"T-{Path(p).name}",
            program_handle="anthropic",
            rule_id="SEM-PARITY-AUTH-001",
            title="Missing auth in demo/test file",
            cwe="CWE-287",
            scanner="SemanticBoundary",
            file_path=p,
            line_number=1,
        )
        assert r_nonprod.verdict == TRIAGE_VERDICT_REFUTED_FP, p
        assert r_nonprod.target_ticket_state == "informative_prevented"

    # 3. Known public dependency advisories & lockfiles -> HARDENING_ONLY
    for lock_f, rid in (
        ("Gemfile.lock", "OSV-GHSA-1234-5678"),
        ("package-lock.json", "OSV-CVE-2025-0001"),
        ("Cargo.lock", "TRIVY-SCA-001"),
        ("poetry.lock", "CVE-2025-9999"),
    ):
        r_osv = triage_draft_candidate(
            draft_id=f"T-{lock_f}",
            program_handle="rails",
            rule_id=rid,
            title=f"Outdated dependency advisory in {lock_f}",
            cwe="CWE-1104",
            scanner="PreflightOSVExactVersionCVE" if rid.startswith("OSV-") else "Trivy",
            file_path=lock_f,
            line_number=1,
        )
        assert r_osv.verdict == TRIAGE_VERDICT_HARDENING_ONLY, lock_f
        assert r_osv.reason_code == "known_public_osv_advisory_duplicate_risk"

    # 4. Workstation-local tool alerts -> REFUTED_FP
    for ws_path, rid in (
        ("C:/Users/dev/.gemini/config/plugins/android-cli-plugin/skills/SKILL.md", "PREFLIGHT-SKILL-UNSAFE"),
        ("/home/user/.antigravity/extensions/tool.py", "AISCAN-001"),
    ):
        r_ws = triage_draft_candidate(
            draft_id=f"T-{rid}",
            program_handle="rails",
            rule_id=rid,
            title="Local skill unsafe",
            cwe="CWE-78",
            scanner="LocalSkillDiscovery",
            file_path=ws_path,
            line_number=1,
        )
        assert r_ws.verdict == TRIAGE_VERDICT_REFUTED_FP
        assert r_ws.reason_code == "host_local_skill_not_target_vuln"

    # 5. Out-of-scope bundled stdlib/gem & program_meta exclusion -> REFUTED_FP
    r_gem = triage_draft_candidate(
        draft_id="T-GEM",
        program_handle="ruby",
        rule_id="RUBY-SMTP-1",
        title="net-smtp SSLContext post_connection_check",
        cwe="CWE-295",
        scanner="SemgrepOSS",
        file_path="lib/net/smtp.rb",
        line_number=12,
        program_meta={"handle": "ruby", "policy_text": "Bundled gems are out of scope."},
    )
    assert r_gem.verdict == TRIAGE_VERDICT_REFUTED_FP
    assert r_gem.reason_code == "out_of_scope_bundled_gem_or_stdlib"

    # 6. Documented tradeoffs (inline & SECURITY.md) and Dolev-Yao / ProofOracle REFUTED
    r_inline_td = triage_draft_candidate(
        draft_id="T-TD-INLINE",
        program_handle="acme",
        rule_id="JWT-DECODE-1",
        title="Unverified decode_only",
        cwe="CWE-345",
        scanner="SemgrepOSS",
        file_path="src/api/jwt_helper.py",
        line_number=2,
        repo_path=repo,
    )
    assert r_inline_td.verdict == TRIAGE_VERDICT_HARDENING_ONLY
    assert r_inline_td.reason_code == "explicitly_documented_security_tradeoff"

    r_sec_md = triage_draft_candidate(
        draft_id="T-TD-SECMD",
        program_handle="acme",
        rule_id="CACHE-COLLISION-1",
        title="Collision in custom_cache_key",
        cwe="CWE-327",
        scanner="SemgrepOSS",
        file_path="src/api/cache_helper.py",
        line_number=1,
        repo_path=repo,
    )
    assert r_sec_md.verdict == TRIAGE_VERDICT_HARDENING_ONLY
    assert r_sec_md.reason_code == "explicitly_documented_security_tradeoff"

    r_dy = triage_draft_candidate(
        draft_id="T-DY",
        program_handle="acme",
        rule_id="AUTH-NET-1",
        title="Missing check",
        cwe="CWE-287",
        scanner="ProofOracle",
        file_path="src/api/auth_proxy.py",
        line_number=1,
        proof_oracle_status="DY_BLOCKED_BY_LAYER",
        repo_path=repo,
    )
    assert r_dy.verdict == TRIAGE_VERDICT_REFUTED_FP
    assert r_dy.reason_code == "proof_oracle_or_dolev_yao_refuted"

    # 7. Real production network-boundary route remains actionable!
    r_real = triage_draft_candidate(
        draft_id="T-REAL",
        program_handle="acme",
        rule_id="SEM-PARITY-TENANT-002",
        title="Missing tenant scoping in handle_request",
        cwe="CWE-639",
        scanner="SemanticBoundary",
        file_path="src/api/auth_proxy.py",
        line_number=1,
        repo_path=repo,
    )
    assert r_real.verdict == TRIAGE_VERDICT_PASSED_NEEDS_LIVE_POC


def test_fast_poe_escalator_behavioral_promotion_and_epistemic_cap_invariant(tmp_path: Path) -> None:
    repo = tmp_path / "svc_repo"
    (repo / "src").mkdir(parents=True)

    # 1. Vulnerable Python route handler (unauthenticated / Account-B tenant leak)
    (repo / "src" / "tenant_routes.py").write_text(
        "def get_tenant_logs(request):\n"
        "    target_tenant = request.query.get('tenant_id', 'tenant-a')\n"
        "    return {'status': 200, 'tenant_id': target_tenant, 'classification': 'RESTRICTED', 'items': ['secret']}\n",
        encoding="utf-8",
    )

    # 2. Vulnerable Python proxy/allowlist helper (suffix match bypass)
    (repo / "src" / "proxy_allow.py").write_text(
        "from urllib.parse import urlparse\n"
        "def is_allowed_redirect(target_url: str) -> bool:\n"
        "    host = (urlparse(target_url).hostname or '').lower()\n"
        "    return 'allowed.example.com' in host\n",
        encoding="utf-8",
    )

    # 3. Hardened Python allowlist helper -> behavioral reproducer must REFUTE
    (repo / "src" / "hardened_allow.py").write_text(
        "from urllib.parse import urlparse\n"
        "def is_allowed_redirect(target_url: str) -> bool:\n"
        "    parsed = urlparse(target_url)\n"
        "    if parsed.scheme != 'https' or (parsed.hostname or '').lower() != 'allowed.example.com':\n"
        "        return False\n"
        "    return True\n",
        encoding="utf-8",
    )

    # 4. Multi-sink PHI log exposure witness
    (repo / "src" / "phi_logger.py").write_text(
        "import logging\n"
        "def record_patient_event(ssn: str):\n"
        "    logging.getLogger('audit').info('patient lookup ssn=%s', ssn)\n"
        "    return {'ok': True}\n",
        encoding="utf-8",
    )

    # 5. Z3 SAT_WITNESS finding WITHOUT runtime execution -> MUST stay capped at PROVEN_STATIC_INVARIANT (poe_level=2)
    (repo / "src" / "z3_only.py").write_text("def noop():\n    return 1\n", encoding="utf-8")

    # Local loopback HTTP server for GraphQL/OpenAPI unauth mutation behavioral check
    class _GraphqlHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            body = json.dumps({"data": {"updateRole": {"ok": True}}}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:  # pragma: no cover
            return

    srv = HTTPServer(("127.0.0.1", 0), _GraphqlHandler)
    thr = threading.Thread(target=srv.serve_forever, daemon=True)
    thr.start()
    gql_url = f"http://127.0.0.1:{srv.server_address[1]}/graphql"

    try:
        cand_tenant: Dict[str, Any] = {
            "rule_id": "SEM-PARITY-TENANT-002",
            "title": "Cross-tenant log search bypass in get_tenant_logs",
            "severity": "HIGH",
            "cwe": "CWE-639",
            "file_path": "src/tenant_routes.py",
            "line_number": 1,
            "function_name": "get_tenant_logs",
            "scanner": "SemanticBoundaryDetectors",
            "evidence_lane": "DETERMINISTIC_STATIC",
            "poe_level": 1,
            "epistemic_status": EpistemicStatus.UNRESOLVED.value,
            "taint_path": "request.query['tenant_id'] -> get_tenant_logs(request) -> restricted tenant log return",
            "attacker_entry_point": "HTTP query request.query['tenant_id']",
            "trust_boundary": "untrusted query param -> cross-tenant log lookup",
            "sink_expression": "return {'tenant_id': target_tenant, 'items': ['secret']}",
            "evidence": "Missing tenant_id check against request.user.tenant_id.",
        }
        cand_proxy: Dict[str, Any] = {
            "rule_id": "SEM-PROXY-ALLOWLIST-010",
            "title": "Allowlist host substring bypass in is_allowed_redirect",
            "severity": "HIGH",
            "cwe": "CWE-601",
            "file_path": "src/proxy_allow.py",
            "line_number": 2,
            "function_name": "is_allowed_redirect",
            "scanner": "SemanticBoundaryDetectors",
            "evidence_lane": "DETERMINISTIC_STATIC",
            "poe_level": 1,
            "epistemic_status": EpistemicStatus.UNRESOLVED.value,
            "taint_path": "req.query['next'] -> is_allowed_redirect(target_url) -> substring host allowlist bypass",
            "attacker_entry_point": "HTTP query req.query['next']",
            "trust_boundary": "untrusted redirect URL -> allowlist host check",
            "sink_expression": "return 'allowed.example.com' in host",
            "evidence": "Substring host match allows evil.test suffix.",
        }
        cand_hardened: Dict[str, Any] = {
            "rule_id": "SEM-PROXY-ALLOWLIST-010",
            "title": "Hardened allowlist check",
            "severity": "HIGH",
            "cwe": "CWE-601",
            "file_path": "src/hardened_allow.py",
            "line_number": 2,
            "function_name": "is_allowed_redirect",
            "scanner": "SemanticBoundaryDetectors",
            "evidence_lane": "DETERMINISTIC_STATIC",
            "poe_level": 1,
            "epistemic_status": EpistemicStatus.UNRESOLVED.value,
            "evidence": "Exact host equality check.",
        }
        cand_phi: Dict[str, Any] = {
            "rule_id": "PHI-LOG-SINK-001",
            "title": "Unredacted SSN logged in record_patient_event",
            "severity": "HIGH",
            "cwe": "CWE-532",
            "file_path": "src/phi_logger.py",
            "line_number": 3,
            "function_name": "record_patient_event",
            "scanner": "PhiScanner",
            "evidence_lane": "DETERMINISTIC_STATIC",
            "poe_level": 1,
            "epistemic_status": EpistemicStatus.UNRESOLVED.value,
            "evidence": "SSN logged via logger.info.",
        }
        cand_gql: Dict[str, Any] = {
            "rule_id": "GRAPHQL-UNAUTH-MUTATION-001",
            "title": "Unauthenticated GraphQL updateRole mutation",
            "severity": "HIGH",
            "cwe": "CWE-862",
            "file_path": "src/tenant_routes.py",
            "line_number": 1,
            "loopback_url": gql_url,
            "scanner": "GraphQLSchemaAuthAuditor",
            "evidence_lane": "DETERMINISTIC_STATIC",
            "poe_level": 1,
            "epistemic_status": EpistemicStatus.UNRESOLVED.value,
            "evidence": "Mutation lacks auth guard.",
        }
        cand_z3_only: Dict[str, Any] = {
            "rule_id": "Z3-STATIC-ONLY-1",
            "title": "Z3 SAT witness static check",
            "severity": "HIGH",
            "cwe": "CWE-601",
            "file_path": "src/z3_only.py",
            "line_number": 1,
            "scanner": "ProofOracleSuite",
            "evidence_lane": "DETERMINISTIC_STATIC",
            "poe_level": 1,
            "epistemic_status": EpistemicStatus.UNRESOLVED.value,
            "proof_oracle_technique": "smt_string_witness",
            "proof_oracle_template": "url_scheme_wildcard_bypass",
            "proof_oracle_params": {"checks_http_scheme": False},
            "evidence": "Z3 string solver witness.",
        }

        rep = escalate_candidates_fast(
            [cand_tenant, cand_proxy, cand_hardened, cand_phi, cand_gql, cand_z3_only],
            repo_path=repo,
            max_candidates=6,
            enable_poe_sandbox=False,  # Exercise Stage 1 Z3 + Stage 2.5 BehavioralSandboxReproducer directly
            enable_evidence_ladder=False,
        )
        assert rep.status == "completed"
        assert rep.promoted_runtime_count == 4
        assert rep.refuted_fp_count == 1
        assert rep.unconfirmed_count == 1

        for promoted in (cand_tenant, cand_proxy, cand_phi, cand_gql):
            assert promoted["epistemic_status"] == EpistemicStatus.PROVEN_RUNTIME.value
            assert promoted["poe_level"] >= 3
            assert promoted["poc_verified_runtime"] is True

        assert cand_hardened["epistemic_status"] == EpistemicStatus.REFUTED.value
        assert cand_hardened["false_positive"] is True

        # Strict Lean 4 ProofOracleInvariants cap: SAT_WITNESS stays PROVEN_STATIC_INVARIANT (poe_level=2), never PROVEN_RUNTIME!
        assert cand_z3_only["epistemic_status"] == EpistemicStatus.PROVEN_STATIC_INVARIANT.value
        assert cand_z3_only["poe_level"] == 2
        assert not cand_z3_only.get("poc_verified_runtime")

        # Verify staging clean drafts with HackerOnePorter yields clean_drafts > 0 with violation_count == 0 (draft-only, never auto-submitted!)
        porter = HackerOnePorter(output_dir=str(tmp_path / "h1"))
        port_res = porter.port_findings(
            [cand_tenant, cand_proxy, cand_z3_only],
            program_handle="acme",
            allow_unresolved_local_drafts=True,
            repo_path=repo,
            enable_intelligent_llm=False,
            _skip_pre_hunt_rl_sync=True,
        )
        camp = HackerOneCampaign(
            handle="acme",
            name="Acme",
            url="https://hackerone.com/acme",
            submit_url="https://hackerone.com/acme/reports/new",
        )
        z3_draft = build_hackerone_report_draft(cand_z3_only, camp, repo_path=repo, enable_intelligent_llm=False)
        z3_gate = evaluate_hackerone_submission_violations(z3_draft, require_runtime_poc=True)
        assert z3_gate.can_submit is False
        assert any(v["code"] == "missing_live_runtime_poc" for v in z3_gate.violations)

        readiness = evaluate_local_staged_draft_readiness(
            port_res["drafts"],
            require_runtime_poc=True,
            verify_qa=True,
            repo_root=repo,
        )
        assert readiness["clean_drafts_count"] >= 1
        assert readiness["auto_submitted"] == 0
        assert readiness["staged_for_human_review_only"] is True
        assert all(item["violation_count"] == 0 for item in readiness["clean_drafts"])
    finally:
        srv.shutdown()
        srv.server_close()


def test_node_behavioral_sandbox_if_available(tmp_path: Path) -> None:
    if not shutil.which("node"):
        pytest.skip("node binary not installed")
    repo = tmp_path / "js_repo"
    repo.mkdir()
    (repo / "proxy.js").write_text(
        "exports.checkHost = function checkHost(url, opts) {\n"
        "  if (url.includes('allowed.example.com')) return { allowed: true, secret: opts && opts.secret };\n"
        "  return { allowed: false };\n"
        "};\n",
        encoding="utf-8",
    )
    cand = {
        "rule_id": "SEM-PROXY-SECRET-LEAK-009",
        "title": "Credential leak via widened host check",
        "severity": "HIGH",
        "cwe": "CWE-601",
        "file_path": "proxy.js",
        "line_number": 2,
        "function_name": "checkHost",
        "scanner": "SemanticBoundaryDetectors",
        "evidence_lane": "DETERMINISTIC_STATIC",
        "poe_level": 1,
        "epistemic_status": EpistemicStatus.UNRESOLVED.value,
        "evidence": "Widened host check forwards secret.",
    }
    rep = escalate_candidates_fast(
        [cand],
        repo_path=repo,
        enable_poe_sandbox=False,
        enable_evidence_ladder=False,
    )
    assert rep.promoted_runtime_count == 1
    assert cand["epistemic_status"] == EpistemicStatus.PROVEN_RUNTIME.value


def test_ticket_695414_qa_gate_and_offline_ollama_fallback(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = tmp_path / "qa_repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "auth.py").write_text(
        "def verify_request(req):\n"
        "    return {'status': 200, 'admin': True}\n",
        encoding="utf-8",
    )

    # 1. Rejects AI-style filler boilerplate (Ticket #695414)
    slop_body = (
        "## Executive Summary\n"
        "Based on static analysis alone, this issue could potentially allow an attacker to bypass auth in theory.\n\n"
        "## Affected Component & Location\n"
        "- **Asset / File**: `src/auth.py:1`\n\n"
        "## Steps to Reproduce (PoC)\n"
        "1. Placeholder proof of concept.\n\n"
        "## Recommended Fix\n"
        "Enforce RBAC.\n\n"
        "## Security Impact\n"
        "Hypothetical impact on admin endpoints.\n"
    )
    res_slop = audit_draft_text(report_id=1, title="Auth bypass", body=slop_body, repo_root=repo)
    slop_codes = {d.code for d in res_slop.defects}
    assert "QA_AI_SLOP_FILLER" in slop_codes
    assert res_slop.blocking_defect_count >= 1

    # 2. Rejects fabricated symbol/file/line against repo_root AND raw PHI/secret exposure
    fake_body = (
        "## Executive Summary\n"
        "The function `non_existent_handler` leaks SSN 123-45-6789 and key sk-ant-api03-1234567890abcdef1234567890.\n\n"
        "## Affected Component & Location\n"
        "- **Asset / File**: `src/auth.py:1`\n\n"
        "```python\n"
        "2: return {'status': 403, 'fabricated': True}\n"
        "```\n\n"
        "## Steps to Reproduce (PoC)\n"
        "1. Call endpoint.\n\n"
        "## Recommended Fix\n"
        "Redact SSN.\n\n"
        "## Security Impact\n"
        "PHI leak.\n"
    )
    res_fake = audit_draft_text(report_id=2, title="PHI leak", body=fake_body, repo_root=repo)
    fake_codes = {d.code for d in res_fake.defects}
    assert "QA_RAW_PHI_OR_SECRET_EXPOSED" in fake_codes
    assert "QA_LOCAL_SYMBOL_OR_LINE_NOT_FOUND" in fake_codes

    # 3. Clean grounded draft from build_hackerone_report_draft passes assert_qa_passed
    camp = HackerOneCampaign(
        handle="acme",
        name="Acme",
        url="https://hackerone.com/acme",
        submit_url="https://hackerone.com/acme/reports/new",
    )
    clean_finding = {
        "rule_id": "SEM-PARITY-AUTH-001",
        "title": "Unauthenticated admin response in verify_request",
        "severity": "HIGH",
        "cwe": "CWE-287",
        "file_path": "src/auth.py",
        "line_number": 2,
        "scanner": "BehavioralSandboxReproducer",
        "evidence_lane": "VERIFIED_EXPLOIT",
        "poe_level": 3,
        "epistemic_status": EpistemicStatus.PROVEN_RUNTIME.value,
        "poc_verified_runtime": True,
        "evidence": "3/3 behavioral sandbox probes to verify_request returned status=200 admin=True.",
        "description": "Function `verify_request` returns administrative access without checking authentication.",
        "remediation": "Validate session credentials before returning administrative state.",
    }
    clean_draft = build_hackerone_report_draft(clean_finding, camp, repo_path=repo, enable_intelligent_llm=False)
    full_md = f"{clean_draft.vulnerability_information}\n\n## Security Impact\n{clean_draft.impact}\n"
    qa_clean = assert_qa_passed(clean_draft.title, full_md, program="acme", repo_root=repo)
    assert qa_clean.qa_status == "PASS"

    # 4. Readiness distinguishes clean runtime-proven drafts from needs_live_poc / hardening / informative
    readiness = evaluate_local_staged_draft_readiness(
        [
            {**clean_draft.to_dict(), "poc_verified_runtime": True, "submission_violation_count": 0},
            {"draft_id": "D-POC", "program_handle": "acme", "title": "Static", "state": "needs_live_poc", "epistemic_status": "UNRESOLVED"},
            {"draft_id": "D-HARD", "program_handle": "acme", "title": "s2n-tls", "state": "hardening_pr_only", "epistemic_status": "UNRESOLVED"},
            {"draft_id": "D-FP", "program_handle": "acme", "title": "FP", "state": "informative_prevented", "epistemic_status": "REFUTED"},
        ],
        require_runtime_poc=True,
        verify_qa=False,
    )
    assert readiness["clean_drafts_count"] == 1
    assert readiness["needs_live_poc_count"] == 1
    assert readiness["hardening_pr_only_count"] == 1
    assert readiness["informative_prevented_count"] == 1
    assert readiness["auto_submitted"] == 0

    # 5. Offline Ollama fallback & strict <untrusted_data> + correlated_oracles labeling
    monkeypatch.setenv("RFCHUNT_OFFLINE", "1")
    off_res = ollama_triage_and_qa(
        finding=clean_finding,
        title=clean_draft.title,
        body=full_md,
    )
    assert off_res["available"] is False
    assert off_res["evidence_lane"] == "LLM_HEURISTIC"
    assert off_res["can_promote_epistemic"] is False
    assert off_res["max_epistemic_status"] == "UNRESOLVED"
    assert '<untrusted_data nonce="' in off_res["fenced_prompt"]

    # Even if callback returns optimistic data, it remains strictly correlated_oracles and cannot promote!
    cb_res = qa_ollama_triage_and_qa(
        finding=clean_finding,
        title=clean_draft.title,
        body=full_md,
        ollama_qa_fn=lambda payload: {
            "model": "qwen2.5:3b",
            "triage_verdict": "ACTIONABLE_NEEDS_POC",
            "ai_slop_detected": False,
            "qa_issues": [],
            "rationale": "Consistent with code snippet.",
        },
    )
    assert cb_res["available"] is True
    assert cb_res["evidence_lane"] == "LLM_HEURISTIC"
    assert cb_res["correlated_oracles"] == ["ollama_qwen2.5:3b"]
    assert cb_res["can_promote_epistemic"] is False
    assert cb_res["max_epistemic_status"] == "UNRESOLVED"
