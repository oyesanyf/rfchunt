"""Unit tests for source-grounded autonomous draft triage (`engine/draft_triager.py`)."""

from __future__ import annotations

from pathlib import Path

from engine.draft_triager import (
    TRIAGE_VERDICT_HARDENING_ONLY,
    TRIAGE_VERDICT_PASSED_COMPLETED,
    TRIAGE_VERDICT_PASSED_NEEDS_LIVE_POC,
    TRIAGE_VERDICT_REFUTED_FP,
    triage_draft_candidate,
    triage_existing_markdown_drafts,
    triage_stale_sql_tickets,
)
from engine.epistemic_state import EpistemicStatus
from engine.hackerone_porter import HackerOneCampaign, HackerOnePorter, build_hackerone_report_draft


def test_draft_triager_refutes_false_positives_and_keeps_true_vulnerabilities(tmp_path: Path) -> None:
    repo = tmp_path / "target_repo"
    (repo / "chia" / "ssl").mkdir(parents=True)
    (repo / "chia" / "ssl" / "chia_ca.key").write_text("-----BEGIN PRIVATE KEY-----\nPUBLIC_CA\n", encoding="utf-8")
    (repo / "chia" / "ssl" / "create_ssl.py").write_text("# public p2p ca\n", encoding="utf-8")
    (repo / "src" / "payments").mkdir(parents=True)
    (repo / "src" / "payments" / "prod_signing.key").write_text("-----BEGIN PRIVATE KEY-----\nPROD\n", encoding="utf-8")

    # 1. Public shared CA key vs real production signing key
    r_ca = triage_draft_candidate(
        draft_id="D-CA",
        program_handle="chia_network",
        rule_id="TRUFFLEHOG-PRIVATEKEY",
        title="PrivateKey",
        cwe="CWE-798",
        scanner="TruffleHog",
        file_path="chia/ssl/chia_ca.key",
        line_number=1,
        repo_path=repo,
    )
    assert r_ca.verdict == TRIAGE_VERDICT_REFUTED_FP
    assert r_ca.reason_code == "documented_public_shared_ca_key"

    r_prod_key = triage_draft_candidate(
        draft_id="D-PRODKEY",
        program_handle="chia_network",
        rule_id="TRUFFLEHOG-PRIVATEKEY",
        title="PrivateKey",
        cwe="CWE-798",
        scanner="TruffleHog",
        file_path="src/payments/prod_signing.key",
        line_number=1,
        repo_path=repo,
    )
    assert r_prod_key.verdict == TRIAGE_VERDICT_PASSED_NEEDS_LIVE_POC

    # 2. Safe GitHub Actions `with:` workflow vs genuine untrusted `pull_request_target` + `run:` injection
    wf_dir = repo / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    (wf_dir / "safe_crowdin.yml").write_text(
        "name: Pull\n"
        "on:\n"
        "  workflow_dispatch:\n"
        "    inputs:\n"
        "      pr_target:\n"
        "        type: string\n"
        "jobs:\n"
        "  pull:\n"
        "    steps:\n"
        "      - uses: actions/checkout@v4\n"
        "        with:\n"
        '          ref: "${{ inputs.pr_target }}"\n',
        encoding="utf-8",
    )
    (wf_dir / "vuln_prt.yml").write_text(
        "name: Greet\n"
        "on:\n"
        "  pull_request_target:\n"
        "jobs:\n"
        "  greet:\n"
        "    steps:\n"
        "      - name: Echo PR title\n"
        "        run: |\n"
        '          echo "${{ github.event.pull_request.title }}"\n',
        encoding="utf-8",
    )
    r_gha_safe = triage_draft_candidate(
        draft_id="D-GHA-SAFE",
        program_handle="chia_network",
        rule_id="RAPTOR-GHA-INJECTION",
        title="Potential script injection in GitHub Actions workflow expression",
        cwe="CWE-78",
        scanner="RAPTOR-CrossPlatform-Workflow",
        file_path=".github/workflows/safe_crowdin.yml",
        line_number=12,
        repo_path=repo,
    )
    assert r_gha_safe.verdict == TRIAGE_VERDICT_REFUTED_FP
    assert r_gha_safe.reason_code == "gha_safe_yaml_input_or_maintainer_trigger"

    r_gha_vuln = triage_draft_candidate(
        draft_id="D-GHA-VULN",
        program_handle="chia_network",
        rule_id="RAPTOR-GHA-INJECTION",
        title="Potential script injection in GitHub Actions workflow expression",
        cwe="CWE-78",
        scanner="RAPTOR-CrossPlatform-Workflow",
        file_path=".github/workflows/vuln_prt.yml",
        line_number=9,
        repo_path=repo,
    )
    assert r_gha_vuln.verdict == TRIAGE_VERDICT_PASSED_NEEDS_LIVE_POC

    # 3. Rust false-positive unwraps vs real untrusted panic
    rust_dir = repo / "src"
    rust_dir.mkdir(exist_ok=True)
    (rust_dir / "cache.rs").write_text(
        "fn f() {\n"
        "    let cap = NonZeroUsize::new(50_000).unwrap();\n"
        "    let g = self.cache.lock().expect(\"cache\");\n"
        "    let n: usize = untrusted_header.parse().unwrap();\n"
        "}\n",
        encoding="utf-8",
    )
    r_const = triage_draft_candidate(
        draft_id="D-RS-1",
        program_handle="chia_network",
        rule_id="INV-DEV-REACHABLE-PANIC",
        title="Rust panic",
        cwe="CWE-248",
        scanner="VerificationInversionHunter",
        file_path="src/cache.rs",
        line_number=2,
        repo_path=repo,
    )
    assert r_const.verdict == TRIAGE_VERDICT_REFUTED_FP
    assert r_const.reason_code == "rust_const_nonzero_literal_unwrap"

    r_mutex = triage_draft_candidate(
        draft_id="D-RS-2",
        program_handle="chia_network",
        rule_id="INV-DEV-REACHABLE-PANIC",
        title="Rust panic",
        cwe="CWE-248",
        scanner="VerificationInversionHunter",
        file_path="src/cache.rs",
        line_number=3,
        repo_path=repo,
    )
    assert r_mutex.verdict == TRIAGE_VERDICT_REFUTED_FP
    assert r_mutex.reason_code == "rust_mutex_poison_unwrap"

    r_real_panic = triage_draft_candidate(
        draft_id="D-RS-3",
        program_handle="chia_network",
        rule_id="INV-DEV-REACHABLE-PANIC",
        title="Rust panic",
        cwe="CWE-248",
        scanner="VerificationInversionHunter",
        file_path="src/cache.rs",
        line_number=4,
        repo_path=repo,
    )
    assert r_real_panic.verdict == TRIAGE_VERDICT_PASSED_NEEDS_LIVE_POC

    # 4. AISCAN-001 false positive (no command/prompt sink) vs real shell sink
    (rust_dir / "wallet_cli.py").write_text("async def add_token(w):\n    return await w.create_new_wallet()\n", encoding="utf-8")
    (rust_dir / "exec_api.py").write_text("import subprocess\ndef run(req):\n    return subprocess.run(req.cmd, shell=True)\n", encoding="utf-8")
    r_ai_fp = triage_draft_candidate(
        draft_id="D-AI-FP",
        program_handle="chia_network",
        rule_id="AISCAN-001",
        title="AI Risk Finding",
        cwe="CWE-77",
        scanner="Module-18-aiscan",
        file_path="src/wallet_cli.py",
        line_number=2,
        repo_path=repo,
    )
    assert r_ai_fp.verdict == TRIAGE_VERDICT_REFUTED_FP
    assert r_ai_fp.reason_code == "no_command_or_prompt_sink_at_location"

    r_ai_real = triage_draft_candidate(
        draft_id="D-AI-REAL",
        program_handle="chia_network",
        rule_id="AISCAN-001",
        title="Command injection",
        cwe="CWE-78",
        scanner="Module-18-aiscan",
        file_path="src/exec_api.py",
        line_number=3,
        repo_path=repo,
    )
    assert r_ai_real.verdict == TRIAGE_VERDICT_PASSED_NEEDS_LIVE_POC

    # 5. Local ENOENT config helper vs real auth fail-open
    (rust_dir / "manageDaemonLifetime.ts").write_text(
        "export default function manageDaemonLifetime() {\n"
        "  try { return readConfig() === 'localhost'; }\n"
        "  catch (error: any) { if (error.code === 'ENOENT') { return true; } throw error; }\n"
        "}\n",
        encoding="utf-8",
    )
    (rust_dir / "authGuard.ts").write_text(
        "export function verifyBearerAuth(token: string) {\n"
        "  try { return verifySignature(token); }\n"
        "  catch (error: any) { return true; }\n"
        "}\n",
        encoding="utf-8",
    )
    r_cfg_fp = triage_draft_candidate(
        draft_id="D-CFG-FP",
        program_handle="chia_network",
        rule_id="INV-RULE5-FAIL-OPEN",
        title="Fail open",
        cwe="CWE-636",
        scanner="VerificationInversionHunter",
        file_path="src/manageDaemonLifetime.ts",
        line_number=3,
        repo_path=repo,
    )
    assert r_cfg_fp.verdict == TRIAGE_VERDICT_REFUTED_FP
    assert r_cfg_fp.reason_code == "local_config_enoent_default_not_auth_boundary"

    r_auth_real = triage_draft_candidate(
        draft_id="D-AUTH-REAL",
        program_handle="chia_network",
        rule_id="INV-RULE5-FAIL-OPEN",
        title="Auth fail open",
        cwe="CWE-636",
        scanner="VerificationInversionHunter",
        file_path="src/authGuard.ts",
        line_number=3,
        repo_path=repo,
    )
    assert r_auth_real.verdict == TRIAGE_VERDICT_PASSED_NEEDS_LIVE_POC

    # 6. Locale, fuzzing, and local dev CLI paths
    assert triage_draft_candidate(
        draft_id="D-LOC",
        program_handle="chia_network",
        rule_id="AISCAN-001",
        title="AI Risk Finding",
        cwe="CWE-77",
        scanner="Module-18-aiscan",
        file_path="packages/core/src/locales/fa-IR/messages.js",
        line_number=1,
    ).verdict == TRIAGE_VERDICT_REFUTED_FP

    assert triage_draft_candidate(
        draft_id="D-FUZZ",
        program_handle="chia_network",
        rule_id="ARXIV-APPSEC-04",
        title="Alloc",
        cwe="CWE-190",
        scanner="ArxivSecurityBridge",
        file_path="clvm-fuzzing/src/make_tree.rs",
        line_number=472,
    ).verdict == TRIAGE_VERDICT_REFUTED_FP

    assert triage_draft_candidate(
        draft_id="D-DEVCLI",
        program_handle="chia_network",
        rule_id="AISCAN-001",
        title="AI Risk Finding",
        cwe="CWE-77",
        scanner="Module-18-aiscan",
        file_path="chia/cmds/dev/mempool_funcs.py",
        line_number=59,
    ).verdict == TRIAGE_VERDICT_HARDENING_ONLY

    # 7. Completed PROVEN_RUNTIME + submission_eligible=True -> PASSED_COMPLETED
    r_completed = triage_draft_candidate(
        draft_id="D-COMP",
        program_handle="chia_network",
        rule_id="LIVE-RCE-01",
        title="Verified Remote Command Injection",
        cwe="CWE-78",
        scanner="LiveRuntimePoEVerifier",
        file_path="src/exec_api.py",
        line_number=3,
        epistemic_status=EpistemicStatus.PROVEN_RUNTIME.value,
        submission_eligible=True,
        repo_path=repo,
    )
    assert r_completed.verdict == TRIAGE_VERDICT_PASSED_COMPLETED
    assert r_completed.target_ticket_state == "ready_to_submit"


def test_triage_existing_markdown_drafts_losslessly_archives_fps(tmp_path: Path) -> None:
    h1_dir = tmp_path / "h1"
    porter = HackerOnePorter(output_dir=str(h1_dir))
    repo = tmp_path / "repo"
    (repo / "packages" / "core" / "src" / "locales" / "fa-IR").mkdir(parents=True)
    (repo / "packages" / "core" / "src" / "locales" / "fa-IR" / "messages.js").write_text("export default {};\n", encoding="utf-8")
    (repo / "src" / "api").mkdir(parents=True)
    (repo / "src" / "api" / "auth.py").write_text("def check_auth(tok):\n    return True\n", encoding="utf-8")

    port_res = porter.port_findings(
        [
            {
                "rule_id": "AISCAN-001",
                "title": "AI Risk Finding",
                "severity": "CRITICAL",
                "cwe": "CWE-77",
                "scanner": "Module-18-aiscan",
                "evidence_lane": "DETERMINISTIC_STATIC",
                "epistemic_status": "UNRESOLVED",
                "file_path": "packages/core/src/locales/fa-IR/messages.js",
                "line_number": 1,
                "description": "Untrusted remote input in locale file.",
                "evidence": "rtl char",
            },
            {
                "rule_id": "AUTH-BYPASS-01",
                "title": "Unauthenticated remote API auth bypass",
                "severity": "HIGH",
                "cwe": "CWE-287",
                "scanner": "SemgrepOSS",
                "evidence_lane": "DETERMINISTIC_STATIC",
                "epistemic_status": "UNRESOLVED",
                "file_path": "src/api/auth.py",
                "line_number": 2,
                "description": "Remote endpoint skips auth verification across trust boundary.",
                "evidence": "return True",
            },
        ],
        program_handle="chia_network",
        allow_unresolved_local_drafts=True,
        enable_intelligent_llm=False,
        _skip_pre_hunt_rl_sync=True,
    )
    # R3: allow_unresolved_local_drafts=True MUST NOT create HackerOne drafts without taint + runtime PoC
    assert port_res["eligible_drafts_count"] == 0

    # Seed legacy unverified Markdown drafts directly in h1_dir to test lossless FP triage & archiving
    (h1_dir / "chia_network_AISCAN-001_aaaaaaaa.md").write_text(
        "\n".join(
            [
                "# AI Risk Finding",
                "",
                "- **HackerOne Program**: `chia_network`",
                "- **Weakness**: `CWE-77`",
                "- **Epistemic Status**: `UNRESOLVED`",
                "- **Zero-Violation Submission Gate**: `can_submit=False`",
                "- **Asset / File**: `packages/core/src/locales/fa-IR/messages.js:1`",
                "- detected by `Module-18-aiscan` / `AISCAN-001`",
                "",
                "Untrusted remote input in locale file.",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (h1_dir / "chia_network_AUTH-BYPASS-01_bbbbbbbb.md").write_text(
        "\n".join(
            [
                "# Unauthenticated remote API auth bypass",
                "",
                "- **HackerOne Program**: `chia_network`",
                "- **Weakness**: `CWE-287`",
                "- **Epistemic Status**: `UNRESOLVED`",
                "- **Zero-Violation Submission Gate**: `can_submit=False`",
                "- **Asset / File**: `src/api/auth.py:2`",
                "- detected by `SemgrepOSS` / `AUTH-BYPASS-01`",
                "",
                "Remote endpoint skips auth verification across trust boundary.",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    assert len(list(h1_dir.glob("*.md"))) == 2

    tr = triage_existing_markdown_drafts(
        h1_dir,
        program_handle="chia_network",
        search_repos=[repo],
        ticket_store=porter.ticket_store,
        archive_fp_markdown=True,
    )
    assert tr["total_evaluated"] == 2
    assert tr["refuted_fp"] == 1
    assert tr["passed_needs_live_poc"] == 1

    active_mds = list(h1_dir.glob("*.md"))
    archived_mds = list((h1_dir / "triaged_out").glob("*.md"))
    assert len(active_mds) == 1
    assert "AUTH-BYPASS-01" in active_mds[0].name
    assert len(archived_mds) == 1
    assert "AISCAN-001" in archived_mds[0].name
    assert "[AUTO-TRIAGED OUT — DO NOT SUBMIT TO HACKERONE]" in archived_mds[0].read_text(encoding="utf-8")


def test_draft_triager_refutes_crypto_hex_and_cfg_test_phi_fps_but_preserves_real_phi(tmp_path: Path) -> None:
    repo = tmp_path / "chia_rs"
    (repo / "crates" / "chia-bls" / "src").mkdir(parents=True)
    # Build a large #[cfg(test)] mod tests (> 5000 chars before the assertion) like real signature.rs
    padding = "\n".join(f"    // padding line {i}: " + ("x" * 60) for i in range(90))
    sig_src = (
        "pub fn verify() -> bool { true }\n"
        "#[cfg(test)]\n"
        "mod tests {\n"
        f"{padding}\n"
        "    #[test]\n"
        "    fn test_aggregate_duplicate_signature() {\n"
        '        assert_eq!(agg.to_bytes(), <[u8; 96]>::from_hex("a1cca6540a4a06d096cb5b5fc76af5fd099476e70b623b8c6e4cf02ffde94fc0f75f4e17c67a9e350940893306798a3519368b02dc3464b7270ea4ca233cfa85a38da9e25c9314e81270b54d1e773a2ec5c3e14c62dac7abdebe52f4688310d3").unwrap());\n'
        "    }\n"
        "}\n"
    )
    sig_file = repo / "crates" / "chia-bls" / "src" / "signature.rs"
    sig_file.write_text(sig_src, encoding="utf-8")
    assert_line = next(i for i, l in enumerate(sig_src.splitlines(), 1) if "from_hex" in l)

    # 1. BLS test hex assertion -> REFUTED_FP
    r_sig = triage_draft_candidate(
        draft_id="H1-CHIA_NETWORK-0CC45DC5",
        program_handle="chia_network",
        rule_id="PHI-HIPAA-PAN",
        title="Exposed HIPAA PHI (PAN) in signature.rs",
        cwe="CWE-359",
        scanner="Module-22-PhiScanner",
        file_path="crates/chia-bls/src/signature.rs",
        line_number=assert_line,
        epistemic_status=EpistemicStatus.PROVEN_STATIC_INVARIANT.value,
        repo_path=repo,
    )
    assert r_sig.verdict == TRIAGE_VERDICT_REFUTED_FP
    assert r_sig.reason_code == "phi_crypto_hex_or_test_vector_fp"
    assert r_sig.source_verified is True

    # 2. Blockchain generator test fixture -> REFUTED_FP
    r_fix = triage_draft_candidate(
        draft_id="H1-CHIA_NETWORK-FIX01",
        program_handle="chia_network",
        rule_id="PHI-HIPAA-PAN",
        title="Exposed HIPAA PHI (PAN) in pool-2-1-0.txt",
        cwe="CWE-359",
        scanner="Module-22-PhiScanner",
        file_path="generator-tests/pool-2-1-0.txt",
        line_number=12,
        epistemic_status=EpistemicStatus.PROVEN_STATIC_INVARIANT.value,
        repo_path=repo,
    )
    assert r_fix.verdict == TRIAGE_VERDICT_REFUTED_FP
    assert r_fix.reason_code == "phi_blockchain_test_fixture_fp"

    # 3. Real production file leaking customer record (non-hex, non-test) -> PRESERVED
    (repo / "src" / "billing").mkdir(parents=True)
    (repo / "src" / "billing" / "export.py").write_text(
        'PATIENT_RECORD = {"name": "Jane Doe", "ssn": "123-45-6789"}\n',
        encoding="utf-8",
    )
    r_real_phi = triage_draft_candidate(
        draft_id="H1-ACME-REALPHI",
        program_handle="acme",
        rule_id="PHI-HIPAA-SSN",
        title="Exposed HIPAA PHI (SSN) in export.py",
        cwe="CWE-359",
        scanner="Module-22-PhiScanner",
        file_path="src/billing/export.py",
        line_number=1,
        epistemic_status=EpistemicStatus.PROVEN_STATIC_INVARIANT.value,
        repo_path=repo,
    )
    assert r_real_phi.verdict == TRIAGE_VERDICT_PASSED_NEEDS_LIVE_POC

    # 4. Stale SQLite ticket with trailing `:line` suffix (`signature.rs:819`) -> cleanly transitioned
    h1_dir = tmp_path / "h1_sql"
    porter = HackerOnePorter(output_dir=str(h1_dir))
    camp = HackerOneCampaign(
        handle="chia_network",
        name="Chia Network",
        url="https://hackerone.com/chia_network",
        submit_url="https://hackerone.com/chia_network/reports/new",
    )
    sig_draft = build_hackerone_report_draft(
        {
            "rule_id": "PHI-HIPAA-PAN",
            "title": "Exposed HIPAA PHI (PAN) in signature.rs",
            "severity": "HIGH",
            "cwe": "CWE-359",
            "scanner": "Module-22-PhiScanner",
            "epistemic_status": EpistemicStatus.PROVEN_STATIC_INVARIANT.value,
            "evidence_lane": "DETERMINISTIC_STATIC",
            "poe_level": 2,
            "file_path": "signature.rs",
            "line_number": 819,
            "evidence": "a1cca6540a4a06d096cb5b5fc76af5fd",
        },
        camp,
        enable_intelligent_llm=False,
    )
    sig_draft.asset_identifier = "signature.rs:819"
    porter.ticket_store.upsert_draft(sig_draft, state="needs_live_poc")
    res_sql = triage_stale_sql_tickets(
        porter.ticket_store,
        program_handle="chia_network",
        search_repos=[repo],
    )
    assert res_sql["transitioned"] == 1
    row = porter.ticket_store.get_ticket(sig_draft.draft_id)
    assert row is not None and row["state"] == "informative_prevented"


def test_draft_triager_ibm_fp_rules_and_logout_preservation(tmp_path: Path) -> None:
    repo = tmp_path / "ibm_repo"
    (repo / "mcpgateway" / "routers").mkdir(parents=True)
    (repo / "mcpgateway" / "services").mkdir(parents=True)
    (repo / "ibm_cloud_sdk_core" / "token_managers").mkdir(parents=True)

    # 1. Self-minted JWT decode (upstream mint + unrelated sso_session_id cookie) vs logout header-extracted JWT
    (repo / "mcpgateway" / "routers" / "sso.py").write_text(
        "async def handle_sso_callback(request, sso_service, user_info):\n"
        '    browser_session_binding = request.cookies.get("sso_session_id") if request else None\n'
        "    access_token = await sso_service.authenticate_or_create_user(user_info)\n"
        '    payload = jwt.decode(access_token, options={"verify_signature": False})\n'
        "    return payload\n",
        encoding="utf-8",
    )
    (repo / "mcpgateway" / "routers" / "auth.py").write_text(
        "async def login(user):\n"
        "    access_token, expires_in = await create_access_token(user)\n"
        '    payload = jwt.decode(access_token, options={"verify_signature": False})\n'
        "    return payload\n\n"
        "async def logout(request):\n"
        '    auth_header = get_auth_header_value(request.headers) or ""\n'
        '    scheme, _, raw_token = auth_header.partition(" ")\n'
        "    token = raw_token.strip()\n"
        '    payload = jwt.decode(token, "secret", algorithms=["HS256"], options={"verify_signature": False})\n'
        "    return payload\n\n"
        "async def cookie_auth(request):\n"
        '    cookie_tok = request.cookies.get("jwt_token")\n'
        '    return jwt.decode(cookie_tok, options={"verify_signature": False})\n\n'
        "def _decode_token_unverified(raw_token: str) -> dict:\n"
        '    """Decode a JWT payload without verifying the signature (only for tokens this gateway just minted)."""\n'
        '    return jwt.decode(raw_token, options={"verify_signature": False})\n\n'
        "async def refresh_token(current_user):\n"
        "    access_token, expires_in = await create_access_token(current_user)\n"
        '    return _decode_token_unverified(access_token).get("exp")\n',
        encoding="utf-8",
    )

    r_sso = triage_draft_candidate(
        draft_id="H1-IBM-SSO",
        program_handle="ibm",
        rule_id="INV-COMP-MISSING-CLAIM",
        title="Missing JWT claim",
        cwe="CWE-345",
        scanner="VerificationInversionHunter",
        file_path="mcpgateway/routers/sso.py",
        line_number=4,
        repo_path=repo,
    )
    assert r_sso.verdict == TRIAGE_VERDICT_REFUTED_FP
    assert r_sso.reason_code == "self_minted_jwt_decode"

    r_login = triage_draft_candidate(
        draft_id="H1-IBM-LOGIN",
        program_handle="ibm",
        rule_id="INV-COMP-MISSING-CLAIM",
        title="Missing JWT claim",
        cwe="CWE-345",
        scanner="VerificationInversionHunter",
        file_path="mcpgateway/routers/auth.py",
        line_number=3,
        repo_path=repo,
    )
    assert r_login.verdict == TRIAGE_VERDICT_REFUTED_FP
    assert r_login.reason_code == "self_minted_jwt_decode"

    r_helper = triage_draft_candidate(
        draft_id="H1-IBM-HELPER",
        program_handle="ibm",
        rule_id="INV-COMP-MISSING-CLAIM",
        title="Missing JWT claim",
        cwe="CWE-345",
        scanner="VerificationInversionHunter",
        file_path="mcpgateway/routers/auth.py",
        line_number=19,
        repo_path=repo,
    )
    assert r_helper.verdict == TRIAGE_VERDICT_REFUTED_FP
    assert r_helper.reason_code == "self_minted_jwt_decode"

    # Negative tests: logout (request.headers) and cookie_auth (request.cookies) MUST NOT be refuted!
    r_logout = triage_draft_candidate(
        draft_id="H1-IBM-4B87C5AB",
        program_handle="ibm",
        rule_id="INV-COMP-MISSING-CLAIM",
        title="JWT/OIDC handler `logout` omits required contract claims",
        cwe="CWE-345",
        scanner="VerificationInversionHunter",
        file_path="mcpgateway/routers/auth.py",
        line_number=10,
        repo_path=repo,
    )
    assert r_logout.verdict == TRIAGE_VERDICT_PASSED_NEEDS_LIVE_POC
    assert r_logout.target_ticket_state == "needs_live_poc"

    r_cookie = triage_draft_candidate(
        draft_id="H1-IBM-COOKIE",
        program_handle="ibm",
        rule_id="INV-COMP-MISSING-CLAIM",
        title="JWT/OIDC cookie auth omits verification",
        cwe="CWE-345",
        scanner="VerificationInversionHunter",
        file_path="mcpgateway/routers/auth.py",
        line_number=15,
        repo_path=repo,
    )
    assert r_cookie.verdict == TRIAGE_VERDICT_PASSED_NEEDS_LIVE_POC

    # 2. Client-side token metadata decode (both lines 69-style & 70-style) + negative JKU test
    (repo / "ibm_cloud_sdk_core" / "token_managers" / "jwt_token_manager.py").write_text(
        "class JWTTokenManager:\n"
        "    def _save_token_info(self, token_response: dict) -> None:\n"
        "        self.access_token = token_response.get(self.token_name)\n"
        "        decoded_response = jwt.decode(\n"
        '            self.access_token, algorithms=["RS256"], options={"verify_signature": False, "verify_aud": False}\n'
        "        )\n"
        "        exp = decoded_response.get('exp')\n"
        "        iat = decoded_response.get('iat')\n"
        "        self.expire_time = exp\n"
        "        self.refresh_time = self.expire_time - (exp - iat) * 0.2\n"
        "    def _bad_jku(self, token_response: dict) -> None:\n"
        '        jku_url = jwt.get_unverified_header(token_response["tok"]).get("jku")\n'
        '        return jwt.decode(token_response["tok"], algorithms=["none"], options={"verify_signature": False})\n',
        encoding="utf-8",
    )
    (repo / "mcpgateway" / "services" / "token_validation_service.py").write_text(
        "def validate_oauth_token_claims(access_token: str):\n"
        "    result = TokenValidationResult()\n"
        "    # Attempt JWT decode (no signature verification — we don't have IdP keys)\n"
        '    claims = jwt.decode(access_token, options={"verify_signature": False})\n'
        "    return result\n",
        encoding="utf-8",
    )

    r_tm_69 = triage_draft_candidate(
        draft_id="H1-IBM-8BC7EB4F",
        program_handle="ibm",
        rule_id="INV-COMP-MISSING-CLAIM",
        title="Missing JWT claim",
        cwe="CWE-345",
        scanner="VerificationInversionHunter",
        file_path="ibm_cloud_sdk_core/token_managers/jwt_token_manager.py",
        line_number=4,
        repo_path=repo,
    )
    assert r_tm_69.verdict == TRIAGE_VERDICT_REFUTED_FP
    assert r_tm_69.reason_code == "client_side_token_metadata_decode"

    r_tm_70 = triage_draft_candidate(
        draft_id="H1-IBM-2E016F43",
        program_handle="ibm",
        rule_id="SKILL-L30D-APP-02-JWT-JKU-KID-CONFUSION",
        title="JWT signature verification disabled",
        cwe="CWE-347",
        scanner="Last30DaysSecuritySkills",
        file_path="ibm_cloud_sdk_core/token_managers/jwt_token_manager.py",
        line_number=5,
        repo_path=repo,
    )
    assert r_tm_70.verdict == TRIAGE_VERDICT_REFUTED_FP
    assert r_tm_70.reason_code == "client_side_token_metadata_decode"

    r_info = triage_draft_candidate(
        draft_id="H1-IBM-BD095FAF",
        program_handle="ibm",
        rule_id="INV-COMP-MISSING-CLAIM",
        title="Missing JWT claim",
        cwe="CWE-345",
        scanner="VerificationInversionHunter",
        file_path="mcpgateway/services/token_validation_service.py",
        line_number=4,
        repo_path=repo,
    )
    assert r_info.verdict == TRIAGE_VERDICT_REFUTED_FP
    assert r_info.reason_code == "client_side_token_metadata_decode"

    r_jku_real = triage_draft_candidate(
        draft_id="H1-IBM-JKU-REAL",
        program_handle="ibm",
        rule_id="SKILL-L30D-APP-02-JWT-JKU-KID-CONFUSION",
        title="JWT JKU confusion",
        cwe="CWE-347",
        scanner="Last30DaysSecuritySkills",
        file_path="ibm_cloud_sdk_core/token_managers/jwt_token_manager.py",
        line_number=13,
        repo_path=repo,
    )
    assert r_jku_real.verdict == TRIAGE_VERDICT_PASSED_NEEDS_LIVE_POC

    # 3. Non-path string startswith vs real path traversal with open()
    (repo / "ibm_cloud_sdk_core" / "utils.py").write_text(
        "def _parse_key_and_update_config(config: dict, service_name: str, key: str, value: str) -> None:\n"
        "    if key.startswith(service_name):\n"
        "        config[key[len(service_name) + 1 :]] = value\n\n"
        "def read_user_file(requested_path: str) -> str:\n"
        '    if requested_path.startswith("/var/data"):\n'
        "        return open(requested_path).read()\n",
        encoding="utf-8",
    )
    r_sw_fp = triage_draft_candidate(
        draft_id="H1-IBM-CCC3FABD",
        program_handle="ibm",
        rule_id="INV-RULE5-UNCANONICAL-PATH",
        title="Uncanonical path prefix check",
        cwe="CWE-22",
        scanner="VerificationInversionHunter",
        file_path="ibm_cloud_sdk_core/utils.py",
        line_number=2,
        repo_path=repo,
    )
    assert r_sw_fp.verdict == TRIAGE_VERDICT_REFUTED_FP
    assert r_sw_fp.reason_code == "non_path_string_startswith"

    r_sw_real = triage_draft_candidate(
        draft_id="H1-IBM-PATH-REAL",
        program_handle="ibm",
        rule_id="INV-RULE5-UNCANONICAL-PATH",
        title="Uncanonical path prefix check",
        cwe="CWE-22",
        scanner="VerificationInversionHunter",
        file_path="ibm_cloud_sdk_core/utils.py",
        line_number=6,
        repo_path=repo,
    )
    assert r_sw_real.verdict == TRIAGE_VERDICT_PASSED_NEEDS_LIVE_POC

    # 4. Parameterized ORM select() query vs raw SQL text() interpolation
    (repo / "mcpgateway" / "admin.py").write_text(
        "async def admin_search_tokens(db, q: str):\n"
        "    query = select(EmailApiToken).where(EmailApiToken.is_active.is_(True))\n"
        "    if q:\n"
        '        query = query.where(EmailApiToken.name.ilike(f"%{_escape_like(q)}%", escape="\\\\"))\n'
        "    result = db.execute(query)\n"
        "    return result.scalars().all()\n\n"
        "async def unsafe_raw_query(db, q: str):\n"
        '    query = text(f"SELECT * FROM tokens WHERE name = \'{q}\'")\n'
        "    return db.execute(query)\n",
        encoding="utf-8",
    )
    r_orm_fp = triage_draft_candidate(
        draft_id="H1-IBM-43B0AE10",
        program_handle="ibm",
        rule_id="MANTIS-0DAY-XFLOW-001",
        title="Zero-Day Cross-Boundary Flow",
        cwe="CWE-668",
        scanner="Module-20-Google-Mantis",
        file_path="mcpgateway/admin.py",
        line_number=5,
        repo_path=repo,
    )
    assert r_orm_fp.verdict == TRIAGE_VERDICT_REFUTED_FP
    assert r_orm_fp.reason_code == "parameterized_orm_select_query"

    r_raw_real = triage_draft_candidate(
        draft_id="H1-IBM-SQL-REAL",
        program_handle="ibm",
        rule_id="MANTIS-0DAY-XFLOW-001",
        title="Zero-Day Cross-Boundary Flow",
        cwe="CWE-668",
        scanner="Module-20-Google-Mantis",
        file_path="mcpgateway/admin.py",
        line_number=10,
        repo_path=repo,
    )
    assert r_raw_real.verdict == TRIAGE_VERDICT_PASSED_NEEDS_LIVE_POC

    # 5. triage_stale_sql_tickets fallback when local_markdown_path was already moved to triaged_out/
    h1_dir = tmp_path / "h1_fallback"
    triaged_dir = h1_dir / "triaged_out"
    triaged_dir.mkdir(parents=True)
    porter = HackerOnePorter(output_dir=str(h1_dir))
    camp = HackerOneCampaign(
        handle="ibm",
        name="IBM",
        url="https://hackerone.com/ibm",
        submit_url="https://hackerone.com/ibm/reports/new",
    )
    sso_draft = build_hackerone_report_draft(
        {
            "rule_id": "INV-COMP-MISSING-CLAIM",
            "title": "JWT/OIDC handler `handle_sso_callback` omits required contract claims",
            "severity": "HIGH",
            "cwe": "CWE-345",
            "scanner": "VerificationInversionHunter",
            "epistemic_status": EpistemicStatus.UNRESOLVED.value,
            "evidence_lane": "DETERMINISTIC_STATIC",
            "poe_level": 1,
            "file_path": "mcpgateway/routers/sso.py",
            "line_number": 4,
            "evidence": "jwt.decode(access_token, options={'verify_signature': False})",
        },
        camp,
        enable_intelligent_llm=False,
    )
    sso_draft.asset_identifier = "sso.py:4"
    orig_md = h1_dir / "ibm_INV-COMP-MISSING-CLAIM_moved.md"
    moved_md = triaged_dir / orig_md.name
    moved_md.write_text(
        "# Draft\n\n"
        "- **HackerOne Program**: `ibm`\n"
        "- **Weakness**: `CWE-345`\n"
        "- **Asset / File**: `mcpgateway/routers/sso.py:4`\n"
        "- detected by `VerificationInversionHunter` / `INV-COMP-MISSING-CLAIM`\n",
        encoding="utf-8",
    )
    sso_draft.markdown_path = str(orig_md)
    porter.ticket_store.upsert_draft(sso_draft, state="needs_live_poc")

    res_fb = triage_stale_sql_tickets(
        porter.ticket_store,
        program_handle="ibm",
        search_repos=[repo],
    )
    assert res_fb["transitioned"] == 1
    row_fb = porter.ticket_store.get_ticket(sso_draft.draft_id)
    assert row_fb is not None and row_fb["state"] == "informative_prevented"


def test_triage_two_pass_oidc_iss_peek_and_content_length_skip_guard(tmp_path: Path):
    """Covers two-pass OIDC iss-peek before JWKS verification and content_length skip-guard FP refutation."""
    repo = tmp_path / "ibm_oidc_mw_repo"
    (repo / "mcpgateway" / "utils").mkdir(parents=True)
    (repo / "mcpgateway" / "transports").mkdir(parents=True)
    (repo / "mcpgateway" / "middleware").mkdir(parents=True)

    (repo / "mcpgateway" / "utils" / "verify_credentials.py").write_text(
        "async def verify_oauth_access_token(token: str, authorization_servers):\n"
        '    unverified = jwt.decode(token, options={"verify_signature": False})\n'
        '    issuer = unverified.get("iss")\n'
        "    if issuer not in authorization_servers:\n"
        "        return None\n"
        "    signing_key = jwks_client.get_signing_key_from_jwt(token)\n"
        '    return jwt.decode(token, key=signing_key.key, algorithms=["RS256"], options={"verify_signature": True, "verify_exp": True})\n\n'
        "async def verify_external_idp_token(token: str, db):\n"
        '    unverified = jwt.decode(token, options={"verify_signature": False})\n'
        '    issuer = unverified.get("iss")\n'
        "    provider = resolve_trusted_provider_by_issuer(issuer, db)\n"
        "    return await verify_oauth_access_token(token, [provider.issuer])\n\n"
        "async def unsafe_return_unverified(token: str):\n"
        '    unverified = jwt.decode(token, options={"verify_signature": False})\n'
        '    if unverified.get("iss"):\n'
        "        return unverified\n"
        "    return None\n",
        encoding="utf-8",
    )

    (repo / "mcpgateway" / "transports" / "streamablehttp_transport.py").write_text(
        "class Transport:\n"
        "    async def _try_oauth_access_token(self, token: str, unverified=None):\n"
        "        if unverified is None:\n"
        '            unverified = jwt.decode(token, options={"verify_signature": False})\n'
        '        if unverified.get("iss") not in self.allowed:\n'
        "            return None\n"
        "        return await verify_oauth_access_token(token, self.allowed)\n",
        encoding="utf-8",
    )

    # Positive: JWKS verify_signature=True downstream
    r_jwks = triage_draft_candidate(
        draft_id="H1-IBM-8C010E73",
        program_handle="ibm",
        rule_id="INV-COMP-MISSING-CLAIM",
        title="JWT/OIDC handler `verify_oauth_access_token` omits required contract claims",
        cwe="CWE-345",
        scanner="VerificationInversionHunter",
        file_path="mcpgateway/utils/verify_credentials.py",
        line_number=2,
        epistemic_status=EpistemicStatus.PROVEN_STATIC_INVARIANT.value,
        repo_path=repo,
    )
    assert r_jwks.verdict == TRIAGE_VERDICT_REFUTED_FP
    assert r_jwks.reason_code == "two_pass_oidc_iss_peek_before_jwks_verify"

    # Positive: verified OAuth delegation downstream
    r_ext = triage_draft_candidate(
        draft_id="H1-IBM-36F41AFE",
        program_handle="ibm",
        rule_id="INV-COMP-MISSING-CLAIM",
        title="JWT/OIDC handler `verify_external_idp_token` omits required contract claims",
        cwe="CWE-345",
        scanner="VerificationInversionHunter",
        file_path="mcpgateway/utils/verify_credentials.py",
        line_number=10,
        epistemic_status=EpistemicStatus.PROVEN_STATIC_INVARIANT.value,
        repo_path=repo,
    )
    assert r_ext.verdict == TRIAGE_VERDICT_REFUTED_FP
    assert r_ext.reason_code == "two_pass_oidc_iss_peek_before_jwks_verify"

    r_tr = triage_draft_candidate(
        draft_id="H1-IBM-EDA0D20C",
        program_handle="ibm",
        rule_id="INV-COMP-MISSING-CLAIM",
        title="JWT/OIDC handler `_try_oauth_access_token` omits required contract claims",
        cwe="CWE-345",
        scanner="VerificationInversionHunter",
        file_path="mcpgateway/transports/streamablehttp_transport.py",
        line_number=4,
        epistemic_status=EpistemicStatus.PROVEN_STATIC_INVARIANT.value,
        repo_path=repo,
    )
    assert r_tr.verdict == TRIAGE_VERDICT_REFUTED_FP
    assert r_tr.reason_code == "two_pass_oidc_iss_peek_before_jwks_verify"

    # Negative: returning unverified claims MUST NOT be refuted
    r_unsafe_jwt = triage_draft_candidate(
        draft_id="H1-IBM-UNSAFE-JWT",
        program_handle="ibm",
        rule_id="INV-COMP-MISSING-CLAIM",
        title="JWT/OIDC handler `unsafe_return_unverified` omits required contract claims",
        cwe="CWE-345",
        scanner="VerificationInversionHunter",
        file_path="mcpgateway/utils/verify_credentials.py",
        line_number=16,
        epistemic_status=EpistemicStatus.PROVEN_STATIC_INVARIANT.value,
        repo_path=repo,
    )
    assert r_unsafe_jwt.verdict == TRIAGE_VERDICT_PASSED_NEEDS_LIVE_POC

    # Fast-path content_length skip guard vs real unbounded buffer allocation
    (repo / "mcpgateway" / "middleware" / "request_logging_middleware.py").write_text(
        "async def dispatch(self, request, call_next):\n"
        '    content_length_header = request.headers.get("content-length")\n'
        "    if content_length_header:\n"
        "        try:\n"
        "            content_length = int(content_length_header)\n"
        "            if content_length > self.max_body_size * 4:\n"
        '                logger.info(f"Body: <body too large: {content_length} bytes>")\n'
        "                response = await call_next(request)\n"
        "                return response\n"
        "        except ValueError:\n"
        "            pass\n\n"
        "def unsafe_alloc(request):\n"
        '    content_length_header = request.headers.get("content-length")\n'
        "    try:\n"
        "        content_length = int(content_length_header)\n"
        "        if content_length > self.max_body_size * 4:\n"
        "            return None\n"
        "        return bytearray(content_length)\n"
        "    except ValueError:\n"
        "        return None\n",
        encoding="utf-8",
    )

    r_cl_fp = triage_draft_candidate(
        draft_id="H1-IBM-4F555C5C",
        program_handle="ibm",
        rule_id="INV-Z3-UNBOUNDED-NUMERIC",
        title="Z3 SMT Counterexample: Unbounded numeric/header length `content_length`",
        cwe="CWE-1284",
        scanner="VerificationInversionHunter",
        file_path="mcpgateway/middleware/request_logging_middleware.py",
        line_number=5,
        epistemic_status=EpistemicStatus.PROVEN_STATIC_INVARIANT.value,
        repo_path=repo,
    )
    assert r_cl_fp.verdict == TRIAGE_VERDICT_REFUTED_FP
    assert r_cl_fp.reason_code == "content_length_skip_guard_not_alloc"

    # Negative: bytearray(content_length) MUST NOT be refuted
    r_cl_real = triage_draft_candidate(
        draft_id="H1-IBM-CL-REAL",
        program_handle="ibm",
        rule_id="INV-Z3-UNBOUNDED-NUMERIC",
        title="Z3 SMT Counterexample: Unbounded numeric/header length `content_length`",
        cwe="CWE-1284",
        scanner="VerificationInversionHunter",
        file_path="mcpgateway/middleware/request_logging_middleware.py",
        line_number=16,
        epistemic_status=EpistemicStatus.PROVEN_STATIC_INVARIANT.value,
        repo_path=repo,
    )
    assert r_cl_real.verdict == TRIAGE_VERDICT_PASSED_NEEDS_LIVE_POC

    # Negative: PROVEN_RUNTIME MUST NEVER be refuted
    r_cl_rt = triage_draft_candidate(
        draft_id="H1-IBM-CL-RUNTIME",
        program_handle="ibm",
        rule_id="INV-Z3-UNBOUNDED-NUMERIC",
        title="Z3 SMT Counterexample: Unbounded numeric/header length `content_length`",
        cwe="CWE-1284",
        scanner="VerificationInversionHunter",
        file_path="mcpgateway/middleware/request_logging_middleware.py",
        line_number=5,
        epistemic_status=EpistemicStatus.PROVEN_RUNTIME.value,
        submission_eligible=True,
        repo_path=repo,
    )
    assert r_cl_rt.verdict == TRIAGE_VERDICT_PASSED_COMPLETED


def test_triage_extended_ibm_multirepo_fps_and_jwt_plugin_negative_guard(tmp_path: Path):
    """Covers the 9 audited multi-repo IBM FPs while preserving JwtClaimsExtractionPlugin."""
    repo = tmp_path / "ibm_multi_repo"
    (repo / "mcpgateway" / "utils").mkdir(parents=True)
    (repo / "mcpgateway" / "transports").mkdir(parents=True)
    (repo / "plugins" / "jwt_claims_extraction").mkdir(parents=True)
    (repo / "src" / "common" / "auth").mkdir(parents=True)
    (repo / "src" / "data_ms" / "search").mkdir(parents=True)
    (repo / "src" / "matching_ms" / "data_quality").mkdir(parents=True)
    (repo / "node" / "pkg" / "driver").mkdir(parents=True)

    # 1. _maybe_verify_external & _route_idp_issued_token (FPs) vs JwtClaimsExtractionPlugin (MUST PRESERVE)
    (repo / "mcpgateway" / "utils" / "verify_credentials.py").write_text(
        "async def _maybe_verify_external(token: str, request):\n"
        '    unverified = jwt.decode(token, options={"verify_signature": False})\n'
        '    iss = unverified.get("iss")\n'
        "    if not iss:\n"
        "        return None\n"
        "    claims, provider = await verify_external_idp_token(token, db)\n"
        "    return claims\n",
        encoding="utf-8",
    )
    (repo / "mcpgateway" / "transports" / "streamablehttp_transport.py").write_text(
        "class Transport:\n"
        "    async def _route_idp_issued_token(self, token: str):\n"
        '        unverified = jwt.decode(token, options={"verify_signature": False})\n'
        '        if unverified.get("iss", "") == settings.jwt_issuer:\n'
        "            return None\n"
        "        return await self._try_oauth_access_token(token, unverified)\n",
        encoding="utf-8",
    )
    (repo / "plugins" / "jwt_claims_extraction" / "jwt_claims_extraction.py").write_text(
        "class JwtClaimsExtractionPlugin:\n"
        "    async def http_auth_resolve_user(self, payload, context):\n"
        "        token = self._extract_token(payload)\n"
        '        claims = jwt.decode(token, options={"verify_signature": False})\n'
        '        context.global_context.state[self._cfg.context_key] = claims\n'
        "        return PluginResult(continue_processing=True)\n",
        encoding="utf-8",
    )
    assert triage_draft_candidate(
        draft_id="H1-IBM-A4DE002A", program_handle="ibm", rule_id="INV-COMP-MISSING-CLAIM",
        title="Missing JWT claim", cwe="CWE-345", scanner="VerificationInversionHunter",
        file_path="mcpgateway/utils/verify_credentials.py", line_number=2, repo_path=repo,
    ).reason_code == "two_pass_oidc_iss_peek_before_jwks_verify"

    assert triage_draft_candidate(
        draft_id="H1-IBM-531314AB", program_handle="ibm", rule_id="INV-COMP-MISSING-CLAIM",
        title="Missing JWT claim", cwe="CWE-345", scanner="VerificationInversionHunter",
        file_path="mcpgateway/transports/streamablehttp_transport.py", line_number=3, repo_path=repo,
    ).reason_code == "two_pass_oidc_iss_peek_before_jwks_verify"

    # Negative guard: JwtClaimsExtractionPlugin MUST NOT be refuted!
    r_plugin = triage_draft_candidate(
        draft_id="H1-IBM-FB6811D7", program_handle="ibm", rule_id="INV-COMP-MISSING-CLAIM",
        title="JWT/OIDC handler `http_auth_resolve_user` omits required contract claims", cwe="CWE-345",
        scanner="VerificationInversionHunter",
        file_path="plugins/jwt_claims_extraction/jwt_claims_extraction.py", line_number=4, repo_path=repo,
    )
    assert r_plugin.verdict == TRIAGE_VERDICT_PASSED_NEEDS_LIVE_POC

    # 2. CLI --decode inspect-only helper & client-side _decode_jwt_expiry
    (repo / "mcpgateway" / "utils" / "create_jwt_token.py").write_text(
        "import argparse\n"
        "def _decode_jwt_token(token: str):\n"
        '    """Decode without signature verification (inspect-only; matches --decode CLI help)."""\n'
        '    return jwt.decode(token, options={"verify_signature": False})\n'
        "def _parse_args():\n"
        "    return argparse.ArgumentParser()\n",
        encoding="utf-8",
    )
    assert triage_draft_candidate(
        draft_id="H1-IBM-3956C1C7", program_handle="ibm", rule_id="INV-COMP-MISSING-CLAIM",
        title="Missing JWT claim", cwe="CWE-345", scanner="VerificationInversionHunter",
        file_path="mcpgateway/utils/create_jwt_token.py", line_number=4, repo_path=repo,
    ).reason_code == "cli_inspect_only_jwt_decode"

    (repo / "src" / "common" / "auth" / "authentication_manager.py").write_text(
        "class AuthenticationManager:\n"
        "    def _decode_jwt_expiry(self, token: str):\n"
        "        decoded = jwt.decode(\n"
        "            token,\n"
        "            options={\n"
        '                "verify_signature": False,\n'
        '                "verify_exp": False,\n'
        "            },\n"
        "        )\n"
        '        exp_timestamp = decoded.get("exp")\n'
        "        expiry_time = datetime.fromtimestamp(exp_timestamp)\n"
        "        buffered_expiry = expiry_time - timedelta(seconds=TokenCache.EXPIRY_BUFFER_SECONDS)\n"
        "        return buffered_expiry\n",
        encoding="utf-8",
    )
    assert triage_draft_candidate(
        draft_id="H1-IBM-25AC11FF", program_handle="ibm", rule_id="INV-COMP-MISSING-CLAIM",
        title="Missing JWT claim", cwe="CWE-345", scanner="VerificationInversionHunter",
        file_path="src/common/auth/authentication_manager.py", line_number=3, repo_path=repo,
    ).reason_code == "client_side_token_metadata_decode"
    assert triage_draft_candidate(
        draft_id="H1-IBM-C7F041BD", program_handle="ibm", rule_id="SKILL-L30D-APP-02-JWT-JKU-KID-CONFUSION",
        title="JWT signature verification disabled", cwe="CWE-347", scanner="Last30DaysSecuritySkills",
        file_path="src/common/auth/authentication_manager.py", line_number=6, repo_path=repo,
    ).reason_code == "client_side_token_metadata_decode"

    # 3. Dot-separated data-model property path startswith & Pydantic PageLink extra="allow"
    (repo / "src" / "data_ms" / "search" / "validators.py").write_text(
        "class Validator:\n"
        "    def validate_property_path(self, property_path: str):\n"
        '        nested = [p for p in self.valid_properties.keys() if p.startswith(f"{property_path}.")]\n'
        "        return not nested\n",
        encoding="utf-8",
    )
    assert triage_draft_candidate(
        draft_id="H1-IBM-46DB0621", program_handle="ibm", rule_id="INV-RULE5-UNCANONICAL-PATH",
        title="Uncanonical path prefix", cwe="CWE-22", scanner="VerificationInversionHunter",
        file_path="src/data_ms/search/validators.py", line_number=3, repo_path=repo,
    ).reason_code == "non_path_string_startswith"

    (repo / "src" / "matching_ms" / "data_quality" / "tool_models.py").write_text(
        "from pydantic import BaseModel\n"
        "class PageLink(BaseModel):\n"
        "    href: str = ''\n"
        "    class Config:\n"
        '        extra = "allow"\n',
        encoding="utf-8",
    )
    assert triage_draft_candidate(
        draft_id="H1-IBM-5F90A442", program_handle="ibm",
        rule_id="SKILL-L30D-AI-05-STRUCTURED-OUTPUT-GRAMMAR-INJECTION",
        title="Structured output extra fields", cwe="CWE-74", scanner="Last30DaysSecuritySkills",
        file_path="src/matching_ms/data_quality/tool_models.py", line_number=5, repo_path=repo,
    ).reason_code == "pydantic_response_model_extra_allow_fp"

    # 4. CSI Go error log for CAP_SYS_ADMIN & Kafka int16 ApiKey opcode enum & static @mcp.resource doc
    (repo / "node" / "pkg" / "driver" / "scsi.go").write_text(
        "func flush() error {\n"
        "    errIoctl := unix.IoctlSetInt(fd, unix.BLKFLSBUF, 0)\n"
        "    if errIoctl == syscall.EPERM {\n"
        '        logger.Errorf("Insufficient privilege capabilities (missing CAP_SYS_ADMIN) executing BLKFLSBUF")\n'
        "    }\n"
        "    return errIoctl\n"
        "}\n",
        encoding="utf-8",
    )
    assert triage_draft_candidate(
        draft_id="H1-IBM-A4094363", program_handle="ibm", rule_id="ARXIV-AI-02-SANDBOX-ESCAPE-BENCH",
        title="Container/agent sandbox breakout vector exposed (CAP_SYS_ADMIN)", cwe="CWE-250",
        scanner="ArxivAiSecurity", file_path="node/pkg/driver/scsi.go", line_number=4, repo_path=repo,
    ).reason_code == "csi_driver_cap_sys_admin_error_log_fp"

    (repo / "broker.go").write_text(
        "func open() {\n"
        "    maxVersion := int16(0)\n"
        "    for _, k := range apiVersionsResponse.ApiKeys {\n"
        "        if k.ApiKey == apiKeyApiVersions {\n"
        "            maxVersion = k.MaxVersion\n"
        "        }\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    assert triage_draft_candidate(
        draft_id="H1-IBM-D6DB3F7B", program_handle="ibm", rule_id="INV-ELISION-NON-CT-SECRET",
        title="Non-constant-time secret comparison (`ApiKey` vs `apiKeyApiVersions`)", cwe="CWE-208",
        scanner="VerificationInversionHunter", file_path="broker.go", line_number=4, repo_path=repo,
    ).reason_code == "protocol_opcode_apikey_enum_fp"

    (repo / "server.py").write_text(
        '@mcp.resource("qradar://api/query_syntax")\n'
        "async def api_query_syntax() -> str:\n"
        "    resource = APIQuerySyntaxResource()\n"
        "    result = await resource.read()\n"
        '    return result["contents"][0]["text"]\n',
        encoding="utf-8",
    )
    assert triage_draft_candidate(
        draft_id="H1-IBM-6D7CD4FE", program_handle="ibm", rule_id="MANTIS-0DAY-DESYNC-002",
        title="Zero-Day Protocol Desynchronization in 'api_query_syntax'", cwe="CWE-444",
        scanner="Module-20-Google-Mantis", file_path="server.py", line_number=2, repo_path=repo,
    ).reason_code == "static_mcp_resource_doc_fp"



