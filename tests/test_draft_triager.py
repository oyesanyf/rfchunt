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
    assert port_res["eligible_drafts_count"] == 2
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
