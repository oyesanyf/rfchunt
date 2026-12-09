"""
Regression tests for RFCHunt Deep Semantic Hunting Restoration, Source-Grounded Noise
Refutation, Gmail RL Prior Calibration, and Unlocked High-Yield Program Routing.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from engine.autonomous_24x7_hunter import (
    Autonomous24x7Config,
    Autonomous24x7Hunter,
    plan_adaptive_project_flags,
)
from engine.cli_cmd_ops import cmd_hunt_24x7
from engine.cli_parser import parse_swarm_arguments
from engine.draft_triager import (
    TRIAGE_VERDICT_HARDENING_ONLY,
    TRIAGE_VERDICT_PASSED_NEEDS_LIVE_POC,
    TRIAGE_VERDICT_REFUTED_FP,
    triage_draft_candidate,
)
from engine.gmail_h1_rl_ingester import (
    GmailHackerOneRLFeedbackEngine,
    load_live_gmail_rl_priors,
    run_pre_hunt_h1_email_rl_sync,
)
from engine.program_eligibility_db import ProgramEligibilityDB
from mcp_server import TerminatorMCPServer


def test_draft_triager_refutes_k8s_cni_yaml_codegen_interop_mac_and_rudra_fps(tmp_path: Path) -> None:
    repo = tmp_path / "aws_repo"
    # 1. Kubernetes CNI DaemonSet YAML (`privileged: true`)
    cni_yaml = repo / "config" / "multus" / "aws-k8s-multus.yaml"
    cni_yaml.parent.mkdir(parents=True, exist_ok=True)
    cni_yaml.write_text(
        "apiVersion: apps/v1\nkind: DaemonSet\nmetadata:\n  name: kube-multus-ds\n"
        "spec:\n  template:\n    spec:\n      containers:\n      - securityContext:\n          privileged: true\n",
        encoding="utf-8",
    )
    res_cni = triage_draft_candidate(
        draft_id="T-CNI",
        program_handle="aws_vdp",
        rule_id="ARXIV-AI-02-SANDBOX-ESCAPE-BENCH",
        title="Container/agent sandbox breakout vector exposed (privileged: true)",
        cwe="CWE-250",
        scanner="ArxivSecurityBridge",
        file_path="config/multus/aws-k8s-multus.yaml",
        line_number=10,
        repo_path=repo,
    )
    assert res_cni.verdict == TRIAGE_VERDICT_REFUTED_FP
    assert res_cni.reason_code == "k8s_infra_cni_daemonset_by_design_fp"

    # 2. Code generator directory (`bindings/rust/extended/generate/src/main.rs`)
    gen_rs = repo / "bindings" / "rust" / "extended" / "generate" / "src" / "main.rs"
    gen_rs.parent.mkdir(parents=True, exist_ok=True)
    gen_rs.write_text("fn main() { panic!(\"codegen\"); }\n", encoding="utf-8")
    res_gen = triage_draft_candidate(
        draft_id="T-GEN",
        program_handle="aws_vdp",
        rule_id="INV-DEV-REACHABLE-PANIC",
        title="Entry-reachable Rust panic in bindings/rust/extended/generate/src/main.rs:1",
        cwe="CWE-248",
        scanner="VerificationInversionHunter",
        file_path="bindings/rust/extended/generate/src/main.rs",
        line_number=1,
        repo_path=repo,
    )
    assert res_gen.verdict == TRIAGE_VERDICT_REFUTED_FP
    assert res_gen.reason_code == "non_production_tooling_or_fuzz_path"

    # 3. CI interop helper script (`.github/interop/update_required.py`)
    interop_py = repo / ".github" / "interop" / "update_required.py"
    interop_py.parent.mkdir(parents=True, exist_ok=True)
    interop_py.write_text("import subprocess\nsubprocess.check_output(['git', 'status'])\n", encoding="utf-8")
    res_interop = triage_draft_candidate(
        draft_id="T-INTEROP",
        program_handle="aws_vdp",
        rule_id="MANTIS-0DAY-CHAIN-003",
        title="Zero-Day Multi-Primitive Compound Vulnerability in 'update_required.py'",
        cwe="CWE-20",
        scanner="Module-20-Google-Mantis",
        file_path=".github/interop/update_required.py",
        line_number=1,
        repo_path=repo,
    )
    assert res_interop.verdict == TRIAGE_VERDICT_REFUTED_FP
    assert res_interop.reason_code == "non_production_tooling_or_fuzz_path"

    # 4. AWS ECS ENI hardware MAC address vs cryptographic HMAC (`INV-ELISION-NON-CT-SECRET`)
    eni_go = repo / "agent" / "eni" / "watcher" / "watcher_windows.go"
    eni_go.parent.mkdir(parents=True, exist_ok=True)
    eni_go.write_text(
        "package watcher\nfunc matchENI(eniWatcher string, mac string) bool {\n"
        "  // Compare network interface macAddress for subnet ENI\n"
        "  return mac == eniWatcher\n}\n",
        encoding="utf-8",
    )
    res_mac = triage_draft_candidate(
        draft_id="T-MAC",
        program_handle="aws_vdp",
        rule_id="INV-ELISION-NON-CT-SECRET",
        title="Non-constant-time secret comparison (`mac` vs `eniWatcher`)",
        cwe="CWE-208",
        scanner="VerificationInversionHunter",
        file_path="agent/eni/watcher/watcher_windows.go",
        line_number=4,
        repo_path=repo,
    )
    assert res_mac.verdict == TRIAGE_VERDICT_REFUTED_FP
    assert res_mac.reason_code == "network_mac_address_not_hmac_secret_fp"

    # Negative check: REAL cryptographic HMAC comparison MUST NOT be refuted
    hmac_go = repo / "auth" / "hmac_verify.go"
    hmac_go.parent.mkdir(parents=True, exist_ok=True)
    hmac_go.write_text(
        "package auth\nfunc verifyHmac(expectedSig string, providedMac string) bool {\n"
        "  // Verify HMAC-SHA256 signature digest\n"
        "  return providedMac == expectedSig\n}\n",
        encoding="utf-8",
    )
    res_hmac = triage_draft_candidate(
        draft_id="T-REAL-HMAC",
        program_handle="aws_vdp",
        rule_id="INV-ELISION-NON-CT-SECRET",
        title="Non-constant-time HMAC signature comparison",
        cwe="CWE-208",
        scanner="VerificationInversionHunter",
        file_path="auth/hmac_verify.go",
        line_number=4,
        repo_path=repo,
    )
    assert res_hmac.verdict == TRIAGE_VERDICT_PASSED_NEEDS_LIVE_POC

    # 5. Rudra post-init `set_len` & `*const Atomic*` handle FPs
    fp_rs = repo / "src" / "fingerprint.rs"
    fp_rs.parent.mkdir(parents=True, exist_ok=True)
    fp_rs.write_text(
        "pub fn hash(&mut self) -> Result<&String, ()> {\n"
        "    unsafe {\n"
        "        fill_buf(self.buf.as_mut_ptr(), &mut n)?;\n"
        "        self.buf.as_mut_vec().set_len(n as usize);\n"
        "    }\n"
        "    Ok(&self.buf)\n}\n",
        encoding="utf-8",
    )
    res_setlen = triage_draft_candidate(
        draft_id="T-SETLEN",
        program_handle="aws_vdp",
        rule_id="ARXIV-APPSEC-03-RUDRA-UNSAFE-RUST",
        title="Vec::set_len precedes potentially panicking call or closure",
        cwe="CWE-119",
        scanner="ArxivSecurityBridge",
        file_path="src/fingerprint.rs",
        line_number=4,
        repo_path=repo,
    )
    assert res_setlen.verdict == TRIAGE_VERDICT_REFUTED_FP
    assert res_setlen.reason_code == "rudra_set_len_post_init_no_unwind_fp"

    waker_rs = repo / "src" / "atomic_waker.rs"
    waker_rs.write_text(
        "pub struct Handle {\n"
        "    local: *const AtomicWaker,\n"
        "    is_open: *const AtomicBool,\n"
        "}\n",
        encoding="utf-8",
    )
    res_waker = triage_draft_candidate(
        draft_id="T-WAKER",
        program_handle="aws_vdp",
        rule_id="ARXIV-APPSEC-03-RUDRA-UNSAFE-RUST",
        title="Manual `unsafe impl Send/Sync` on raw-pointer struct `Handle`",
        cwe="CWE-119",
        scanner="ArxivSecurityBridge",
        file_path="src/atomic_waker.rs",
        line_number=1,
        repo_path=repo,
    )
    assert res_waker.verdict == TRIAGE_VERDICT_REFUTED_FP
    assert res_waker.reason_code == "rudra_atomic_pinned_handle_fp"

    # 6. Internal non-boundary `debug_assert!` & Tokio async I/O event-loop -> HARDENING_ONLY
    dbg_rs = repo / "src" / "ring.rs"
    dbg_rs.write_text("pub fn advance(&mut self, n: usize) {\n    debug_assert!(n <= self.cap);\n}\n", encoding="utf-8")
    res_dbg = triage_draft_candidate(
        draft_id="T-DBG",
        program_handle="aws_vdp",
        rule_id="INV-ELISION-DEBUG-ASSERT",
        title="Release-elided debug_assert!",
        cwe="CWE-617",
        scanner="VerificationInversionHunter",
        file_path="src/ring.rs",
        line_number=2,
        repo_path=repo,
    )
    assert res_dbg.verdict == TRIAGE_VERDICT_HARDENING_ONLY
    assert res_dbg.reason_code == "internal_debug_assert_non_boundary"

    loop_rs = repo / "dc" / "src" / "stream" / "tokio" / "tcp.rs"
    loop_rs.parent.mkdir(parents=True, exist_ok=True)
    loop_rs.write_text("loop {\n    tokio::select! { res = sock.recv().await => break res }\n}\n", encoding="utf-8")
    res_loop = triage_draft_candidate(
        draft_id="T-LOOP",
        program_handle="aws_vdp",
        rule_id="INV-DEV-UNBOUNDED-LOOP",
        title="Unbounded loop in tokio tcp.rs",
        cwe="CWE-835",
        scanner="VerificationInversionHunter",
        file_path="dc/src/stream/tokio/tcp.rs",
        line_number=1,
        repo_path=repo,
    )
    assert res_loop.verdict == TRIAGE_VERDICT_HARDENING_ONLY
    assert res_loop.reason_code == "async_io_event_loop_not_dos"

    # 7. Host-local IDE skill leak (`PREFLIGHT-SKILL-UNSAFE`) & known public OSV-GHSA advisories
    res_skill = triage_draft_candidate(
        draft_id="T-SKILL",
        program_handle="rails",
        rule_id="PREFLIGHT-SKILL-UNSAFE",
        title="Unsafe Agent Skill Quarantined Before Loading: android-cli",
        cwe="CWE-506",
        scanner="LocalSkillDiscoveryAndSafetyGate",
        file_path=r"C:\Users\oyesanyf\.gemini\config\plugins\android-cli-plugin\skills\SKILL.md",
        line_number=1,
        repo_path=repo,
    )
    assert res_skill.verdict == TRIAGE_VERDICT_REFUTED_FP
    assert res_skill.reason_code == "host_local_skill_not_target_vuln"

    res_osv = triage_draft_candidate(
        draft_id="T-OSV",
        program_handle="rails",
        rule_id="OSV-GHSA-22h5-pq3x-2gf2",
        title="Known Dependency Advisory GHSA-22h5-pq3x-2gf2 in RubyGems uri@0.13.1",
        cwe="CWE-1395",
        scanner="PreflightOSVExactVersionCVE",
        file_path="Gemfile",
        line_number=1,
        repo_path=repo,
    )
    assert res_osv.verdict == TRIAGE_VERDICT_HARDENING_ONLY
    assert res_osv.reason_code == "known_public_osv_advisory_duplicate_risk"


def test_gmail_rl_preserves_cached_state_and_ranks_unlocked_programs(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rep_dir = tmp_path / "reports"
    eng = GmailHackerOneRLFeedbackEngine(reports_dir=rep_dir)
    sample_msgs = [
        {
            "id": "m1",
            "threadId": "t1",
            "payload": {
                "headers": [
                    {"name": "From", "value": "no-reply@hackerone.com"},
                    {"name": "Subject", "value": "[ibm] #4243918: IBM/mcp-context-forge OAuth bypass"},
                ]
            },
            "snippet": "Your report #4243918 has been triaged by IBM.",
        },
        *[
            {
                "id": f"mo{i}",
                "threadId": f"to{i}",
                "payload": {
                    "headers": [
                        {"name": "From", "value": "no-reply@hackerone.com"},
                        {"name": "Subject", "value": f"[oppo_bbp] #424400{i}: Kernel driver issue"},
                    ]
                },
                "snippet": "Closed as Informative. On-device reproduction on physical device is required.",
            }
            for i in range(4)
        ],
    ]
    sync1 = eng.sync_and_export(messages_override=sample_msgs, write_artifacts=True)
    assert sync1["status"] == "completed"

    priors = load_live_gmail_rl_priors(rep_dir)
    assert priors["available"] is True
    assert priors["program_stats"]["ibm"]["positive"] == 1
    assert priors["program_stats"]["oppo_bbp"]["informative"] == 4

    # Simulate gmail CLI returning credential error outside Antigravity sandbox -> cached state must survive!
    import engine.gmail_h1_rl_ingester as ing_mod

    monkeypatch.setattr(
        ing_mod,
        "fetch_hackerone_emails_via_gmail_cli",
        lambda **kwargs: ([], "no credentials found"),
    )
    monkeypatch.setattr(
        ing_mod,
        "get_available_email_rl_backends",
        lambda **kwargs: {
            "backends": {
                "local_mbox_eml": {"ready": True, "resolved_path": ""},
                "imap": {"ready": False},
                "gmail_api": {"ready": False},
                "gmail_cli_plugin": {"ready": True},
                "hackerone_api_fallback": {"ready": False},
            }
        },
    )
    res_cached = run_pre_hunt_h1_email_rl_sync(reports_dir=rep_dir, offline=False)
    assert res_cached["status"] == "cached_state_loaded"
    assert res_cached["priors"]["available"] is True
    assert res_cached["priors"]["program_stats"]["ibm"]["positive"] == 1

    # Simulate plugin unavailable -> cascades directly to official HackerOne Hacker API v1 fallback!
    h1_api_msgs = [
        {
            "id": "h1api_999123_triaged_0",
            "threadId": "h1api_thread_999123",
            "internalDate": "1796800000000",
            "snippet": "HackerOne API state=triaged: has been triaged",
            "payload": {
                "headers": [
                    {"name": "From", "value": "no-reply@hackerone.com"},
                    {"name": "Subject", "value": "[aws_vdp] #999123: Strands Agents auth bypass"},
                ],
                "body": {"data": ""},
            },
        }
    ]
    monkeypatch.setattr(
        ing_mod,
        "get_available_email_rl_backends",
        lambda **kwargs: {
            "backends": {
                "local_mbox_eml": {"ready": True, "resolved_path": ""},
                "imap": {"ready": False},
                "gmail_api": {"ready": False},
                "gmail_cli_plugin": {"ready": True},
                "hackerone_api_fallback": {"ready": True},
            }
        },
    )
    monkeypatch.setattr(
        ing_mod,
        "fetch_hackerone_outcomes_via_api",
        lambda **kwargs: (h1_api_msgs, None),
    )
    res_h1_fallback = run_pre_hunt_h1_email_rl_sync(reports_dir=rep_dir, offline=False)
    assert res_h1_fallback["status"] == "completed"
    assert res_h1_fallback["source_mode"] == "hackerone_api_readonly_fallback"
    assert res_h1_fallback["new_events_ingested"] == 1
    assert res_h1_fallback["priors"]["program_stats"]["aws_vdp"]["positive"] == 1

    # Simulate BOTH plugin & HackerOne API unavailable -> auto-detects reports/rl_calibration/mail_drop/*.json!
    drop_dir = rep_dir / "rl_calibration" / "mail_drop"
    drop_dir.mkdir(parents=True, exist_ok=True)
    (drop_dir / "h1_export.json").write_text(
        json.dumps(
            [
                {
                    "id": "drop_msg_1",
                    "threadId": "drop_t_1",
                    "snippet": "closed your report as duplicate",
                    "payload": {
                        "headers": [
                            {"name": "From", "value": "no-reply@hackerone.com"},
                            {"name": "Subject", "value": "[rails] #999456: SafeBuffer bypass"},
                        ]
                    },
                }
            ]
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(
        ing_mod,
        "get_available_email_rl_backends",
        lambda **kwargs: {
            "backends": {
                "local_mbox_eml": {"ready": True, "resolved_path": str(drop_dir)},
                "imap": {"ready": False},
                "gmail_api": {"ready": False},
                "gmail_cli_plugin": {"ready": False},
                "hackerone_api_fallback": {"ready": False},
            }
        },
    )
    res_drop = run_pre_hunt_h1_email_rl_sync(reports_dir=rep_dir, offline=False)
    assert res_drop["status"] == "completed"
    assert res_drop["source_mode"] == "local_archive_readonly"
    assert res_drop["priors"]["program_stats"]["rails"]["duplicate"] == 1

    # Seed eligibility DB and verify RL-guided discovery promotes ibm/aws_vdp/anthropic over demoted oppo_bbp
    elig_db_path = rep_dir / "autonomous_24x7" / "program_eligibility.sqlite3"
    elig_db = ProgramEligibilityDB(elig_db_path)
    elig_db.seed_observed_hackerone_baseline()
    ibm_rec = elig_db.get("ibm")
    aws_rec = elig_db.get("aws_vdp")
    anth_rec = elig_db.get("anthropic")
    assert ibm_rec is not None and any("mcp-context-forge" in r for r in ibm_rec.in_scope_repos)
    assert aws_rec is not None and any("awslabs/mcp" in r for r in aws_rec.in_scope_repos)
    assert anth_rec is not None and any("sandbox-runtime" in r for r in anth_rec.in_scope_repos)

    cfg = Autonomous24x7Config(
        output_dir=str(rep_dir / "autonomous_24x7"),
        hackerone_output_dir=str(rep_dir / "hackerone"),
        programs=["vercel"],
        signal_rebuild_mode=True,
        auto_discover_unblocked_programs=True,
        eligibility_db_path=str(elig_db_path),
        researcher_signal=-3.0,
        dry_run=True,
    )
    hunter = Autonomous24x7Hunter(cfg)
    discovered = hunter._discover_signal_rebuild_programs(cycle_no=1)
    assert "ibm" in discovered
    assert "oppo_bbp" in discovered
    assert discovered.index("ibm") < discovered.index("oppo_bbp")
    assert discovered.index("aws_vdp") < discovered.index("oppo_bbp")
    assert discovered.index("anthropic") < discovered.index("oppo_bbp")


def test_deep_hunt_cli_and_mcp_deep_semantic_mode(tmp_path: Path) -> None:
    args = parse_swarm_arguments(
        [
            "--autohunt",
            "--deep-hunt",
            "--hackerone-program",
            "ibm",
            "--output-dir",
            str(tmp_path / "deep_cli"),
            "--dry-run",
            "--json",
        ]
    )
    plan = cmd_hunt_24x7(args, return_dict_only=True)
    assert plan["fast_race_mode"] is False

    cfg_deep = Autonomous24x7Config(fast_race_mode=False, enable_ensemble=True, adaptive_project_flags=True)
    prof = plan_adaptive_project_flags(
        str(tmp_path),
        config=cfg_deep,
        memory_tier="workstation",
        program_handle="ibm",
    )
    assert prof["unified_scan_kwargs"]["use_fusion"] is True
    assert prof["unified_scan_kwargs"]["enable_ensemble"] is True
    assert prof["unified_scan_kwargs"]["mantis_mode"] == "full"
    assert prof["unified_scan_kwargs"]["depth"] == 100

    with TerminatorMCPServer(db_path=str(tmp_path / "mcp_deep.db")) as srv:
        res = srv._execute_tool(
            "run_autonomous_24x7_cycle",
            {
                "programs": ["ibm"],
                "deep_semantic_mode": True,
                "output_dir": str(tmp_path / "mcp_deep_out"),
                "dry_run": True,
            },
        )
    assert res["fast_race_mode"] is False


def test_autonomous_hunt_auto_discovers_local_unlocked_targets(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from scripts import autonomous_hunt

    t_root = tmp_path / "targets"
    ibm_repo = t_root / "ibm" / "mcp-context-forge"
    (ibm_repo / ".git").mkdir(parents=True)
    blocked_repo = t_root / "vercel" / "next.js"
    (blocked_repo / ".git").mkdir(parents=True)

    elig_path = tmp_path / "elig.sqlite3"
    db = ProgramEligibilityDB(elig_path)
    db.seed_observed_hackerone_baseline()

    monkeypatch.setenv("RFCHUNT_OFFLINE", "1")
    out_dir = tmp_path / "out_ah"
    rc = autonomous_hunt.main(
        [
            "--out",
            str(out_dir),
            "--targets-dir",
            str(t_root),
            "--eligibility-db",
            str(elig_path),
            "--skip-freshness",
            "--skip-lean",
            "--skip-qa-drafts",
            "--skip-check-drafts",
            "--dry-run",
            "--json",
        ]
    )
    assert rc == 0
