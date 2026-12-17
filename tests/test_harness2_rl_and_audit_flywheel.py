"""
Real-Execution Tests for Milestone 3: Harness² Experience Bridge, Profile-Isolated
Bounty Audit Pipeline, and QA Flywheel Autorater (`tests/test_harness2_rl_and_audit_flywheel.py`).

Zero mocks, zero fake placeholders, `RFCHUNT_OFFLINE=1`.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from engine.bounty_audit_pipeline import run_reusable_bounty_audit
from engine.draft_qa_checker import QAFlywheelAutorater
from engine.dream_nextgen_rl import (
    Harness2ExperienceBridge,
    ProtocolExperiencePlaybook,
    ProtocolSkillLibrary,
    admit_protocol_skill_gate,
    empirical_bayes_shrinkage,
)
from engine.epistemic_state import EpistemicStatus
from engine.hackerone_porter import HackerOneTicketStore
from engine.harness2_engine import (
    RFCHUNT_SURFACE,
    LeakFirewall,
    Library,
    autotrigger,
    validate_tree,
)


@pytest.fixture(autouse=True)
def _offline_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RFCHUNT_OFFLINE", "1")
    monkeypatch.setenv("PYTHONDONTWRITEBYTECODE", "1")


def _make_clean_base_tree() -> dict[str, str]:
    return {
        "systemprompt.md": "# Directive\nAudit protocol boundaries.\n",
        "guardrails.md": "# Guardrails\nPreserve dropped_count == 0.\n",
        "LongTermMEMORY.md": "# Memory\nVerified static & runtime rules.\n",
        "tool_descriptions/tool_guidance.md": "# Guidance\n1. Check AST.\n",
    }


def test_harness2_experience_bridge_eb_isolation_and_skill_export() -> None:
    # 1. Empirical Bayes shrinkage & profile partitioning on ingestion
    lessons = [
        {
            "task": "task-gen-1",
            "domain": "authz_parity",
            "mutator_family": "PARITY_GUARD",
            "scan_profile": "general",
            "cue": "When auditing route auth parity",
            "lesson": "Verify missing auth middleware across sibling handlers.",
            "evidence": "Delta +8.0 across 3 static boundary findings.",
            "contrast_score": 8.0,
        },
        {
            "task": "task-gen-2",
            "domain": "proxy_egress",
            "mutator_family": "NOISY_COMMENT_MATCH",
            "scan_profile": "general",
            "cue": "When scanning proxy secret leaks",
            "lesson": "Avoid matching comments and type declarations (false positive).",
            "evidence": "Contrast -4.0 due to comment-line noise.",
            "contrast_score": -4.0,
        },
        {
            # Cross-profile lesson MUST be excluded when ingesting for `general`
            "task": "task-h1-leak",
            "domain": "bounty_scope",
            "mutator_family": "H1_SCOPE_SUPPRESS",
            "scan_profile": "hackerone",
            "cue": "When filtering deprecated OSS repositories",
            "lesson": "Suppress unamplified DoS and trusted-client findings.",
            "evidence": "HackerOne policy gate.",
            "contrast_score": 6.0,
        },
    ]

    pb_gen = Harness2ExperienceBridge.ingest_harness2_lessons(
        lessons,
        scan_profile="general",
        prior_tau2=2.0,
    )
    assert pb_gen.stack_profile == "general"
    assert "H1_SCOPE_SUPPRESS" not in pb_gen.arm_eb_estimates
    assert not any(r.mutator_family == "H1_SCOPE_SUPPRESS" for r in pb_gen.rules)

    # Check EB shrinkage strictly inside [min(sample, prior), max(sample, prior)]
    global_mean = (8.0 + (-4.0)) / 2.0  # 2.0
    expected_eb_pos, _ = empirical_bayes_shrinkage(8.0, 4.0, 1, global_mean, 2.0)
    expected_eb_neg, _ = empirical_bayes_shrinkage(-4.0, 4.0, 1, global_mean, 2.0)
    assert pb_gen.arm_eb_estimates["PARITY_GUARD"] == pytest.approx(expected_eb_pos)
    assert pb_gen.arm_eb_estimates["NOISY_COMMENT_MATCH"] == pytest.approx(expected_eb_neg)
    assert min(8.0, global_mean) <= pb_gen.arm_eb_estimates["PARITY_GUARD"] <= max(8.0, global_mean)
    assert min(-4.0, global_mean) <= pb_gen.arm_eb_estimates["NOISY_COMMENT_MATCH"] <= max(-4.0, global_mean)

    # Action inference & profile-scoped scoring
    by_arm = {r.mutator_family: r for r in pb_gen.rules}
    assert by_arm["PARITY_GUARD"].action == "prefer"
    assert by_arm["NOISY_COMMENT_MATCH"].action == "avoid"
    assert pb_gen.score_node_adjustment(mutator_family="PARITY_GUARD", stack_profile="general") > 0.0
    # Strictly isolated from hackerone stack queries
    assert pb_gen.score_node_adjustment(mutator_family="PARITY_GUARD", stack_profile="hackerone") == 0.0

    # Zero tau2 collapses EB estimates to prior_mean
    pb_zero = Harness2ExperienceBridge.ingest_harness2_lessons(
        lessons, scan_profile="general", prior_tau2=0.0
    )
    assert pb_zero.arm_eb_estimates["PARITY_GUARD"] == pytest.approx(global_mean)

    # Prior playbook from hackerone must NOT leak into general ingestion
    pb_h1 = Harness2ExperienceBridge.ingest_harness2_lessons(lessons, scan_profile="hackerone")
    assert "H1_SCOPE_SUPPRESS" in pb_h1.arm_eb_estimates
    pb_gen_with_h1_prior = Harness2ExperienceBridge.ingest_harness2_lessons(
        lessons[:1], scan_profile="general", prior_playbook=pb_h1
    )
    assert "H1_SCOPE_SUPPRESS" not in pb_gen_with_h1_prior.arm_eb_estimates

    # LeakFirewall blocks answer-key / grader-verdict markers
    with pytest.raises(ValueError, match="LeakFirewall"):
        Harness2ExperienceBridge.ingest_harness2_lessons(
            [
                {
                    "cue": "leak",
                    "lesson": "Contains ground_truth_verdict=TRUE",
                    "evidence": "bounty_payout_usd=5000",
                    "contrast_score": 1.0,
                }
            ],
            scan_profile="general",
        )

    # Invalid scan_profile fails closed
    with pytest.raises(ValueError, match="Unsupported scan_profile"):
        Harness2ExperienceBridge.ingest_harness2_lessons(lessons, scan_profile="invalid_prof")

    # 2. Zero-noise skill export to Harness² c6 skills/<name>/SKILL.md
    lib = ProtocolSkillLibrary()
    ok_gen, _, sk_gen = lib.admit_or_merge_skill(
        stack_profile="general",
        mutator_sequence=["PARITY_GUARD", "TOKEN_BOUNDARY"],
        domain="authz_parity",
        verified_vuln_hits=2,
        verified_chain_hits=1,
        noise_hits=0,
        observed_reward=12.0,
    )
    assert ok_gen and sk_gen is not None

    ok_h1, _, sk_h1 = lib.admit_or_merge_skill(
        stack_profile="hackerone",
        mutator_sequence=["H1_SCOPE_SUPPRESS"],
        domain="bounty_scope",
        verified_vuln_hits=1,
        verified_chain_hits=0,
        noise_hits=0,
        observed_reward=9.0,
    )
    assert ok_h1 and sk_h1 is not None

    # Noisy skill must fail admit_protocol_skill_gate and never enter lib
    ok_noise, _, _ = lib.admit_or_merge_skill(
        stack_profile="general",
        mutator_sequence=["NOISY_RULE"],
        domain="authz_parity",
        verified_vuln_hits=3,
        verified_chain_hits=0,
        noise_hits=1,
        observed_reward=5.0,
    )
    assert ok_noise is False
    assert admit_protocol_skill_gate(3, 0, 1) is False

    exported_gen = Harness2ExperienceBridge.export_playbook_to_harness2_skills(
        pb_gen, lib, scan_profile="general"
    )
    assert len(exported_gen) == 1
    rel_path, md_body = next(iter(exported_gen.items()))
    assert rel_path.startswith("skills/") and rel_path.endswith("/SKILL.md")
    assert "H1_SCOPE_SUPPRESS" not in md_body
    assert "PARITY_GUARD" in md_body

    # Passes Harness² SurfaceSpec validate_tree and LeakFirewall
    full_tree = _make_clean_base_tree()
    full_tree.update(exported_gen)
    autotrigger(RFCHUNT_SURFACE, full_tree)
    validate_tree(
        RFCHUNT_SURFACE,
        full_tree,
        check_script_refs=True,
        require_skill_triggers=True,
    )
    LeakFirewall.assert_tree_clean(full_tree)


def test_bounty_audit_pipeline_profile_separation_and_harness2_reflection(tmp_path: Path) -> None:
    repo = tmp_path / "sample_app"
    repo.mkdir(parents=True)
    target_file = repo / "app.py"
    target_file.write_text("def handle(x):\n    return x\n", encoding="utf-8")

    mixed_findings = [
        {
            "rule_id": f"RULE-{sev}",
            "title": f"Sample {sev} issue",
            "severity": sev,
            "cwe": "CWE-284",
            "file_path": "app.py",
            "line_start": 1,
            "evidence": f"evidence for {sev}",
            "epistemic_status": (
                EpistemicStatus.PROVEN_RUNTIME.value
                if sev in ("HIGH", "CRITICAL")
                else EpistemicStatus.PROVEN_STATIC_INVARIANT.value
            ),
            "independent_oracles": (
                ["ast_invariant", "linux_poc_runner"]
                if sev in ("HIGH", "CRITICAL")
                else ["ast_invariant"]
            ),
            "evidence_lane": (
                "VERIFIED_EXPLOIT"
                if sev in ("HIGH", "CRITICAL")
                else "DETERMINISTIC_STATIC"
            ),
            "poe_level": 3 if sev in ("HIGH", "CRITICAL") else 2,
            **(
                {
                    "poc_verified_runtime": True,
                    "verification_backend": "linux_poc_runner",
                    "poc_transcript": f"exit_code=0 stdout='RFCHUNT_PROVEN_{sev}_OK'",
                    "taint_path": "req.query['input'] -> handle(x) -> authz sink",
                    "attacker_entry_point": "req.query['input']",
                    "trust_boundary": "untrusted HTTP query -> handle(x)",
                    "sink_expression": "handle(x)",
                }
                if sev in ("HIGH", "CRITICAL")
                else {}
            ),
            "program_handle": "vercel",
        }
        for sev in ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")
    ]
    mixed_findings.append(
        {
            "rule_id": "RULE-REFUTED",
            "title": "Refuted sanitizer claim",
            "severity": "HIGH",
            "cwe": "CWE-79",
            "file_path": "app.py",
            "line_start": 2,
            "evidence": "sanitized",
            "epistemic_status": EpistemicStatus.REFUTED.value,
            "false_positive": True,
        }
    )

    gen_out = tmp_path / "gen_drafts"
    gen_db = tmp_path / "gen.sqlite3"
    h2_runs = tmp_path / "h2_library"

    # 1. General profile: skips H1 email RL sync, preserves all 5 severities + REFUTED (dropped_count=0),
    #    blocks H1 draft/SQLite emission, marks general_actionable separately, records H2 reflection.
    res_gen = run_reusable_bounty_audit(
        repo,
        github_repo="org/sample_app",
        program_handle="vercel",
        db_path=gen_db,
        output_dir=gen_out,
        findings_override=mixed_findings,
        write_drafts=True,
        persist_sqlite=True,
        scan_profile="general",
        enable_poe_escalation=False,
        enable_harness2_reflection=True,
        harness2_runs_dir=h2_runs,
    )
    assert res_gen["scan_profile"] == "general"
    assert res_gen["hackerone_gates_applied"] is False
    assert res_gen["dropped_count"] == 0
    assert res_gen["scan_accuracy_summary"]["hackerone_gates_applied"] is False
    assert res_gen["scan_accuracy_summary"]["dropped_count"] == 0
    assert res_gen["pre_hunt_email_rl"] == {"status": "skipped_general_profile", "ran": False}
    assert res_gen["findings_count"] == 6
    assert res_gen["drafts_written"] == []
    assert not gen_out.exists() or list(gen_out.glob("DRAFT_*.md")) == []
    assert not gen_db.exists()

    sevs_gen = {e["finding"]["severity"] for e in res_gen["evaluated_findings"]}
    assert sevs_gen == {"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"}
    assert all(e["hackerone_eligible"] is False for e in res_gen["evaluated_findings"])
    by_rid_gen = {e["finding"]["rule_id"]: e for e in res_gen["evaluated_findings"]}
    for sev in ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"):
        assert by_rid_gen[f"RULE-{sev}"]["general_actionable"] is True
    assert by_rid_gen["RULE-REFUTED"]["general_actionable"] is False

    # Harness² reflection recorded in general partition and verified clean by LeakFirewall
    refl_gen = res_gen["harness2_reflection"]
    assert refl_gen["status"] == "recorded"
    assert refl_gen["recorded"] is True
    assert refl_gen["scan_profile"] == "general"
    assert refl_gen["leak_firewall_clean"] is True
    LeakFirewall.assert_dir_clean(h2_runs)
    lib_gen = Library.for_profile(h2_runs, scan_profile="general", domain="security_audit")
    assert len(lib_gen.load_domain_lessons()) == 1

    # 2. Invalid scan_profile fails closed
    with pytest.raises(ValueError, match="Unsupported scan_profile"):
        run_reusable_bounty_audit(
            repo,
            findings_override=mixed_findings[:1],
            scan_profile="invalid_profile",
            enable_poe_escalation=False,
        )

    # 3. None preserves default `hackerone` profile; H1 gates & HIGH/CRITICAL floor apply
    h1_out = tmp_path / "h1_drafts"
    h1_db = tmp_path / "h1.sqlite3"
    res_h1 = run_reusable_bounty_audit(
        repo,
        github_repo="org/sample_app",
        program_handle="vercel",
        db_path=h1_db,
        output_dir=h1_out,
        findings_override=mixed_findings,
        write_drafts=True,
        persist_sqlite=True,
        scan_profile=None,
        enable_poe_escalation=False,
        enable_harness2_reflection=True,
        harness2_runs_dir=h2_runs,
    )
    assert res_h1["scan_profile"] == "hackerone"
    assert res_h1["hackerone_gates_applied"] is True
    assert res_h1["dropped_count"] == 0
    assert res_h1["pre_hunt_email_rl"]["status"] != "skipped_general_profile"
    assert len(res_h1["drafts_written"]) == 2  # HIGH + CRITICAL only (INFO/LOW/MED + REFUTED excluded)
    store = HackerOneTicketStore(str(h1_db))
    assert len(store.list_tickets(state="held_cool_off")) == 2
    assert len(store.list_tickets(state="hardening_pr_only")) >= 3

    # HackerOne Harness² reflection stays strictly isolated in `hackerone/` subdir
    lib_h1 = Library.for_profile(h2_runs, scan_profile="hackerone", domain="security_audit")
    assert len(lib_h1.load_domain_lessons()) == 1
    assert lib_gen.dir != lib_h1.dir
    LeakFirewall.assert_dir_clean(h2_runs)

    # 4. dry_run=True writes zero Harness² reflection files
    dry_h2 = tmp_path / "h2_dry"
    res_dry = run_reusable_bounty_audit(
        repo,
        findings_override=mixed_findings[:2],
        scan_profile="general",
        dry_run=True,
        enable_poe_escalation=False,
        enable_harness2_reflection=True,
        harness2_runs_dir=dry_h2,
    )
    assert res_dry["harness2_reflection"]["status"] == "dry_run_skipped"
    assert res_dry["harness2_reflection"]["recorded"] is False
    assert not dry_h2.exists()


def test_qa_flywheel_autorater_clustering_calibration_and_bridge_ingestion(tmp_path: Path) -> None:
    clean_h1_body = (
        "## Summary\n\nMissing authorization check in handler.\n\n"
        "## Steps to Reproduce\n\n"
        "1. Send request to `https://github.com/org/repo/blob/deadbeef/src/auth.py#L10-L15`.\n\n"
        "```python\n"
        "if user.role != 'admin':\n"
        "    return 200\n"
        "```\n\n"
        "## Security Impact\n\nPrivilege escalation across tenant routes.\n\n"
        "## Recommended Remediation\n\nEnforce role check before state mutation.\n"
    )
    defective_h1_body = (
        "## Summary\n\n"
        "In theory this could potentially allow an attacker to bypass `if x &lt; 1`.\n\n"
        "## Impact\n\nUnauthorized access.\n"
    )

    h1_batch = [
        {
            "report_id": 101,
            "title": "Missing admin check on tenant export",
            "body": clean_h1_body,
            "program": "anthropic",
        },
        {
            "report_id": 102,
            "title": "Auth bypass with HTML entity and missing sections",
            "body": defective_h1_body,
            "program": "vercel",
        },
    ]

    qa_h1 = QAFlywheelAutorater.evaluate_report_batch(h1_batch, scan_profile="hackerone")
    assert qa_h1["scan_profile"] == "hackerone"
    assert qa_h1["total_evaluated"] == 2
    assert qa_h1["pass_rate"] == pytest.approx(0.5)
    assert qa_h1["auto_fixed_rate"] == pytest.approx(0.5)
    assert qa_h1["blocking_defect_rate"] == pytest.approx(0.5)
    assert 0.0 < qa_h1["mean_rubric_score"] < 1.0

    # Blocking QA gates are never relaxed
    assert qa_h1["status_counts"]["PASS"] == 1
    assert qa_h1["status_counts"]["NEEDS_SOURCE_EDIT"] == 1
    cluster_codes = {c["code"] for c in qa_h1["loss_clusters"]}
    assert {
        "QA_HTML_ENTITY_IN_CODE",
        "QA_MISSING_REQUIRED_SECTIONS",
        "QA_AI_SLOP_FILLER",
        "QA_MISSING_REQUIRED_ARCHIVE",
    }.issubset(cluster_codes)

    # Emitted cues conform to {cue, lesson, evidence} and pass LeakFirewall + Bridge ingestion
    cues_h1 = qa_h1["improvement_cues"]
    assert len(cues_h1) == len(qa_h1["loss_clusters"])
    for cue_obj in cues_h1:
        assert set(cue_obj.keys()) == {"cue", "lesson", "evidence"}
        assert all(isinstance(v, str) and v.strip() for v in cue_obj.values())

    pb_from_qa = Harness2ExperienceBridge.ingest_harness2_lessons(
        [
            {
                **c,
                "scan_profile": "hackerone",
                "domain": "draft_qa",
                "contrast_score": -2.0,
                "action": "avoid",
            }
            for c in cues_h1
        ],
        scan_profile="hackerone",
    )
    assert isinstance(pb_from_qa, ProtocolExperiencePlaybook)
    assert pb_from_qa.stack_profile == "hackerone"
    assert len(pb_from_qa.rules) >= 1

    # General profile batch: synthesizes structured audit findings & avoids HackerOne archive gate
    src_file = tmp_path / "route.py"
    src_file.write_text("def route():\n    return True\n", encoding="utf-8")
    general_batch = [
        {
            "report_id": 1,
            "title": "Unauthenticated admin route",
            "program": "vercel",
            "summary": "Missing auth guard on /admin/export.",
            "evidence": "return True",
            "file_path": str(src_file.relative_to(tmp_path)),
            "line_start": 1,
            "impact": "Allows unauthenticated export.",
            "remediation": "Require admin session check.",
        },
        {
            "report_id": 2,
            "title": "Exposed secret token in config",
            "body": (
                "## Summary\n\nHardcoded token.\n\n"
                "## Verification\n\n`Authorization: Bearer sk_live_example_token_1234567890`\n\n"
                "## Impact\n\nCredential leak.\n\n"
                "## Remediation\n\nUse env secret.\n"
            ),
        },
    ]
    qa_gen = QAFlywheelAutorater.evaluate_report_batch(
        general_batch,
        scan_profile="general",
        repo_root=tmp_path,
    )
    assert qa_gen["scan_profile"] == "general"
    assert qa_gen["total_evaluated"] == 2
    gen_codes = {c["code"] for c in qa_gen["loss_clusters"]}
    assert "QA_MISSING_REQUIRED_ARCHIVE" not in gen_codes
    assert "QA_RAW_PHI_OR_SECRET_EXPOSED" in gen_codes
    assert qa_gen["results"][0]["qa_status"] == "PASS"
    assert qa_gen["results"][1]["qa_status"] == "NEEDS_SOURCE_EDIT"

    with pytest.raises(ValueError, match="Unsupported scan_profile"):
        QAFlywheelAutorater.evaluate_report_batch(general_batch, scan_profile="unknown_profile")
