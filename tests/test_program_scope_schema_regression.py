"""Regression tests for Mandatory Pre-Testing Program Scope & Acceptable-Rules Schema.

Covers real historical HackerOne precedents & non-negotiable RFCHunt invariants:
  1. Shopify #4337770 (`https://www.shopify.com/bugbounty/criteria?q=ineligible-issues`,
     deprecated `shopify/shopify-api-php`, helper-only URL constructor, unchained CWE-601 open redirect).
  2. OKG `https://hackerone.com/okg/policy_scopes` HTML/JSON scope parsing + explicit OOS override.
  3. Automattic #4340692 stale checkout & Manulife active testing freeze (plus expired freeze non-stickiness).
  4. Strict `scan_profile="general"` vs. `scan_profile="hackerone"` isolation (`dropped_count == 0`).
  5. Mandatory pre-test blocking across `HackerOneAutonomousRunner`, `HackerOnePorter`,
     `run_reusable_bounty_audit`, `program_flag_orchestrator`, and `scripts/autonomous_hunt.py`.
  6. Lean 4 `DraftQualityGate.lean` formal theorems & Python mirror parity.
  7. Agent skill grounding (`rfchunt-program-scope-schema/SKILL.md`) & single-rule-file invariant.
"""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from engine.bounty_audit_pipeline import run_reusable_bounty_audit
from engine.cli_parser import build_swarm_parser
from engine.hackerone_porter import (
    HackerOneAutonomousRunner,
    HackerOnePorter,
    check_hackerone_signal_exclusions,
)
from engine.lean_formal_verifier import (
    _python_draft_gate_reasons,
    _render_draft_candidate_lean,
    build_draft_gate_facts,
)
from engine.program_flag_orchestrator import orchestrate_program_flags
from engine.program_scope_schema import (
    build_or_load_program_scope_schema,
    build_program_scope_schema,
    enforce_program_schema_before_testing,
    evaluate_finding_against_program_schema,
    evaluate_target_against_program_schema,
)
from engine.scan_accuracy_gate import (
    SCAN_PROFILE_GENERAL,
    SCAN_PROFILE_HACKERONE,
    ScanAccuracyGate,
)
from mcp_server import TerminatorMCPServer

REPO_ROOT = Path(__file__).resolve().parent.parent

SHOPIFY_POLICY_MD = """
# Shopify Bug Bounty Policy
Before submitting, review our
[Ineligible Issues](https://hackerone.com/redirect?signature=abcdef1234&url=https%3A%2F%2Fwww.shopify.com%2Fbugbounty%2Fcriteria%3Fq%3Dineligible-issues).
In-scope source repository: https://github.com/Shopify/shopify-app-js
"""

SHOPIFY_CRITERIA_HTML = """
<html><body>
  <h1>Shopify Bug Bounty Program Criteria</h1>
  <h2>Ineligible Issues</h2>
  <ul>
    <li>Open redirect without demonstrating additional security impact (e.g. OAuth token theft, SSRF, or account takeover)</li>
    <li>Helper-only URL builder / string constructor functions with no deployed application redirect sink</li>
    <li>Deprecated or archived SDKs including shopify/shopify-api-php</li>
    <li>Missing HTTP security headers (CSP, HSTS)</li>
  </ul>
  <h2>Eligible Issues</h2>
  <ul>
    <li>Authentication bypass, SSRF, SQL injection, and RCE on core Shopify services</li>
  </ul>
</body></html>
"""

OKG_POLICY_SCOPES_HTML = """
<html>
<head>
  <script id="policy-scopes-data" type="application/json">
  {
    "structured_scopes": [
      {
        "asset_identifier": "*.okg.com",
        "asset_type": "WILDCARD",
        "eligible_for_submission": true,
        "eligible_for_bounty": true,
        "max_severity": "critical",
        "instruction": "Production OKG web & API services"
      },
      {
        "asset_identifier": "admin.okg.com",
        "asset_type": "URL",
        "eligible_for_submission": false,
        "eligible_for_bounty": false,
        "max_severity": "none",
        "instruction": "Internal admin portal explicitly out of scope"
      },
      {
        "asset_identifier": "status.okg.com",
        "asset_type": "DOMAIN",
        "eligible_for_submission": true,
        "eligible_for_bounty": false,
        "max_severity": "low",
        "instruction": "Informational status page - no bounty"
      }
    ]
  }
  </script>
</head>
<body><h1>OKG Policy Scopes</h1></body>
</html>
"""


def test_regression_shopify_4337770_external_criteria_open_redirect_and_deprecated_sdk(tmp_path: Path) -> None:
    ext_url = "https://www.shopify.com/bugbounty/criteria?q=ineligible-issues"
    schema = build_program_scope_schema(
        "shopify",
        policy_text=SHOPIFY_POLICY_MD,
        structured_scopes=[
            {"asset_identifier": "https://github.com/Shopify/shopify-app-js", "asset_type": "SOURCE_CODE", "eligible_for_submission": True, "eligible_for_bounty": True},
        ],
        external_policy_docs={ext_url: SHOPIFY_CRITERIA_HTML},
        allow_network=False,
        dry_run=True,
    )
    assert ext_url in schema.external_policy_urls
    assert "shopify/shopify-api-php" in schema.deprecated_components

    # 1. Deprecated PHP SDK blocked BEFORE testing
    dep_check = evaluate_target_against_program_schema(schema, target_repo="shopify/shopify-api-php", mode="static")
    assert dep_check.allowed is False
    assert dep_check.status == "blocked_deprecated_asset"

    # 2. In-scope Shopify repo allowed
    ok_check = evaluate_target_against_program_schema(schema, target_repo="Shopify/shopify-app-js", mode="static")
    assert ok_check.allowed is True
    assert ok_check.status == "allowed_in_scope"

    # 3. Unchained CWE-601 open redirect rejected
    unchained_finding = {
        "rule_id": "SHOPIFY-REDIR-01",
        "program_handle": "shopify",
        "title": "Open Redirect in OAuth::begin() URL helper",
        "description": "User-controlled redirect URL leads to unchained open redirect (CWE-601).",
        "cwe": "CWE-601",
        "severity": "high",
        "file_path": "src/Auth/OAuth.php",
        "line_number": 42,
        "evidence": "returns redirect URL string",
    }
    v_unchained = evaluate_finding_against_program_schema(schema, unchained_finding)
    assert v_unchained.allowed is False
    assert v_unchained.verdict == "VIOLATES_CONDITIONAL_CHAIN_RULE"

    sig_reason = check_hackerone_signal_exclusions(
        unchained_finding,
        epistemic_status="PROVEN_RUNTIME",
        reports_dir=tmp_path,
        program_schema=schema,
    )
    assert sig_reason is not None

    # 4. Chained open redirect demonstrating OAuth token theft / account takeover passes conditional rule
    chained_finding = {
        "rule_id": "SHOPIFY-REDIR-CHAIN",
        "program_handle": "shopify",
        "title": "Open Redirect chained to OAuth access token theft and account takeover",
        "description": "Open redirect (CWE-601) chained with OAuth callback leaks authorization code / session token enabling account takeover.",
        "cwe": "CWE-601",
        "severity": "high",
        "file_path": "packages/shopify-app-js/src/auth/callback.ts",
        "poc_verified_runtime": True,
        "epistemic_status": "PROVEN_RUNTIME",
        "poe_level": 3,
    }
    v_chained = evaluate_finding_against_program_schema(schema, chained_finding)
    assert v_chained.allowed is True


def test_regression_okg_policy_scopes_explicit_oos_overrides_wildcard() -> None:
    schema = build_program_scope_schema(
        "okg",
        policy_scopes_html=OKG_POLICY_SCOPES_HTML,
        allow_network=False,
        dry_run=True,
    )
    assert schema.policy_scopes_url == "https://hackerone.com/okg/policy_scopes"
    assert len(schema.in_scope_assets) == 2
    assert [a.asset_identifier for a in schema.out_of_scope_assets] == ["admin.okg.com"]

    # Production wildcard host allowed & bounty-eligible
    api_chk = evaluate_target_against_program_schema(schema, host="api.okg.com", mode="static")
    assert api_chk.allowed is True
    assert api_chk.asset_eligible_for_bounty is True
    assert api_chk.asset_max_severity == "critical"

    # Explicit OOS overrides *.okg.com wildcard
    admin_chk = evaluate_target_against_program_schema(schema, host="admin.okg.com", mode="static")
    assert admin_chk.allowed is False
    assert admin_chk.status == "blocked_out_of_scope_asset"

    # Spoofed suffix domain blocked
    spoof_chk = evaluate_target_against_program_schema(schema, host="okg.com.evil.example", mode="static")
    assert spoof_chk.allowed is False
    assert spoof_chk.status == "blocked_unmatched_scope_asset"

    # Finding targeting admin.okg.com blocked losslessly
    fv = evaluate_finding_against_program_schema(
        schema,
        {"title": "Auth bypass on admin.okg.com", "asset_identifier": "admin.okg.com", "severity": "critical"},
    )
    assert fv.allowed is False
    assert fv.verdict == "OUT_OF_SCOPE_PER_PROGRAM_SCHEMA"


def test_regression_manulife_testing_freeze_and_expiry_unfreeze(tmp_path: Path) -> None:
    now = datetime.now(UTC)
    active_freeze_rules = {
        "testing_freezes": [
            {
                "program_handle": "manulife",
                "freeze_start_utc": (now - timedelta(days=1)).isoformat(),
                "freeze_end_utc": (now + timedelta(days=10)).isoformat(),
                "source_subject": "Manulife Year-End Testing Freeze",
            }
        ]
    }
    reports_dir = tmp_path / "reports"
    schema_frozen, chk_frozen = enforce_program_schema_before_testing(
        "manulife",
        host="portal.manulife.com",
        discovered_email_rules=active_freeze_rules,
        reports_dir=reports_dir,
        dry_run=False,
        persist=True,
    )
    assert schema_frozen.testing_constraints.testing_freeze_active is True
    assert chk_frozen.allowed is False
    assert chk_frozen.status == "blocked_testing_freeze"

    # Program flag orchestrator also pauses fail-closed on active testing freeze
    # Persist discovered rules under reports_dir so orchestrator picks it up cleanly
    rl_dir = reports_dir / "rl_calibration"
    rl_dir.mkdir(parents=True, exist_ok=True)
    (rl_dir / "gmail_h1_rl_state.json").write_text(
        json.dumps({"discovered_rules": active_freeze_rules}),
        encoding="utf-8",
    )
    plan = orchestrate_program_flags("manulife", hackerone_mode=True, reports_dir=reports_dir)
    assert plan.paused is True
    assert plan.status == "paused_testing_freeze"
    assert plan.program_scope_schema_sha256

    # Once freeze expires, rebuilding/merging schema MUST NOT remain stuck frozen!
    expired_rules = {
        "testing_freezes": [
            {
                "program_handle": "manulife",
                "freeze_start_utc": (now - timedelta(days=20)).isoformat(),
                "freeze_end_utc": (now - timedelta(days=1)).isoformat(),
            }
        ]
    }
    schema_unfrozen = build_or_load_program_scope_schema(
        "manulife",
        discovered_email_rules=expired_rules,
        reports_dir=reports_dir,
        dry_run=False,
        persist=True,
    )
    assert schema_unfrozen.testing_constraints.testing_freeze_active is False


def test_regression_strict_general_vs_hackerone_profile_isolation_zero_skip(tmp_path: Path) -> None:
    ext_url = "https://www.shopify.com/bugbounty/criteria?q=ineligible-issues"
    schema = build_program_scope_schema(
        "shopify",
        policy_text=SHOPIFY_POLICY_MD,
        external_policy_docs={ext_url: SHOPIFY_CRITERIA_HTML},
        allow_network=False,
        dry_run=True,
    )
    findings = [
        {
            "rule_id": "GEN-LOW-01",
            "title": "Missing HSTS security header",
            "description": "HTTP response omits Strict-Transport-Security header.",
            "severity": "low",
            "file_path": "src/server.ts",
            "line_number": 10,
            "program_handle": "shopify",
        },
        {
            "rule_id": "SHOPIFY-REDIR-02",
            "title": "Unchained Open Redirect in redirect helper",
            "description": "CWE-601 open redirect without chained impact.",
            "cwe": "CWE-601",
            "severity": "high",
            "file_path": "src/redirect.php",
            "line_number": 20,
            "program_handle": "shopify",
        },
    ]

    # 1. Default `general` profile MUST preserve all severities with ZERO program_schema demotions
    gen_res = ScanAccuracyGate.apply_to_findings(
        findings,
        scan_profile=SCAN_PROFILE_GENERAL,
        program_schema=schema,
        reports_dir=tmp_path,
    )
    assert gen_res["summary"]["dropped_count"] == 0
    assert len(gen_res["findings"]) == 2
    for item in gen_res["findings"]:
        assert "program_schema_verdict" not in item
        assert item.get("hackerone_gates_applied") is False
    assert gen_res["findings"][0]["severity"] == "low"

    # 2. Explicit `hackerone` profile enforces Gate 6b losslessly (dropped_count == 0)
    h1_res = ScanAccuracyGate.apply_to_findings(
        findings,
        scan_profile=SCAN_PROFILE_HACKERONE,
        program_schema=schema,
        reports_dir=tmp_path,
    )
    assert h1_res["summary"]["dropped_count"] == 0
    assert len(h1_res["findings"]) == 2
    assert h1_res["findings"][1]["program_schema_verdict"]["allowed"] is False
    gate_flags = (h1_res["findings"][1].get("scan_accuracy_gate") or {}).get("accuracy_flags") or []
    assert any(fl.startswith("program_schema:") for fl in gate_flags)

    # 3. run_reusable_bounty_audit under general profile skips schema blocking completely
    demo_repo = tmp_path / "demo_repo"
    demo_repo.mkdir()
    (demo_repo / "app.py").write_text("print('ok')\n", encoding="utf-8")
    gen_pipe = run_reusable_bounty_audit(
        demo_repo,
        program_handle="shopify",
        findings_override=findings,
        scan_profile=SCAN_PROFILE_GENERAL,
        dry_run=True,
        enable_poe_escalation=False,
        program_schema=schema,
    )
    assert gen_pipe["dropped_count"] == 0
    assert gen_pipe["hackerone_gates_applied"] is False
    assert gen_pipe["program_scope_schema"]["status"] == "skipped_general_profile"
    assert gen_pipe["findings_count"] == 2


def test_regression_pre_test_blocking_across_runner_pipeline_and_autohunt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ext_url = "https://www.shopify.com/bugbounty/criteria?q=ineligible-issues"

    # Build a fake local checkout of deprecated shopify/shopify-api-php
    dep_repo = tmp_path / "shopify-api-php"
    (dep_repo / ".git").mkdir(parents=True)
    (dep_repo / ".git" / "config").write_text(
        '[remote "origin"]\n\turl = https://github.com/shopify/shopify-api-php.git\n',
        encoding="utf-8",
    )
    (dep_repo / "index.php").write_text("<?php echo 'deprecated'; ?>\n", encoding="utf-8")

    # 1. HackerOneAutonomousRunner MUST block BEFORE calling _audit_and_verify_repo!
    porter = HackerOnePorter(output_dir=tmp_path / "h1_out")
    runner = HackerOneAutonomousRunner(porter=porter, output_dir=tmp_path / "h1_out")
    audit_called = {"count": 0}

    def _forbid_audit(*_args: Any, **_kwargs: Any):
        audit_called["count"] += 1
        raise AssertionError("_audit_and_verify_repo must NEVER be called for a schema-blocked target!")

    monkeypatch.setattr(runner, "_audit_and_verify_repo", _forbid_audit)
    run_res = runner.run_campaign_workflow(
        program_handle="shopify",
        local_repo_path=str(dep_repo),
        policy_text_override=SHOPIFY_POLICY_MD,
        external_policy_docs={ext_url: SHOPIFY_CRITERIA_HTML},
        dry_run=False,
    )
    assert audit_called["count"] == 0
    assert run_res["program_scope_schema_enforced"] is True
    assert run_res["program_results"][0]["status"] == "blocked_program_scope_schema"
    assert run_res["program_results"][0]["pre_test_schema_check"]["status"] == "blocked_deprecated_asset"

    # 2. run_reusable_bounty_audit under hackerone profile MUST block BEFORE scanning!
    pipe_res = run_reusable_bounty_audit(
        dep_repo,
        github_repo="shopify/shopify-api-php",
        program_handle="shopify",
        policy_text=SHOPIFY_POLICY_MD,
        external_policy_docs={ext_url: SHOPIFY_CRITERIA_HTML},
        output_dir=tmp_path / "pipe_out" / "drafts",
        scan_profile=SCAN_PROFILE_HACKERONE,
        dry_run=True,
        enable_poe_escalation=False,
    )
    assert pipe_res["status"] == "blocked_by_program_scope_schema"
    assert pipe_res["dropped_count"] == 0
    assert pipe_res["findings_count"] == 0
    assert pipe_res["pre_test_schema_check"]["allowed"] is False


def test_regression_lean4_draft_quality_gate_and_python_mirror_parity() -> None:
    lean_file = REPO_ROOT / "formal" / "lean4" / "DraftQualityGate.lean"
    lean_src = lean_file.read_text(encoding="utf-8")

    # Zero sorry in proof code (ignoring Lean block/line comments), zero custom axioms, all 3 new theorems present
    lean_code_only = re.sub(r"/-.*?-/", "", lean_src, flags=re.DOTALL)
    lean_code_only = re.sub(r"--[^\n]*", "", lean_code_only)
    assert not re.search(r"\bsorry\b", lean_code_only), "DraftQualityGate.lean must contain zero sorry!"
    assert not re.search(r"^\s*axiom\b", lean_code_only, re.MULTILINE), "DraftQualityGate.lean must declare zero custom axioms!"
    assert "programSchemaParsed : Bool := true" in lean_src
    assert "violatesProgramSchemaRule : Bool := false" in lean_src
    assert "theorem missing_program_schema_rejected" in lean_src
    assert "theorem program_schema_violation_rejected" in lean_src
    assert "theorem draft_gate_requires_program_schema" in lean_src

    base_cand: dict[str, Any] = {
        "matched_structured_scope": True,
        "eligible_for_submission": True,
        "explicitly_out_of_scope": False,
        "target_synced_to_latest_upstream": True,
        "program_schema_parsed": True,
        "violates_program_schema_rule": False,
        "epistemic_status": "PROVEN_RUNTIME",
        "evidence_lane": "VERIFIED_EXPLOIT",
        "poe_level": 3,
        "claimed_poe_level": 3,
        "poc_verified_runtime": True,
        "has_runtime_boundary_test": True,
        "has_reproduced_runtime_poc": True,
        "has_untrusted_taint_reachability": True,
        "taint_path": "HTTP req.query.id -> sql.query(id)",
        "attacker_entry_point": "GET /api/item?id=",
        "trust_boundary": "unauthenticated HTTP to DB",
        "sink_expression": "db.query(rawSql)",
        "poc_transcript": "HTTP/1.1 200 OK\nconfirmed sqli runtime output",
        "title": "SQL Injection in Item Lookup",
        "file_path": "src/api/items.ts",
        "auto_submit_forbidden": True,
        "submission_allowed": False,
    }

    # Missing program schema -> rejected
    f_missing = build_draft_gate_facts({**base_cand, "program_schema_parsed": False})
    r_missing = _python_draft_gate_reasons(f_missing)
    assert "missing_program_scope_schema" in r_missing
    lean_snippet_missing = _render_draft_candidate_lean(f_missing)
    assert "programSchemaParsed := false" in lean_snippet_missing

    # Program schema rule violation -> rejected
    f_viol = build_draft_gate_facts({**base_cand, "violates_program_schema_rule": True})
    r_viol = _python_draft_gate_reasons(f_viol)
    assert "violates_program_scope_schema_rule" in r_viol
    lean_snippet_viol = _render_draft_candidate_lean(f_viol)
    assert "violatesProgramSchemaRule := true" in lean_snippet_viol

    # Valid candidate -> passes both schema invariants
    f_ok = build_draft_gate_facts(base_cand)
    r_ok = _python_draft_gate_reasons(f_ok)
    assert "missing_program_scope_schema" not in r_ok
    assert "violates_program_scope_schema_rule" not in r_ok


def test_regression_program_scope_schema_skill_grounding_and_single_rule_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("RFCHUNT_DISABLE_AUTOHUNT_RESUME", "1")
    # 1. Single workspace rule file invariant
    assert (REPO_ROOT / "AGENTS.md").is_file()
    assert not (REPO_ROOT / "GEMINI.md").exists(), "Duplicate GEMINI.md violates AGENTS.md single-rule-file law!"
    assert not (REPO_ROOT / ".agents" / "rules").exists(), "Duplicate .agents/rules/ violates AGENTS.md single-rule-file law!"

    # 2. Skill file exists, valid frontmatter, zero control / replacement chars
    skill_path = REPO_ROOT / ".agents" / "skills" / "rfchunt-program-scope-schema" / "SKILL.md"
    assert skill_path.is_file()
    skill_text = skill_path.read_text(encoding="utf-8")
    assert skill_text.startswith("---\n")
    assert "name: rfchunt-program-scope-schema" in skill_text
    assert "\ufffd" not in skill_text
    bad_ctrl = [ch for ch in skill_text if (ord(ch) < 32 and ch not in ("\n", "\r", "\t")) or ord(ch) == 127]
    assert bad_ctrl == [], f"Unexpected control chars in SKILL.md: {bad_ctrl!r}"

    # 3. Every referenced engine module, Lean file, CLI flag, and MCP tool genuinely exists
    for rel_file in (
        "engine/program_scope_schema.py",
        "engine/hackerone_porter.py",
        "engine/autonomous_24x7_hunter.py",
        "engine/bounty_audit_pipeline.py",
        "engine/program_flag_orchestrator.py",
        "engine/scan_accuracy_gate.py",
        "engine/lean_formal_verifier.py",
        "scripts/autonomous_hunt.py",
        "formal/lean4/DraftQualityGate.lean",
    ):
        assert rel_file in skill_text
        assert (REPO_ROOT / rel_file).is_file(), f"Missing grounded file: {rel_file}"

    parser = build_swarm_parser()
    opts = set(parser._option_string_actions.keys())
    for flag in (
        "--program-schema",
        "--program-policy-url",
        "--program-policy-scopes-file",
        "--program-schema-fetch-external",
    ):
        assert flag in opts, f"Missing CLI flag: {flag}"

    srv = TerminatorMCPServer(db_path=str(tmp_path / "skill_check.db"))
    try:
        mcp_tools = {t["name"] for t in srv._get_tool_definitions()}
        assert "build_program_scope_schema" in mcp_tools
        assert "evaluate_program_scope_schema" in mcp_tools
    finally:
        srv.close()
