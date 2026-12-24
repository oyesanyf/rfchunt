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


def test_regression_dict_schema_in_signal_exclusions_and_rich_campaign_metadata_preserved(
    tmp_path: Path,
) -> None:
    schema = build_program_scope_schema(
        "shopify",
        structured_scopes=[
            {
                "asset_identifier": "https://github.com/Shopify/shopify-app-js",
                "asset_type": "SOURCE_CODE",
                "eligible_for_submission": True,
                "eligible_for_bounty": True,
                "max_severity": "critical",
            },
            {
                "asset_identifier": "shopify/shopify-api-php",
                "asset_type": "SOURCE_CODE",
                "eligible_for_submission": False,
                "eligible_for_bounty": False,
            },
        ],
        policy_text="Open redirect (CWE-601) is ineligible unless chained.",
        dry_run=True,
    )
    # Passing dict representation (e.g., campaign.program_scope_schema) MUST NOT trigger missing_program_schema
    valid_sqli = {
        "rule_id": "SQLI-1",
        "title": "SQL Injection in shopify-app-js",
        "cwe": "CWE-89",
        "severity": "critical",
        "asset_identifier": "https://github.com/Shopify/shopify-app-js",
    }
    assert check_hackerone_signal_exclusions(valid_sqli, program_schema=schema.to_dict()) is None

    # Dict schema must also block program-schema-excluded findings via the program_schema branch
    schema_with_oos = build_program_scope_schema(
        "shopify",
        structured_scopes=[
            {"asset_identifier": "https://github.com/Shopify/shopify-app-js", "asset_type": "SOURCE_CODE", "eligible_for_submission": True},
            {"asset_identifier": "legacy-admin.shopify.com", "asset_type": "URL", "eligible_for_submission": False},
        ],
        dry_run=True,
    )
    oos_sqli = {
        "rule_id": "SQLI-OOS",
        "title": "SQL Injection on legacy-admin.shopify.com",
        "cwe": "CWE-89",
        "severity": "critical",
        "asset_identifier": "legacy-admin.shopify.com",
        "description": "Authenticated SQL injection on legacy admin host.",
    }
    excl_oos = check_hackerone_signal_exclusions(oos_sqli, program_schema=schema_with_oos.to_dict())
    assert excl_oos is not None and "program_schema" in excl_oos

    bad_redirect = {
        "rule_id": "REDIR-1",
        "title": "Unchained Open Redirect",
        "cwe": "CWE-601",
        "severity": "high",
        "description": "Unchained open redirect with no account takeover.",
    }
    excl = check_hackerone_signal_exclusions(bad_redirect, program_schema=schema.to_dict())
    assert excl is not None

    # HackerOnePorter.port_findings must preserve rich campaign.program_scope_schema metadata
    porter = HackerOnePorter(output_dir=str(tmp_path / "porter_out"))
    from engine.hackerone_porter import HackerOneCampaign

    camp = HackerOneCampaign(
        handle="shopify",
        name="Shopify",
        url="https://hackerone.com/shopify",
        submit_url="https://hackerone.com/shopify/reports/new",
        in_scope_assets=["https://github.com/Shopify/shopify-app-js"],
        out_of_scope_assets=["shopify/shopify-api-php"],
        program_scope_schema=schema.to_dict(),
    )
    porter.resolve_campaign = lambda **kw: (camp, [camp])  # type: ignore[method-assign]
    porter.port_findings(
        [bad_redirect],
        program_handle="shopify",
        dry_run=True,
        _skip_pre_hunt_rl_sync=True,
    )
    in_assets = camp.program_scope_schema.get("in_scope_assets") or []
    assert any(
        a.get("asset_identifier") == "https://github.com/Shopify/shopify-app-js"
        and a.get("eligible_for_bounty") is True
        and a.get("max_severity") == "critical"
        for a in in_assets
    )


def test_regression_autonomous_24x7_hunter_blocks_deprecated_repo_oos_url_and_freeze_but_allows_general(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("RFCHUNT_OFFLINE", "1")
    monkeypatch.setenv("RFCHUNT_DISABLE_AUTOHUNT_RESUME", "1")

    from engine.autonomous_24x7_hunter import Autonomous24x7Config, Autonomous24x7Hunter

    deprecated_repo = tmp_path / "shopify-api-php"
    (deprecated_repo / ".git").mkdir(parents=True)
    (deprecated_repo / ".git" / "config").write_text(
        '[remote "origin"]\n\turl = https://github.com/shopify/shopify-api-php.git\n',
        encoding="utf-8",
    )
    (deprecated_repo / "index.php").write_text("<?php echo 'deprecated'; ?>\n", encoding="utf-8")

    # Persist canonical Shopify schema marking shopify/shopify-api-php deprecated & admin.shopify.com OOS
    h1_out = tmp_path / "autohunt_h1_reports"
    build_or_load_program_scope_schema(
        "shopify",
        structured_scopes=[
            {"asset_identifier": "https://github.com/Shopify/shopify-app-js", "asset_type": "SOURCE_CODE", "eligible_for_submission": True},
            {"asset_identifier": "shopify/shopify-api-php", "asset_type": "SOURCE_CODE", "eligible_for_submission": False, "deprecated": True},
            {"asset_identifier": "admin.shopify.com", "asset_type": "URL", "eligible_for_submission": False},
        ],
        policy_text="Deprecated SDK: shopify/shopify-api-php.",
        reports_dir=h1_out,
        dry_run=False,
        persist=True,
    )

    h1_scanned: list[str] = []
    kitesurf_urls: list[str] = []

    cfg_h1 = Autonomous24x7Config(
        programs=["shopify"],
        local_repos=[str(deprecated_repo)],
        target_urls=["https://admin.shopify.com/login"],
        kitesurf_cdp="http://127.0.0.1:9222",
        authorized=True,
        scan_profile="hackerone",
        output_dir=str(h1_out),
        hackerone_output_dir=str(h1_out / "hackerone"),
        ollama_unload_policy="never",
        dry_run=False,
        max_cycles=1,
        enable_deep_audit=False,
        enable_poe_local_fallback=False,
        enable_auto_triage=False,
        eager_drafts=False,
        adaptive_project_flags=False,
    )
    hunter_h1 = Autonomous24x7Hunter(
        cfg_h1,
        repo_scan_fn=lambda repo, **kw: h1_scanned.append(str(repo)) or {"findings": []},
        kitesurf_crawl_fn=lambda url, **kw: kitesurf_urls.append(str(url)) or {},
    )
    outcome_h1 = hunter_h1.run_once()
    assert h1_scanned == [], f"Deprecated repo MUST NOT be scanned under hackerone profile: {h1_scanned}"
    assert kitesurf_urls == [], f"OOS URL MUST NOT be crawled under hackerone profile: {kitesurf_urls}"
    swarm_sum = (
        outcome_h1.get("swarm_summary")
        if isinstance(outcome_h1, dict)
        else getattr(outcome_h1, "swarm_summary", None)
    ) or {}
    blocked_list = swarm_sum.get("schema_blocked_targets") or []
    assert any("deprecated" in str(b.get("status") or "") or "out_of_scope" in str(b.get("status") or "") for b in blocked_list)

    # Under scan_profile="general", the exact same local repo MUST NOT be blocked by HackerOne ProgramScopeSchema
    gen_scanned: list[str] = []
    gen_out = tmp_path / "autohunt_gen_reports"
    cfg_gen = Autonomous24x7Config(
        programs=["shopify"],
        local_repos=[str(deprecated_repo)],
        scan_profile="general",
        output_dir=str(gen_out),
        hackerone_output_dir=str(gen_out / "hackerone"),
        ollama_unload_policy="never",
        dry_run=False,
        max_cycles=1,
        enable_deep_audit=False,
        enable_poe_local_fallback=False,
        enable_auto_triage=False,
        eager_drafts=False,
        adaptive_project_flags=False,
    )
    hunter_gen = Autonomous24x7Hunter(
        cfg_gen,
        repo_scan_fn=lambda repo, **kw: gen_scanned.append(str(repo)) or {"findings": []},
    )
    hunter_gen.run_once()
    assert len(gen_scanned) == 1, "General scan profile MUST NOT apply HackerOne ProgramScopeSchema blocks"

    # Active testing freeze in ProgramScopeSchema MUST block both scouts AND live Kitesurf/HAR under hackerone profile
    freeze_out = tmp_path / "autohunt_freeze_reports"
    now_utc = datetime.now(UTC)
    rl_dir = freeze_out / "rl_calibration"
    rl_dir.mkdir(parents=True, exist_ok=True)
    (rl_dir / "gmail_h1_rl_state.json").write_text(
        json.dumps(
            {
                "discovered_rules": {
                    "testing_freezes": [
                        {
                            "program_handle": "manulife",
                            "freeze_start_utc": (now_utc - timedelta(days=1)).isoformat(),
                            "freeze_end_utc": (now_utc + timedelta(days=5)).isoformat(),
                            "source_subject": "Manulife Year-End Testing Freeze",
                        }
                    ]
                }
            }
        ),
        encoding="utf-8",
    )
    in_scope_repo = tmp_path / "manulife_portal"
    in_scope_repo.mkdir(parents=True)
    (in_scope_repo / "app.py").write_text("x = 1\n", encoding="utf-8")
    freeze_scanned: list[str] = []
    freeze_urls: list[str] = []
    cfg_freeze = Autonomous24x7Config(
        programs=["manulife"],
        local_repos=[str(in_scope_repo)],
        target_urls=["https://portal.manulife.com/"],
        kitesurf_cdp="http://127.0.0.1:9222",
        authorized=True,
        scan_profile="hackerone",
        output_dir=str(freeze_out),
        hackerone_output_dir=str(freeze_out / "hackerone"),
        ollama_unload_policy="never",
        dry_run=False,
        max_cycles=1,
        enable_deep_audit=False,
        enable_poe_local_fallback=False,
        enable_auto_triage=False,
        eager_drafts=False,
        adaptive_project_flags=False,
    )
    hunter_freeze = Autonomous24x7Hunter(
        cfg_freeze,
        repo_scan_fn=lambda repo, **kw: freeze_scanned.append(str(repo)) or {"findings": []},
        kitesurf_crawl_fn=lambda url, **kw: freeze_urls.append(str(url)) or {},
    )
    outcome_freeze = hunter_freeze.run_once()
    assert freeze_scanned == [], "Active testing freeze MUST prevent scout execution"
    assert freeze_urls == [], "Active testing freeze MUST prevent live Kitesurf crawling"
    crawled_cnt = (
        outcome_freeze.get("kitesurf_urls_crawled")
        if isinstance(outcome_freeze, dict)
        else getattr(outcome_freeze, "kitesurf_urls_crawled", 0)
    )
    assert crawled_cnt == 0


def test_regression_autonomous_hunt_script_blocks_schema_even_with_allow_blocked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("RFCHUNT_OFFLINE", "1")
    monkeypatch.setenv("RFCHUNT_DISABLE_AUTOHUNT_RESUME", "1")

    from scripts.autonomous_hunt import build_parser, execute_hunt_cycle

    bad_repo = tmp_path / "shopify__shopify-api-php"
    (bad_repo / ".git").mkdir(parents=True)
    (bad_repo / ".git" / "config").write_text(
        '[remote "origin"]\n\turl = https://github.com/shopify/shopify-api-php.git\n',
        encoding="utf-8",
    )
    (bad_repo / "app.php").write_text("<?php echo 'legacy'; ?>\n", encoding="utf-8")

    out_dir = tmp_path / "hunt_out"
    build_or_load_program_scope_schema(
        "shopify",
        structured_scopes=[
            {"asset_identifier": "https://github.com/Shopify/shopify-app-js", "asset_type": "SOURCE_CODE", "eligible_for_submission": True},
            {"asset_identifier": "shopify/shopify-api-php", "asset_type": "SOURCE_CODE", "eligible_for_submission": False, "deprecated": True},
        ],
        reports_dir=out_dir,
        dry_run=False,
        persist=True,
    )

    parser = build_parser()
    args = parser.parse_args(
        [
            "--target",
            str(bad_repo),
            "--program",
            "shopify",
            "--allow-blocked",
            "--out",
            str(out_dir),
            "--dry-run",
            "--skip-freshness",
            "--skip-lean",
        ]
    )
    summary = execute_hunt_cycle(args, 1)
    targets = summary.get("targets_audited") or []
    assert len(targets) == 1
    assert targets[0]["status"] == "skipped_program_scope_schema"
    assert summary.get("failed_steps") == []
    # Stage 2/3 scanners MUST NOT be scheduled for a schema-blocked repo even with --allow-blocked
    step_labels = [str(s.get("label") or "") for s in (summary.get("steps") or [])]
    assert not any("stage2_fast_ooda" in lbl or "stage3_ensemble_audit" in lbl for lbl in step_labels)


def test_regression_bounty_audit_pipeline_sqlite_reason_for_schema_blocked_high_finding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("RFCHUNT_OFFLINE", "1")
    monkeypatch.setenv("RFCHUNT_DISABLE_AUTOHUNT_RESUME", "1")

    repo_dir = tmp_path / "shopify_app_js"
    repo_dir.mkdir(parents=True)
    (repo_dir / "redirect.js").write_text("export function go(u) { return u; }\n", encoding="utf-8")

    rep_dir = tmp_path / "pipeline_reports"
    high_open_redirect = {
        "rule_id": "H1-REDIR-HIGH",
        "title": "Unchained Open Redirect in redirect helper",
        "cwe": "CWE-601",
        "severity": "HIGH",
        "file_path": str(repo_dir / "redirect.js"),
        "line_number": 1,
        "description": "Unchained open redirect with no account takeover or SSRF impact.",
        "epistemic_status": "PROVEN_RUNTIME",
        "poc_verified_runtime": True,
        "poe_level": 3,
        "poc_transcript": "exit_code=0 stdout='redirected to https://evil.example'",
        "taint_path": "req.query.next -> go(u)",
        "attacker_entry_point": "req.query.next",
        "sink_expression": "return u",
    }

    monkeypatch.setattr(
        "engine.bounty_audit_pipeline._collect_generalized_bounty_findings",
        lambda *a, **kw: ([dict(high_open_redirect)], {}),
    )
    db_file = rep_dir / "bounty_tickets.sqlite3"
    res = run_reusable_bounty_audit(
        repo_path=repo_dir,
        program_handle="shopify",
        program_name="Shopify",
        github_repo="Shopify/shopify-app-js",
        policy_text=SHOPIFY_POLICY_MD,
        structured_scopes=[
            {"asset_identifier": "https://github.com/Shopify/shopify-app-js", "asset_type": "SOURCE_CODE", "eligible_for_submission": True},
        ],
        external_policy_docs={
            "https://www.shopify.com/bugbounty/criteria?q=ineligible-issues": SHOPIFY_CRITERIA_HTML,
        },
        scan_profile=SCAN_PROFILE_HACKERONE,
        db_path=db_file,
        output_dir=rep_dir / "drafts",
        write_drafts=True,
        persist_sqlite=True,
        enable_poe_escalation=False,
        allow_network=False,
    )
    assert res["dropped_count"] == 0
    assert res["drafts_written"] == []
    import sqlite3

    with sqlite3.connect(str(db_file)) as conn:
        conn.row_factory = sqlite3.Row
        tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
        rows = [dict(r) for r in conn.execute("SELECT * FROM tickets WHERE program_handle = ?", ("shopify",)).fetchall()]
        all_table_rows: dict[str, list[dict[str, Any]]] = {}
        for tbl in tables:
            if re.match(r"^[A-Za-z0-9_]+$", tbl):
                all_table_rows[tbl] = [dict(r) for r in conn.execute(f"SELECT * FROM {tbl}").fetchall()]
    assert len(rows) >= 1
    assert rows[0]["state"] == "informative_prevented"
    reason_blob = json.dumps(all_table_rows, default=str)
    assert "program_scope_schema_blocked" in reason_blob
    assert "below_hackerone_high_critical_floor" not in reason_blob
