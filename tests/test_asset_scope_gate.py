"""
Unit tests for RFCHunt Pillar 1: Asset Scope & Active Maintenance Gate
(`engine/asset_scope_gate.py`).

Verifies:
1. Exact scope verification against program declared assets.
2. Deprecation and archival notice detection (e.g. WEBrick #4244460 pattern).
3. Active maintenance qualification for fresh repositories.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from engine.asset_scope_gate import AssetScopeGate, AssetScopeVerdict


def test_asset_scope_matching_against_program_declared_repos(tmp_path: Path) -> None:
    repo = tmp_path / "valid_gem"
    repo.mkdir()
    (repo / "README.md").write_text("# Valid Gem\nActively maintained component.\n", encoding="utf-8")

    prog_meta = {
        "handle": "test_program",
        "in_scope_repos_json": json.dumps([
            "https://github.com/org/valid_gem",
            "https://github.com/org/another_gem",
        ]),
    }

    # 1. Matching in-scope repo
    v_ok = AssetScopeGate.evaluate_asset(repo, prog_meta, github_repo="org/valid_gem")
    assert v_ok.in_scope is True
    assert v_ok.actively_maintained is True
    assert v_ok.verdict == "ASSET_QUALIFIED"

    # 2. Out-of-scope repo
    v_out = AssetScopeGate.evaluate_asset(repo, prog_meta, github_repo="org/unrelated_tool")
    assert v_out.in_scope is False
    assert v_out.verdict == "ASSET_OUT_OF_SCOPE"


def test_deprecation_and_archival_notice_rejection(tmp_path: Path) -> None:
    # Simulates WEBrick pattern: "WEBrick is no longer part of Ruby since Ruby 3.0"
    webrick = tmp_path / "webrick"
    webrick.mkdir()
    (webrick / "README.md").write_text(
        "# WEBrick\n\n"
        "> **Notice:** This repository is deprecated and no longer part of Ruby since Ruby 3.0.\n"
        "It is not intended to receive traffic from untrusted sources.\n",
        encoding="utf-8",
    )

    prog_meta = {
        "handle": "ruby",
        "in_scope_repos_json": json.dumps(["https://github.com/ruby/webrick"]),
    }

    v = AssetScopeGate.evaluate_asset(webrick, prog_meta, github_repo="ruby/webrick")
    assert v.in_scope is True
    assert v.actively_maintained is False
    assert v.verdict == "ASSET_DEPRECATED_OR_ARCHIVED"
    assert "deprecated" in v.matched_deprecation_notice.lower() or "no longer" in v.matched_deprecation_notice.lower()


def test_out_of_scope_dos_filtration() -> None:
    dos_finding = {
        "title": "Unhandled NilClass exception causes daemon crash",
        "weakness_cwe": "CWE-400",
        "description": "Sending an empty header causes an uncaught exception and terminates process.",
    }
    verdict = AssetScopeGate.evaluate_finding_scope_and_dos(dos_finding)
    assert verdict["is_eligible"] is False
    assert verdict["verdict"] == "OUT_OF_SCOPE_DOS"
    assert verdict["recommended_action"] == "github_hardening_pr"

    rce_finding = {
        "title": "Remote Code Execution via deserialization in header",
        "weakness_cwe": "CWE-94",
        "description": "Attacker payload triggers eval resulting in remote code execution.",
    }
    verdict_rce = AssetScopeGate.evaluate_finding_scope_and_dos(rce_finding)
    assert verdict_rce["is_eligible"] is True
    assert verdict_rce["verdict"] == "QUALIFIED_SCOPE"


def test_dec2026_email_calibrated_exclusions_agentlab_activejob_kernel_mitigations() -> None:
    from engine.scan_accuracy_gate import (
        SCAN_PROFILE_GENERAL,
        SCAN_PROFILE_HACKERONE,
        ScanAccuracyGate,
        TIER_ACTIONABLE_NEEDS_RUNTIME_PROOF,
        TIER_HARDENING_OR_NON_BOUNDARY,
    )

    # 1. ServiceNow/AgentLab (#4244016): localhost Gradio research UI blocked for enterprise BBP
    agentlab_finding = {
        "rule_id": "XSS-AGENTLAB-001",
        "title": "ServiceNow/AgentLab (Agent X-Ray): Stored XSS in Gradio iframe srcdoc",
        "file_path": "src/agentlab/analyze/agent_xray.py",
        "severity": "HIGH",
        "cwe": "CWE-79",
        "description": "Unescaped episode_to_html rendered inside Gradio UI running on localhost with no login.",
    }
    v_ag = AssetScopeGate.evaluate_finding_scope_and_dos(
        agentlab_finding, {"handle": "servicenow-disclosure"}
    )
    assert v_ag["is_eligible"] is False
    assert v_ag["verdict"] == "OUT_OF_SCOPE_OSS_DEV_FRAMEWORK"

    # 2. Rails ActiveJob (#4244496 / #3757934): trusted queue backend deserialization blocked in H1
    activejob_finding = {
        "rule_id": "DESER-AJ-001",
        "title": "ActiveJob::Serializers.deserialize calls safe_constantize without allowlist",
        "file_path": "activejob/lib/active_job/serializers.rb",
        "severity": "HIGH",
        "cwe": "CWE-502",
        "description": "Deserializes crafted payloads from the job queue backend without enforcing @serializers.",
    }
    v_aj = AssetScopeGate.evaluate_finding_scope_and_dos(activejob_finding, {"handle": "rails"})
    assert v_aj["is_eligible"] is False
    assert v_aj["verdict"] == "OUT_OF_SCOPE_TRUSTED_DATASTORE"

    # 3. Oppo kernel snprintf/intra-skb without KASAN/dmesg (#4243926, #4243951, #4244573)
    kernel_finding = {
        "rule_id": "KERN-SNPRINTF-001",
        "title": "Oplus game_opt (rt_info.c): snprintf Stack Buffer Overflow via size_t underflow",
        "file_path": "drivers/oplus/game_opt/rt_info.c",
        "severity": "HIGH",
        "cwe": "CWE-787",
        "description": "Static review shows snprintf size_t underflow on android15-6.6 procfs handler.",
    }
    v_km = AssetScopeGate.evaluate_finding_scope_and_dos(kernel_finding, {"handle": "oppo_bbp"})
    assert v_km["is_eligible"] is False
    assert v_km["verdict"] == "OUT_OF_SCOPE_KERNEL_MITIGATED"

    # With verified physical on-device KASAN/dmesg trace, kernel primitive is NOT blocked by static gate
    v_km_hw = AssetScopeGate.evaluate_finding_scope_and_dos(
        {**kernel_finding, "kasan_trace_verified": True}, {"handle": "oppo_bbp"}
    )
    assert v_km_hw["is_eligible"] is True

    # Crucial profile-isolation check: regular `general` scans MUST NOT apply ANY of these H1 rules!
    for f_item, prog in (
        (agentlab_finding, {"handle": "servicenow-disclosure"}),
        (activejob_finding, {"handle": "rails"}),
        (kernel_finding, {"handle": "oppo_bbp"}),
    ):
        h1_out = ScanAccuracyGate.evaluate_finding(
            f_item, program_meta=prog, scan_profile=SCAN_PROFILE_HACKERONE
        )
        assert h1_out["accuracy_tier"] == TIER_HARDENING_OR_NON_BOUNDARY
        assert h1_out["hackerone_gates_applied"] is True

        gen_out = ScanAccuracyGate.evaluate_finding(
            f_item, program_meta=prog, scan_profile=SCAN_PROFILE_GENERAL
        )
        assert gen_out["accuracy_tier"] == TIER_ACTIONABLE_NEEDS_RUNTIME_PROOF
        assert gen_out["hackerone_gates_applied"] is False
