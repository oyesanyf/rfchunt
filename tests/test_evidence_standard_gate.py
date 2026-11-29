"""tests/test_evidence_standard_gate.py"""
import pytest
from engine.evidence_standard_gate import (
    EvidenceLevel,
    EvidenceStandardGate,
    TargetCategory,
)
from engine.cash_bounty_tuner import score_finding_cash_ev


def test_oppo_kernel_static_rejection_prevents_informative():
    """
    Directly models the real-world Oppo BBP (#4244055) Informative closure:
    Source code analysis of ColorOS io_metrics procfs.c without on-device reproduction
    must be blocked and routed to public GitHub PR or held.
    """
    finding = {
        "title": "Oplus io_metrics Kernel Driver (procfs.c): 0666 /proc Nodes Leading to BSS Overrun (strncpy+strcat)",
        "file_path": "drivers/misc/oplus/io_metrics/procfs.c",
        "description": "Static code analysis reveals strncpy+strcat buffer overrun on /proc/oplus_io_metrics entry.",
        "program_handle": "oppo_bbp",
        "poe_level": 1,
        "poc_verified_runtime": 0,
    }
    program_profile = {
        "handle": "oppo_bbp",
        "min_evidence_standard": EvidenceLevel.LEVEL_4_ON_DEVICE_HARDWARE,
    }

    verdict = EvidenceStandardGate.evaluate(finding, program_profile)
    assert verdict.is_eligible is False
    assert verdict.verdict == "EVIDENCE_STANDARD_UNMET"
    assert verdict.target_category == TargetCategory.KERNEL_OEM_HARDWARE
    assert verdict.required_evidence_level == EvidenceLevel.LEVEL_4_ON_DEVICE_HARDWARE
    assert verdict.finding_evidence_level == EvidenceLevel.LEVEL_1_STATIC_ANALYSIS
    assert verdict.target_ticket_state == "hardening_pr_only"
    assert verdict.recommended_route == "GITHUB_HARDENING_PR"
    assert "Oppo BBP #4244055" in verdict.rationale


def test_oppo_kernel_with_hardware_dmesg_qualified():
    """
    When physical device logs (dmesg / kasan crash log) are attached,
    the kernel finding meets the Level 4 standard and qualifies.
    """
    finding = {
        "title": "Oplus io_metrics Kernel Driver: BSS Overrun Panic",
        "file_path": "drivers/misc/oplus/io_metrics/procfs.c",
        "physical_hardware_log": True,
        "poc_output": "Kernel panic - not syncing: BUG: KASAN: slab-out-of-bounds in procfs_write\nCPU: 4 PID: 1248 Comm: poc Tainted: G",
        "program_handle": "oppo_bbp",
        "poe_level": 4,
        "poc_verified_runtime": 1,
    }
    program_profile = {
        "handle": "oppo_bbp",
        "min_evidence_standard": EvidenceLevel.LEVEL_4_ON_DEVICE_HARDWARE,
    }

    verdict = EvidenceStandardGate.evaluate(finding, program_profile)
    assert verdict.is_eligible is True
    assert verdict.verdict == "EVIDENCE_QUALIFIED"
    assert verdict.finding_evidence_level == EvidenceLevel.LEVEL_4_ON_DEVICE_HARDWARE
    assert verdict.target_ticket_state == "ready_to_submit"
    assert verdict.recommended_route == "PROCEED"


def test_web_static_analysis_requires_live_runtime_poc():
    """
    Web finding with static analysis only is blocked with needs_live_poc / RUN_LIVE_POC_FIRST.
    """
    finding = {
        "title": "Unauthenticated API key parameter reflection in OAuth callback",
        "file_path": "packages/web/api/callback.ts",
        "description": "Static dataflow traces req.query.api_key directly into response.",
        "program_handle": "vercel",
        "poe_level": 1,
        "poc_verified_runtime": 0,
    }
    program_profile = {
        "handle": "vercel",
        "min_evidence_standard": EvidenceLevel.LEVEL_3_LIVE_RUNTIME_POE,
    }

    verdict = EvidenceStandardGate.evaluate(finding, program_profile)
    assert verdict.is_eligible is False
    assert verdict.verdict == "EVIDENCE_STANDARD_UNMET"
    assert verdict.target_category == TargetCategory.CLOUD_WEB_API
    assert verdict.required_evidence_level == EvidenceLevel.LEVEL_3_LIVE_RUNTIME_POE
    assert verdict.target_ticket_state == "needs_live_poc"
    assert verdict.recommended_route == "RUN_LIVE_POC_FIRST"


def test_web_live_http_trace_qualified():
    """
    Web finding with verified live HTTP response trace qualifies as Level 3.
    """
    finding = {
        "title": "Unauthenticated API key parameter reflection in OAuth callback",
        "file_path": "packages/web/api/callback.ts",
        "poc_verified_runtime": 1,
        "poe_level": 3,
        "poc_output": "HTTP/1.1 200 OK\r\nSet-Cookie: session=xyz\r\n\r\n{\"api_key\": \"leaked\"}",
        "program_handle": "vercel",
    }
    program_profile = {
        "handle": "vercel",
        "min_evidence_standard": EvidenceLevel.LEVEL_3_LIVE_RUNTIME_POE,
    }

    verdict = EvidenceStandardGate.evaluate(finding, program_profile)
    assert verdict.is_eligible is True
    assert verdict.verdict == "EVIDENCE_QUALIFIED"
    assert verdict.finding_evidence_level == EvidenceLevel.LEVEL_3_LIVE_RUNTIME_POE


def test_cash_ev_tuner_integrates_evidence_standard_gate():
    """
    End-to-end integration test: score_finding_cash_ev blocks an Oppo kernel finding lacking Level 4 evidence.
    """
    finding = {
        "title": "Oplus io_metrics Kernel Driver (procfs.c): 0666 /proc Nodes Leading to BSS Overrun",
        "file_path": "drivers/misc/oplus/io_metrics/procfs.c",
        "description": "Source code review only.",
        "program_handle": "oppo_bbp",
        "poe_level": 1,
        "poc_verified_runtime": 0,
    }
    pm = {
        "handle": "oppo_bbp",
        "name": "Oppo Mobile",
        "min_evidence_standard": 4,
        "offers_bounties": True,
    }

    score = score_finding_cash_ev(finding, program_meta=pm, dry_run=True)
    assert score.target_ticket_state == "hardening_pr_only"
    assert score.recommended_route == "GITHUB_HARDENING_PR"
    assert "evidence_standard" in score.to_dict()
    assert score.evidence_standard["verdict"] == "EVIDENCE_STANDARD_UNMET"
