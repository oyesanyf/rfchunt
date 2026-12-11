"""Tests for per-program mandatory HackerOne submission-requirement gates."""

from __future__ import annotations

from pathlib import Path

from engine.draft_qa_checker import (
    audit_draft_text,
    check_program_submission_requirements,
    normalize_program_handle,
)
from engine.draft_submit_checker import evaluate_local_staged_draft_readiness

_CLEAN_BODY = """## Summary
Concrete configuration boundary issue verified in local source review.

## Verification
Verified at https://github.com/vercel/workflow/blob/main/packages/web/app/routes/api.rpc.tsx#L43-L76.

## Remediation
Restrict server configuration strictly to server-side environment variables.

## Security Impact
Unauthorized cross-scope read/write access to resources reachable by the server token.
"""


def test_normalize_program_handle() -> None:
    assert normalize_program_handle("Vercel OSS") == "vercel"
    assert normalize_program_handle("vercel_bbp") == "vercel"
    assert normalize_program_handle("IBM") == "ibm"
    assert normalize_program_handle("Anthropic") == "anthropic"


def test_vercel_without_archive_is_blocked() -> None:
    defects = check_program_submission_requirements("vercel")
    assert [d.code for d in defects] == ["QA_MISSING_REQUIRED_ARCHIVE"]

    res = audit_draft_text(
        report_id=4292238,
        title="Scope override in @workflow/web",
        body=_CLEAN_BODY,
        program="vercel",
    )
    assert res.qa_status == "NEEDS_SOURCE_EDIT"
    assert any(d.code == "QA_MISSING_REQUIRED_ARCHIVE" for d in res.defects)

    readiness = evaluate_local_staged_draft_readiness(
        [
            {
                "draft_id": "4292238",
                "program_handle": "vercel",
                "title": "Scope override in @workflow/web",
                "vulnerability_information": _CLEAN_BODY,
                "epistemic_status": "PROVEN_RUNTIME",
                "poe_level": 3,
                "poc_verified_runtime": True,
                "submission_violation_count": 0,
            }
        ]
    )
    assert readiness["needs_required_archive_count"] == 1
    assert readiness["clean_drafts_count"] == 0
    assert readiness["items"][0]["readiness"] == "NEEDS_REQUIRED_ARCHIVE"
    assert readiness["items"][0]["can_submit"] is False


def test_vercel_rejects_external_url_or_missing_or_wrong_ext(tmp_path: Path) -> None:
    txt_file = tmp_path / "notes.txt"
    txt_file.write_text("not an archive", encoding="utf-8")
    empty_zip = tmp_path / "empty.zip"
    empty_zip.write_bytes(b"")
    missing_zip = tmp_path / "does_not_exist.zip"

    for bad in ([txt_file], [empty_zip], [missing_zip], ["https://example.com/repro.zip"]):
        defects = check_program_submission_requirements("vercel", attachments=bad)
        assert [d.code for d in defects] == ["QA_MISSING_REQUIRED_ARCHIVE"]


def test_vercel_with_real_archive_passes_gate(tmp_path: Path) -> None:
    archive = tmp_path / "local_repro.zip"
    archive.write_bytes(b"PK\x03\x04local-test-archive")

    readiness = evaluate_local_staged_draft_readiness(
        [
            {
                "draft_id": "4292238",
                "program_handle": "vercel",
                "title": "Scope override in @workflow/web",
                "vulnerability_information": _CLEAN_BODY,
                "epistemic_status": "PROVEN_RUNTIME",
                "poe_level": 3,
                "poc_verified_runtime": True,
                "submission_violation_count": 0,
                "attachments": [archive],
            }
        ]
    )
    assert readiness["needs_required_archive_count"] == 0
    assert readiness["clean_drafts_count"] == 1
    assert readiness["items"][0]["readiness"] == "CLEAN_READY_FOR_HUMAN_REVIEW"
    assert readiness["items"][0]["can_submit"] is True


def test_ibm_requires_runtime_trace_when_false() -> None:
    readiness = evaluate_local_staged_draft_readiness(
        [
            {
                "draft_id": "4244483",
                "program_handle": "ibm",
                "title": "Trace sanitizer gap",
                "vulnerability_information": _CLEAN_BODY,
                "epistemic_status": "PROVEN_RUNTIME",
                "poe_level": 3,
                "poc_verified_runtime": True,
                "submission_violation_count": 0,
                "has_runtime_trace": False,
            }
        ]
    )
    assert readiness["qa_blocked_count"] == 1
    assert readiness["clean_drafts_count"] == 0
    assert "QA_MISSING_RUNTIME_TRACE" in readiness["items"][0]["reason"]


def test_anthropic_passes_without_archive() -> None:
    readiness = evaluate_local_staged_draft_readiness(
        [
            {
                "draft_id": "4289761",
                "program_handle": "anthropic",
                "title": "Credential exposure in sandbox-runtime",
                "vulnerability_information": _CLEAN_BODY,
                "epistemic_status": "PROVEN_RUNTIME",
                "poe_level": 3,
                "poc_verified_runtime": True,
                "submission_violation_count": 0,
            }
        ]
    )
    assert readiness["needs_required_archive_count"] == 0
    assert readiness["clean_drafts_count"] == 1
    assert readiness["items"][0]["readiness"] == "CLEAN_READY_FOR_HUMAN_REVIEW"
    assert readiness["items"][0]["can_submit"] is True
