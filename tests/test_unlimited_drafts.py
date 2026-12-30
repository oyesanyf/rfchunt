"""
Regression tests for lifting artificial draft limits so RFCHunt + HugOS IDE
can stage and save unlimited verified drafts locally and on the HackerOne portal
while strictly preserving Draft-Only HITL invariants.
"""

from __future__ import annotations

import json
from pathlib import Path
import sys
from typing import Any, Dict, List
from unittest.mock import patch
import zipfile

import pytest

RFCHUNT_ROOT = Path(__file__).resolve().parent.parent
if str(RFCHUNT_ROOT) not in sys.path:
    sys.path.insert(0, str(RFCHUNT_ROOT))


def _make_verification_zip(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("README.md", "# Verification Archive\n")
        zf.writestr("report.md", "# Report\n")
        zf.writestr("source_evidence.txt", "Asset: src/handler.py:8\n")
        zf.writestr("verification_transcript.txt", "HTTP/1.1 200 OK\nPASS: runtime verified\n")
        zf.writestr("remediation.md", "# Remediation\n")
        zf.writestr("metadata.json", '{"submission_allowed": false}\n')
    return path


def _setup_git_repo_with_handlers(repo_dir: Path, count: int) -> List[Dict[str, Any]]:
    from engine.host_containment import silent_subprocess_run

    pkg_dir = repo_dir / "pkg" / "server"
    pkg_dir.mkdir(parents=True, exist_ok=True)
    findings: List[Dict[str, Any]] = []
    for idx in range(count):
        rel = f"pkg/server/handler_{idx:02d}.py"
        (repo_dir / rel).write_text(
            "\n".join(
                [
                    "import subprocess",
                    f"def handle_device_request_{idx}(req):",
                    "    device_id = req.body.get('device_id', '')",
                    f"    cmd = f'lspci -s {{device_id}} --slot={idx}'",
                    "    out = subprocess.check_output(cmd, shell=True, text=True)",
                    "    return out.strip()",
                    "",
                ]
            ),
            encoding="utf-8",
        )
        findings.append(
            {
                "rule_id": f"PY-CMD-INJ-{idx:02d}",
                "cwe_id": "CWE-78",
                "severity": "high",
                "file": rel,
                "line": 5,
                "detected_by": ["bandit", "semgrep"],
                "z3_status": "sat",
                "proof_oracle_from_candidate_params": True,
                "z3_witness": {"device_id": f";id_{idx}"},
                "has_independent_runtime_oracle": True,
                "poc_verified_runtime": True,
                "verification_backend": "docker",
                "poc_transcript": f"HTTP/1.1 200 OK\nuid=0(root)\nPASS: command injection {idx} reproduced",
                "taint_path": f"req.body.device_id -> handle_device_request_{idx} -> subprocess.check_output(cmd, shell=True)",
                "attacker_entry_point": f"POST /device/{idx} req.body.device_id",
                "trust_boundary": "HTTP request -> shell execution",
                "sink_expression": "subprocess.check_output(cmd, shell=True)",
                "title": f"OS command injection via unsanitized device_id in handle_device_request_{idx}",
                "evidence": f"subprocess.check_output(cmd, shell=True) interpolates req.body.device_id in handler_{idx:02d}.py",
            }
        )

    for git_cmd in (
        ["git", "init"],
        ["git", "config", "user.email", "researcher@example.com"],
        ["git", "config", "user.name", "Researcher"],
        ["git", "remote", "add", "origin", "https://github.com/ibm/power-device-plugin.git"],
        ["git", "add", "-A"],
        ["git", "commit", "-m", "Initial commit"],
    ):
        rc = silent_subprocess_run(git_cmd, cwd=str(repo_dir), capture_output=True, text=True)
        assert rc.returncode == 0, rc.stderr

    return findings


def test_synthesize_and_stage_drafts_unlimited_by_default_and_zero_and_caps_positive(
    tmp_path: Path,
) -> None:
    import bugbounty_mcp_server as bb
    from engine.program_eligibility_db import ProgramEligibilityDB

    repo_dir = tmp_path / "repo"
    findings = _setup_git_repo_with_handlers(repo_dir, 12)
    elig_db = ProgramEligibilityDB(tmp_path / "elig.sqlite3")
    elig_db.upsert("ibm", "UNLOCKED", offers_bounties=True, signal_required=0.0)
    scopes = [
        {
            "id": "101",
            "asset_type": "SOURCE_CODE",
            "asset_identifier": "https://github.com/ibm/power-device-plugin",
            "eligible_for_submission": True,
        }
    ]
    weaknesses = [{"id": "58", "name": "OS Command Injection", "external_id": "CWE-78"}]

    # Bool rejected with TypeError
    with pytest.raises(TypeError, match="not bool"):
        bb.synthesize_and_stage_drafts(
            findings=findings,
            program_handle="ibm",
            repo_path=str(repo_dir),
            out_dir=str(tmp_path / "out_bool"),
            max_drafts=True,  # type: ignore[arg-type]
            dry_run=True,
            eligibility_db=elig_db,
            structured_scopes=scopes,
            program_weaknesses=weaknesses,
            enforce_lean4_gate=False,
        )

    # Explicit max_drafts=0 stages all 12 findings (not capped at 3 or 10)
    res_zero = bb.synthesize_and_stage_drafts(
        findings=findings,
        program_handle="ibm",
        repo_path=str(repo_dir),
        out_dir=str(tmp_path / "out_zero"),
        max_drafts=0,
        dry_run=False,
        eligibility_db=elig_db,
        tickets_db_path=tmp_path / "tickets_zero.db",
        ready_submit_md_path=tmp_path / "READY_zero.md",
        create_verification_zip=False,
        run_sandbox_verification=False,
        structured_scopes=scopes,
        program_weaknesses=weaknesses,
        enforce_lean4_gate=False,
    )
    assert res_zero["staged_count"] == 12, res_zero
    assert len(res_zero["staged_drafts"]) == 12
    assert res_zero["max_drafts"] == 0
    assert res_zero["unlimited_drafts"] is True
    assert res_zero["submission_allowed"] is False
    assert res_zero["auto_submit_forbidden"] is True
    assert res_zero["draft_only_hitl_enforced"] is True

    # Default omitted max_drafts also stages all 12 findings
    res_default = bb.synthesize_and_stage_drafts(
        findings=findings,
        program_handle="ibm",
        repo_path=str(repo_dir),
        out_dir=str(tmp_path / "out_default"),
        dry_run=False,
        eligibility_db=elig_db,
        tickets_db_path=tmp_path / "tickets_default.db",
        ready_submit_md_path=tmp_path / "READY_default.md",
        create_verification_zip=False,
        run_sandbox_verification=False,
        structured_scopes=scopes,
        program_weaknesses=weaknesses,
        enforce_lean4_gate=False,
    )
    assert res_default["staged_count"] == 12, res_default
    assert res_default["max_drafts"] == 0
    assert res_default["unlimited_drafts"] is True
    assert res_default["submission_allowed"] is False

    # Positive max_drafts=2 caps cleanly at 2
    res_cap2 = bb.synthesize_and_stage_drafts(
        findings=findings,
        program_handle="ibm",
        repo_path=str(repo_dir),
        out_dir=str(tmp_path / "out_cap2"),
        max_drafts=2,
        dry_run=False,
        eligibility_db=elig_db,
        tickets_db_path=tmp_path / "tickets_cap2.db",
        ready_submit_md_path=tmp_path / "READY_cap2.md",
        create_verification_zip=False,
        run_sandbox_verification=False,
        structured_scopes=scopes,
        program_weaknesses=weaknesses,
        enforce_lean4_gate=False,
    )
    assert res_cap2["staged_count"] == 2
    assert len(res_cap2["staged_drafts"]) == 2
    assert res_cap2["max_drafts"] == 2
    assert res_cap2["unlimited_drafts"] is False

    # MCP tool dispatch with max_drafts omitted stages all 12
    bb_srv = bb.BugBountyMCPServer()
    resp = bb_srv.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 901,
            "method": "tools/call",
            "params": {
                "name": "bb_synthesize_and_stage_drafts",
                "arguments": {
                    "findings": findings,
                    "program_handle": "ibm",
                    "repo_path": str(repo_dir),
                    "out_dir": str(tmp_path / "out_mcp"),
                    "dry_run": False,
                    "eligibility_db_path": str(elig_db.db_path),
                    "tickets_db_path": str(tmp_path / "tickets_mcp.db"),
                    "ready_submit_md_path": str(tmp_path / "READY_mcp.md"),
                    "create_verification_zip": False,
                    "run_sandbox_verification": False,
                    "structured_scopes": scopes,
                    "program_weaknesses": weaknesses,
                    "enforce_lean4_gate": False,
                },
            },
        }
    )
    assert resp["result"]["isError"] is False
    mcp_res = json.loads(resp["result"]["content"][0]["text"])
    assert mcp_res["staged_count"] == 12
    assert mcp_res["unlimited_drafts"] is True
    assert mcp_res["submission_allowed"] is False


def test_post_ready_drafts_unlimited_with_27_plus_drafts_and_caps_positive(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from engine.epistemic_state import EpistemicStatus
    from engine.hackerone_porter import HackerOneApiClient, HackerOneReportDraft, HackerOneTicketStore
    from mcp_server import TerminatorMCPServer

    total_drafts = 27
    reports_dir = tmp_path / "reports"
    h1_dir = reports_dir / "hackerone"
    h1_dir.mkdir(parents=True)
    store = HackerOneTicketStore(db_path=h1_dir / "hackerone_tickets.db")

    for idx in range(total_drafts):
        title = f"Verified Command Injection Finding #{idx:02d}"
        md_p = h1_dir / f"ready_{idx:02d}.md"
        md_p.write_text(
            f"# {title}\n\nVerified PoC output {idx}.\n\n## Impact\n\nHigh impact.\n",
            encoding="utf-8",
        )
        bp = h1_dir / f"ready_{idx:02d}_bundle.json"
        bp.write_text(
            json.dumps(
                {
                    "has_independent_runtime_oracle": True,
                    "poc_verified_runtime": True,
                    "verification_backend": "docker",
                    "verification_meta": {"backend": "docker", "status": "runtime_verified"},
                    "poc_transcript": f"HTTP/1.1 200 OK\nPASS: Verified PoC output {idx}.",
                    "taint_path": f"req.body.input_{idx} -> sink_fn_{idx}(val)",
                }
            ),
            encoding="utf-8",
        )
        store.upsert_draft(
            HackerOneReportDraft(
                draft_id=f"draft-unlim-{idx:02d}",
                fingerprint=f"fp_unlim_{idx:02d}",
                program_handle="anthropic",
                submit_url="https://hackerone.com/anthropic/reports/new",
                title=title,
                weakness_cwe="CWE-287",
                severity_rating="high",
                asset_identifier=f"src/mod_{idx:02d}.py",
                evidence_lane="LANE_1_PROVEN",
                poe_level=3,
                epistemic_status=EpistemicStatus.PROVEN_RUNTIME.value,
                poc_verified_runtime=True,
                vulnerability_information=md_p.read_text(encoding="utf-8"),
                impact="High impact.",
                source_rule_id=f"CWE-287-{idx:02d}",
                source_scanner="deep_audit",
                scope_match_status="in_scope",
                markdown_path=str(md_p),
                verification_backend="docker",
                poc_transcript=f"HTTP/1.1 200 OK\nPASS: Verified PoC output {idx}.",
                taint_path=f"req.body.input_{idx} -> sink_fn_{idx}(val)",
            ),
            state="ready_to_submit",
            poc_verified_runtime=True,
            bundle_path=str(bp),
        )

    monkeypatch.setenv("HACKERONE_API_USERNAME", "researcher")
    monkeypatch.setenv("HACKERONE_API_TOKEN", "tok_test_123")

    stage_calls: List[str] = []

    def _fake_list_intents(self: Any, *, limit: int = 50, max_pages: int = 3) -> List[Dict[str, Any]]:
        return []

    def _fake_list_reports(self: Any, *, limit: int = 50, max_pages: int = 3) -> List[Dict[str, Any]]:
        return []

    def _fake_stage(
        self: Any,
        draft: HackerOneReportDraft,
        *,
        check_duplicates: bool = True,
        dry_run: bool = False,
        **kwargs: Any,
    ) -> Dict[str, Any]:
        stage_calls.append(draft.draft_id)
        return {
            "status": "api_draft_staged",
            "staged": True,
            "auto_submitted": False,
            "program_handle": draft.program_handle,
            "draft_id": draft.draft_id,
            "draft_url": f"https://hackerone.com/{draft.program_handle}/reports/new",
        }

    srv = TerminatorMCPServer(db_path=str(tmp_path / "t.db"))
    with (
        patch.object(HackerOneApiClient, "list_report_intents", _fake_list_intents),
        patch.object(HackerOneApiClient, "list_my_reports", _fake_list_reports),
        patch.object(HackerOneApiClient, "stage_draft_via_api", _fake_stage),
    ):
        # 1. Explicit max_drafts=0 stages all 27 drafts
        stage_calls.clear()
        resp_zero = srv.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 910,
                "method": "tools/call",
                "params": {
                    "name": "post_ready_drafts",
                    "arguments": {
                        "delivery_mode": "api_draft",
                        "dry_run": False,
                        "max_drafts": 0,
                        "output_dir": str(reports_dir),
                    },
                },
            }
        )
        assert "error" not in resp_zero
        data_zero = json.loads(resp_zero["result"]["content"][0]["text"])
        assert data_zero["staged_count"] == total_drafts
        assert len(stage_calls) == total_drafts
        assert data_zero["max_drafts"] == 0
        assert data_zero["unlimited_drafts"] is True
        assert data_zero["auto_submitted"] is False
        assert data_zero["submission_allowed"] is False

        # 2. Omitted max_drafts also stages all 27 drafts
        stage_calls.clear()
        resp_omitted = srv.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 911,
                "method": "tools/call",
                "params": {
                    "name": "post_ready_drafts",
                    "arguments": {
                        "delivery_mode": "api_draft",
                        "dry_run": False,
                        "output_dir": str(reports_dir),
                    },
                },
            }
        )
        assert "error" not in resp_omitted
        data_omitted = json.loads(resp_omitted["result"]["content"][0]["text"])
        assert data_omitted["staged_count"] == total_drafts
        assert len(stage_calls) == total_drafts
        assert data_omitted["max_drafts"] == 0
        assert data_omitted["unlimited_drafts"] is True
        assert data_omitted["auto_submitted"] is False
        assert data_omitted["submission_allowed"] is False

        # 3. Positive max_drafts=2 caps cleanly at 2
        stage_calls.clear()
        resp_cap2 = srv.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 912,
                "method": "tools/call",
                "params": {
                    "name": "post_ready_drafts",
                    "arguments": {
                        "delivery_mode": "api_draft",
                        "dry_run": False,
                        "max_drafts": 2,
                        "output_dir": str(reports_dir),
                    },
                },
            }
        )
        assert "error" not in resp_cap2
        data_cap2 = json.loads(resp_cap2["result"]["content"][0]["text"])
        assert data_cap2["staged_count"] == 2
        assert len(stage_calls) == 2
        assert data_cap2["max_drafts"] == 2
        assert data_cap2["unlimited_drafts"] is False
        assert data_cap2["auto_submitted"] is False
        assert data_cap2["submission_allowed"] is False


def test_portal_draft_sync_unlimited_27_plus_drafts_dry_run_and_cdp_and_caps_positive(
    tmp_path: Path,
) -> None:
    from engine.portal_draft_sync import (
        PORTAL_DRAFTS_FETCH_URL,
        PORTAL_DRAFTS_URL,
        collect_eligible_portal_draft_candidates,
        save_portal_drafts_via_cdp,
    )

    total = 27
    reports_dir = tmp_path / "reports"
    h1_dir = reports_dir / "hackerone"
    h1_dir.mkdir(parents=True)

    for idx in range(total):
        jp = h1_dir / f"draft_{idx:02d}.json"
        zp = _make_verification_zip(h1_dir / f"draft_{idx:02d}_verification.zip")
        payload = {
            "status": "staged_ready",
            "quality_gate_issues": [],
            "program_handle": "acme",
            "submit_url": "https://hackerone.com/acme/reports/new?type=team&report_type=vulnerability",
            "report_id": f"H1-ACME-{idx:06d}",
            "asset": f"src/auth_{idx:02d}.py:{10 + idx}",
            "weakness_cwe": "CWE-639",
            "severity_rating": "High",
            "title": f"Improper authorization check #{idx:02d} in verify_tenant_{idx:02d}",
            "vulnerability_information": (
                f"## Summary\nUntrusted `tenant_id_{idx}` bypasses check in `verify_tenant_{idx:02d}`."
            ),
            "impact": f"Cross-tenant authorization bypass #{idx:02d}.",
            "poc_verified": True,
            "poc_verified_runtime": True,
            "has_independent_runtime_oracle": True,
            "epistemic_status": "PROVEN_RUNTIME",
            "evidence_lane": "VERIFIED_EXPLOIT",
            "poe_level": 3,
            "verification_backend": "docker",
            "poc_transcript": f"HTTP/1.1 200 OK\nPASS: runtime exploit #{idx} reproduced",
            "taint_path": f"req.body.input_{idx} -> verify_tenant_{idx:02d}(tenant_id)",
            "attacker_entry_point": f"POST /api/resource/{idx} req.body.input_{idx}",
            "trust_boundary": "HTTP request -> tenant authorization check",
            "sink_expression": f"verify_tenant_{idx:02d}(tenant_id)",
            "has_z3_sat_witness": True,
            "detected_by": ["semgrep", "bandit"],
            "structured_scope_id": 101,
            "eligible_for_submission": True,
            "attachment_zip_path": str(zp),
            "submission_allowed": False,
            "draft_only_hitl_enforced": True,
        }
        jp.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    # 1. collect_eligible_portal_draft_candidates with max_drafts=0 & omitted returns all 27
    col_zero = collect_eligible_portal_draft_candidates(
        program_handle="acme",
        reports_dir=reports_dir,
        include_api_intents=False,
        enforce_lean4_gate=False,
        dry_run=True,
        max_drafts=0,
    )
    assert len(col_zero["candidates"]) == total
    assert col_zero["total_eligible_before_cap"] == total

    col_default = collect_eligible_portal_draft_candidates(
        program_handle="acme",
        reports_dir=reports_dir,
        include_api_intents=False,
        enforce_lean4_gate=False,
        dry_run=True,
    )
    assert len(col_default["candidates"]) == total

    col_cap3 = collect_eligible_portal_draft_candidates(
        program_handle="acme",
        reports_dir=reports_dir,
        include_api_intents=False,
        enforce_lean4_gate=False,
        dry_run=True,
        max_drafts=3,
    )
    assert len(col_cap3["candidates"]) == 3
    assert col_cap3["total_eligible_before_cap"] == total

    # 2. save_portal_drafts_via_cdp(dry_run=True) with max_drafts=0 and omitted
    dry_zero = save_portal_drafts_via_cdp(
        program_handle="acme",
        reports_dir=reports_dir,
        include_api_intents=False,
        enforce_lean4_gate=False,
        dry_run=True,
        max_drafts=0,
    )
    assert dry_zero["planned_count"] == total
    assert len([r for r in dry_zero["results"] if r.get("status") == "dry_run_would_save_portal_draft"]) == total
    assert dry_zero["unlimited_drafts"] is True
    assert dry_zero["max_drafts"] == 0
    assert dry_zero["auto_submitted"] is False
    assert dry_zero["submission_allowed"] is False

    dry_default = save_portal_drafts_via_cdp(
        program_handle="acme",
        reports_dir=reports_dir,
        include_api_intents=False,
        enforce_lean4_gate=False,
        dry_run=True,
    )
    assert dry_default["planned_count"] == total
    assert dry_default["unlimited_drafts"] is True
    assert dry_default["auto_submitted"] is False
    assert dry_default["submission_allowed"] is False

    dry_cap3 = save_portal_drafts_via_cdp(
        program_handle="acme",
        reports_dir=reports_dir,
        include_api_intents=False,
        enforce_lean4_gate=False,
        dry_run=True,
        max_drafts=3,
    )
    assert dry_cap3["planned_count"] == 3
    assert dry_cap3["max_drafts"] == 3
    assert dry_cap3["unlimited_drafts"] is False

    # 3. save_portal_drafts_via_cdp(dry_run=False) with mocked CDP saves all 27
    class _FakeLoc:
        def __init__(self, page: Any, sel: str) -> None:
            self.page = page
            self.sel = sel

        def _matches(self) -> List[Dict[str, Any]]:
            if self.sel == "body":
                return [{"text": self.page.body_text}]
            return list(self.page.elements.get(self.sel, []))

        def count(self) -> int:
            return len(self._matches())

        @property
        def first(self) -> Any:
            return _FakeElem(self.page, self.sel, self._matches()[0])

        def nth(self, idx: int) -> Any:
            return _FakeElem(self.page, self.sel, self._matches()[idx])

    class _FakeElem:
        def __init__(self, page: Any, sel: str, meta: Dict[str, Any]) -> None:
            self.page = page
            self.sel = sel
            self.meta = meta

        def fill(self, value: str) -> None:
            self.page.filled[self.sel] = value

        def click(self) -> None:
            self.page.clicks.append(self.meta.get("text") or self.sel)
            cb = self.meta.get("on_click")
            if callable(cb):
                cb(self.page)

        def set_input_files(self, file_path: str) -> None:
            self.page.uploaded_files.append(file_path)

        def inner_text(self) -> str:
            return str(self.meta.get("text") or self.page.body_text)

        def get_attribute(self, name: str) -> str:
            return str(self.meta.get(name) or "")

    class _FakePortalPage:
        def __init__(self) -> None:
            self.url = "about:blank"
            self._title = "HackerOne"
            self.body_text = ""
            self.elements: Dict[str, List[Dict[str, Any]]] = {}
            self.bugs_json_payload: Dict[str, Any] = {"bugs": []}
            self.filled: Dict[str, str] = {}
            self.clicks: List[str] = []
            self.uploaded_files: List[str] = []
            self._save_seq = 0

        def title(self) -> str:
            return self._title

        def goto(self, url: str, wait_until: str = "domcontentloaded", timeout: int = 30000) -> None:
            if url in (PORTAL_DRAFTS_URL, PORTAL_DRAFTS_FETCH_URL):
                self.url = PORTAL_DRAFTS_URL
                self.body_text = "My Drafts"
                self.elements = {}
                return
            self.url = url
            self.body_text = "Classic report editor"

            def _on_save_draft(p: "_FakePortalPage") -> None:
                p._save_seq += 1
                rid = str(910000 + p._save_seq)
                p.url = f"https://hackerone.com/reports/{rid}"
                p.body_text += "\nDraft saved"
                last_title = p.filled.get('input[name*="title"]', "")
                p.bugs_json_payload["bugs"].append(
                    {
                        "id": rid,
                        "title": last_title,
                        "program_handle": "acme",
                        "state": "Draft",
                        "substate": "editing",
                    }
                )

            self.elements = {
                '[data-testid*="asset" i]': [{"text": "asset"}],
                '[role="option"]:has-text("src/auth")': [{"text": "opt-asset"}],
                '[data-testid*="weakness" i]': [{"text": "weakness"}],
                '[role="option"]:has-text("CWE-639")': [{"text": "opt-weakness"}],
                'button:has-text("High")': [{"text": "High"}],
                'input[name*="title"]': [{"text": "title"}],
                'textarea[name*="vulnerability_information"]': [{"text": "vuln_info"}],
                'textarea[name*="impact"]': [{"text": "impact"}],
                'input[type="file"]': [{"text": "file"}],
                'button:has-text("Save draft")': [{"text": "Save draft", "on_click": _on_save_draft}],
                'button:has-text("Submit report")': [{"text": "Submit report"}],
            }

        def wait_for_timeout(self, ms: int) -> None:
            return None

        def locator(self, selector: str) -> _FakeLoc:
            return _FakeLoc(self, selector)

        def evaluate(self, script: str, arg: Any = None) -> Any:
            if "bugs.json" in script:
                return self.bugs_json_payload
            return None

    class _FakeCtx:
        def __init__(self, page: Any) -> None:
            self._page = page

        def new_page(self) -> Any:
            return self._page

    class _FakeBrowser:
        def __init__(self, ctx: Any) -> None:
            self.contexts = [ctx]

        def close(self) -> None:
            return None

    page = _FakePortalPage()
    browser = _FakeBrowser(_FakeCtx(page))
    live_res = save_portal_drafts_via_cdp(
        program_handle="acme",
        reports_dir=reports_dir,
        include_api_intents=False,
        enforce_lean4_gate=False,
        verify_in_portal=True,
        dry_run=False,
        cdp_connector=lambda _u: browser,
    )
    assert live_res["status"] == "completed"
    assert live_res["saved_count"] == total
    assert live_res["unlimited_drafts"] is True
    assert live_res["auto_submitted"] is False
    assert live_res["submission_allowed"] is False
    assert live_res["auto_submit_forbidden"] is True
    assert "Submit report" not in page.clicks


def test_local_triage_drafter_unlimited_candidates_beyond_8_and_25(tmp_path: Path) -> None:
    from engine.local_triage_drafter import (
        DEFAULT_MAX_LOCAL_DRAFTS_PER_TARGET,
        extract_local_triage_candidates,
        generate_local_triage_drafts,
    )

    assert DEFAULT_MAX_LOCAL_DRAFTS_PER_TARGET == 8

    total = 28
    repo_dir = tmp_path / "repos_cache" / "acme__unlim"
    (repo_dir / "src").mkdir(parents=True, exist_ok=True)
    clusters: List[Dict[str, Any]] = []
    for idx in range(total):
        rel = f"src/handler_{idx:02d}.py"
        (repo_dir / rel).write_text(
            "import subprocess\n"
            f"def run_user_{idx}(req):\n"
            "    return subprocess.run(req.query['cmd'], shell=True)\n",
            encoding="utf-8",
        )
        clusters.append(
            {
                "title": f"Verified OS command injection #{idx:02d}",
                "file_path": rel,
                "line": 3,
                "cwe_family": "CWE-78",
                "severity": "CRITICAL",
                "engines": ["semgrep", "semantic_boundaries"],
                "engine_count": 2,
                "ensemble_confidence": 0.95,
                "disposition": "ENSEMBLE_CORROBORATED_STATIC",
                "poe_level": 3,
                "epistemic_status": "PROVEN_RUNTIME",
                "poc_verified_runtime": True,
                "verification_backend": "linux_poc_runner",
                "poc_transcript": f"exit_code=0 stdout='RFCHUNT_CMD_INJ_{idx}'",
                "taint_path": f"req.query['cmd'] -> run_user_{idx}(req) -> subprocess.run(req.query['cmd'], shell=True)",
                "attacker_entry_point": "HTTP query req.query['cmd']",
                "trust_boundary": "untrusted HTTP request -> subprocess shell=True",
                "sink_expression": "subprocess.run(req.query['cmd'], shell=True)",
                "member_findings": [
                    {"engine": "semantic_boundaries", "rule_id": f"R3-UNLIM-{idx:02d}", "title": "Real"}
                ],
            }
        )

    t_out = tmp_path / "cycle_unlim" / "1_acme_acme__unlim"
    ens_dir = t_out / "ensemble_audit"
    ens_dir.mkdir(parents=True, exist_ok=True)
    (ens_dir / "ensemble_report.json").write_text(json.dumps({"clusters": clusters}, indent=2), encoding="utf-8")

    with pytest.raises(TypeError, match="not bool"):
        extract_local_triage_candidates(t_out, target_dir=repo_dir, max_candidates=True)  # type: ignore[arg-type]

    cands_zero = extract_local_triage_candidates(t_out, target_dir=repo_dir, max_candidates=0)
    assert len(cands_zero) == total

    cands_default = extract_local_triage_candidates(t_out, target_dir=repo_dir)
    assert len(cands_default) == total

    cands_cap4 = extract_local_triage_candidates(t_out, target_dir=repo_dir, max_candidates=4)
    assert len(cands_cap4) == 4

    local_dir = tmp_path / "local_drafts"
    gen = generate_local_triage_drafts(
        t_out,
        local_drafts_dir=local_dir,
        program="acme",
        repo_name="acme/unlim",
        target_dir=repo_dir,
        dry_run=False,
    )
    assert gen["created_count"] == total
    assert gen["total_local_drafts"] == total
    for item in gen["created_drafts"]:
        assert item["hackerone_staged"] is False
        assert item["auto_submitted"] is False
