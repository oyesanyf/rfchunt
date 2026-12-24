"""Unit tests for Mandatory Pre-Testing Program Scope & Acceptable-Rules Schema (`engine/program_scope_schema.py`)."""

from __future__ import annotations

import io
import json
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import pytest

from engine.cli_cmd_ops import cmd_program_schema
from engine.cli_parser import parse_swarm_arguments
from engine.program_scope_schema import (
    ProgramScopeSchema,
    build_or_load_program_scope_schema,
    build_program_scope_schema,
    enforce_program_schema_before_testing,
    evaluate_finding_against_program_schema,
    evaluate_target_against_program_schema,
    extract_external_policy_urls,
    fetch_external_policy_document,
    load_program_scope_schema,
    parse_policy_rules_from_document,
    parse_policy_scopes_document,
    save_program_scope_schema,
    schema_cache_path,
    unwrap_hackerone_redirect_url,
    validate_external_policy_url,
)
from mcp_server import TerminatorMCPServer


def test_unwrap_hackerone_redirect_url_variants() -> None:
    modal = (
        "https://hackerone.com/redirect?signature=deadbeef1234&"
        "url=https%3A%2F%2Fwww.shopify.com%2Fbugbounty%2Fcriteria%3Fq%3Dineligible-issues"
    )
    assert unwrap_hackerone_redirect_url(modal) == "https://www.shopify.com/bugbounty/criteria?q=ineligible-issues"
    assert unwrap_hackerone_redirect_url("https://hackerone.com/okg/policy_scopes") == "https://hackerone.com/okg/policy_scopes"
    assert unwrap_hackerone_redirect_url("") == ""
    assert unwrap_hackerone_redirect_url("   ") == ""


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "   ",
        "http://www.shopify.com/bugbounty/criteria",
        "ftp://example.com/policy",
        "https://user:pass@www.shopify.com/bugbounty/criteria",
        "https://www.shopify.com/bugbounty/criteria\nInjected: 1",
        "https://www.shopify.com:8080/bugbounty/criteria",
        "https://localhost/policy",
        "https://127.0.0.1/policy",
        "https://0.0.0.0/policy",
        "https://10.0.0.1/policy",
        "https://172.16.5.4/policy",
        "https://192.168.1.10/policy",
        "https://169.254.169.254/latest/meta-data/",
        "https://[::1]/policy",
        "https://[::ffff:169.254.169.254]/latest/meta-data/",
        "https://service.internal/policy",
        "https://app.localhost/policy",
    ],
)
def test_validate_external_policy_url_blocks_ssrf_and_unsafe_urls(bad_url: str) -> None:
    ok, clean, reason = validate_external_policy_url(bad_url)
    assert ok is False, f"Expected SSRF/unsafe URL to be blocked: {bad_url!r} (got clean={clean!r}, reason={reason!r})"
    assert clean == ""
    assert reason


def test_validate_external_policy_url_accepts_public_https_and_unwraps_modal(monkeypatch: pytest.MonkeyPatch) -> None:
    import engine.safe_network_validator as snv

    monkeypatch.setattr(snv, "validate_target_host", lambda host, allow_private=False: (True, "ok"))
    modal = (
        "https://hackerone.com/redirect?signature=abc&"
        "url=https%3A%2F%2Fwww.shopify.com%2Fbugbounty%2Fcriteria%3Fq%3Dineligible-issues"
    )
    ok, clean, reason = validate_external_policy_url(modal)
    assert ok is True
    assert clean == "https://www.shopify.com/bugbounty/criteria?q=ineligible-issues"
    assert reason == "ok"


def test_fetch_external_policy_document_offline_dry_run_and_redirect_ssrf(monkeypatch: pytest.MonkeyPatch) -> None:
    import engine.safe_network_validator as snv

    url = "https://www.shopify.com/bugbounty/criteria?q=ineligible-issues"

    # 1. dry_run=True and allow_network=False skip network
    monkeypatch.setenv("RFCHUNT_OFFLINE", "0")
    body_dry, src_dry = fetch_external_policy_document(url, allow_network=True, dry_run=True)
    assert src_dry.status == "dry_run_skipped"
    assert body_dry == ""

    body_no_net, src_no_net = fetch_external_policy_document(url, allow_network=False, dry_run=False)
    assert src_no_net.status == "offline_skipped"
    assert body_no_net == ""

    # 2. RFCHUNT_OFFLINE=1 skips even when allow_network=True
    monkeypatch.setenv("RFCHUNT_OFFLINE", "1")
    body_off, src_off = fetch_external_policy_document(url, allow_network=True, dry_run=False)
    assert src_off.status == "offline_skipped"
    assert body_off == ""

    # 3. Redirect hop to IMDS 169.254.169.254 is blocked fail-closed!
    monkeypatch.setenv("RFCHUNT_OFFLINE", "0")
    real_validate = snv.validate_target_host

    def _validate_public_only(host: str, allow_private: bool = False):
        if host == "www.shopify.com":
            return True, "ok"
        return real_validate(host, allow_private=allow_private)

    monkeypatch.setattr(snv, "validate_target_host", _validate_public_only)

    class _RedirectToImdsHandler(urllib.request.HTTPSHandler):
        def https_open(self, req):  # type: ignore[override]
            raise urllib.error.HTTPError(
                req.full_url,
                302,
                "Found",
                hdrs={"Location": "https://169.254.169.254/latest/meta-data/"},  # type: ignore[arg-type]
                fp=io.BytesIO(b""),
            )

    op = urllib.request.OpenerDirector()
    op.add_handler(_RedirectToImdsHandler())
    body_redir, src_redir = fetch_external_policy_document(url, allow_network=True, dry_run=False, opener=op)
    assert src_redir.status == "ssrf_blocked"
    assert "169.254.169.254" in src_redir.error or "ssrf_blocked" in src_redir.error
    assert body_redir == ""


def test_parse_policy_scopes_document_json_html_markdown_and_malformed() -> None:
    # 1. GraphQL JSON
    gql_json = json.dumps(
        {
            "data": {
                "team": {
                    "structured_scopes": {
                        "edges": [
                            {
                                "node": {
                                    "asset_identifier": "*.okg.com",
                                    "asset_type": "WILDCARD",
                                    "eligible_for_submission": True,
                                    "eligible_for_bounty": True,
                                    "max_severity": "critical",
                                    "instruction": "Main production wildcard",
                                }
                            },
                            {
                                "node": {
                                    "asset_identifier": "admin.okg.com",
                                    "asset_type": "URL",
                                    "eligible_for_submission": False,
                                    "eligible_for_bounty": False,
                                    "max_severity": "none",
                                }
                            },
                        ]
                    }
                }
            }
        }
    )
    entries_g, _urls_g = parse_policy_scopes_document(gql_json)
    in_g = [a for a in entries_g if a.eligible_for_submission]
    out_g = [a for a in entries_g if not a.eligible_for_submission]
    assert [a.asset_identifier for a in in_g] == ["*.okg.com"]
    assert in_g[0].eligible_for_bounty is True
    assert in_g[0].max_severity == "critical"
    assert [a.asset_identifier for a in out_g] == ["admin.okg.com"]

    # 2. HTML Table
    html_doc = """
    <html><body>
      <table>
        <thead><tr><th>Asset</th><th>Type</th><th>Max Severity</th><th>Eligible for Submission</th><th>Bounty</th></tr></thead>
        <tbody>
          <tr><td>https://github.com/acme/core-api</td><td>SOURCE_CODE</td><td>Critical</td><td>Yes</td><td>Eligible</td></tr>
          <tr><td>legacy.acme.com</td><td>DOMAIN</td><td>None</td><td>Out of scope</td><td>Ineligible</td></tr>
        </tbody>
      </table>
    </body></html>
    """
    entries_h, _urls_h = parse_policy_scopes_document(html_doc)
    in_h = [a for a in entries_h if a.eligible_for_submission]
    out_h = [a for a in entries_h if not a.eligible_for_submission]
    assert any("github.com/acme/core-api" in a.asset_identifier for a in in_h)
    assert any(a.asset_identifier == "legacy.acme.com" for a in out_h)

    # 3. Markdown Table
    md_doc = """
    | Asset | Type | Eligible | Bounty | Max Severity |
    | --- | --- | --- | --- | --- |
    | api.example.org | API | Yes | Yes | High |
    | blog.example.org | DOMAIN | No | No | None |
    """
    entries_m, _urls_m = parse_policy_scopes_document(md_doc)
    in_m = [a for a in entries_m if a.eligible_for_submission]
    out_m = [a for a in entries_m if not a.eligible_for_submission]
    assert [a.asset_identifier for a in in_m] == ["api.example.org"]
    assert [a.asset_identifier for a in out_m] == ["blog.example.org"]

    # 4. Empty / malformed inputs degrade cleanly
    assert parse_policy_scopes_document("") == ([], [])
    assert parse_policy_scopes_document("<html><body><<<broken") == ([], [])


def test_parse_policy_rules_and_extract_external_urls() -> None:
    policy_md = """
    Please review our [Ineligible Issues](https://hackerone.com/redirect?signature=sig1&url=https%3A%2F%2Fwww.shopify.com%2Fbugbounty%2Fcriteria%3Fq%3Dineligible-issues)
    and [Scope Table](https://hackerone.com/shopify/policy_scopes).
    Follow us on https://twitter.com/shopify.
    """
    urls = extract_external_policy_urls(policy_md)
    assert "https://www.shopify.com/bugbounty/criteria?q=ineligible-issues" in urls
    assert "https://hackerone.com/shopify/policy_scopes" in urls
    assert all("twitter.com" not in u for u in urls)

    criteria_html = """
    <html><body>
      <h1>Ineligible Issues</h1>
      <ul>
        <li>Open redirect without demonstrating additional security impact such as OAuth token theft or account takeover</li>
        <li>Self-XSS that cannot be used to attack other users</li>
        <li>Missing security headers (CSP, HSTS, X-Frame-Options)</li>
        <li>Reports against deprecated SDK shopify/shopify-api-php</li>
        <li>Automated scanning with sqlmap or nikto is strictly prohibited</li>
      </ul>
      <h2>Eligible Issues</h2>
      <ul>
        <li>Remote Code Execution (RCE) and Server-Side Request Forgery (SSRF)</li>
        <li>SQL Injection (CWE-89)</li>
      </ul>
    </body></html>
    """
    parsed = parse_policy_rules_from_document(
        criteria_html,
        source="shopify_criteria",
        source_url="https://www.shopify.com/bugbounty/criteria?q=ineligible-issues",
    )
    rules = parsed["rules"]
    by_cls = {r.vuln_class: r for r in rules}
    assert "open_redirect" in by_cls
    assert by_cls["open_redirect"].decision == "conditional_require_chain"
    assert "self_xss" in by_cls and by_cls["self_xss"].decision == "exclude"
    assert "missing_security_headers" in by_cls and by_cls["missing_security_headers"].decision == "exclude"
    assert "shopify/shopify-api-php" in parsed["deprecated_components"]
    assert "sqlmap" in parsed["banned_tools"]
    assert "nikto" in parsed["banned_tools"]


def test_save_load_dry_run_and_merge_schema(tmp_path: Path) -> None:
    reports_dir = tmp_path / "reports"
    schema = build_program_scope_schema(
        "acme",
        structured_scopes=[
            {"asset_identifier": "https://github.com/acme/api", "asset_type": "SOURCE_CODE", "eligible_for_submission": True, "eligible_for_bounty": True},
            {"asset_identifier": "https://github.com/acme/legacy", "asset_type": "SOURCE_CODE", "eligible_for_submission": True},
        ],
        allow_network=False,
        dry_run=True,
    )
    assert schema.schema_sha256

    # dry_run=True writes nothing
    assert save_program_scope_schema(schema, reports_dir=reports_dir, dry_run=True) is None
    assert not schema_cache_path("acme", reports_dir=reports_dir).exists()

    # Real save + load round-trip
    saved = save_program_scope_schema(schema, reports_dir=reports_dir, dry_run=False)
    assert saved is not None and saved.is_file()
    loaded = load_program_scope_schema("acme", reports_dir=reports_dir)
    assert loaded is not None
    assert loaded.schema_sha256 == schema.schema_sha256
    assert len(loaded.in_scope_assets) == 2

    # Merging fresh OOS removes asset from in_scope_repos as well
    merged = build_or_load_program_scope_schema(
        "acme",
        structured_scopes=[
            {"asset_identifier": "https://github.com/acme/legacy", "asset_type": "SOURCE_CODE", "eligible_for_submission": False},
        ],
        reports_dir=reports_dir,
        allow_network=False,
        dry_run=False,
        persist=True,
    )
    assert all("acme/legacy" not in r.lower() for r in merged.in_scope_repos)
    assert any("acme/legacy" in a.asset_identifier.lower() for a in merged.out_of_scope_assets)


def test_evaluate_target_against_program_schema_boundaries_and_git_origin(tmp_path: Path) -> None:
    # 1. Missing schema fails closed
    miss = evaluate_target_against_program_schema(None, host="api.okg.com")
    assert miss.allowed is False
    assert miss.status == "blocked_missing_program_schema"

    schema = build_program_scope_schema(
        "okg",
        policy_text="Automated scanning is strictly prohibited. Do not run automated scanners against live hosts.",
        structured_scopes=[
            {"asset_identifier": "*.okg.com", "asset_type": "WILDCARD", "eligible_for_submission": True, "eligible_for_bounty": True, "max_severity": "critical"},
            {"asset_identifier": "admin.okg.com", "asset_type": "URL", "eligible_for_submission": False},
            {"asset_identifier": "https://github.com/okg/wallet-core", "asset_type": "SOURCE_CODE", "eligible_for_submission": True, "eligible_for_bounty": True},
        ],
        allow_network=False,
        dry_run=True,
    )

    # 2. Tier-1 live automated scanning ban blocks mode="live", allows mode="static" on in-scope repo
    live_blk = evaluate_target_against_program_schema(schema, host="api.okg.com", mode="live")
    assert live_blk.allowed is False
    assert live_blk.status == "blocked_automated_scanning_prohibited"

    # 3. Explicit OOS overrides wildcard
    oos_chk = evaluate_target_against_program_schema(schema, host="admin.okg.com", mode="static")
    assert oos_chk.allowed is False
    assert oos_chk.status == "blocked_out_of_scope_asset"

    # 4. DNS suffix spoofing blocked fail-closed
    spoof_chk = evaluate_target_against_program_schema(schema, host="evil-okg.com", mode="static")
    assert spoof_chk.allowed is False
    assert spoof_chk.status == "blocked_unmatched_scope_asset"

    # 5. Stale checkout blocked
    stale_chk = evaluate_target_against_program_schema(
        schema,
        target_repo="okg/wallet-core",
        mode="static",
        target_synced_to_latest=False,
    )
    assert stale_chk.allowed is False
    assert stale_chk.status == "blocked_stale_checkout"

    # 6. Local repo with .git/config remote origin (SSH format) resolves cleanly with zero subprocesses
    repo_dir = tmp_path / "local_wallet"
    (repo_dir / ".git").mkdir(parents=True)
    (repo_dir / ".git" / "config").write_text(
        '[remote "origin"]\n\turl = git@github.com:okg/wallet-core.git\n',
        encoding="utf-8",
    )
    git_ok = evaluate_target_against_program_schema(schema, repo_path=repo_dir, mode="static")
    assert git_ok.allowed is True
    assert git_ok.status == "allowed_in_scope"

    # Out-of-scope git origin blocked
    bad_repo = tmp_path / "other_repo"
    (bad_repo / ".git").mkdir(parents=True)
    (bad_repo / ".git" / "config").write_text(
        '[remote "origin"]\n\turl = https://github.com/other-org/unrelated.git\n',
        encoding="utf-8",
    )
    git_bad = evaluate_target_against_program_schema(schema, repo_path=bad_repo, mode="static")
    assert git_bad.allowed is False
    assert git_bad.status == "blocked_unmatched_scope_asset"


def test_evaluate_finding_narrow_subclass_does_not_false_block_stored_xss() -> None:
    schema = build_program_scope_schema(
        "demo",
        external_policy_docs={
            "https://demo.example/criteria": "## Ineligible Issues\n- Self-XSS only affecting the current user\n",
        },
        allow_network=False,
        dry_run=True,
    )
    # Self-XSS must be blocked
    self_xss = {
        "title": "Self-XSS in user profile preview",
        "description": "User can paste script into their own profile preview (self-xss).",
        "cwe": "CWE-79",
        "severity": "high",
    }
    v_self = evaluate_finding_against_program_schema(schema, self_xss)
    assert v_self.allowed is False
    assert v_self.verdict == "VIOLATES_PROGRAM_SCHEMA_RULE"

    # Stored cross-user XSS (CWE-79) must NOT be falsely blocked by a self_xss exclusion!
    stored_xss = {
        "title": "Stored XSS in shared workspace comment steals admin session cookie",
        "description": "Attacker injects script rendered to organization admin users, enabling full account takeover.",
        "cwe": "CWE-79",
        "severity": "high",
        "poc_verified_runtime": True,
    }
    v_stored = evaluate_finding_against_program_schema(schema, stored_xss)
    assert v_stored.allowed is True
    assert v_stored.verdict == "COMPLIANT_WITH_PROGRAM_SCHEMA"


def test_cli_program_schema_and_mcp_tools_parity(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RFCHUNT_DISABLE_AUTOHUNT_RESUME", "1")
    # 1. CLI parsing & dry-run execution (zero disk writes; both JSON and text output)
    out_dir = tmp_path / "cli_reports"
    args = parse_swarm_arguments(
        [
            "program-schema",
            "--hackerone-program",
            "shopify",
            "--program-policy-url",
            "https://www.shopify.com/bugbounty/criteria?q=ineligible-issues",
            "--output-dir",
            str(out_dir),
            "--dry-run",
            "--json",
        ]
    )
    res = cmd_program_schema(args)
    assert res["status"] == "dry_run_schema_parsed"
    assert res["dry_run"] is True
    assert res["dropped_count"] == 0
    assert res["schema_summary"]["program_handle"] == "shopify"
    assert not (out_dir / "program_schemas" / "shopify.json").exists()

    # Non-JSON human-readable printer must also work without KeyError
    args_text = parse_swarm_arguments(
        [
            "program-schema",
            "--hackerone-program",
            "shopify",
            "--output-dir",
            str(out_dir),
            "--dry-run",
        ]
    )
    res_text = cmd_program_schema(args_text)
    assert res_text["status"] == "dry_run_schema_parsed"

    # 2. MCP server tool registration, shell rejection, folder alias, lossless findings
    srv = TerminatorMCPServer(db_path=str(tmp_path / "mcp.db"))
    try:
        tool_names = {t["name"] for t in srv._get_tool_definitions()}
        assert "build_program_scope_schema" in tool_names
        assert "evaluate_program_scope_schema" in tool_names

        with pytest.raises(PermissionError):
            srv._execute_tool("build_program_scope_schema", {"program_handle": "shopify", "shell": True})

        built = srv._execute_tool(
            "build_program_scope_schema",
            {
                "program_handle": "okg",
                "structured_scopes": [
                    {"asset_identifier": "*.okg.com", "asset_type": "WILDCARD", "eligible_for_submission": True, "eligible_for_bounty": True},
                    {"asset_identifier": "admin.okg.com", "asset_type": "URL", "eligible_for_submission": False},
                ],
                "reports_dir": str(tmp_path / "mcp_reports"),
                "dry_run": True,
            },
        )
        assert built["status"] == "dry_run_schema_parsed"
        assert built["schema_summary"]["in_scope_assets_count"] == 1
        assert built["schema_summary"]["out_of_scope_assets_count"] == 1

        local_folder = tmp_path / "okg_repo"
        local_folder.mkdir()
        evaluated: dict[str, Any] = srv._execute_tool(
            "evaluate_program_scope_schema",
            {
                "program_handle": "okg",
                "folder": str(local_folder),
                "host": "admin.okg.com",
                "structured_scopes": [
                    {"asset_identifier": "*.okg.com", "asset_type": "WILDCARD", "eligible_for_submission": True},
                    {"asset_identifier": "admin.okg.com", "asset_type": "URL", "eligible_for_submission": False},
                ],
                "findings": [
                    {"rule_id": "R1", "title": "Issue on admin.okg.com", "asset_identifier": "admin.okg.com", "severity": "high"},
                ],
                "reports_dir": str(tmp_path / "mcp_reports"),
                "dry_run": True,
            },
        )
        assert evaluated["dropped_count"] == 0
        assert evaluated["pre_test_check"]["allowed"] is False
        assert evaluated["pre_test_check"]["status"] == "blocked_out_of_scope_asset"
        assert len(evaluated["finding_verdicts"]) == 1
        assert evaluated["finding_verdicts"][0]["allowed"] is False
    finally:
        srv.close()


def test_enforce_program_schema_before_testing_roundtrip(tmp_path: Path) -> None:
    schema, check = enforce_program_schema_before_testing(
        "acme",
        target_repo="acme/core-api",
        structured_scopes=[
            {"asset_identifier": "https://github.com/acme/core-api", "asset_type": "SOURCE_CODE", "eligible_for_submission": True, "eligible_for_bounty": True},
        ],
        reports_dir=tmp_path / "reports",
        allow_network=False,
        dry_run=False,
        persist=True,
    )
    assert isinstance(schema, ProgramScopeSchema)
    assert check.allowed is True
    assert check.status == "allowed_in_scope"
    assert schema_cache_path("acme", reports_dir=tmp_path / "reports").is_file()
