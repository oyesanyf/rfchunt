"""Unit tests for Mandatory Pre-Testing Program Scope & Acceptable-Rules Schema (`engine/program_scope_schema.py`)."""

from __future__ import annotations

import gzip
import io
import json
import socket
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Self

import pytest

from engine.cli_cmd_ops import cmd_program_schema
from engine.cli_parser import parse_swarm_arguments
from engine.program_scope_schema import (
    ProgramScopeSchema,
    _resolve_pinned_public_ip,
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
from rfc_hunt_swarm import main_swarm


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


def test_air_gapped_zero_dns_under_dry_run_offline_and_allow_network_false(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dns_calls: list[Any] = []

    def _forbid_dns(*args: Any, **kwargs: Any) -> Any:
        dns_calls.append((args, kwargs))
        raise OSError("air-gapped host: DNS unavailable")

    monkeypatch.setattr(socket, "getaddrinfo", _forbid_dns)

    monkeypatch.delenv("RFCHUNT_OFFLINE", raising=False)
    body_dry, src_dry = fetch_external_policy_document(
        "https://www.shopify.com/bugbounty/criteria?q=ineligible-issues",
        allow_network=True,
        dry_run=True,
    )
    assert src_dry.status == "dry_run_skipped"
    assert body_dry == ""
    assert dns_calls == []

    body_no_net, src_no_net = fetch_external_policy_document(
        "https://www.shopify.com/bugbounty/criteria?q=ineligible-issues",
        allow_network=False,
        dry_run=False,
    )
    assert src_no_net.status == "offline_skipped"
    assert body_no_net == ""
    assert dns_calls == []

    monkeypatch.setenv("RFCHUNT_OFFLINE", "1")
    body_off, src_off = fetch_external_policy_document(
        "https://www.shopify.com/bugbounty/criteria?q=ineligible-issues",
        allow_network=True,
        dry_run=False,
    )
    assert src_off.status == "offline_skipped"
    assert body_off == ""
    assert dns_calls == []

    schema = build_program_scope_schema(
        "shopify",
        external_policy_docs={
            "https://www.shopify.com/bugbounty/criteria?q=ineligible-issues": (
                "<h2>Ineligible Issues</h2><ul><li>Unchained open redirect (CWE-601)</li></ul>"
            )
        },
        allow_network=False,
        dry_run=True,
    )
    assert dns_calls == []
    assert any(s.status == "inline_supplied" for s in schema.external_policy_sources)
    assert "open_redirect" in schema.excluded_vuln_classes or any(
        r.vuln_class == "open_redirect" for r in schema.vulnerability_rules
    )


@pytest.mark.parametrize(
    "obfuscated_url",
    [
        "https://2130706433/policy",
        "https://0x7f000001/policy",
        "https://0177.0.0.1/policy",
        "https://127.1/policy",
        "https://[::ffff:127.0.0.1]/policy",
    ],
)
def test_ssrf_blocks_obfuscated_ips_and_nested_hackerone_redirects(obfuscated_url: str) -> None:
    ok, _canon, reason = validate_external_policy_url(obfuscated_url, resolve_dns=False)
    assert ok is False
    assert reason

    nested_bad = (
        "https://hackerone.com/redirect?signature=a&url="
        "https%3A%2F%2Fhackerone.com%2Fredirect%3Fsignature%3Db%26url%3Dhttp%253A%252F%252F127.0.0.1%252Fadmin"
    )
    assert unwrap_hackerone_redirect_url(nested_bad) == "http://127.0.0.1/admin"
    ok_nested, _, _ = validate_external_policy_url(nested_bad, resolve_dns=False)
    assert ok_nested is False

    nested_good = (
        "https://hackerone.com/redirect?signature=a&url="
        "https%3A%2F%2Fhackerone.com%2Fredirect%3Fsignature%3Db%26url%3D"
        "https%253A%252F%252Fwww.shopify.com%252Fbugbounty%252Fcriteria"
    )
    assert unwrap_hackerone_redirect_url(nested_good) == "https://www.shopify.com/bugbounty/criteria"


def test_fetch_external_policy_dns_rebinding_mixed_ip_gzip_and_non_2xx(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("RFCHUNT_OFFLINE", raising=False)

    # Mixed public + RFC1918 A records must fail closed (anti-DNS-rebinding)
    def _mixed_dns(host: str, port: Any, *args: Any, **kwargs: Any) -> list[Any]:
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", 443)),
        ]

    monkeypatch.setattr(socket, "getaddrinfo", _mixed_dns)
    ok_pin, _ip, reason_pin = _resolve_pinned_public_ip("rebind.example.com", 443)
    assert ok_pin is False
    assert "non_public" in reason_pin or "blocked" in reason_pin

    # Clean public IP resolution for gzip, gzip-bomb, relative redirect, and 404 tests
    def _public_dns(host: str, port: Any, *args: Any, **kwargs: Any) -> list[Any]:
        if host in ("169.254.169.254", "127.0.0.1", "localhost"):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))]
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]

    monkeypatch.setattr(socket, "getaddrinfo", _public_dns)
    monkeypatch.setattr("engine.safe_network_validator.validate_target_host", lambda h, allow_private=False: (True, "ok"))

    class _FakeResp(io.BytesIO):
        def __init__(self, payload: bytes, status: int = 200, headers: dict[str, str] | None = None) -> None:
            super().__init__(payload)
            self.status = status
            self.headers = headers or {}

        def __enter__(self) -> Self:
            return self

        def __exit__(self, *args: object) -> bool:
            return False

    gz_body = gzip.compress(b"<h2>Ineligible Issues</h2><ul><li>Self-XSS</li></ul>")

    class _GzipOpener:
        def open(self, req: urllib.request.Request, timeout: float = 10.0) -> _FakeResp:
            if req.full_url.endswith("/hop"):
                raise urllib.error.HTTPError(
                    req.full_url, 302, "Found", {"Location": "/criteria"}, io.BytesIO(b"")
                )
            if req.full_url.endswith("/missing"):
                return _FakeResp(b"Not Found", status=404, headers={"Content-Type": "text/html"})
            if req.full_url.endswith("/bomb"):
                return _FakeResp(
                    gzip.compress(b"A" * 4096),
                    status=200,
                    headers={"Content-Encoding": "gzip", "Content-Type": "text/plain"},
                )
            return _FakeResp(gz_body, status=200, headers={"Content-Encoding": "gzip", "Content-Type": "text/html"})

    monkeypatch.setattr(urllib.request, "build_opener", lambda *handlers: _GzipOpener())

    body_gz, src_gz = fetch_external_policy_document(
        "https://policy.example.com/hop",
        allow_network=True,
        dry_run=False,
    )
    assert src_gz.status == "parsed"
    assert src_gz.resolved_url == "https://policy.example.com/criteria"
    assert "Self-XSS" in body_gz

    body_404, src_404 = fetch_external_policy_document(
        "https://policy.example.com/missing",
        allow_network=True,
        dry_run=False,
    )
    assert src_404.status == "fetch_error"
    assert src_404.http_status == 404
    assert body_404 == ""

    body_bomb, src_bomb = fetch_external_policy_document(
        "https://policy.example.com/bomb",
        allow_network=True,
        dry_run=False,
        max_bytes=512,
    )
    assert src_bomb.status == "parsed"
    assert len(body_bomb.encode("utf-8")) <= 512


def test_policy_scopes_heading_context_column_collision_graphql_and_spa() -> None:
    html_split = """
    <html><body>
      <h2>In Scope</h2>
      <table><tr><th>Asset</th><th>Type</th></tr><tr><td>*.okg.com</td><td>WILDCARD</td></tr></table>
      <h2>Out of Scope</h2>
      <table><tr><th>Asset</th><th>Type</th></tr><tr><td>admin.okg.com</td><td>URL</td></tr></table>
    </body></html>
    """
    entries_html, _ = parse_policy_scopes_document(html_split)
    by_id = {e.asset_identifier: e for e in entries_html}
    assert by_id["*.okg.com"].eligible_for_submission is True
    assert by_id["admin.okg.com"].eligible_for_submission is False

    md_split = """
## In Scope
| Asset | Type |
| --- | --- |
| api.okg.com | URL |

## Out of Scope
| Asset | Type |
| --- | --- |
| staging.okg.com | URL |
"""
    entries_md, _ = parse_policy_scopes_document(md_split)
    by_md = {e.asset_identifier: e for e in entries_md}
    assert by_md["api.okg.com"].eligible_for_submission is True
    assert by_md["staging.okg.com"].eligible_for_submission is False

    md_col_order = """
| Asset | Type | Eligible for Bounty | Eligible for Submission |
| --- | --- | --- | --- |
| docs.okg.com | URL | No | Yes |
"""
    entries_col, _ = parse_policy_scopes_document(md_col_order)
    assert len(entries_col) == 1
    assert entries_col[0].eligible_for_submission is True
    assert entries_col[0].eligible_for_bounty is False

    graphql_doc = json.dumps(
        {
            "data": {
                "team": {
                    "structuredScopes": {
                        "edges": [
                            {
                                "node": {
                                    "assetIdentifier": "app.okg.com",
                                    "assetType": "URL",
                                    "eligibleForSubmission": True,
                                    "eligibleForBounty": True,
                                    "maxSeverity": "critical",
                                }
                            },
                            {
                                "node": {
                                    "assetIdentifier": "legacy.okg.com",
                                    "assetType": "URL",
                                    "eligibleForSubmission": False,
                                    "eligibleForBounty": False,
                                    "maxSeverity": "none",
                                }
                            },
                        ]
                    }
                }
            }
        }
    )
    entries_gql, _ = parse_policy_scopes_document(graphql_doc)
    by_gql = {e.asset_identifier: e for e in entries_gql}
    assert by_gql["app.okg.com"].eligible_for_submission is True
    assert by_gql["app.okg.com"].max_severity == "critical"
    assert by_gql["legacy.okg.com"].eligible_for_submission is False

    spa_html = (
        '<html><body><div data-react-props=\'{"structured_scopes":[{"assetIdentifier":"spa.okg.com","assetType":"URL","eligibleForSubmission":true}]}\'></div>'
        '<script>window.__APOLLO_STATE__ = {"Scope:1":{"assetIdentifier":"apollo-oos.okg.com","assetType":"URL","eligibleForSubmission":false}};</script></body></html>'
    )
    entries_spa, _ = parse_policy_scopes_document(spa_html)
    by_spa = {e.asset_identifier: e for e in entries_spa}
    assert by_spa["spa.okg.com"].eligible_for_submission is True
    assert by_spa["apollo-oos.okg.com"].eligible_for_submission is False


def test_policy_prose_precision_section_isolation_chain_cwe_migration_narrow_cwe_and_negation() -> None:
    prose = """
## Eligible Vulnerabilities
Clickjacking is not eligible.
SQL injection on core API endpoints.
SQL injection is eligible, but self-XSS is out of scope.

## Ineligible Issues
- Open redirect (CWE-601) is ineligible unless chained with auth bypass (CWE-287) or XSS (CWE-79).
- Missing SPF/DKIM/DMARC records.
- Weak SSL/TLS cipher suites.
- Deprecated SDK shopify/shopify-api-php (please migrate to shopify/shopify-api-ruby instead).
"""
    parsed = parse_policy_rules_from_document(prose)
    by_cls = {r.vuln_class: r for r in parsed["rules"]}
    assert by_cls["sql_injection"].decision == "allow"
    assert by_cls["clickjacking"].decision == "exclude"
    assert by_cls["self_xss"].decision == "exclude"
    assert by_cls["open_redirect"].decision == "conditional_require_chain"
    assert "CWE-601" in by_cls["open_redirect"].cwes
    assert "CWE-287" not in by_cls["open_redirect"].cwes
    assert "CWE-79" not in by_cls["open_redirect"].cwes
    assert "auth_bypass" not in by_cls or by_cls["auth_bypass"].decision == "allow"
    assert "xss" not in by_cls or by_cls["xss"].decision == "allow"
    assert "shopify/shopify-api-php" in parsed["deprecated_components"]
    assert "shopify/shopify-api-ruby" not in parsed["deprecated_components"]

    schema = build_program_scope_schema("acme_prose", policy_text=prose, dry_run=True)
    assert set(schema.accepted_vuln_classes).isdisjoint(set(schema.excluded_vuln_classes))

    # Standalone Auth Bypass (CWE-287), XSS (CWE-79), IP-spoofing CWE-290, and PRNG CWE-327 MUST NOT be false-blocked
    for legit_finding in (
        {"title": "Auth Bypass on /admin", "cwe": "CWE-287", "severity": "critical"},
        {"title": "Stored XSS in dashboard", "cwe": "CWE-79", "severity": "high"},
        {"title": "Auth Bypass via X-Forwarded-For IP Spoofing", "cwe": "CWE-290", "severity": "critical"},
        {"title": "Predictable PRNG Session Token Forgery", "cwe": "CWE-327", "severity": "critical"},
    ):
        v = evaluate_finding_against_program_schema(schema, legit_finding)
        assert v.allowed is True, f"False-blocked legitimate finding {legit_finding}: {v.to_dict()}"

    # Negated chain text MUST still be blocked for conditional open redirect
    v_neg = evaluate_finding_against_program_schema(
        schema,
        {
            "title": "Open redirect on /login",
            "cwe": "CWE-601",
            "description": "Unchained open redirect with no account takeover or SSRF impact.",
            "severity": "medium",
        },
    )
    assert v_neg.allowed is False
    assert v_neg.verdict == "VIOLATES_CONDITIONAL_CHAIN_RULE"

    # Stale checkout flag MUST be blocked in evaluate_finding_against_program_schema
    v_stale = evaluate_finding_against_program_schema(
        schema,
        {
            "title": "SQL injection in checkout",
            "cwe": "CWE-89",
            "severity": "high",
            "target_synced_to_latest_upstream": False,
        },
    )
    assert v_stale.allowed is False
    assert v_stale.verdict == "STALE_CHECKOUT_PER_PROGRAM_SCHEMA"


def test_cidr_url_path_prefix_canonical_merge_and_domain_only_repo_rejection(tmp_path: Path) -> None:
    schema = build_program_scope_schema(
        "netprog",
        structured_scopes=[
            {"asset_identifier": "203.0.113.0/24", "asset_type": "CIDR", "eligible_for_submission": True},
            {"asset_identifier": "https://example.com/api/", "asset_type": "URL", "eligible_for_submission": True},
            {"asset_identifier": "https://example.com/admin/", "asset_type": "URL", "eligible_for_submission": False},
        ],
        dry_run=True,
    )
    assert evaluate_target_against_program_schema(schema, host="203.0.113.42", mode="live").allowed is True
    assert evaluate_target_against_program_schema(schema, host="203.0.114.42", mode="live").allowed is False
    assert evaluate_target_against_program_schema(schema, target_url="https://example.com/api/v1/users", mode="live").allowed is True
    assert evaluate_target_against_program_schema(schema, target_url="https://example.com/admin/panel", mode="live").allowed is False
    assert evaluate_target_against_program_schema(schema, target_url="https://example.com/api-docs", mode="live").allowed is False

    # Merge pruning: OOS bare slug `acme/legacy` must prune cached `https://github.com/acme/legacy`
    rep_dir = tmp_path / "merge_reports"
    build_or_load_program_scope_schema(
        "acme_merge",
        structured_scopes=[
            {"asset_identifier": "https://github.com/acme/legacy", "asset_type": "SOURCE_CODE", "eligible_for_submission": True},
            {"asset_identifier": "https://github.com/acme/core", "asset_type": "SOURCE_CODE", "eligible_for_submission": True},
        ],
        reports_dir=rep_dir,
        dry_run=False,
        persist=True,
    )
    merged = build_or_load_program_scope_schema(
        "acme_merge",
        structured_scopes=[
            {"asset_identifier": "acme/legacy", "asset_type": "SOURCE_CODE", "eligible_for_submission": False},
        ],
        reports_dir=rep_dir,
        dry_run=False,
        persist=True,
    )
    assert all("acme/legacy" not in r.lower() for r in merged.in_scope_repos)
    assert evaluate_target_against_program_schema(merged, target_repo="https://github.com/acme/legacy").allowed is False
    assert evaluate_target_against_program_schema(merged, target_repo="acme/core").allowed is True

    # Domain-only scope MUST reject an unrelated local git repository
    domain_schema = build_program_scope_schema(
        "okg_domains",
        structured_scopes=[
            {"asset_identifier": "*.okg.com", "asset_type": "WILDCARD", "eligible_for_submission": True},
        ],
        dry_run=True,
    )
    unrelated_repo = tmp_path / "unrelated_repo"
    (unrelated_repo / ".git").mkdir(parents=True)
    (unrelated_repo / ".git" / "config").write_text(
        '[remote "origin"]\n\turl = https://github.com/random/unrelated.git\n',
        encoding="utf-8",
    )
    chk_unrelated = evaluate_target_against_program_schema(domain_schema, repo_path=unrelated_repo)
    assert chk_unrelated.allowed is False
    assert chk_unrelated.status == "blocked_unmatched_scope_asset"


def test_cli_non_dry_run_and_fail_closed_missing_inputs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("RFCHUNT_OFFLINE", "1")
    monkeypatch.setenv("RFCHUNT_DISABLE_AUTOHUNT_RESUME", "1")

    # Non-dry-run CLI invocation must NOT crash with unpack TypeError and must persist schema
    out_dir = tmp_path / "cli_out"
    rc = main_swarm(["program-schema", "--hackerone-program", "shopify", "--output-dir", str(out_dir), "--json"])
    assert rc is None or rc == 0
    captured = json.loads(capsys.readouterr().out)
    assert captured["status"] == "schema_parsed"
    assert Path(captured["schema_path"]).is_file()

    # Missing explicit policy-scopes file MUST fail closed (FileNotFoundError)
    bad_args = parse_swarm_arguments(
        [
            "program-schema",
            "--hackerone-program",
            "okg",
            "--program-policy-scopes-file",
            str(tmp_path / "does_not_exist.html"),
            "--dry-run",
            "--json",
        ]
    )
    with pytest.raises(FileNotFoundError):
        cmd_program_schema(bad_args)

    # Nonexistent --folder MUST fail closed in pre_test_check
    missing_folder_args = parse_swarm_arguments(
        [
            "program-schema",
            "--hackerone-program",
            "okg",
            "--folder",
            str(tmp_path / "no_such_repo_dir"),
            "--dry-run",
            "--json",
        ]
    )
    res_missing = cmd_program_schema(missing_folder_args)
    assert res_missing["target_check"]["allowed"] is False
    assert res_missing["target_check"]["status"] == "blocked_missing_target_path"

    # MCP evaluate_program_scope_schema MUST also fail closed on nonexistent folder and support policy_scopes_path
    scopes_file = tmp_path / "okg_scopes.md"
    scopes_file.write_text("## In Scope\n| Asset | Type |\n| --- | --- |\n| api.okg.com | URL |\n", encoding="utf-8")
    srv = TerminatorMCPServer(db_path=str(tmp_path / "mcp_missing.db"))
    try:
        ev_missing = srv._execute_tool(
            "evaluate_program_scope_schema",
            {
                "program_handle": "okg",
                "folder": str(tmp_path / "missing_mcp_folder"),
                "policy_scopes_path": str(scopes_file),
                "reports_dir": str(tmp_path / "mcp_rep"),
                "dry_run": True,
            },
        )
        assert ev_missing["pre_test_check"]["allowed"] is False
        assert ev_missing["pre_test_check"]["status"] == "blocked_missing_target_path"
        assert ev_missing["schema_summary"]["in_scope_assets_count"] == 1
    finally:
        srv.close()
