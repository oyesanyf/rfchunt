"""
Zero-Mock Tests for M4:
  - JSBundleDeltaMonitor (SQLite snapshots, beautifier, .map symbols, net-new deltas only, fail-safe error preservation)
  - CloudDanglingAssetChecker (strict --authorized + SSRF/RFC1918/metadata blocks, passive CNAME takeover & public bucket checks)
  - TwoAccountAuthzDiffer & HarThreatHunter (optional auth_profiles=None HAR-only diff, real loopback 3-trial BOLA,
    method mutation, BOPLA, semantic_json_diff soft-404/timestamp/public-catalog filtering, PHI scrubbing & amplification)
  - GraphQLSchemaAuthAuditor & OpenAPI BOPLA/tenant-scope auditing (.graphql/.gql, SDL, embedded JS/TS, introspection JSON,
    line/line_number & summary/description normalization)
"""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import threading
from typing import Any, Dict, List

import pytest

from engine.api_jwt_sdjwt_auditor import (
    _SPEC_EXTS,
    GraphQLSchemaAuthAuditor,
    audit_api_and_jwt,
    audit_graphql_schema,
)
from engine.execution_policy import ExecutionPolicy
from engine.h2_live_authz import TwoAccountAuthzDiffer, semantic_json_diff
from engine.har_threat_hunter import HarThreatHunter
from engine.ml_diff_and_recon_ranker import (
    CloudDanglingAssetChecker,
    JSBundleDeltaMonitor,
    beautify_js_bundle,
)
from engine.request_hygiene import TokenBucketRateLimiter
from engine.session_loader import AuthProfile


@pytest.fixture(autouse=True)
def _offline_env(monkeypatch: pytest.MonkeyPatch) -> None:
    ExecutionPolicy.reset_instance()
    monkeypatch.setenv("RFCHUNT_OFFLINE", "1")
    monkeypatch.setenv("CI", "true")
    yield
    ExecutionPolicy.reset_instance()


# ---------------------------------------------------------------------------
# 1. JSBundleDeltaMonitor Tests
# ---------------------------------------------------------------------------


def test_js_bundle_delta_monitor_emits_net_new_deltas_only_and_preserves_on_error(tmp_path: Path) -> None:
    db_path = tmp_path / "js_delta.sqlite3"
    monitor = JSBundleDeltaMonitor(db_path=db_path)

    minified_v1 = (
        'function boot(){var a="/api/v1/profile";const flag=isFeatureEnabled("dark_mode");'
        'const placeholder="AKIAIOSFODNN7EXAMPLE";return fetch(a);}'
    )
    beautified = beautify_js_bundle(minified_v1)
    assert len(beautified) >= 4

    # Baseline observation (with ?v=1 cache buster)
    res_base = monitor.observe_bundle(
        "https://app.acme.example/static/main.js?v=1",
        minified_v1,
        program_handle="acme_prog",
    )
    assert res_base["status"] == "baseline_recorded"
    assert res_base["is_baseline"] is True
    assert res_base["findings_count"] == 0
    assert res_base["baseline_summary"]["endpoints"] >= 1
    assert res_base["baseline_summary"]["feature_flags"] >= 1
    assert res_base["baseline_summary"]["secrets"] == 0  # placeholder ignored

    # Identical content with ?v=2 normalizes to same bundle_key -> 0 findings
    res_same = monitor.observe_bundle(
        "https://app.acme.example/static/main.js?v=2",
        minified_v1,
        program_handle="acme_prog",
    )
    assert res_same["status"] == "unchanged"
    assert res_same["findings_count"] == 0

    # Simulate fetch error (HTTP 502) and HTML error page -> MUST preserve valid v1 snapshot
    res_err_http = monitor.observe_bundle(
        "https://app.acme.example/static/main.js?v=3",
        None,
        program_handle="acme_prog",
        status_code=502,
    )
    assert res_err_http["status"] == "preserved_prior_snapshot_on_error"
    assert res_err_http["snapshot_preserved"] is True

    res_err_html = monitor.observe_bundle(
        "https://app.acme.example/static/main.js?v=3",
        "<!doctype html><html><body>502 Bad Gateway</body></html>",
        program_handle="acme_prog",
    )
    assert res_err_html["status"] == "preserved_prior_snapshot_on_error"
    assert res_err_html["snapshot_preserved"] is True

    snap_after_err = monitor.get_snapshot("https://app.acme.example/static/main.js", program_handle="acme_prog")
    assert snap_after_err is not None
    assert snap_after_err["structural_hash"] == res_base["structural_hash"]

    # v2 introduces net-new admin endpoint, GraphQL mutation, feature flag, real secret, and .map symbols
    dyn_gh_tok = "ghp_" + "ZxCvBnMaSdFgHjKlQwErTyUiOp1234567890"
    v2_js = (
        minified_v1
        + 'const ep2="/api/v2/admin/billing";'
        + 'const q=`mutation UpdateBillingPlan($id: ID!) { updatePlan(id: $id) { ok } }`;'
        + 'if(featureFlags.enable_sso_bypass_beta){console.log(1);}'
        + f'const service_token="{dyn_gh_tok}";'
    )
    smap = json.dumps(
        {
            "version": 3,
            "sources": ["src/billing_admin.ts"],
            "names": ["updateBillingPlan", "bypassGuard"],
            "mappings": "AAAA",
        }
    )

    res_v2 = monitor.observe_bundle(
        "https://app.acme.example/static/main.js?v=4",
        v2_js,
        program_handle="acme_prog",
        sourcemap_content=smap,
    )
    assert res_v2["status"] == "delta_detected"
    rule_ids = {f["rule_id"] for f in res_v2["findings"]}
    assert "JS-DELTA-ENDPOINT-001" in rule_ids
    assert "JS-DELTA-GRAPHQL-002" in rule_ids
    assert "JS-DELTA-FLAG-003" in rule_ids
    assert "JS-DELTA-SECRET-004" in rule_ids
    assert "JS-DELTA-SOURCEMAP-005" in rule_ids

    # Baseline endpoint `/api/v1/profile` and baseline flag `dark_mode` must NOT be re-emitted
    assert "/api/v1/profile" not in res_v2["deltas"]["new_endpoints"]
    assert "dark_mode" not in res_v2["deltas"]["new_feature_flags"]
    assert "/api/v2/admin/billing" in res_v2["deltas"]["new_endpoints"]
    assert "mutation:UpdateBillingPlan" in res_v2["deltas"]["new_graphql_ops"]
    assert "enable_sso_bypass_beta" in res_v2["deltas"]["new_feature_flags"]

    # Raw secret must NEVER appear in serialized findings or SQLite snapshot
    serialized = json.dumps(res_v2)
    assert dyn_gh_tok not in serialized
    snap_v2 = monitor.get_snapshot("https://app.acme.example/static/main.js", program_handle="acme_prog")
    assert dyn_gh_tok not in json.dumps(snap_v2)

    monitor.close()


# ---------------------------------------------------------------------------
# 2. CloudDanglingAssetChecker Tests
# ---------------------------------------------------------------------------


def test_cloud_dangling_asset_checker_auth_ssrf_and_takeover_detection() -> None:
    # Unauthorized must fail closed
    unauth_checker = CloudDanglingAssetChecker(authorized=False)
    with pytest.raises(PermissionError):
        unauth_checker.check_assets(["cdn.acme.example"])

    auth_checker = CloudDanglingAssetChecker(
        authorized=True,
        allow_network=False,
        cname_resolver=lambda h: (
            {"cname": "old-bucket.s3.amazonaws.com", "nxdomain": False}
            if h == "assets.acme.example"
            else (
                {"cname": "169.254.169.254", "resolved_ips": ["169.254.169.254"]}
                if h == "rebind.acme.example"
                else {"cname": "safe-cdn.edge.example", "resolved_ips": ["93.184.216.34"]}
            )
        ),
        http_probe_fn=lambda h: (
            {"status_code": 404, "body": "<Error><Code>NoSuchBucket</Code></Error>"}
            if h == "assets.acme.example"
            else {"status_code": 200, "body": "ok"}
        ),
    )

    # SSRF / RFC1918 / metadata / loopback strictly blocked even with authorized=True
    for bad_host in ("169.254.169.254", "10.0.0.5", "192.168.1.10", "127.0.0.1", "localhost", "db.internal"):
        with pytest.raises(PermissionError):
            auth_checker.check_assets([bad_host])

    # CNAME pointing to metadata IP also blocked
    with pytest.raises(PermissionError):
        auth_checker.check_assets(["rebind.acme.example"])

    # Valid dangling S3 CNAME + healthy host + public bucket listing via passive records
    res = auth_checker.check_assets(
        ["assets.acme.example", "www.acme.example", "openbucket.acme.example"],
        passive_records={
            "openbucket.acme.example": {
                "cname": "public-dump.s3.amazonaws.com",
                "http_status": 200,
                "body_preview": "<ListBucketResult><Name>public-dump</Name></ListBucketResult>",
            }
        },
    )
    assert res["checked_count"] == 3
    rule_ids = {f["rule_id"] for f in res["findings"]}
    assert "CLOUD-DANGLING-CNAME-001" in rule_ids
    assert "CLOUD-PUBLIC-BUCKET-002" in rule_ids
    by_host = {c["host"]: c for c in res["checked_assets"]}
    assert by_host["assets.acme.example"]["status"] == "dangling_takeover_risk"
    assert by_host["www.acme.example"]["status"] == "healthy"
    assert by_host["openbucket.acme.example"]["status"] == "public_bucket_listing"


# ---------------------------------------------------------------------------
# 3. Post-Auth Differential BOLA/IDOR, Method Mutation, BOPLA & Semantic JSON Diff
# ---------------------------------------------------------------------------


def test_semantic_json_diff_filters_soft404_timestamps_and_public_catalogs() -> None:
    # 1. Soft-404 HTML must NOT trigger BOLA
    soft404 = semantic_json_diff(
        "<!doctype html><html><title>404 Not Found</title><body>Page not found</body></html>",
        "<!doctype html><html><title>404 Not Found</title><body>Page not found</body></html>",
    )
    assert soft404["is_soft_404_html"] is True
    assert soft404["cross_account_leak_likely"] is False

    # 2. Shared public catalog identical for Unauth, Role A, and Role B must NOT trigger BOLA
    catalog = json.dumps({"items": [{"id": 10, "sku": "PRO-1", "price": 99}], "timestamp": "2026-12-10T01:00:00Z"})
    catalog_b = json.dumps({"items": [{"id": 10, "sku": "PRO-1", "price": 99}], "timestamp": "2026-12-10T01:00:05Z"})
    pub_diff = semantic_json_diff(catalog, catalog_b, body_unauth=catalog)
    assert pub_diff["is_shared_public_catalog"] is True
    assert pub_diff["cross_account_leak_likely"] is False

    # 3. Real cross-account private JSON leak (only differing by request_id/timestamp) MUST trigger
    priv_a = json.dumps(
        {
            "account_id": "acct_9901",
            "owner": "alice@corp.test",
            "billing_plan": "enterprise",
            "request_id": "req-111",
        }
    )
    priv_b = json.dumps(
        {
            "account_id": "acct_9901",
            "owner": "alice@corp.test",
            "billing_plan": "enterprise",
            "request_id": "req-222",
        }
    )
    priv_diff = semantic_json_diff(priv_a, priv_b, body_unauth="")
    assert priv_diff["is_json"] is True
    assert priv_diff["schema_jaccard"] == 1.0
    assert "account_id=acct_9901" in priv_diff["overlapping_record_ids"]
    assert priv_diff["cross_account_leak_likely"] is True


def test_two_account_authz_differ_har_only_without_profiles() -> None:
    # auth_profiles=None MUST work offline for HAR-only differential BOLA, method override, and BOPLA
    differ = TwoAccountAuthzDiffer(auth_profiles=None)
    raw_ssn = "123-45-6789"
    har_doc: Dict[str, Any] = {
        "log": {
            "version": "1.2",
            "entries": [
                # Role A accesses private record containing SSN
                {
                    "request": {
                        "method": "GET",
                        "url": "https://api.acme.example/api/v1/patients/42",
                        "headers": [{"name": "Authorization", "value": "Bearer token_role_a_secret"}],
                    },
                    "response": {
                        "status": 200,
                        "content": {
                            "mimeType": "application/json",
                            "text": json.dumps({"patient_id": 42, "name": "Alice Patient", "ssn": raw_ssn}),
                        },
                    },
                },
                # Role B receives Role A's exact private record (BOLA + PHI!)
                {
                    "request": {
                        "method": "GET",
                        "url": "https://api.acme.example/api/v1/patients/42",
                        "headers": [{"name": "Authorization", "value": "Bearer token_role_b_secret"}],
                    },
                    "response": {
                        "status": 200,
                        "content": {
                            "mimeType": "application/json",
                            "text": json.dumps({"patient_id": 42, "name": "Alice Patient", "ssn": raw_ssn}),
                        },
                    },
                },
                # Unauth blocked
                {
                    "request": {"method": "GET", "url": "https://api.acme.example/api/v1/patients/42", "headers": []},
                    "response": {"status": 403, "content": {"mimeType": "application/json", "text": '{"error":"forbidden"}'}},
                },
                # Public catalog (same across Role A, Role B, Unauth -> zero BOLA FP)
                {
                    "request": {
                        "method": "GET",
                        "url": "https://api.acme.example/api/v1/catalog",
                        "headers": [{"name": "Authorization", "value": "Bearer token_role_a_secret"}],
                    },
                    "response": {"status": 200, "content": {"mimeType": "application/json", "text": '{"items":[{"id":1,"name":"Widget"}]}'}},
                },
                {
                    "request": {
                        "method": "GET",
                        "url": "https://api.acme.example/api/v1/catalog",
                        "headers": [{"name": "Authorization", "value": "Bearer token_role_b_secret"}],
                    },
                    "response": {"status": 200, "content": {"mimeType": "application/json", "text": '{"items":[{"id":1,"name":"Widget"}]}'}},
                },
                {
                    "request": {"method": "GET", "url": "https://api.acme.example/api/v1/catalog", "headers": []},
                    "response": {"status": 200, "content": {"mimeType": "application/json", "text": '{"items":[{"id":1,"name":"Widget"}]}'}},
                },
                # HTTP Method Override BFLA
                {
                    "request": {
                        "method": "POST",
                        "url": "https://api.acme.example/api/v1/orders/99",
                        "headers": [
                            {"name": "Authorization", "value": "Bearer token_role_b_secret"},
                            {"name": "X-HTTP-Method-Override", "value": "DELETE"},
                        ],
                    },
                    "response": {"status": 200, "content": {"mimeType": "application/json", "text": '{"deleted": true}'}},
                },
                # BOPLA / Mass Assignment
                {
                    "request": {
                        "method": "PATCH",
                        "url": "https://api.acme.example/api/v1/users/me",
                        "headers": [{"name": "Authorization", "value": "Bearer token_role_b_secret"}],
                        "postData": {"mimeType": "application/json", "text": '{"display_name":"Bob","role":"admin","is_admin":true}'},
                    },
                    "response": {
                        "status": 200,
                        "content": {"mimeType": "application/json", "text": '{"display_name":"Bob","role":"admin","is_admin":true}'},
                    },
                },
            ],
        }
    }

    res = differ.analyze_har_and_replay(har_doc, allow_live_replay=False)
    assert res["status"] == "completed"
    assert res["mode"] == "har_offline_diff"
    assert res["draft_only"] is True
    rule_ids = [f["rule_id"] for f in res["findings"]]
    assert any(r.startswith("AUTHZ-HAR-BOLA-") for r in rule_ids)
    assert any(r.startswith("AUTHZ-METHOD-OVERRIDE-") for r in rule_ids)
    assert any(r.startswith("AUTHZ-BOPLA-") for r in rule_ids)
    # Public catalog must NOT be flagged
    assert not any(f.get("route") == "/api/v1/catalog" for f in res["findings"])
    # Raw SSN must be scrubbed from quotes and entire serialized result
    assert raw_ssn not in json.dumps(res)


def test_two_account_authz_differ_live_loopback_3trial_replay_and_phi_scrubbing() -> None:
    raw_ssn = "234-56-7890"
    raw_api_secret = "sk-" + "live_secret_value_9988776655443322"

    class _AuthzTestHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            auth = self.headers.get("Authorization", "")
            if self.path == "/api/v1/records/1":
                if auth in ("Bearer tok_alice", "Bearer tok_bob"):
                    body = json.dumps(
                        {
                            "record_id": "rec-1",
                            "patient": "Jane Roe",
                            "ssn": raw_ssn,
                            "api_key": raw_api_secret,
                        }
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(401)
                self.end_headers()
                self.wfile.write(b'{"error":"unauthorized"}')
                return
            if self.path == "/api/v1/admin/action":
                self.send_response(403)
                self.end_headers()
                self.wfile.write(b'{"error":"forbidden"}')
                return
            self.send_response(404)
            self.end_headers()

        def do_PATCH(self) -> None:
            length = int(self.headers.get("Content-Length", "0") or 0)
            raw_body = self.rfile.read(length) if length > 0 else b"{}"
            if self.path == "/api/v1/admin/action":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"mutated": true}')
                return
            if self.path == "/api/v1/users/me":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(raw_body)
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self) -> None:
            self.send_response(405)
            self.end_headers()

        def do_PUT(self) -> None:
            self.send_response(405)
            self.end_headers()

        def do_DELETE(self) -> None:
            self.send_response(405)
            self.end_headers()

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _AuthzTestHandler)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        profiles = {
            "alice": AuthProfile(name="alice", role="admin", bearer_token="tok_alice"),
            "bob": AuthProfile(name="bob", role="end_user", bearer_token="tok_bob"),
        }
        # Unauthorized external live replay must fail closed
        unauth_ext = TwoAccountAuthzDiffer(
            host="api.acme.example",
            port=443,
            auth_profiles=profiles,
            endpoints=["/api/v1/records/1"],
            authorized=False,
        )
        with pytest.raises(PermissionError):
            unauth_ext.run_differential_replay(trials=3)

        # analyze_har_and_replay(..., allow_live_replay=True) requires explicit authorized=True even on loopback
        unauth_differ = TwoAccountAuthzDiffer(
            host="127.0.0.1",
            port=port,
            auth_profiles=profiles,
            endpoints=["/api/v1/records/1"],
            authorized=False,
        )
        with pytest.raises(PermissionError):
            unauth_differ.analyze_har_and_replay({"log": {"entries": []}}, allow_live_replay=True)

        # Authorized 3-trial live differential + method mutation + BOPLA replay
        limiter = TokenBucketRateLimiter(max_rps=100.0)
        differ = TwoAccountAuthzDiffer(
            host="127.0.0.1",
            port=port,
            auth_profiles=profiles,
            endpoints=["/api/v1/records/1", "/api/v1/admin/action", "/api/v1/users/me"],
            authorized=True,
            rate_limiter=limiter,
            draft_only=True,
        )
        har_seed = {
            "log": {
                "version": "1.2",
                "entries": [
                    {"request": {"method": "GET", "url": f"http://127.0.0.1:{port}/api/v1/records/1", "headers": []}, "response": {"status": 401, "content": {"text": ""}}},
                    {"request": {"method": "GET", "url": f"http://127.0.0.1:{port}/api/v1/admin/action", "headers": []}, "response": {"status": 403, "content": {"text": ""}}},
                    {"request": {"method": "GET", "url": f"http://127.0.0.1:{port}/api/v1/users/me", "headers": []}, "response": {"status": 200, "content": {"text": "{}"}}},
                ],
            }
        }
        res = differ.analyze_har_and_replay(har_seed, allow_live_replay=True, trials=3)
        assert res["draft_only"] is True
        assert limiter.acquisitions >= 9

        rule_ids = [f["rule_id"] for f in res["findings"]]
        assert any(r.startswith("AUTHZ-IDOR-") for r in rule_ids)
        assert "AUTHZ-LIVE-METHOD-MUTATION-PATCH" in rule_ids
        assert "AUTHZ-LIVE-BOPLA-001" in rule_ids

        idor_f = next(f for f in res["findings"] if f["rule_id"].startswith("AUTHZ-IDOR-"))
        assert idor_f["epistemic_status"] == "PROVEN_RUNTIME"
        assert idor_f["poe_level"] == 3
        # Raw SSN and API key MUST be scrubbed from quotes and output
        dumped = json.dumps(res)
        assert raw_ssn not in dumped
        assert raw_api_secret not in dumped
    finally:
        srv.shutdown()
        srv.server_close()


def test_har_threat_hunter_phi_detection_and_zero_leakage() -> None:
    raw_ssn = "345-67-8901"
    har_doc = {
        "log": {
            "version": "1.2",
            "entries": [
                {
                    "request": {"method": "GET", "url": "https://ehr.test.local/api/patient/7", "headers": []},
                    "response": {
                        "status": 200,
                        "headers": [{"name": "Content-Type", "value": "application/json"}],
                        "content": {
                            "mimeType": "application/json",
                            "text": json.dumps({"patient_name": "John Doe", "ssn": raw_ssn, "diagnosis": "E11.9"}),
                        },
                    },
                }
            ],
        }
    }
    hunter = HarThreatHunter(scan_profile="general", enable_rea=False)
    res = hunter.analyze_har_dict(har_doc, write_reports=False)
    assert res["accounting_proof"]["dropped_count"] == 0
    assert any(f["rule_id"] == "HAR-PHI-EXPOSURE" for f in res["findings"])
    assert raw_ssn not in json.dumps(res)


# ---------------------------------------------------------------------------
# 4. GraphQL & OpenAPI Schema Authorization Auditor Tests
# ---------------------------------------------------------------------------


def test_graphql_schema_auditor_sdl_embedded_introspection_and_hardened_zero_fp(tmp_path: Path) -> None:
    assert ".graphql" in _SPEC_EXTS
    assert ".gql" in _SPEC_EXTS

    # A. Vulnerable GraphQL SDL (.graphql)
    vuln_sdl = """
type User {
  id: ID!
  email: String!
  passwordHash: String!
  ssn: String
  orders: [Order!]!
}

type Order {
  id: ID!
  items: [OrderItem!]!
}

type OrderItem {
  id: ID!
  owner: User!
}

type Query {
  health: String!
  user(userId: ID!): User
  adminAuditLogs(tenantId: ID!): [String!]!
}

type Mutation {
  deleteUser(id: ID!): Boolean!
  updateBilling(orgId: ID!, plan: String!): Boolean!
}
"""
    gql_path = tmp_path / "schema.graphql"
    gql_path.write_text(vuln_sdl, encoding="utf-8")

    # Run via audit_api_and_jwt (proving _SPEC_EXTS integration)
    repo_findings = audit_api_and_jwt(tmp_path)
    gql_rules = {f["rule_id"] for f in repo_findings}
    assert "GRAPHQL-AUTH-MISSING-001" in gql_rules
    assert "GRAPHQL-IDOR-PARAM-002" in gql_rules
    assert "GRAPHQL-FIELD-LEAK-003" in gql_rules
    assert "GRAPHQL-DOS-BATCH-DEPTH-004" in gql_rules

    # Verify normalized line/line_number & summary/description keys on every finding
    for f in repo_findings:
        assert "line" in f and "line_number" in f and f["line"] == f["line_number"]
        assert "summary" in f and "description" in f and f["summary"] == f["description"]

    # B. Embedded JS/TS GraphQL schema + batching server config
    ts_code = """
import { ApolloServer } from "@apollo/server";
const typeDefs = gql`
  type Account {
    id: ID!
    apiSecret: String!
  }
  type Mutation {
    promoteUser(userId: ID!): Boolean!
  }
`;
const server = new ApolloServer({ typeDefs, allowBatchedHttpRequests: true });
"""
    emb_findings = audit_graphql_schema(ts_code, file_path="server.ts")
    emb_rules = {f["rule_id"] for f in emb_findings}
    assert "GRAPHQL-AUTH-MISSING-001" in emb_rules
    assert "GRAPHQL-IDOR-PARAM-002" in emb_rules
    assert "GRAPHQL-FIELD-LEAK-003" in emb_rules
    assert "GRAPHQL-DOS-BATCH-DEPTH-004" in emb_rules

    # C. Introspection JSON
    introspection = {
        "__schema": {
            "queryType": {"name": "Query"},
            "mutationType": {"name": "Mutation"},
            "types": [
                {
                    "kind": "OBJECT",
                    "name": "Query",
                    "fields": [
                        {
                            "name": "userAccount",
                            "args": [{"name": "accountId"}],
                            "type": {"kind": "OBJECT", "name": "UserAccount"},
                        }
                    ],
                },
                {
                    "kind": "OBJECT",
                    "name": "Mutation",
                    "fields": [
                        {
                            "name": "setAdminRole",
                            "args": [{"name": "userId"}],
                            "type": {"kind": "SCALAR", "name": "Boolean"},
                        }
                    ],
                },
                {
                    "kind": "OBJECT",
                    "name": "UserAccount",
                    "fields": [
                        {"name": "id", "type": {"kind": "SCALAR", "name": "ID"}},
                        {"name": "passwordHash", "type": {"kind": "SCALAR", "name": "String"}},
                    ],
                },
            ],
        }
    }
    intro_findings = audit_graphql_schema(introspection, file_path="introspection.json")
    intro_rules = {f["rule_id"] for f in intro_findings}
    assert "GRAPHQL-AUTH-MISSING-001" in intro_rules
    assert "GRAPHQL-IDOR-PARAM-002" in intro_rules
    assert "GRAPHQL-FIELD-LEAK-003" in intro_rules

    # D. Hardened GraphQL SDL + depthLimit server -> ZERO findings
    hardened_sdl = """
type PublicUser {
  id: ID!
  displayName: String!
  passwordHash: String! @redact
}

type Query {
  health: String!
  user(id: ID!): PublicUser @auth @owner
}

type Mutation @auth {
  updateProfile(id: ID!, displayName: String!): PublicUser @owner
}
"""
    assert audit_graphql_schema(hardened_sdl, file_path="hardened.gql") == []

    hardened_ts = """
const server = new ApolloServer({
  typeDefs,
  validationRules: [depthLimit(5)],
});
"""
    assert GraphQLSchemaAuthAuditor().audit_embedded_code("safe_server.ts", hardened_ts) == []


def test_openapi_bopla_and_sibling_tenant_scope_auditing(tmp_path: Path) -> None:
    vuln_spec = {
        "openapi": "3.0.3",
        "info": {"title": "Tenant API", "version": "1.0.0"},
        "security": [{"bearerAuth": []}],
        "components": {
            "schemas": {
                "UserPatch": {
                    "type": "object",
                    "additionalProperties": True,
                    "properties": {
                        "displayName": {"type": "string"},
                        "is_admin": {"type": "boolean"},
                        "role": {"type": "string"},
                    },
                }
            }
        },
        "paths": {
            "/api/v1/projects": {
                "get": {
                    "parameters": [{"name": "tenant_id", "in": "query", "required": True, "schema": {"type": "string"}}],
                    "responses": {"200": {"description": "ok"}},
                }
            },
            "/api/v1/invoices": {
                "get": {
                    "parameters": [{"name": "tenant_id", "in": "query", "required": True, "schema": {"type": "string"}}],
                    "responses": {"200": {"description": "ok"}},
                }
            },
            "/api/v1/documents/{docId}": {
                "get": {
                    "parameters": [{"name": "docId", "in": "path", "required": True, "schema": {"type": "string"}}],
                    "responses": {"200": {"description": "ok"}},
                }
            },
            "/api/v1/users/me": {
                "patch": {
                    "parameters": [{"name": "tenant_id", "in": "query", "required": True, "schema": {"type": "string"}}],
                    "requestBody": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/UserPatch"}}}},
                    "responses": {"200": {"description": "ok"}},
                }
            },
        },
    }
    spec_file = tmp_path / "openapi.json"
    spec_file.write_text(json.dumps(vuln_spec, indent=2), encoding="utf-8")

    findings = audit_api_and_jwt(tmp_path)
    rules = {f["rule_id"] for f in findings}
    assert "OPENAPI-BOPLA-MASS-ASSIGN-008" in rules
    assert "OPENAPI-TENANT-SCOPE-MISSING-009" in rules

    missing_tenant = [f for f in findings if f["rule_id"] == "OPENAPI-TENANT-SCOPE-MISSING-009"]
    assert any(f["metadata"]["route"] == "/api/v1/documents/{docId}" for f in missing_tenant)

    # Hardened OpenAPI spec (readOnly: true, additionalProperties: false, consistent tenant_id) -> ZERO findings
    hardened_spec = {
        "openapi": "3.0.3",
        "info": {"title": "Hardened Tenant API", "version": "1.0.0"},
        "security": [{"bearerAuth": []}],
        "components": {
            "schemas": {
                "UserPatch": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "displayName": {"type": "string"},
                        "is_admin": {"type": "boolean", "readOnly": True},
                        "role": {"type": "string", "readOnly": True},
                    },
                }
            }
        },
        "paths": {
            "/api/v1/projects": {
                "get": {
                    "parameters": [{"name": "tenant_id", "in": "query", "required": True, "schema": {"type": "string"}}],
                    "responses": {"200": {"description": "ok"}},
                }
            },
            "/api/v1/invoices": {
                "get": {
                    "parameters": [{"name": "tenant_id", "in": "query", "required": True, "schema": {"type": "string"}}],
                    "responses": {"200": {"description": "ok"}},
                }
            },
            "/api/v1/users/me": {
                "patch": {
                    "parameters": [{"name": "tenant_id", "in": "query", "required": True, "schema": {"type": "string"}}],
                    "requestBody": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/UserPatch"}}}},
                    "responses": {"200": {"description": "ok"}},
                }
            },
        },
    }
    hard_dir = tmp_path / "hardened"
    hard_dir.mkdir()
    (hard_dir / "openapi.json").write_text(json.dumps(hardened_spec, indent=2), encoding="utf-8")
    assert audit_api_and_jwt(hard_dir) == []
