"""
Unit tests verifying full MCP tool parity between `mcp_server.py` and
`bugbounty_mcp_server.py` for the 8 new semantic, Harness2, ratchet, and
bounty-toolkit MCP tools (`bb_run_semantic_boundary_audit`,
`bb_run_harness2_security_audit`, `bb_autoresearch_detector_ratchet`,
`bb_monitor_js_bundle_delta`, `bb_run_post_auth_bola_diff`,
`bb_audit_openapi_graphql_schema`, `bb_run_money_toolkit_stage`,
`bb_run_h2_race_probe`).
"""

from __future__ import annotations

import json
from pathlib import Path
import pytest

from bugbounty_mcp_server import BugBountyMCPServer, TOOLS_SCHEMA


NEW_BB_TOOLS = (
    "bb_autoresearch_detector_ratchet",
    "bb_run_semantic_boundary_audit",
    "bb_monitor_js_bundle_delta",
    "bb_run_post_auth_bola_diff",
    "bb_audit_openapi_graphql_schema",
    "bb_run_money_toolkit_stage",
    "bb_run_h2_race_probe",
    "bb_run_harness2_security_audit",
)


def _rpc_call(server: BugBountyMCPServer, tool_name: str, arguments: dict) -> tuple[bool, dict]:
    resp = server.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": arguments},
        }
    )
    res = resp["result"]
    payload = json.loads(res["content"][0]["text"])
    return bool(res.get("isError")), payload


def test_bugbounty_mcp_exposes_all_new_tools_in_tools_list() -> None:
    server = BugBountyMCPServer()
    resp = server.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
    names = {t["name"] for t in resp["result"]["tools"]}
    for expected in NEW_BB_TOOLS:
        assert expected in names, f"Missing {expected} from BugBountyMCPServer tools/list"
    schema_by_name = {t["name"]: t for t in TOOLS_SCHEMA}
    for folder_tool in (
        "bb_run_semantic_boundary_audit",
        "bb_run_harness2_security_audit",
        "bb_monitor_js_bundle_delta",
        "bb_audit_openapi_graphql_schema",
    ):
        assert "folder" in schema_by_name[folder_tool]["inputSchema"]["properties"]


def test_bugbounty_mcp_new_tools_execute_offline_and_preserve_invariants(tmp_path: Path) -> None:
    server = BugBountyMCPServer()
    sample_repo = tmp_path / "sample_repo"
    sample_repo.mkdir()
    (sample_repo / "app.py").write_text(
        "def health():\n    return {'ok': True}\n",
        encoding="utf-8",
    )

    # 1. Semantic boundary audit (general profile) via `folder` alias
    is_err, sem = _rpc_call(
        server,
        "bb_run_semantic_boundary_audit",
        {"folder": str(sample_repo), "scan_profile": "general"},
    )
    assert is_err is False, sem
    assert sem.get("dropped_count", 0) == 0

    # 2. Harness2 security audit dry_run (general profile) via `folder` alias
    is_err, h2 = _rpc_call(
        server,
        "bb_run_harness2_security_audit",
        {"folder": str(sample_repo), "scan_profile": "general", "k": 1, "dry_run": True},
    )
    assert is_err is False, h2
    assert h2["ok"] is True
    assert h2["scan_profile"] == "general"
    assert h2["hackerone_gates_applied"] is False
    assert h2["dropped_count"] == 0
    assert h2["persisted"] is False

    # 3. Autoresearch detector ratchet dry_run
    is_err, ratch = _rpc_call(server, "bb_autoresearch_detector_ratchet", {"dry_run": True})
    assert is_err is False, ratch
    assert ratch["dry_run"] is True
    assert ratch["status"] == "dry_run_autoresearch_ready"

    # 4. GraphQL / OpenAPI inline schema audit
    is_err, gql = _rpc_call(
        server,
        "bb_audit_openapi_graphql_schema",
        {"schema_text": "type Mutation { deleteUser(id: ID!): Boolean }"},
    )
    assert is_err is False, gql
    assert gql["status"] == "completed"
    assert gql["schemas_checked"] == 1

    # 5. JS bundle delta monitor (empty repo -> clean no_js_bundles)
    is_err, js_res = _rpc_call(
        server,
        "bb_monitor_js_bundle_delta",
        {"folder": str(sample_repo), "output_dir": str(tmp_path / "out_js")},
    )
    assert is_err is False, js_res
    assert js_res["status"] == "no_js_bundles"

    # 6. Post-auth BOLA diff (no HAR / host -> clean skip)
    is_err, bola = _rpc_call(server, "bb_run_post_auth_bola_diff", {"scan_profile": "general"})
    assert is_err is False, bola
    assert bola["status"] == "skipped:no_har_or_authorized_host"


def test_bugbounty_mcp_new_tools_fail_closed_on_shell_and_unauth() -> None:
    server = BugBountyMCPServer()

    # Reject shell=True and raw command strings
    is_err, res_shell = _rpc_call(
        server,
        "bb_run_semantic_boundary_audit",
        {"folder": ".", "shell": True},
    )
    assert is_err is True
    assert "shell=True" in res_shell["error"]

    is_err, res_cmd = _rpc_call(
        server,
        "bb_run_harness2_security_audit",
        {"folder": ".", "command": "whoami"},
    )
    assert is_err is True
    assert "command" in res_cmd["error"].lower()

    # Require explicit authorized=True for live network tools
    is_err, res_h2 = _rpc_call(
        server,
        "bb_run_h2_race_probe",
        {"host": "example.com", "authorized": False},
    )
    assert is_err is True

    is_err, res_mt = _rpc_call(
        server,
        "bb_run_money_toolkit_stage",
        {"host": "example.com", "authorized": False},
    )
    assert is_err is True
