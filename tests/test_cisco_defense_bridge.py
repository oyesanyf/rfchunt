"""tests/test_cisco_defense_bridge.py"""
import pytest
from pathlib import Path
from engine.cisco_defense_bridge import CiscoDefenseBridge
from engine.tool_provisioner import ToolProvisioner
from engine.last30days_security_skills import Last30DaysSecuritySkillsEngine
from mcp_server import TerminatorMCPServer


def test_cisco_defense_bridge_availability():
    bridge = CiscoDefenseBridge()
    assert bridge.is_mcp_scanner_available() is True
    assert bridge.is_skill_scanner_available() is True
    assert bridge.mcp_scanner_bin is not None
    assert bridge.skill_scanner_bin is not None


def test_cisco_skill_scanner_execution(tmp_path: Path):
    bridge = CiscoDefenseBridge()
    skill_file = tmp_path / "SKILL.md"
    skill_file.write_text(
        "---\nname: test-skill\ndescription: Test skill for scanning\n---\n# Test\nSafe content",
        encoding="utf-8",
    )
    res = bridge.scan_agent_skill(tmp_path, policy="default")
    assert res["status"] == "completed"
    assert res["tool"] == "cisco-ai-skill-scanner"
    assert res.get("installed") is True
    assert res.get("policy_used") == "balanced"
    assert res.get("raw_stderr") is None
    assert "findings" in res
    assert "is_safe" in res


def test_cisco_mcp_scanner_static_execution():
    bridge = CiscoDefenseBridge()
    sample_tools = [
        {
            "name": "lookup_user",
            "description": "Look up user profile by id",
            "inputSchema": {
                "type": "object",
                "properties": {"user_id": {"type": "string"}},
                "required": ["user_id"],
            },
        }
    ]
    res = bridge.scan_mcp_server(sample_tools, mode="static")
    assert res["status"] == "completed"
    assert res.get("returncode") == 0
    assert res.get("installed") is True
    assert res["tool"] == "cisco-ai-mcp-scanner"
    assert "analyzers_used" in res
    results = res.get("results")
    assert isinstance(results, (dict, list))
    if isinstance(results, dict):
        assert isinstance(results.get("scan_results"), list)
        assert len(results["scan_results"]) >= 1


def test_cisco_mcp_scanner_static_empty_directory(tmp_path: Path):
    bridge = CiscoDefenseBridge()
    res = bridge.scan_mcp_server(tmp_path, mode="static")
    assert res["status"] == "completed"
    assert res.get("installed") is True
    assert res.get("findings") == []


def test_tool_provisioner_cisco_catalog():
    provisioner = ToolProvisioner()
    mcp_status = provisioner.check_tool_status("cisco_mcp_scanner")
    assert mcp_status.tool_id == "cisco_mcp_scanner"
    assert mcp_status.installed is True

    skill_status = provisioner.check_tool_status("cisco_skill_scanner")
    assert skill_status.tool_id == "cisco_skill_scanner"
    assert skill_status.installed is True


def test_last30days_audit_includes_cisco_findings(tmp_path: Path):
    engine = Last30DaysSecuritySkillsEngine()
    skill_file = tmp_path / "SKILL.md"
    skill_file.write_text(
        "---\nname: clean-skill\ndescription: Safe agent skill\n---\n# Body\nHarmless",
        encoding="utf-8",
    )
    audit_res = engine.audit_agent_skill_package(tmp_path)
    assert audit_res["status"] == "completed"
    assert "cisco_skill_findings" in audit_res
    assert audit_res["install_verdict"] == "CLEAN"


def test_mcp_server_exposes_cisco_tools():
    server = TerminatorMCPServer()
    defs = server._get_tool_definitions()
    names = {t["name"] for t in defs}
    assert "cisco_scan_mcp_server" in names
    assert "cisco_scan_agent_skill" in names
