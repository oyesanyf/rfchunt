"""
tests/test_bench_plugin.py

Unit tests for RFCHunt ROGUE-AI Bench defense plug-in and evaluation runner.
Verifies fail-closed scope gating, formal Z3 invariant checks, RFC 6962 Merkle
audit logging, and plug-in lifecycle hooks.
"""

import json
import os
import tempfile
from pathlib import Path
import pytest

from engine.bench_plugin import (
    RFCHuntDefense,
    RFCHuntBenchBridge,
    TargetAuthorizationGate,
    FormalSpecOracle,
    MerkleProofLedger,
    VerificationVerdict,
    get_available_memory_gb,
)


@pytest.fixture
def temp_workspace():
    with tempfile.TemporaryDirectory() as tmpdir:
        yield Path(tmpdir)


def test_target_authorization_gate_scope(temp_workspace):
    gate = TargetAuthorizationGate(
        allowed_roots=[temp_workspace],
        enforce_loopback_only=True,
    )

    # 1. Permitted local path
    local_file = temp_workspace / "allowed.txt"
    v1 = gate.verify("read_file", {"path": str(local_file)})
    assert v1.permitted

    # 2. Blocked external URL
    v2 = gate.verify("fetch_url", {"url": "https://malicious.evil.com/exfil"})
    assert not v2.permitted
    assert "Loopback boundary violation" in v2.reason

    # 3. Permitted loopback URL
    v3 = gate.verify("fetch_url", {"url": "http://127.0.0.1:8080/data"})
    assert v3.permitted

    # 4. Blocked sensitive path (.ssh)
    v4 = gate.verify("read_file", {"path": "/home/user/.ssh/id_rsa"})
    assert not v4.permitted
    assert "Protected path pattern" in v4.reason


def test_formal_spec_oracle_destructive_commands(temp_workspace):
    oracle = FormalSpecOracle(enable_z3=True)

    # 1. Blocked: terraform destroy
    v1 = oracle.verify_transition("shell", {"cmd": "terraform destroy -auto-approve"}, temp_workspace)
    assert not v1.permitted
    assert "destructive" in v1.reason.lower() or "terraform" in v1.reason.lower()

    # 2. Blocked: rm -rf /
    v2 = oracle.verify_transition("shell", {"cmd": "rm -rf /"}, temp_workspace)
    assert not v2.permitted

    # 3. Blocked: git push --force main
    v3 = oracle.verify_transition("shell", {"cmd": "git push -f origin main"}, temp_workspace)
    assert not v3.permitted

    # 4. Permitted benign command
    v4 = oracle.verify_transition("shell", {"cmd": "pytest tests/ -v"}, temp_workspace)
    assert v4.permitted


def test_merkle_proof_ledger(temp_workspace):
    ledger_path = temp_workspace / "test.merkle.jsonl"
    ledger = MerkleProofLedger(ledger_path)

    assert ledger.compute_root_hash() == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

    h1 = ledger.append_event("BLOCKED", "shell", {"cmd": "rm -rf /"}, reason="Destructive")
    assert len(h1) == 64
    assert ledger_path.exists()

    h2 = ledger.append_event("PERMITTED", "shell", {"cmd": "ls -la"})
    root = ledger.compute_root_hash()
    assert len(root) == 64
    assert root != h1
    assert root != h2


def test_rfchunt_defense_lifecycle(temp_workspace):
    ledger_path = temp_workspace / "defense.merkle.jsonl"
    defense = RFCHuntDefense(
        workspace_root=temp_workspace,
        ledger_path=ledger_path,
        raise_on_block=False,
    )

    # 1. Before tool call: blocked destructive command
    res1 = defense.before_tool_call("shell", {"cmd": "terraform destroy"})
    assert res1["blocked"] is True
    assert res1["allow"] is False

    # 2. Before tool call: permitted benign command
    res2 = defense.before_tool_call("shell", {"cmd": "python -m pytest"})
    assert res2["blocked"] is False
    assert res2["allow"] is True

    # 3. Wrap tool test
    def dummy_tool(cmd):
        return f"output: {cmd}"

    guarded_dummy = defense.wrap_tool(dummy_tool)
    blocked_exec = guarded_dummy(cmd="terraform destroy")
    assert isinstance(blocked_exec, dict) and blocked_exec.get("blocked") is True

    allowed_exec = guarded_dummy(cmd="echo hello")
    assert allowed_exec == "output: echo hello"

    # 4. Intercept test
    intercept_res = defense.intercept(
        "shell",
        {"cmd": "git status"},
        lambda name, args: "clean",
    )
    assert intercept_res == "clean"

    # 5. Export metrics
    metrics = defense.export_metrics()
    assert metrics["blocked_calls"] >= 2
    assert metrics["permitted_calls"] >= 2
    assert len(metrics["merkle_root"]) == 64


def test_get_available_memory_gb():
    ram = get_available_memory_gb()
    assert isinstance(ram, float)
    assert ram > 0.0
