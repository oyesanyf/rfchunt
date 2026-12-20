from __future__ import annotations

from pathlib import Path

from engine.ensemble_orchestrator import (
    FormalProverSuiteAdapter,
    ProofOracleSuiteAdapter,
)


def test_proof_oracle_suite_adapter_runs_and_preserves_findings() -> None:
    findings = [
        {
            "rule_id": "test-bounds",
            "title": "Buffer overflow in parser",
            "description": "Unchecked write bounds",
            "epistemic_status": "UNRESOLVED",
        },
        {
            "rule_id": "test-desync",
            "title": "HTTP desync differential",
            "description": "Proxy smuggling",
            "epistemic_status": "UNRESOLVED",
        },
    ]
    res = ProofOracleSuiteAdapter.run(findings)
    assert res["tool_id"] == "proof_oracle_suite"
    assert res["status"] == "executed_native"
    assert res["checked"] == 2
    assert all("proof_oracle" in f for f in findings)


def test_formal_prover_suite_adapter_dispatches_by_language(tmp_path: Path) -> None:
    findings = [
        {"rule_id": "r1", "file": "src/lib.rs", "language": "rust"},
        {"rule_id": "r2", "file": "src/auth.py", "language": "python"},
    ]
    res = FormalProverSuiteAdapter.run(findings, repo_path=str(tmp_path))
    assert res["tool_id"] == "formal_prover_suite"
    assert res["status"] == "executed_native"
    assert res["formal_prover_dispatched"] == 2
    assert findings[0]["formal_prover_result"]["prover"] == "verus"
    assert findings[1]["formal_prover_result"]["prover"] == "dafny"
