from __future__ import annotations

from pathlib import Path

from engine.ensemble_orchestrator import (
    EngineFinding,
    EnsembleOrchestrator,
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


def test_proof_oracle_suite_adapter_processes_all_findings_without_cap() -> None:
    findings = [
        {
            "rule_id": f"rule-{i}",
            "title": "Buffer overflow in parser",
            "description": "Unchecked write bounds",
            "epistemic_status": "UNRESOLVED",
        }
        for i in range(30)
    ]
    res = ProofOracleSuiteAdapter.run(findings)
    assert res["checked"] == 30
    assert all("proof_oracle" in f for f in findings)
    assert ProofOracleSuiteAdapter.run([])["checked"] == 0


def test_formal_prover_suite_adapter_processes_all_findings_without_cap(tmp_path: Path) -> None:
    findings = [
        {"rule_id": f"r-{i}", "file": f"src/mod_{i}.py", "language": "python"}
        for i in range(15)
    ]
    res = FormalProverSuiteAdapter.run(findings, repo_path=str(tmp_path))
    assert res["formal_prover_dispatched"] == 15
    assert all("formal_prover_result" in f for f in findings)
    assert FormalProverSuiteAdapter.run([], repo_path=str(tmp_path))["formal_prover_dispatched"] == 0


def test_ensemble_orchestrator_runs_proof_and_formal_prover_under_tight_deadline(tmp_path: Path) -> None:
    target = tmp_path / "sample.py"
    target.write_text("def f(x):\n    return x\n", encoding="utf-8")
    orch = EnsembleOrchestrator(reports_dir=tmp_path / "reports")
    report = orch.run(
        tmp_path,
        cached_findings=[
            EngineFinding(
                engine="semgrep",
                rule_id="test-bounds",
                title="Buffer overflow in parser",
                summary="Unchecked write bounds",
                file_path="sample.py",
                severity="HIGH",
                confidence=0.8,
                metadata={"language": "python"},
            )
        ],
        out_dir=tmp_path / "out",
        refresh_stix=False,
        max_duration_sec=0.01,
    )
    assert report.target == str(tmp_path)
    assert len(report.clusters) >= 1
