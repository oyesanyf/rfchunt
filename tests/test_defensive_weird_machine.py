from __future__ import annotations

import json
from pathlib import Path
import sys

import pytest

from engine.defensive_weird_machine import (
    analyze,
    load_model,
    main,
    markdown_report,
    normalize_cwe,
)


def test_normalize_cwe_variants() -> None:
    assert normalize_cwe("89") == "CWE-89"
    assert normalize_cwe("cwe-78") == "CWE-78"
    assert normalize_cwe("  CWE-918 ") == "CWE-918"
    assert normalize_cwe("") is None
    assert normalize_cwe("invalid") is None
    assert normalize_cwe(None) is None


def test_analyze_models_risk_path_and_ignores_closed_findings() -> None:
    model = {
        "assets": [
            {"id": "edge-api", "type": "api_gateway", "exposure": "internet"},
            {"id": "worker", "type": "service", "exposure": "internal"},
            {"id": "core-db", "type": "database", "exposure": "internal"},
        ],
        "relationships": [
            {"source": "edge-api", "target": "worker", "authn": False, "authz": False, "validated_input": False},
            {"source": "worker", "target": "core-db", "authn": True, "authz": True, "validated_input": True},
        ],
        "findings": [
            {
                "id": "F-1",
                "asset_id": "edge-api",
                "severity": "high",
                "cwe": "CWE-918",
                "title": "Unvalidated URL fetch",
                "status": "open",
                "source": "semgrep",
            },
            {
                "id": "F-2",
                "asset_id": "worker",
                "severity": "critical",
                "cwe": "89",
                "title": "Fixed SQLi",
                "status": "fixed",
                "source": "semgrep",
            },
        ],
    }

    report = analyze(model)
    assert report["analysis_mode"] == "declarative_defensive_only"
    assert report["summary"]["modeled_risk_path_count"] == 1
    assert report["summary"]["mapped_open_finding_count"] == 1
    assert report["summary"]["open_findings_on_external_entrypoints"] == ["F-1"]

    path = report["risk_paths"][0]
    assert path["path"] == ["edge-api", "worker", "core-db"]
    assert path["finding_ids"] == ["F-1"]
    assert path["capabilities"] == ["server_side_request"]
    assert path["score"] == 75  # 30 (high) + 15 (internet) + 15 (sensitive) + 10 (missing_auth) + 5 (sensitive_cap)

    md = markdown_report(report)
    assert "Defensive Weird Machine Analysis" in md
    assert "edge-api → core-db" in md


def test_relationship_only_path_without_open_findings_is_skipped() -> None:
    model = {
        "assets": [
            {"id": "web", "type": "web", "exposure": "public"},
            {"id": "db", "type": "database", "exposure": "internal"},
        ],
        "relationships": [{"source": "web", "target": "db", "authn": True, "authz": True, "validated_input": True}],
        "findings": [],
    }
    report = analyze(model)
    assert report["summary"]["modeled_risk_path_count"] == 0


def test_load_model_and_cli_main(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    in_file = tmp_path / "model.json"
    json_out = tmp_path / "out.json"
    md_out = tmp_path / "out.md"
    in_file.write_text(
        json.dumps(
            {
                "assets": [{"id": "gw", "type": "secrets", "exposure": "external"}],
                "relationships": [],
                "findings": [{"id": "F-9", "asset_id": "gw", "severity": "critical", "cwe": "CWE-798"}],
            }
        ),
        encoding="utf-8",
    )

    loaded = load_model(in_file)
    assert len(loaded["assets"]) == 1

    monkeypatch.setattr(
        sys,
        "argv",
        ["defensive_weird_machine.py", str(in_file), "--json-out", str(json_out), "--markdown-out", str(md_out)],
    )
    assert main() == 0
    assert json_out.is_file()
    assert md_out.is_file()
