"""
Unit & regression tests for RFCHunt Tier-1 Local Candidate Triage Drafter
(`engine/local_triage_drafter.py`) and non-leakage into HackerOne QA/staging.
"""

from __future__ import annotations

import json
from pathlib import Path

from engine.local_triage_drafter import (
    backfill_local_triage_drafts_from_cycles,
    extract_local_triage_candidates,
    generate_local_triage_drafts,
    is_production_code_path,
)
from scripts.autonomous_hunt import is_non_draft_markdown, scan_draft_safety_violations


def test_is_production_code_path_filters_tests_examples_e2e_and_keeps_prod_code() -> None:
    # Real production code & CI workflows pass
    assert is_production_code_path("src/exporters/opensearch-exporter.ts") is True
    assert is_production_code_path(".github/workflows/bot-trigger.yaml") is True
    assert is_production_code_path("packages/sdk/src/utils/version.ts") is True
    assert is_production_code_path("charts/agent/templates/daemonset.yaml") is True

    # Unit tests, e2e, examples, fixtures, docs, and absolute paths are filtered out
    assert is_production_code_path("tests/test_git.py") is False
    assert is_production_code_path("e2e/setup/manifests/agent.tpl.yaml") is False
    assert is_production_code_path("packages/aws-durable-execution-sdk-js-examples/scripts/gen.ts") is False
    assert is_production_code_path("pkg/auth/handler_test.go") is False
    assert is_production_code_path("src/auth/login.spec.ts") is False
    assert is_production_code_path("docs/security.md") is False
    assert is_production_code_path("C:/abs/path/app.py") is False
    assert is_production_code_path("") is False


def test_local_triage_drafter_creates_deduplicated_redacted_drafts_and_excludes_from_h1_qa(tmp_path: Path) -> None:
    repo_dir = tmp_path / "repos_cache" / "aws__demo-sdk"
    src_file = repo_dir / "src" / "exporters" / "opensearch.ts"
    src_file.parent.mkdir(parents=True, exist_ok=True)
    src_file.write_text(
        "\n".join(
            [
                "export async function sendExport(endpoint: string, headers: Record<string, string>) {",
                "  const fallbackKey = 'AKIAIOSFODNN7EXAMPLE';",
                "  return fetch(endpoint, { headers });",
                "}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    t_out = tmp_path / "cycle_20261213_000001_n1" / "1_aws_vdp_aws__demo-sdk"
    ens_dir = t_out / "ensemble_audit"
    ens_dir.mkdir(parents=True, exist_ok=True)
    (ens_dir / "ensemble_report.json").write_text(
        json.dumps(
            {
                "clusters": [
                    {
                        "title": "Secret/credential proxy injection lacks strict host allowlist",
                        "file_path": "src/exporters/opensearch.ts",
                        "line": 3,
                        "cwe_family": "CWE-522",
                        "severity": "HIGH",
                        "engines": ["raptor", "semantic_boundaries"],
                        "engine_count": 2,
                        "ensemble_confidence": 0.91,
                        "disposition": "ENSEMBLE_CORROBORATED_STATIC",
                        "summary": "Outbound request forwards credentials without pinning host/scheme.",
                        "member_findings": [
                            {"engine": "semantic_boundaries", "rule_id": "SEM-PROXY-SECRET-LEAK-009", "title": "Proxy leak"}
                        ],
                    },
                    {
                        "title": "Physics Kirchhoff Sneak Path in router",
                        "file_path": "src/router.ts",
                        "line": 12,
                        "cwe_family": "CWE-862",
                        "severity": "HIGH",
                        "engines": ["physics_code_field"],
                        "engine_count": 1,
                        "ensemble_confidence": 0.88,
                        "disposition": "SINGLE_ENGINE_CORROBORATE",
                        "summary": "High harmonic potential sneak path bypasses auth boundary.",
                        "member_findings": [
                            {"engine": "physics_code_field", "rule_id": "PHYS-KIRCHHOFF-SNEAK-PATH", "title": "Sneak path"}
                        ],
                    },
                    {
                        "title": "Unit test alert that must be dropped",
                        "file_path": "tests/test_git.py",
                        "line": 77,
                        "cwe_family": "CWE-444",
                        "severity": "HIGH",
                        "engines": ["lean4", "mantis"],
                        "engine_count": 2,
                        "ensemble_confidence": 0.96,
                        "disposition": "ENSEMBLE_CORROBORATED_STATIC",
                    },
                    {
                        "title": "Lean 4 http_framing counterexample: differential_witness_cl_te",
                        "file_path": "src/ai/bedrock.ts",
                        "line": 90,
                        "cwe_family": "CWE-77",
                        "severity": "HIGH",
                        "engines": ["aiscan", "lean4"],
                        "engine_count": 2,
                        "ensemble_confidence": 0.94,
                        "disposition": "ENSEMBLE_CORROBORATED_STATIC",
                    },
                    {
                        "title": "Low severity style notice",
                        "file_path": "src/router.ts",
                        "line": 5,
                        "cwe_family": "CWE-200",
                        "severity": "LOW",
                        "engines": ["raptor", "semgrep"],
                        "engine_count": 2,
                        "ensemble_confidence": 0.9,
                        "disposition": "ENSEMBLE_CORROBORATED_STATIC",
                    },
                ]
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    cands = extract_local_triage_candidates(t_out, target_dir=repo_dir)
    assert len(cands) == 2
    assert {c["file_path"] for c in cands} == {"src/exporters/opensearch.ts", "src/router.ts"}

    local_dir = tmp_path / "local_drafts"

    # Dry-run writes nothing to disk
    dry = generate_local_triage_drafts(
        t_out,
        local_drafts_dir=local_dir,
        program="aws_vdp",
        repo_name="aws/demo-sdk",
        target_dir=repo_dir,
        cycle_id="cycle_1",
        dry_run=True,
    )
    assert dry["status"] == "dry_run_planned"
    assert dry["created_count"] == 2
    assert not local_dir.exists()

    # Live run creates Markdown drafts + INDEX.md + manifest
    live = generate_local_triage_drafts(
        t_out,
        local_drafts_dir=local_dir,
        program="aws_vdp",
        repo_name="aws/demo-sdk",
        target_dir=repo_dir,
        cycle_id="cycle_1",
        dry_run=False,
    )
    assert live["status"] == "created"
    assert live["created_count"] == 2
    assert live["total_local_drafts"] == 2
    assert (local_dir / "INDEX.md").is_file()
    assert (local_dir / "local_drafts_manifest.json").is_file()

    # Check safety redaction and Stage 5 non-leakage
    for item in live["created_drafts"]:
        assert item["hackerone_staged"] is False
        assert item["auto_submitted"] is False
        md_p = Path(item["markdown_path"])
        assert md_p.is_file()
        body = md_p.read_text(encoding="utf-8")
        assert "NOT STAGED TO HACKERONE" in body
        assert "AKIAIOSFODNN7EXAMPLE" not in body
        assert scan_draft_safety_violations(body) == []
        assert is_non_draft_markdown(md_p, body, base_dir=tmp_path) is True

    # Re-running deduplicates cleanly with zero duplicates created
    live2 = generate_local_triage_drafts(
        t_out,
        local_drafts_dir=local_dir,
        program="aws_vdp",
        repo_name="aws/demo-sdk",
        target_dir=repo_dir,
        cycle_id="cycle_2",
        dry_run=False,
    )
    assert live2["created_count"] == 0
    assert live2["skipped_duplicates"] == 2
    assert live2["total_local_drafts"] == 2

    # Backfill helper works cleanly on existing cycle directories
    bf_dir = tmp_path / "bf_root"
    bf_cyc = bf_dir / "cycle_20261213_000001_n1" / "1_aws_vdp_aws__demo-sdk" / "ensemble_audit"
    bf_cyc.mkdir(parents=True, exist_ok=True)
    (bf_cyc / "ensemble_report.json").write_text((ens_dir / "ensemble_report.json").read_text(encoding="utf-8"), encoding="utf-8")
    bf_res = backfill_local_triage_drafts_from_cycles(bf_dir)
    assert bf_res["targets_scanned"] == 1
    assert bf_res["created_count"] == 2
    assert (bf_dir / "local_drafts" / "INDEX.md").is_file()


def test_local_triage_drafter_filters_routine_gha_hygiene_but_keeps_ci_injection(tmp_path: Path) -> None:
    t_out = tmp_path / "cycle_hygiene" / "1_aws_vdp_aws__ci-demo"
    ens_dir = t_out / "ensemble_audit"
    ens_dir.mkdir(parents=True, exist_ok=True)
    (ens_dir / "ensemble_report.json").write_text(
        json.dumps(
            {
                "clusters": [
                    {
                        "title": "Unpinned GitHub Action",
                        "file_path": ".github/workflows/ci.yml",
                        "line": 12,
                        "cwe_family": "CWE-829",
                        "severity": "HIGH",
                        "engines": ["actionlint", "gha_agent", "zizmor"],
                        "engine_count": 3,
                        "ensemble_confidence": 0.97,
                        "disposition": "ENSEMBLE_CORROBORATED_STATIC",
                        "member_findings": [
                            {"engine": "zizmor", "rule_id": "ZIZMOR-PY-UNPINNED-USES", "title": "Unpinned"}
                        ],
                    },
                    {
                        "title": "Excessive workflow issues write permission",
                        "file_path": ".github/workflows/stale.yml",
                        "line": 9,
                        "cwe_family": "CWE-269",
                        "severity": "HIGH",
                        "engines": ["gha_agent", "zizmor"],
                        "engine_count": 2,
                        "ensemble_confidence": 0.95,
                        "disposition": "ENSEMBLE_CORROBORATED_STATIC",
                        "member_findings": [
                            {"engine": "zizmor", "rule_id": "ZIZMOR-PY-EXCESSIVE-PERMS-ISSUES", "title": "Perms"}
                        ],
                    },
                    {
                        "title": "Untrusted PR title interpolated in shell run",
                        "file_path": ".github/workflows/pr.yml",
                        "line": 31,
                        "cwe_family": "CWE-78",
                        "severity": "HIGH",
                        "engines": ["actionlint", "gha_agent", "zizmor"],
                        "engine_count": 3,
                        "ensemble_confidence": 0.98,
                        "disposition": "ENSEMBLE_CORROBORATED_STATIC",
                        "member_findings": [
                            {"engine": "zizmor", "rule_id": "ZIZMOR-PY-TEMPLATE-INJECTION", "title": "Template injection"}
                        ],
                    },
                ]
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    default_cands = extract_local_triage_candidates(t_out)
    assert [c["rule_id"] for c in default_cands] == ["ZIZMOR-PY-TEMPLATE-INJECTION"]

    opt_in_cands = extract_local_triage_candidates(t_out, include_workflow_hygiene=True)
    assert len(opt_in_cands) == 3

