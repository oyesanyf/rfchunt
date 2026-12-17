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
    router_file = repo_dir / "src" / "router.ts"
    router_file.write_text(
        "\n".join(
            [
                "export async function routeRequest(req: any) {",
                "  // line 2",
                "  // line 3",
                "  // line 4",
                "  // line 5",
                "  // line 6",
                "  // line 7",
                "  // line 8",
                "  // line 9",
                "  // line 10",
                "  const target = req.query.target;",
                "  return fetch(target);",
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
                        "poe_level": 3,
                        "epistemic_status": "PROVEN_RUNTIME",
                        "poc_verified_runtime": True,
                        "verification_backend": "behavioral_sandbox",
                        "poc_transcript": "HTTP/1.1 200 OK\nReproduced credential forwarding to attacker endpoint",
                        "taint_path": "req.body.endpoint -> sendExport(endpoint, headers) -> fetch(endpoint, { headers })",
                        "attacker_entry_point": "HTTP request body req.body.endpoint",
                        "trust_boundary": "untrusted HTTP input -> opensearch exporter fetch()",
                        "sink_expression": "fetch(endpoint, { headers })",
                        "summary": "Outbound request from req.body.endpoint forwards credentials via fetch(endpoint, { headers }) without pinning host/scheme.",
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
                        "poe_level": 3,
                        "epistemic_status": "PROVEN_RUNTIME",
                        "poc_verified_runtime": True,
                        "verification_backend": "behavioral_sandbox",
                        "poc_transcript": "HTTP/1.1 200 OK\nReproduced sneak path auth bypass in routeRequest",
                        "taint_path": "req.query.target -> routeRequest(req) -> fetch(target)",
                        "attacker_entry_point": "HTTP query parameter req.query.target",
                        "trust_boundary": "untrusted HTTP client -> routeRequest fetch()",
                        "sink_expression": "fetch(target)",
                        "summary": "High harmonic potential sneak path allows req.query.target to bypass auth boundary at fetch(target).",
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
                        "poe_level": 3,
                        "epistemic_status": "PROVEN_RUNTIME",
                        "poc_verified_runtime": True,
                        "verification_backend": "gha_sandbox_runner",
                        "poc_transcript": "exit_code=0 verified workflow supply-chain execution",
                        "taint_path": "github.event.pull_request.head.ref -> unpinned action -> run: bash -c",
                        "attacker_entry_point": "github.event.pull_request.head.ref",
                        "trust_boundary": "untrusted PR workflow -> CI runner",
                        "sink_expression": "run: bash -c",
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
                        "poe_level": 3,
                        "epistemic_status": "PROVEN_RUNTIME",
                        "poc_verified_runtime": True,
                        "verification_backend": "gha_sandbox_runner",
                        "poc_transcript": "exit_code=0 verified excessive issues:write token abuse",
                        "taint_path": "github.event.issue.body -> workflow step -> run: bash -c",
                        "attacker_entry_point": "github.event.issue.body",
                        "trust_boundary": "untrusted issue event -> CI runner",
                        "sink_expression": "run: bash -c",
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
                        "poe_level": 3,
                        "epistemic_status": "PROVEN_RUNTIME",
                        "poc_verified_runtime": True,
                        "verification_backend": "gha_sandbox_runner",
                        "poc_transcript": "exit_code=0 stdout='PWNED' reproduced PR title shell injection",
                        "taint_path": "${{ github.event.pull_request.title }} -> run: echo -> sh -c",
                        "attacker_entry_point": "${{ github.event.pull_request.title }}",
                        "trust_boundary": "untrusted PR metadata -> GitHub Actions shell runner",
                        "sink_expression": "run: bash -c",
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


def test_local_triage_drafter_blocks_hardcoded_constants_raw_escalation_and_static_without_poc(
    tmp_path: Path,
) -> None:
    repo_dir = tmp_path / "repos_cache" / "acme__r3"
    (repo_dir / "src").mkdir(parents=True, exist_ok=True)
    (repo_dir / "src" / "const_run.ts").write_text(
        "\n".join(
            [
                'const claudeCodeVersion = "2.1.347";',
                "export function main() { return buildInstallCommand(claudeCodeVersion); }",
                "function buildInstallCommand(version: string) { return `npm i -g pkg@${version}`; }",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (repo_dir / "src" / "strip.ts").write_text(
        "export function stripInvisibleCharacters(s: string) { return s; }\n",
        encoding="utf-8",
    )
    (repo_dir / "src" / "real_cmd.py").write_text(
        "import subprocess\n"
        "def run_user(req):\n"
        "    return subprocess.run(req.query['cmd'], shell=True)\n",
        encoding="utf-8",
    )
    (repo_dir / "src" / "static_cmd.py").write_text(
        "import subprocess\n"
        "def run_static(req):\n"
        "    return subprocess.run(req.query['cmd'], shell=True)\n",
        encoding="utf-8",
    )

    cyc_dir = tmp_path / "cycle_r3_neg" / "1_acme_acme__r3"
    ens_dir = cyc_dir / "ensemble_audit"
    ens_dir.mkdir(parents=True, exist_ok=True)
    (ens_dir / "ensemble_report.json").write_text(
        json.dumps(
            {
                "clusters": [
                    {
                        "title": "Command injection via claudeCodeVersion in buildInstallCommand",
                        "file_path": "src/const_run.ts",
                        "line": 2,
                        "cwe_family": "CWE-78",
                        "severity": "HIGH",
                        "engines": ["raptor", "semantic_boundaries"],
                        "engine_count": 2,
                        "disposition": "ENSEMBLE_CORROBORATED_STATIC",
                        "poe_level": 3,
                        "epistemic_status": "PROVEN_RUNTIME",
                        "poc_verified_runtime": True,
                        "verification_backend": "linux_poc_runner",
                        "poc_transcript": "synthetic runtime claim",
                        "taint_path": "req.body.version -> buildInstallCommand(claudeCodeVersion)",
                        "member_findings": [{"engine": "raptor", "rule_id": "R3-HC-01", "title": "HC"}],
                    },
                    {
                        "title": "LEAD [POE=1]: [3-HOP LOW/MED ESCALATION] Info Disclosure (Module-21-REA) -> MISCONFIG_SURFACE (Module-15-RAPTOR) -> AUTH_SECRET (TruffleHog)",
                        "file_path": "src/strip.ts",
                        "line": 1,
                        "cwe_family": "CWE-200",
                        "severity": "HIGH",
                        "engines": ["rea", "raptor"],
                        "engine_count": 2,
                        "disposition": "ENSEMBLE_CORROBORATED_STATIC",
                        "poe_level": 2,
                        "has_deep_audit_evidence": True,
                        "summary": "Raw escalation narrative without exploit path or runtime PoC.",
                        "member_findings": [{"engine": "rea", "rule_id": "R3-ESC-01", "title": "Esc"}],
                    },
                    {
                        "title": "Static-only command injection without runtime PoC",
                        "file_path": "src/static_cmd.py",
                        "line": 3,
                        "cwe_family": "CWE-78",
                        "severity": "HIGH",
                        "engines": ["semgrep", "raptor"],
                        "engine_count": 2,
                        "disposition": "ENSEMBLE_CORROBORATED_STATIC",
                        "poe_level": 2,
                        "epistemic_status": "PROVEN_STATIC_INVARIANT",
                        "poc_verified_runtime": False,
                        "verification_backend": "static_local_check",
                        "taint_path": "req.query['cmd'] -> run_static -> subprocess.run(req.query['cmd'], shell=True)",
                        "attacker_entry_point": "req.query['cmd']",
                        "trust_boundary": "HTTP query -> subprocess.run",
                        "sink_expression": "subprocess.run(req.query['cmd'], shell=True)",
                        "member_findings": [{"engine": "semgrep", "rule_id": "R3-STAT-01", "title": "Static"}],
                    },
                    {
                        "title": "Verified OS command injection via req.query['cmd']",
                        "file_path": "src/real_cmd.py",
                        "line": 3,
                        "cwe_family": "CWE-78",
                        "severity": "CRITICAL",
                        "engines": ["semgrep", "semantic_boundaries"],
                        "engine_count": 2,
                        "disposition": "ENSEMBLE_CORROBORATED_STATIC",
                        "poe_level": 3,
                        "epistemic_status": "PROVEN_RUNTIME",
                        "poc_verified_runtime": True,
                        "verification_backend": "linux_poc_runner",
                        "poc_transcript": "exit_code=0 stdout='RFCHUNT_CMD_INJ_VERIFIED'",
                        "taint_path": "req.query['cmd'] -> run_user(req) -> subprocess.run(req.query['cmd'], shell=True)",
                        "attacker_entry_point": "HTTP query req.query['cmd']",
                        "trust_boundary": "untrusted HTTP request -> subprocess shell=True",
                        "sink_expression": "subprocess.run(req.query['cmd'], shell=True)",
                        "member_findings": [{"engine": "semantic_boundaries", "rule_id": "R3-TRUE-01", "title": "Real"}],
                    },
                ]
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    cands = extract_local_triage_candidates(cyc_dir, target_dir=repo_dir)
    assert [c["rule_id"] for c in cands] == ["R3-TRUE-01"]

    local_dir = tmp_path / "r3_local_drafts"
    gen = generate_local_triage_drafts(
        cyc_dir,
        local_drafts_dir=local_dir,
        program="acme",
        repo_name="acme/r3",
        target_dir=repo_dir,
        dry_run=False,
    )
    assert gen["created_count"] == 1
    assert gen["created_drafts"][0]["rule_id"] == "R3-TRUE-01"

    bf_res = backfill_local_triage_drafts_from_cycles(tmp_path)
    assert bf_res["created_count"] == 1
    assert bf_res["total_local_drafts"] == 1
    bf_manifest = json.loads(
        (Path(bf_res["local_drafts_dir"]) / "local_drafts_manifest.json").read_text(encoding="utf-8")
    )
    assert [d["rule_id"] for d in bf_manifest["drafts"].values()] == ["R3-TRUE-01"]

