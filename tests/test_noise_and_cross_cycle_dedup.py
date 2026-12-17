from __future__ import annotations

import json
import zipfile
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

import bugbounty_mcp_server as bb
from engine.hackerone_porter import HackerOneApiClient, HackerOneReportDraft, HackerOneTicketStore
from engine.program_eligibility_db import ProgramEligibilityDB
from mcp_server import TerminatorMCPServer


def _seed_elig(tmp_path: Path, handle: str = "acme_sec") -> Path:
    db = tmp_path / "elig.db"
    ProgramEligibilityDB(db_path=db).upsert(
        handle,
        "UNLOCKED",
        signal_required=0.0,
        offers_bounties=True,
    )
    return db


def test_r2_noise_path_and_markdown_doc_stem_classification(tmp_path: Path) -> None:
    # Expanded _NOISE_PATH_SEGMENTS
    for p in (
        "docs/guide.py",
        "project/documentation/api_example.py",
        "src/unit-tests/test_auth.py",
        "pkg/unit_tests/helper.py",
        "pkg/testdata/payloads.py",
        "web/__mocks__/client.ts",
        "perf/benchmark/run.rs",
        "perf/benchmarks/suite.go",
    ):
        reason = bb._classify_noise_finding({"file_path": p, "line_number": 10}, tmp_path)
        assert reason is not None, f"Expected noise filter for {p}"

    # Markdown / doc extensions anywhere
    for doc_ext in ("README.md", "src/guide.mdx", "docs/spec.rst", "arch/design.adoc"):
        reason = bb._classify_noise_finding({"file_path": doc_ext, "line_number": 17}, tmp_path)
        assert reason == f"filtered_noise_doc_or_markdown:{doc_ext}"

    # Doc stems at root or any subdir with doc/empty extension
    for doc_name in (
        "README",
        "sub/CHANGELOG.txt",
        "CONTRIBUTING.markdown",
        "LICENSE",
        "CODE_OF_CONDUCT.md",
        "SECURITY.txt",
        "NOTICE",
        "AUTHORS.rst",
        "HISTORY.adoc",
    ):
        reason = bb._classify_noise_finding({"file_path": doc_name, "line_number": 5}, tmp_path)
        assert reason == f"filtered_noise_doc_or_markdown:{doc_name}"

    # Real code with doc-like words MUST be preserved
    (tmp_path / "src").mkdir(parents=True, exist_ok=True)
    (tmp_path / "pkg").mkdir(parents=True, exist_ok=True)
    (tmp_path / "src" / "license_checker.py").write_text("def check(): return True\n", encoding="utf-8")
    (tmp_path / "pkg" / "security.py").write_text("def verify_sig(x): return bool(x)\n", encoding="utf-8")
    (tmp_path / "src" / "changelog_parser.py").write_text("x = 1\n", encoding="utf-8")
    assert bb._classify_noise_finding({"file_path": "src/license_checker.py", "line_number": 1}, tmp_path) is None
    assert bb._classify_noise_finding({"file_path": "pkg/security.py", "line_number": 1}, tmp_path) is None
    assert bb._classify_noise_finding({"file_path": "src/changelog_parser.py", "line_number": 1}, tmp_path) is None


def test_r2_python_ast_docstring_and_comment_filtering(tmp_path: Path) -> None:
    py_src = (
        '"""Module docstring mentioning subprocess.run(shell=True)."""\n'
        "def helper():\n"
        '    """\n'
        "    Multiline function docstring mentioning eval(payload).\n"
        '    """\n'
        "    # Pure comment mentioning os.system(cmd)\n"
        '    template = """\n'
        "    assigned multiline string mentioning shell=True\n"
        '    """\n'
        "    subprocess.run(cmd, shell=True)  # nosec B602\n"
        "    return template\n"
    )
    (tmp_path / "pkg").mkdir(parents=True, exist_ok=True)
    (tmp_path / "pkg" / "types.py").write_text(py_src, encoding="utf-8")
    assert bb._is_python_docstring_or_comment_only(py_src, 1) is True
    assert bb._is_python_docstring_or_comment_only(py_src, 4) is True
    assert bb._is_python_docstring_or_comment_only(py_src, 6) is True
    # Assigned string literal & code line with inline comment MUST NOT be filtered
    assert bb._is_python_docstring_or_comment_only(py_src, 8) is False
    assert bb._is_python_docstring_or_comment_only(py_src, 10) is False

    assert bb._classify_noise_finding({"file_path": "pkg/types.py", "line_number": 4}, tmp_path) == "filtered_noise_comment_or_docstring:pkg/types.py:4"
    assert bb._classify_noise_finding({"file_path": "pkg/types.py", "line_number": 6}, tmp_path) == "filtered_noise_comment_or_docstring:pkg/types.py:6"
    assert bb._classify_noise_finding({"file_path": "pkg/types.py", "line_number": 8}, tmp_path) is None
    assert bb._classify_noise_finding({"file_path": "pkg/types.py", "line_number": 10}, tmp_path) is None

    # SyntaxError fallback for '#' comments
    bad_py = "# only comment\ndef broken(:\n    pass\n"
    assert bb._is_python_docstring_or_comment_only(bad_py, 1) is True
    assert bb._is_python_docstring_or_comment_only(bad_py, 2) is False


def test_r2_cstyle_and_rust_comment_filtering(tmp_path: Path) -> None:
    js_src = (
        "// single-line JS comment mentioning eval()\n"
        "/*\n"
        " * block comment mentioning child_process.exec()\n"
        " */\n"
        'const banner = "/* not a comment */";\n'
        "exec(cmd); // TODO: sanitize\n"
    )
    assert bb._is_cstyle_comment_only_line(js_src, 1, ".js") is True
    assert bb._is_cstyle_comment_only_line(js_src, 3, ".ts") is True
    assert bb._is_cstyle_comment_only_line(js_src, 5, ".js") is False
    assert bb._is_cstyle_comment_only_line(js_src, 6, ".tsx") is False

    rs_src = (
        "/// Rust doc comment mentioning unsafe\n"
        "//! Crate doc comment\n"
        "/* outer /* nested comment */ still inside outer */\n"
        'let pat = r#"/* raw literal */"#;\n'
        "let x: &'a str = call_unsafe(); // trailing comment\n"
    )
    assert bb._is_cstyle_comment_only_line(rs_src, 1, ".rs") is True
    assert bb._is_cstyle_comment_only_line(rs_src, 2, ".rs") is True
    assert bb._is_cstyle_comment_only_line(rs_src, 3, ".rs") is True
    assert bb._is_cstyle_comment_only_line(rs_src, 4, ".rs") is False
    assert bb._is_cstyle_comment_only_line(rs_src, 5, ".rs") is False

    go_src = "// go comment\n/* block */\nexec.Command(userInput) // inline\n"
    (tmp_path / "cmd").mkdir(parents=True, exist_ok=True)
    (tmp_path / "cmd" / "server.go").write_text(go_src, encoding="utf-8")
    assert bb._classify_noise_finding({"file_path": "cmd/server.go", "line_number": 1}, tmp_path) == "filtered_noise_comment_or_docstring:cmd/server.go:1"
    assert bb._classify_noise_finding({"file_path": "cmd/server.go", "line_number": 2}, tmp_path) == "filtered_noise_comment_or_docstring:cmd/server.go:2"
    assert bb._classify_noise_finding({"file_path": "cmd/server.go", "line_number": 3}, tmp_path) is None


def test_r7_substantiation_and_false_positive_gate(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "client.py").write_text(
        'class GitHubClient:\n'
        '    def run_query(self, httpx, query, variables):\n'
        '        return httpx.post("https://api.github.com/graphql", json={"query": query, "variables": variables})\n',
        encoding="utf-8",
    )
    (repo / "src" / "github_cfg.py").write_text(
        'class GitHubCfg:\n'
        '    def __init__(self):\n'
        '        self.graphql_url = "https://api.github.com/graphql"\n',
        encoding="utf-8",
    )
    (repo / "src" / "auth.py").write_text(
        "def verify_jwt(tok):\n    return tok == 'alg_none'\n",
        encoding="utf-8",
    )

    # 1. Generic fallback rule ID without multi-engine/formal witness -> rejected
    fp_generic = {
        "file_path": "src/auth.py",
        "line_number": 2,
        "rule_id": "RFCHUNT-SEC-001",
        "detected_by": ["pattern_scanner"],
        "title": "Generic pattern hit",
    }
    assert bb._classify_unsubstantiated_finding(fp_generic, repo) is not None

    # 2. Single-detector heuristic without concrete entry boundary + verification check -> rejected
    fp_heuristic = {
        "file_path": "src/auth.py",
        "line_number": 2,
        "rule_id": "PY-HEUR-101",
        "detected_by": ["heuristic_scan"],
        "title": "Unverified heuristic match",
    }
    assert bb._classify_unsubstantiated_finding(fp_heuristic, repo) is not None

    # 3. Parameterized JSON httpx.post GraphQL helper FP (even with non-generic rule ID) -> rejected
    fp_graphql = {
        "file_path": "src/client.py",
        "line_number": 3,
        "rule_id": "SEM-HTTP-918",
        "cwe": "CWE-918",
        "detected_by": ["semgrep"],
        "attacker_entry_point": "query param",
        "verification_transcript": "flagged by pattern",
        "title": "Possible SSRF/injection in GitHubClient.run_query",
    }
    assert bb._classify_unsubstantiated_finding(fp_graphql, repo) == "filtered_unsubstantiated_parameterized_http_client"

    # 4. Hardcoded constant URL assignment FP (even with non-generic rule ID) -> rejected
    fp_hardcoded = {
        "file_path": "src/github_cfg.py",
        "line_number": 3,
        "rule_id": "SEM-SSRF-002",
        "cwe": "CWE-918",
        "detected_by": ["semgrep"],
        "attacker_entry_point": "graphql_url",
        "verification_transcript": "flagged by literal",
        "title": "SSRF via self.graphql_url literal",
    }
    assert bb._classify_unsubstantiated_finding(fp_hardcoded, repo) == "filtered_unsubstantiated_hardcoded_url_fp"

    # 5. Legitimate corroborated multi-engine finding on auth.py -> preserved
    valid_multi = {
        "file_path": "src/auth.py",
        "line_number": 2,
        "rule_id": "SEM-AUTH-001",
        "cwe": "CWE-287",
        "detected_by": ["bandit", "semgrep"],
        "title": "JWT alg:none bypass",
    }
    assert bb._classify_unsubstantiated_finding(valid_multi, repo) is None


def test_r6_epistemic_cap_matrix_and_r9_lean4_metadata_in_zip(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(bb, "RFCHUNT_ROOT", tmp_path)
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "handler.py").write_text(
        "import subprocess\ndef run_cmd(user_cmd):\n    return subprocess.run(user_cmd, shell=True)\n",
        encoding="utf-8",
    )
    elig = _seed_elig(tmp_path, "acme_epi")
    scopes = [
        {
            "id": "55001",
            "asset_type": "SOURCE_CODE",
            "asset_identifier": "https://github.com/acme/epi",
            "eligible_for_bounty": True,
            "eligible_for_submission": True,
            "instruction": "",
        }
    ]
    weaknesses = [{"id": "78", "name": "OS Command Injection", "external_id": "CWE-78"}]

    # Case A: Static-only AST check (bandit+semgrep, NO Z3/runtime) is REJECTED by default (allow_static_leads=False)
    res_static_only = bb.synthesize_and_stage_drafts(
        findings=[
            {
                "file_path": "src/handler.py",
                "line_number": 3,
                "title": "OS command injection via shell=True in run_cmd()",
                "cwe": "CWE-78",
                "severity": "high",
                "rule_id": "PY-B602",
                "detected_by": ["bandit", "semgrep"],
                "description": "Unsanitized user_cmd passed to subprocess.run(..., shell=True).",
                "github_url": "https://github.com/acme/epi/blob/abc123/src/handler.py#L3",
            }
        ],
        program_handle="acme_epi",
        repo_path=str(repo),
        out_dir=str(tmp_path / "out_ast_only"),
        dry_run=False,
        eligibility_db_path=str(elig),
        tickets_db_path=str(tmp_path / "out_ast_only" / "tickets.db"),
        create_verification_zip=True,
        structured_scopes=scopes,
        program_weaknesses=weaknesses,
        enforce_lean4_gate=True,
    )
    assert res_static_only["staged_count"] == 0
    assert any(
        "blocked_missing_untrusted_taint" in r
        or "blocked_missing_runtime_poc" in r
        or "filtered_unsubstantiated_static_only" in r
        for r in res_static_only["rejected_reasons"]
    )

    # Case A2a: Candidate-backed Z3 witness WITHOUT reproduced runtime PoC is now BLOCKED under R3
    res_z3_only = bb.synthesize_and_stage_drafts(
        findings=[
            {
                "file_path": "src/handler.py",
                "line_number": 3,
                "title": "OS command injection via shell=True in run_cmd()",
                "cwe": "CWE-78",
                "severity": "high",
                "rule_id": "PY-B602",
                "detected_by": ["bandit", "semgrep"],
                "z3_status": "sat",
                "proof_oracle_from_candidate_params": True,
                "z3_witness": {"user_cmd": ";id"},
                "taint_path": "req.body.user_cmd -> subprocess.run(user_cmd, shell=True)",
                "description": "Unsanitized user_cmd passed to subprocess.run(..., shell=True).",
                "github_url": "https://github.com/acme/epi/blob/abc123/src/handler.py#L3",
            }
        ],
        program_handle="acme_epi",
        repo_path=str(repo),
        out_dir=str(tmp_path / "out_z3_only"),
        dry_run=False,
        eligibility_db_path=str(elig),
        tickets_db_path=str(tmp_path / "out_z3_only" / "tickets.db"),
        create_verification_zip=True,
        structured_scopes=scopes,
        program_weaknesses=weaknesses,
        enforce_lean4_gate=True,
    )
    assert res_z3_only["staged_count"] == 0
    assert any("blocked_missing_runtime_poc" in r for r in res_z3_only["rejected_reasons"])

    # Case A2b: Candidate with untrusted external taint + reproduced runtime PoC passes R3 and Lean 4 at poe_level=3, PROVEN_RUNTIME
    res_ast = bb.synthesize_and_stage_drafts(
        findings=[
            {
                "file_path": "src/handler.py",
                "line_number": 3,
                "title": "OS command injection via shell=True in run_cmd()",
                "cwe": "CWE-78",
                "severity": "high",
                "rule_id": "PY-B602",
                "detected_by": ["bandit", "semgrep"],
                "z3_status": "sat",
                "proof_oracle_from_candidate_params": True,
                "z3_witness": {"user_cmd": ";id"},
                "has_independent_runtime_oracle": True,
                "poc_verified_runtime": True,
                "verification_backend": "docker",
                "poc_transcript": "HTTP/1.1 200 OK\nuid=0(root)\nPASS: command injection reproduced in sandbox",
                "taint_path": "req.body.user_cmd -> subprocess.run(user_cmd, shell=True)",
                "attacker_entry_point": "POST /run req.body.user_cmd",
                "trust_boundary": "HTTP request body -> shell command execution",
                "sink_expression": "subprocess.run(user_cmd, shell=True)",
                "description": "Unsanitized req.body.user_cmd passed to subprocess.run(..., shell=True).",
                "github_url": "https://github.com/acme/epi/blob/abc123/src/handler.py#L3",
            }
        ],
        program_handle="acme_epi",
        repo_path=str(repo),
        out_dir=str(tmp_path / "out_ast"),
        dry_run=False,
        eligibility_db_path=str(elig),
        tickets_db_path=str(tmp_path / "out_ast" / "tickets.db"),
        create_verification_zip=True,
        structured_scopes=scopes,
        program_weaknesses=weaknesses,
        enforce_lean4_gate=True,
    )
    assert res_ast["staged_count"] == 1
    draft_item = res_ast["staged_drafts"][0]
    assert draft_item["epistemic_status"] == "PROVEN_RUNTIME"
    assert draft_item["evidence_lane"] == "VERIFIED_EXPLOIT"
    assert draft_item["poe_level"] == 3
    assert draft_item["lean4_quality_gate"]["passed"] is True
    assert draft_item["lean4_quality_gate"]["kernel_checked"] is True

    staged_payload = json.loads(Path(draft_item["json_path"]).read_text(encoding="utf-8"))
    assert staged_payload["poc_verified_runtime"] is True
    assert staged_payload["epistemic_status"] == "PROVEN_RUNTIME"
    assert staged_payload["poe_level"] == 3
    assert staged_payload["lean4_quality_gate"]["passed"] is True

    zip_path = Path(staged_payload["attachment_zip_path"])
    assert zip_path.is_file()
    with zipfile.ZipFile(zip_path, "r") as zf:
        meta = json.loads(zf.read("metadata.json").decode("utf-8"))
    assert meta["epistemic_status"] == "PROVEN_RUNTIME"
    assert meta["poe_level"] == 3
    assert meta["poc_verified_runtime"] is True
    assert meta["lean4_quality_gate"]["passed"] is True
    assert meta["lean4_quality_gate"]["kernel_checked"] is True

    # Case B: Synthetic/unmapped Z3 (proof_oracle_from_candidate_params=False) does NOT elevate poe_level to 2
    ep_synthetic = bb._resolve_honest_epistemic_grade(
        finding={"z3_status": "sat", "proof_oracle_from_candidate_params": False},
        verification_meta={"backend": "static_local_check", "status": "static_verified", "command": ["python3", "-m", "ast"]},
        poc_verified=True,
    )
    assert ep_synthetic["poe_level"] == 1
    assert ep_synthetic["poc_verified_runtime"] is False

    # Case C: Candidate-backed Z3 witness elevates to poe_level=2 (still PROVEN_STATIC_INVARIANT, runtime=False)
    ep_z3 = bb._resolve_honest_epistemic_grade(
        finding={"z3_status": "sat", "proof_oracle_from_candidate_params": True, "z3_witness": {"user_cmd": ";id"}},
        verification_meta={"backend": "static_local_check", "status": "static_verified", "command": ["python3", "-m", "ast"]},
        poc_verified=True,
    )
    assert ep_z3["poe_level"] == 2
    assert ep_z3["epistemic_status"] == "PROVEN_STATIC_INVARIANT"
    assert ep_z3["poc_verified_runtime"] is False

    # Case D: Independent runtime oracle elevates to poe_level=3, PROVEN_RUNTIME, VERIFIED_EXPLOIT
    ep_rt = bb._resolve_honest_epistemic_grade(
        finding={"has_independent_runtime_oracle": True},
        verification_meta={"backend": "docker", "status": "runtime_verified"},
        poc_verified=True,
        poc_transcript="HTTP/1.1 200 OK",
    )
    assert ep_rt["poe_level"] == 3
    assert ep_rt["epistemic_status"] == "PROVEN_RUNTIME"
    assert ep_rt["evidence_lane"] == "VERIFIED_EXPLOIT"
    assert ep_rt["poc_verified_runtime"] is True


def test_r9_bb_lean_formal_verify_evaluates_draft_quality_gate() -> None:
    srv = bb.BugBountyMCPServer()
    resp = srv.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 91,
            "method": "tools/call",
            "params": {
                "name": "bb_lean_formal_verify",
                "arguments": {
                    "lean_dir": "formal/lean4",
                    "candidate_facts": {
                        "file_path": "README.md",
                        "noise_reason": "filtered_noise_doc_or_markdown:README.md",
                        "scope_matched": True,
                        "structured_scope_id": 100,
                        "weakness_id": 19,
                        "epistemic_status": "PROVEN_STATIC_INVARIANT",
                        "evidence_lane": "DETERMINISTIC_STATIC",
                        "poe_level": 1,
                        "rule_id": "SEM-1",
                        "detected_by": ["bandit", "semgrep"],
                    },
                },
            },
        }
    )
    assert "error" not in resp
    data = json.loads(resp["result"]["content"][0]["text"])
    assert data["draft_quality_gate_module"] is not None
    assert data["draft_quality_gate"]["passed"] is False
    assert data["draft_quality_gate"]["kernel_checked"] is True


def test_r2_post_ready_drafts_skips_legacy_noise_and_dedups_across_cycles(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    reports_root = tmp_path / "reports"
    h1_dir = reports_root / "hackerone"
    h1_dir.mkdir(parents=True)

    # Create disk files referenced by legacy drafts
    repo_root = tmp_path / "repo"
    repo_root.mkdir()
    (repo_root / "README.md").write_text("# Docs\nLine2\n", encoding="utf-8")
    (repo_root / "types.py").write_text(
        "\n" * 1411 + '"""\nDocstring-only at line 1413\n"""\n',
        encoding="utf-8",
    )
    (repo_root / "real_bug.py").write_text(
        "import subprocess\ndef run_login_hook(req):\n    user_hook = req.body.get('hook')\n    return subprocess.run(user_hook, shell=True)\n",
        encoding="utf-8",
    )

    # 1. Legacy README.md:17 draft -> MUST be skipped as noise
    (h1_dir / "legacy_readme.json").write_text(
        json.dumps(
            {
                "draft_id": "d_readme",
                "program_handle": "acme",
                "asset": "README.md:17",
                "file_location": "README.md:17",
                "weakness_cwe": "CWE-20",
                "severity_rating": "high",
                "title": "README documentation snippet finding",
                "vulnerability_information": "README text",
                "poc_verified": True,
                "staged": True,
                "status": "staged_ready",
            }
        ),
        encoding="utf-8",
    )

    # 2. Legacy docstring-only types.py:1413 draft -> MUST be skipped as noise
    (h1_dir / "legacy_docstring.json").write_text(
        json.dumps(
            {
                "draft_id": "d_doc",
                "program_handle": "acme",
                "asset": "types.py:1413",
                "file_location": "types.py:1413",
                "weakness_cwe": "CWE-20",
                "severity_rating": "high",
                "title": "Docstring finding in types.py",
                "vulnerability_information": "Docstring text",
                "poc_verified": True,
                "staged": True,
                "status": "staged_ready",
            }
        ),
        encoding="utf-8",
    )

    # 3. Real clean draft in Cycle 1
    draft_c1_path = h1_dir / "clean_cycle1.json"
    draft_c1_path.write_text(
        json.dumps(
            {
                "draft_id": "d_real_1",
                "program_handle": "acme",
                "asset": "https://github.com/acme/app",
                "file_location": "real_bug.py:4",
                "weakness_cwe": "CWE-78",
                "severity_rating": "high",
                "title": "OS Command Injection in run_login_hook() via attacker-controlled req.body.hook",
                "vulnerability_information": "real_bug.py passes req.body.get('hook') directly into subprocess.run(user_hook, shell=True).",
                "impact": "Remote code execution.",
                "poc_verified": True,
                "poc_verified_runtime": True,
                "has_independent_runtime_oracle": True,
                "epistemic_status": "PROVEN_RUNTIME",
                "poe_level": 3,
                "staged": True,
                "status": "staged_ready",
                "source_rule_id": "SEM-CMD-001",
                "detected_by": ["bandit", "semgrep"],
                "z3_status": "sat",
                "proof_oracle_from_candidate_params": True,
                "structured_scope_id": 7001,
                "weakness_id": 19,
                "verification_backend": "docker",
                "poc_transcript": "HTTP/1.1 200 OK\nuid=0(root)\nPASS: command injection confirmed with req.body.hook",
                "taint_path": "req.body.hook -> subprocess.run(user_hook, shell=True)",
                "attacker_entry_point": "POST /login req.body.hook",
                "trust_boundary": "HTTP request body -> shell command execution",
                "sink_expression": "subprocess.run(user_hook, shell=True)",
            }
        ),
        encoding="utf-8",
    )

    scopes = [
        {
            "id": "7001",
            "asset_type": "SOURCE_CODE",
            "asset_identifier": "https://github.com/acme/app",
            "eligible_for_bounty": True,
            "eligible_for_submission": True,
            "instruction": "",
        }
    ]
    weaknesses = [{"id": "19", "name": "Improper Authentication", "external_id": "CWE-287"}]

    monkeypatch.setenv("HACKERONE_API_USERNAME", "researcher")
    monkeypatch.setenv("HACKERONE_API_TOKEN", "tok_dedup")

    staged_calls: list[Any] = []

    def _fake_stage(self: Any, draft: HackerOneReportDraft, **kwargs: Any) -> dict[str, Any]:
        staged_calls.append(draft)
        return {
            "status": "api_draft_staged",
            "staged": True,
            "auto_submitted": False,
            "program_handle": draft.program_handle,
            "draft_id": draft.draft_id,
            "report_intent_id": f"intent_{len(staged_calls)}",
        }

    monkeypatch.setattr(HackerOneApiClient, "list_report_intents", lambda self, **kw: [])
    monkeypatch.setattr(HackerOneApiClient, "list_my_reports", lambda self, **kw: [])
    monkeypatch.setattr(HackerOneApiClient, "get_program_scope", lambda self, h: scopes)
    monkeypatch.setattr(HackerOneApiClient, "list_program_weaknesses", lambda self, h, **kw: {"cwe-287": 19, "cwe-89": 67})
    monkeypatch.setattr(HackerOneApiClient, "stage_draft_via_api", _fake_stage)

    srv = TerminatorMCPServer(db_path=str(tmp_path / "mcp.db"))
    res_c1 = srv._execute_tool(
        "post_ready_drafts",
        {
            "output_dir": str(reports_root),
            "repo_path": str(repo_root),
            "dry_run": False,
            "structured_scopes": scopes,
            "enforce_lean4_gate": True,
        },
    )
    assert res_c1["staged_count"] == 1
    assert res_c1["skipped_noise_count"] == 2
    assert len(staged_calls) == 1
    # Verify R3 runtime-proven epistemic grading in Cycle 1
    assert staged_calls[0].epistemic_status == "PROVEN_RUNTIME"
    assert staged_calls[0].poe_level == 3
    assert staged_calls[0].poc_verified_runtime is True

    # Cycle 2: Replace clean_cycle1.json with a completely rephrased title on the SAME file + program + CWE
    draft_c1_path.unlink()
    (h1_dir / "clean_cycle2_rephrased.json").write_text(
        json.dumps(
            {
                "draft_id": "d_real_2_rephrased",
                "program_handle": "acme",
                "asset": "https://github.com/acme/app",
                "file_location": "real_bug.py:4",
                "weakness_cwe": "CWE-78",
                "severity_rating": "high",
                "title": "Completely Rephrased Duplicate Title for run_login_hook() Shell Bug",
                "vulnerability_information": "Different wording describing the exact same shell=True bug via req.body.hook in real_bug.py.",
                "impact": "Remote code execution.",
                "poc_verified": True,
                "poc_verified_runtime": True,
                "has_independent_runtime_oracle": True,
                "epistemic_status": "PROVEN_RUNTIME",
                "poe_level": 3,
                "staged": True,
                "status": "staged_ready",
                "source_rule_id": "SEM-CMD-001",
                "detected_by": ["bandit", "semgrep"],
                "z3_status": "sat",
                "proof_oracle_from_candidate_params": True,
                "structured_scope_id": 7001,
                "weakness_id": 19,
                "verification_backend": "docker",
                "poc_transcript": "HTTP/1.1 200 OK\nuid=0(root)\nPASS: shell injection reproduced",
                "taint_path": "req.body.hook -> subprocess.run(user_hook, shell=True)",
            }
        ),
        encoding="utf-8",
    )

    res_c2 = srv._execute_tool(
        "post_ready_drafts",
        {
            "output_dir": str(reports_root),
            "repo_path": str(repo_root),
            "dry_run": False,
            "structured_scopes": scopes,
            "enforce_lean4_gate": True,
        },
    )
    assert res_c2["staged_count"] == 0
    assert res_c2["skipped_duplicate_count"] >= 1
    assert len(staged_calls) == 1


def test_r6_r9_post_ready_drafts_honest_legacy_ticket_cap_and_lean4_archive_and_corroboration_gates(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Regression: legacy DB ticket poc_verified_runtime=True is capped at PoE 1 without independent oracle,
    and Lean 4 rejects missing archive references in body or uncorroborated poe_level=2."""
    reports_root = tmp_path / "reports"
    h1_dir = reports_root / "hackerone"
    h1_dir.mkdir(parents=True)

    # 1. Legacy DB ticket with poc_verified_runtime=True in DB but NO bdata/runtime oracle -> capped at PoE 1 AND blocked!
    md_legacy = h1_dir / "legacy_ticket.md"
    md_legacy.write_text("# Legacy Auth Bug\n\nAuth check missing.\n\n## Impact\nBypass.\n", encoding="utf-8")
    store = HackerOneTicketStore(db_path=h1_dir / "hackerone_tickets.db")
    store.upsert_draft(
        HackerOneReportDraft(
            draft_id="d_legacy_cap",
            fingerprint="fp_legacy_cap",
            program_handle="acme_cap",
            submit_url="https://hackerone.com/acme_cap/reports/new",
            title="Legacy DB Ticket Auth Bug",
            weakness_cwe="CWE-287",
            severity_rating="high",
            asset_identifier="https://github.com/acme/cap",
            evidence_lane="LANE_1_PROVEN",
            poe_level=3,
            epistemic_status="PROVEN_RUNTIME",
            poc_verified_runtime=True,
            vulnerability_information=md_legacy.read_text(encoding="utf-8"),
            impact="Bypass.",
            source_rule_id="SEM-AUTH-1",
            source_scanner="bandit+semgrep",
            scope_match_status="in_scope",
            markdown_path=str(md_legacy),
        ),
        state="ready_to_submit",
        poc_verified_runtime=True,
    )

    # 1b. Runtime-verified DB ticket with untrusted taint + reproduced runtime PoC passes Lean 4 at PoE 3 / PROVEN_RUNTIME
    md_z3 = h1_dir / "z3_ticket.md"
    md_z3.write_text("# Runtime Verified SQLi Bug\n\nreq.query.id reaches cursor.execute unsanitized.\n\n## Impact\nSQL Injection.\n", encoding="utf-8")
    bundle_z3 = h1_dir / "z3_ticket_bundle.json"
    bundle_z3.write_text(
        json.dumps(
            {
                "z3_status": "sat",
                "proof_oracle_from_candidate_params": True,
                "has_independent_runtime_oracle": True,
                "poc_verified_runtime": True,
                "verification_backend": "docker",
                "verification_meta": {"backend": "docker", "status": "runtime_verified"},
                "poc_transcript": "HTTP/1.1 200 OK\nPASS: SQLi reproduced",
                "file_path": "src/db_query.py",
                "line_number": 14,
                "weakness_id": 67,
                "taint_path": "req.query.id -> cursor.execute(sql)",
                "attacker_entry_point": "GET /users req.query.id",
                "trust_boundary": "HTTP query parameter -> SQL execution",
                "sink_expression": "cursor.execute(sql)",
            }
        ),
        encoding="utf-8",
    )
    store.upsert_draft(
        HackerOneReportDraft(
            draft_id="d_z3_pass",
            fingerprint="fp_z3_pass",
            program_handle="acme_cap",
            submit_url="https://hackerone.com/acme_cap/reports/new",
            title="Runtime Verified DB Ticket SQLi Bug",
            weakness_cwe="CWE-89",
            severity_rating="high",
            asset_identifier="https://github.com/acme/cap",
            evidence_lane="VERIFIED_EXPLOIT",
            poe_level=3,
            epistemic_status="PROVEN_RUNTIME",
            poc_verified_runtime=True,
            vulnerability_information=md_z3.read_text(encoding="utf-8"),
            impact="SQL Injection.",
            source_rule_id="SEM-SQLI-2",
            source_scanner="bandit+semgrep",
            scope_match_status="in_scope",
            markdown_path=str(md_z3),
            verification_backend="docker",
            poc_transcript="HTTP/1.1 200 OK\nPASS: SQLi reproduced",
            taint_path="req.query.id -> cursor.execute(sql)",
            file_path="src/db_query.py",
            line_number=14,
        ),
        state="ready_to_submit",
        poc_verified_runtime=True,
        bundle_path=str(bundle_z3),
    )

    # 2. Staged JSON with existing _verification.zip NOT referenced in body -> Lean 4 MUST block!
    zip_unref = h1_dir / "unref_zip_verification.zip"
    with zipfile.ZipFile(zip_unref, "w") as zf:
        zf.writestr("metadata.json", json.dumps({"ok": True}))
    (h1_dir / "unref_zip.json").write_text(
        json.dumps(
            {
                "draft_id": "d_unref_zip",
                "program_handle": "acme_cap",
                "asset": "https://github.com/acme/cap",
                "file_location": "src/app.py:5",
                "weakness_cwe": "CWE-287",
                "severity_rating": "high",
                "title": "Zip Present But Unreferenced In Body",
                "vulnerability_information": "Vulnerability info with no archive section or filename.",
                "impact": "High.",
                "poc_verified": True,
                "staged": True,
                "status": "staged_ready",
                "source_rule_id": "SEM-1",
                "source_scanner": "bandit, semgrep",
                "attachment_zip_path": str(zip_unref),
                "structured_scope_id": 6001,
                "weakness_id": 19,
            }
        ),
        encoding="utf-8",
    )

    # 3. Staged JSON with single scanner and poe_level=2 without real Z3/Lean4 witness -> Lean 4 MUST block!
    (h1_dir / "fake_poe2.json").write_text(
        json.dumps(
            {
                "draft_id": "d_fake_poe2",
                "program_handle": "acme_cap",
                "asset": "https://github.com/acme/cap",
                "file_location": "src/app2.py:9",
                "weakness_cwe": "CWE-287",
                "severity_rating": "high",
                "title": "Single Scanner Uncorroborated PoE2",
                "vulnerability_information": "No real Z3 witness.",
                "impact": "High.",
                "poc_verified": True,
                "staged": True,
                "status": "staged_ready",
                "source_rule_id": "SEM-2",
                "source_scanner": "semgrep",
                "poe_level": 2,
                "structured_scope_id": 6001,
                "weakness_id": 19,
            }
        ),
        encoding="utf-8",
    )

    scopes = [
        {
            "id": "6001",
            "asset_type": "SOURCE_CODE",
            "asset_identifier": "https://github.com/acme/cap",
            "eligible_for_bounty": True,
            "eligible_for_submission": True,
            "instruction": "",
        }
    ]
    weaknesses = [{"id": "19", "name": "Improper Authentication", "external_id": "CWE-287"}]

    monkeypatch.setenv("HACKERONE_API_USERNAME", "researcher")
    monkeypatch.setenv("HACKERONE_API_TOKEN", "tok_cap")
    staged_drafts: list[HackerOneReportDraft] = []

    def _fake_stage(self: Any, draft: HackerOneReportDraft, **kwargs: Any) -> dict[str, Any]:
        staged_drafts.append(draft)
        return {
            "status": "api_draft_staged",
            "staged": True,
            "auto_submitted": False,
            "program_handle": draft.program_handle,
            "draft_id": draft.draft_id,
        }

    monkeypatch.setattr(HackerOneApiClient, "list_report_intents", lambda self, **kw: [])
    monkeypatch.setattr(HackerOneApiClient, "list_my_reports", lambda self, **kw: [])
    monkeypatch.setattr(HackerOneApiClient, "get_program_scope", lambda self, h: scopes)
    monkeypatch.setattr(HackerOneApiClient, "list_program_weaknesses", lambda self, h, **kw: {"cwe-287": 19, "cwe-89": 67})
    monkeypatch.setattr(HackerOneApiClient, "stage_draft_via_api", _fake_stage)

    srv = TerminatorMCPServer(db_path=str(tmp_path / "cap_srv.db"))
    res = srv._execute_tool(
        "post_ready_drafts",
        {
            "output_dir": str(reports_root),
            "dry_run": False,
            "structured_scopes": scopes,
            "enforce_lean4_gate": True,
        },
    )
    # Only the runtime-verified ticket passes Lean 4 (PoE 3 / PROVEN_RUNTIME), while d_legacy_cap & d_unref_zip are blocked by Lean 4 and d_fake_poe2 is blocked by unsubstantiated single-detector filter!
    assert res["staged_count"] == 1
    assert res["skipped_lean4_count"] == 2
    assert len(staged_drafts) == 1
    assert staged_drafts[0].draft_id == "d_z3_pass"
    assert staged_drafts[0].epistemic_status == "PROVEN_RUNTIME"
    assert staged_drafts[0].evidence_lane == "VERIFIED_EXPLOIT"
    assert staged_drafts[0].poe_level == 3
    assert staged_drafts[0].poc_verified_runtime is True

    lean4_blocked = [r for r in res["results"] if r.get("status") == "blocked_lean4_quality_gate"]
    assert {r["draft_id"] for r in lean4_blocked} == {"d_legacy_cap", "d_unref_zip"}
    legacy_block = next(r for r in lean4_blocked if r["draft_id"] == "d_legacy_cap")
    assert legacy_block["lean4_quality_gate"]["facts"]["claimed_poe_level"] == 1
    assert legacy_block["lean4_quality_gate"]["facts"]["has_reproduced_runtime_poc"] is False
    noise_blocked = [r for r in res["results"] if r.get("status") == "skipped_noise_finding"]
    assert {r["draft_id"] for r in noise_blocked} == {"d_fake_poe2"}


def test_run_sandbox_verification_defaults_to_true_and_stays_epistemically_honest(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify run_sandbox_verification defaults to True across helpers/schemas while AST checks stay capped at PoE 1."""
    import inspect

    assert inspect.signature(bb._run_non_destructive_verification).parameters["run_sandbox"].default is True
    assert inspect.signature(bb.synthesize_and_stage_drafts).parameters["run_sandbox_verification"].default is True
    assert inspect.signature(bb.package_poc_verification_archive).parameters["run_sandbox_verification"].default is True
    assert inspect.signature(bb.validate_and_stage_hackerone_draft).parameters["run_sandbox_verification"].default is True

    schemas_by_name = {t["name"]: t["inputSchema"]["properties"] for t in bb.TOOLS_SCHEMA}
    for tool_name in ("bb_synthesize_and_stage_drafts", "bb_package_poc_archive", "bb_stage_hackerone_draft"):
        assert schemas_by_name[tool_name]["run_sandbox_verification"]["default"] is True

    monkeypatch.setattr(bb, "RFCHUNT_ROOT", tmp_path)
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "vuln.py").write_text("def f(req):\n    x = req.body.get('expr')\n    return eval(x)\n", encoding="utf-8")
    elig = _seed_elig(tmp_path, "acme_sbx")

    staged_out = tmp_path / "out" / "draft.json"
    res = bb.validate_and_stage_hackerone_draft(
        program_handle="acme_sbx",
        asset="https://github.com/acme/sbx",
        weakness_cwe="CWE-94",
        severity_rating="High",
        title="Code injection via eval() in f()",
        vulnerability_information=(
            "Passing untrusted user-controlled input directly into Python eval(x) inside src/vuln.py:3 "
            "allows arbitrary code execution across the untrusted API boundary."
        ),
        impact="Remote code execution.",
        poc_verified=True,
        out_path=str(staged_out),
        eligibility_db_path=str(elig),
        tickets_db_path=str(tmp_path / "out" / "tickets.db"),
        repo_path=str(repo),
        file_path="src/vuln.py",
        line_number=3,
    )
    # Defensive AST/static verification must NEVER overclaim PROVEN_RUNTIME / poe_level=3, and R3 blocks staging without runtime PoC
    assert res["status"] == "blocked_quality_gate"
    assert res["staged"] is False
    assert res["r3_rejection_code"] == "blocked_missing_runtime_poc"
    assert res["r3_gate"]["has_reproduced_runtime_poc"] is False

    # With reproduced runtime PoC + untrusted taint, validate_and_stage_hackerone_draft stages cleanly at poe_level=3
    res_rt = bb.validate_and_stage_hackerone_draft(
        program_handle="acme_sbx",
        asset="https://github.com/acme/sbx",
        weakness_cwe="CWE-94",
        severity_rating="High",
        title="Code injection via eval() in f()",
        vulnerability_information=(
            "Passing untrusted req.body.expr input directly into Python eval(x) inside src/vuln.py:3 "
            "allows arbitrary code execution across the untrusted API boundary."
        ),
        impact="Remote code execution.",
        poc_verified=True,
        poc_verified_runtime=True,
        verification_backend="docker",
        poc_transcript="HTTP/1.1 200 OK\nuid=0(root)\nPASS: eval RCE reproduced",
        taint_path="req.body.expr -> eval(x)",
        out_path=str(staged_out),
        eligibility_db_path=str(elig),
        tickets_db_path=str(tmp_path / "out" / "tickets.db"),
        repo_path=str(repo),
        file_path="src/vuln.py",
        line_number=3,
    )
    assert res_rt["status"] == "staged_ready"
    staged_payload = json.loads(staged_out.read_text(encoding="utf-8"))
    assert staged_payload["epistemic_status"] == "PROVEN_RUNTIME"
    assert staged_payload["poe_level"] == 3
    assert staged_payload["poc_verified_runtime"] is True


def test_rule_field_extraction_and_colocation_corroboration(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(bb, "RFCHUNT_ROOT", tmp_path)
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "runner.py").write_text(
        "\n" * 8
        + "import subprocess\n"
        + "def run_task(user_cmd):\n"
        + "    return subprocess.run(user_cmd, shell=True)\n"
        + "\n" * 60
        + "def helper_noop(x):\n"
        + "    return str(x)\n",
        encoding="utf-8",
    )

    # 1. Candidates with rule in `rule`, `check_id`, or `category` (not `rule_id`) must NOT be marked EMPTY
    for field_name, field_val in (("rule", "FAST-OODA-78"), ("check_id", "py.cmd.exec"), ("category", "command-injection")):
        cand = {
            "file_path": "src/runner.py",
            "line_number": 11,
            field_name: field_val,
            "cwe": "CWE-78",
            "detected_by": ["fast_ooda"],
            "attacker_entry_point": "POST /run body.cmd",
            "verification_transcript": "Taint reaches subprocess.run(shell=True)",
        }
        assert bb._classify_unsubstantiated_finding(cand, repo) is None

    # Generic fallback rule in `rule` / `check_id` MUST still be rejected
    assert bb._classify_unsubstantiated_finding(
        {"file_path": "src/runner.py", "line_number": 11, "rule": "RFCHUNT-SEC-001", "detected_by": ["fast_ooda"]},
        repo,
    ) is not None
    assert bb._classify_unsubstantiated_finding(
        {"file_path": "src/runner.py", "line_number": 11, "check_id": "GENERIC-SEC-001", "detected_by": ["fast_ooda"]},
        repo,
    ) is not None

    # 2. Co-location corroboration across distinct engines at same (basename, line // 5) bucket
    elig = _seed_elig(tmp_path, "acme_coloc")
    scopes = [
        {
            "id": "55010",
            "asset_type": "SOURCE_CODE",
            "asset_identifier": "https://github.com/acme/coloc",
            "eligible_for_bounty": True,
            "eligible_for_submission": True,
            "instruction": "",
        }
    ]
    weaknesses = [{"id": "78", "name": "OS Command Injection", "external_id": "CWE-78"}]

    # Two independent engines flagging the same 5-line bucket (lines 10 and 11 -> bucket 2) with DIFFERENT rule IDs
    # and without entry_point/verification_transcript: co-location yields multi-engine corroboration!
    res = bb.synthesize_and_stage_drafts(
        findings=[
            {
                "file_path": "src/runner.py",
                "line_number": 10,
                "check_id": "semgrep.py.subprocess-shell",
                "cwe": "CWE-78",
                "severity": "high",
                "detected_by": ["semgrep"],
                "z3_status": "sat",
                "proof_oracle_from_candidate_params": True,
                "has_independent_runtime_oracle": True,
                "poc_verified_runtime": True,
                "verification_backend": "docker",
                "poc_transcript": "HTTP/1.1 200 OK\nuid=0(root)\nPASS: subprocess shell injection reproduced",
                "taint_path": "req.body.cmd -> subprocess.run(user_cmd, shell=True)",
                "title": "OS Command Injection in run_task via shell=True",
                "description": "Untrusted req.body.cmd reaches subprocess.run with shell=True.",
                "github_url": "https://github.com/acme/coloc",
            },
            {
                "file_path": "src/runner.py",
                "line_number": 11,
                "rule": "B602",
                "cwe": "CWE-78",
                "severity": "high",
                "detected_by": ["bandit"],
                "z3_status": "sat",
                "proof_oracle_from_candidate_params": True,
                "has_independent_runtime_oracle": True,
                "poc_verified_runtime": True,
                "verification_backend": "docker",
                "poc_transcript": "HTTP/1.1 200 OK\nuid=0(root)\nPASS: subprocess shell injection reproduced",
                "taint_path": "req.body.cmd -> subprocess.run(user_cmd, shell=True)",
                "title": "Subprocess call with shell=True in run_task",
                "description": "Bandit B602 shell=True sink from req.body.cmd.",
                "github_url": "https://github.com/acme/coloc",
            },
            # Distant single-engine finding (line 72 -> bucket 14) must NOT be corroborated
            {
                "file_path": "src/runner.py",
                "line_number": 72,
                "rule": "HEUR-ONLY-1",
                "cwe": "CWE-20",
                "severity": "medium",
                "detected_by": ["heuristics"],
                "title": "Distant single-detector hit",
                "github_url": "https://github.com/acme/coloc",
            },
        ],
        program_handle="acme_coloc",
        repo_path=str(repo),
        out_dir=str(tmp_path / "out_coloc"),
        max_drafts=5,
        dry_run=False,
        eligibility_db_path=str(elig),
        tickets_db_path=str(tmp_path / "out_coloc" / "tickets.db"),
        create_verification_zip=True,
        structured_scopes=scopes,
        program_weaknesses=weaknesses,
        enforce_lean4_gate=True,
    )
    assert res["filtered_unsubstantiated_count"] == 1
    assert res["staged_count"] >= 1
    assert any("filtered_unsubstantiated_single_detector" in r for r in res["rejected_reasons"])
    staged_payload = json.loads(Path(res["staged_drafts"][0]["json_path"]).read_text(encoding="utf-8"))
    assert "semgrep" in staged_payload["source_scanner"].lower()
    assert "bandit" in staged_payload["source_scanner"].lower()


