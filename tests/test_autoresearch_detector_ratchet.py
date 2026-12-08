"""
Black-Box Acceptance & Regression Tests for RFCHunt Autoresearch Detector Ratchet.

Covers:
1. Program & Schema Integrity (`AUTORESEARCH_PROGRAM.md`, `rules/autoresearch_structural_rules.json`,
   `load_structural_rules_pack()`, 12-CWE coverage, positive/negative/adversarial_comment self-tests)
2. Fail-Closed Scope / ReDoS / Anti-Mock Guards (`FORBIDDEN_SINGLE_TOKEN_MOCKS`, nested quantifiers,
   invalid templates/fixtures, crash isolation without overwriting baseline)
3. Zero-False-Promotion Law (Suite A false promotion > 0.0 and Suite B patched_code FP > 0 strictly
   gated to `gate_passed=False`, `score=0.0`, `status="discard"`)
4. Local Multi-Iteration Ratchet End-to-End (CLI `rfc_hunt_swarm.py autoresearch ... --json`,
   `--dry-run --json`, TSV/JSONL/`best_rules.json`, monotonic score, zero-FP on all kept iterations)
5. Local Ollama Timeout Fallback (400ms timeout against unresponsive loopback endpoint falls back
   cleanly to deterministic mutator without hanging)
6. MCP Tool Contract (`TerminatorMCPServer` `tools/list`, `tools/call` on `autoresearch_detector_ratchet`,
   `shell=True` rejection with `-32001`)
7. Baseline Protection (default CLI run without `--autoresearch-write-rules` leaves
   `rules/autoresearch_structural_rules.json` byte-for-byte unchanged)
"""

from __future__ import annotations

import csv
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import threading
import time
from typing import Any, Dict, List

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from benchmarks.datasets.cve_patched_pairs import CVE_PATCHED_PAIRS  # noqa: E402
from engine import autoresearch_detector_ratchet as adr  # noqa: E402
from engine.autoresearch_detector_ratchet import (  # noqa: E402
    AutoresearchDetectorEvaluator,
    AutoresearchDetectorRatchet,
    DEFAULT_RULES_PATH,
    FORBIDDEN_SINGLE_TOKEN_MOCKS,
    PROGRAM_SPEC_PATH,
    StructuralRuleEntry,
    StructuralRulePack,
    propose_rule_mutation_ollama,
    run_autoresearch_detector_ratchet,
    validate_regex_pattern,
)
from engine.structural_detector_compiler import (  # noqa: E402
    STRUCTURAL_TEMPLATE_IDS,
    evaluate_rules_pack,
    execute_structural_template,
    load_structural_rules_pack,
)
from mcp_server import TerminatorMCPServer  # noqa: E402


EXPECTED_12_CWES = {
    "CWE-22",
    "CWE-78",
    "CWE-89",
    "CWE-502",
    "CWE-79",
    "CWE-94",
    "CWE-918",
    "CWE-1284",
    "CWE-863",
    "CWE-345",
    "CWE-636",
    "CWE-362",
}


def _run_cli(args: List[str], *, timeout: int = 90) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    return subprocess.run(
        [sys.executable, "-u", str(REPO_ROOT / "rfc_hunt_swarm.py"), *args],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        env=env,
    )


# =============================================================================
# 1. Program & Schema Integrity
# =============================================================================


def test_program_and_schema_integrity() -> None:
    assert PROGRAM_SPEC_PATH.is_file(), f"Missing {PROGRAM_SPEC_PATH}"
    program_text = PROGRAM_SPEC_PATH.read_text(encoding="utf-8")
    assert "Zero-False-Promotion Law" in program_text
    assert "rules/autoresearch_structural_rules.json" in program_text

    assert DEFAULT_RULES_PATH.is_file(), f"Missing {DEFAULT_RULES_PATH}"
    pack = StructuralRulePack.load(DEFAULT_RULES_PATH)
    valid, errs = pack.validate()
    assert valid is True, f"Rule pack validation failed: {errs}"
    assert errs == []

    specs = load_structural_rules_pack(DEFAULT_RULES_PATH)
    assert len(specs) >= 12
    covered_cwes = {s.cwe_id.upper() for s in specs}
    assert EXPECTED_12_CWES.issubset(covered_cwes), (
        f"Missing expected CWEs: {sorted(EXPECTED_12_CWES - covered_cwes)}"
    )

    for spec in specs:
        assert spec.template_id in STRUCTURAL_TEMPLATE_IDS
        assert spec.self_test_passed is True, f"Self-test failed for {spec.cwe_id}"
        assert spec.positive_test_hits >= 1, f"Expected >=1 positive hit for {spec.cwe_id}"
        assert spec.negative_test_hits == 0, f"Expected 0 negative hits for {spec.cwe_id}"
        assert spec.adversarial_comment_test_hits == 0, (
            f"Expected 0 adversarial comment hits for {spec.cwe_id}"
        )
        assert spec.self_test_precision == 1.0

    # Verify evaluate_rules_pack detects vulnerable sample and stays silent on comments
    vuln_matches = evaluate_rules_pack(
        DEFAULT_RULES_PATH,
        "def run_cmd(user_input: str):\n    return subprocess.check_output(user_input, shell=True)\n",
        ".py",
        cwe_filter="CWE-78",
    )
    assert len(vuln_matches) >= 1
    comment_matches = evaluate_rules_pack(
        DEFAULT_RULES_PATH,
        "# return subprocess.check_output(user_input, shell=True)\n",
        ".py",
        cwe_filter="CWE-78",
    )
    assert comment_matches == []


# =============================================================================
# 2. Fail-Closed Scope / ReDoS / Anti-Mock Guards
# =============================================================================


@pytest.mark.parametrize("mock_token", ["eval", "exec", "open", "pickle", "\\beval\\b"])
def test_rejects_forbidden_single_token_mocks(mock_token: str) -> None:
    ok, reason = validate_regex_pattern(mock_token, role="sink")
    assert ok is False, f"Expected mock token {mock_token!r} to be rejected"
    assert reason

    pack = StructuralRulePack.load(DEFAULT_RULES_PATH).clone()
    pack.rules[0].sink_patterns.append(mock_token)
    valid, errs = pack.validate()
    assert valid is False
    assert any("mock" in e.lower() or "context" in e.lower() for e in errs)


@pytest.mark.parametrize("redos_pat", ["(a+)+", "(.*)+", r"(\w+\s*)+", ".*.*", ".*"])
def test_rejects_redos_nested_quantifiers_and_wildcards(redos_pat: str) -> None:
    ok, _ = validate_regex_pattern(redos_pat, role="sink")
    assert ok is False, f"Expected ReDoS/wildcard pattern {redos_pat!r} to be rejected"

    pack = StructuralRulePack.load(DEFAULT_RULES_PATH).clone()
    pack.rules[0].sink_patterns.append(redos_pat)
    valid, errs = pack.validate()
    assert valid is False
    assert len(errs) >= 1


def test_rejects_invalid_templates_cwe_and_missing_self_tests(tmp_path: Path) -> None:
    pack = StructuralRulePack.load(DEFAULT_RULES_PATH).clone()
    pack.rules[0].template_id = "UNKNOWN_TEMPLATE_XYZ"
    pack.rules[0].cwe_id = "NOT-A-CWE"
    pack.rules[0].self_tests["negative"] = ""
    valid, errs = pack.validate()
    assert valid is False
    assert any("template_id" in e for e in errs)
    assert any("cwe_id" in e for e in errs)
    assert any("self_tests.negative" in e for e in errs)

    # Evaluator fails closed without raising
    ev = AutoresearchDetectorEvaluator()
    metrics = ev.evaluate(pack, run_suite_a=False)
    assert metrics.gate_passed is False
    assert metrics.score == 0.0
    assert len(metrics.gate_failure_reasons) >= 1

    # Ratchet refuses invalid initial pack without creating corrupt best_rules.json
    bad_rules = tmp_path / "bad_rules.json"
    pack.save(bad_rules)
    out_dir = tmp_path / "bad_out"
    with pytest.raises(ValueError, match="Initial rule pack invalid"):
        run_autoresearch_detector_ratchet(
            rules_path=bad_rules,
            output_dir=out_dir,
            max_iterations=2,
        )
    assert not (out_dir / "best_rules.json").exists()


def test_ratchet_crash_mutation_does_not_overwrite_baseline(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rules_copy = tmp_path / "rules.json"
    StructuralRulePack.load(DEFAULT_RULES_PATH).save(rules_copy)
    before_bytes = rules_copy.read_bytes()

    def _inject_redos_mutation(pack: StructuralRulePack, *args: Any, **kwargs: Any):
        mutated = pack.clone()
        mutated.rules[0].sink_patterns.append("(a+)+")
        return mutated, "malicious ReDoS mutation"

    monkeypatch.setattr(adr, "mutate_rule_pack_deterministic", _inject_redos_mutation)
    out_dir = tmp_path / "crash_out"
    res = run_autoresearch_detector_ratchet(
        rules_path=rules_copy,
        output_dir=out_dir,
        max_iterations=2,
        max_total_wall_secs=30.0,
        update_rules=True,
    )
    assert res["crashed_count"] == 2
    assert res["kept_count"] == 0
    assert res["best_score"] == res["baseline_score"]
    assert rules_copy.read_bytes() == before_bytes
    best_loaded = StructuralRulePack.load(out_dir / "best_rules.json")
    assert best_loaded.validate()[0] is True


# =============================================================================
# 3. Zero-False-Promotion Law
# =============================================================================


def test_zero_false_promotion_law_on_patched_code_fp() -> None:
    pack = StructuralRulePack.load(DEFAULT_RULES_PATH).clone()
    # Mutate CWE-78 rule to match ANY subprocess call and remove guards so patched_code triggers FP
    cwe78 = next(r for r in pack.rules if r.cwe_id == "CWE-78")
    cwe78.guard_patterns = []
    cwe78.sink_patterns = [r"\bsubprocess\.(?:run|Popen|call|check_output|check_call)\s*\("]

    evaluator = AutoresearchDetectorEvaluator()
    metrics = evaluator.evaluate(pack, run_suite_a=True)
    assert metrics.patched_false_positives > 0
    assert metrics.fp > 0
    assert metrics.gate_passed is False
    assert metrics.score == 0.0
    assert any("patched_false_positives" in r for r in metrics.gate_failure_reasons)


def test_zero_false_promotion_law_on_suite_a_violation_and_ratchet_discard(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rules_copy = tmp_path / "rules.json"
    StructuralRulePack.load(DEFAULT_RULES_PATH).save(rules_copy)

    # First verify evaluator fails closed if Suite A reports false_promotion_rate > 0.0
    monkeypatch.setattr(
        adr,
        "run_adversarial_false_claim_suite",
        lambda: {"total_cases": 5, "false_promotions": 1, "false_promotion_rate": 0.2},
    )
    evaluator = AutoresearchDetectorEvaluator()
    baseline_pack = StructuralRulePack.load(rules_copy)
    m_suite_a = evaluator.evaluate(baseline_pack, run_suite_a=True)
    assert m_suite_a.false_promotion_rate == pytest.approx(0.2)
    assert m_suite_a.gate_passed is False
    assert m_suite_a.score == 0.0

    # Restore real Suite A and inject a patched-FP mutation inside a real ratchet loop
    monkeypatch.undo()

    def _patched_fp_mutator(pack: StructuralRulePack, *args: Any, **kwargs: Any):
        mutated = pack.clone()
        cwe78 = next(r for r in mutated.rules if r.cwe_id == "CWE-78")
        cwe78.guard_patterns = []
        cwe78.sink_patterns = [r"\bsubprocess\.(?:run|Popen|call|check_output|check_call)\s*\("]
        return mutated, "adversarial guard-strip triggering patched_code FP"

    monkeypatch.setattr(adr, "mutate_rule_pack_deterministic", _patched_fp_mutator)
    out_dir = tmp_path / "zfp_out"
    res = run_autoresearch_detector_ratchet(
        rules_path=rules_copy,
        output_dir=out_dir,
        max_iterations=2,
        max_total_wall_secs=30.0,
        update_rules=True,
    )
    assert res["kept_count"] == 0
    assert res["discarded_count"] == 2
    assert res["zero_false_promotion_invariant_held"] is True
    for rec in res["records"]:
        if rec["iter"] > 0:
            assert rec["status"] == "discard"
            assert rec["score"] == 0.0
            assert rec["metrics"]["gate_passed"] is False
            assert rec["metrics"]["patched_false_positives"] > 0


# =============================================================================
# 4. Local Multi-Iteration Ratchet End-to-End (CLI + API)
# =============================================================================


def test_cli_autoresearch_end_to_end_and_artifacts(tmp_path: Path) -> None:
    out_dir = tmp_path / "cli_autoresearch_out"
    proc = _run_cli(
        [
            "autoresearch",
            "--autoresearch-iters",
            "6",
            "--autoresearch-budget-secs",
            "45",
            "--autoresearch-out",
            str(out_dir),
            "--json",
        ],
        timeout=90,
    )
    assert proc.returncode == 0, f"stderr:\n{proc.stderr}\nstdout:\n{proc.stdout}"
    payload = json.loads(proc.stdout)

    assert payload["status"] == "completed"
    assert payload["iterations_executed"] == 6
    assert payload["best_score"] >= payload["baseline_score"]
    assert payload["zero_false_promotion_invariant_held"] is True

    tsv_path = Path(payload["results_tsv"])
    history_path = Path(payload["history_jsonl"])
    best_rules_path = Path(payload["best_rules_path"])
    assert tsv_path.is_file()
    assert history_path.is_file()
    assert best_rules_path.is_file()

    with tsv_path.open("r", encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f, delimiter="\t"))
    assert len(rows) == 7  # iter 0 baseline + 6 iterations
    statuses = [r["status"] for r in rows]
    assert statuses[0] == "baseline"
    assert "keep" in statuses, f"Expected at least one 'keep' decision, got {statuses}"
    assert "discard" in statuses, f"Expected at least one 'discard' decision, got {statuses}"

    for r in rows:
        if r["status"] in ("baseline", "keep"):
            assert float(r["fpr_suite_a"]) == 0.0
            assert int(r["patched_fp"]) == 0
            assert float(r["self_test_prec"]) == 1.0

    history_records = [
        json.loads(line)
        for line in history_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert len(history_records) == 7
    kept_scores = [rec["score"] for rec in history_records if rec["status"] in ("baseline", "keep")]
    assert kept_scores == sorted(kept_scores), f"Kept scores must be monotonic: {kept_scores}"

    best_specs = load_structural_rules_pack(best_rules_path)
    assert len(best_specs) >= 12
    assert all(s.self_test_passed for s in best_specs)


def test_cli_autoresearch_dry_run_json(tmp_path: Path) -> None:
    out_dir = tmp_path / "dry_out"
    proc = _run_cli(
        [
            "autoresearch",
            "--dry-run",
            "--json",
            "--autoresearch-out",
            str(out_dir),
        ],
        timeout=60,
    )
    assert proc.returncode == 0, f"stderr:\n{proc.stderr}\nstdout:\n{proc.stdout}"
    plan = json.loads(proc.stdout)
    assert plan["dry_run"] is True
    assert plan["active_mode"] == "autoresearch"
    assert plan["side_effects"]["network_packets_sent"] == 0
    assert plan["side_effects"]["filesystem_mutations"] == 0
    assert not out_dir.exists()


# =============================================================================
# 5. Local Ollama Timeout Fallback
# =============================================================================


def test_local_ollama_timeout_fallback_does_not_hang(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Bind a silent TCP server on 127.0.0.1 that accepts connections and never writes HTTP response
    # to verify strict ~400ms timeout enforcement and deterministic fallback.
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    port = srv.getsockname()[1]
    stop_evt = threading.Event()
    held_conns: List[socket.socket] = []

    def _accept_and_stall() -> None:
        srv.settimeout(0.2)
        while not stop_evt.is_set():
            try:
                conn, _ = srv.accept()
                held_conns.append(conn)
            except socket.timeout:
                continue
            except OSError:
                break

    t = threading.Thread(target=_accept_and_stall, daemon=True)
    t.start()
    try:
        monkeypatch.setattr(adr, "OLLAMA_BASE_URL", f"http://127.0.0.1:{port}")
        pack = StructuralRulePack.load(DEFAULT_RULES_PATH)
        ev = AutoresearchDetectorEvaluator()
        baseline = ev.evaluate(pack, run_suite_a=False)

        t0 = time.monotonic()
        proposal = propose_rule_mutation_ollama(pack, baseline, probe_timeout_secs=0.40)
        probe_elapsed = time.monotonic() - t0
        assert proposal is None
        assert probe_elapsed < 1.5, f"Ollama probe hung for {probe_elapsed:.2f}s"

        out_dir = tmp_path / "llm_fallback_out"
        t1 = time.monotonic()
        res = run_autoresearch_detector_ratchet(
            rules_path=DEFAULT_RULES_PATH,
            output_dir=out_dir,
            max_iterations=2,
            max_total_wall_secs=20.0,
            use_llm=True,
        )
        run_elapsed = time.monotonic() - t1
        assert res["status"] == "completed"
        assert res["iterations_executed"] == 2
        assert run_elapsed < 10.0, f"Ratchet with hanging Ollama hung for {run_elapsed:.2f}s"
        for rec in res["records"]:
            if rec["iter"] > 0:
                assert rec["driver"] == "deterministic"
    finally:
        stop_evt.set()
        for c in held_conns:
            try:
                c.close()
            except Exception:
                pass
        srv.close()
        t.join(timeout=2.0)


# =============================================================================
# 6. MCP Tool Contract
# =============================================================================


def test_mcp_tool_contract_autoresearch_detector_ratchet(tmp_path: Path) -> None:
    db_file = tmp_path / "mcp_test.db"
    out_dir = tmp_path / "mcp_autoresearch_out"
    with TerminatorMCPServer(db_path=str(db_file)) as server:
        list_resp = server.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        tools = list_resp["result"]["tools"]
        tool_names = {t["name"] for t in tools}
        assert "autoresearch_detector_ratchet" in tool_names

        # Reject shell=True with JSON-RPC error code -32001
        shell_resp = server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "autoresearch_detector_ratchet",
                    "arguments": {"shell": True, "output_dir": str(out_dir)},
                },
            }
        )
        assert "error" in shell_resp
        assert shell_resp["error"]["code"] == -32001

        # Dry-run execution via MCP
        dry_resp = server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "autoresearch_detector_ratchet",
                    "arguments": {"dry_run": True, "output_dir": str(out_dir)},
                },
            }
        )
        dry_payload = json.loads(dry_resp["result"]["content"][0]["text"])
        assert dry_payload["status"] == "dry_run_autoresearch_ready"
        assert dry_payload["dry_run"] is True
        assert dry_payload["rules_valid"] is True

        # Short local multi-iteration execution via MCP
        run_resp = server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "autoresearch_detector_ratchet",
                    "arguments": {
                        "max_iterations": 2,
                        "budget_secs": 30.0,
                        "output_dir": str(out_dir),
                        "use_llm": False,
                    },
                },
            }
        )
        assert "result" in run_resp, f"Unexpected MCP error: {run_resp}"
        run_payload = json.loads(run_resp["result"]["content"][0]["text"])
        assert run_payload["status"] == "completed"
        assert run_payload["iterations_executed"] == 2
        assert run_payload["zero_false_promotion_invariant_held"] is True
        assert (out_dir / "results.tsv").is_file()
        assert (out_dir / "history.jsonl").is_file()
        assert (out_dir / "best_rules.json").is_file()


# =============================================================================
# 7. Baseline Protection
# =============================================================================


def test_default_cli_run_without_write_rules_does_not_mutate_baseline(tmp_path: Path) -> None:
    before_bytes = DEFAULT_RULES_PATH.read_bytes()
    before_sha = hashlib.sha256(before_bytes).hexdigest()

    out_dir = tmp_path / "baseline_protect_out"
    proc = _run_cli(
        [
            "autoresearch",
            "--autoresearch-iters",
            "6",
            "--autoresearch-budget-secs",
            "45",
            "--autoresearch-out",
            str(out_dir),
            "--json",
        ],
        timeout=90,
    )
    assert proc.returncode == 0, f"stderr:\n{proc.stderr}\nstdout:\n{proc.stdout}"
    payload = json.loads(proc.stdout)
    assert payload["kept_count"] >= 1
    assert payload["best_score"] > payload["baseline_score"]

    after_bytes = DEFAULT_RULES_PATH.read_bytes()
    after_sha = hashlib.sha256(after_bytes).hexdigest()
    assert after_sha == before_sha, "Baseline rules/autoresearch_structural_rules.json was mutated!"
    assert after_bytes == before_bytes


# =============================================================================
# 8. Challenger Gate 2 Regression Tests
# =============================================================================


def test_regression_cli_zero_iters_and_zero_budget_fail_closed(tmp_path: Path) -> None:
    proc_zero_iters = _run_cli(
        [
            "autoresearch",
            "--autoresearch-iters",
            "0",
            "--autoresearch-budget-secs",
            "30",
            "--autoresearch-out",
            str(tmp_path / "zero_iters_out"),
            "--json",
        ],
        timeout=60,
    )
    assert proc_zero_iters.returncode == 0, proc_zero_iters.stderr
    payload = json.loads(proc_zero_iters.stdout)
    assert payload["iterations_executed"] == 0, (
        f"Expected 0 iterations when --autoresearch-iters 0 is passed, got {payload['iterations_executed']}"
    )

    proc_zero_budget = _run_cli(
        [
            "autoresearch",
            "--autoresearch-iters",
            "2",
            "--autoresearch-budget-secs",
            "0",
            "--autoresearch-out",
            str(tmp_path / "zero_budget_out"),
            "--json",
        ],
        timeout=60,
    )
    assert proc_zero_budget.returncode != 0, (
        "Expected --autoresearch-budget-secs 0 to fail closed, but CLI exited 0"
    )


def test_regression_malformed_rules_json_rejects_nan_and_non_dict_entries(tmp_path: Path) -> None:
    base_raw = json.loads(DEFAULT_RULES_PATH.read_text(encoding="utf-8"))

    nan_path = tmp_path / "nan_rules.json"
    nan_text = json.dumps(base_raw).replace('"AUTO-CWE22-PATH-TRAVERSAL"', "NaN")
    nan_path.write_text(nan_text, encoding="utf-8")
    with pytest.raises(ValueError):
        pack = StructuralRulePack.load(nan_path)
        ok, errs = pack.validate()
        if not ok:
            raise ValueError(errs)

    corrupt_elem_path = tmp_path / "corrupt_elem.json"
    bad_raw = json.loads(json.dumps(base_raw))
    bad_raw["rules"].append("corrupt_string_entry")
    corrupt_elem_path.write_text(json.dumps(bad_raw), encoding="utf-8")
    with pytest.raises(ValueError):
        StructuralRulePack.load(corrupt_elem_path)


@pytest.mark.parametrize("redos_pat", ["(a|a?)+", "(a|aa)+"])
def test_regression_rejects_alternation_and_optional_redos_patterns(redos_pat: str) -> None:
    ok, _ = validate_regex_pattern(redos_pat, role="sink")
    assert ok is False, f"Expected ReDoS pattern {redos_pat!r} to be rejected"

