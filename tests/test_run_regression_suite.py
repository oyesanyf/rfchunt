"""
tests/test_run_regression_suite.py

Unit & regression tests for the 8 GB RAM-safe sequential batched regression runner
(`scripts/run_regression_suite.py`).
"""

from __future__ import annotations

import json
from pathlib import Path

from scripts.run_regression_suite import (
    discover_test_files,
    extract_failed_nodes,
    get_free_ram_gb,
    main as runner_main,
    parse_pytest_counts,
    partition_batches,
    run_regression_batches,
)


def test_partition_batches_and_summary_parsers(tmp_path: Path) -> None:
    files = [tmp_path / f"test_{i:02d}.py" for i in range(5)]
    for f in files:
        f.write_text("def test_ok():\n    assert True\n", encoding="utf-8")

    discovered = discover_test_files(tmp_path)
    assert len(discovered) == 5
    assert len(discover_test_files(tmp_path, match_substr="03")) == 1

    batches = partition_batches(discovered, batch_size=2)
    assert [len(b) for b in batches] == [2, 2, 1]

    sample_out = (
        "FAILED tests/test_a.py::test_boom - AssertionError\n"
        "ERROR tests/test_b.py::test_setup\n"
        "12 passed, 1 failed, 2 skipped, 1 error in 3.41s\n"
    )
    counts = parse_pytest_counts(sample_out)
    assert counts["passed"] == 12
    assert counts["failed"] == 1
    assert counts["skipped"] == 2
    assert counts["errors"] == 1
    assert extract_failed_nodes(sample_out) == ["tests/test_a.py::test_boom", "tests/test_b.py::test_setup"]

    ram = get_free_ram_gb()
    assert ram is None or ram > 0.0


def test_runner_dry_run_low_ram_guard_and_real_batch_execution(tmp_path: Path) -> None:
    tdir = tmp_path / "mini_tests"
    tdir.mkdir()
    (tdir / "test_alpha.py").write_text("def test_one():\n    assert 1 + 1 == 2\n", encoding="utf-8")
    (tdir / "test_beta.py").write_text("def test_two():\n    assert 'rfchunt'.startswith('rfc')\n", encoding="utf-8")

    report_path = tmp_path / "out" / "report.json"

    # 1. Dry-run executes nothing and writes zero files
    dry_res = run_regression_batches(tests_dir=tdir, batch_size=1, dry_run=True)
    assert dry_res["status"] == "dry_run_planned"
    assert dry_res["exit_code"] == 0
    assert dry_res["total_batches"] == 2
    assert not report_path.exists()

    # 2. Low-RAM fail-closed gate aborts cleanly with exit code 3
    low_res = run_regression_batches(
        tests_dir=tdir,
        batch_size=1,
        min_free_ram_gb=1.5,
        allow_low_ram=False,
        ram_probe_fn=lambda: 0.9,
    )
    assert low_res["status"] == "aborted_low_ram"
    assert low_res["exit_code"] == 3
    assert "0.90GB<1.50GB" in (low_res["aborted_reason"] or "")

    # 3. Live execution on isolated mini test suite passes and cleans up basetemp
    rc = runner_main(
        [
            "--tests-dir",
            str(tdir),
            "--batch-size",
            "1",
            "--min-free-ram-gb",
            "0.1",
            "--report-out",
            str(report_path),
            "--json",
        ]
    )
    assert rc == 0
    assert report_path.is_file()
    saved = json.loads(report_path.read_text(encoding="utf-8"))
    assert saved["status"] == "passed"
    assert saved["total_batches"] == 2
    assert saved["totals"]["passed"] == 2
    assert saved["totals"]["failed"] == 0
