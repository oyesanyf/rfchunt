#!/usr/bin/env python3
"""
RFCHunt 8 GB RAM-Safe Sequential Batched Regression Runner (`scripts/run_regression_suite.py`).
===============================================================================================
Executes the full `tests/test_*.py` suite strictly sequentially in small memory-bounded batches:
  - Checks live Free Physical RAM before every batch (`>= 1.5 GB` default fail-closed threshold).
  - Enforces process-scoped `RFCHUNT_OFFLINE=1`, `PYTHONDONTWRITEBYTECODE=1`, and
    `SEMGREP_ENABLE_VERSION_CHECK=0` (zero Registry / global PATH mutations).
  - Places `--basetemp` strictly under `%TEMP%` outside watched IDE directories and removes it
    immediately after each batch (`shell=False`, `CREATE_NO_WINDOW` on Windows).
  - Produces a structured JSON summary of passed/failed/skipped counts and failing node IDs.
"""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from engine.host_containment import silent_subprocess_run

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000) if os.name == "nt" else 0

_COUNT_RX = re.compile(r"(\d+)\s+(passed|failed|skipped|errors?|xfailed|xpassed)\b", re.IGNORECASE)
_FAILED_NODE_RX = re.compile(r"^(?:FAILED|ERROR)\s+(\S+)", re.MULTILINE)


class _MemoryStatusEx(ctypes.Structure):
    _fields_ = [
        ("dwLength", ctypes.c_ulong),
        ("dwMemoryLoad", ctypes.c_ulong),
        ("ullTotalPhys", ctypes.c_ulonglong),
        ("ullAvailPhys", ctypes.c_ulonglong),
        ("ullTotalPageFile", ctypes.c_ulonglong),
        ("ullAvailPageFile", ctypes.c_ulonglong),
        ("ullTotalVirtual", ctypes.c_ulonglong),
        ("ullAvailVirtual", ctypes.c_ulonglong),
        ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
    ]


def get_free_ram_gb() -> float | None:
    """Returns live Free Physical RAM in GiB using native OS APIs (zero subprocess overhead)."""
    if os.name == "nt":
        try:
            stat = _MemoryStatusEx()
            stat.dwLength = ctypes.sizeof(_MemoryStatusEx)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
                return round(float(stat.ullAvailPhys) / (1024.0**3), 2)
        except Exception:  # noqa: BLE001
            return None
        return None

    meminfo = Path("/proc/meminfo")
    if meminfo.is_file():
        try:
            for line in meminfo.read_text(encoding="utf-8", errors="ignore").splitlines():
                if line.startswith("MemAvailable:"):
                    parts = line.split()
                    if len(parts) >= 2:
                        return round(float(parts[1]) / (1024.0**2), 2)
        except OSError:
            return None
    return None


def discover_test_files(tests_dir: Path, match_substr: str = "") -> list[Path]:
    """Discovers `test_*.py` files in deterministic sorted order."""
    if not tests_dir.is_dir():
        return []
    files = sorted(p for p in tests_dir.glob("test_*.py") if p.is_file())
    if match_substr and match_substr.strip():
        needle = match_substr.strip().lower()
        files = [p for p in files if needle in p.name.lower()]
    return files


def partition_batches(items: Sequence[Path], batch_size: int) -> list[list[Path]]:
    """Splits test files into fixed-size deterministic sequential batches."""
    eff_size = max(1, int(batch_size or 1))
    return [list(items[i : i + eff_size]) for i in range(0, len(items), eff_size)]


def parse_pytest_counts(output_text: str) -> dict[str, int]:
    """Extracts passed/failed/skipped/error counts from pytest summary tail."""
    counts = {"passed": 0, "failed": 0, "skipped": 0, "errors": 0, "xfailed": 0, "xpassed": 0}
    tail = "\n".join((output_text or "").splitlines()[-40:])
    for m in _COUNT_RX.finditer(tail):
        val = int(m.group(1))
        key = m.group(2).lower()
        if key.startswith("error"):
            counts["errors"] = val
        elif key in counts:
            counts[key] = val
    return counts


def extract_failed_nodes(output_text: str) -> list[str]:
    """Extracts unique failing/erroring pytest node IDs from short test summary output."""
    seen: set[str] = set()
    out: list[str] = []
    for m in _FAILED_NODE_RX.finditer(output_text or ""):
        node = m.group(1).strip()
        if node and node not in seen:
            seen.add(node)
            out.append(node)
    return out


def run_regression_batches(
    *,
    tests_dir: Path,
    batch_size: int = 12,
    min_free_ram_gb: float = 1.5,
    allow_low_ram: bool = False,
    match_substr: str = "",
    pytest_k: str = "",
    timeout_per_batch: float | None = None,
    dry_run: bool = False,
    stop_on_fail: bool = False,
    python_exe: str | None = None,
    cwd: Path | None = None,
    ram_probe_fn: Any = None,
    live_progress: bool = False,
    report_out: Path | None = None,
) -> dict[str, Any]:
    """Executes all discovered pytest files sequentially in memory-bounded batches."""
    started_utc = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    eff_cwd = (cwd or REPO_ROOT).resolve()
    eff_python = python_exe or sys.executable
    probe_ram = ram_probe_fn or get_free_ram_gb

    test_files = discover_test_files(tests_dir, match_substr=match_substr)
    batches = partition_batches(test_files, batch_size=batch_size)

    env = os.environ.copy()
    env["RFCHUNT_OFFLINE"] = "1"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["SEMGREP_ENABLE_VERSION_CHECK"] = "0"
    env["PYTHONIOENCODING"] = "utf-8"

    batch_results: list[dict[str, Any]] = []
    totals = {"passed": 0, "failed": 0, "skipped": 0, "errors": 0, "xfailed": 0, "xpassed": 0}
    all_failed_nodes: list[str] = []
    aborted_reason: str | None = None

    for idx, batch in enumerate(batches, start=1):
        free_gb = probe_ram()
        rel_names = [p.name for p in batch]
        if dry_run:
            batch_results.append(
                {
                    "batch_index": idx,
                    "files": rel_names,
                    "free_ram_gb": free_gb,
                    "status": "dry_run_planned",
                    "exit_code": 0,
                    "duration_sec": 0.0,
                    "counts": {"passed": 0, "failed": 0, "skipped": 0, "errors": 0, "xfailed": 0, "xpassed": 0},
                    "failed_nodes": [],
                }
            )
            continue

        if free_gb is not None and free_gb < float(min_free_ram_gb) and not allow_low_ram:
            aborted_reason = f"low_free_ram:{free_gb:.2f}GB<{float(min_free_ram_gb):.2f}GB"
            batch_results.append(
                {
                    "batch_index": idx,
                    "files": rel_names,
                    "free_ram_gb": free_gb,
                    "status": "aborted_low_ram",
                    "exit_code": 3,
                    "duration_sec": 0.0,
                    "counts": {"passed": 0, "failed": 0, "skipped": 0, "errors": 0, "xfailed": 0, "xpassed": 0},
                    "failed_nodes": [],
                }
            )
            break

        basetemp = Path(tempfile.gettempdir()) / f"pytest_reg_b{idx}_{os.getpid()}"
        cmd = [
            eff_python,
            "-m",
            "pytest",
            *[str(p) for p in batch],
            "-q",
            "--tb=short",
            f"--basetemp={basetemp}",
        ]
        if pytest_k and pytest_k.strip():
            cmd.extend(["-k", pytest_k.strip()])

        t0 = time.monotonic()
        eff_batch_timeout = (
            max(10.0, float(timeout_per_batch))
            if timeout_per_batch is not None and float(timeout_per_batch) > 0
            else None
        )
        try:
            proc = silent_subprocess_run(
                cmd,
                cwd=str(eff_cwd),
                env=env,
                capture_output=True,
                text=True,
                timeout=eff_batch_timeout,
                check=False,
            )
            dur = round(time.monotonic() - t0, 2)
            combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
            counts = parse_pytest_counts(combined)
            failed_nodes = extract_failed_nodes(combined)
            rc = int(proc.returncode)
            # pytest exit code 5 means "no tests collected" (e.g. filtered out)
            status = "passed" if rc in (0, 5) else "failed"
            tail = combined.strip()[-1500:]
        except subprocess.TimeoutExpired:
            dur = round(time.monotonic() - t0, 2)
            counts = {"passed": 0, "failed": 0, "skipped": 0, "errors": 1, "xfailed": 0, "xpassed": 0}
            failed_nodes = [f"TIMEOUT:batch_{idx}"]
            rc = 124
            status = "timeout"
            tail = f"Batch {idx} timed out after {timeout_per_batch}s"
        finally:
            shutil.rmtree(basetemp, ignore_errors=True)

        for k in totals:
            totals[k] += int(counts.get(k, 0))
        all_failed_nodes.extend(failed_nodes)

        batch_results.append(
            {
                "batch_index": idx,
                "files": rel_names,
                "free_ram_gb": free_gb,
                "status": status,
                "exit_code": rc,
                "duration_sec": dur,
                "counts": counts,
                "failed_nodes": failed_nodes,
                "output_tail": tail if status != "passed" else "",
            }
        )
        if live_progress:
            print(
                f"  [Batch {idx:02d}/{len(batches):02d}] {status} | ram={free_gb}GB | {dur}s "
                f"| p={counts['passed']} f={counts['failed']} s={counts['skipped']} e={counts['errors']}",
                file=sys.stderr,
                flush=True,
            )
        if report_out is not None and not dry_run:
            report_out.parent.mkdir(parents=True, exist_ok=True)
            report_out.write_text(
                json.dumps(
                    {
                        "schema": "rfchunt.regression_runner.v1",
                        "started_utc": started_utc,
                        "updated_utc": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "in_progress": idx < len(batches),
                        "total_test_files": len(test_files),
                        "total_batches": len(batches),
                        "batches_executed": len(batch_results),
                        "totals": dict(totals),
                        "failed_nodes": list(all_failed_nodes),
                        "batches": batch_results,
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
        if status != "passed" and stop_on_fail:
            break

    overall_status = (
        "dry_run_planned"
        if dry_run
        else (
            "aborted_low_ram"
            if aborted_reason
            else ("passed" if all(b["status"] == "passed" for b in batch_results) else "failed")
        )
    )
    exit_code = 0 if overall_status in ("passed", "dry_run_planned") else (3 if aborted_reason else 1)

    return {
        "schema": "rfchunt.regression_runner.v1",
        "started_utc": started_utc,
        "finished_utc": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "dry_run": bool(dry_run),
        "status": overall_status,
        "exit_code": exit_code,
        "aborted_reason": aborted_reason,
        "tests_dir": str(tests_dir.resolve()),
        "total_test_files": len(test_files),
        "total_batches": len(batches),
        "batches_executed": len(batch_results),
        "totals": totals,
        "failed_nodes": all_failed_nodes,
        "batches": batch_results,
    }


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="run_regression_suite.py",
        description="8 GB RAM-safe sequential batched pytest regression runner for RFCHunt.",
    )
    p.add_argument("--tests-dir", default=str(REPO_ROOT / "tests"), help="Directory containing test_*.py suites.")
    p.add_argument("--batch-size", type=int, default=12, help="Number of test files per sequential batch (default: 12).")
    p.add_argument("--min-free-ram-gb", type=float, default=1.5, help="Minimum live Free RAM in GiB before each batch.")
    p.add_argument("--allow-low-ram", action="store_true", default=False, help="Continue with warning if Free RAM is below threshold.")
    p.add_argument("--match", default="", help="Optional substring filter on test filenames.")
    p.add_argument("-k", dest="pytest_k", default="", help="Optional pytest -k expression.")
    p.add_argument("--timeout-per-batch", type=float, default=None, help="Optional per-batch timeout in seconds (default: None / unbounded).")
    p.add_argument("--report-out", default="", help="Optional path to write JSON regression report.")
    p.add_argument("--dry-run", action="store_true", default=False, help="List planned batches with zero execution or disk writes.")
    p.add_argument("--stop-on-fail", action="store_true", default=False, help="Stop after the first failing batch.")
    p.add_argument("--json", dest="json_out", action="store_true", default=False, help="Print full JSON summary to stdout.")
    return p


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    result = run_regression_batches(
        tests_dir=Path(args.tests_dir),
        batch_size=args.batch_size,
        min_free_ram_gb=args.min_free_ram_gb,
        allow_low_ram=args.allow_low_ram,
        match_substr=args.match,
        pytest_k=args.pytest_k,
        timeout_per_batch=args.timeout_per_batch,
        dry_run=args.dry_run,
        stop_on_fail=args.stop_on_fail,
        live_progress=(not args.json_out and not args.dry_run),
        report_out=(Path(args.report_out) if args.report_out and not args.dry_run else None),
    )

    if args.report_out and not args.dry_run:
        out_p = Path(args.report_out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")

    if args.json_out:
        print(json.dumps(result, indent=2))
    else:
        t = result["totals"]
        print(
            f"[RFCHunt Regression] status={result['status']} | files={result['total_test_files']} "
            f"| batches={result['batches_executed']}/{result['total_batches']} "
            f"| passed={t['passed']} failed={t['failed']} skipped={t['skipped']} errors={t['errors']}"
        )
        for b in result["batches"]:
            bc = b["counts"]
            print(
                f"  Batch {b['batch_index']:02d}/{result['total_batches']:02d} [{b['status']}] "
                f"ram={b['free_ram_gb']}GB dur={b['duration_sec']}s "
                f"p={bc['passed']} f={bc['failed']} s={bc['skipped']} e={bc['errors']}"
            )
        if result["failed_nodes"]:
            print("Failed nodes:")
            for fn in result["failed_nodes"]:
                print(f"  - {fn}")

    return int(result["exit_code"])


if __name__ == "__main__":
    raise SystemExit(main())
