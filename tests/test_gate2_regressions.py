"""
Gate 2 Empirical Challenger Permanent Regression Tests
======================================================

Covers real, reproducible bugs uncovered during Gate 2 adversarial & real-target probing:
  1. `PhiScanner` / `RedactXEngineClient._try_load_inprocess_openjev` calling
     `_safe_runtime_resources(self.model_dir)` with 1 argument when `_safe_runtime_resources()`
     takes 0 arguments (`TypeError` whenever local RedactX weights exist on disk).
  2. `check_public_issue_duplicates` blanket-marking unrelated findings in a depth-1
     shallow clone (or unrelated security commit touching a file) as
     `HOLD_LIKELY_PATCHED_UPSTREAM` without anchor matching or shallow-root exclusion.
"""

from __future__ import annotations

import os
from pathlib import Path
import subprocess

from engine.cli_parser import parse_swarm_arguments
from engine.freshness_watcher import check_public_issue_duplicates
from engine.phi_scanner import PhiScanner, RedactXEngineClient


def _git(cwd: Path, *args: str) -> None:
    cf = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
    proc = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        shell=False,
        creationflags=cf,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {proc.stderr or proc.stdout}")


def test_phi_scanner_inprocess_openjev_resource_check_no_typeerror(tmp_path: Path) -> None:
    """Regression: local RedactX weights dir must not crash PhiScanner with TypeError."""
    model_dir = tmp_path / "RedactX-v3"
    model_dir.mkdir(parents=True)
    # Trigger has_weights=True branch in RedactXEngineClient._try_load_inprocess_openjev
    (model_dir / "config.json").write_text('{"architectures": ["VaultGemma"]}\n', encoding="utf-8")

    client = RedactXEngineClient(
        model_dir=str(model_dir),
        enable_http=False,
        enable_inprocess=True,
    )
    assert client.model_dir == str(model_dir)

    scanner = PhiScanner(
        enable_ml=True,
        enable_presidio=False,
        enable_redactx=True,
        redactx_model_dir=str(model_dir),
        scan_profile="hackerone",
    )
    assert scanner.scan_profile == "hackerone"


def test_check_public_issue_duplicates_does_not_blanket_hold_shallow_clone_head(tmp_path: Path) -> None:
    """
    Regression: A single depth-1 / initial commit whose message mentions a security fix
    for one component must NOT mark unrelated findings in other files as
    `HOLD_LIKELY_PATCHED_UPSTREAM`.
    """
    repo = tmp_path / "shallow_target"
    repo.mkdir()
    _git(repo, "init")
    _git(repo, "config", "user.email", "tester@example.com")
    _git(repo, "config", "user.name", "Tester")

    (repo / "docker-compose.yml").write_text("services:\n  app:\n    image: alpine\n", encoding="utf-8")
    (repo / "tool_auth.py").write_text("def check_tool_owner():\n    return True\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "fix: Harden cross-owner tool auth (#7860)")

    unrelated_finding = {
        "rule_id": "SEM-CLOUD-IAM-WILDCARD-018",
        "title": "Direct unpinned cloud metadata endpoint access without IMDSv2 token",
        "cwe": "CWE-284",
        "file_path": "docker-compose.yml",
        "line_number": 2,
        "description": "Container configuration omits IMDSv2 token enforcement.",
    }
    res = check_public_issue_duplicates(
        "IBM/mcp-context-forge",
        unrelated_finding,
        allow_network=False,
        local_repo_path=repo,
    )
    assert res["duplicate_check_status"] == "CLEAR"
    assert res["is_duplicate"] is False


def test_cli_enable_money_toolkit_alias_parity(tmp_path: Path) -> None:
    """
    Regression: `rfc_hunt_swarm.py` lists `--enable-money-toolkit` in `_core_swarm_flags`,
    so `cli_parser.py` must accept `--enable-money-toolkit` as an alias for `--money-toolkit`
    (matching `--strix` / `--enable-strix`) instead of failing with SystemExit(2).
    """
    args = parse_swarm_arguments(
        [
            "--ensemble",
            "--folder",
            str(tmp_path),
            "--enable-money-toolkit",
            "--dry-run",
            "--json",
        ]
    )
    assert args.enable_money_toolkit is True
    assert args.enable_ensemble_flag is True
    assert args.dry_run is True
    assert args.as_json is True

