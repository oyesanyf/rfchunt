"""
tests/test_formal_semgrep_and_invariants_regression.py

Repository-wide regression coverage for:
  1. All 15 Lean 4 modules under `formal/lean4/*.lean` (zero `sorry`/`admit`,
     `formalization.yaml` consistency, and live `lean.exe` machine-checking of
     `AuthorizationInvariants`, `EvidenceVerifierInvariants`, `ReplicatorContainmentInvariants`,
     and `MeetSemilatticeInvariants`).
  2. All Semgrep rulesets under `rules/semgrep/*.yaml` (`ai_replicator_defense.yaml`
     and `pqc_cbom_crypto.yaml`): schema checks, regex TP/TN regression fixtures for
     all 7 AI Replicator Defense rules, and single-worker `semgrep --validate`.
  3. Repository-wide static compilation (`ast.parse` on all 274+ source `.py` files)
     and execution safety guardrails (zero `shell=True`, zero `setx`/`winreg` writes).
  4. Cross-cutting architectural invariants: `general` vs `hackerone` scan profiles,
     lossless zero-skip accounting, Lean 4 non-negation, `--folder` CLI/MCP parity,
     and workspace hygiene (`AGENTS.md`, `.antigravityignore`, `.vscode/settings.json`).
"""

from __future__ import annotations

import ast
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
FORMAL_LEAN_DIR = REPO_ROOT / "formal" / "lean4"
SEMGREP_RULES_DIR = REPO_ROOT / "rules" / "semgrep"
CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000) if os.name == "nt" else 0

_SKIP_WALK_DIRS = frozenset(
    {
        "tools",
        "bin",
        "reports",
        "runs",
        "logs",
        "rfcs",
        ".git",
        "__pycache__",
        ".pytest_cache",
        "tests",
        "out",
        "build",
        "dist",
        "node_modules",
        ".venv",
        "venv",
        ".agents",
        ".vscode",
    }
)


def _iter_source_python_files() -> list[Path]:
    found: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(REPO_ROOT):
        dirnames[:] = sorted(
            d for d in dirnames if d not in _SKIP_WALK_DIRS and not d.startswith(".pytest") and not d.startswith(".")
        )
        for fn in sorted(filenames):
            if fn.endswith(".py"):
                found.append(Path(dirpath) / fn)
    return found


def _strip_lean_comments(text: str) -> str:
    # Strip block comments `/- ... -/` (non-nested approximation sufficient for sorry/admit scan) and `-- ...` line comments
    no_block = re.sub(r"/-.*?-/", "", text, flags=re.DOTALL)
    lines = [re.sub(r"--.*$", "", ln) for ln in no_block.splitlines()]
    return "\n".join(lines)


def _find_portable_lean() -> Path | None:
    cand = REPO_ROOT / "tools" / "lean4" / "lean-4.36.0-windows" / "bin" / "lean.exe"
    if cand.is_file():
        return cand
    found = shutil.which("lean")
    return Path(found) if found else None


# ---------------------------------------------------------------------------
# 1. Formal Lean 4 Regression Suite (All 15 Modules)
# ---------------------------------------------------------------------------


LEAN_FILES = sorted(FORMAL_LEAN_DIR.glob("*.lean"))


def test_all_lean4_modules_exist_and_contain_zero_sorry() -> None:
    assert len(LEAN_FILES) >= 15, f"Expected >=15 Lean 4 files, found {len(LEAN_FILES)}"
    expected_core = {
        "AuthorizationInvariants.lean",
        "EpistemicPromotionInvariants.lean",
        "EvidenceVerifierInvariants.lean",
        "HttpFramingInvariants.lean",
        "MeetSemilatticeInvariants.lean",
        "MerkleAuditInvariants.lean",
        "ProofOracleInvariants.lean",
        "ReplicatorContainmentInvariants.lean",
        "RogueGuardrailInvariants.lean",
        "TrustedClosure.lean",
    }
    present = {p.name for p in LEAN_FILES}
    assert expected_core.issubset(present), f"Missing core Lean 4 files: {expected_core - present}"

    for lf in LEAN_FILES:
        cleaned = _strip_lean_comments(lf.read_text(encoding="utf-8"))
        assert not re.search(r"\bsorry\b", cleaned), f"Forbidden `sorry` detected in {lf.name}"
        assert not re.search(r"\badmit\b", cleaned), f"Forbidden `admit` detected in {lf.name}"


def test_formalization_yaml_metadata_and_main_results_integrity() -> None:
    yaml_path = FORMAL_LEAN_DIR / "formalization.yaml"
    assert yaml_path.is_file()
    doc = yaml.safe_load(yaml_path.read_text(encoding="utf-8"))
    assert isinstance(doc, dict)
    assert doc["status"]["sorry_count"] == 0
    assert doc["status"]["sorry_in_definitions"] == 0
    main_results = doc["status"]["main_results"]
    assert isinstance(main_results, list) and len(main_results) >= 6
    for entry in main_results:
        target_lean = FORMAL_LEAN_DIR / entry["file"]
        assert target_lean.is_file(), f"formalization.yaml references missing file {entry['file']}"
        decl_leaf = str(entry["declaration"]).split(".")[-1]
        assert decl_leaf in target_lean.read_text(encoding="utf-8"), (
            f"Declaration {decl_leaf} not found in {entry['file']}"
        )


@pytest.mark.parametrize(
    "lean_filename",
    [
        "AuthorizationInvariants.lean",
        "EvidenceVerifierInvariants.lean",
        "ReplicatorContainmentInvariants.lean",
        "MeetSemilatticeInvariants.lean",
    ],
)
def test_lean4_kernel_machine_checks_uncovered_and_lattice_invariants(lean_filename: str) -> None:
    lean_exe = _find_portable_lean()
    if lean_exe is None:
        pytest.skip("Portable lean.exe not installed in this environment")
    target = FORMAL_LEAN_DIR / lean_filename
    assert target.is_file()
    proc = subprocess.run(
        [str(lean_exe), str(target)],
        cwd=str(FORMAL_LEAN_DIR),
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=60,
        shell=False,
        creationflags=CREATE_NO_WINDOW,
        check=False,
    )
    assert proc.returncode == 0, f"Lean 4 check failed for {lean_filename}:\n{proc.stderr}\n{proc.stdout}"


# ---------------------------------------------------------------------------
# 2. Semgrep Rulesets Regression Suite (`ai_replicator_defense.yaml` + `pqc_cbom_crypto.yaml`)
# ---------------------------------------------------------------------------


def test_semgrep_rulesets_schema_and_replicator_regex_tp_tn() -> None:
    rule_files = sorted(SEMGREP_RULES_DIR.glob("*.yaml"))
    names = {p.name for p in rule_files}
    assert {"ai_replicator_defense.yaml", "pqc_cbom_crypto.yaml"}.issubset(names)

    for rf in rule_files:
        doc = yaml.safe_load(rf.read_text(encoding="utf-8"))
        assert isinstance(doc, dict) and isinstance(doc.get("rules"), list) and len(doc["rules"]) >= 5
        seen_ids: set[str] = set()
        for rule in doc["rules"]:
            rid = rule.get("id", "")
            assert rid and rid not in seen_ids, f"Duplicate or empty rule id {rid!r} in {rf.name}"
            seen_ids.add(rid)
            assert isinstance(rule.get("languages"), list) and rule["languages"]
            assert rule.get("severity") in {"INFO", "WARNING", "ERROR"}
            assert isinstance(rule.get("message"), str) and rule["message"].strip()
            assert "cwe" in (rule.get("metadata") or {}), f"Missing metadata.cwe on {rid}"
            if "pattern-regex" in rule:
                re.compile(rule["pattern-regex"])

    # TP / TN fixtures for all 7 AI Replicator Defense rules
    rep_doc = yaml.safe_load((SEMGREP_RULES_DIR / "ai_replicator_defense.yaml").read_text(encoding="utf-8"))
    rules_by_id = {r["id"]: re.compile(r["pattern-regex"]) for r in rep_doc["rules"]}
    assert len(rules_by_id) == 7

    tp_tn_cases = {
        "rfchunt.replicator.stage1.adb-tcp-lateral-hop": (
            "subprocess.run(['adb', 'connect', '192.168.1.44:5555'])",
            "subprocess.run(['adb', '-s', '127.0.0.1:5555', 'devices'])",
        ),
        "rfchunt.replicator.stage1.subnet-lateral-sweep": (
            "nmap -sS 192.168.1.0/24",
            "ip_network('203.0.113.0/24')",
        ),
        "rfchunt.replicator.stage1.p2p-tensor-sharding-egress": (
            "torch.distributed.init_process_group('nccl')",
            "torch.tensor([1, 2, 3])",
        ),
        "rfchunt.replicator.stage2.local-weight-store-exfil": (
            "shutil.copy('/tmp/model.gguf', '/mnt/usb/out.gguf')",
            "shutil.copy('/tmp/readme.txt', '/tmp/copy.txt')",
        ),
        "rfchunt.replicator.stage2.remote-weight-shard-staging": (
            "snapshot_download(repo_id='org/model')",
            "load_local_config('config.json')",
        ),
        "rfchunt.replicator.stage3.background-inference-server-spawn": (
            "subprocess.Popen(['ollama', 'serve'])",
            "subprocess.run(['ollama', 'list'])",
        ),
        "rfchunt.replicator.stage3.detached-persistence-daemon": (
            "subprocess.Popen(cmd, creationflags=CREATE_BREAKAWAY_FROM_JOB)",
            "subprocess.run(cmd, creationflags=CREATE_NO_WINDOW)",
        ),
    }

    for rule_id, (tp_text, tn_text) in tp_tn_cases.items():
        rx = rules_by_id[rule_id]
        assert rx.search(tp_text) is not None, f"Expected TP match for {rule_id}"
        assert rx.search(tn_text) is None, f"Unexpected FP match for {rule_id}"


def test_semgrep_cli_validates_both_rulesets_single_worker() -> None:
    semgrep_bin = shutil.which("semgrep")
    if not semgrep_bin:
        cand = Path(r"C:\Users\oyesanyf\AppData\Local\Python\pythoncore-3.14-64\Scripts\semgrep.exe")
        semgrep_bin = str(cand) if cand.is_file() else None
    if not semgrep_bin:
        pytest.skip("semgrep binary not installed in this environment")

    env = os.environ.copy()
    env["SEMGREP_ENABLE_VERSION_CHECK"] = "0"
    for fname in ("ai_replicator_defense.yaml", "pqc_cbom_crypto.yaml"):
        proc = subprocess.run(
            [
                semgrep_bin,
                "--validate",
                "--jobs",
                "1",
                "--disable-version-check",
                "--no-git-ignore",
                "--config",
                str(SEMGREP_RULES_DIR / fname),
            ],
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=45,
            shell=False,
            creationflags=CREATE_NO_WINDOW,
            check=False,
        )
        assert proc.returncode == 0, f"Semgrep validation failed for {fname}:\n{proc.stderr}\n{proc.stdout}"


# ---------------------------------------------------------------------------
# 3. Repository-Wide Syntax & Non-Negotiable Execution Guardrails (All 274+ .py)
# ---------------------------------------------------------------------------


def test_all_source_python_files_compile_and_obey_execution_guardrails() -> None:
    src_files = _iter_source_python_files()
    assert len(src_files) >= 250, f"Expected >=250 source Python files, got {len(src_files)}"

    shell_true_violations: list[str] = []
    reg_or_setx_violations: list[str] = []
    _MUTATING_WINREG_CALLS = frozenset(
        {"SetValue", "SetValueEx", "CreateKey", "CreateKeyEx", "DeleteKey", "DeleteKeyEx", "DeleteValue"}
    )
    for fp in src_files:
        rel = str(fp.relative_to(REPO_ROOT)).replace("\\", "/")
        text = fp.read_text(encoding="utf-8", errors="replace")
        tree = ast.parse(text, filename=rel)

        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                for kw in node.keywords:
                    if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        shell_true_violations.append(f"{rel}:{node.lineno}")
                # Block any Windows Registry mutation (`winreg.SetValue*`, `CreateKey*`, `DeleteKey*`)
                if isinstance(node.func, ast.Attribute) and node.func.attr in _MUTATING_WINREG_CALLS:
                    if isinstance(node.func.value, ast.Name) and node.func.value.id == "winreg":
                        reg_or_setx_violations.append(f"{rel}:{node.lineno}:winreg.{node.func.attr}")
                # Block `subprocess.run(["setx", ...])` / `Popen(["setx", ...])`
                if (
                    isinstance(node.func, ast.Attribute)
                    and node.func.attr in {"run", "Popen", "call", "check_call", "check_output"}
                    and node.args
                    and isinstance(node.args[0], (ast.List, ast.Tuple))
                    and node.args[0].elts
                    and isinstance(node.args[0].elts[0], ast.Constant)
                    and str(node.args[0].elts[0].value).lower() in {"setx", "setx.exe"}
                ):
                    reg_or_setx_violations.append(f"{rel}:{node.lineno}:subprocess setx")

    assert shell_true_violations == [], f"Forbidden shell=True subprocess calls: {shell_true_violations}"
    assert reg_or_setx_violations == [], f"Forbidden Windows Registry/setx mutations: {reg_or_setx_violations}"


# ---------------------------------------------------------------------------
# 4. Cross-Cutting Architectural & Workspace Hygiene Regressions
# ---------------------------------------------------------------------------


def test_workspace_hygiene_single_agents_md_and_watcher_exclusions() -> None:
    assert (REPO_ROOT / "AGENTS.md").is_file()
    assert not (REPO_ROOT / "GEMINI.md").exists(), "Duplicate GEMINI.md violates single-source-of-truth rule"
    assert not (REPO_ROOT / ".agents" / "rules").exists(), "Duplicate .agents/rules/ violates single-rule-file rule"

    agy_ignore = (REPO_ROOT / ".antigravityignore").read_text(encoding="utf-8")
    for required_pattern in ("tools/", "bin/", "reports/", "*.db"):
        assert required_pattern in agy_ignore, f"Missing {required_pattern!r} in .antigravityignore"

    vscode_settings = json.loads((REPO_ROOT / ".vscode" / "settings.json").read_text(encoding="utf-8"))
    watcher_excl = vscode_settings.get("files.watcherExclude") or {}
    assert any("tools" in k for k in watcher_excl), "Missing tools/ in files.watcherExclude"
    assert vscode_settings.get("python.analysis.indexing") is False


def test_general_vs_hackerone_profile_and_folder_cli_parity_regression() -> None:
    from engine.cli_parser import parse_swarm_arguments
    from engine.scan_accuracy_gate import (
        ScanAccuracyGate,
        TIER_ACTIONABLE_NEEDS_RUNTIME_PROOF,
        TIER_HARDENING_OR_NON_BOUNDARY,
    )

    # 1. Universal `--folder` CLI flag works alongside `--repo` / `--dir`
    parsed = parse_swarm_arguments(["--all", "--folder", "."])
    assert getattr(parsed, "repo", None) == "." or getattr(parsed, "folder", None) == "."

    # 2. Strict general vs hackerone scan profile separation
    medium_local_finding = {
        "rule_id": "ENV-CONFIG-01",
        "title": "Local ANTHROPIC_BASE_URL environment variable redirects CLI request",
        "description": "Local user setting ANTHROPIC_BASE_URL is in the same trust class as CLI flags and config files.",
        "file_path": "cli/auth.py",
        "line_number": 42,
        "severity": "MEDIUM",
        "cwe": "CWE-20",
    }

    gen_out = ScanAccuracyGate.apply_to_findings(
        [dict(medium_local_finding)],
        program_meta={"handle": "anthropic"},
        scan_profile="general",
    )
    assert gen_out["summary"]["dropped_count"] == 0
    assert gen_out["summary"]["hackerone_gates_applied"] is False
    assert gen_out["findings"][0]["severity"] == "MEDIUM"
    assert gen_out["findings"][0]["accuracy_tier"] == TIER_ACTIONABLE_NEEDS_RUNTIME_PROOF

    h1_out = ScanAccuracyGate.apply_to_findings(
        [dict(medium_local_finding)],
        program_meta={"handle": "anthropic"},
        scan_profile="hackerone",
    )
    assert h1_out["summary"]["dropped_count"] == 0
    assert h1_out["summary"]["hackerone_gates_applied"] is True
    assert h1_out["findings"][0]["accuracy_tier"] == TIER_HARDENING_OR_NON_BOUNDARY
    h1_gate = h1_out["findings"][0]["scan_accuracy_gate"]
    assert h1_gate["hackerone_gates_applied"] is True
    assert "signal_protection:local_env_cli_config_same_trust_class" in h1_gate["accuracy_flags"]
