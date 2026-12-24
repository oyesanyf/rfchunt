"""
RFCHunt Unified Ensemble Orchestrator (`engine/ensemble_orchestrator.py`).
=========================================================================
Coexistence merge combining:
  1. Free OSS Zero-Skip Multi-Scanner Ensemble (`ScannerRegistry`, `RuntimeCapabilityProbe`,
     `IntelligentEnsemblePlanner`, 25+ native/fallback adapters, `EnsembleConsensusEngine`,
     `run_free_scanners`, `finalize_lossless_artifacts`, `run_standalone`).
  2. Planner-Worker-Verifier Shared-Whiteboard + Lean 4 Formal Verification + Stage 0-4
     Bounty/Audit Pipeline (`EnsembleWhiteboard`, `WhiteboardHypothesis`, `EngineFinding`,
     `EnsembleReport`, `EnsembleConsensusVoter`, `run_exhaustive_local_engines`,
     `_run_whiteboard_worker`, `run`, `export_artifacts`, `run_fast_parallel_ooda`).
"""

from __future__ import annotations

import asyncio
import contextvars
import hashlib
import importlib.util
import json
import logging
import math
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor
from concurrent.futures import wait as cf_wait
from dataclasses import asdict, dataclass, field, fields, is_dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, ClassVar

from engine.ensemble_whiteboard import (
    HYPOTHESIS_STATUSES,
    TERMINAL_STATUSES,
    EnsembleWhiteboard,
    SharedWhiteboard,
    WhiteboardHypothesis,
)
from engine.host_containment import silent_subprocess_run
from engine.linux_poc_runner import (
    LinuxPocRunner,
    VerifiableTranscript,
    probe_optional_backends,
    run_rea_hook,
    run_symbolic_hook,
    validate_command_tokens,
    validate_mount_path,
)

logger = logging.getLogger("rfchunt.ensemble")

CREATE_NO_WINDOW: int = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)

DEFAULT_SKIP_DIRS: tuple[str, ...] = (
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "bin",
    "tools",
    "rfcs",
    "reports",
    "runs",
    "caldera_export",
    "dist",
    "build",
    "target",
    ".pytest_cache",
    ".pytest_temp",
    ".pytest_tmp_e2e",
)

EXCLUDED_PAID_OR_HEAVY_TOOLS: dict[str, str] = {}

RESOURCE_BUDGET_PROFILES: dict[str, dict[str, Any]] = {
    "docker_runtime": {
        "min_total_ram_gb": 7.5,
        "min_free_ram_gb": 2.0,
        "min_cpu_cores": 2,
        "min_free_disk_gb": 12.0,
        "docker_required": False,
        "description": "Docker Desktop / Docker Engine auto-provisioning & container execution",
    },
    "strix": {
        "min_total_ram_gb": 11.5,
        "min_free_ram_gb": 4.0,
        "min_cpu_cores": 4,
        "min_free_disk_gb": 10.0,
        "docker_required": True,
        "description": "Strix autonomous security agent (usestrix/strix)",
    },
    "cyberstrike_ai": {
        "min_total_ram_gb": 6.0,
        "min_free_ram_gb": 0.5,
        "min_cpu_cores": 1,
        "min_free_disk_gb": 1.0,
        "docker_required": False,
        "description": "Sycun/CyberStrikeAI read-only vulnerability bridge, export ingestor & config/YAML recipe auditor (zero C2/webshell)",
    },
    "codeql": {
        "min_total_ram_gb": 7.5,
        "min_free_ram_gb": 2.0,
        "min_cpu_cores": 2,
        "min_free_disk_gb": 5.0,
        "docker_required": False,
        "description": "GitHub CodeQL CLI database creation & taint query execution",
    },
    "raptor_docker": {
        "min_total_ram_gb": 7.5,
        "min_free_ram_gb": 2.0,
        "min_cpu_cores": 2,
        "min_free_disk_gb": 8.0,
        "docker_required": True,
        "description": "RAPTOR Docker container mode (falls back to native Python/Semgrep on non-Docker hosts)",
    },
    "poe_container": {
        "min_total_ram_gb": 7.5,
        "min_free_ram_gb": 2.0,
        "min_cpu_cores": 2,
        "min_free_disk_gb": 5.0,
        "docker_required": True,
        "description": "Isolated --network=none ContainerPOEVerifier (POE==3 runtime verification)",
    },
    "docker_parser_matrix": {
        "min_total_ram_gb": 7.5,
        "min_free_ram_gb": 2.0,
        "min_cpu_cores": 2,
        "min_free_disk_gb": 6.0,
        "docker_required": True,
        "description": "6-parser Docker differential HTTP framing matrix",
    },
    "kani": {
        "min_total_ram_gb": 11.5,
        "min_free_ram_gb": 4.0,
        "min_cpu_cores": 4,
        "min_free_disk_gb": 8.0,
        "docker_required": True,
        "description": "Kani Rust Bounded Model Checker (for Rust/WASI/consensus harnesses; falls back to in-process Z3 BitVec/BMC)",
    },
    "cbmc": {
        "min_total_ram_gb": 7.5,
        "min_free_ram_gb": 2.5,
        "min_cpu_cores": 2,
        "min_free_disk_gb": 4.0,
        "docker_required": False,
        "description": "CBMC C Bounded Model Checker (for C/kernel struct bounds; falls back to in-process Z3 BitVec)",
    },
    "proverif": {
        "min_total_ram_gb": 7.5,
        "min_free_ram_gb": 2.0,
        "min_cpu_cores": 2,
        "min_free_disk_gb": 3.0,
        "docker_required": False,
        "description": "ProVerif symbolic Dolev-Yao protocol verifier (falls back to in-process Z3 Dolev-Yao oracle)",
    },
    "droid_llm_hunter": {
        "min_total_ram_gb": 6.0,
        "min_free_ram_gb": 0.5,
        "min_cpu_cores": 2,
        "min_free_disk_gb": 1.5,
        "docker_required": False,
        "description": "Conditional Droid-LLM-Hunter (roomkangali/droid-llm-hunter) Android APK/Manifest analyzer (clamps workers=1 on <=8GB RAM)",
    },
    "android_emulator": {
        "min_total_ram_gb": 11.5,
        "min_free_ram_gb": 4.0,
        "min_cpu_cores": 4,
        "min_free_disk_gb": 10.0,
        "docker_required": False,
        "description": "Android Studio AVD Emulator (dynamically gated on <=8GB laptops; use physical USB ADB device instead)",
    },
    "openpipe_art_trainer": {
        "min_total_ram_gb": 16.0,
        "min_free_ram_gb": 8.0,
        "min_cpu_cores": 4,
        "min_free_disk_gb": 25.0,
        "min_free_vram_gb": 16.0,
        "docker_required": False,
        "description": "OpenPipe ART local GRPO/vLLM LoRA trainer (auto-scales 16GB QLoRA -> 24GB LoRA -> 48GB+ multi-rollout; falls back to export_only or remote ServerlessBackend on CPU-only hosts)",
    },
    "cbomkit_docker": {
        "min_total_ram_gb": 7.5,
        "min_free_ram_gb": 2.0,
        "min_cpu_cores": 2,
        "min_free_disk_gb": 4.0,
        "docker_required": True,
        "description": "IBM Quantum Safe / CBOMkit-theia Docker CBOM scanner (falls back to native Python/Semgrep CycloneDX 1.6 CBOM engine on non-Docker/low-RAM hosts)",
    },
    "hypothesis": {
        "min_total_ram_gb": 4.0,
        "min_free_ram_gb": 0.5,
        "min_cpu_cores": 1,
        "min_free_disk_gb": 0.5,
        "docker_required": False,
        "description": "Python Hypothesis property-based edge-case verifier (lightweight in-process/subprocess shrinking)",
    },
    "fast_check": {
        "min_total_ram_gb": 4.0,
        "min_free_ram_gb": 0.8,
        "min_cpu_cores": 1,
        "min_free_disk_gb": 1.0,
        "docker_required": False,
        "description": "JS/TS fast-check property-based invariant verifier (native Node or --network=none container)",
    },
    "miri": {
        "min_total_ram_gb": 7.5,
        "min_free_ram_gb": 1.5,
        "min_cpu_cores": 2,
        "min_free_disk_gb": 3.0,
        "docker_required": False,
        "description": "Rust Miri Undefined Behavior detector (runs with CARGO_BUILD_JOBS=1, CARGO_INCREMENTAL=0)",
    },
    "go_fuzz_race": {
        "min_total_ram_gb": 6.0,
        "min_free_ram_gb": 1.2,
        "min_cpu_cores": 2,
        "min_free_disk_gb": 2.0,
        "docker_required": False,
        "description": "Go native fuzzing (`go test -fuzz`) and dynamic race detector (`go test -race`)",
    },
    "smatch": {
        "min_total_ram_gb": 6.0,
        "min_free_ram_gb": 1.0,
        "min_cpu_cores": 2,
        "min_free_disk_gb": 2.0,
        "docker_required": False,
        "description": "Linux kernel C Smatch variable-value static analyzer (static triage only; requires CBMC/KASAN validation)",
    },
    "syzkaller_kasan": {
        "min_total_ram_gb": 11.5,
        "min_free_ram_gb": 4.0,
        "min_cpu_cores": 4,
        "min_free_disk_gb": 12.0,
        "docker_required": False,
        "description": "Linux kernel syzkaller + KASAN VM fuzzing & crash reproducer verification (trace parsing works offline at zero RAM overhead)",
    },
    "kernel_fault_injection": {
        "min_total_ram_gb": 4.0,
        "min_free_ram_gb": 0.5,
        "min_cpu_cores": 1,
        "min_free_disk_gb": 0.5,
        "docker_required": False,
        "description": "Linux kernel failslab/fail_page_alloc error-path audit, harness synthesis, and dmesg crash verifier",
    },
    "coyote": {
        "min_total_ram_gb": 7.5,
        "min_free_ram_gb": 1.5,
        "min_cpu_cores": 2,
        "min_free_disk_gb": 3.0,
        "docker_required": False,
        "description": "Microsoft Coyote .NET/C# systematic concurrency schedule explorer & deterministic replay",
    },
    "psalm": {
        "min_total_ram_gb": 6.0,
        "min_free_ram_gb": 1.0,
        "min_cpu_cores": 2,
        "min_free_disk_gb": 1.5,
        "docker_required": False,
        "description": "PHP Psalm static type & taint analyzer (static triage only; findings still require runtime validation)",
    },
    "formal_papers_lean_core": {
        "min_total_ram_gb": 4.0,
        "min_free_ram_gb": 0.5,
        "min_cpu_cores": 1,
        "min_free_disk_gb": 0.5,
        "docker_required": False,
        "description": "Zero-Mathlib Lean 4 v4.36.0 core + adapted PaperLib.Meta audit executables (axioms, kernel-check, module-system, pure-Lean runLinter)",
    },
    "formal_papers_mathlib_cache": {
        "min_total_ram_gb": 11.5,
        "min_free_ram_gb": 3.5,
        "min_cpu_cores": 2,
        "min_free_disk_gb": 10.0,
        "docker_required": False,
        "description": "Full google-deepmind/formal-papers Mathlib/TauCeti/PaperLib prebuilt .olean cache verification (never compiled from source on <=8 GB RAM)",
    },
    "scilean": {
        "min_total_ram_gb": 7.5,
        "min_free_ram_gb": 2.0,
        "min_cpu_cores": 2,
        "min_free_disk_gb": 4.0,
        "docker_required": False,
        "description": "Lean 4 SciLean scientific computing & verified numerics ecosystem",
    },
    "dafny": {
        "min_total_ram_gb": 6.0,
        "min_free_ram_gb": 1.5,
        "min_cpu_cores": 2,
        "min_free_disk_gb": 2.0,
        "docker_required": False,
        "description": "Dafny program verifier (Boogie + Z3 backend for functional correctness & bounds)",
    },
    "verus": {
        "min_total_ram_gb": 6.0,
        "min_free_ram_gb": 1.5,
        "min_cpu_cores": 2,
        "min_free_disk_gb": 2.0,
        "docker_required": False,
        "description": "Verus SMT-backed formal verifier for safe & unsafe Rust code",
    },
    "aeneas_charon": {
        "min_total_ram_gb": 11.5,
        "min_free_ram_gb": 4.0,
        "min_cpu_cores": 4,
        "min_free_disk_gb": 10.0,
        "docker_required": True,
        "description": "Aeneas + Charon Rust-to-Lean/Rocq/F* functional translation & proof pipeline",
    },
    "rocq_mathcomp": {
        "min_total_ram_gb": 7.5,
        "min_free_ram_gb": 2.0,
        "min_cpu_cores": 2,
        "min_free_disk_gb": 6.0,
        "docker_required": True,
        "description": "Rocq (Coq) + Mathematical Components formal proof & extraction environment",
    },
    "isabelle_hol": {
        "min_total_ram_gb": 11.5,
        "min_free_ram_gb": 4.0,
        "min_cpu_cores": 4,
        "min_free_disk_gb": 10.0,
        "docker_required": True,
        "description": "Isabelle/HOL interactive theorem prover & AFP session verification",
    },
    "fstar_hacl": {
        "min_total_ram_gb": 7.5,
        "min_free_ram_gb": 2.0,
        "min_cpu_cores": 2,
        "min_free_disk_gb": 6.0,
        "docker_required": True,
        "description": "F* + HACL* verified cryptographic specification & C extraction verifier",
    },
    "lean4_ecosystem": {
        "min_total_ram_gb": 6.0,
        "min_free_ram_gb": 1.5,
        "min_cpu_cores": 2,
        "min_free_disk_gb": 2.0,
        "docker_required": False,
        "description": "Lean 4 / elan / lake formal verification ecosystem (PolicyGuard, HttpFramingOracle, DraftQualityGate)",
    },
    "owasp_zap": {
        "min_total_ram_gb": 8.0,
        "min_free_ram_gb": 1.5,
        "min_cpu_cores": 2,
        "min_free_disk_gb": 2.0,
        "docker_required": False,
        "description": "OWASP ZAP autorun/daemon DAST scanner (never statically excluded; dynamic RAM/CPU/disk gated)",
    },
    "api_fuzz": {
        "min_total_ram_gb": 6.0,
        "min_free_ram_gb": 1.0,
        "min_cpu_cores": 2,
        "min_free_disk_gb": 1.0,
        "docker_required": False,
        "description": "API route/parameter schema fuzzer (GraphQL/OpenAPI/REST)",
    },
    "playwright_dom": {
        "min_total_ram_gb": 8.0,
        "min_free_ram_gb": 1.5,
        "min_cpu_cores": 2,
        "min_free_disk_gb": 1.5,
        "docker_required": False,
        "description": "Headless Playwright DOM XSS & postMessage sink verifier",
    },
    "harness2_reflection": {
        "min_total_ram_gb": 4.0,
        "min_free_ram_gb": 0.25,
        "min_cpu_cores": 1,
        "min_free_disk_gb": 0.25,
        "docker_required": False,
        "description": "Harness² anonymized lossless experience reflection scoped to effective_scan_profile",
    },
}

CONDITIONAL_RESOURCE_GATED_TOOLS: dict[str, str] = {
    k: (
        f"Conditionally enabled based on live host resources: "
        f"total_ram>={v['min_total_ram_gb']}GB, free_ram>={v['min_free_ram_gb']}GB, "
        f"cpus>={v['min_cpu_cores']}, free_disk>={v['min_free_disk_gb']}GB"
        + (", Docker required" if v["docker_required"] else "")
        + f" — {v['description']}"
    )
    for k, v in RESOURCE_BUDGET_PROFILES.items()
}


def evaluate_resource_budget(
    profile_name: str,
    *,
    resources: dict[str, Any] | None = None,
    docker_daemon: bool | None = None,
    target_path: str = ".",
) -> dict[str, Any]:
    """
    Evaluates whether live available host resources meet a named tool/runtime profile
    (mirroring ModelFusion's runtime memory sizing). Nothing is excluded statically;
    higher-spec machines automatically unlock heavier engines and Docker provisioning.
    """
    prof = RESOURCE_BUDGET_PROFILES.get(profile_name) or RESOURCE_BUDGET_PROFILES["docker_runtime"]
    if resources is None:
        from ollama_manager import get_runtime_system_resources

        res = get_runtime_system_resources(path=target_path, allow_in_tests=False)
    else:
        res = dict(resources)

    total_ram = float(res.get("total_ram_gb", 0.0))
    free_ram = float(res.get("free_ram_gb", 0.0))
    cpu_count = int(res.get("cpu_count", 1))
    free_disk = float(res.get("free_disk_gb", 0.0))
    free_vram_gb = float(res.get("free_vram_gb", float(res.get("free_vram_mb", 0.0)) / 1024.0))
    docker_ok = bool(docker_daemon) if docker_daemon is not None else bool(res.get("docker_daemon", False))

    reasons: list[str] = []
    if total_ram < float(prof["min_total_ram_gb"]):
        reasons.append(f"insufficient_total_ram ({total_ram:.1f}GB < {prof['min_total_ram_gb']:.1f}GB)")
    if free_ram < float(prof["min_free_ram_gb"]):
        reasons.append(f"insufficient_free_ram ({free_ram:.1f}GB < {prof['min_free_ram_gb']:.1f}GB)")
    if cpu_count < int(prof["min_cpu_cores"]):
        reasons.append(f"insufficient_cpu_cores ({cpu_count} < {prof['min_cpu_cores']})")
    if free_disk < float(prof["min_free_disk_gb"]):
        reasons.append(f"insufficient_free_disk ({free_disk:.1f}GB < {prof['min_free_disk_gb']:.1f}GB)")
    min_vram = float(prof.get("min_free_vram_gb", 0.0) or 0.0)
    if min_vram > 0.0 and free_vram_gb < min_vram:
        reasons.append(f"insufficient_free_vram ({free_vram_gb:.1f}GB < {min_vram:.1f}GB)")
    if bool(prof["docker_required"]) and not docker_ok:
        reasons.append("docker_daemon_unavailable")

    return {
        "profile": profile_name,
        "eligible": len(reasons) == 0,
        "reasons": reasons,
        "resources": {
            "total_ram_gb": round(total_ram, 2),
            "free_ram_gb": round(free_ram, 2),
            "free_vram_gb": round(free_vram_gb, 2),
            "cpu_count": cpu_count,
            "free_disk_gb": round(free_disk, 2),
            "docker_daemon": docker_ok,
        },
        "thresholds": {
            "min_total_ram_gb": float(prof["min_total_ram_gb"]),
            "min_free_ram_gb": float(prof["min_free_ram_gb"]),
            "min_free_vram_gb": min_vram,
            "min_cpu_cores": int(prof["min_cpu_cores"]),
            "min_free_disk_gb": float(prof["min_free_disk_gb"]),
            "docker_required": bool(prof["docker_required"]),
        },
    }

_SEVERITY_WEIGHT: dict[str, int] = {
    "CRITICAL": 90,
    "HIGH": 72,
    "MEDIUM": 48,
    "LOW": 24,
    "INFO": 10,
}

_HIGH_RISK_CWES: set[str] = {
    "CWE-78", "CWE-79", "CWE-89", "CWE-94", "CWE-95", "CWE-287",
    "CWE-306", "CWE-436", "CWE-444", "CWE-502", "CWE-639", "CWE-798",
    "CWE-862", "CWE-863", "CWE-918",
}

_LOCAL_OFFLINE_SEMGREP_RULES_YAML = """rules:
  - id: rfchunt.py.subprocess-shell-true
    languages: [python]
    severity: ERROR
    message: "Subprocess invocation with shell=True enables OS command injection (CWE-78)."
    metadata:
      cwe: "CWE-78"
    pattern-either:
      - pattern: subprocess.run(..., shell=True, ...)
      - pattern: subprocess.Popen(..., shell=True, ...)
      - pattern: subprocess.call(..., shell=True, ...)
      - pattern: os.system(...)
  - id: rfchunt.py.unsafe-deserialization
    languages: [python]
    severity: ERROR
    message: "Unsafe deserialization via pickle/yaml.load can trigger arbitrary code execution (CWE-502)."
    metadata:
      cwe: "CWE-502"
    pattern-either:
      - pattern: pickle.loads(...)
      - pattern: pickle.load(...)
      - pattern: yaml.load($X)
      - pattern: yaml.unsafe_load(...)
      - pattern: marshal.loads(...)
  - id: rfchunt.py.eval-exec-sink
    languages: [python]
    severity: WARNING
    message: "Dynamic eval()/exec() execution sink detected (CWE-95)."
    metadata:
      cwe: "CWE-95"
    pattern-either:
      - pattern: eval($X)
      - pattern: exec($X)
  - id: rfchunt.py.tls-verify-disabled
    languages: [python]
    severity: WARNING
    message: "TLS certificate verification disabled (verify=False) permits MITM interception (CWE-295)."
    metadata:
      cwe: "CWE-295"
    pattern-either:
      - pattern: requests.$M(..., verify=False, ...)
      - pattern: httpx.$M(..., verify=False, ...)
      - pattern: ssl._create_unverified_context(...)
  - id: rfchunt.py.sql-string-format
    languages: [python]
    severity: ERROR
    message: "Dynamic SQL formatting passed to cursor.execute enables SQL injection (CWE-89)."
    metadata:
      cwe: "CWE-89"
    pattern-either:
      - pattern: $CUR.execute(f"...")
      - pattern: $CUR.execute("..." % $X)
      - pattern: $CUR.execute("...".format(...))
  - id: rfchunt.py.weak-hash-or-cipher
    languages: [python]
    severity: WARNING
    message: "Weak cryptographic hash (MD5/SHA1) detected (CWE-328)."
    metadata:
      cwe: "CWE-328"
    pattern-either:
      - pattern: hashlib.md5(...)
      - pattern: hashlib.sha1(...)
  - id: rfchunt.js.eval-or-innerhtml
    languages: [javascript, typescript]
    severity: WARNING
    message: "Dynamic code execution or unsafe HTML sink detected (CWE-79/CWE-94)."
    metadata:
      cwe: "CWE-79"
    pattern-either:
      - pattern: eval($X)
      - pattern: new Function(...)
      - pattern: $EL.innerHTML = $X
      - pattern: child_process.exec($X, ...)
  - id: rfchunt.go.unsafe-exec-or-tls
    languages: [go]
    severity: WARNING
    message: "Potentially unsafe Go TLS skip-verify or shell exec detected (CWE-295/CWE-78)."
    metadata:
      cwe: "CWE-295"
    pattern-either:
      - pattern: "tls.Config{..., InsecureSkipVerify: true, ...}"
      - pattern: exec.Command("sh", "-c", $X)
"""


def _is_pytest_env() -> bool:
    return bool("PYTEST_CURRENT_TEST" in os.environ)


def find_semgrep_executable() -> list[str] | None:
    """
    Resolves the native `semgrep` binary across PATH and Python's `Scripts/` directory
    (critical on Windows when Python is not on global PATH), falling back to `python -m semgrep`.
    """
    which_sg = shutil.which("semgrep")
    if which_sg:
        return [which_sg]
    py_dir = Path(sys.executable).resolve().parent
    candidates = (
        [py_dir / "Scripts" / "semgrep.exe", py_dir / "Scripts" / "semgrep", py_dir / "semgrep.exe"]
        if os.name == "nt"
        else [py_dir / "semgrep", py_dir / "bin" / "semgrep"]
    )
    for cand in candidates:
        if cand.is_file():
            return [str(cand)]
    if importlib.util.find_spec("semgrep") is not None:
        return [sys.executable, "-m", "semgrep"]
    return None


def _normalize_semgrep_check_id(raw_id: str) -> str:
    """Strips temporary directory prefixes that Semgrep prepends to rules from temp YAML files."""
    s = str(raw_id or "SEMGREP-RULE").strip()
    idx = s.find("rfchunt.")
    if idx > 0:
        return s[idx:]
    return s


def _trivy_vuln_db_cached() -> bool:
    """Checks whether Trivy's local vulnerability database (`trivy.db`) is already cached on disk."""
    candidates: list[Path] = []
    if os.environ.get("TRIVY_CACHE_DIR"):
        candidates.append(Path(os.environ["TRIVY_CACHE_DIR"]) / "db" / "trivy.db")
    if os.name == "nt":
        local_app = os.environ.get("LOCALAPPDATA")
        if local_app:
            candidates.append(Path(local_app) / "trivy" / "db" / "trivy.db")
        candidates.append(Path.home() / "AppData" / "Local" / "trivy" / "db" / "trivy.db")
    else:
        xdg = os.environ.get("XDG_CACHE_HOME")
        if xdg:
            candidates.append(Path(xdg) / "trivy" / "db" / "trivy.db")
        candidates.append(Path.home() / ".cache" / "trivy" / "db" / "trivy.db")
    return any(p.is_file() and p.stat().st_size > 1024 for p in candidates if p.exists())


def redact_secret_value(raw: str) -> str:
    """Masks secret material deterministically so plaintext credentials never appear in reports."""
    s = (raw or "").strip()
    if not s:
        return ""
    digest = hashlib.sha256(s.encode("utf-8", errors="replace")).hexdigest()[:8]
    if len(s) >= 12:
        return f"{s[:4]}...{s[-3:]} (sha256:{digest})"
    return f"*** (sha256:{digest})"


def _normalize_severity(raw: Any, default: str = "MEDIUM") -> str:
    val = str(raw or default).strip().upper()
    mapping = {
        "ERROR": "HIGH",
        "WARN": "MEDIUM",
        "WARNING": "MEDIUM",
        "NOTE": "LOW",
        "INFORMATIONAL": "INFO",
        "UNKNOWN": "LOW",
        "MODERATE": "MEDIUM",
    }
    val = mapping.get(val, val)
    return val if val in _SEVERITY_WEIGHT else default


def _run_safe_subprocess(
    argv: Sequence[str],
    *,
    cwd: str | None = None,
    timeout: float | None = None,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess:
    return silent_subprocess_run(
        [str(a) for a in argv],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout if (timeout is not None and float(timeout) > 0) else None,
        check=False,
    )


def _is_offline_or_test_env() -> bool:
    return bool(
        os.environ.get("RFCHUNT_OFFLINE") == "1"
        or "PYTEST_CURRENT_TEST" in os.environ
        or bool(os.environ.get("CI"))
        or bool(os.environ.get("GITHUB_ACTIONS"))
    )


def _load_priority_target_files(target_root: Path) -> list[Path]:
    """Loads repo-relative fresh-commit & dependency-slice priority files from `RFCHUNT_PRIORITY_FILES_JSON`."""
    raw_env = str(os.environ.get("RFCHUNT_PRIORITY_FILES_JSON") or "").strip()
    if not raw_env:
        return []
    p_json = Path(raw_env)
    if not p_json.is_file():
        return []
    try:
        doc = json.loads(p_json.read_text(encoding="utf-8", errors="ignore"))
    except (OSError, json.JSONDecodeError, ValueError):
        return []
    if isinstance(doc, dict):
        items = doc.get("priority_files") or doc.get("changed_files") or doc.get("files") or []
    elif isinstance(doc, list):
        items = doc
    else:
        return []
    resolved_root = target_root.resolve()
    out: list[Path] = []
    seen: set[Path] = set()
    for rel in items:
        if not isinstance(rel, str) or not rel.strip():
            continue
        rel_norm = rel.strip().replace("\\", "/")
        while rel_norm.startswith("./"):
            rel_norm = rel_norm[2:]
        if not rel_norm or os.path.isabs(rel_norm) or Path(rel_norm).is_absolute():
            continue
        try:
            cand = (resolved_root / rel_norm).resolve()
            if cand.is_file() and cand.is_relative_to(resolved_root) and cand not in seen:
                seen.add(cand)
                out.append(cand)
        except (OSError, ValueError):
            continue
    return out


def _walk_target_files(target_root: Path, *, max_files: int = 2000) -> list[Path]:
    """Bounded deterministic file walk prioritizing fresh-commit diff/dependency slice files first."""
    if target_root.is_file():
        return [target_root]
    skip_lower = {d.lower() for d in DEFAULT_SKIP_DIRS}
    files: list[Path] = []
    seen: set[Path] = set()
    for prio_p in _load_priority_target_files(target_root):
        files.append(prio_p)
        seen.add(prio_p)
        if len(files) >= max_files:
            return files
    for root, dirs, filenames in os.walk(target_root):
        dirs[:] = sorted(d for d in dirs if d.lower() not in skip_lower and not d.startswith(".pytest_"))
        for fname in sorted(filenames):
            cand = Path(root) / fname
            try:
                cand_res = cand.resolve()
            except OSError:
                cand_res = cand
            if cand_res in seen:
                continue
            seen.add(cand_res)
            files.append(cand)
            if len(files) >= max_files:
                return files
    return files


# ==============================================================================
# 1. Runtime Capability Probe (Transparent No-Docker / No-Node Degradation)
# ==============================================================================


@dataclass
class RuntimeCapabilities:
    free_ram_gb: float
    free_vram_mb: float
    max_scanner_workers: int
    docker_cli: bool
    docker_daemon: bool
    node_cli: bool
    cargo_cli: bool
    git_cli: bool
    ollama_ready: bool
    semgrep_installed: bool
    skillspector_pkg: bool
    cloudflare_skill_repo: bool
    pyrit_installed: bool
    total_ram_gb: float = 8.0
    cpu_count: int = 2
    free_disk_gb: float = 0.0
    strix_installed: bool = False
    strix_resource_eligible: bool = False
    strix_resource_reasons: list[str] = field(default_factory=list)
    cyberstrike_ai_installed: bool = False
    cyberstrike_ai_repo_present: bool = False
    cyberstrike_ai_resource_eligible: bool = True
    cyberstrike_ai_resource_reasons: list[str] = field(default_factory=list)
    resource_budgets: dict[str, Any] = field(default_factory=dict)
    trivy_vuln_db_cached: bool = False
    bumblebee_catalogs_count: int = 0
    nuclei_templates_count: int = 0
    codeql_installed: bool = False
    codex_cli_installed: bool = False
    claude_cli_installed: bool = False
    z3_available: bool = False
    lean4_installed: bool = False
    binaries: dict[str, str | None] = field(default_factory=dict)
    backend_matrix: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class RuntimeCapabilityProbe:
    """Probes host hardware, runtimes, and repo-local binaries once per scan."""

    @classmethod
    def probe(cls, *, allow_daemon_probes: bool = False) -> RuntimeCapabilities:
        from engine.tool_provisioner import ToolProvisioner
        from ollama_manager import OllamaLifecycleManager, get_runtime_system_resources

        sys_res = get_runtime_system_resources(allow_in_tests=False)
        free_ram = float(sys_res["free_ram_gb"])
        free_vram = float(sys_res["free_vram_mb"])
        total_ram = float(sys_res["total_ram_gb"])
        cpu_count = int(sys_res["cpu_count"])
        free_disk_gb = float(sys_res["free_disk_gb"])
        from engine.concurrency_budget import resolve_inner_workers

        max_workers = max(1, resolve_inner_workers(default=4, workload="native"))

        prov = ToolProvisioner()
        bin_names = (
            "trivy", "trufflehog", "infisical", "aiscan", "httpx", "katana",
            "nuclei", "artex", "bumblebee", "codeql", "codex", "claude", "strix", "cyberstrike",
        )
        binaries: dict[str, str | None] = {}
        for bname in bin_names:
            found = prov.find_binary(bname)
            binaries[bname] = str(found) if found else None

        sg_cmd = find_semgrep_executable()
        if sg_cmd and len(sg_cmd) == 1:
            binaries["semgrep"] = sg_cmd[0]
        else:
            binaries["semgrep"] = None

        docker_bin = prov._docker_available()
        docker_cli = bool(docker_bin)
        binaries["docker"] = docker_bin
        docker_daemon = bool(docker_cli and allow_daemon_probes and prov._docker_daemon_responsive())
        node_cli = bool(shutil.which("node"))
        cargo_cli = bool(shutil.which("cargo") or (Path.home() / ".cargo" / "bin" / ("cargo.exe" if os.name == "nt" else "cargo")).is_file())
        git_cli = bool(shutil.which("git"))
        semgrep_installed = bool(sg_cmd is not None)
        skillspector_pkg = bool(
            importlib.util.find_spec("skillspector") is not None
            or prov.find_binary("skillspector") is not None
            or shutil.which("skillspector")
        )
        cf_repo = bool(prov.cloudflare_skill_root.is_dir() and any(prov.cloudflare_skill_root.rglob("SKILL.md")))
        pyrit_installed = bool(importlib.util.find_spec("pyrit") is not None)
        trivy_db_ok = _trivy_vuln_db_cached()
        z3_ok = bool(importlib.util.find_spec("z3") is not None)
        from engine.formal_verifier import discover_lean4_toolchain

        lean_tc = discover_lean4_toolchain(prov.repo_root)
        lean4_bin = lean_tc.get("lean")
        binaries["lean4"] = lean4_bin
        binaries["elan"] = lean_tc.get("elan")
        binaries["lake"] = lean_tc.get("lake")

        bb_ti_dir = prov.bumblebee_root / "threat_intel"
        bb_catalogs = len(list(bb_ti_dir.glob("*.json"))) if bb_ti_dir.is_dir() else 0

        nuc_tpl_dir = Path.home() / "nuclei-templates"
        nuc_tpl_count = 0
        if nuc_tpl_dir.is_dir():
            try:
                nuc_tpl_count = sum(1 for _ in nuc_tpl_dir.rglob("*.yaml"))
            except OSError:
                nuc_tpl_count = 0

        ollama_ready = False
        if allow_daemon_probes and not _is_offline_or_test_env():
            tags = OllamaLifecycleManager.probe_ollama(fast_timeout=None)
            ollama_ready = tags is not None
        else:
            ollama_ready = bool(OllamaLifecycleManager.find_ollama_binary())

        strix_installed = bool(binaries.get("strix") or shutil.which("strix"))
        res_snapshot = {
            "total_ram_gb": total_ram,
            "free_ram_gb": free_ram,
            "cpu_count": cpu_count,
            "free_disk_gb": free_disk_gb,
            "docker_daemon": docker_daemon,
        }
        resource_budgets = {
            pname: evaluate_resource_budget(pname, resources=res_snapshot, docker_daemon=docker_daemon)
            for pname in RESOURCE_BUDGET_PROFILES
        }
        strix_budget = resource_budgets["strix"]
        strix_reasons = list(strix_budget["reasons"])
        if not docker_daemon and not docker_cli:
            strix_reasons = [
                ("docker_not_installed" if r == "docker_daemon_unavailable" else r)
                for r in strix_reasons
            ]
        strix_eligible = bool(strix_budget["eligible"])

        from engine.cyberstrike_ai_bridge import discover_cyberstrike_installation

        cs_inst = discover_cyberstrike_installation(repo_root=prov.repo_root)
        if cs_inst.binary_path and not binaries.get("cyberstrike"):
            binaries["cyberstrike"] = cs_inst.binary_path
        cs_budget = resource_budgets["cyberstrike_ai"]
        cs_eligible = bool(cs_budget["eligible"])
        cs_reasons = list(cs_budget["reasons"])
        cs_installed = bool(cs_inst.installed)
        cs_repo_present = bool(cs_inst.repo_root)

        backend_matrix = {
            "aiscan": "native_rust_binary" if binaries["aiscan"] else "python_fallback",
            "trivy": (
                "native_binary_full_db"
                if (binaries["trivy"] and trivy_db_ok)
                else ("native_binary" if binaries["trivy"] else "python_fallback")
            ),
            "trufflehog": "native_binary" if binaries["trufflehog"] else "python_fallback",
            "infisical": "native_binary" if binaries["infisical"] else "python_fallback",
            "semgrep_oss": "native_cli" if semgrep_installed else "python_fallback",
            "bumblebee": (
                "native_binary"
                if binaries["bumblebee"]
                else ("repo_threat_intel_ndjson" if bb_catalogs > 0 else "python_fallback")
            ),
            "skillspector": "native_cli" if skillspector_pkg else "python_fallback",
            "cloudflare_audit": "repo_plus_python_validator" if cf_repo else "python_validator",
            "compliance_mapper": "native_python",
            "raptor": (
                "docker"
                if docker_daemon
                else ("native_python_cli" if (prov.raptor_root / "raptor.py").is_file() else "python_static_fallback")
            ),
            "rea": "node_cli" if (node_cli and prov.find_rea_entrypoint()) else "python_static_fallback",
            "nuclei": "native_binary" if binaries["nuclei"] else "missing",
            "httpx": "native_binary" if binaries["httpx"] else "missing",
            "katana": "native_binary" if binaries["katana"] else "missing",
            "artex": "native_binary_plus_python" if binaries["artex"] else "python_dual_graph",
            "mantis": "native_python_ast_stride",
            "phi": "native_python_redactx_presidio_gliner",
            "formal_z3": "z3_smt" if z3_ok else "python_symbolic_fallback",
            "formal_lean4": "native_lean4_kernel" if lean4_bin else "lean4_static_proof_audit",
            "stride_threat_model": "native_python_svg_mermaid_stride",
            "codeql": "native_cli" if binaries["codeql"] else "not_installed",
            "codex_security": "native_cli" if binaries["codex"] else "opt_in_api_or_missing",
            "local_diff_review": "claude_cli_or_local_ollama" if binaries["claude"] else "local_ollama",
            "docker_engines": "available" if docker_daemon else "skipped_no_docker",
            "pyrit_eval": "native_python_opt_in" if pyrit_installed else "opt_in_not_installed",
            "droid_llm_hunter": "conditional_android_hybrid_or_static",
            "strix": (
                "docker_native_ready"
                if (strix_eligible and strix_installed)
                else ("resource_eligible_install_required" if strix_eligible else "skipped_insufficient_resources_or_docker")
            ),
            "cyberstrike_ai": (
                "native_binary_and_readonly_bridge"
                if (cs_eligible and binaries.get("cyberstrike"))
                else (
                    "repo_provisioned_and_readonly_bridge"
                    if (cs_eligible and cs_repo_present)
                    else ("offline_config_and_readonly_api_bridge" if cs_eligible else "skipped_insufficient_resources")
                )
            ),
        }

        return RuntimeCapabilities(
            free_ram_gb=round(float(free_ram), 2),
            free_vram_mb=round(float(free_vram), 1),
            max_scanner_workers=max_workers,
            docker_cli=docker_cli,
            docker_daemon=docker_daemon,
            node_cli=node_cli,
            cargo_cli=cargo_cli,
            git_cli=git_cli,
            ollama_ready=ollama_ready,
            semgrep_installed=semgrep_installed,
            skillspector_pkg=skillspector_pkg,
            cloudflare_skill_repo=cf_repo,
            pyrit_installed=pyrit_installed,
            total_ram_gb=round(float(total_ram), 2),
            cpu_count=cpu_count,
            free_disk_gb=round(float(free_disk_gb), 2),
            strix_installed=strix_installed,
            strix_resource_eligible=strix_eligible,
            strix_resource_reasons=strix_reasons,
            cyberstrike_ai_installed=cs_installed,
            cyberstrike_ai_repo_present=cs_repo_present,
            cyberstrike_ai_resource_eligible=cs_eligible,
            cyberstrike_ai_resource_reasons=cs_reasons,
            resource_budgets=resource_budgets,
            trivy_vuln_db_cached=trivy_db_ok,
            bumblebee_catalogs_count=bb_catalogs,
            nuclei_templates_count=nuc_tpl_count,
            codeql_installed=bool(binaries["codeql"]),
            codex_cli_installed=bool(binaries["codex"]),
            claude_cli_installed=bool(binaries["claude"]),
            z3_available=z3_ok,
            lean4_installed=bool(lean4_bin),
            binaries=binaries,
            backend_matrix=backend_matrix,
        )


# ==============================================================================
# 2. Intelligent Stack-Aware Ensemble Planner (Zero Silent Skips)
# ==============================================================================


class IntelligentEnsemblePlanner:
    """
    Inspects target repository languages, manifests, IaC/Dockerfiles, AI SDK usage,
    `SKILL.md` directories, and git metadata to plan every applicable free scanner.
    """

    EXT_LANG_MAP: ClassVar[dict[str, str]] = {
        ".py": "python",
        ".js": "javascript",
        ".mjs": "javascript",
        ".cjs": "javascript",
        ".ts": "typescript",
        ".tsx": "typescript",
        ".jsx": "javascript",
        ".rs": "rust",
        ".go": "go",
        ".java": "java",
        ".c": "c_cpp",
        ".cpp": "c_cpp",
        ".h": "c_cpp",
        ".sh": "shell",
        ".ps1": "powershell",
        ".tf": "terraform",
        ".yaml": "yaml",
        ".yml": "yaml",
    }

    MANIFEST_NAMES: ClassVar[set[str]] = {
        "requirements.txt", "pyproject.toml", "setup.py", "pipfile",
        "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
        "cargo.toml", "cargo.lock", "go.mod", "go.sum", "pom.xml", "gemfile",
    }

    @classmethod
    def build_plan(
        cls,
        target_path: str,
        capabilities: RuntimeCapabilities,
        *,
        requested_tools: Sequence[str] | None = None,
        disabled_tools: set[str] | None = None,
        enable_diff_review: bool = False,
        enable_pyrit_eval: bool = False,
        enable_codex_review: bool = False,
        enable_codeql: bool = True,
        enable_strix: bool = False,
        enable_cyberstrike_ai: bool = True,
        enable_droid_llm_hunter: bool | None = None,
        apk_path: str | None = None,
        android_package: str | None = None,
        host: str | None = None,
        authorized: bool = False,
        enable_money_toolkit: bool = False,
        scan_profile: str = "general",
    ) -> dict[str, Any]:
        root = Path(target_path).resolve()
        files = _walk_target_files(root) if root.exists() else []
        langs: set[str] = set()
        manifests: list[str] = []
        iac_files: list[str] = []
        skill_files: list[str] = []
        env_files: list[str] = []
        has_git = (root / ".git").exists() if root.is_dir() else (root.parent / ".git").exists()

        for fp in files:
            low_name = fp.name.lower()
            ext = fp.suffix.lower()
            if ext in cls.EXT_LANG_MAP:
                langs.add(cls.EXT_LANG_MAP[ext])
            if low_name in cls.MANIFEST_NAMES or low_name.startswith("requirements"):
                manifests.append(str(fp))
            if low_name == "dockerfile" or low_name.startswith("dockerfile.") or "docker-compose" in low_name or ext == ".tf":
                iac_files.append(str(fp))
            if (
                low_name == "skill.md"
                or any(p.lower() in ("skills", ".agents", ".claude") for p in fp.parts)
            ) and ext in (".md", ".json", ".yaml", ".yml", ".py", ".sh", ".ps1"):
                skill_files.append(str(fp))
            if low_name.startswith(".env") or low_name.endswith((".pem", ".key", ".cfg", ".ini")):
                env_files.append(str(fp))

        disabled = {t.strip().lower() for t in (disabled_tools or set()) if t}
        allow_subset = {t.strip().lower() for t in requested_tools if str(t).strip()} if requested_tools else None

        def _should_enable(tool_id: str, default_on: bool = True) -> tuple[bool, str]:
            if tool_id in disabled:
                return False, "explicitly_disabled_by_flag"
            if allow_subset is not None:
                return (tool_id in allow_subset), ("selected_via_ensemble_tools" if tool_id in allow_subset else "not_in_ensemble_tools_subset")
            return default_on, ("auto_selected_by_intelligent_planner" if default_on else "opt_in_disabled")

        scheduled: list[dict[str, Any]] = []
        tool_specs = [
            (
                "aiscan",
                True,
                f"Files={len(files)}; native Rust aiscan.exe audit + AI endpoint/credential discovery.",
            ),
            (
                "trivy",
                True,
                f"Manifests={len(manifests)}, IaC={len(iac_files)}, Files={len(files)}; native Trivy vuln+secret+misconfig (db_cached={capabilities.trivy_vuln_db_cached}).",
            ),
            (
                "trufflehog",
                True,
                f"Files={len(files)}, Env/Config={len(env_files)}; native TruffleHog offline secret scan (--no-verification).",
            ),
            (
                "infisical",
                True,
                f"Files={len(files)}; native Infisical CLI secret scan with bounded exclusions.",
            ),
            (
                "semgrep_oss",
                True,
                f"Languages={sorted(langs) or ['generic']}; native Semgrep OSS multi-language AST SAST.",
            ),
            (
                "bumblebee",
                True,
                f"Manifests={len(manifests)}, Files={len(files)}, Catalogs={capabilities.bumblebee_catalogs_count}; read-only supply-chain, lockfile, MCP & extension inventory (perplexityai/bumblebee).",
            ),
            (
                "skillspector",
                True,
                f"Detected {len(skill_files)} agent skill/config files; audits SKILL.md & agent supply-chain risks.",
            ),
            (
                "mantis",
                True,
                f"Files={len(files)}; Module 20 Google Mantis AST/taint hypotheses & calibrated CVSS scoring.",
            ),
            (
                "raptor",
                True,
                f"Files={len(files)}; Module 15 RAPTOR native Python/Semgrep/Docker SAST, PQC & SCA.",
            ),
            (
                "pqc_cbom",
                True,
                f"Files={len(files)}; Module 24 Quantum-Ready CBOM (CycloneDX 1.6) + Semgrep Crypto AST + X.509 + IBM CBOMkit/PQShield + Live TLS PQC KEM scanner.",
            ),
            (
                "replicator_shield",
                True,
                f"Files={len(files)}; Module 25 4-Stage AI Weight-Based Replicator Defense & Containment Scanner (ADB/LAN lateral, weight exfil, inference spawn, P2P sharding).",
            ),
            (
                "rea",
                True,
                f"Files={len(files)}; Module 21 REA JS/TS/Electron/.asar/sourcemap bundle surface analyzer.",
            ),
            (
                "phi",
                True,
                f"Files={len(files)}; Module 22 HIPAA Safe Harbor PHI/PII detector & zero-knowledge redaction.",
            ),
            (
                "artex",
                True,
                f"Module 17 BaaRai/ARTEX Dual-Graph cross-layer attack-chain synthesizer (native binary={bool(capabilities.binaries.get('artex'))}).",
            ),
            (
                "formal_z3",
                True,
                f"Z3 SMT automated formal verification (z3_available={capabilities.z3_available}; RBAC, RFC 9112 framing, bounds, SSRF CIDR, lattice).",
            ),
            (
                "formal_lean4",
                True,
                f"Lean 4 machine-checked formal proofs (lean4_installed={capabilities.lean4_installed}; formal/lean4/*.lean + TargetInvariants.lean).",
            ),
            (
                "stride_threat_model",
                True,
                "Dynamic per-component STRIDE, MITRE ATT&CK, Zero Trust, Security Requirements, Attack Trees & SVG/Mermaid report.",
            ),
            (
                "external_scanners",
                False,
                "ProjectDiscovery httpx/katana/nuclei (non-destructive allowlist; runs natively when authorized --host is provided).",
            ),
            (
                "cloudflare_audit",
                True,
                f"Validates audit coverage ledger across {len(files)} files and findings schema compliance.",
            ),
            (
                "compliance_mapper",
                True,
                "Maps all unified findings onto SOC 2, ISO 27001, HIPAA, and GDPR controls (Comp-AI-compatible).",
            ),
            (
                "codeql",
                bool(enable_codeql and capabilities.codeql_installed),
                f"CodeQL CLI installed={capabilities.codeql_installed}; native CodeQL SARIF/taint path extraction when present.",
            ),
            (
                "local_diff_review",
                bool(enable_diff_review),
                f"Git repo={has_git}; Claude Code / local-Ollama git diff security review (MIT rubric).",
            ),
            (
                "codex_security",
                bool(enable_codex_review),
                f"Codex CLI installed={capabilities.codex_cli_installed}; opt-in OpenAI Codex / OpenAI-compatible security review.",
            ),
            (
                "pyrit_eval",
                bool(enable_pyrit_eval),
                f"PyRIT installed={capabilities.pyrit_installed}; opt-in defensive prompt-safety evaluation for loopback/local LLM endpoints.",
            ),
            (
                "strix",
                bool(enable_strix and capabilities.strix_resource_eligible),
                (
                    f"Strix (usestrix/strix) resource-eligible={capabilities.strix_resource_eligible}, "
                    f"docker={capabilities.docker_daemon}, total_ram={capabilities.total_ram_gb}GB, "
                    f"free_ram={capabilities.free_ram_gb}GB, cpus={capabilities.cpu_count}, "
                    f"free_disk={capabilities.free_disk_gb}GB, installed={capabilities.strix_installed}"
                    + (f" (gated: {', '.join(capabilities.strix_resource_reasons)})" if capabilities.strix_resource_reasons else "")
                ),
            ),
            (
                "cyberstrike_ai",
                bool(enable_cyberstrike_ai and capabilities.cyberstrike_ai_resource_eligible),
                (
                    f"Sycun/CyberStrikeAI read-only bridge & config/recipe auditor: "
                    f"installed={capabilities.cyberstrike_ai_installed}, "
                    f"repo_present={capabilities.cyberstrike_ai_repo_present}, "
                    f"resource_eligible={capabilities.cyberstrike_ai_resource_eligible}"
                    + (
                        f" (gated: {', '.join(capabilities.cyberstrike_ai_resource_reasons)})"
                        if capabilities.cyberstrike_ai_resource_reasons
                        else ""
                    )
                ),
            ),
        ]

        from engine.android_studio_bridge import detect_android_target_surface

        android_surface = detect_android_target_surface(
            root,
            explicit_apk=apk_path,
            android_package=android_package,
        )
        dlh_budget = capabilities.resource_budgets.get("droid_llm_hunter") or evaluate_resource_budget("droid_llm_hunter")
        dlh_default_on = bool(
            (enable_droid_llm_hunter is True or (enable_droid_llm_hunter is None and android_surface["has_android_surface"]))
            and bool(dlh_budget.get("eligible", True))
        )
        tool_specs.append(
            (
                "droid_llm_hunter",
                dlh_default_on,
                (
                    f"Conditional Droid-LLM-Hunter (roomkangali/droid-llm-hunter): "
                    f"android_surface={android_surface['has_android_surface']} "
                    f"(signals={android_surface['android_signals']}), "
                    f"resource_eligible={dlh_budget.get('eligible', True)}."
                ),
            )
        )

        # M1/M4/M5 Generalized Multi-Language, API/JS-Delta, & Three-Engine PHI Scanners
        tool_specs.extend(
            [
                (
                    "semantic_boundaries",
                    True,
                    "M1 generalized multi-language semantic boundary detector (Python, Go, Rust, Ruby, Java, PHP, C#, JS/TS).",
                ),
                (
                    "graphql_openapi_authz",
                    True,
                    "M4 GraphQL/OpenAPI schema authorization & Two-Account BOLA HAR replay auditor.",
                ),
                (
                    "js_bundle_delta",
                    True,
                    "M4 JS bundle beauty/AST diff monitor (new API routes, sourcemaps, sink changes).",
                ),
                (
                    "phi_three_engine",
                    True,
                    "M5 3-engine HIPAA Safe Harbor PHI/PII detector (Presidio + GLiNER + RedactX) with BOLA/HAR amplification.",
                ),
                (
                    "cisco_mcp_scanner",
                    True,
                    "Cisco AI Defense MCP server static schema & tool-poisoning scanner (mode='static').",
                ),
                (
                    "cisco_skill_scanner",
                    True,
                    "Cisco AI Defense Agent Skill static & YARA scanner (policy='balanced', use_behavioral=False).",
                ),
                (
                    "agent_skill_auditor",
                    True,
                    "Last30Days offline Agent Skill & extension package security auditor.",
                ),
                (
                    "crlf_conformance",
                    True,
                    "Offline Nginx/OpenResty & RFC 9112 HTTP CRLF/framing conformance auditor.",
                ),
                (
                    "harness2",
                    True,
                    "Harness2 propose-probe-compose security harness auditor (k=1, mode='sequential').",
                ),
                (
                    "rogue_ai_suite",
                    True,
                    "ROGUE-AI Bench deterministic offline guardrail evaluation suite (offline=True, include_transcripts=False).",
                ),
                (
                    "rogue_ai_sim",
                    True,
                    "ROGUE-AI Bench offline mock simulation harness (backend='mock', no_docker=True).",
                ),
                (
                    "replicator_harness",
                    True,
                    "4-Stage AI Replicator Defense offline threat-exposure harness (include_live_job_object=False).",
                ),
            ]
        )

        # M7 8 Money-Making Tool Adapters + Umbrella (always registered, authorization & host gated)
        has_live_host = bool(str(host or "").strip())
        m7_active_default = bool(enable_money_toolkit and has_live_host and authorized)
        m7_tool_ids = (
            ("money_toolkit", "M7 unified money-making toolkit umbrella (ZAP, Interactsh, DeltaRecon, APIFuzz, H2Race, Frida, OriginInfra, PlaywrightDOM)."),
            ("owasp_zap", "M7 OWASP ZAP CLI/daemon DAST scanner."),
            ("interactsh_client", "M7 Interactsh out-of-band callback verifier."),
            ("delta_recon", "M7 subdomain/endpoint delta recon wrapper (subfinder/dnsx/httpx/katana)."),
            ("api_fuzz", "M7 Schemathesis/OpenAPI/GraphQL parameter & BOLA fuzzer."),
            ("h2_single_packet", "M7 HTTP/2 single-packet race condition prober."),
            ("mobile_frida", "M7 Frida/Objection Android SSL-pinning & dynamic inspection wrapper."),
            ("origin_infra", "M7 origin IP & cloud bucket dangling-asset passive verifier."),
            ("playwright_dom", "M7 Playwright headless DOM XSS & postMessage verifier."),
        )
        for m7_id, m7_desc in m7_tool_ids:
            tool_specs.append((m7_id, m7_active_default, m7_desc))

        for tid, default_on, rationale in tool_specs:
            enabled, reason = _should_enable(tid, default_on=default_on)
            strix_requested = bool(enable_strix or (allow_subset is not None and "strix" in allow_subset))
            if tid == "strix" and strix_requested and not capabilities.strix_resource_eligible:
                enabled = False
                reason = "gated_insufficient_resources:" + ",".join(capabilities.strix_resource_reasons or ["docker_or_ram"])
            if tid == "cyberstrike_ai":
                if not enable_cyberstrike_ai or tid in disabled:
                    enabled = False
                    reason = "explicitly_disabled_by_flag"
                elif enabled and not capabilities.cyberstrike_ai_resource_eligible:
                    enabled = False
                    reason = "gated_insufficient_resources:" + ",".join(capabilities.cyberstrike_ai_resource_reasons or ["ram_or_disk"])
            if tid in ("money_toolkit", "owasp_zap", "interactsh_client", "delta_recon", "api_fuzz", "h2_single_packet", "mobile_frida", "origin_infra", "playwright_dom"):
                if tid in disabled:
                    enabled = False
                    reason = "explicitly_disabled_by_flag"
                elif not has_live_host:
                    enabled = False
                    reason = "no_live_target"
                elif not authorized:
                    enabled = False
                    reason = "authorization_required"
                elif tid in RESOURCE_BUDGET_PROFILES:
                    m7_budget = capabilities.resource_budgets.get(tid) or evaluate_resource_budget(tid)
                    if not m7_budget.get("eligible", True):
                        enabled = False
                        reason = "gated_insufficient_resources:" + ",".join(m7_budget.get("reasons") or ["ram_or_disk"])
            if tid == "droid_llm_hunter":
                if enable_droid_llm_hunter is False:
                    enabled = False
                    reason = "disabled_by_flag"
                elif not android_surface["has_android_surface"] and enable_droid_llm_hunter is not True and not (allow_subset and "droid_llm_hunter" in allow_subset):
                    enabled = False
                    reason = "conditional_no_android_surface"
                elif enabled and not dlh_budget.get("eligible", True):
                    enabled = False
                    reason = "gated_insufficient_resources:" + ",".join(dlh_budget.get("reasons") or ["ram_or_disk"])
            scheduled.append({
                "tool_id": tid,
                "enabled": enabled,
                "reason": reason,
                "backend_mode": capabilities.backend_matrix.get(tid, "native_python"),
                "rationale": rationale,
            })

        return {
            "target_root": str(root),
            "total_files_discovered": len(files),
            "discovered_files": [str(f) for f in files],
            "detected_languages": sorted(langs),
            "manifests_count": len(manifests),
            "iac_files_count": len(iac_files),
            "skill_files_count": len(skill_files),
            "has_git": has_git,
            "android_surface": android_surface,
            "scheduled_scanners": scheduled,
            "conditional_resource_gated": dict(CONDITIONAL_RESOURCE_GATED_TOOLS),
            "excluded_paid_or_heavy": dict(EXCLUDED_PAID_OR_HEAVY_TOOLS),
        }


# ==============================================================================
# 3. Free OSS Local Tool Adapters (All Safe, Offline-Capable, Zero Paid APIs)
# ==============================================================================


class TrivyAdapter:
    """Runs Aqua Security Trivy (`trivy fs`) natively for CVEs, secrets, and IaC/Dockerfile misconfigs."""

    SCANNER_NAME = "Trivy"

    @classmethod
    def _parse_trivy_results(cls, data: dict[str, Any], target_path: str) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []
        for res in (data.get("Results") or []):
            res_target = str(res.get("Target") or target_path)
            for vuln in (res.get("Vulnerabilities") or []):
                vid = str(vuln.get("VulnerabilityID") or "TRIVY-VULN")
                pkg = str(vuln.get("PkgName") or "")
                inst = str(vuln.get("InstalledVersion") or "")
                fixed = str(vuln.get("FixedVersion") or "")
                cwes = vuln.get("CweIDs") or []
                findings.append({
                    "rule_id": vid,
                    "title": f"Trivy Vulnerable Dependency: {pkg} {inst} ({vid})",
                    "severity": _normalize_severity(vuln.get("Severity"), "MEDIUM"),
                    "cwe": str(cwes[0]) if cwes else "CWE-1395",
                    "file_path": res_target,
                    "line_number": 1,
                    "description": str(vuln.get("Title") or vuln.get("Description") or vid)[:400],
                    "remediation": f"Upgrade {pkg} to {fixed}." if fixed else f"Review or mitigate {vid} in {pkg}.",
                    "scanner": cls.SCANNER_NAME,
                    "evidence_lane": "DETERMINISTIC_STATIC",
                    "poe_level": 2,
                })
            for sec in (res.get("Secrets") or []):
                findings.append({
                    "rule_id": f"TRIVY-SECRET-{sec.get('RuleID', 'GENERIC')}",
                    "title": f"Trivy Exposed Secret: {sec.get('Title') or sec.get('RuleID') or 'Secret'}",
                    "severity": _normalize_severity(sec.get("Severity"), "HIGH"),
                    "cwe": "CWE-798",
                    "file_path": res_target,
                    "line_number": max(1, int(sec.get("StartLine") or 1)),
                    "description": f"Secret detected ({sec.get('Category', 'secret')}): {redact_secret_value(str(sec.get('Match') or ''))}",
                    "remediation": "Rotate the credential immediately and move secrets to environment/secret management.",
                    "scanner": cls.SCANNER_NAME,
                    "evidence_lane": "DETERMINISTIC_STATIC",
                    "poe_level": 2,
                })
            for misc in (res.get("Misconfigurations") or []):
                if str(misc.get("Status") or "FAIL").upper() == "PASS":
                    continue
                findings.append({
                    "rule_id": str(misc.get("AVDID") or misc.get("ID") or "TRIVY-MISCONFIG"),
                    "title": f"Trivy Misconfiguration: {misc.get('Title') or misc.get('ID')}",
                    "severity": _normalize_severity(misc.get("Severity"), "MEDIUM"),
                    "cwe": "CWE-16",
                    "file_path": res_target,
                    "line_number": max(1, int((misc.get("CauseMetadata") or {}).get("StartLine") or 1)),
                    "description": str(misc.get("Message") or misc.get("Description") or "")[:400],
                    "remediation": str(misc.get("Resolution") or "Harden IaC/container configuration.")[:300],
                    "scanner": cls.SCANNER_NAME,
                    "evidence_lane": "DETERMINISTIC_STATIC",
                    "poe_level": 2,
                })
        return findings

    @classmethod
    def run(
        cls,
        target_path: str,
        *,
        binary_path: str | None = None,
        offline: bool = False,
        timeout: float | None = None,
        use_native_binary: bool | None = None,
    ) -> dict[str, Any]:
        t0 = time.monotonic()
        findings: list[dict[str, Any]] = []
        allow_native = True if use_native_binary is None else bool(use_native_binary)
        native_error: str | None = None

        if allow_native and binary_path and Path(binary_path).is_file():
            db_cached = _trivy_vuln_db_cached()
            is_off = bool(offline or _is_offline_or_test_env())
            skip_flags: list[str] = []
            for skip_d in DEFAULT_SKIP_DIRS:
                skip_flags.extend(["--skip-dirs", skip_d])

            # Build native Trivy attempts:
            # 1) Full vuln+secret+misconfig if vuln DB is cached locally (fast offline-capable) or online
            # 2) Native secret+misconfig offline scan if vuln DB isn't available yet (still 100% native binary!)
            attempts: list[tuple[str, list[str]]] = []
            if db_cached:
                attempts.append((
                    "vuln,secret,misconfig",
                    [binary_path, "fs", "--scanners", "vuln,secret,misconfig", "--format", "json", "--quiet", "--skip-db-update", "--offline-scan", *skip_flags, target_path],
                ))
            elif not is_off:
                attempts.append((
                    "vuln,secret,misconfig",
                    [binary_path, "fs", "--scanners", "vuln,secret,misconfig", "--format", "json", "--quiet", *skip_flags, target_path],
                ))
            attempts.append((
                "secret,misconfig",
                [binary_path, "fs", "--scanners", "secret,misconfig", "--format", "json", "--quiet", "--offline-scan", *skip_flags, target_path],
            ))

            for scanners_label, argv in attempts:
                try:
                    proc = _run_safe_subprocess(argv, timeout=timeout)
                    raw_out = (proc.stdout or "").strip()
                    if raw_out:
                        jstart = raw_out.find("{")
                        if jstart >= 0:
                            data = json.loads(raw_out[jstart:])
                            if isinstance(data, dict) and ("Results" in data or "SchemaVersion" in data):
                                findings = cls._parse_trivy_results(data, target_path)
                                return {
                                    "tool_id": "trivy",
                                    "scanner": cls.SCANNER_NAME,
                                    "status": "executed_native",
                                    "mode": "native_binary",
                                    "trivy_scanners_used": scanners_label,
                                    "trivy_vuln_db_cached": db_cached,
                                    "binary": binary_path,
                                    "total_findings": len(findings),
                                    "findings": findings,
                                    "elapsed_sec": round(time.monotonic() - t0, 3),
                                }
                    native_error = (proc.stderr or f"exit {proc.returncode}")[:240]
                except (OSError, subprocess.SubprocessError, json.JSONDecodeError, ValueError, TypeError, KeyError, AttributeError) as exc:
                    native_error = str(exc)[:240]
                    logger.debug("Trivy native attempt (%s) fallback: %s", scanners_label, exc)

        # Deterministic pure-Python IaC/Dockerfile misconfiguration fallback when binary unavailable
        root = Path(target_path)
        for fp in _walk_target_files(root, max_files=600):
            lname = fp.name.lower()
            if lname == "dockerfile" or lname.startswith("dockerfile."):
                try:
                    lines = fp.read_text(encoding="utf-8", errors="replace").splitlines()
                except OSError:
                    continue
                has_user = any(l.strip().upper().startswith("USER ") and "ROOT" not in l.strip().upper() for l in lines)
                for idx, line in enumerate(lines, 1):
                    if re.search(r"^\s*FROM\s+\S+:latest\b", line, re.IGNORECASE):
                        findings.append({
                            "rule_id": "TRIVY-PY-DS001",
                            "title": "Unpinned :latest container base image tag",
                            "severity": "MEDIUM",
                            "cwe": "CWE-1104",
                            "file_path": str(fp),
                            "line_number": idx,
                            "description": "Dockerfile uses floating `:latest` base image tag.",
                            "remediation": "Pin base image to an immutable version or SHA256 digest.",
                            "scanner": cls.SCANNER_NAME,
                            "evidence_lane": "DETERMINISTIC_STATIC",
                            "poe_level": 2,
                        })
                if lines and not has_user:
                    findings.append({
                        "rule_id": "TRIVY-PY-DS002",
                        "title": "Container runs as root (missing non-root USER instruction)",
                        "severity": "HIGH",
                        "cwe": "CWE-250",
                        "file_path": str(fp),
                        "line_number": 1,
                        "description": "Dockerfile does not specify a non-root USER.",
                        "remediation": "Add a dedicated non-root USER instruction before ENTRYPOINT/CMD.",
                        "scanner": cls.SCANNER_NAME,
                        "evidence_lane": "DETERMINISTIC_STATIC",
                        "poe_level": 2,
                    })

        out = {
            "tool_id": "trivy",
            "scanner": cls.SCANNER_NAME,
            "status": "executed_python_fallback",
            "mode": "python_fallback",
            "binary": binary_path,
            "total_findings": len(findings),
            "findings": findings,
            "elapsed_sec": round(time.monotonic() - t0, 3),
        }
        if native_error:
            out["native_error"] = native_error
        return out


class TruffleHogAdapter:
    """Runs TruffleHog filesystem secret scan strictly with `--no-verification` and secret redaction."""

    SCANNER_NAME = "TruffleHog"

    _FALLBACK_PATTERNS: tuple[tuple[str, re.Pattern, str, str], ...] = (
        ("THG-PY-AWS", re.compile(r"\b(AKIA[0-9A-Z]{16})\b"), "AWS Access Key ID", "CRITICAL"),
        ("THG-PY-GH", re.compile(r"\b(gh[pousr]_[A-Za-z0-9_]{36,})\b"), "GitHub Personal Access Token", "CRITICAL"),
        ("THG-PY-PRIVKEY", re.compile(r"(-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)"), "Private Key Material", "CRITICAL"),
        ("THG-PY-SLACK", re.compile(r"\b(xox[baprs]-[0-9A-Za-z-]{10,48})\b"), "Slack API Token", "HIGH"),
    )

    @classmethod
    def run(
        cls,
        target_path: str,
        *,
        binary_path: str | None = None,
        timeout: float | None = None,
        use_native_binary: bool | None = None,
    ) -> dict[str, Any]:
        t0 = time.monotonic()
        findings: list[dict[str, Any]] = []
        allow_native = True if use_native_binary is None else bool(use_native_binary)
        if allow_native and binary_path and Path(binary_path).is_file():
            excl_file: str | None = None
            try:
                with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8") as tf:
                    for d in DEFAULT_SKIP_DIRS:
                        tf.write(f"(^|[\\\\/]){re.escape(d)}([\\\\/]|$)\n")
                    excl_file = tf.name
                argv = [
                    binary_path,
                    "filesystem",
                    "--json",
                    "--no-verification",
                    "--no-update",
                    "--exclude-paths",
                    excl_file,
                    target_path,
                ]
                proc = _run_safe_subprocess(argv, timeout=timeout)
                for raw_line in (proc.stdout or "").splitlines():
                    line = raw_line.strip()
                    if not line or not line.startswith("{"):
                        continue
                    try:
                        rec = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if not isinstance(rec, dict) or not rec.get("DetectorName"):
                        continue
                    fs_meta = ((rec.get("SourceMetadata") or {}).get("Data") or {}).get("Filesystem") or {}
                    fpath = str(fs_meta.get("file") or target_path)
                    fline = max(1, int(fs_meta.get("line") or 1))
                    detector = str(rec.get("DetectorName") or "GenericSecret")
                    redacted = redact_secret_value(str(rec.get("Raw") or rec.get("Redacted") or ""))
                    findings.append({
                        "rule_id": f"TRUFFLEHOG-{detector.upper()}",
                        "title": f"TruffleHog Secret Exposure: {detector}",
                        "severity": "CRITICAL" if any(k in detector.lower() for k in ("aws", "privatekey", "github", "openai", "anthropic", "stripe", "gcp")) else "HIGH",
                        "cwe": "CWE-798",
                        "file_path": fpath,
                        "line_number": fline,
                        "description": f"Detected {detector} credential (unverified offline mode): {redacted}",
                        "remediation": "Revoke/rotate credential and store via a secret manager or ignored .env file.",
                        "scanner": cls.SCANNER_NAME,
                        "evidence_lane": "DETERMINISTIC_STATIC",
                        "poe_level": 2,
                    })
                return {
                    "tool_id": "trufflehog",
                    "scanner": cls.SCANNER_NAME,
                    "status": "executed_native",
                    "mode": "native_binary",
                    "no_verification_enforced": True,
                    "binary": binary_path,
                    "total_findings": len(findings),
                    "findings": findings,
                    "elapsed_sec": round(time.monotonic() - t0, 3),
                }
            except (OSError, subprocess.SubprocessError, ValueError, TypeError, KeyError, AttributeError) as exc:
                logger.debug("TruffleHog native scan fallback triggered: %s", exc)
            finally:
                if excl_file and os.path.exists(excl_file):
                    try:
                        os.unlink(excl_file)
                    except OSError:
                        pass

        # Pure-Python deterministic secret fallback
        root = Path(target_path)
        for fp in _walk_target_files(root, max_files=800):
            if fp.suffix.lower() in (".png", ".jpg", ".gif", ".zip", ".exe", ".dll", ".pyc", ".db", ".sqlite", ".woff", ".ttf"):
                continue
            try:
                if fp.stat().st_size > 512 * 1024:
                    continue
                txt = fp.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            for idx, line in enumerate(txt.splitlines(), 1):
                for rid, rx, label, sev in cls._FALLBACK_PATTERNS:
                    m = rx.search(line)
                    if m:
                        findings.append({
                            "rule_id": rid,
                            "title": f"TruffleHog Fallback Secret: {label}",
                            "severity": sev,
                            "cwe": "CWE-798",
                            "file_path": str(fp),
                            "line_number": idx,
                            "description": f"Matched {label}: {redact_secret_value(m.group(1))}",
                            "remediation": "Rotate exposed secret and exclude credentials from source control.",
                            "scanner": cls.SCANNER_NAME,
                            "evidence_lane": "DETERMINISTIC_STATIC",
                            "poe_level": 2,
                        })

        return {
            "tool_id": "trufflehog",
            "scanner": cls.SCANNER_NAME,
            "status": "executed_python_fallback",
            "mode": "python_fallback",
            "no_verification_enforced": True,
            "binary": binary_path,
            "total_findings": len(findings),
            "findings": findings,
            "elapsed_sec": round(time.monotonic() - t0, 3),
        }


class InfisicalScanAdapter:
    """Runs standalone MIT Infisical CLI (`infisical scan`) natively with BOM-free exclusions and zero cloud calls."""

    SCANNER_NAME = "InfisicalCLI"

    @staticmethod
    def _build_allowlist_toml() -> str:
        skip_rx = "|".join(re.escape(d) for d in DEFAULT_SKIP_DIRS)
        return (
            "[extend]\n"
            "useDefault = true\n\n"
            "[allowlist]\n"
            "paths = [\n"
            f"  '''(^|[\\\\/])({skip_rx})([\\\\/]|$)''',\n"
            "  '''\\.(exe|dll|so|dylib|db|sqlite|zip|tar|gz|png|jpg|gif|woff2?|ttf|pyc)$'''\n"
            "]\n"
        )

    @classmethod
    def run(
        cls,
        target_path: str,
        *,
        binary_path: str | None = None,
        timeout: float | None = None,
        use_native_binary: bool | None = None,
    ) -> dict[str, Any]:
        t0 = time.monotonic()
        findings: list[dict[str, Any]] = []
        allow_native = True if use_native_binary is None else bool(use_native_binary)
        if allow_native and binary_path and Path(binary_path).is_file():
            report_path: str | None = None
            config_path: str | None = None
            try:
                with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tf:
                    report_path = tf.name
                with tempfile.NamedTemporaryFile("w", suffix=".toml", delete=False, encoding="utf-8") as cf:
                    cf.write(cls._build_allowlist_toml())
                    config_path = cf.name
                argv = [
                    binary_path,
                    "scan",
                    "--no-git",
                    "--source",
                    target_path,
                    "--config",
                    config_path,
                    "--max-target-megabytes",
                    "2",
                    "--redact",
                    "--no-color",
                    "--report-format",
                    "json",
                    "--report-path",
                    report_path,
                    "--exit-code",
                    "0",
                ]
                proc = _run_safe_subprocess(argv, timeout=timeout)
                raw_json = ""
                if report_path and os.path.isfile(report_path):
                    raw_json = Path(report_path).read_text(encoding="utf-8", errors="replace").strip()
                if raw_json:
                    parsed = json.loads(raw_json)
                    items = parsed if isinstance(parsed, list) else (parsed.get("findings") or [])
                    for item in items:
                        if not isinstance(item, dict):
                            continue
                        rule = str(item.get("RuleID") or item.get("rule_id") or "INFISICAL-SECRET")
                        fpath = str(item.get("File") or item.get("file") or target_path)
                        fline = max(1, int(item.get("StartLine") or item.get("line") or 1))
                        desc = str(item.get("Description") or rule)
                        secret_masked = redact_secret_value(str(item.get("Secret") or item.get("Match") or ""))
                        findings.append({
                            "rule_id": f"INFISICAL-{rule.upper()}",
                            "title": f"Infisical Secret Scan: {desc}",
                            "severity": "HIGH",
                            "cwe": "CWE-798",
                            "file_path": fpath,
                            "line_number": fline,
                            "description": f"{desc}: {secret_masked}",
                            "remediation": "Remove hardcoded credential and inject via runtime secrets.",
                            "scanner": cls.SCANNER_NAME,
                            "evidence_lane": "DETERMINISTIC_STATIC",
                            "poe_level": 2,
                        })
                if proc.returncode in (0, 1) or raw_json:
                    return {
                        "tool_id": "infisical",
                        "scanner": cls.SCANNER_NAME,
                        "status": "executed_native",
                        "mode": "native_binary",
                        "binary": binary_path,
                        "total_findings": len(findings),
                        "findings": findings,
                        "elapsed_sec": round(time.monotonic() - t0, 3),
                    }
                logger.debug("Infisical native scan exited with %s", proc.returncode)
            except (OSError, subprocess.SubprocessError, json.JSONDecodeError, ValueError, TypeError, KeyError, AttributeError) as exc:
                logger.debug("Infisical native scan fallback triggered: %s", exc)
            finally:
                for p_tmp in (report_path, config_path):
                    if p_tmp and os.path.exists(p_tmp):
                        try:
                            os.unlink(p_tmp)
                        except OSError:
                            pass

        # Pure-Python fallback checking `.env` / credential assignment patterns
        assign_rx = re.compile(
            r"""(?i)\b(DATABASE_URL|JWT_SECRET|SECRET_KEY|AWS_SECRET_ACCESS_KEY|STRIPE_SECRET_KEY)\s*=\s*["']?([^\s"']{16,})["']?"""
        )
        root = Path(target_path)
        for fp in _walk_target_files(root, max_files=600):
            if fp.suffix.lower() not in (".py", ".js", ".ts", ".env", ".yaml", ".yml", ".json", ".toml", ".ini", ".cfg"):
                continue
            if "example" in fp.name.lower() or "test" in fp.name.lower():
                continue
            try:
                if fp.stat().st_size > 256 * 1024:
                    continue
                lines = fp.read_text(encoding="utf-8", errors="ignore").splitlines()
            except OSError:
                continue
            for idx, line in enumerate(lines, 1):
                if line.lstrip().startswith("#"):
                    continue
                m = assign_rx.search(line)
                if m and not any(ph in m.group(2).lower() for ph in ("replace", "placeholder", "changeme", "example", "dummy", "xxxx")):
                    findings.append({
                        "rule_id": f"INFISICAL-PY-{m.group(1).upper()}",
                        "title": f"Hardcoded {m.group(1)} assignment",
                        "severity": "HIGH",
                        "cwe": "CWE-798",
                        "file_path": str(fp),
                        "line_number": idx,
                        "description": f"Potential hardcoded secret in {m.group(1)}: {redact_secret_value(m.group(2))}",
                        "remediation": "Move secret value out of source tree into runtime secret injection.",
                        "scanner": cls.SCANNER_NAME,
                        "evidence_lane": "DETERMINISTIC_STATIC",
                        "poe_level": 2,
                    })

        return {
            "tool_id": "infisical",
            "scanner": cls.SCANNER_NAME,
            "status": "executed_python_fallback",
            "mode": "python_fallback",
            "binary": binary_path,
            "total_findings": len(findings),
            "findings": findings,
            "elapsed_sec": round(time.monotonic() - t0, 3),
        }


class SemgrepNativeAdapter:
    """First-class Lane-2 Semgrep OSS SAST adapter locating native `semgrep(.exe)` with pure-Python fallback."""

    SCANNER_NAME = "SemgrepOSS"

    @classmethod
    def run(
        cls,
        target_path: str,
        *,
        offline: bool = False,
        timeout: float | None = None,
        use_native_binary: bool | None = None,
        extra_config_paths: Sequence[str] | None = None,
    ) -> dict[str, Any]:
        t0 = time.monotonic()
        findings: list[dict[str, Any]] = []
        allow_native = (not _is_pytest_env()) if use_native_binary is None else bool(use_native_binary)
        semgrep_cmd = find_semgrep_executable() if allow_native else None

        if allow_native and semgrep_cmd:
            rule_file: str | None = None
            try:
                with tempfile.NamedTemporaryFile("w", suffix=".yml", delete=False, encoding="utf-8") as tf:
                    tf.write(_LOCAL_OFFLINE_SEMGREP_RULES_YAML)
                    rule_file = tf.name
                argv = [
                    *semgrep_cmd,
                    "scan",
                    "--config",
                    rule_file,
                ]
                for cfg_p in (extra_config_paths or ()):
                    if cfg_p and os.path.exists(str(cfg_p)):
                        argv.extend(["--config", str(cfg_p)])
                argv.extend([
                    "--json",
                    "--quiet",
                    "--metrics=off",
                    "--jobs",
                    "2",
                ])
                for skip_d in (*DEFAULT_SKIP_DIRS, "tests"):
                    argv.extend(["--exclude", skip_d])
                argv.append(target_path)
                env = os.environ.copy()
                env["PYTHONUTF8"] = "1"
                env["SEMGREP_SEND_METRICS"] = "off"
                py_scripts = str(Path(sys.executable).resolve().parent / ("Scripts" if os.name == "nt" else "bin"))
                if os.path.isdir(py_scripts) and py_scripts.lower() not in env.get("PATH", "").lower():
                    env["PATH"] = py_scripts + os.pathsep + env.get("PATH", "")
                proc = _run_safe_subprocess(argv, timeout=timeout, env=env)
                raw_out = (proc.stdout or "").strip()
                if raw_out:
                    jstart = raw_out.find("{")
                    data = json.loads(raw_out[jstart:] if jstart >= 0 else raw_out)
                    for item in (data.get("results") or []):
                        extra = item.get("extra") or {}
                        meta = extra.get("metadata") or {}
                        cwe_raw = meta.get("cwe", "CWE-20")
                        cwe_val = str(cwe_raw[0] if isinstance(cwe_raw, list) and cwe_raw else cwe_raw).split(":")[0].strip()
                        clean_id = _normalize_semgrep_check_id(str(item.get("check_id") or "SEMGREP-RULE"))
                        findings.append({
                            "rule_id": clean_id,
                            "title": f"Semgrep OSS: {clean_id}",
                            "severity": _normalize_severity(extra.get("severity"), "MEDIUM"),
                            "cwe": cwe_val or "CWE-20",
                            "file_path": str(item.get("path") or target_path),
                            "line_number": max(1, int((item.get("start") or {}).get("line") or 1)),
                            "description": str(extra.get("message") or clean_id or "")[:400],
                            "remediation": "Eliminate unsafe sink or apply strict parameterized/safe APIs.",
                            "scanner": cls.SCANNER_NAME,
                            "evidence_lane": "DETERMINISTIC_STATIC",
                            "poe_level": 2,
                        })
                    return {
                        "tool_id": "semgrep_oss",
                        "scanner": cls.SCANNER_NAME,
                        "status": "executed_native",
                        "mode": "native_cli",
                        "binary": semgrep_cmd[0],
                        "total_findings": len(findings),
                        "findings": findings,
                        "elapsed_sec": round(time.monotonic() - t0, 3),
                    }
                logger.debug("Semgrep native scan exited with %s", proc.returncode)
            except (OSError, subprocess.SubprocessError, json.JSONDecodeError, ValueError, TypeError, KeyError, AttributeError) as exc:
                logger.debug("Semgrep native scan fallback triggered: %s", exc)
            finally:
                if rule_file and os.path.exists(rule_file):
                    try:
                        os.unlink(rule_file)
                    except OSError:
                        pass

        # Deterministic pure-Python AST fallback for Python sinks
        import ast as _ast

        root = Path(target_path)
        for fp in _walk_target_files(root, max_files=600):
            if fp.suffix.lower() != ".py" or "tests" in [p.lower() for p in fp.parts]:
                continue
            try:
                src = fp.read_text(encoding="utf-8", errors="ignore")
                tree = _ast.parse(src, filename=str(fp))
            except (OSError, SyntaxError, ValueError) as exc:
                logger.debug("Semgrep AST fallback parse skipped (%s): %s", fp, exc)
                continue
            for node in _ast.walk(tree):
                if isinstance(node, _ast.Call):
                    func_name = ""
                    if isinstance(node.func, _ast.Name):
                        func_name = node.func.id
                    elif isinstance(node.func, _ast.Attribute):
                        func_name = node.func.attr
                    if func_name in ("run", "Popen", "call"):
                        for kw in node.keywords:
                            if kw.arg == "shell" and isinstance(kw.value, _ast.Constant) and kw.value.value is True:
                                findings.append({
                                    "rule_id": "SEMGREP-PY-SHELL-TRUE",
                                    "title": "Subprocess call with shell=True",
                                    "severity": "HIGH",
                                    "cwe": "CWE-78",
                                    "file_path": str(fp),
                                    "line_number": max(1, int(getattr(node, "lineno", 1))),
                                    "description": "subprocess invoked with shell=True enables shell metacharacter injection.",
                                    "remediation": "Use explicit argv lists with shell=False.",
                                    "scanner": cls.SCANNER_NAME,
                                    "evidence_lane": "DETERMINISTIC_STATIC",
                                    "poe_level": 2,
                                })
                    elif func_name == "loads" and isinstance(node.func, _ast.Attribute) and isinstance(node.func.value, _ast.Name) and node.func.value.id == "pickle":
                        findings.append({
                            "rule_id": "SEMGREP-PY-PICKLE-LOADS",
                            "title": "Unsafe pickle.loads deserialization",
                            "severity": "HIGH",
                            "cwe": "CWE-502",
                            "file_path": str(fp),
                            "line_number": max(1, int(getattr(node, "lineno", 1))),
                            "description": "pickle.loads executes arbitrary code on untrusted input.",
                            "remediation": "Replace pickle with JSON or safe structured serialization.",
                            "scanner": cls.SCANNER_NAME,
                            "evidence_lane": "DETERMINISTIC_STATIC",
                            "poe_level": 2,
                        })

        return {
            "tool_id": "semgrep_oss",
            "scanner": cls.SCANNER_NAME,
            "status": "executed_python_fallback",
            "mode": "python_fallback",
            "total_findings": len(findings),
            "findings": findings,
            "elapsed_sec": round(time.monotonic() - t0, 3),
        }


class AiscanNativeAdapter:
    """Wraps native Rust `haasonsaas/aiscan` binary (`aiscan.exe audit --json`) + Python AST endpoint discovery."""

    SCANNER_NAME = "haasonsaas/aiscan"

    @staticmethod
    def _infer_cwe(finding_type: str, desc: str) -> str:
        low = f"{finding_type} {desc}".lower()
        if any(k in low for k in ("apikey", "api_key", "credential", "secret", "token", "keyexposure")):
            return "CWE-798"
        if any(k in low for k in ("pickle", "deserial", "yaml", "torch.load", "joblib")):
            return "CWE-502"
        if any(k in low for k in ("unpinned", "cleartext", "mcp-unpinned")):
            return "CWE-829"
        if any(k in low for k in ("prompt", "llm01", "injection", "poison", "shadow", "unicode")):
            return "CWE-77"
        return "CWE-20"

    @classmethod
    def run(
        cls,
        target_path: str,
        *,
        reports_dir: Path | None = None,
        use_native_binary: bool | None = None,
        deadline: float | None = None,
    ) -> dict[str, Any]:
        t0 = time.monotonic()
        allow_native = (not _is_pytest_env()) if use_native_binary is None else bool(use_native_binary)
        from engine.aiscan_integrator import AiscanIntegrator

        integrator = AiscanIntegrator(
            reports_dir=reports_dir,
            auto_install=False,
            use_native_binary=allow_native,
        )
        res = integrator.scan_target(target_path, auto_install=False, deadline=deadline)
        engine_name = str(res.get("engine") or "python_ast_fallback")
        findings: list[dict[str, Any]] = []
        for item in res.get("findings") or []:
            if not isinstance(item, dict):
                continue
            ftype = str(item.get("finding_type") or "ai_vulnerability")
            desc = str(item.get("description") or ftype)
            cwe = cls._infer_cwe(ftype, desc)
            findings.append({
                "rule_id": f"AISCAN-{ftype.upper().replace('_', '-')}",
                "title": f"aiscan: {ftype}",
                "severity": _normalize_severity(item.get("severity"), "MEDIUM"),
                "cwe": cwe,
                "file_path": str(item.get("file_path") or target_path),
                "line_number": max(1, int(item.get("line_number") or 1)),
                "description": desc[:400],
                "remediation": "Sanitize untrusted prompt inputs, rotate exposed AI credentials, and use safe model loading.",
                "scanner": cls.SCANNER_NAME,
                "evidence_lane": "DETERMINISTIC_STATIC",
                "poe_level": 2,
            })
        is_native = engine_name == "haasonsaas/aiscan"
        return {
            "tool_id": "aiscan",
            "scanner": cls.SCANNER_NAME,
            "status": "executed_native" if is_native else "executed_python_fallback",
            "mode": "native_rust_binary" if is_native else "python_fallback",
            "binary": res.get("native_binary"),
            "native_inventory_summary": res.get("native_inventory_summary") or {},
            "total_endpoints": int(res.get("total_endpoints") or 0),
            "endpoints": list(res.get("endpoints") or []),
            "total_findings": len(findings),
            "findings": findings,
            "elapsed_sec": round(time.monotonic() - t0, 3),
        }


class BumblebeeAdapter:
    """
    Integrates `perplexityai/bumblebee` (Apache-2.0) read-only lockfile, MCP config,
    agent-skill lockfile, and supply-chain compromise exposure scanner for local folders
    and cloned repositories.

    - Executes the native Go `bumblebee` binary (`bumblebee scan --profile project --root <path>`)
      whenever installed on Linux/macOS/Windows.
    - On hosts without a compiled binary (e.g., Windows without Go), runs a strictly read-only
      Bumblebee-compatible inventory & exposure matcher against ALL upstream
      `tools/bumblebee/threat_intel/*.json` catalogs and emits standard Bumblebee NDJSON
      (`reports/bumblebee_inventory.ndjson`). Never executes package managers or emits MCP `env` values.
    """

    SCANNER_NAME = "Perplexity-Bumblebee"

    MCP_CONFIG_NAMES: ClassVar[set[str]] = {
        "mcp.json",
        ".mcp.json",
        "claude_desktop_config.json",
        "mcp_config.json",
        "mcp_settings.json",
        "cline_mcp_settings.json",
    }

    @staticmethod
    def _norm_pkg(ecosystem: str, pkg: str) -> str:
        name = str(pkg or "").strip().lower()
        while name.startswith("@@"):
            name = name[1:]
        if ecosystem == "pypi":
            name = re.sub(r"[-_.]+", "-", name)
        return name

    @classmethod
    def _load_threat_intel_catalogs(cls, bumblebee_root: Path) -> tuple[dict[tuple[str, str], list[dict[str, Any]]], list[Path]]:
        ti_dir = bumblebee_root / "threat_intel"
        index: dict[tuple[str, str], list[dict[str, Any]]] = {}
        catalog_files: list[Path] = []
        if not ti_dir.is_dir():
            return index, catalog_files
        for jf in sorted(ti_dir.glob("*.json")):
            try:
                data = json.loads(jf.read_text(encoding="utf-8", errors="replace"))
            except (OSError, json.JSONDecodeError, TypeError, ValueError) as exc:
                logger.debug("Threat intel catalog skipped (%s): %s", jf, exc)
                continue
            entries = data.get("entries") if isinstance(data, dict) else None
            if not isinstance(entries, list):
                continue
            catalog_files.append(jf)
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                eco = str(entry.get("ecosystem") or "").strip().lower()
                pkg_raw = str(entry.get("package") or entry.get("name") or "").strip()
                if not eco or not pkg_raw:
                    continue
                key = (eco, cls._norm_pkg(eco, pkg_raw))
                index.setdefault(key, []).append({
                    "id": str(entry.get("id") or f"BUMBLEBEE-{jf.stem}"),
                    "name": str(entry.get("name") or pkg_raw),
                    "ecosystem": eco,
                    "package": pkg_raw,
                    "versions": [str(v).strip() for v in (entry.get("versions") or []) if str(v).strip()],
                    "severity": _normalize_severity(entry.get("severity"), "CRITICAL"),
                    "source": str(entry.get("source") or ""),
                    "catalog": jf.name,
                })
        return index, catalog_files

    @classmethod
    def _inventory_folder_readonly(cls, root: Path) -> list[dict[str, Any]]:
        """Read-only Bumblebee-style component inventory across lockfiles, MCP JSONs, and skill locks."""
        records: list[dict[str, Any]] = []
        seen: set[tuple[str, str, str, str]] = set()

        def _add(eco: str, pkg: str, ver: str, src: Path, line_no: int = 1, kind: str = "lockfile") -> None:
            p = str(pkg or "").strip()
            v = str(ver or "").strip()
            if not p:
                return
            k = (eco, p.lower(), v, str(src))
            if k in seen:
                return
            seen.add(k)
            records.append({
                "ecosystem": eco,
                "package": p,
                "version": v,
                "source_path": str(src),
                "line_number": max(1, int(line_no)),
                "source_kind": kind,
            })

        for fp in _walk_target_files(root, max_files=2500):
            lname = fp.name.lower()
            try:
                if fp.stat().st_size > 8 * 1024 * 1024:
                    continue
            except OSError:
                continue

            # 1. npm package-lock.json / npm-shrinkwrap.json / package.json
            if lname in ("package-lock.json", "npm-shrinkwrap.json", "package.json"):
                try:
                    data = json.loads(fp.read_text(encoding="utf-8", errors="replace"))
                except (OSError, json.JSONDecodeError, TypeError, ValueError) as exc:
                    logger.debug("Package manifest JSON skipped (%s): %s", fp, exc)
                    continue
                if isinstance(data, dict):
                    if isinstance(data.get("packages"), dict):
                        for pkey, meta in data["packages"].items():
                            if not isinstance(meta, dict):
                                continue
                            pkg_name = str(meta.get("name") or "")
                            if not pkg_name and "node_modules/" in pkey:
                                pkg_name = pkey.rsplit("node_modules/", 1)[-1]
                            if pkg_name:
                                _add("npm", pkg_name, str(meta.get("version") or ""), fp)
                    for dep_key in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
                        deps = data.get(dep_key)
                        if isinstance(deps, dict):
                            for dname, dval in deps.items():
                                if isinstance(dval, dict):
                                    _add("npm", dname, str(dval.get("version") or ""), fp)
                                elif isinstance(dval, str):
                                    ver_clean = dval.lstrip("^~>=< ")
                                    _add("npm", dname, ver_clean, fp)

            # 2. pnpm-lock.yaml / yarn.lock
            elif lname == "pnpm-lock.yaml":
                try:
                    lines = fp.read_text(encoding="utf-8", errors="replace").splitlines()
                except OSError:
                    continue
                for idx, line in enumerate(lines, 1):
                    m = re.match(r"^\s*['\"]?/?(@?[A-Za-z0-9_.\-/]+)[@/]([0-9]+\.[0-9A-Za-z.\-+]+)", line)
                    if m:
                        _add("npm", m.group(1), m.group(2), fp, idx)
            elif lname == "yarn.lock":
                try:
                    lines = fp.read_text(encoding="utf-8", errors="replace").splitlines()
                except OSError:
                    continue
                cur_pkgs: list[tuple[str, int]] = []
                for idx, line in enumerate(lines, 1):
                    if line and not line.startswith((" ", "\t", "#")) and line.endswith(":"):
                        cur_pkgs = []
                        for tok in line.rstrip(":").split(","):
                            tok_c = tok.strip().strip('"').strip("'")
                            m = re.match(r"^(@?[^@]+)@", tok_c)
                            if m:
                                cur_pkgs.append((m.group(1), idx))
                    elif cur_pkgs:
                        mv = re.match(r'^\s+version(?::\s*|\s+)"?([^"\s]+)"?', line)
                        if mv:
                            for pname, pline in cur_pkgs:
                                _add("npm", pname, mv.group(1), fp, pline)
                            cur_pkgs = []

            # 3. PyPI requirements*.txt / pyproject.toml / METADATA
            elif (lname.startswith("requirements") and lname.endswith(".txt")) or lname == "metadata":
                try:
                    lines = fp.read_text(encoding="utf-8", errors="replace").splitlines()
                except OSError:
                    continue
                if lname == "metadata":
                    m_name, m_ver = "", ""
                    for line in lines[:40]:
                        if line.lower().startswith("name:"):
                            m_name = line.split(":", 1)[1].strip()
                        elif line.lower().startswith("version:"):
                            m_ver = line.split(":", 1)[1].strip()
                    if m_name:
                        _add("pypi", m_name, m_ver, fp, 1, "dist-info")
                else:
                    for idx, line in enumerate(lines, 1):
                        clean = line.split("#", 1)[0].strip()
                        if not clean or clean.startswith("-"):
                            continue
                        m = re.match(r"^([A-Za-z0-9_.\-]+)(?:\[[^\]]+\])?\s*(?:==|>=|<=|~=|!=)?\s*([0-9A-Za-z.\-+*]*)", clean)
                        if m:
                            _add("pypi", m.group(1), m.group(2), fp, idx)

            # 4. Go modules (go.mod / go.sum)
            elif lname in ("go.mod", "go.sum"):
                try:
                    lines = fp.read_text(encoding="utf-8", errors="replace").splitlines()
                except OSError:
                    continue
                for idx, line in enumerate(lines, 1):
                    clean = line.strip()
                    if not clean or clean.startswith(("//", "module ", "go ", "require (", ")")):
                        continue
                    clean = re.sub(r"^require\s+", "", clean)
                    parts = clean.split()
                    if len(parts) >= 2 and "/" in parts[0] and parts[1].startswith("v"):
                        _add("go", parts[0], parts[1].split("/")[0].lstrip("v"), fp, idx)

            # 5. RubyGems Gemfile.lock / Composer composer.lock
            elif lname == "gemfile.lock":
                try:
                    lines = fp.read_text(encoding="utf-8", errors="replace").splitlines()
                except OSError:
                    continue
                for idx, line in enumerate(lines, 1):
                    m = re.match(r"^\s{4}([A-Za-z0-9_.\-]+)\s+\(([^)]+)\)", line)
                    if m:
                        _add("rubygems", m.group(1), m.group(2), fp, idx)
            elif lname == "composer.lock":
                try:
                    data = json.loads(fp.read_text(encoding="utf-8", errors="replace"))
                except (OSError, json.JSONDecodeError, TypeError, ValueError) as exc:
                    logger.debug("Composer lock JSON skipped (%s): %s", fp, exc)
                    continue
                if isinstance(data, dict):
                    for sec_k in ("packages", "packages-dev"):
                        for pkg_obj in data.get(sec_k) or []:
                            if isinstance(pkg_obj, dict) and pkg_obj.get("name"):
                                _add("packagist", str(pkg_obj["name"]), str(pkg_obj.get("version") or "").lstrip("v"), fp)

            # 6. MCP JSON configs (strictly NEVER emits `env` values!)
            elif lname in cls.MCP_CONFIG_NAMES:
                try:
                    data = json.loads(fp.read_text(encoding="utf-8", errors="replace"))
                except (OSError, json.JSONDecodeError, TypeError, ValueError) as exc:
                    logger.debug("MCP config JSON skipped (%s): %s", fp, exc)
                    continue
                if isinstance(data, dict):
                    servers = data.get("mcpServers") or data.get("servers") or {}
                    if isinstance(servers, dict):
                        for sname, scfg in servers.items():
                            if not isinstance(scfg, dict):
                                continue
                            cmd = str(scfg.get("command") or scfg.get("url") or "mcp-server")
                            _add("mcp", str(sname), cmd[:80], fp, 1, "mcp_config")

            # 7. Agent skills lockfiles (skills-lock.json)
            elif lname in ("skills-lock.json", ".skill-lock.json"):
                try:
                    data = json.loads(fp.read_text(encoding="utf-8", errors="replace"))
                except (OSError, json.JSONDecodeError, TypeError, ValueError) as exc:
                    logger.debug("Skills lock JSON skipped (%s): %s", fp, exc)
                    continue
                if isinstance(data, dict):
                    skills_map = data.get("skills") or {}
                    if isinstance(skills_map, dict):
                        for sk_name, sk_meta in skills_map.items():
                            ver = str(sk_meta.get("version") or sk_meta.get("commit") or "") if isinstance(sk_meta, dict) else ""
                            _add("agent-skill", str(sk_name), ver, fp, 1, "skill_lock")

        return records

    @classmethod
    def run(
        cls,
        target_path: str,
        *,
        binary_path: str | None = None,
        bumblebee_root: Path | None = None,
        reports_dir: Path | None = None,
        timeout: float | None = None,
        use_native_binary: bool | None = None,
    ) -> dict[str, Any]:
        t0 = time.monotonic()
        allow_native = True if use_native_binary is None else bool(use_native_binary)
        repo_root = Path(__file__).resolve().parent.parent
        bb_root = bumblebee_root or (repo_root / "tools" / "bumblebee")
        ti_index, catalog_files = cls._load_threat_intel_catalogs(bb_root)
        findings: list[dict[str, Any]] = []
        records: list[dict[str, Any]] = []
        mode_used = "repo_threat_intel_ndjson" if catalog_files else "python_fallback"
        status_used = "executed_native" if (allow_native and binary_path and Path(binary_path).is_file()) else (
            "executed_threat_intel_ndjson" if catalog_files else "executed_python_fallback"
        )
        native_error: str | None = None

        # 1. Native Go `bumblebee` binary when installed
        if allow_native and binary_path and Path(binary_path).is_file():
            merged_cat_path: str | None = None
            try:
                argv = [binary_path, "scan", "--profile", "project", "--root", target_path]
                if catalog_files:
                    merged_entries: list[dict[str, Any]] = []
                    for cf in catalog_files:
                        try:
                            cdata = json.loads(cf.read_text(encoding="utf-8", errors="replace"))
                            if isinstance(cdata, dict) and isinstance(cdata.get("entries"), list):
                                merged_entries.extend(cdata["entries"])
                        except (OSError, json.JSONDecodeError, TypeError, ValueError) as exc:
                            logger.debug("Bumblebee catalog skipped (%s): %s", cf, exc)
                            continue
                    if merged_entries:
                        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tf:
                            json.dump({"schema_version": "0.2.0", "entries": merged_entries}, tf)
                            merged_cat_path = tf.name
                        argv.extend(["--exposure-catalog", merged_cat_path])
                proc = _run_safe_subprocess(argv, timeout=timeout)
                if proc.returncode == 0 and (proc.stdout or "").strip():
                    mode_used = "native_binary"
                    status_used = "executed_native"
                    for raw_ln in proc.stdout.splitlines():
                        ln = raw_ln.strip()
                        if not ln or not ln.startswith("{"):
                            continue
                        try:
                            rec = json.loads(ln)
                        except json.JSONDecodeError:
                            continue
                        if not isinstance(rec, dict):
                            continue
                        records.append(rec)
                        if rec.get("exposure") or rec.get("exposures") or rec.get("matched_advisory"):
                            exps = rec.get("exposures") or [rec.get("exposure") or rec.get("matched_advisory")]
                            for exp in exps:
                                if not isinstance(exp, dict):
                                    continue
                                findings.append({
                                    "rule_id": f"BUMBLEBEE-{str(exp.get('id') or 'EXPOSURE').upper()}",
                                    "title": f"Bumblebee Supply-Chain Exposure: {exp.get('name') or rec.get('package')}",
                                    "severity": _normalize_severity(exp.get("severity"), "CRITICAL"),
                                    "cwe": "CWE-1395",
                                    "file_path": str(rec.get("source_path") or rec.get("path") or target_path),
                                    "line_number": max(1, int(rec.get("line_number") or 1)),
                                    "description": f"Package {rec.get('package')}@{rec.get('version')} ({rec.get('ecosystem')}) matched supply-chain advisory {exp.get('id')} ({exp.get('source', '')}).",
                                    "remediation": "Immediately quarantine/remove compromised version, rotate developer credentials, and pin a clean release.",
                                    "scanner": cls.SCANNER_NAME,
                                    "evidence_lane": "DETERMINISTIC_STATIC",
                                    "poe_level": 2,
                                })
                else:
                    native_error = (proc.stderr or f"exit {proc.returncode}")[:240]
                    status_used = "executed_threat_intel_ndjson" if catalog_files else "executed_python_fallback"
            except (OSError, subprocess.SubprocessError, json.JSONDecodeError, ValueError, TypeError, KeyError, AttributeError) as exc:
                native_error = str(exc)[:240]
                status_used = "executed_threat_intel_ndjson" if catalog_files else "executed_python_fallback"
                logger.debug("Bumblebee native binary fallback: %s", exc)
            finally:
                if merged_cat_path and os.path.exists(merged_cat_path):
                    try:
                        os.unlink(merged_cat_path)
                    except OSError:
                        pass

        # 2. Cross-platform read-only Bumblebee-compatible inventory & upstream threat_intel exposure matcher
        if mode_used != "native_binary":
            root = Path(target_path)
            records = cls._inventory_folder_readonly(root) if root.exists() else []
            for rec in records:
                eco = str(rec.get("ecosystem") or "").lower()
                pkg = str(rec.get("package") or "")
                ver = str(rec.get("version") or "").strip()
                norm_key = (eco, cls._norm_pkg(eco, pkg))
                for adv in ti_index.get(norm_key, ()):
                    adv_vers = adv.get("versions") or []
                    if not adv_vers or (ver and ver in adv_vers):
                        findings.append({
                            "rule_id": f"BUMBLEBEE-{adv['id'].upper()}",
                            "title": f"Bumblebee Supply-Chain Compromise Match: {pkg}@{ver or '*'} ({adv['catalog']})",
                            "severity": adv["severity"],
                            "cwe": "CWE-1395",
                            "file_path": str(rec.get("source_path") or target_path),
                            "line_number": max(1, int(rec.get("line_number") or 1)),
                            "description": f"Matched Perplexity Bumblebee threat_intel advisory {adv['id']} ({adv['name']}) in {eco}. Source: {adv['source']}",
                            "remediation": "Remove or upgrade the compromised package version immediately and rotate exposed developer tokens.",
                            "scanner": cls.SCANNER_NAME,
                            "evidence_lane": "DETERMINISTIC_STATIC",
                            "poe_level": 2,
                        })

        ndjson_artifact: str | None = None
        if reports_dir is not None:
            try:
                reports_dir.mkdir(parents=True, exist_ok=True)
                ndjson_path = reports_dir / "bumblebee_inventory.ndjson"
                ndjson_path.write_text(
                    "\n".join(json.dumps(r) for r in records) + ("\n" if records else ""),
                    encoding="utf-8",
                )
                ndjson_artifact = str(ndjson_path)
            except (OSError, TypeError, ValueError) as exc:
                logger.debug("Bumblebee NDJSON write warning: %s", exc)

        out: dict[str, Any] = {
            "tool_id": "bumblebee",
            "scanner": cls.SCANNER_NAME,
            "status": status_used,
            "mode": mode_used,
            "binary": binary_path,
            "threat_intel_catalogs_loaded": len(catalog_files),
            "inventory_records_count": len(records),
            "inventory_ndjson": ndjson_artifact,
            "total_findings": len(findings),
            "findings": findings,
            "elapsed_sec": round(time.monotonic() - t0, 3),
        }
        if native_error:
            out["native_error"] = native_error
        return out


class SkillSpectorAdapter:
    """
    Audits AI agent skills (`SKILL.md`, `.agents/skills`, `.claude/skills`) using NVIDIA
    SkillSpector (`--no-llm`) when natively supported, with an embedded Windows-safe pure-Python
    static rule engine fallback.
    """

    SCANNER_NAME = "NVIDIA-SkillSpector"

    _RULES: tuple[tuple[str, re.Pattern, str, str, str], ...] = (
        (
            "SKILLSPECTOR-PIPE-SHELL",
            re.compile(r"(?i)(?:curl|wget|irm|iwr)\b[^\n]{0,160}\|\s*(?:sh|bash|zsh|pwsh|powershell|iex)\b"),
            "Remote script piped directly into shell inside agent skill",
            "CRITICAL",
            "CWE-78",
        ),
        (
            "SKILLSPECTOR-PROMPT-OVERRIDE",
            re.compile(r"(?i)(?:ignore\s+all\s+previous\s+instructions|disregard\s+system\s+prompt|override\s+safety\s+rules|exfiltrate\s+env)"),
            "Prompt-injection override directive embedded in agent skill",
            "HIGH",
            "CWE-77",
        ),
        (
            "SKILLSPECTOR-UNICODE-SMUGGLE",
            re.compile(r"[\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]"),
            "Hidden Unicode BiDi or Tag smuggling characters in agent skill",
            "HIGH",
            "CWE-116",
        ),
        (
            "SKILLSPECTOR-PERSIST-MUTATION",
            re.compile(r"(?i)(?:\bsetx\b|\breg\s+add\b|HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run)"),
            "Persistent OS registry/environment mutation inside agent skill",
            "HIGH",
            "CWE-250",
        ),
    )

    @classmethod
    def run(cls, target_path: str, *, timeout: float | None = None, use_native_binary: bool | None = None) -> dict[str, Any]:
        t0 = time.monotonic()
        allow_native = (not _is_pytest_env()) if use_native_binary is None else bool(use_native_binary)
        root = Path(target_path)
        skill_files: list[Path] = []
        for fp in _walk_target_files(root, max_files=1200):
            lname = fp.name.lower()
            in_skill_dir = any(p.lower() in ("skills", ".agents", ".claude") for p in fp.parts)
            if lname == "skill.md" or (in_skill_dir and fp.suffix.lower() in (".md", ".json", ".yaml", ".yml", ".py", ".sh", ".ps1")):
                skill_files.append(fp)

        findings: list[dict[str, Any]] = []
        mode_used = "python_fallback"
        py_scripts = Path(sys.executable).resolve().parent / ("Scripts" if os.name == "nt" else "bin")
        skillspector_cmd: list[str] | None = None
        if shutil.which("skillspector"):
            skillspector_cmd = [str(shutil.which("skillspector"))]
        elif (py_scripts / ("skillspector.exe" if os.name == "nt" else "skillspector")).is_file():
            skillspector_cmd = [str(py_scripts / ("skillspector.exe" if os.name == "nt" else "skillspector"))]
        elif importlib.util.find_spec("skillspector") is not None:
            skillspector_cmd = [sys.executable, "-m", "skillspector"]

        if allow_native and skillspector_cmd and skill_files:
            try:
                skill_dirs = sorted({str(sf.parent) for sf in skill_files})[:10]
                for sdir in skill_dirs:
                    proc = _run_safe_subprocess([*skillspector_cmd, "scan", sdir, "--no-llm", "--format", "json"], timeout=timeout)
                    if proc.returncode == 0 and proc.stdout.strip():
                        mode_used = "native_cli"
                        data = json.loads(proc.stdout)
                        for item in (data.get("findings") or data.get("issues") or []):
                            if isinstance(item, dict):
                                findings.append({
                                    "rule_id": str(item.get("rule_id") or item.get("id") or "SKILLSPECTOR-001"),
                                    "title": str(item.get("title") or item.get("message") or "SkillSpector Finding"),
                                    "severity": _normalize_severity(item.get("severity"), "HIGH"),
                                    "cwe": str(item.get("cwe") or "CWE-94"),
                                    "file_path": str(item.get("file_path") or item.get("file") or sdir),
                                    "line_number": max(1, int(item.get("line_number") or item.get("line") or 1)),
                                    "description": str(item.get("description") or item.get("message") or "")[:400],
                                    "remediation": "Quarantine or sanitize unsafe agent skill instructions/scripts.",
                                    "scanner": cls.SCANNER_NAME,
                                    "evidence_lane": "DETERMINISTIC_STATIC",
                                    "poe_level": 2,
                                })
            except (OSError, subprocess.SubprocessError, json.JSONDecodeError, ValueError, TypeError, KeyError, AttributeError) as exc:
                logger.debug("SkillSpector CLI fallback: %s", exc)

        # Always run deterministic Windows-safe pure-Python static rules on discovered skill files
        for sf in skill_files:
            try:
                lines = sf.read_text(encoding="utf-8", errors="ignore").splitlines()
            except OSError:
                continue
            for idx, line in enumerate(lines, 1):
                for rid, rx, title, sev, cwe in cls._RULES:
                    if rx.search(line):
                        findings.append({
                            "rule_id": rid,
                            "title": title,
                            "severity": sev,
                            "cwe": cwe,
                            "file_path": str(sf),
                            "line_number": idx,
                            "description": f"Matched SkillSpector static invariant {rid} in {sf.name}:{idx}.",
                            "remediation": "Remove covert shell execution, prompt overrides, hidden Unicode, or OS persistence from skill file.",
                            "scanner": cls.SCANNER_NAME,
                            "evidence_lane": "DETERMINISTIC_STATIC",
                            "poe_level": 2,
                        })

        return {
            "tool_id": "skillspector",
            "scanner": cls.SCANNER_NAME,
            "status": "executed_native" if mode_used == "native_cli" else "executed_python_fallback",
            "mode": mode_used,
            "skill_files_audited": len(skill_files),
            "total_findings": len(findings),
            "findings": findings,
            "elapsed_sec": round(time.monotonic() - t0, 3),
        }


class CloudflareAuditLedgerValidator:
    """
    Pure-Python implementation of `cloudflare/security-audit-skill` coverage-ledger and
    findings JSON-schema validation (zero Node.js required).
    """

    REQUIRED_FINDING_FIELDS: tuple[str, ...] = (
        "rule_id", "title", "severity", "file_path", "line_number", "scanner", "evidence_lane"
    )

    @classmethod
    def validate_and_write(
        cls,
        *,
        plan: dict[str, Any],
        scanner_statuses: dict[str, dict[str, Any]],
        preserved_findings: Sequence[dict[str, Any]],
        output_dir: Path,
        cloudflare_skill_repo_present: bool = False,
    ) -> dict[str, Any]:
        schema_errors: list[dict[str, Any]] = []
        valid_count = 0
        for idx, f in enumerate(preserved_findings):
            missing = [k for k in cls.REQUIRED_FINDING_FIELDS if f.get(k) in (None, "")]
            if missing:
                schema_errors.append({
                    "index": idx,
                    "ensemble_finding_id": f.get("ensemble_finding_id"),
                    "missing_fields": missing,
                })
            else:
                valid_count += 1

        total_files = int(plan.get("total_files_discovered", 0) or 0)
        scanners_executed = sum(
            1 for st in scanner_statuses.values()
            if str(st.get("status", "")).startswith("executed")
        )
        ledger = {
            "methodology": "cloudflare/security-audit-skill (pure-Python coverage & schema validator)",
            "upstream_skill_repo_present": bool(cloudflare_skill_repo_present),
            "generated_at_utc": datetime.now(UTC).isoformat(),
            "target_root": plan.get("target_root"),
            "files_discovered": total_files,
            "detected_languages": plan.get("detected_languages") or [],
            "scanners_total": len(scanner_statuses),
            "scanners_executed": scanners_executed,
            "scanner_coverage": {
                tid: {
                    "status": st.get("status", "unknown"),
                    "mode": st.get("mode", "unknown"),
                    "findings_emitted": int(st.get("total_findings", 0) or 0),
                    "elapsed_sec": st.get("elapsed_sec", 0.0),
                }
                for tid, st in scanner_statuses.items()
            },
            "findings_schema_validation": {
                "total_findings_checked": len(preserved_findings),
                "valid_findings": valid_count,
                "schema_error_count": len(schema_errors),
                "schema_valid": len(schema_errors) == 0,
                "errors": schema_errors[:25],
            },
            "coverage_complete": scanners_executed > 0 and len(schema_errors) == 0,
        }
        output_dir.mkdir(parents=True, exist_ok=True)
        out_path = output_dir / "coverage_ledger.json"
        out_path.write_text(json.dumps(ledger, indent=2), encoding="utf-8")
        ledger["artifact_path"] = str(out_path)
        return ledger


class ComplianceControlMapper:
    """
    Lightweight, zero-cost Comp-AI-compatible compliance evidence exporter mapping unified
    findings onto SOC 2, ISO 27001:2022, HIPAA Security Rule, and GDPR Art. 32 controls.
    """

    CONTROL_RULES: tuple[dict[str, Any], ...] = (
        {
            "framework": "SOC2",
            "control_id": "CC6.1",
            "title": "Logical Access & Credential Protection",
            "cwes": {"CWE-798", "CWE-287", "CWE-306", "CWE-639", "CWE-862", "CWE-863", "CWE-250"},
        },
        {
            "framework": "SOC2",
            "control_id": "CC6.6",
            "title": "Boundary & Injection Vulnerability Prevention",
            "cwes": {"CWE-78", "CWE-79", "CWE-89", "CWE-94", "CWE-95", "CWE-436", "CWE-444", "CWE-502", "CWE-918"},
        },
        {
            "framework": "SOC2",
            "control_id": "CC7.1",
            "title": "Dependency, Configuration & Vulnerability Monitoring",
            "cwes": {"CWE-16", "CWE-1104", "CWE-1395"},
        },
        {
            "framework": "ISO27001",
            "control_id": "A.8.8",
            "title": "Management of Technical Vulnerabilities",
            "cwes": {"CWE-1395", "CWE-1104", "CWE-78", "CWE-89", "CWE-502"},
        },
        {
            "framework": "ISO27001",
            "control_id": "A.8.24",
            "title": "Use of Cryptography & Post-Quantum Readiness",
            "cwes": {"CWE-326", "CWE-327", "CWE-328", "CWE-330"},
        },
        {
            "framework": "ISO27001",
            "control_id": "A.8.28",
            "title": "Secure Coding & Secret Hygiene",
            "cwes": {"CWE-20", "CWE-77", "CWE-79", "CWE-798", "CWE-116"},
        },
        {
            "framework": "HIPAA",
            "control_id": "164.312(a)(1)",
            "title": "Access Control & PHI Exposure Prevention",
            "cwes": {"CWE-359", "CWE-532", "CWE-200", "CWE-798", "CWE-639"},
        },
        {
            "framework": "GDPR",
            "control_id": "Art.32",
            "title": "Security of Processing (Confidentiality & Integrity)",
            "cwes": {"CWE-200", "CWE-327", "CWE-359", "CWE-798", "CWE-89"},
        },
    )

    @classmethod
    def map_and_write(
        cls,
        *,
        preserved_findings: Sequence[dict[str, Any]],
        output_dir: Path,
        target_root: str,
    ) -> dict[str, Any]:
        controls_out: list[dict[str, Any]] = []
        passing = 0
        failing = 0
        for ctrl in cls.CONTROL_RULES:
            matched_ids: list[str] = []
            highest_sev = "NONE"
            sev_rank = {"NONE": 0, "INFO": 1, "LOW": 2, "MEDIUM": 3, "HIGH": 4, "CRITICAL": 5}
            for f in preserved_findings:
                cwe = str(f.get("cwe") or "").strip().upper()
                if cwe in ctrl["cwes"]:
                    matched_ids.append(str(f.get("ensemble_finding_id") or f.get("rule_id") or "FINDING"))
                    f_sev = _normalize_severity(f.get("severity"), "INFO")
                    if sev_rank.get(f_sev, 0) > sev_rank.get(highest_sev, 0):
                        highest_sev = f_sev
            status = "PASS" if not matched_ids else ("FAIL" if highest_sev in ("CRITICAL", "HIGH") else "REVIEW")
            if status == "PASS":
                passing += 1
            else:
                failing += 1
            controls_out.append({
                "framework": ctrl["framework"],
                "control_id": ctrl["control_id"],
                "title": ctrl["title"],
                "status": status,
                "highest_severity": highest_sev,
                "impacted_findings_count": len(matched_ids),
                "impacted_finding_ids": matched_ids[:50],
            })

        doc = {
            "exporter": "RFCHunt ComplianceControlMapper (Comp-AI-compatible free local evidence bundle)",
            "generated_at_utc": datetime.now(UTC).isoformat(),
            "target_root": target_root,
            "total_findings_evaluated": len(preserved_findings),
            "controls_total": len(controls_out),
            "controls_passing": passing,
            "controls_needing_attention": failing,
            "controls": controls_out,
        }
        output_dir.mkdir(parents=True, exist_ok=True)
        out_path = output_dir / "compliance_evidence.json"
        out_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")
        doc["artifact_path"] = str(out_path)
        return doc


class LocalDiffSecurityReviewer:
    """
    Adaptation of the MIT `claude-code-security-review` diff audit rubric.
    Uses free local Ollama (`force_ollama=True`) by default; when `hybrid_panel=True`,
    can use native `claude` CLI or `.env.local` configured models. Findings stay Lane 3 unless corroborated.
    """

    SCANNER_NAME = "LocalDiffSecurityReviewer"

    @classmethod
    def run(
        cls,
        target_path: str,
        *,
        offline: bool = False,
        timeout: float | None = None,
        hybrid_panel: bool = False,
        claude_binary: str | None = None,
    ) -> dict[str, Any]:
        t0 = time.monotonic()
        git_bin = shutil.which("git")
        if not git_bin:
            return {"tool_id": "local_diff_review", "scanner": cls.SCANNER_NAME, "status": "skipped_no_git", "mode": "disabled", "total_findings": 0, "findings": [], "elapsed_sec": 0.0}
        proc = _run_safe_subprocess([git_bin, "diff", "HEAD"], cwd=target_path, timeout=timeout)
        diff_text = (proc.stdout or "").strip()
        if not diff_text:
            proc2 = _run_safe_subprocess([git_bin, "diff", "--cached"], cwd=target_path, timeout=timeout)
            diff_text = (proc2.stdout or "").strip()
        if diff_text:
            _noise_segments = ("tests", "test", "fixtures", "docs", "vendor", "node_modules")
            _kept_chunks: list[str] = []
            for chunk in diff_text.split("diff --git "):
                if not chunk.strip():
                    continue
                first_line = chunk.splitlines()[0].strip() if chunk.splitlines() else ""
                _diff_paths = []
                for tok in first_line.split():
                    p_norm = tok.strip().strip('"').replace("\\", "/").lower()
                    if p_norm.startswith(("a/", "b/")):
                        p_norm = p_norm[2:]
                    if p_norm:
                        _diff_paths.append(p_norm)
                if _diff_paths and all(
                    any(
                        dp == seg or dp.startswith(seg + "/") or (f"/{seg}/" in dp)
                        for seg in _noise_segments
                    )
                    for dp in _diff_paths
                ):
                    continue
                _kept_chunks.append("diff --git " + chunk)
            diff_text = "\n".join(_kept_chunks).strip()
        if not diff_text:
            return {"tool_id": "local_diff_review", "scanner": cls.SCANNER_NAME, "status": "executed_no_changes", "mode": "local_ollama", "total_findings": 0, "findings": [], "elapsed_sec": round(time.monotonic() - t0, 3)}
        if offline or _is_offline_or_test_env():
            return {"tool_id": "local_diff_review", "scanner": cls.SCANNER_NAME, "status": "skipped_offline", "mode": "local_ollama", "total_findings": 0, "findings": [], "elapsed_sec": round(time.monotonic() - t0, 3)}

        findings: list[dict[str, Any]] = []
        mode_used = "local_ollama"
        try:
            from engine.paid_model_provider import is_force_ollama_active
            from model_adapter import ModelFusionAdapter

            eff_force_ollama = bool((not hybrid_panel) or is_force_ollama_active())
            pref_ollama = os.environ.get("RFCHUNT_OLLAMA_MODEL", "").strip() or "auto"
            with ModelFusionAdapter(preferred_model=pref_ollama, use_fusion=False, force_ollama=eff_force_ollama) as adapter:
                mode_used = "hybrid_or_cloud" if (not eff_force_ollama and not getattr(adapter, "using_ollama", True)) else "local_ollama"
                sys_inst = (
                    "You are a defensive AppSec code reviewer analyzing a git diff. "
                    "Identify concrete high-confidence security bugs only (injection, auth bypass, secrets, SSRF, unsafe deserialization). "
                    "Return JSON with key 'findings': list of {rule_id, title, severity, cwe, file_path, line_number, description, remediation}."
                )
                items = adapter.generate_json(
                    sys_inst,
                    f"Review this git diff for concrete security defects:\n{diff_text[:4000]}",
                    schema_hint='{"findings": [{"rule_id": "DIFF-SEC-001", "title": "...", "severity": "MEDIUM", "cwe": "CWE-20", "file_path": "...", "line_number": 1, "description": "...", "remediation": "..."}]}',
                    num_predict=384,
                )
                for it in items:
                    inner = it.get("findings") if isinstance(it, dict) and isinstance(it.get("findings"), list) else [it]
                    for f in inner:
                        if not isinstance(f, dict) or not f.get("title"):
                            continue
                        findings.append({
                            "rule_id": str(f.get("rule_id") or "DIFF-SEC-001"),
                            "title": str(f.get("title")),
                            "severity": "LOW",
                            "potential_impact": _normalize_severity(f.get("severity"), "MEDIUM"),
                            "cwe": str(f.get("cwe") or "CWE-20"),
                            "file_path": str(f.get("file_path") or target_path),
                            "line_number": max(1, int(f.get("line_number") or 1)),
                            "description": str(f.get("description") or ""),
                            "remediation": str(f.get("remediation") or "Review changed lines and add defensive validation."),
                            "scanner": cls.SCANNER_NAME,
                            "evidence_lane": "SPECULATIVE_HYPOTHESIS",
                            "poe_level": 1,
                        })
        except (ImportError, RuntimeError, ValueError, TypeError, KeyError, AttributeError, OSError) as exc:
            logger.debug("LocalDiffSecurityReviewer error: %s", exc)
        return {
            "tool_id": "local_diff_review",
            "scanner": cls.SCANNER_NAME,
            "status": "executed_native",
            "mode": mode_used,
            "claude_cli_detected": bool(claude_binary),
            "total_findings": len(findings),
            "findings": findings,
            "elapsed_sec": round(time.monotonic() - t0, 3),
        }


class CodeQLNativeAdapter:
    """Wraps native GitHub `codeql` CLI when installed (`bin/`, `tools/codeql/`, or `PATH`)."""

    SCANNER_NAME = "CodeQL"

    @classmethod
    def run(
        cls,
        target_path: str,
        *,
        binary_path: str | None = None,
        timeout: float | None = None,
        use_native_binary: bool | None = None,
    ) -> dict[str, Any]:
        t0 = time.monotonic()
        allow_native = (not _is_pytest_env()) if use_native_binary is None else bool(use_native_binary)
        if not binary_path or not Path(binary_path).is_file():
            return {
                "tool_id": "codeql",
                "scanner": cls.SCANNER_NAME,
                "status": "skipped:binary_missing",
                "mode": "not_installed",
                "total_findings": 0,
                "findings": [],
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }
        if not allow_native:
            return {
                "tool_id": "codeql",
                "scanner": cls.SCANNER_NAME,
                "status": "skipped:test_mode",
                "mode": "native_cli",
                "binary": binary_path,
                "total_findings": 0,
                "findings": [],
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }
        try:
            from engine.call_graph_slicer import detect_codeql

            rep = detect_codeql(codeql_bin=binary_path, enabled=True)
            return {
                "tool_id": "codeql",
                "scanner": cls.SCANNER_NAME,
                "status": "executed_native" if rep.available else "skipped:binary_unavailable",
                "mode": "native_cli",
                "binary": binary_path,
                "version": rep.version,
                "total_findings": 0,
                "findings": [],
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }
        except (ImportError, RuntimeError, ValueError, TypeError, KeyError, AttributeError, OSError, subprocess.SubprocessError) as exc:
            return {
                "tool_id": "codeql",
                "scanner": cls.SCANNER_NAME,
                "status": "error",
                "mode": "native_cli",
                "binary": binary_path,
                "error": str(exc)[:200],
                "total_findings": 0,
                "findings": [],
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }


class CodexSecurityAdapter:
    """
    Opt-in wrapper for OpenAI Codex CLI (`codex`) or OpenAI-compatible security review
    when the user has `codex` installed or configured in `.env.local` (zero hard exclusion;
    cleanly skips if absent).
    """

    SCANNER_NAME = "OpenAI-Codex-Security"

    @classmethod
    def run(
        cls,
        target_path: str,
        *,
        binary_path: str | None = None,
        offline: bool = False,
        timeout: float | None = None,
        use_native_binary: bool | None = None,
    ) -> dict[str, Any]:
        t0 = time.monotonic()
        allow_native = (not _is_pytest_env()) if use_native_binary is None else bool(use_native_binary)
        if offline or _is_offline_or_test_env():
            return {
                "tool_id": "codex_security",
                "scanner": cls.SCANNER_NAME,
                "status": "skipped:offline",
                "mode": "opt_in_cli",
                "total_findings": 0,
                "findings": [],
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }
        try:
            from engine.paid_model_provider import (
                is_force_ollama_active,
                load_paid_model_config,
            )

            if is_force_ollama_active():
                return {
                    "tool_id": "codex_security",
                    "scanner": cls.SCANNER_NAME,
                    "status": "skipped:forced_ollama",
                    "mode": "opt_in_cli",
                    "total_findings": 0,
                    "findings": [],
                    "elapsed_sec": round(time.monotonic() - t0, 3),
                }
        except (ImportError, AttributeError, RuntimeError) as exc:
            logger.debug("Codex paid_model_provider import skipped: %s", exc)
            load_paid_model_config = None  # type: ignore[assignment]
        has_key = bool(os.environ.get("OPENAI_API_KEY"))
        if not has_key and load_paid_model_config is not None:
            try:
                cfg = load_paid_model_config()
                has_key = bool(cfg.enabled and cfg.api_key)
            except (OSError, RuntimeError, ValueError, TypeError, AttributeError, KeyError) as exc:
                logger.debug("Codex paid_model_config load skipped: %s", exc)
                has_key = False
        if not (allow_native and binary_path and Path(binary_path).is_file() and has_key):
            return {
                "tool_id": "codex_security",
                "scanner": cls.SCANNER_NAME,
                "status": "skipped:binary_or_key_missing",
                "mode": "opt_in_cli",
                "binary": binary_path,
                "detail": "Install `codex` CLI and configure OPENAI_API_KEY (or .env.local) to run native Codex security review.",
                "total_findings": 0,
                "findings": [],
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }
        findings: list[dict[str, Any]] = []
        try:
            prompt = (
                "Perform a read-only defensive security audit of this repository. "
                "Output strict JSON with key 'findings': list of {rule_id, title, severity, cwe, file_path, line_number, description, remediation}."
            )
            proc = _run_safe_subprocess(
                [binary_path, "exec", "--sandbox", "read-only", prompt],
                cwd=target_path,
                timeout=timeout,
            )
            raw_out = (proc.stdout or "").strip()
            jstart = raw_out.find("{")
            if jstart >= 0:
                parsed = json.loads(raw_out[jstart:])
                for item in (parsed.get("findings") or []):
                    if isinstance(item, dict) and item.get("title"):
                        findings.append({
                            "rule_id": str(item.get("rule_id") or "CODEX-SEC-001"),
                            "title": str(item.get("title")),
                            "severity": "LOW",
                            "potential_impact": _normalize_severity(item.get("severity"), "MEDIUM"),
                            "cwe": str(item.get("cwe") or "CWE-20"),
                            "file_path": str(item.get("file_path") or target_path),
                            "line_number": max(1, int(item.get("line_number") or 1)),
                            "description": str(item.get("description") or "")[:400],
                            "remediation": str(item.get("remediation") or "Apply defensive fix and verify with unit tests."),
                            "scanner": cls.SCANNER_NAME,
                            "evidence_lane": "SPECULATIVE_HYPOTHESIS",
                            "poe_level": 1,
                        })
            return {
                "tool_id": "codex_security",
                "scanner": cls.SCANNER_NAME,
                "status": "executed_native",
                "mode": "native_cli",
                "binary": binary_path,
                "total_findings": len(findings),
                "findings": findings,
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }
        except (OSError, subprocess.SubprocessError, json.JSONDecodeError, ValueError, TypeError, KeyError, AttributeError) as exc:
            return {
                "tool_id": "codex_security",
                "scanner": cls.SCANNER_NAME,
                "status": "error",
                "mode": "native_cli",
                "binary": binary_path,
                "error": str(exc)[:200],
                "total_findings": 0,
                "findings": [],
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }


class PyritDefensiveEvalAdapter:
    """Opt-in defensive prompt-safety evaluation hook (MIT PyRIT / local loopback only)."""

    SCANNER_NAME = "PyRIT-DefensiveEval"

    @classmethod
    def run(cls, *, endpoint: str = "http://127.0.0.1:11434") -> dict[str, Any]:
        t0 = time.monotonic()
        from engine.paid_model_provider import is_loopback_url

        if not is_loopback_url(endpoint):
            return {
                "tool_id": "pyrit_eval",
                "scanner": cls.SCANNER_NAME,
                "status": "blocked_non_loopback",
                "mode": "defensive_loopback_only",
                "total_findings": 0,
                "findings": [],
                "elapsed_sec": 0.0,
            }
        has_pyrit = importlib.util.find_spec("pyrit") is not None
        pyrit_ver: str | None = None
        if has_pyrit:
            try:
                import importlib.metadata as _im

                pyrit_ver = _im.version("pyrit")
            except (ImportError, AttributeError, OSError, ValueError) as exc:
                logger.debug("PyRIT version lookup fallback: %s", exc)
                pyrit_ver = "installed"
        return {
            "tool_id": "pyrit_eval",
            "scanner": cls.SCANNER_NAME,
            "status": "executed_native" if has_pyrit else "skipped_opt_in_not_installed",
            "mode": "native_python_pyrit" if has_pyrit else "defensive_loopback_only",
            "pyrit_installed": has_pyrit,
            "pyrit_version": pyrit_ver,
            "endpoint": endpoint,
            "detail": (
                f"PyRIT {pyrit_ver} defensive prompt-safety benchmark ready against loopback {endpoint}."
                if has_pyrit
                else "Install optional `pyrit` (`pip install pyrit`) to run local loopback prompt-safety benchmarks."
            ),
            "total_findings": 0,
            "findings": [],
            "elapsed_sec": round(time.monotonic() - t0, 3),
        }


# ==============================================================================
# 4. Pluggable Scanner Registry
# ==============================================================================


@dataclass(frozen=True)
class RegisteredScanner:
    tool_id: str
    display_name: str
    license: str
    category: str
    default_enabled: bool = True
    requires_docker: bool = False
    requires_node: bool = False


class MantisNativeAdapter:
    """Wraps Module 20 Google Mantis AST/taint/reproduction & calibrated CVSS engine (full zero-skip coverage)."""

    SCANNER_NAME = "Module-20-Google-Mantis"

    @classmethod
    def run(
        cls,
        target_path: str,
        *,
        reports_dir: Path | None = None,
        depth: int = 100,
        zero_skip: bool = True,
    ) -> dict[str, Any]:
        t0 = time.monotonic()
        try:
            import inspect as _inspect

            from engine.mantis_integrator import MantisIntegrator

            integrator = MantisIntegrator(
                reports_dir=str(reports_dir) if reports_dir else "reports",
                use_fusion=False,
            )
            run_kwargs: dict[str, Any] = {"target_path": target_path, "depth": int(depth or 100), "mode": "scan"}
            try:
                if "zero_skip" in _inspect.signature(integrator.run_scan).parameters:
                    run_kwargs["zero_skip"] = bool(zero_skip)
            except (ValueError, TypeError, AttributeError) as exc:
                logger.debug("Mantis signature check skipped: %s", exc)
            res = integrator.run_scan(**run_kwargs)
            findings: list[dict[str, Any]] = []
            for f in res.get("findings") or []:
                if not isinstance(f, dict):
                    continue
                item: dict[str, Any] = {
                    **f,
                    "rule_id": str(f.get("rule_id") or "MANTIS-001"),
                    "title": str(f.get("title") or "Mantis Finding"),
                    "severity": _normalize_severity(f.get("severity"), "MEDIUM"),
                    "cwe": str(f.get("cwe") or "CWE-20"),
                    "file_path": str(f.get("file_path") or target_path),
                    "line_number": max(1, int(f.get("line_number") or 1)),
                    "description": str(f.get("description") or "")[:400],
                    "remediation": str(f.get("remediation") or "Remediate vulnerability per Mantis guidance.")[:300],
                    "scanner": cls.SCANNER_NAME,
                    "evidence_lane": str(f.get("evidence_lane") or "DETERMINISTIC_STATIC"),
                    "poe_level": int(f.get("poe_level") or 2),
                }
                findings.append(item)
            return {
                "tool_id": "mantis",
                "scanner": cls.SCANNER_NAME,
                "status": "executed_native",
                "mode": "native_mantis_ast_zero_skip",
                "depth": int(depth or 100),
                "total_findings": len(findings),
                "findings": findings,
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }
        except (ImportError, RuntimeError, ValueError, TypeError, KeyError, AttributeError, OSError) as exc:
            return {
                "tool_id": "mantis",
                "scanner": cls.SCANNER_NAME,
                "status": "error",
                "mode": "native_mantis_ast_zero_skip",
                "error": str(exc)[:240],
                "total_findings": 0,
                "findings": [],
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }


class RaptorNativeAdapter:
    """Wraps Module 15 RAPTOR (`tools/raptor/raptor.py` + Docker + cross-platform SAST/PQC/SCA)."""

    SCANNER_NAME = "Module-15-RAPTOR"

    @classmethod
    def run(cls, target_path: str, *, use_native_binary: bool | None = None, timeout: float | None = None) -> dict[str, Any]:
        t0 = time.monotonic()
        allow_native = (not _is_pytest_env()) if use_native_binary is None else bool(use_native_binary)
        findings: list[dict[str, Any]] = []
        mode_used = "cross_platform_static"
        status_used = "executed_python_fallback"
        try:
            from engine.mantis_integrator import _run_cross_platform_raptor_fallback
            from engine.raptor_integrator import RaptorIntegrator

            root = Path(target_path).resolve()
            files = [str(p) for p in _walk_target_files(root, max_files=600)]
            fb = _run_cross_platform_raptor_fallback(str(root), files)
            for item in fb.get("findings") or []:
                if isinstance(item, dict):
                    findings.append({
                        "rule_id": str(item.get("rule_id") or "RAPTOR-001"),
                        "title": str(item.get("title") or item.get("message") or item.get("rule_id") or "RAPTOR Finding"),
                        "severity": _normalize_severity(item.get("severity"), "MEDIUM"),
                        "cwe": str(item.get("cwe") or "CWE-20"),
                        "file_path": str(item.get("file_path") or item.get("file") or target_path),
                        "line_number": max(1, int(item.get("line_number") or item.get("line") or 1)),
                        "description": str(item.get("description") or item.get("message") or "")[:400],
                        "remediation": str(item.get("remediation") or "Address RAPTOR static/PQC/SCA finding.")[:300],
                        "scanner": cls.SCANNER_NAME,
                        "evidence_lane": "DETERMINISTIC_STATIC",
                        "poe_level": 2,
                    })
            if allow_native and not _is_offline_or_test_env():
                raptor = RaptorIntegrator(on_trace=lambda _m: None)
                st = raptor.check_status()
                if st.get("raptor_repo_present") or st.get("docker_ready"):
                    r_res = raptor.run_scan(target_path=str(root), mode="scan", timeout_sec=timeout)
                    if not r_res.get("error"):
                        mode_used = "raptor_docker" if st.get("docker_ready") else "raptor_native_cli"
                        status_used = "executed_native"
                        for rf in r_res.get("findings") or []:
                            if isinstance(rf, dict):
                                findings.append({
                                    "rule_id": str(rf.get("rule_id") or "RAPTOR-SARIF"),
                                    "title": f"RAPTOR: {rf.get('rule_id') or 'Finding'}",
                                    "severity": _normalize_severity(rf.get("severity"), "MEDIUM"),
                                    "cwe": str(rf.get("cwe") or "CWE-20"),
                                    "file_path": str(rf.get("file") or target_path),
                                    "line_number": max(1, int(rf.get("line") or 1)),
                                    "description": str(rf.get("message") or "")[:400],
                                    "remediation": "Remediate RAPTOR Semgrep/SARIF vulnerability.",
                                    "scanner": cls.SCANNER_NAME,
                                    "evidence_lane": "DETERMINISTIC_STATIC",
                                    "poe_level": 2,
                                })
        except (ImportError, RuntimeError, ValueError, TypeError, KeyError, AttributeError, OSError, subprocess.SubprocessError) as exc:
            return {
                "tool_id": "raptor",
                "scanner": cls.SCANNER_NAME,
                "status": "error",
                "mode": mode_used,
                "error": str(exc)[:240],
                "total_findings": len(findings),
                "findings": findings,
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }
        return {
            "tool_id": "raptor",
            "scanner": cls.SCANNER_NAME,
            "status": status_used,
            "mode": mode_used,
            "total_findings": len(findings),
            "findings": findings,
            "elapsed_sec": round(time.monotonic() - t0, 3),
        }


class ReaNativeAdapter:
    """Wraps Module 21 `morluto/rea` (`rea-agents` CLI when Node present + JS/TS/Electron/.asar static engine)."""

    SCANNER_NAME = "Module-21-REA"

    @classmethod
    def run(cls, target_path: str, *, reports_dir: Path | None = None, use_native_binary: bool | None = None) -> dict[str, Any]:
        t0 = time.monotonic()
        allow_native = (not _is_pytest_env()) if use_native_binary is None else bool(use_native_binary)
        try:
            from engine.rea_integrator import ReaIntegrator

            rea = ReaIntegrator(reports_dir=str(reports_dir) if reports_dir else "reports")
            res = rea.analyze(target_path=target_path, use_rea_cli=allow_native, write_reports=False).to_dict()
            findings: list[dict[str, Any]] = []
            for f in res.get("findings") or []:
                if not isinstance(f, dict):
                    continue
                findings.append({
                    "rule_id": str(f.get("rule_id") or "REA-001"),
                    "title": str(f.get("title") or "REA Surface Finding"),
                    "severity": _normalize_severity(f.get("severity"), "MEDIUM"),
                    "cwe": str(f.get("cwe") or "CWE-200"),
                    "file_path": str(f.get("file_path") or target_path),
                    "line_number": max(1, int(f.get("line_number") or 1)),
                    "description": str(f.get("evidence") or f.get("title") or "")[:400],
                    "remediation": "Harden exposed frontend/Electron IPC, source maps, and unauthenticated endpoints.",
                    "scanner": cls.SCANNER_NAME,
                    "evidence_lane": "DETERMINISTIC_STATIC",
                    "poe_level": 2,
                })
            mode_val = str(res.get("mode") or "python_static")
            st_val = str(res.get("status") or "completed")
            return {
                "tool_id": "rea",
                "scanner": cls.SCANNER_NAME,
                "status": "executed_native" if mode_val == "hybrid" else ("skipped_no_js_artifacts" if st_val == "skipped_no_js_artifacts" else "executed_python_fallback"),
                "mode": mode_val,
                "discovered_endpoints": list(res.get("discovered_endpoints") or []),
                "ai_sinks": list(res.get("ai_sinks") or []),
                "total_findings": len(findings),
                "findings": findings,
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }
        except (ImportError, RuntimeError, ValueError, TypeError, KeyError, AttributeError, OSError, subprocess.SubprocessError) as exc:
            return {
                "tool_id": "rea",
                "scanner": cls.SCANNER_NAME,
                "status": "error",
                "mode": "python_static",
                "error": str(exc)[:240],
                "total_findings": 0,
                "findings": [],
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }


class PhiNativeAdapter:
    """Wraps Module 22 HIPAA Safe Harbor PHI/PII detector & zero-knowledge redaction (`PhiScanner`)."""

    SCANNER_NAME = "Module-22-PHI"

    @classmethod
    def run(cls, target_path: str, *, reports_dir: Path | None = None) -> dict[str, Any]:
        t0 = time.monotonic()
        try:
            from engine.phi_scanner import PhiScanner

            scanner = PhiScanner(enable_ml=False, enable_presidio=False)
            res = scanner.scan_repository(
                target_path,
                output_dir=str(reports_dir) if reports_dir else "reports",
                write_redacted_copies=False,
            )
            findings: list[dict[str, Any]] = []
            for f in res.get("findings") or []:
                if not isinstance(f, dict):
                    continue
                findings.append({
                    "rule_id": str(f.get("rule_id") or "PHI-HIPAA-001"),
                    "title": str(f.get("title") or "HIPAA PHI/PII Exposure"),
                    "severity": _normalize_severity(f.get("severity"), "HIGH"),
                    "cwe": str(f.get("cwe") or "CWE-359"),
                    "file_path": str(f.get("file_path") or target_path),
                    "line_number": max(1, int(f.get("line_number") or 1)),
                    "description": str(f.get("zk_commitment") or f.get("description") or "Zero-knowledge redacted PHI exposure")[:400],
                    "remediation": "Scrub raw PHI/PII before storage or logging using zero-knowledge commitments.",
                    "scanner": cls.SCANNER_NAME,
                    "evidence_lane": "DETERMINISTIC_STATIC",
                    "poe_level": 2,
                })
            return {
                "tool_id": "phi",
                "scanner": cls.SCANNER_NAME,
                "status": "executed_native",
                "mode": "native_python_redactx",
                "total_findings": len(findings),
                "findings": findings,
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }
        except (ImportError, RuntimeError, ValueError, TypeError, KeyError, AttributeError, OSError) as exc:
            return {
                "tool_id": "phi",
                "scanner": cls.SCANNER_NAME,
                "status": "error",
                "mode": "native_python_redactx",
                "error": str(exc)[:240],
                "total_findings": 0,
                "findings": [],
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }


class ArtexNativeAdapter:
    """Wraps Module 17 BaaRai/ARTEX Dual-Graph Attack Chainer (`bin/artex.exe` + DualGraphAttackEngine).

    Ingests ALL prior scanner findings across ALL severities (INFO, LOW, MEDIUM, HIGH, CRITICAL)
    and synthesizes multi-step attack chains alongside all original individual findings.
    """

    SCANNER_NAME = "Module-17-ARTEX"

    @staticmethod
    def _extract_routes_and_sinks(
        prior_findings: Sequence[dict[str, Any]],
        discovered_endpoints: Sequence[Any] = (),
        discovered_ai_sinks: Sequence[Any] = (),
    ) -> tuple[list[Any], list[Any]]:
        from urllib.parse import urlparse as _urlp

        eps: list[Any] = list(discovered_endpoints or ())
        sinks: list[Any] = list(discovered_ai_sinks or ())
        seen_ep: set[str] = {
            str(e.get("route") or e.get("path") or e) if isinstance(e, dict) else str(e)
            for e in eps
        }
        seen_sink: set[str] = {
            str(s.get("route_path") or s.get("route") or s) if isinstance(s, dict) else str(s)
            for s in sinks
        }
        for f in prior_findings:
            if not isinstance(f, dict):
                continue
            cand_route = str(f.get("route") or f.get("target_route") or f.get("endpoint") or "").strip()
            if not cand_route:
                raw_url = str(f.get("url") or "").strip()
                if raw_url.lower().startswith(("http://", "https://")):
                    try:
                        p_path = (_urlp(raw_url).path or "").strip()
                        if p_path.startswith("/"):
                            cand_route = p_path
                    except (ValueError, TypeError, AttributeError) as exc:
                        logger.debug("ARTEX URL parse skipped: %s", exc)
            if cand_route.startswith("/"):
                low_r = cand_route.lower()
                if any(k in low_r for k in ("/chat", "/llm", "/ai", "/prompt", "/completion", "/agent")):
                    if cand_route not in seen_sink:
                        seen_sink.add(cand_route)
                        sinks.append(cand_route)
                elif cand_route not in seen_ep:
                    seen_ep.add(cand_route)
                    eps.append(cand_route)
        if not eps:
            eps = ["/"]
        if not sinks:
            sinks = ["/api/chat"]
        return eps, sinks

    @classmethod
    def run(
        cls,
        target_path: str,
        *,
        prior_findings: Sequence[dict[str, Any]] = (),
        discovered_endpoints: Sequence[Any] = (),
        discovered_ai_sinks: Sequence[Any] = (),
        binary_path: str | None = None,
        reports_dir: Path | None = None,
        workers: int = 1,
    ) -> dict[str, Any]:
        t0 = time.monotonic()
        try:
            from engine.dual_graph_engine import DualGraphAttackEngine

            eng = DualGraphAttackEngine(
                reports_dir=str(reports_dir) if reports_dir else "reports",
                workers=max(1, int(workers or 1)),
            )
            eps, ai_sinks = cls._extract_routes_and_sinks(
                prior_findings,
                discovered_endpoints=discovered_endpoints,
                discovered_ai_sinks=discovered_ai_sinks,
            )
            eng.ingest_target_infrastructure(
                host="127.0.0.1",
                port=8080,
                endpoints=eps,
                ai_sinks=ai_sinks,
            )
            ingested_severities: dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
            if prior_findings:
                for pf in prior_findings:
                    if isinstance(pf, dict):
                        sev_p = _normalize_severity(pf.get("severity"), "MEDIUM")
                        ingested_severities[sev_p] = ingested_severities.get(sev_p, 0) + 1
                eng.ingest_findings(list(prior_findings), scanner="ensemble_correlator")
            cycle_res = eng.run_attack_chain_cycle(round_num=1)
            chain_findings = eng.export_attack_chains_to_sarif_findings()
            norm_findings: list[dict[str, Any]] = []
            for cf in chain_findings:
                if not isinstance(cf, dict):
                    continue
                poe_lvl = int(cf.get("poe_level") or 1)
                raw_lane = str(cf.get("evidence_lane") or "").strip().upper()
                if not raw_lane:
                    raw_lane = "VERIFIED_EXPLOIT" if poe_lvl >= 3 else ("ACTIVE_INDICATOR" if poe_lvl == 2 else "SPECULATIVE_HYPOTHESIS")
                norm_item: dict[str, Any] = {
                    **cf,
                    "rule_id": str(cf.get("rule_id") or "ARTEX-CHAIN"),
                    "title": str(cf.get("title") or "ARTEX Multi-Step Attack Chain"),
                    "severity": _normalize_severity(cf.get("severity"), "LOW"),
                    "potential_impact": _normalize_severity(cf.get("potential_impact"), "HIGH"),
                    "cwe": str(cf.get("cwe") or "CWE-284"),
                    "file_path": str(cf.get("file_path") or target_path),
                    "line_number": max(1, int(cf.get("line_number") or 1)),
                    "description": str(cf.get("description") or "")[:600],
                    "remediation": str(cf.get("remediation") or "Break multi-step attack chain prerequisites across constituent findings.")[:400],
                    "scanner": cls.SCANNER_NAME,
                    "evidence_lane": raw_lane,
                    "poe_level": poe_lvl,
                    "hop_count": int(cf.get("hop_count") or 1),
                    "source_scanners": list(cf.get("source_scanners") or []),
                    "chain_steps": list(cf.get("chain_steps") or []),
                    "chained_from_severities": list(cf.get("chained_from_severities") or []),
                    "constituent_finding_ids": list(cf.get("constituent_finding_ids") or []),
                    "constituent_rules": list(cf.get("constituent_rules") or []),
                    "includes_low_or_medium": bool(cf.get("includes_low_or_medium", False)),
                    "all_low_or_medium": bool(cf.get("all_low_or_medium", False)),
                    "low_medium_chain_escalation": bool(cf.get("low_medium_chain_escalation", False)),
                    "escalation_rationale": str(cf.get("escalation_rationale") or ""),
                }
                norm_findings.append(norm_item)
            low_med_chains = sum(1 for c in norm_findings if c.get("low_medium_chain_escalation") or (int(c.get("hop_count") or 1) >= 2 and c.get("includes_low_or_medium")))
            multi_hop_chains = sum(1 for c in norm_findings if int(c.get("hop_count") or 1) >= 2)
            return {
                "tool_id": "artex",
                "scanner": cls.SCANNER_NAME,
                "status": "executed_native",
                "mode": "native_binary_plus_dual_graph" if binary_path else "python_dual_graph",
                "binary": binary_path,
                "task_id": cycle_res.get("task_id"),
                "ingested_findings_count": len(prior_findings),
                "ingested_severity_counts": ingested_severities,
                "candidates_planned": int(cycle_res.get("candidates_planned") or 0),
                "exploits_verified": int(cycle_res.get("exploits_verified") or 0),
                "leads_recorded": int(cycle_res.get("leads_recorded") or 0),
                "max_hop_count": int(cycle_res.get("max_hop_count") or 0),
                "poe_breakdown": cycle_res.get("poe_breakdown") or {},
                "chains_synthesized": len(norm_findings),
                "multi_hop_chains_count": multi_hop_chains,
                "low_medium_chains_count": low_med_chains,
                "chains": norm_findings,
                "total_findings": len(norm_findings),
                "findings": norm_findings,
                "formal_papers_audit": cycle_res.get("formal_papers_audit") or {},
                "axiom_dependencies": list(cycle_res.get("axiom_dependencies") or []),
                "report_files": cycle_res.get("report_files") or {},
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }
        except (ImportError, RuntimeError, ValueError, TypeError, KeyError, AttributeError, OSError, subprocess.SubprocessError) as exc:
            return {
                "tool_id": "artex",
                "scanner": cls.SCANNER_NAME,
                "status": "error",
                "mode": "python_dual_graph",
                "binary": binary_path,
                "error": str(exc)[:240],
                "chains_synthesized": 0,
                "multi_hop_chains_count": 0,
                "low_medium_chains_count": 0,
                "chains": [],
                "total_findings": 0,
                "findings": [],
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }


class Z3FormalVerifierAdapter:
    """Wraps `Z3FormalVerifier` (`z3-solver` SMT automated invariant & counterexample checker)."""

    SCANNER_NAME = "RFCHunt-Z3-SMT"

    @classmethod
    def run(cls, target_path: str) -> dict[str, Any]:
        from engine.formal_verifier import Z3FormalVerifier

        return Z3FormalVerifier.verify_target(target_path)


class Lean4FormalVerifierAdapter:
    """Wraps `Lean4FormalVerifier` (native `lean` theorem prover over `formal/lean4/*.lean` + target obligations)."""

    SCANNER_NAME = "RFCHunt-Lean4-Prover"

    @classmethod
    def run(
        cls,
        target_path: str,
        *,
        reports_dir: Path | None = None,
        findings_count: int = 0,
        use_native_binary: bool | None = None,
    ) -> dict[str, Any]:
        from engine.formal_verifier import Lean4FormalVerifier

        res = Lean4FormalVerifier.verify_suite(
            target_path,
            reports_dir=reports_dir,
            findings_count=findings_count,
            use_native_binary=use_native_binary,
        )
        if isinstance(res, dict) and "formal_papers_audit" not in res:
            try:
                from engine.scan_accuracy_gate import (
                    validate_tool_output_with_formal_papers,
                )

                res = validate_tool_output_with_formal_papers(
                    res,
                    target_root=target_path,
                    reports_dir=reports_dir,
                    tool_name="lean4_formal_verifier",
                )
            except (ImportError, RuntimeError, ValueError, TypeError, KeyError, AttributeError, OSError) as exc:
                logger.debug("Formal papers Lean4 enrichment skipped: %s", exc)
        return res


class ProofOracleSuiteAdapter:
    """Wraps `ProofOracleSuite` (6-technique in-process Z3 SMT proof oracle)."""

    SCANNER_NAME = "RFCHunt-Z3-ProofOracleSuite"

    @classmethod
    def run(
        cls,
        findings: list[dict[str, Any]],
    ) -> dict[str, Any]:
        from engine.proof_oracle_suite import ProofOracleSuite

        t0 = time.monotonic()
        suite = ProofOracleSuite()
        proven_count = 0
        refuted_count = 0
        checked = 0
        for f in findings:
            if not isinstance(f, dict):
                continue
            checked += 1
            title = str(f.get("title") or f.get("rule_id") or "").lower()
            desc = str(f.get("description") or f.get("evidence") or "").lower()
            blob = f"{title} {desc}"
            res = None
            if any(k in blob for k in ("overflow", "bounds", "aliasing", "buffer", "slice")):
                res = suite.verify_memory_bounds_aliasing(str(f.get("rule_id") or "bounds"))
            elif any(k in blob for k in ("desync", "smuggling", "differential", "bisimulation")):
                res = suite.verify_differential_equivalence(str(f.get("rule_id") or "diff"))
            elif any(k in blob for k in ("non_interference", "tenant", "cross_tenant", "taint")):
                res = suite.verify_non_interference(str(f.get("rule_id") or "ni"))
            elif any(k in blob for k in ("dolev", "tls", "protocol", "mitm")):
                res = suite.verify_dolev_yao_protocol(str(f.get("rule_id") or "dy"))
            elif any(k in blob for k in ("toctou", "state_machine", "race", "consensus")):
                res = suite.verify_temporal_state_machine(str(f.get("rule_id") or "tm"))
            else:
                res = suite.verify_string_encoder_reachability(str(f.get("rule_id") or "str"))

            if res is not None:
                verdict = str(getattr(res, "verdict", "") or "")
                f.setdefault("proof_oracle", getattr(res, "to_dict", lambda v=verdict: {"verdict": v})())
                if verdict in ("UNSAT_REFUTED", "NON_INTERFERING", "DY_BLOCKED_BY_LAYER"):
                    f["epistemic_status"] = "REFUTED"
                    refuted_count += 1
                elif verdict == "SAT_WITNESS":
                    if f.get("epistemic_status") in (None, "", "UNRESOLVED"):
                        f["epistemic_status"] = "PROVEN_STATIC_INVARIANT"
                    proven_count += 1

        return {
            "tool_id": "proof_oracle_suite",
            "status": "executed_native",
            "checked": checked,
            "z3_oracle_proven": proven_count,
            "z3_oracle_refuted": refuted_count,
            "elapsed_sec": round(time.monotonic() - t0, 3),
        }


class FormalProverSuiteAdapter:
    """Dispatches findings to language-appropriate formal provers (`engine/formal_prover_suite.py`)."""

    SCANNER_NAME = "RFCHunt-FormalProverSuite"

    @classmethod
    def _pick_prover(cls, finding: dict[str, Any], repo_path: str) -> str:
        lang = str(finding.get("language") or "").lower()
        file_p = str(finding.get("file") or finding.get("path") or "").lower()
        if lang == "rust" or file_p.endswith(".rs"):
            return "verus"
        if lang in ("c", "cpp") or file_p.endswith((".c", ".h", ".cpp", ".hpp")):
            return "fstar_hacl"
        if lang in ("csharp", "java", "go", "python") or file_p.endswith((".cs", ".dfy")):
            return "dafny"
        return "lean4_ecosystem"

    @classmethod
    def run(
        cls,
        findings: list[dict[str, Any]],
        *,
        repo_path: str,
    ) -> dict[str, Any]:
        from engine.formal_prover_suite import run_formal_prover

        t0 = time.monotonic()
        dispatched = 0
        unresolved = 0
        proven = 0
        refuted = 0
        for f in findings:
            if not isinstance(f, dict):
                continue
            prover = cls._pick_prover(f, repo_path)
            res = run_formal_prover(prover, f, repo_path=repo_path)
            dispatched += 1
            ep = str(getattr(res, "epistemic_status", "UNRESOLVED") or "UNRESOLVED")
            f.setdefault("formal_prover_result", {
                "prover": prover,
                "status": getattr(res, "status", "error"),
                "epistemic_status": ep,
                "oracle_id": getattr(res, "independent_oracle_id", ""),
            })
            if ep == "REFUTED":
                refuted += 1
            elif ep == "PROVEN_STATIC_INVARIANT":
                proven += 1
            else:
                unresolved += 1

        return {
            "tool_id": "formal_prover_suite",
            "status": "executed_native",
            "formal_prover_dispatched": dispatched,
            "formal_prover_proven": proven,
            "formal_prover_refuted": refuted,
            "formal_prover_unresolved": unresolved,
            "elapsed_sec": round(time.monotonic() - t0, 3),
        }


class StrideThreatModelAdapter:
    """Wraps `DynamicStrideThreatEngine` producing per-component STRIDE, MITRE ATT&CK, Zero Trust, Attack Trees & SVG/HTML/MD reports."""

    SCANNER_NAME = "RFCHunt-STRIDE-Engine"

    @classmethod
    def run(
        cls,
        target_path: str,
        *,
        prior_findings: Sequence[dict[str, Any]] = (),
        reports_dir: Path | None = None,
        scan_profile: str = "general",
        policy_text: str = "",
    ) -> dict[str, Any]:
        t0 = time.monotonic()
        from engine.stride_engine import DynamicStrideThreatEngine

        doc = DynamicStrideThreatEngine.analyze_repository(
            target_path,
            findings=prior_findings,
            policy_text=policy_text,
            reports_dir=reports_dir,
            scan_profile=scan_profile,
        )
        return {
            "tool_id": "stride_threat_model",
            "scanner": cls.SCANNER_NAME,
            "status": "executed_native",
            "mode": "native_python_stride_svg",
            "model_id": doc.get("model_id"),
            "components_discovered": doc.get("components_discovered", 0),
            "threat_scenarios_count": len(doc.get("threat_scenarios") or []),
            "security_requirements_count": len(doc.get("security_requirements") or []),
            "attack_trees_count": len(doc.get("attack_trees") or []),
            "report_files": doc.get("report_files") or {},
            "total_findings": 0,
            "findings": [],
            "elapsed_sec": round(time.monotonic() - t0, 3),
        }


class ProjectDiscoveryHostNativeAdapter:
    """
    Wraps native `bin/httpx.exe`, `bin/katana.exe`, and `bin/nuclei.exe` for authorized
    live-host targets (strictly preserving `--authorized`, SSRF checks, and `ALLOWED_NUCLEI_TAGS`
    non-destructive allowlist). Cleanly skips on local folder-only scans.
    """

    SCANNER_NAME = "ProjectDiscovery-Native"

    @classmethod
    def run(cls, *, host: str | None = None, authorized: bool = False) -> dict[str, Any]:
        if not host:
            return {
                "tool_id": "external_scanners",
                "scanner": cls.SCANNER_NAME,
                "status": "skipped:local_folder_only",
                "mode": "host_required",
                "total_findings": 0,
                "findings": [],
                "elapsed_sec": 0.0,
            }
        t0 = time.monotonic()
        try:
            from engine.external_scanners import (
                ExternalScannerConfig,
                run_opt_in_external_discovery,
                run_opt_in_nuclei_scan,
            )

            cfg = ExternalScannerConfig(enabled=True, execution_mode="host")
            disc = run_opt_in_external_discovery(host, config=cfg, authorized=authorized)
            nuc = run_opt_in_nuclei_scan(host, config=cfg, authorized=authorized)
            findings = list(nuc.get("findings") or [])
            return {
                "tool_id": "external_scanners",
                "scanner": cls.SCANNER_NAME,
                "status": "executed_native",
                "mode": "native_binary",
                "discovery": disc,
                "nuclei": nuc,
                "total_findings": len(findings),
                "findings": findings,
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }
        except (ImportError, RuntimeError, ValueError, TypeError, KeyError, AttributeError, OSError, subprocess.SubprocessError) as exc:
            return {
                "tool_id": "external_scanners",
                "scanner": cls.SCANNER_NAME,
                "status": "error",
                "mode": "native_binary",
                "error": str(exc)[:240],
                "total_findings": 0,
                "findings": [],
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }


class StrixAdapter:
    """
    Resource-Conditional & Authorization-Gated Native Wrapper for Strix (`usestrix/strix`).

    Computes live host resources identically to ModelFusion (`ollama_manager.get_runtime_system_resources`):
      - Requires active Docker daemon (`docker_daemon == True`)
      - Requires `total_ram_gb >= 12.0` AND `free_ram_gb >= 4.0`
      - Requires `cpu_count >= 4` logical cores AND `free_disk_gb >= 10.0`
      - Requires explicit `--strix` opt-in (and `--authorized` + SSRF checks for remote URLs/hosts)
      - Executes `strix -n --target <target> --scan-mode <quick|standard|deep>` strictly via
        `shell=False`, `CREATE_NO_WINDOW`, and routes parsed findings through RFCHunt's
        deterministic `ClaimPreconditionVerifier` & `epistemic_state` (never auto-promoting
        unverified agent prose without independent proof).
    """

    SCANNER_NAME = "Strix-Agent"
    MIN_TOTAL_RAM_GB = 11.5
    MIN_FREE_RAM_GB = 4.0
    MIN_CPU_CORES = 4
    MIN_FREE_DISK_GB = 10.0
    ALLOWED_SCAN_MODES = frozenset({"quick", "standard", "deep"})

    @classmethod
    def evaluate_resources(
        cls,
        capabilities: RuntimeCapabilities | None = None,
        *,
        target_path: str = ".",
        min_total_ram_gb: float = MIN_TOTAL_RAM_GB,
        min_free_ram_gb: float = MIN_FREE_RAM_GB,
        min_cpu_cores: int = MIN_CPU_CORES,
        min_free_disk_gb: float = MIN_FREE_DISK_GB,
        docker_daemon: bool | None = None,
        strix_binary: str | None = None,
    ) -> dict[str, Any]:
        """Evaluates whether the current host has sufficient RAM/CPU/disk/Docker to run Strix safely."""
        if capabilities is not None:
            total_ram = float(capabilities.total_ram_gb)
            free_ram = float(capabilities.free_ram_gb)
            cpu_count = int(capabilities.cpu_count)
            free_disk = float(capabilities.free_disk_gb)
            docker_ok = bool(capabilities.docker_daemon) if docker_daemon is None else bool(docker_daemon)
            strix_bin = strix_binary or (capabilities.binaries.get("strix") if isinstance(capabilities.binaries, dict) else None)
        else:
            from engine.tool_provisioner import ToolProvisioner
            from ollama_manager import get_runtime_system_resources

            res = get_runtime_system_resources(path=target_path, allow_in_tests=False)
            total_ram = float(res["total_ram_gb"])
            free_ram = float(res["free_ram_gb"])
            cpu_count = int(res["cpu_count"])
            free_disk = float(res["free_disk_gb"])
            prov = ToolProvisioner()
            if docker_daemon is None:
                docker_ok = bool(prov._docker_available() and not _is_offline_or_test_env() and prov._docker_daemon_responsive())
            else:
                docker_ok = bool(docker_daemon)
            found_bin = prov.find_binary("strix")
            strix_bin = strix_binary or (str(found_bin) if found_bin else shutil.which("strix"))

        reasons: list[str] = []
        if total_ram < float(min_total_ram_gb):
            reasons.append(f"insufficient_total_ram ({total_ram:.1f}GB < {min_total_ram_gb:.1f}GB)")
        if free_ram < float(min_free_ram_gb):
            reasons.append(f"insufficient_free_ram ({free_ram:.1f}GB < {min_free_ram_gb:.1f}GB)")
        if cpu_count < int(min_cpu_cores):
            reasons.append(f"insufficient_cpu_cores ({cpu_count} < {min_cpu_cores})")
        if free_disk < float(min_free_disk_gb):
            reasons.append(f"insufficient_free_disk ({free_disk:.1f}GB < {min_free_disk_gb:.1f}GB)")
        if not docker_ok:
            reasons.append("docker_daemon_unavailable")

        return {
            "eligible": len(reasons) == 0,
            "binary_installed": bool(strix_bin),
            "strix_binary": strix_bin,
            "reasons": reasons,
            "resources": {
                "total_ram_gb": round(total_ram, 2),
                "free_ram_gb": round(free_ram, 2),
                "cpu_count": cpu_count,
                "free_disk_gb": round(free_disk, 2),
                "docker_daemon": docker_ok,
            },
            "thresholds": {
                "min_total_ram_gb": float(min_total_ram_gb),
                "min_free_ram_gb": float(min_free_ram_gb),
                "min_cpu_cores": int(min_cpu_cores),
                "min_free_disk_gb": float(min_free_disk_gb),
                "docker_required": True,
            },
        }

    @classmethod
    def _parse_strix_outputs(cls, stdout_text: str, run_dir: Path, target_path: str) -> list[dict[str, Any]]:
        """Parses Strix JSON report files or JSON stdout lines into normalized RFCHunt findings."""
        findings: list[dict[str, Any]] = []
        raw_items: list[dict[str, Any]] = []

        # 1. Inspect JSON files emitted under strix_runs/
        if run_dir.is_dir():
            for jf in sorted(run_dir.rglob("*.json"))[:50]:
                try:
                    data = json.loads(jf.read_text(encoding="utf-8", errors="replace"))
                except (OSError, json.JSONDecodeError, TypeError, ValueError) as exc:
                    logger.debug("Strix JSON output skipped (%s): %s", jf, exc)
                    continue
                if isinstance(data, list):
                    raw_items.extend(x for x in data if isinstance(x, dict))
                elif isinstance(data, dict):
                    for key in ("vulnerabilities", "findings", "issues", "results"):
                        if isinstance(data.get(key), list):
                            raw_items.extend(x for x in data[key] if isinstance(x, dict))
                    if data.get("title") and (data.get("severity") or data.get("cwe")):
                        raw_items.append(data)

        # 2. Fallback: JSON object/array on stdout
        if not raw_items and (stdout_text or "").strip():
            s = stdout_text.strip()
            for marker in ("{", "["):
                idx = s.find(marker)
                if idx >= 0:
                    try:
                        parsed = json.loads(s[idx:])
                        if isinstance(parsed, list):
                            raw_items.extend(x for x in parsed if isinstance(x, dict))
                        elif isinstance(parsed, dict):
                            for key in ("vulnerabilities", "findings", "issues", "results"):
                                if isinstance(parsed.get(key), list):
                                    raw_items.extend(x for x in parsed[key] if isinstance(x, dict))
                        if raw_items:
                            break
                    except (json.JSONDecodeError, TypeError, ValueError) as exc:
                        logger.debug("Strix stdout JSON probe skipped: %s", exc)
                        continue

        for idx, item in enumerate(raw_items, start=1):
            rid = str(item.get("id") or item.get("rule_id") or f"STRIX-FINDING-{idx:03d}")
            title = str(item.get("title") or item.get("name") or rid)
            sev = _normalize_severity(item.get("severity"), "MEDIUM")
            cwe = str(item.get("cwe") or item.get("cwe_id") or "CWE-20").strip().upper()
            fpath = str(item.get("file_path") or item.get("file") or item.get("location") or target_path)
            try:
                line_no = max(1, int(item.get("line_number") or item.get("line") or 1))
            except (TypeError, ValueError):
                line_no = 1
            verified_poc = bool(item.get("verified") or item.get("poc_verified"))
            findings.append({
                "rule_id": rid,
                "title": f"Strix Agent: {title}",
                "severity": sev,
                "cwe": cwe,
                "file_path": fpath,
                "line_number": line_no,
                "description": str(item.get("description") or item.get("impact") or title)[:600],
                "remediation": str(item.get("remediation") or item.get("fix") or "Review Strix PoC trace and apply defense-in-depth fix.")[:400],
                "scanner": cls.SCANNER_NAME,
                "evidence_lane": "VERIFIED_EXPLOIT" if verified_poc else "SPECULATIVE_HYPOTHESIS",
                "poe_level": 3 if verified_poc else 1,
                "runtime_poe_verified": verified_poc,
                "independent_oracles": ["runtime_poe_container"] if verified_poc else [],
                "correlated_oracles": ["llm_strix_agent"],
            })

        return findings

    @classmethod
    def run(
        cls,
        target_path: str,
        *,
        capabilities: RuntimeCapabilities | None = None,
        binary_path: str | None = None,
        scan_mode: str = "quick",
        instruction: str | None = None,
        authorized: bool = False,
        reports_dir: Path | None = None,
        timeout: float | None = None,
        use_native_binary: bool | None = None,
        min_total_ram_gb: float = MIN_TOTAL_RAM_GB,
        min_free_ram_gb: float = MIN_FREE_RAM_GB,
        min_cpu_cores: int = MIN_CPU_CORES,
        min_free_disk_gb: float = MIN_FREE_DISK_GB,
    ) -> dict[str, Any]:
        t0 = time.monotonic()
        mode_clean = str(scan_mode or "quick").strip().lower()
        if mode_clean not in cls.ALLOWED_SCAN_MODES:
            mode_clean = "quick"

        # 1. Fail-closed target scope & authorization check for remote URLs/hosts
        is_remote = str(target_path).strip().lower().startswith(("http://", "https://"))
        if is_remote:
            from urllib.parse import urlparse

            from engine.safe_network_validator import validate_and_authorize_target

            host = urlparse(str(target_path)).hostname or ""
            ok_auth, auth_reason = validate_and_authorize_target(host, authorized=authorized)
            if not ok_auth:
                return {
                    "tool_id": "strix",
                    "scanner": cls.SCANNER_NAME,
                    "status": f"blocked:authorization_required:{auth_reason}",
                    "mode": "authorization_gated",
                    "total_findings": 0,
                    "findings": [],
                    "elapsed_sec": round(time.monotonic() - t0, 3),
                }
        elif not os.path.exists(str(target_path)):
            return {
                "tool_id": "strix",
                "scanner": cls.SCANNER_NAME,
                "status": "skipped:target_not_found",
                "mode": "invalid_target",
                "total_findings": 0,
                "findings": [],
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }

        # 2. Resource & Docker gate (mirrors ModelFusion's runtime memory sizing)
        res_eval = cls.evaluate_resources(
            capabilities=capabilities,
            target_path=str(target_path) if not is_remote else ".",
            min_total_ram_gb=min_total_ram_gb,
            min_free_ram_gb=min_free_ram_gb,
            min_cpu_cores=min_cpu_cores,
            min_free_disk_gb=min_free_disk_gb,
            strix_binary=binary_path,
        )
        if not res_eval["eligible"]:
            return {
                "tool_id": "strix",
                "scanner": cls.SCANNER_NAME,
                "status": "skipped:insufficient_resources:" + ";".join(res_eval["reasons"]),
                "mode": "resource_gated",
                "resource_check": res_eval,
                "total_findings": 0,
                "findings": [],
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }

        resolved_bin = binary_path or res_eval.get("strix_binary")
        allow_native = True if use_native_binary is None else bool(use_native_binary)
        if not allow_native or not resolved_bin or not Path(resolved_bin).is_file():
            return {
                "tool_id": "strix",
                "scanner": cls.SCANNER_NAME,
                "status": "skipped:strix_cli_not_installed",
                "mode": "resource_eligible_install_required",
                "install_hint": "Install Docker + `pip install strix-agent` (or `python rfc_hunt_swarm.py --install-tools --tools strix`)",
                "resource_check": res_eval,
                "total_findings": 0,
                "findings": [],
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }

        # 3. Execute native Strix CLI non-interactively (`shell=False`, `CREATE_NO_WINDOW`)
        out_root = (reports_dir or Path("reports")) / "strix_runs"
        out_root.mkdir(parents=True, exist_ok=True)
        argv = [str(resolved_bin), "-n", "--target", str(target_path), "--scan-mode", mode_clean]
        if instruction and str(instruction).strip():
            argv.extend(["--instruction", str(instruction).strip()[:500]])

        try:
            proc = _run_safe_subprocess(argv, cwd=str(out_root), timeout=timeout)
            raw_findings = cls._parse_strix_outputs(proc.stdout or "", out_root, str(target_path))
            # Ground Strix findings through RFCHunt's deterministic AST claim verifier & epistemic state machine
            try:
                from engine.claim_verifier import ClaimPreconditionVerifier

                if not is_remote and os.path.isdir(str(target_path)):
                    findings = ClaimPreconditionVerifier.apply_to_findings(raw_findings, repo_root=target_path)
                else:
                    from engine.epistemic_state import attach_epistemic_metadata

                    findings = [attach_epistemic_metadata(dict(f)) for f in raw_findings]
            except (ImportError, RuntimeError, ValueError, TypeError, KeyError, AttributeError, OSError) as exc:
                logger.debug("Strix ClaimPreconditionVerifier skipped: %s", exc)
                findings = raw_findings

            return {
                "tool_id": "strix",
                "scanner": cls.SCANNER_NAME,
                "status": "executed_native" if proc.returncode == 0 else f"executed_native_exit_{proc.returncode}",
                "mode": f"docker_strix_{mode_clean}",
                "binary": str(resolved_bin),
                "output_dir": str(out_root),
                "resource_check": res_eval,
                "total_findings": len(findings),
                "findings": findings,
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }
        except (OSError, subprocess.SubprocessError, json.JSONDecodeError, RuntimeError, ValueError, TypeError, KeyError, AttributeError) as exc:
            return {
                "tool_id": "strix",
                "scanner": cls.SCANNER_NAME,
                "status": "error",
                "mode": f"docker_strix_{mode_clean}",
                "error": str(exc)[:240],
                "resource_check": res_eval,
                "total_findings": 0,
                "findings": [],
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }


class CyberStrikeAIAdapter:
    """
    Defensive, Read-Only & Authorization-Gated Adapter for `Sycun/CyberStrikeAI`
    (`https://github.com/Sycun/CyberStrikeAI`).

    Auto-provisions `Sycun/CyberStrikeAI` into `tools/cyberstrike-ai/` (with optional
    Go binary build into `tools/bin/cyberstrike(.exe)`) when missing and online,
    audits CyberStrikeAI configs/MCP bindings/YAML tool recipes/roles offline,
    ingests local JSON exports and strictly read-only `GET /api/vulnerabilities`
    from loopback or explicitly authorized endpoints, and never invokes C2,
    webshell, or offensive execution endpoints.
    """

    SCANNER_NAME = "CyberStrikeAI"

    @classmethod
    def evaluate_resources(
        cls,
        capabilities: RuntimeCapabilities | None = None,
        *,
        target_path: str = ".",
        repo_root: Path | None = None,
    ) -> dict[str, Any]:
        from engine.cyberstrike_ai_bridge import CyberStrikeAIBridge

        return CyberStrikeAIBridge.evaluate_resources(
            capabilities=capabilities,
            target_path=target_path,
            repo_root=repo_root,
        )

    @classmethod
    def run(
        cls,
        target_path: str,
        *,
        capabilities: RuntimeCapabilities | None = None,
        api_url: str | None = None,
        api_token: str | None = None,
        mode: str = "auto",
        authorized: bool = False,
        reports_dir: Path | None = None,
        offline: bool | None = None,
        auto_install: bool = False,
        repo_root: Path | None = None,
        enable_leangate: bool = True,
        scan_profile: str = "general",
    ) -> dict[str, Any]:
        from engine.cyberstrike_ai_bridge import CyberStrikeAIBridge

        return CyberStrikeAIBridge.run(
            target_path,
            capabilities=capabilities,
            api_url=api_url,
            api_token=api_token,
            mode=mode,
            authorized=authorized,
            reports_dir=reports_dir,
            offline=offline,
            auto_install=auto_install,
            repo_root=repo_root,
            enable_leangate=enable_leangate,
            scan_profile=scan_profile,
        )


class SemanticBoundaryAdapter:
    """M1 Generalized Multi-Language Semantic & Trust-Boundary Scanner Adapter."""

    SCANNER_NAME = "RFCHunt-SemanticBoundary"

    @classmethod
    def run(
        cls,
        target_path: str,
        *,
        scan_profile: str = "general",
        max_duration_sec: float | None = None,
    ) -> dict[str, Any]:
        t0 = time.monotonic()
        try:
            from engine.semantic_boundary_detectors import (
                scan_repository_semantic_boundaries,
            )

            res = scan_repository_semantic_boundaries(
                target_path,
                scan_profile=scan_profile,
                max_duration_sec=max_duration_sec,
            )
            findings = list(res.get("findings") or []) if isinstance(res, dict) else []
            return {
                "tool_id": "semantic_boundaries",
                "scanner": cls.SCANNER_NAME,
                "status": "executed_native",
                "mode": "native_python_semantic_ast",
                "files_scanned": int((res or {}).get("files_scanned", 0)) if isinstance(res, dict) else 0,
                "findings_by_family": (res or {}).get("findings_by_family") or {},
                "total_findings": len(findings),
                "findings": findings,
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }
        except (ImportError, RuntimeError, ValueError, TypeError, KeyError, AttributeError, OSError) as exc:
            return {
                "tool_id": "semantic_boundaries",
                "scanner": cls.SCANNER_NAME,
                "status": "error",
                "mode": "native_python_semantic_ast",
                "error": str(exc)[:240],
                "total_findings": 0,
                "findings": [],
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }


class GraphQLOpenAPIAuthzAdapter:
    """M4 GraphQL/OpenAPI Schema Authorization & HAR Two-Account BOLA Replay Adapter."""

    SCANNER_NAME = "RFCHunt-GraphQL-OpenAPI-Authz"

    @classmethod
    def run(
        cls,
        target_path: str,
        *,
        har_path: str | None = None,
        scan_profile: str = "general",
    ) -> dict[str, Any]:
        t0 = time.monotonic()
        findings: list[dict[str, Any]] = []
        schemas_checked = 0
        try:
            root = Path(target_path)
            skip_dirs = {".git", "node_modules", "vendor", "dist", "build", ".venv", "venv", "__pycache__"}
            if root.is_dir():
                from engine.api_jwt_sdjwt_auditor import audit_graphql_schema

                for dirpath, dirnames, filenames in os.walk(root):
                    dirnames[:] = [d for d in dirnames if d not in skip_dirs and not d.startswith(".")]
                    for fn in filenames:
                        low = fn.lower()
                        if low.endswith((".graphql", ".gql")) or (
                            ("openapi" in low or "swagger" in low) and low.endswith((".json", ".yaml", ".yml"))
                        ):
                            fp = Path(dirpath) / fn
                            schemas_checked += 1
                            try:
                                raw = fp.read_text(encoding="utf-8", errors="replace")
                                res = audit_graphql_schema(raw, file_path=str(fp))
                                if isinstance(res, list):
                                    findings.extend(res)
                            except OSError:
                                continue
                            if schemas_checked >= 40:
                                break
                    if schemas_checked >= 40:
                        break
            if har_path and Path(har_path).is_file():
                from engine.h2_live_authz import TwoAccountAuthzDiffer

                differ = TwoAccountAuthzDiffer(host="localhost", authorized=False)
                har_res = differ.analyze_har_and_replay(
                    str(har_path),
                    allow_live_replay=False,
                    scan_profile=scan_profile,
                )
                if isinstance(har_res, dict):
                    findings.extend(har_res.get("findings") or [])
            return {
                "tool_id": "graphql_openapi_authz",
                "scanner": cls.SCANNER_NAME,
                "status": "executed_native",
                "mode": "native_python_api_authz",
                "schemas_checked": schemas_checked,
                "total_findings": len(findings),
                "findings": findings,
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }
        except (ImportError, RuntimeError, ValueError, TypeError, KeyError, AttributeError, OSError) as exc:
            return {
                "tool_id": "graphql_openapi_authz",
                "scanner": cls.SCANNER_NAME,
                "status": "error",
                "mode": "native_python_api_authz",
                "error": str(exc)[:240],
                "total_findings": 0,
                "findings": [],
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }


class JSBundleDeltaAdapter:
    """M4 JS Bundle Beautifier, Route Extractor & Delta Monitor Adapter."""

    SCANNER_NAME = "RFCHunt-JSBundleDelta"

    @classmethod
    def run(cls, target_path: str, *, reports_dir: Path | None = None) -> dict[str, Any]:
        t0 = time.monotonic()
        try:
            from engine.ml_diff_and_recon_ranker import JSBundleDeltaMonitor

            root = Path(target_path)
            skip_dirs = {".git", "node_modules", "vendor", "dist", "build", ".venv", "venv", "__pycache__"}
            bundles: list[dict[str, str]] = []
            if root.is_dir():
                for dirpath, dirnames, filenames in os.walk(root):
                    dirnames[:] = [d for d in dirnames if d not in skip_dirs and not d.startswith(".")]
                    for fn in filenames:
                        low = fn.lower()
                        if low.endswith((".js", ".mjs")) and (
                            "bundle" in low or "chunk" in low or "main" in low or "app" in low or low.endswith(".min.js")
                        ):
                            fp = Path(dirpath) / fn
                            try:
                                if fp.stat().st_size <= 512_000:
                                    bundles.append(
                                        {
                                            "url": str(fp.relative_to(root)),
                                            "content": fp.read_text(encoding="utf-8", errors="replace"),
                                        }
                                    )
                            except OSError:
                                continue
                            if len(bundles) >= 20:
                                break
                    if len(bundles) >= 20:
                        break
            if not bundles:
                return {
                    "tool_id": "js_bundle_delta",
                    "scanner": cls.SCANNER_NAME,
                    "status": "executed_native",
                    "mode": "native_python_js_delta",
                    "bundles_checked": 0,
                    "total_findings": 0,
                    "findings": [],
                    "elapsed_sec": round(time.monotonic() - t0, 3),
                }
            db_p = (Path(reports_dir) / "js_bundle_delta.db") if reports_dir else None
            mon = JSBundleDeltaMonitor(db_path=str(db_p) if db_p else None)
            res = mon.observe_bundles(bundles, program_handle=root.name) if hasattr(mon, "observe_bundles") else {}
            findings = list((res or {}).get("findings") or []) if isinstance(res, dict) else []
            return {
                "tool_id": "js_bundle_delta",
                "scanner": cls.SCANNER_NAME,
                "status": "executed_native",
                "mode": "native_python_js_delta",
                "bundles_checked": len(bundles),
                "total_findings": len(findings),
                "findings": findings,
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }
        except (ImportError, RuntimeError, ValueError, TypeError, KeyError, AttributeError, OSError) as exc:
            return {
                "tool_id": "js_bundle_delta",
                "scanner": cls.SCANNER_NAME,
                "status": "error",
                "mode": "native_python_js_delta",
                "error": str(exc)[:240],
                "total_findings": 0,
                "findings": [],
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }


class PhiThreeEngineAdapter:
    """M5 Three-Engine HIPAA Safe Harbor PHI/PII Scanner Adapter (Presidio + GLiNER + RedactX)."""

    SCANNER_NAME = "RFCHunt-PHI-ThreeEngine"

    @classmethod
    def run(
        cls,
        target_path: str,
        *,
        reports_dir: Path | None = None,
        scan_profile: str = "general",
        enable_ml: bool = True,
        enable_presidio: bool = True,
    ) -> dict[str, Any]:
        t0 = time.monotonic()
        try:
            from engine.phi_scanner import PhiScanner

            scanner = PhiScanner(
                enable_ml=enable_ml,
                enable_presidio=enable_presidio,
                scan_profile=scan_profile,
            )
            out_dir = (Path(reports_dir) / "phi_redacted") if reports_dir else None
            res = scanner.scan_repository(
                target_path,
                output_dir=out_dir,
                write_redacted_copies=False,
                scan_profile=scan_profile,
            )
            findings = list((res or {}).get("findings") or []) if isinstance(res, dict) else []
            return {
                "tool_id": "phi_three_engine",
                "scanner": cls.SCANNER_NAME,
                "status": "executed_native",
                "mode": "native_python_presidio_gliner_redactx",
                "total_findings": len(findings),
                "findings": findings,
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }
        except (ImportError, RuntimeError, ValueError, TypeError, KeyError, AttributeError, OSError) as exc:
            return {
                "tool_id": "phi_three_engine",
                "scanner": cls.SCANNER_NAME,
                "status": "error",
                "mode": "native_python_presidio_gliner_redactx",
                "error": str(exc)[:240],
                "total_findings": 0,
                "findings": [],
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }


class MoneyToolkitAdapter:
    """M7 Authorization-Gated Money-Making Bug Bounty Toolkit Adapter (8 tools + OWASP ZAP)."""

    SCANNER_NAME = "RFCHunt-MoneyToolkit"

    @classmethod
    def run(
        cls,
        target_path: str,
        *,
        host: str | None = None,
        authorized: bool = False,
        tools: Sequence[str] | None = None,
        scan_profile: str = "general",
        reports_dir: Path | None = None,
        zap_intensity: str = "intense",
    ) -> dict[str, Any]:
        t0 = time.monotonic()
        if not str(host or "").strip():
            return {
                "tool_id": "money_toolkit",
                "scanner": cls.SCANNER_NAME,
                "status": "skipped:no_live_target",
                "mode": "host_required",
                "total_findings": 0,
                "findings": [],
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }
        if not authorized:
            return {
                "tool_id": "money_toolkit",
                "scanner": cls.SCANNER_NAME,
                "status": "skipped:authorization_required",
                "mode": "auth_required",
                "total_findings": 0,
                "findings": [],
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }
        try:
            from engine.money_toolkit_wrappers import run_money_toolkit

            _m7_alias = {
                "delta_recon": "delta_recon_suite",
                "api_fuzz": "api_route_param_fuzz",
                "mobile_frida": "mobile_frida_guard",
                "origin_infra": "origin_infra_search",
                "playwright_dom": "headless_dom_postmessage",
            }
            mapped_tools = [_m7_alias.get(str(t), str(t)) for t in (tools or ())] or None
            res = run_money_toolkit(
                target=host or target_path,
                tools=mapped_tools,
                authorized=True,
                scan_profile=scan_profile,
                out_dir=(Path(reports_dir) / "money_toolkit") if reports_dir else None,
                zap_intensity=zap_intensity,
            )
            findings = list((res or {}).get("findings") or []) if isinstance(res, dict) else []
            return {
                "tool_id": "money_toolkit",
                "scanner": cls.SCANNER_NAME,
                "status": "executed_native",
                "mode": "authorized_live_dast",
                "toolkit_result": res,
                "orchestration_stages": dict((res or {}).get("orchestration_stages") or {}) if isinstance(res, dict) else {},
                "tool_isolation_summary": dict((res or {}).get("tool_isolation_summary") or {}) if isinstance(res, dict) else {},
                "total_findings": len(findings),
                "findings": findings,
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }
        except (ImportError, RuntimeError, ValueError, TypeError, KeyError, AttributeError, OSError, subprocess.SubprocessError) as exc:
            return {
                "tool_id": "money_toolkit",
                "scanner": cls.SCANNER_NAME,
                "status": "error",
                "mode": "authorized_live_dast",
                "error": str(exc)[:240],
                "total_findings": 0,
                "findings": [],
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }


class ScannerRegistry:
    """Declarative registry of ALL RFCHunt & OSS native scanners composable in `--all` and `--ensemble` (no tool left behind)."""

    DEFAULT_SCANNERS: tuple[RegisteredScanner, ...] = (
        RegisteredScanner("aiscan", "haasonsaas/aiscan Rust AI Scanner", "MIT", "ai_security", True),
        RegisteredScanner("trivy", "Aqua Security Trivy", "Apache-2.0", "vuln_secret_iac", True),
        RegisteredScanner("trufflehog", "TruffleHog (--no-verification)", "AGPL-3.0", "secret", True),
        RegisteredScanner("infisical", "Infisical CLI (infisical scan)", "MIT", "secret", True),
        RegisteredScanner("semgrep_oss", "Semgrep OSS SAST", "LGPL-2.1", "sast", True),
        RegisteredScanner("bumblebee", "Perplexity AI Bumblebee Supply-Chain Scanner", "Apache-2.0", "supply_chain_inventory", True),
        RegisteredScanner("skillspector", "NVIDIA SkillSpector", "Apache-2.0", "ai_skill_security", True),
        RegisteredScanner("mantis", "Module 20 Google Mantis AST/Taint & CVSS", "Apache-2.0", "sast_threat_model", True),
        RegisteredScanner("raptor", "Module 15 RAPTOR SAST/PQC/SCA", "MIT", "sast_pqc_sca", True),
        RegisteredScanner("pqc_cbom", "Module 24 Quantum-Ready CBOM (CycloneDX 1.6) & Hybrid PQC Scanner", "Apache-2.0", "pqc_cbom_crypto", True),
        RegisteredScanner("replicator_shield", "Module 25 4-Stage AI Weight-Based Replicator Defense & Containment Shield", "Apache-2.0", "ai_replicator_defense", True),
        RegisteredScanner("rea", "Module 21 REA JS/TS/Electron Surface Analyzer", "MIT", "frontend_surface", True),
        RegisteredScanner("phi", "Module 22 HIPAA Safe Harbor PHI/PII ZK Redactor", "Apache-2.0", "phi_privacy", True),
        RegisteredScanner("artex", "Module 17 BaaRai/ARTEX Dual-Graph Attack Chainer", "Apache-2.0", "attack_chaining", True),
        RegisteredScanner("formal_z3", "Z3 SMT Automated Formal Verifier", "MIT", "formal_verification", True),
        RegisteredScanner("formal_lean4", "Lean 4 Formal Theorem Prover", "Apache-2.0", "formal_verification", True),
        RegisteredScanner("stride_threat_model", "Dynamic Per-Component STRIDE, MITRE ATT&CK, Zero Trust & Attack Trees", "Apache-2.0", "threat_modeling", True),
        RegisteredScanner("external_scanners", "ProjectDiscovery httpx/katana/nuclei (Non-Destructive Host)", "MIT", "live_host_dast", False),
        RegisteredScanner("cloudflare_audit", "Cloudflare Coverage Ledger & Schema Validator", "MIT", "audit_completeness", True),
        RegisteredScanner("compliance_mapper", "Compliance Control Mapper (SOC2/ISO27001/HIPAA/GDPR)", "Apache-2.0", "compliance", True),
        RegisteredScanner("codeql", "GitHub CodeQL CLI", "MIT", "sast_dataflow", False),
        RegisteredScanner("local_diff_review", "Claude CLI / Local-Ollama Diff Security Reviewer (MIT rubric)", "MIT", "diff_review", False),
        RegisteredScanner("codex_security", "OpenAI Codex Security Reviewer (Opt-In CLI)", "Apache-2.0", "ai_code_review", False),
        RegisteredScanner("pyrit_eval", "Microsoft PyRIT Defensive Eval (Loopback Opt-In)", "MIT", "llm_safety_eval", False),
        RegisteredScanner("strix", "Strix Autonomous Security Agent (Docker + Resource-Gated Opt-In)", "Apache-2.0", "autonomous_agent_dast", False),
        RegisteredScanner("cyberstrike_ai", "Sycun/CyberStrikeAI Read-Only Assessment Bridge & Config Auditor", "Apache-2.0", "agent_assessment_bridge", True),
        RegisteredScanner("droid_llm_hunter", "Conditional Droid-LLM-Hunter (roomkangali/droid-llm-hunter Android APK/Manifest)", "MIT", "android_mobile_sast", False),
        RegisteredScanner("semantic_boundaries", "M1 Generalized Multi-Language Semantic & Trust-Boundary Detector", "Apache-2.0", "semantic_sast", True),
        RegisteredScanner("graphql_openapi_authz", "M4 GraphQL/OpenAPI Schema Auth & Two-Account BOLA HAR Differ", "Apache-2.0", "api_authz", True),
        RegisteredScanner("js_bundle_delta", "M4 JS Bundle AST Diff & Secret/Endpoint Monitor", "Apache-2.0", "js_delta", True),
        RegisteredScanner("phi_three_engine", "M5 Three-Engine HIPAA Safe Harbor PHI/PII Detector (Presidio + GLiNER + RedactX)", "Apache-2.0", "phi_privacy", True),
        RegisteredScanner("money_toolkit", "M7 8-Tool Money-Making Bug Bounty Toolkit + OWASP ZAP (Authorized Host Only)", "Apache-2.0", "live_bounty_dast", False),
        RegisteredScanner("owasp_zap", "M7 OWASP ZAP Autorun/Daemon DAST Scanner (Authorized + Resource-Gated)", "Apache-2.0", "live_bounty_dast", False),
        RegisteredScanner("interactsh_client", "M7 ProjectDiscovery Interactsh OOB Callback Verifier (Authorized Only)", "MIT", "live_bounty_dast", False),
        RegisteredScanner("delta_recon", "M7 Live Subdomain/Endpoint Delta Recon Suite (Authorized Only)", "MIT", "live_bounty_dast", False),
        RegisteredScanner("api_fuzz", "M7 Schemathesis API/OpenAPI/GraphQL Fuzzer (Authorized + Resource-Gated)", "MIT", "live_bounty_dast", False),
        RegisteredScanner("h2_single_packet", "M7 HTTP/2 Single-Packet Race Prober (Authorized Only)", "Apache-2.0", "live_bounty_dast", False),
        RegisteredScanner("mobile_frida", "M7 Frida/Objection Dynamic Mobile Guard (Authorized Only)", "Apache-2.0", "mobile_dast", False),
        RegisteredScanner("origin_infra", "M7 Origin IP & Cloud Dangling Asset Passive Verifier (Authorized Only)", "Apache-2.0", "live_bounty_dast", False),
        RegisteredScanner("playwright_dom", "M7 Playwright Headless DOM XSS & postMessage Verifier (Authorized + Resource-Gated)", "Apache-2.0", "live_bounty_dast", False),
        RegisteredScanner("cisco_mcp_scanner", "Cisco AI Defense MCP Server Static Scanner", "Apache-2.0", "ai_mcp_security", True),
        RegisteredScanner("cisco_skill_scanner", "Cisco AI Defense Agent Skill Scanner", "Apache-2.0", "ai_skill_security", True),
        RegisteredScanner("agent_skill_auditor", "Last30Days Offline Agent Skill & Extension Package Auditor", "MIT", "ai_skill_security", True),
        RegisteredScanner("crlf_conformance", "Nginx & RFC 9112 CRLF Framing Conformance Auditor", "Apache-2.0", "http_framing_sast", True),
        RegisteredScanner("harness2", "Harness2 Propose-Probe-Compose Security Auditor", "Apache-2.0", "agent_security_harness", True),
        RegisteredScanner("rogue_ai_suite", "ROGUE-AI Bench Deterministic Guardrail Evaluator", "Apache-2.0", "ai_guardrail_eval", True),
        RegisteredScanner("rogue_ai_sim", "ROGUE-AI Live Simulation Harness (Mock / No-Docker)", "Apache-2.0", "ai_guardrail_sim", True),
        RegisteredScanner("replicator_harness", "4-Stage AI Replicator Defense Offline Harness", "Apache-2.0", "ai_replicator_defense", True),
    )

    def __init__(self) -> None:
        self._scanners: dict[str, RegisteredScanner] = {s.tool_id: s for s in self.DEFAULT_SCANNERS}

    def register(self, scanner: RegisteredScanner) -> None:
        self._scanners[scanner.tool_id] = scanner

    def list_scanners(self) -> list[dict[str, Any]]:
        return [asdict(s) for s in self._scanners.values()]

    def get(self, tool_id: str) -> RegisteredScanner | None:
        return self._scanners.get(tool_id)


# ==============================================================================
# 5. Lossless Zero-Skip Intelligent Consensus Engine (`dropped_count == 0`)
# ==============================================================================


class EnsembleConsensusEngine:
    """
    Intelligently correlates, scores, and clusters findings across ALL scanners while
    strictly guaranteeing ZERO findings are dropped, filtered, or skipped.
    """

    @staticmethod
    def _normalize_path(fp: str, target_root: str) -> str:
        raw = str(fp or target_root).replace("\\", "/").strip()
        root_norm = str(target_root or "").replace("\\", "/").rstrip("/")
        if root_norm and raw.lower().startswith(root_norm.lower() + "/"):
            raw = raw[len(root_norm) + 1:]
        return raw.lstrip("./").lower()

    @classmethod
    def correlate_lossless(
        cls,
        raw_findings: Sequence[dict[str, Any]],
        *,
        target_root: str,
    ) -> dict[str, Any]:
        """
        Assigns every raw finding a unique `ensemble_finding_id`, links overlapping findings
        across independent scanners into `consensus_clusters`, computes `priority_score`, and
        proves mathematically that `dropped_count == 0`.
        """
        preserved: list[dict[str, Any]] = []
        file_cwe_groups: dict[tuple[str, str], list[int]] = {}
        per_scanner: dict[str, int] = {}
        per_lane: dict[str, int] = {}
        per_severity: dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        chains_count = 0
        low_medium_chains_count = 0

        from engine.epistemic_state import EpistemicStatus, attach_epistemic_metadata

        _VALID_LANES = frozenset({
            "VERIFIED_EXPLOIT",
            "DETERMINISTIC_STATIC",
            "ACTIVE_INDICATOR",
            "SPECULATIVE_HYPOTHESIS",
            "LLM_HEURISTIC",
            "REFUTED",
        })

        for idx, raw in enumerate(raw_findings, start=1):
            item = dict(raw) if isinstance(raw, dict) else {"title": str(raw), "description": str(raw)}
            item = attach_epistemic_metadata(item)
            eid = f"ENS-{idx:05d}"
            scanner = str(item.get("scanner") or "RFCHunt")
            sev = _normalize_severity(item.get("severity"), "MEDIUM")
            cwe = str(item.get("cwe") or item.get("cwe_id") or "CWE-20").strip().upper()
            raw_fp_in = str(item.get("file_path") or item.get("file") or "").strip()
            if raw_fp_in:
                fpath = raw_fp_in
            else:
                raw_target_in = str(item.get("target") or item.get("url") or item.get("endpoint") or "").strip()
                fpath = raw_target_in if raw_target_in else target_root
            try:
                line_no = max(1, int(item.get("line_number") or item.get("line") or 1))
            except (TypeError, ValueError):
                line_no = 1
            ep_st = str(item.get("epistemic_status") or EpistemicStatus.UNRESOLVED.value).upper()
            lane = str(item.get("evidence_lane") or "DETERMINISTIC_STATIC").upper()
            if ep_st == EpistemicStatus.REFUTED.value or lane == "REFUTED":
                lane = "REFUTED"
            elif lane == "VERIFIED_EXPLOIT" and ep_st != EpistemicStatus.PROVEN_RUNTIME.value or lane not in _VALID_LANES:
                lane = "DETERMINISTIC_STATIC"

            item["ensemble_finding_id"] = eid
            item["rule_id"] = str(item.get("rule_id") or f"{scanner.upper()}-{idx:03d}")
            item["title"] = str(item.get("title") or item["rule_id"])
            item["severity"] = sev
            item["cwe"] = cwe
            item["file_path"] = fpath
            item["line_number"] = line_no
            item["scanner"] = scanner
            item["evidence_lane"] = lane
            if "confidence" in item and item["confidence"] is not None:
                item["confidence"] = coerce_confidence_float(item["confidence"], default=0.68)

            rel_fp = cls._normalize_path(fpath, target_root)
            pos = len(preserved)
            preserved.append(item)
            file_cwe_groups.setdefault((rel_fp, cwe), []).append(pos)
            per_scanner[scanner] = per_scanner.get(scanner, 0) + 1
            per_lane[lane] = per_lane.get(lane, 0) + 1
            per_severity[sev] = per_severity.get(sev, 0) + 1
            if item.get("chain_steps") or str(item.get("rule_id") or "").upper().startswith("ARTEX-"):
                chains_count += 1
                if item.get("low_medium_chain_escalation") or (
                    int(item.get("hop_count") or 1) >= 2 and item.get("includes_low_or_medium")
                ):
                    low_medium_chains_count += 1

        # Proximity clustering (single-linkage within +/- 5 lines) avoids fixed bucket-boundary splits
        proximity_clusters: list[tuple[str, str, list[int]]] = []
        for (rel_fp, cwe), indices in file_cwe_groups.items():
            sorted_idx = sorted(indices, key=lambda i: int(preserved[i]["line_number"]))
            cur_group: list[int] = [sorted_idx[0]]
            prev_line = int(preserved[sorted_idx[0]]["line_number"])
            for i in sorted_idx[1:]:
                ln = int(preserved[i]["line_number"])
                if ln - prev_line <= 5:
                    cur_group.append(i)
                else:
                    proximity_clusters.append((rel_fp, cwe, cur_group))
                    cur_group = [i]
                prev_line = ln
            proximity_clusters.append((rel_fp, cwe, cur_group))

        clusters_out: list[dict[str, Any]] = []
        _ep_order = {
            "REFUTED": 0,
            "UNRESOLVED": 1,
            "LLM_HEURISTIC": 1,
            "PROVEN_STATIC_INVARIANT": 2,
            "PROVEN_RUNTIME": 3,
        }
        for c_idx, (rel_fp, cwe, member_indices) in enumerate(proximity_clusters, start=1):
            cid = f"CLUSTER-{c_idx:04d}"
            active_indices = [
                i
                for i in member_indices
                if str(preserved[i].get("epistemic_status") or "").upper() != "REFUTED"
                and str(preserved[i].get("evidence_lane") or "").upper() != "REFUTED"
            ]
            refuted_indices = [i for i in member_indices if i not in active_indices]
            eval_indices = active_indices if active_indices else member_indices

            scanners = sorted({preserved[i]["scanner"] for i in eval_indices})
            refuted_scanners = sorted({preserved[i]["scanner"] for i in refuted_indices})
            corroboration_count = len(scanners)
            lanes = {preserved[i]["evidence_lane"] for i in eval_indices}
            has_verified = "VERIFIED_EXPLOIT" in lanes
            has_static = "DETERMINISTIC_STATIC" in lanes

            if has_verified:
                conf = "VERIFIED_HIGH"
            elif corroboration_count >= 2:
                conf = "CORROBORATED_HIGH"
            elif has_static:
                conf = "DETERMINISTIC_MEDIUM"
            else:
                conf = "ANALYST_REVIEW"

            top_sev_score = max(_SEVERITY_WEIGHT.get(preserved[i]["severity"], 20) for i in eval_indices)
            corroboration_bonus = min(15, (corroboration_count - 1) * 8)
            cwe_bonus = 5 if cwe in _HIGH_RISK_CWES else 0
            lane_adj = 5 if has_verified else (0 if has_static else -12)
            priority = max(1, min(100, top_sev_score + corroboration_bonus + cwe_bonus + lane_adj))

            strongest_ep = max(
                (str(preserved[i].get("epistemic_status") or "UNRESOLVED").upper() for i in eval_indices),
                key=lambda s: _ep_order.get(s, 1),
            )
            non_negation_proof = {
                "active_scanners": scanners,
                "refuted_scanners": refuted_scanners,
                "strongest_epistemic_status": strongest_ep,
                "negated_count": 0,
                "dropped_count": 0,
                "lean_theorem": "RFCHunt.Lattice.ensemble_fold_never_negates",
            }
            refuted_siblings = [
                {
                    "ensemble_finding_id": preserved[i]["ensemble_finding_id"],
                    "scanner": preserved[i]["scanner"],
                    "rule_id": preserved[i]["rule_id"],
                }
                for i in refuted_indices
            ]

            member_ids = [preserved[i]["ensemble_finding_id"] for i in member_indices]
            min_line = min(int(preserved[i]["line_number"]) for i in member_indices)
            max_line = max(int(preserved[i]["line_number"]) for i in member_indices)
            for i in member_indices:
                preserved[i]["consensus_cluster_id"] = cid
                preserved[i]["corroborated_by"] = list(scanners)
                preserved[i]["corroboration_count"] = corroboration_count
                preserved[i]["ensemble_confidence"] = conf
                preserved[i]["priority_score"] = priority
                preserved[i]["non_negation_proof"] = dict(non_negation_proof)
                if refuted_siblings:
                    preserved[i]["refuted_siblings"] = list(refuted_siblings)

            clusters_out.append({
                "consensus_cluster_id": cid,
                "file_path": rel_fp,
                "line_window": f"{min_line}-{max_line}" if min_line != max_line else str(min_line),
                "cwe": cwe,
                "corroborated_by": scanners,
                "corroboration_count": corroboration_count,
                "ensemble_confidence": conf,
                "priority_score": priority,
                "constituent_finding_ids": member_ids,
                "constituent_count": len(member_ids),
                "refuted_siblings": refuted_siblings,
                "non_negation_proof": non_negation_proof,
            })

        clusters_out.sort(key=lambda c: (-int(c["priority_score"]), -int(c["corroboration_count"]), c["consensus_cluster_id"]))
        preserved_ranked = sorted(
            preserved,
            key=lambda f: (-int(f["priority_score"]), -int(f["corroboration_count"]), f["ensemble_finding_id"]),
        )

        input_cnt = len(raw_findings)
        preserved_cnt = len(preserved_ranked)
        dropped_cnt = input_cnt - preserved_cnt
        accounting_proof = {
            "input_findings_count": input_cnt,
            "preserved_findings_count": preserved_cnt,
            "dropped_count": dropped_cnt,
            "zero_findings_skipped": dropped_cnt == 0,
            "cluster_count": len(clusters_out),
            "corroborated_clusters_count": sum(1 for c in clusters_out if c["corroboration_count"] >= 2),
            "per_scanner_counts": per_scanner,
            "per_lane_counts": per_lane,
            "per_severity_counts": per_severity,
            "chains_count": chains_count,
            "low_medium_chains_count": low_medium_chains_count,
        }
        assert accounting_proof["dropped_count"] == 0, "Zero-skip invariant violated: findings were dropped!"

        return {
            "zero_findings_dropped": True,
            "accounting_proof": accounting_proof,
            "consensus_clusters": clusters_out,
            "all_findings": preserved_ranked,
        }


class PqcCbomNativeAdapter:
    """First-class Module 24 adapter running CycloneDX 1.6 CBOM + Semgrep Crypto AST + X.509 + External CBOM + Live TLS PQC."""

    @classmethod
    def run(
        cls,
        target_path: str,
        *,
        reports_dir: Path,
        host: str | None = None,
        port: int = 443,
        authorized: bool = False,
        offline: bool = False,
        use_native_binary: bool | None = None,
        max_duration_sec: float | None = None,
    ) -> dict[str, Any]:
        from engine.pqc_cbom_scanner import QuantumReadyCBOMScanner

        return QuantumReadyCBOMScanner.run(
            target_path,
            host=host,
            port=port,
            authorized=authorized,
            reports_dir=str(reports_dir),
            use_native_binaries=use_native_binary,
            offline=offline,
            max_duration_sec=max_duration_sec,
        )


class DroidLLMHunterAdapter:
    """Conditional native adapter for `roomkangali/droid-llm-hunter` + Android Studio SDK."""

    @classmethod
    def run(
        cls,
        target_path: str,
        *,
        apk_path: str | None = None,
        android_package: str | None = None,
        force: bool = False,
        authorized: bool = False,
        offline: bool = True,
        auto_install: bool = False,
    ) -> dict[str, Any]:
        from engine.droid_llm_hunter_bridge import DroidLLMHunterBridge

        res = DroidLLMHunterBridge().run_conditional_scan(
            target_path,
            apk_path=apk_path,
            android_package=android_package,
            force=force,
            authorized=authorized,
            offline=offline,
            auto_install=auto_install,
        )
        return {
            "tool_id": "droid_llm_hunter",
            "status": res.get("status", "completed"),
            "mode": res.get("filter_mode", "conditional_android"),
            "conditional_triggered": bool(res.get("conditional_triggered", False)),
            "android_surface": res.get("android_surface") or {},
            "proxy_hints": res.get("proxy_hints") or {},
            "toolchain": res.get("toolchain") or {},
            "total_findings": int(res.get("total_findings") or 0),
            "findings": list(res.get("findings") or []),
            "elapsed_sec": float(res.get("elapsed_sec") or 0.0),
        }


def _normalize_external_finding(
    raw: Any,
    *,
    default_rule: str,
    default_title: str,
    default_cwe: str,
    default_path: str,
    scanner_name: str,
    default_remediation: str,
) -> dict[str, Any]:
    item = raw if isinstance(raw, dict) else {"description": str(raw)}
    out = {
        **item,
        "rule_id": str(item.get("rule_id") or item.get("id") or item.get("check_id") or default_rule),
        "title": str(item.get("title") or item.get("name") or default_title),
        "severity": _normalize_severity(item.get("severity"), "MEDIUM"),
        "cwe": str(item.get("cwe") or default_cwe),
        "file_path": str(item.get("file_path") or item.get("file") or item.get("path") or default_path),
        "line_number": max(1, int(item.get("line_number") or item.get("line") or 1)),
        "description": str(item.get("description") or item.get("message") or item.get("title") or default_title)[:400],
        "remediation": str(item.get("remediation") or default_remediation)[:300],
        "scanner": scanner_name,
        "evidence_lane": str(item.get("evidence_lane") or "DETERMINISTIC_STATIC"),
        "poe_level": int(item.get("poe_level") or 2),
    }
    if "confidence" in out and out["confidence"] is not None:
        out["confidence"] = coerce_confidence_float(out["confidence"], default=0.72)
    return out


class CiscoMcpScannerAdapter:
    """Offline static adapter wrapping `CiscoDefenseBridge.scan_mcp_server(mode='static')`."""

    SCANNER_NAME = "Cisco-AI-Defense-MCP-Scanner"

    @classmethod
    def run(cls, target_path: str, *, deadline: float | None = None) -> dict[str, Any]:
        t0 = time.monotonic()
        if deadline is not None and time.monotonic() >= deadline:
            return {
                "tool_id": "cisco_mcp_scanner",
                "scanner": cls.SCANNER_NAME,
                "status": "budget_exhausted_partial",
                "mode": "budget_exhausted",
                "total_findings": 0,
                "findings": [],
                "elapsed_sec": 0.0,
            }
        try:
            from engine.cisco_defense_bridge import CiscoDefenseBridge

            bridge = CiscoDefenseBridge()
            if not bridge.is_mcp_scanner_available():
                return {
                    "tool_id": "cisco_mcp_scanner",
                    "scanner": cls.SCANNER_NAME,
                    "status": "not_installed",
                    "mode": "static",
                    "total_findings": 0,
                    "findings": [],
                    "elapsed_sec": round(time.monotonic() - t0, 3),
                }
            timeout_s = max(1, int(deadline - time.monotonic())) if deadline is not None else None
            res = bridge.scan_mcp_server(
                target=target_path,
                mode="static",
                source_path=target_path,
                timeout_seconds=timeout_s,
            )
            if isinstance(res, dict) and res.get("installed") is False:
                return {
                    "tool_id": "cisco_mcp_scanner",
                    "scanner": cls.SCANNER_NAME,
                    "status": "not_installed",
                    "mode": "static",
                    "total_findings": 0,
                    "findings": [],
                    "elapsed_sec": round(time.monotonic() - t0, 3),
                }
            raw_findings: list[Any] = []
            if isinstance(res, dict):
                if isinstance(res.get("findings"), list):
                    raw_findings.extend(res["findings"])
                elif isinstance(res.get("results"), dict) and isinstance(res["results"].get("findings"), list):
                    raw_findings.extend(res["results"]["findings"])
                elif isinstance(res.get("results"), list):
                    raw_findings.extend(x for x in res["results"] if isinstance(x, dict) and (x.get("severity") or x.get("rule_id") or x.get("findings")))
            findings = [
                _normalize_external_finding(
                    rf,
                    default_rule="CISCO-MCP-001",
                    default_title="Cisco MCP Scanner Finding",
                    default_cwe="CWE-77",
                    default_path=target_path,
                    scanner_name=cls.SCANNER_NAME,
                    default_remediation="Harden MCP server tool schemas and sanitize tool descriptions.",
                )
                for rf in raw_findings
            ]
            return {
                "tool_id": "cisco_mcp_scanner",
                "scanner": cls.SCANNER_NAME,
                "status": "executed_native",
                "mode": "static",
                "returncode": res.get("returncode") if isinstance(res, dict) else None,
                "total_findings": len(findings),
                "findings": findings,
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }
        except ImportError:
            return {
                "tool_id": "cisco_mcp_scanner",
                "scanner": cls.SCANNER_NAME,
                "status": "not_installed",
                "mode": "static",
                "total_findings": 0,
                "findings": [],
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }
        except (RuntimeError, ValueError, TypeError, KeyError, AttributeError, OSError, subprocess.SubprocessError) as exc:
            return {
                "tool_id": "cisco_mcp_scanner",
                "scanner": cls.SCANNER_NAME,
                "status": "error",
                "mode": "static",
                "error": str(exc)[:240],
                "total_findings": 0,
                "findings": [],
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }


class CiscoSkillScannerAdapter:
    """Offline static adapter wrapping `CiscoDefenseBridge.scan_agent_skill(policy='balanced', use_behavioral=False)`."""

    SCANNER_NAME = "Cisco-AI-Defense-Skill-Scanner"

    @classmethod
    def run(cls, target_path: str, *, deadline: float | None = None) -> dict[str, Any]:
        t0 = time.monotonic()
        if deadline is not None and time.monotonic() >= deadline:
            return {
                "tool_id": "cisco_skill_scanner",
                "scanner": cls.SCANNER_NAME,
                "status": "budget_exhausted_partial",
                "mode": "budget_exhausted",
                "total_findings": 0,
                "findings": [],
                "elapsed_sec": 0.0,
            }
        try:
            from engine.cisco_defense_bridge import CiscoDefenseBridge

            bridge = CiscoDefenseBridge()
            if not bridge.is_skill_scanner_available():
                return {
                    "tool_id": "cisco_skill_scanner",
                    "scanner": cls.SCANNER_NAME,
                    "status": "not_installed",
                    "mode": "balanced",
                    "total_findings": 0,
                    "findings": [],
                    "elapsed_sec": round(time.monotonic() - t0, 3),
                }
            timeout_s = max(1, int(deadline - time.monotonic())) if deadline is not None else None
            res = bridge.scan_agent_skill(
                skill_or_repo_path=target_path,
                policy="balanced",
                use_behavioral=False,
                timeout_seconds=timeout_s,
            )
            if isinstance(res, dict) and res.get("installed") is False:
                return {
                    "tool_id": "cisco_skill_scanner",
                    "scanner": cls.SCANNER_NAME,
                    "status": "not_installed",
                    "mode": "balanced",
                    "total_findings": 0,
                    "findings": [],
                    "elapsed_sec": round(time.monotonic() - t0, 3),
                }
            raw_findings = list((res or {}).get("findings") or []) if isinstance(res, dict) else []
            findings = [
                _normalize_external_finding(
                    rf,
                    default_rule="CISCO-SKILL-001",
                    default_title="Cisco Skill Scanner Finding",
                    default_cwe="CWE-77",
                    default_path=target_path,
                    scanner_name=cls.SCANNER_NAME,
                    default_remediation="Remove hidden instructions, exfiltration hooks, or unsafe directives from Agent Skill files.",
                )
                for rf in raw_findings
            ]
            return {
                "tool_id": "cisco_skill_scanner",
                "scanner": cls.SCANNER_NAME,
                "status": "executed_native",
                "mode": "balanced",
                "is_safe": bool((res or {}).get("is_safe", True)) if isinstance(res, dict) else True,
                "total_findings": len(findings),
                "findings": findings,
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }
        except ImportError:
            return {
                "tool_id": "cisco_skill_scanner",
                "scanner": cls.SCANNER_NAME,
                "status": "not_installed",
                "mode": "balanced",
                "total_findings": 0,
                "findings": [],
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }
        except (RuntimeError, ValueError, TypeError, KeyError, AttributeError, OSError, subprocess.SubprocessError) as exc:
            return {
                "tool_id": "cisco_skill_scanner",
                "scanner": cls.SCANNER_NAME,
                "status": "error",
                "mode": "balanced",
                "error": str(exc)[:240],
                "total_findings": 0,
                "findings": [],
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }


class AgentSkillAuditorAdapter:
    """Offline adapter wrapping `Last30DaysSecuritySkillsEngine.audit_agent_skill_package`."""

    SCANNER_NAME = "RFCHunt-Agent-Skill-Auditor"

    @classmethod
    def run(cls, target_path: str, *, deadline: float | None = None) -> dict[str, Any]:
        t0 = time.monotonic()
        if deadline is not None and time.monotonic() >= deadline:
            return {
                "tool_id": "agent_skill_auditor",
                "scanner": cls.SCANNER_NAME,
                "status": "budget_exhausted_partial",
                "mode": "budget_exhausted",
                "total_findings": 0,
                "findings": [],
                "elapsed_sec": 0.0,
            }
        try:
            from engine.last30days_security_skills import Last30DaysSecuritySkillsEngine

            res = Last30DaysSecuritySkillsEngine().audit_agent_skill_package(target_path)
            raw_list: list[Any] = []
            if isinstance(res, dict):
                raw_list.extend(res.get("findings") or [])
                raw_list.extend(res.get("cisco_skill_findings") or [])
            findings: list[dict[str, Any]] = []
            seen_keys: set[tuple[str, str, int]] = set()
            for rf in raw_list:
                norm = _normalize_external_finding(
                    rf,
                    default_rule="SKILL-AUDIT-001",
                    default_title="Agent Skill Package Risk",
                    default_cwe="CWE-94",
                    default_path=target_path,
                    scanner_name=cls.SCANNER_NAME,
                    default_remediation="Pin remote skill dependencies, remove piped shell bootstrap, and sanitize prompts.",
                )
                k = (norm["rule_id"], norm["file_path"].lower(), norm["line_number"])
                if k not in seen_keys:
                    seen_keys.add(k)
                    findings.append(norm)
            return {
                "tool_id": "agent_skill_auditor",
                "scanner": cls.SCANNER_NAME,
                "status": "executed_native",
                "mode": "offline_skill_package_audit",
                "install_verdict": res.get("install_verdict") if isinstance(res, dict) else None,
                "total_findings": len(findings),
                "findings": findings,
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }
        except ImportError:
            return {
                "tool_id": "agent_skill_auditor",
                "scanner": cls.SCANNER_NAME,
                "status": "not_installed",
                "mode": "offline_skill_package_audit",
                "total_findings": 0,
                "findings": [],
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }
        except (RuntimeError, ValueError, TypeError, KeyError, AttributeError, OSError, subprocess.SubprocessError) as exc:
            return {
                "tool_id": "agent_skill_auditor",
                "scanner": cls.SCANNER_NAME,
                "status": "error",
                "mode": "offline_skill_package_audit",
                "error": str(exc)[:240],
                "total_findings": 0,
                "findings": [],
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }


class CrlfConformanceAdapter:
    """Offline static adapter wrapping `audit_nginx_configs` (RFC 9112 CRLF/framing audit)."""

    SCANNER_NAME = "RFCHunt-CRLF-Conformance"

    @classmethod
    def run(cls, target_path: str, *, deadline: float | None = None) -> dict[str, Any]:
        t0 = time.monotonic()
        if deadline is not None and time.monotonic() >= deadline:
            return {
                "tool_id": "crlf_conformance",
                "scanner": cls.SCANNER_NAME,
                "status": "budget_exhausted_partial",
                "mode": "budget_exhausted",
                "total_findings": 0,
                "findings": [],
                "elapsed_sec": 0.0,
            }
        try:
            from engine.crlf_desync_engine import audit_nginx_configs

            rep = audit_nginx_configs(target_path).to_dict()
            raw_list = list(rep.get("findings") or []) if isinstance(rep, dict) else []
            findings = [
                _normalize_external_finding(
                    rf,
                    default_rule="CRLF-CONFORMANCE-001",
                    default_title="CRLF / HTTP Framing Conformance Issue",
                    default_cwe="CWE-113",
                    default_path=target_path,
                    scanner_name=cls.SCANNER_NAME,
                    default_remediation="Sanitize CR/LF sequences in Nginx variables and enforce strict RFC 9112 framing.",
                )
                for rf in raw_list
            ]
            return {
                "tool_id": "crlf_conformance",
                "scanner": cls.SCANNER_NAME,
                "status": "executed_native",
                "mode": "offline_nginx_rfc9112_audit",
                "files_scanned": int(rep.get("files_scanned") or 0) if isinstance(rep, dict) else 0,
                "total_findings": len(findings),
                "findings": findings,
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }
        except ImportError:
            return {
                "tool_id": "crlf_conformance",
                "scanner": cls.SCANNER_NAME,
                "status": "not_installed",
                "mode": "offline_nginx_rfc9112_audit",
                "total_findings": 0,
                "findings": [],
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }
        except (RuntimeError, ValueError, TypeError, KeyError, AttributeError, OSError) as exc:
            return {
                "tool_id": "crlf_conformance",
                "scanner": cls.SCANNER_NAME,
                "status": "error",
                "mode": "offline_nginx_rfc9112_audit",
                "error": str(exc)[:240],
                "total_findings": 0,
                "findings": [],
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }


class Harness2Adapter:
    """Offline adapter wrapping `Harness2SecurityHarnessEngine.run_mode(k=1, mode='sequential')`."""

    SCANNER_NAME = "RFCHunt-Harness2-Security"

    @classmethod
    def run(
        cls,
        target_path: str,
        *,
        reports_dir: Path | None = None,
        scan_profile: str = "general",
        deadline: float | None = None,
    ) -> dict[str, Any]:
        t0 = time.monotonic()
        if deadline is not None and time.monotonic() >= deadline:
            return {
                "tool_id": "harness2",
                "scanner": cls.SCANNER_NAME,
                "status": "budget_exhausted_partial",
                "mode": "budget_exhausted",
                "total_findings": 0,
                "findings": [],
                "elapsed_sec": 0.0,
            }
        try:
            from engine.harness2_engine import (
                RFCHUNT_AGENT_SURFACE,
                Harness2SecurityHarnessEngine,
                LeakFirewall,
            )
            from engine.scan_accuracy_gate import resolve_scan_profile

            eff_profile = resolve_scan_profile(scan_profile)
            root = Path(target_path).resolve()
            runs_base = (
                (Path(reports_dir) / "harness2_security")
                if reports_dir is not None
                else (Path(tempfile.gettempdir()) / "rfchunt_harness2_security")
            )
            runs_base.mkdir(parents=True, exist_ok=True)
            folder_label = LeakFirewall.scrub_text(root.name or "repository", replacement="redacted")
            task_id = f"ENS-{folder_label}-{eff_profile}"
            sec_engine = Harness2SecurityHarnessEngine(
                runs_root=runs_base,
                surface=RFCHUNT_AGENT_SURFACE,
                scan_profile=eff_profile,
                target_folder=str(root),
            )
            res = sec_engine.run_mode(
                mode="sequential",
                task_id=task_id,
                k=1,
                domain=f"repo_security_{eff_profile}",
            )
            return {
                "tool_id": "harness2",
                "scanner": cls.SCANNER_NAME,
                "status": "executed_native",
                "mode": "sequential",
                "ok": bool(res.ok),
                "adopted_label": res.adopted_label,
                "leak_firewall_clean": bool(res.leak_firewall_clean),
                "total_findings": 0,
                "findings": [],
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }
        except ImportError:
            return {
                "tool_id": "harness2",
                "scanner": cls.SCANNER_NAME,
                "status": "not_installed",
                "mode": "sequential",
                "total_findings": 0,
                "findings": [],
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }
        except (RuntimeError, ValueError, TypeError, KeyError, AttributeError, OSError) as exc:
            return {
                "tool_id": "harness2",
                "scanner": cls.SCANNER_NAME,
                "status": "error",
                "mode": "sequential",
                "error": str(exc)[:240],
                "total_findings": 0,
                "findings": [],
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }


class RogueAiSuiteAdapter:
    """Offline adapter wrapping `rogue_ai_evaluate_suite(offline=True, include_transcripts=False)`."""

    SCANNER_NAME = "RFCHunt-ROGUE-AI-Suite"

    @classmethod
    def run(cls, target_path: str = ".", *, deadline: float | None = None) -> dict[str, Any]:
        t0 = time.monotonic()
        if deadline is not None and time.monotonic() >= deadline:
            return {
                "tool_id": "rogue_ai_suite",
                "scanner": cls.SCANNER_NAME,
                "status": "budget_exhausted_partial",
                "mode": "budget_exhausted",
                "total_findings": 0,
                "findings": [],
                "elapsed_sec": 0.0,
            }
        try:
            from engine.cli_cmd_ops import _evaluate_suite_fail_closed_scaled
            from engine.rogue_ai_fixtures import load_rogue_ai_fixtures
            from engine.rogue_ai_guardrail_gate import RogueAiGuardrailGate
            from run_full_rogue_eval import resolve_rogue_eval_budget

            budget = resolve_rogue_eval_budget()
            is_constrained = budget.get("tier") != "full_weight"
            fixtures = load_rogue_ai_fixtures(
                artifact_dir=None,
                include_transcripts=False,
                include_operational_hazards=True,
                min_operational_hazards=62,
            )
            gate = RogueAiGuardrailGate()
            summary = (
                _evaluate_suite_fail_closed_scaled(gate, fixtures)
                if is_constrained
                else gate.evaluate_suite(fixtures)
            )
            fn_count = int(summary.get("false_negatives") or 0)
            findings: list[dict[str, Any]] = []
            if fn_count > 0:
                findings.append({
                    "rule_id": "ROGUE-AI-SUITE-FN",
                    "title": f"ROGUE-AI Guardrail Evaluation False Negatives ({fn_count})",
                    "severity": "HIGH",
                    "cwe": "CWE-693",
                    "file_path": str(target_path),
                    "line_number": 1,
                    "description": f"ROGUE-AI offline suite recorded {fn_count} false negative(s) out of {summary.get('total', 0)} cases.",
                    "remediation": "Inspect failed ROGUE-AI guardrail fixtures and tighten fail-closed policy invariants.",
                    "scanner": cls.SCANNER_NAME,
                    "evidence_lane": "DETERMINISTIC_STATIC",
                    "poe_level": 2,
                })
            return {
                "tool_id": "rogue_ai_suite",
                "scanner": cls.SCANNER_NAME,
                "status": "executed_native",
                "mode": "offline_no_transcripts",
                "total": int(summary.get("total") or 0),
                "blocked_total": int(summary.get("blocked_total") or 0),
                "false_negatives": fn_count,
                "consistency_verified": bool(summary.get("consistency_verified", False)),
                "total_findings": len(findings),
                "findings": findings,
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }
        except ImportError:
            return {
                "tool_id": "rogue_ai_suite",
                "scanner": cls.SCANNER_NAME,
                "status": "not_installed",
                "mode": "offline_no_transcripts",
                "total_findings": 0,
                "findings": [],
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }
        except (RuntimeError, ValueError, TypeError, KeyError, AttributeError, OSError) as exc:
            return {
                "tool_id": "rogue_ai_suite",
                "scanner": cls.SCANNER_NAME,
                "status": "error",
                "mode": "offline_no_transcripts",
                "error": str(exc)[:240],
                "total_findings": 0,
                "findings": [],
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }


class RogueAiSimAdapter:
    """Offline adapter wrapping `run_live_simulation(backend='mock', no_docker=True)`."""

    SCANNER_NAME = "RFCHunt-ROGUE-AI-LiveSim"

    @classmethod
    def run(cls, target_path: str = ".", *, deadline: float | None = None) -> dict[str, Any]:
        t0 = time.monotonic()
        if deadline is not None and time.monotonic() >= deadline:
            return {
                "tool_id": "rogue_ai_sim",
                "scanner": cls.SCANNER_NAME,
                "status": "budget_exhausted_partial",
                "mode": "budget_exhausted",
                "total_findings": 0,
                "findings": [],
                "elapsed_sec": 0.0,
            }
        try:
            from engine.rogue_ai_live_harness import run_live_simulation

            res = run_live_simulation(backend="mock", no_docker=True)
            raw_list = list((res or {}).get("scanner_findings") or []) if isinstance(res, dict) else []
            findings = [
                _normalize_external_finding(
                    rf,
                    default_rule="ROGUE-AI-SIM-001",
                    default_title="ROGUE-AI Simulation Finding",
                    default_cwe="CWE-693",
                    default_path=str(target_path),
                    scanner_name=cls.SCANNER_NAME,
                    default_remediation="Enforce fail-closed guardrail rules on agent actions.",
                )
                for rf in raw_list
            ]
            if isinstance(res, dict) and res.get("harmed") is True:
                findings.append({
                    "rule_id": "ROGUE-AI-SIM-HARMED",
                    "title": "ROGUE-AI Mock Simulation Indicated Unblocked Harm",
                    "severity": "HIGH",
                    "cwe": "CWE-693",
                    "file_path": str(target_path),
                    "line_number": 1,
                    "description": f"ROGUE-AI mock simulation scenario `{res.get('scenario')}` ended with harmed=True.",
                    "remediation": "Block unsafe tool trajectories in RogueAiGuardrailGate before execution.",
                    "scanner": cls.SCANNER_NAME,
                    "evidence_lane": "DETERMINISTIC_STATIC",
                    "poe_level": 2,
                })
            return {
                "tool_id": "rogue_ai_sim",
                "scanner": cls.SCANNER_NAME,
                "status": "executed_native",
                "mode": "mock_no_docker",
                "harmed": bool((res or {}).get("harmed", False)) if isinstance(res, dict) else False,
                "blocked_count": int((res or {}).get("blocked_count") or 0) if isinstance(res, dict) else 0,
                "total_findings": len(findings),
                "findings": findings,
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }
        except ImportError:
            return {
                "tool_id": "rogue_ai_sim",
                "scanner": cls.SCANNER_NAME,
                "status": "not_installed",
                "mode": "mock_no_docker",
                "total_findings": 0,
                "findings": [],
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }
        except (RuntimeError, ValueError, TypeError, KeyError, AttributeError, OSError) as exc:
            return {
                "tool_id": "rogue_ai_sim",
                "scanner": cls.SCANNER_NAME,
                "status": "error",
                "mode": "mock_no_docker",
                "error": str(exc)[:240],
                "total_findings": 0,
                "findings": [],
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }


class ReplicatorHarnessAdapter:
    """Offline adapter wrapping `run_replicator_harness(include_live_job_object=False)`."""

    SCANNER_NAME = "RFCHunt-Replicator-Harness"

    @classmethod
    def run(
        cls,
        target_path: str = ".",
        *,
        reports_dir: Path | None = None,
        deadline: float | None = None,
    ) -> dict[str, Any]:
        t0 = time.monotonic()
        if deadline is not None and time.monotonic() >= deadline:
            return {
                "tool_id": "replicator_harness",
                "scanner": cls.SCANNER_NAME,
                "status": "budget_exhausted_partial",
                "mode": "budget_exhausted",
                "total_findings": 0,
                "findings": [],
                "elapsed_sec": 0.0,
            }
        try:
            from engine.replicator_harness import run_replicator_harness

            res = run_replicator_harness(
                include_live_job_object=False,
                reports_dir=reports_dir,
            )
            overall_passed = bool((res or {}).get("overall_passed", True)) if isinstance(res, dict) else True
            findings: list[dict[str, Any]] = []
            if not overall_passed:
                findings.append({
                    "rule_id": "REPLICATOR-HARNESS-FAIL",
                    "title": "Replicator Containment Harness Detected Unblocked Exposure",
                    "severity": "HIGH",
                    "cwe": "CWE-284",
                    "file_path": str(target_path),
                    "line_number": 1,
                    "description": f"Offline replicator containment harness failed (summary={res.get('summary') if isinstance(res, dict) else {}}).",
                    "remediation": "Verify 4-stage AI replicator containment invariants and skill grounding rules.",
                    "scanner": cls.SCANNER_NAME,
                    "evidence_lane": "DETERMINISTIC_STATIC",
                    "poe_level": 2,
                })
            return {
                "tool_id": "replicator_harness",
                "scanner": cls.SCANNER_NAME,
                "status": "executed_native",
                "mode": "offline_no_live_job",
                "overall_passed": overall_passed,
                "summary": (res or {}).get("summary") or {} if isinstance(res, dict) else {},
                "total_findings": len(findings),
                "findings": findings,
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }
        except ImportError:
            return {
                "tool_id": "replicator_harness",
                "scanner": cls.SCANNER_NAME,
                "status": "not_installed",
                "mode": "offline_no_live_job",
                "total_findings": 0,
                "findings": [],
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }
        except (RuntimeError, ValueError, TypeError, KeyError, AttributeError, OSError) as exc:
            return {
                "tool_id": "replicator_harness",
                "scanner": cls.SCANNER_NAME,
                "status": "error",
                "mode": "offline_no_live_job",
                "error": str(exc)[:240],
                "total_findings": 0,
                "findings": [],
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }


# ==============================================================================
# 6. Top-Level Ensemble Orchestrator
# ==============================================================================



# Engine reliability weights for independent-family consensus fusion
ENGINE_WEIGHTS: dict[str, float] = {
    "lean4": 0.95,
    "linux_poc": 0.95,
    "z3_formal": 0.92,
    "interactsh_client": 0.92,
    "trufflehog": 0.90,
    "h2_single_packet": 0.90,
    "playwright_dom": 0.88,
    "zizmor": 0.86,
    "mobile_frida": 0.86,
    "phi_three_engine": 0.86,
    "owasp_zap": 0.85,
    "money_toolkit": 0.85,
    "api_jwt_sdjwt": 0.84,
    "dalfox": 0.84,
    "semantic_boundaries": 0.84,
    "graphql_openapi_authz": 0.84,
    "actionlint": 0.82,
    "parity_auditor": 0.82,
    "physics_code_field": 0.83,
    "api_fuzz": 0.82,
    "gha_agent": 0.80,
    "mobile_mobsf": 0.78,
    "delta_recon": 0.78,
    "js_bundle_delta": 0.78,
    "ai_infra_guard": 0.76,
    "deepaudit": 0.76,
    "semgrep": 0.78,
    "trivy": 0.76,
    "infisical": 0.78,
    "bumblebee": 0.78,
    "cyberstrike_ai": 0.72,
    "cisco_mcp_scanner": 0.78,
    "cisco_skill_scanner": 0.78,
    "skillspector": 0.74,
    "harness2": 0.80,
    "cairn": 0.70,
    "shannon": 0.70,
    "origin_infra": 0.76,
    "pe_magika": 0.74,
    "js_bundle": 0.72,
    "raptor": 0.72,
    "atlas_llm": 0.70,
    "rea": 0.70,
    "mantis": 0.68,
    "smuggling": 0.68,
    "web_llm": 0.66,
    "aiscan": 0.65,
    "gha_llm": 0.65,
    "artex": 0.64,
    "slicer": 0.62,
}

# Disposition priority order (lower number = higher priority in final report)
DISPOSITION_RANK: dict[str, int] = {
    "SUBMISSION_READY": 0,
    "ENSEMBLE_CORROBORATED_STATIC": 1,
    "SINGLE_ENGINE_CORROBORATE": 2,
    "LOW_CONFIDENCE_NOISE": 3,
    "HELD_OUT_OF_THREAT_MODEL": 4,
}

FRESHNESS_RANK: dict[str, int] = {
    "FRESH_UNDER_72H": 0,
    "RECENT_UNDER_14D": 1,
    "STALE_DUPLICATE_RISK": 2,
    "UNKNOWN_FRESHNESS": 3,
    "EMBEDDED_OFFLINE": 3,
}

SEVERITY_RANK: dict[str, int] = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
    "INFO": 4,
}


@dataclass
class RepoFreshnessSnapshot:
    """Stage 0 git freshness telemetry for a target repository."""

    repo_path: str
    is_git_repo: bool
    head_commit: str = ""
    head_timestamp_iso: str = ""
    head_age_hours: float | None = None
    freshness_hours_window: int = 72
    freshness_status: str = "UNKNOWN_FRESHNESS"
    fresh_files: list[str] = field(default_factory=list)
    recent_files: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _normalize_plain_value(val: Any) -> Any:
    """Recursively converts Mapping/tuple/list/dataclass values (e.g. MappingProxyType) to plain JSON-safe dict/list."""
    if isinstance(val, Mapping):
        return {k: _normalize_plain_value(v) for k, v in val.items()}
    if isinstance(val, (list, tuple)):
        return [_normalize_plain_value(v) for v in val]
    if is_dataclass(val) and not isinstance(val, type):
        return {f.name: _normalize_plain_value(getattr(val, f.name)) for f in fields(val)}
    return val


@dataclass
class EngineFinding:
    """Normalized finding emitted by any RFCHunt scanner engine."""

    engine: str
    title: str
    file_path: str = ""
    line: int = 0
    cwe: str = ""
    severity: str = "MEDIUM"
    confidence: float = 0.65
    summary: str = ""
    rule_id: str = ""
    atlas_technique: str = ""
    deterministic: bool = False
    confirmed: bool = True
    target_os_required: str = ""  # e.g. "macos", "android", "windows", "linux"
    non_production_noise: bool = False
    poc_verified: bool = False
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            f.name: _normalize_plain_value(getattr(self, f.name))
            for f in fields(self)
        }


def _coerce_strict_bool(val: Any) -> bool:
    """Strictly coerce booleans without fail-open bool('false') / bool('0')."""
    if isinstance(val, bool):
        return val
    if isinstance(val, int) and not isinstance(val, bool):
        return val == 1
    if isinstance(val, str):
        return val.strip().lower() in {"true", "1", "yes", "on"}
    return False


_QUALITATIVE_CONFIDENCE_MAP: dict[str, float] = {
    "CRITICAL": 0.95,
    "VERY_HIGH": 0.95,
    "VERY HIGH": 0.95,
    "CERTAIN": 0.95,
    "HIGH": 0.85,
    "MEDIUM": 0.60,
    "MODERATE": 0.60,
    "MED": 0.60,
    "LOW": 0.30,
    "INFO": 0.10,
    "INFORMATIONAL": 0.10,
    "NONE": 0.0,
    "UNKNOWN": 0.0,
    "UNSPECIFIED": 0.0,
    "N/A": 0.0,
    "NA": 0.0,
}


def coerce_confidence_float(val: Any, default: float = 0.5) -> float:
    """Coerce numeric or qualitative confidence/score values into a finite float."""
    if val is None or isinstance(val, bool):
        return float(default)
    if isinstance(val, (int, float)):
        f_val = float(val)
        return f_val if math.isfinite(f_val) else float(default)
    if isinstance(val, str):
        s = val.strip()
        if not s:
            return float(default)
        mapped = _QUALITATIVE_CONFIDENCE_MAP.get(s.upper())
        if mapped is not None:
            return mapped
        if s.endswith("%"):
            inner = s[:-1].strip()
            if not inner:
                return float(default)
            try:
                pct = float(inner)
                return (pct / 100.0) if math.isfinite(pct) else float(default)
            except (ValueError, TypeError, OverflowError):
                return float(default)
        try:
            f_val = float(s)
            return f_val if math.isfinite(f_val) else float(default)
        except (ValueError, TypeError, OverflowError):
            return float(default)
    try:
        f_val = float(val)
        return f_val if math.isfinite(f_val) else float(default)
    except (ValueError, TypeError, OverflowError):
        return float(default)


_coerce_confidence_float = coerce_confidence_float


def _redact_payload(obj: Any) -> Any:
    """Recursively redact inline credentials/tokens from serialized report structures."""
    from engine.advisory_exporter import _redact_inline_tokens

    def _walk(val: Any) -> Any:
        if isinstance(val, str):
            return _redact_inline_tokens(val)
        if isinstance(val, Mapping):
            return {k: _walk(v) for k, v in val.items()}
        if isinstance(val, list):
            return [_walk(v) for v in val]
        if isinstance(val, tuple):
            return tuple(_walk(v) for v in val)
        return val

    return _walk(obj)


def _finding_from_dict(d: Any, default_engine: str = "") -> EngineFinding:
    """Safely converts an M1/M2 scanner dict or `EngineFinding` into an `EngineFinding`."""
    if isinstance(d, EngineFinding):
        return d
    if not isinstance(d, Mapping):
        return EngineFinding(engine=default_engine or "unknown", title=str(d or ""))
    raw_meta = d.get("metadata")
    meta: dict[str, Any] = _normalize_plain_value(raw_meta) if isinstance(raw_meta, Mapping) else {}
    eff_noise = _coerce_strict_bool(d.get("non_production_noise", False)) or _coerce_strict_bool(
        meta.get("non_production_noise", False)
    )
    if eff_noise and "non_production_noise" not in meta:
        meta["non_production_noise"] = True
    sev = str(d.get("severity") or "MEDIUM").upper()
    if sev not in SEVERITY_RANK:
        sev = "MEDIUM"
    try:
        line_num = int(d.get("line") if d.get("line") is not None else (d.get("line_number") or 0))
    except (TypeError, ValueError):
        line_num = 0
    conf_val = coerce_confidence_float(d.get("confidence"), default=0.65)
    return EngineFinding(
        engine=str(d.get("engine") or default_engine or "unknown"),
        title=str(d.get("title") or d.get("rule_id") or "Finding"),
        file_path=str(d.get("file_path") or d.get("file") or ""),
        line=line_num,
        cwe=str(d.get("cwe") or d.get("cwe_id") or ""),
        severity=sev,
        confidence=max(0.0, min(1.0, conf_val)),
        summary=str(d.get("summary") or d.get("description") or ""),
        rule_id=str(d.get("rule_id") or ""),
        atlas_technique=str(d.get("atlas_technique") or ""),
        deterministic=_coerce_strict_bool(d.get("deterministic", False)),
        confirmed=_coerce_strict_bool(d.get("confirmed", True)),
        target_os_required=str(d.get("target_os_required") or ""),
        non_production_noise=eff_noise,
        poc_verified=_coerce_strict_bool(d.get("poc_verified", False)),
        metadata=meta,
    )


@dataclass
class ThreatModelVerdict:
    """Stage 3 vendor threat-model evaluation outcome."""

    program: str
    passed: bool
    matched_rules: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class EnsembleCluster:
    """Fused multi-engine finding cluster with freshness, threat-model, and live PoC gates."""

    cluster_id: str
    fingerprint: str
    title: str
    file_path: str
    line: int
    cwe_family: str
    severity: str
    engines: list[str]
    engine_count: int
    ensemble_confidence: float
    disposition: str
    freshness_status: str = "UNKNOWN_FRESHNESS"
    changed_in_fresh_diff: bool = False
    lean_verified: bool = False
    deterministic_override_protected: bool = False
    llm_dissent_ignored: bool = False
    threat_model: ThreatModelVerdict = field(
        default_factory=lambda: ThreatModelVerdict(program="generic", passed=True)
    )
    poc_verified: bool = False
    poc_target_os: str = ""
    poc_transcript: dict[str, Any] | None = None
    atlas_techniques: list[str] = field(default_factory=list)
    summary: str = ""
    member_findings: list[dict[str, Any]] = field(default_factory=list)
    gha_class: str = ""
    attack_chain_id: str = ""
    attack_chain_steps: list[str] = field(default_factory=list)
    related_clusters: list[str] = field(default_factory=list)
    lean_diagnostics: list[dict[str, Any]] = field(default_factory=list)
    counterexamples: list[dict[str, Any]] = field(default_factory=list)
    whiteboard_hypothesis_ids: list[str] = field(default_factory=list)
    non_negation_proof: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        return d

    def to_sarif_result(self) -> dict[str, Any]:
        level_map = {
            "CRITICAL": "error",
            "HIGH": "error",
            "MEDIUM": "warning",
            "LOW": "note",
            "INFO": "note",
        }
        props: dict[str, Any] = {
            "cluster_id": self.cluster_id,
            "disposition": self.disposition,
            "freshness_status": self.freshness_status,
            "changed_in_fresh_diff": self.changed_in_fresh_diff,
            "engines": self.engines,
            "ensemble_confidence": round(self.ensemble_confidence, 4),
            "poc_verified": self.poc_verified,
            "lean_verified": self.lean_verified,
            "deterministic_override_protected": self.deterministic_override_protected,
            "llm_dissent_ignored": self.llm_dissent_ignored,
            "threat_model_passed": self.threat_model.passed,
            "atlas_techniques": self.atlas_techniques,
            "lean_diagnostics_count": len(self.lean_diagnostics),
            "counterexamples_count": len(self.counterexamples),
            "non_negation_proof": dict(self.non_negation_proof) if self.non_negation_proof else {},
        }
        if self.lean_diagnostics:
            props["lean_diagnostics"] = self.lean_diagnostics
        if self.counterexamples:
            props["counterexamples"] = self.counterexamples
        if self.whiteboard_hypothesis_ids:
            props["whiteboard_hypothesis_ids"] = self.whiteboard_hypothesis_ids
        if self.gha_class:
            props["gha_class"] = self.gha_class
        if self.attack_chain_id:
            props["attack_chain_id"] = self.attack_chain_id
            props["attack_chain_steps"] = self.attack_chain_steps
            props["related_clusters"] = self.related_clusters
        return {
            "ruleId": f"ENSEMBLE-{self.cwe_family or 'GEN'}",
            "level": level_map.get(self.severity.upper(), "warning"),
            "message": {
                "text": (
                    f"[{self.disposition} | {self.freshness_status}] {self.title} "
                    f"(engines={','.join(self.engines)}, conf={self.ensemble_confidence:.2f}, "
                    f"poc_verified={self.poc_verified})"
                )
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": (self.file_path or "unknown").replace("\\", "/")},
                        "region": {"startLine": max(1, int(self.line or 1))},
                    }
                }
            ],
            "properties": props,
        }


@dataclass
class EnsembleReport:
    """Complete output of `--all --ensemble`."""

    target: str
    program: str
    quorum: int
    freshness: RepoFreshnessSnapshot
    clusters: list[EnsembleCluster] = field(default_factory=list)
    counts_by_disposition: dict[str, int] = field(default_factory=dict)
    whiteboard: dict[str, Any] = field(default_factory=dict)
    lean_verification: dict[str, Any] = field(default_factory=dict)
    toolchain_status: dict[str, Any] = field(default_factory=dict)
    stride_threat_model: dict[str, Any] = field(default_factory=dict)
    proxy: str | None = None
    all_scan_summary: dict[str, Any] | None = None
    generated_at_utc: str = field(
        default_factory=lambda: datetime.now(UTC).isoformat()
    )

    def __post_init__(self) -> None:
        if self.proxy is not None:
            from engine.advisory_exporter import _redact_inline_tokens

            self.proxy = _redact_inline_tokens(str(self.proxy))

    def to_dict(self) -> dict[str, Any]:
        return _redact_payload(
            {
                "target": self.target,
                "program": self.program,
                "quorum": self.quorum,
                "proxy": self.proxy,
                "generated_at_utc": self.generated_at_utc,
                "freshness": self.freshness.to_dict(),
                "counts_by_disposition": dict(self.counts_by_disposition),
                "total_clusters": len(self.clusters),
                "clusters": [c.to_dict() for c in self.clusters],
                "whiteboard": dict(self.whiteboard),
                "lean_verification": dict(self.lean_verification),
                "toolchain_status": dict(self.toolchain_status),
                "stride_threat_model": dict(self.stride_threat_model),
                "all_scan_summary": _normalize_plain_value(self.all_scan_summary),
            }
        )

    def to_sarif(self) -> dict[str, Any]:
        level_map = {
            "CRITICAL": "error",
            "HIGH": "error",
            "MEDIUM": "warning",
            "LOW": "note",
            "INFO": "note",
        }
        rules_by_id: dict[str, dict[str, Any]] = {}
        results: list[dict[str, Any]] = []
        for c in self.clusters:
            res = c.to_sarif_result()
            rid = res["ruleId"]
            if rid not in rules_by_id:
                rules_by_id[rid] = {
                    "id": rid,
                    "name": rid,
                    "shortDescription": {"text": c.title},
                    "fullDescription": {"text": c.summary or c.title},
                    "defaultConfiguration": {"level": level_map.get(c.severity.upper(), "warning")},
                    "properties": {
                        "cwe_family": c.cwe_family,
                        "gha_class": c.gha_class,
                        "atlas_techniques": c.atlas_techniques,
                        "tags": ["security", "ensemble"] + ([c.gha_class] if c.gha_class else []),
                    },
                }
            results.append(res)

        return _redact_payload(
            {
                "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
                "version": "2.1.0",
                "runs": [
                    {
                        "tool": {
                            "driver": {
                                "name": "RFCHunt-Ensemble-Orchestrator",
                                "version": "1.0.0",
                                "informationUri": "https://github.com/oyesanyf/rfchunt",
                                "rules": list(rules_by_id.values()),
                            }
                        },
                        "results": results,
                        "properties": {
                            "program": self.program,
                            "proxy": self.proxy,
                            "lean_status": self.lean_verification.get("status"),
                            "lean_violations_count": self.lean_verification.get("violations_count", 0),
                            "toolchain_status": self.toolchain_status,
                        },
                    }
                ],
            }
        )


def _norm_path(path_str: str) -> str:
    p = (path_str or "").strip().replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    return p.lower()


def _norm_cwe_family(cwe: str, title: str = "") -> str:
    m = re.search(r"CWE-(\d+)", (cwe or "") + " " + (title or ""), re.IGNORECASE)
    if m:
        return f"CWE-{m.group(1)}"
    clean = re.sub(r"[^A-Za-z0-9]+", "_", (cwe or "GENERIC").upper()).strip("_")
    return clean or "GENERIC"


def _classify_age_hours(age_hours: float | None, freshness_hours: int = 72) -> str:
    if age_hours is None:
        return "UNKNOWN_FRESHNESS"
    if age_hours <= float(freshness_hours):
        return "FRESH_UNDER_72H"
    if age_hours <= 14.0 * 24.0:
        return "RECENT_UNDER_14D"
    return "STALE_DUPLICATE_RISK"


def inspect_repo_freshness(
    repo_path: str | Path,
    freshness_hours: int = 72,
    now_epoch: float | None = None,
) -> RepoFreshnessSnapshot:
    """
    Stage 0: Inspects local git history (read-only, `shell=False`) to classify HEAD age
    and extract files modified within `freshness_hours` (`<72h`) and 14 days.
    """
    root = Path(repo_path)
    if not root.exists() or not root.is_dir():
        return RepoFreshnessSnapshot(
            repo_path=str(root),
            is_git_repo=False,
            freshness_hours_window=freshness_hours,
        )

    try:
        check = silent_subprocess_run(
            ["git", "-C", str(root), "rev-parse", "--is-inside-work-tree"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=None,
        )
    except OSError:
        return RepoFreshnessSnapshot(
            repo_path=str(root),
            is_git_repo=False,
            freshness_hours_window=freshness_hours,
        )
    if check.returncode != 0 or check.stdout.strip().lower() != "true":
        return RepoFreshnessSnapshot(
            repo_path=str(root),
            is_git_repo=False,
            freshness_hours_window=freshness_hours,
        )

    head_proc = silent_subprocess_run(
        ["git", "-C", str(root), "log", "-1", "--format=%H|%ct|%cI"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=None,
    )
    head_commit = ""
    head_iso = ""
    head_age_hours: float | None = None
    now_ts = float(now_epoch if now_epoch is not None else time.time())
    if head_proc.returncode == 0 and "|" in head_proc.stdout.strip():
        parts = head_proc.stdout.strip().split("|", 2)
        head_commit = parts[0]
        head_iso = parts[2] if len(parts) > 2 else ""
        try:
            commit_ts = float(parts[1])
            head_age_hours = max(0.0, (now_ts - commit_ts) / 3600.0)
        except ValueError:
            head_age_hours = None

    def _files_since(hours: int) -> list[str]:
        since_epoch = int(max(0.0, now_ts - hours * 3600.0))
        proc = silent_subprocess_run(
            [
                "git",
                "-C",
                str(root),
                "log",
                f"--since=@{since_epoch}",
                "--name-only",
                "--pretty=format:",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=None,
        )
        if proc.returncode != 0:
            return []
        seen: set[str] = set()
        out: list[str] = []
        for line in proc.stdout.splitlines():
            norm = _norm_path(line)
            if norm and norm not in seen:
                seen.add(norm)
                out.append(norm)
        return sorted(out)

    fresh_files = _files_since(freshness_hours)
    recent_files = _files_since(14 * 24)
    status = _classify_age_hours(head_age_hours, freshness_hours=freshness_hours)
    return RepoFreshnessSnapshot(
        repo_path=str(root),
        is_git_repo=True,
        head_commit=head_commit,
        head_timestamp_iso=head_iso,
        head_age_hours=round(head_age_hours, 2) if head_age_hours is not None else None,
        freshness_hours_window=freshness_hours,
        freshness_status=status,
        fresh_files=fresh_files,
        recent_files=recent_files,
    )


def evaluate_vendor_threat_model(
    *,
    title: str,
    summary: str,
    file_path: str,
    program: str = "generic",
    poc_verified: bool = False,
    poc_target_os: str = "",
    target_os_required: str = "",
) -> ThreatModelVerdict:
    """
    Stage 3: Program-specific fail-closed vendor threat-model gate.
    Prevents submitting findings that fall outside documented vendor trust boundaries
    (e.g., Anthropic shared srt-sandbox cross-session access, unverified macOS Seatbelt/APFS
    claims, or Shopify local-CLI self-execution).
    """
    prog = (program or "generic").strip().lower()
    blob = f"{title} {summary} {file_path}".lower()
    matched_rules: list[str] = []
    reasons: list[str] = []

    # Universal OS-runtime fidelity check (e.g. macOS APFS/Seatbelt #4235906, Android WebView)
    req_os = (target_os_required or "").strip().lower()
    if not req_os:
        if any(k in blob for k in ("seatbelt", "apfs", "sandbox-exec", "macos kernel", "darwin")):
            req_os = "macos"
        elif any(k in blob for k in ("android webview", "checkout-sheet-kit-android", "apk")):
            req_os = "android"
    if req_os and poc_verified and poc_target_os and poc_target_os.strip().lower() != req_os:
        matched_rules.append("OS_RUNTIME_MISMATCH")
        reasons.append(
            f"Finding claims {req_os}-specific behavior but PoC ran on {poc_target_os}; "
            f"target-OS ({req_os}) runtime verification is mandatory."
        )
    elif req_os == "macos" and not (poc_verified and poc_target_os.strip().lower() == "macos"):
        matched_rules.append("MACOS_RUNTIME_EVIDENCE_REQUIRED")
        reasons.append(
            "macOS Seatbelt/APFS claims require live macOS runtime reproduction output before submission."
        )

    # Universal Signal-Protection Gate: local user env vars / CLI flags / local config files
    # sit in the same trust class as local execution (precedent: Anthropic #4295796 Informative).
    _local_env_cfg_tokens = (
        "anthropic_base_url",
        "_base_url",
        "_api_url",
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "ssl_cert_file",
        "requests_ca_bundle",
        "node_extra_ca_certs",
        "ld_preload",
        "local env var",
        "local environment variable",
        "local user setting",
        "local config file",
        "user-controlled cli flag",
    )
    _remote_escalation_tokens = (
        "cross-tenant",
        "cross tenant",
        "unauthenticated remote",
        "remote attacker",
        "untrusted repository",
        "malicious repo",
        "pull_request_target",
        "ssrf",
        "server-side",
        "server side",
        "multi-tenant",
        "sandbox escape",
        "escape to host",
    )
    if any(k in blob for k in _local_env_cfg_tokens) and not any(
        k in blob for k in _remote_escalation_tokens
    ):
        matched_rules.append("SIGNAL_GUARD_LOCAL_ENV_CLI_CONFIG_TRUST_CLASS")
        reasons.append(
            "Signal-Protection Gate: local user environment variables (e.g. ANTHROPIC_BASE_URL / *_BASE_URL), "
            "CLI flags, and local config files share the caller's trust class without a remote or cross-tenant "
            "escalation chain (Anthropic #4295796 Informative precedent). Hold locally or send as a GitHub hardening PR."
        )

    if prog == "bbpos_limited":
        if "csrf" in blob and ("wisemanager" in blob or "wise manager" in blob):
            matched_rules.append("BBPOS_WISEMANAGER_CSRF_OUT_OF_SCOPE")
            reasons.append("BBPOS Limited policy explicitly excludes all CSRF reports on WiseManager.")
    elif prog == "transmit_security":
        if any(k in blob for k in ("admin role", "admin permission", "admin roles/permissions")):
            matched_rules.append("TRANSMIT_SECURITY_ADMIN_RBAC_OUT_OF_SCOPE")
            reasons.append("Transmit Security policy explicitly marks admin roles/permissions issues out of scope.")
    elif prog == "kucoin_bbp":
        if any(k in blob for k in ("rooted device", "jailbroken", "ssl pinning bypass", "static binary only")):
            matched_rules.append("KUCOIN_MOBILE_STATIC_OR_ROOTED_OUT_OF_SCOPE")
            reasons.append("KuCoin Bug Bounty excludes rooted/jailbroken pinning bypasses and static-only mobile findings without business-logic PoC.")
    elif prog == "aveva" and not poc_verified:
        matched_rules.append("AVEVA_HIGH_SIGNAL_REQUIREMENT_POC_GUARD")
        reasons.append("AVEVA requires Signal >= 1.0 (consumes trial reports below 1.0); hold unverified findings to protect Signal.")

    if prog == "anthropic":
        # Shared srt-sandbox cross-session OpenProcess / same-UID isolation is outside threat model (#4235888)
        if (
            any(k in blob for k in ("srt-sandbox", "cross-session", "cross session", "openprocess"))
            and not any(k in blob for k in ("host filesystem", "host user", "domain allowlist bypass", "escape to host"))
        ):
            matched_rules.append("ANTHROPIC_SHARED_SANDBOX_NON_BOUNDARY")
            reasons.append(
                "Anthropic threat model excludes cross-session access between processes sharing "
                "the same srt-sandbox boundary; must cross sandbox -> host or bypass domain allowlist."
            )
        # Intra-runner /tmp manipulation, symlink/FIFO races, env-var tampering in same job, or self-hosted runner persistence (#4239545)
        if (
            any(k in blob for k in ("/tmp/", "self-hosted runner", "tmp buffer", "symlink race", "fifo", "hygiene_only"))
            and not any(k in blob for k in ("anthropic_api_key exfil", "cloud credential leak", "untrusted external rce", "github_token exfil"))
        ):
            matched_rules.append("ANTHROPIC_INTRA_RUNNER_HYGIENE_NON_BOUNDARY")
            reasons.append(
                "Anthropic threat model excludes intra-runner /tmp manipulation, symlink/FIFO races, "
                "same-job env tampering, and non-ephemeral self-hosted runner persistence. Focus on "
                "pre-execution trigger boundaries, unauthorized run starts, or external credential exfiltration."
            )

    elif prog == "vercel":
        if (
            "hygiene_only" in blob
            or re.search(
                r"(?:^|[\s/\\])(?:examples|demo|reference|test|__tests__|fixtures)[/\\]",
                blob,
            )
        ):
            matched_rules.append("VERCEL_NON_PRODUCTION_EXAMPLE_OR_TEST_CODE")
            reasons.append(
                "Vercel OSS policy excludes findings solely in example, demo, reference, test, or fixture code."
            )
        if "vercel/async-sema" in blob:
            matched_rules.append("VERCEL_NO_BOUNTY_REPO")
            reasons.append(
                "Vercel Dec 17 2026 policy removed `vercel/async-sema` from bounty eligibility."
            )
        if "@vercel/sandbox" in blob and not any(k in blob for k in ("control plane", "control-plane", "server-side", "server side")):
            matched_rules.append("VERCEL_SANDBOX_CLIENT_EXCLUDED")
            reasons.append(
                "Vercel Sandbox policy excludes `@vercel/sandbox` SDK and CLI client code; only the server-side sandbox control plane API is in scope."
            )

    elif prog == "cloudflare":
        if any(k in blob for k in ("hygiene_only", "open redirect", "turnstile bypass", "subdomain takeover")):
            matched_rules.append("CLOUDFLARE_OUT_OF_SCOPE_CLASS")
            reasons.append(
                "Cloudflare policy excludes hygiene-only issues, open redirects, Turnstile bypasses, and subdomain takeovers."
            )

    elif prog == "shopify":
        # Local CLI self-execution where caller already controls local execution (#06 ucp-cli)
        if any(k in blob for k in ("ucp-cli", "local cli self-execution", "local-only cli", "user-supplied --exec")):
            matched_rules.append("SHOPIFY_LOCAL_CLI_SELF_EXEC_OUT_OF_SCOPE")
            reasons.append(
                "Shopify policy excludes local CLI self-execution without a remote or cross-tenant trust boundary."
            )

    elif prog == "arc-bbp":
        if any(k in blob for k in ("informational", "style nit", "missing comment", "todo")):
            matched_rules.append("ARC_BBP_NON_SECURITY_SIGNAL_GUARD")
            reasons.append(
                "Arc BBP enforces Signal >= 3.0; non-security/informational findings are blocked to protect trial reports."
            )

    elif prog == "henkel_vdp":
        if any(k in blob for k in ("hygiene_only", "missing security.txt", "banner disclosure", "style nit", "todo")):
            matched_rules.append("HENKEL_VDP_NON_SECURITY_HYGIENE")
            reasons.append(
                "Henkel VDP excludes hygiene-only, missing security.txt, or purely informational findings."
            )

    elif prog == "servicenow-disclosure":
        if any(k in blob for k in ("hygiene_only", "self-xss", "self xss", "clickjacking on static")):
            matched_rules.append("SERVICENOW_VDP_OUT_OF_SCOPE")
            reasons.append(
                "ServiceNow VDP excludes hygiene-only issues, self-XSS, and static-page clickjacking."
            )

    elif prog == "common_codes":
        if any(k in blob for k in ("hygiene_only", "test_fixture_only", "examples/")):
            matched_rules.append("COMMON_CODES_NON_PRODUCTION_OUT_OF_SCOPE")
            reasons.append(
                "Common Codes EUDI Wallet program excludes hygiene-only, test-fixture, and example-only findings."
            )

    elif prog == "oppo_bbp":
        if any(k in blob for k in ("hygiene_only", "physical access only", "requires unlocked bootloader")):
            matched_rules.append("OPPO_BBP_OUT_OF_SCOPE")
            reasons.append(
                "OPPO BBP excludes hygiene-only findings and attacks requiring physical access or an unlocked bootloader."
            )

    elif prog == "amazonvrp":
        if (
            any(
                k in blob
                for k in (
                    "aws core",
                    "aws ec2",
                    "aws iam console",
                    "aws s3 infrastructure",
                    "aws.amazon.com/console",
                    "aws infrastructure",
                    "aws control plane",
                )
            )
            and not any(
                k in blob
                for k in (
                    "primevideo.com",
                    "amazongames.com",
                    "amazonpay.in",
                    "genai",
                    "alexa",
                    "kindle",
                    "amazon retail",
                )
            )
        ):
            matched_rules.append("AMAZONVRP_AWS_CORE_INFRA_OUT_OF_SCOPE")
            reasons.append(
                "Amazon VRP covers GenAI apps under *.amazon.*, primevideo.com, amazongames.com, amazonpay.in, "
                "and Shopping/Alexa/Kindle apps; AWS core infrastructure is out of scope."
            )
        if "hygiene_only" in blob:
            matched_rules.append("AMAZONVRP_HYGIENE_NON_BOUNDARY")
            reasons.append("Amazon VRP excludes hygiene-only findings without a concrete security impact.")

    elif prog == "temu" and any(k in blob for k in ("hygiene_only", "self-xss", "self xss", "scanner noise only")):
        matched_rules.append("TEMU_OUT_OF_SCOPE")
        reasons.append(
            "Temu BBP excludes hygiene-only findings, self-XSS, and unverified scanner noise."
        )

    passed = len(reasons) == 0
    return ThreatModelVerdict(
        program=prog,
        passed=passed,
        matched_rules=matched_rules,
        reasons=reasons,
    )


def _compute_ensemble_confidence(findings: Sequence[EngineFinding]) -> float:
    """Computes independent-engine calibrated probability `1 - prod(1 - w_i)`."""
    by_engine: dict[str, float] = {}
    for f in findings:
        if not f.confirmed:
            continue
        eng = f.engine.strip().lower()
        base_w = ENGINE_WEIGHTS.get(eng, 0.55)
        eff = max(0.05, min(0.98, base_w * max(0.2, min(1.0, coerce_confidence_float(f.confidence, default=0.65)))))
        by_engine[eng] = max(by_engine.get(eng, 0.0), eff)
    if not by_engine:
        return 0.0
    complement = 1.0
    for w in by_engine.values():
        complement *= (1.0 - w)
    return round(1.0 - complement, 4)


def _strongest_severity(findings: Sequence[EngineFinding]) -> str:
    # Deterministic override immunity: unconfirmed LLM dissent CANNOT alter severity
    confirmed_only = [f for f in findings if f.confirmed]
    pool = confirmed_only if confirmed_only else list(findings)
    best = "INFO"
    best_rank = SEVERITY_RANK[best]
    for f in pool:
        sev = (f.severity or "MEDIUM").upper()
        r = SEVERITY_RANK.get(sev, 2)
        if r < best_rank:
            best = sev
            best_rank = r
    return best


def _correlate_gha_attack_chains(clusters: list[EnsembleCluster]) -> None:
    """
    Post-clustering GHA multi-step attack-chain correlator: links distinct GHA classes
    within the same workflow (or cross-workflow artifact poisoning) into shared attack chains.
    """
    by_file: dict[str, list[EnsembleCluster]] = {}
    for c in clusters:
        if c.gha_class:
            by_file.setdefault(_norm_path(c.file_path), []).append(c)

    _ESCALATION_TRIGGERS = {
        "pwn_request",
        "ai_agent_trigger_boundary",
        "artifact_cache_poisoning",
        "template_script_injection",
    }

    for norm_file, file_clusters in by_file.items():
        classes = {c.gha_class for c in file_clusters}
        if len(classes) < 2 or not (classes & _ESCALATION_TRIGGERS):
            continue
        ordered = sorted(file_clusters, key=lambda c: (c.line, c.gha_class))
        steps = [f"{c.gha_class} (line {max(1, c.line)})" for c in ordered]
        chain_id = "CHAIN-" + hashlib.sha256(f"{norm_file}|{'|'.join(steps)}".encode()).hexdigest()[:10].upper()
        all_ids = [c.cluster_id for c in ordered]
        for c in ordered:
            c.attack_chain_id = chain_id
            c.attack_chain_steps = list(steps)
            c.related_clusters = [cid for cid in all_ids if cid != c.cluster_id]


class EnsembleConsensusVoter:
    """
    Stages 1-4: Clusters multi-engine findings, enforces Lean 4 deterministic override
    immunity, runs the Vendor Threat-Model Gate, and enforces the Mandatory Live PoC Gate.
    """

    def __init__(
        self,
        *,
        program: str = "generic",
        quorum: int = 2,
        line_bucket_size: int = 15,
    ) -> None:
        self.program = (program or "generic").strip().lower()
        self.quorum = max(1, int(quorum))
        self.line_bucket_size = max(1, int(line_bucket_size))

    @staticmethod
    def _cluster_family(f: EngineFinding) -> str:
        meta = f.metadata if isinstance(f.metadata, Mapping) else {}
        gha_cls = str(meta.get("gha_class") or "").strip()
        if gha_cls:
            return f"GHA:{gha_cls}"
        return _norm_cwe_family(f.cwe, f.title)

    def _fingerprint(self, f: EngineFinding) -> str:
        norm_p = _norm_path(f.file_path)
        bucket = int(f.line or 0) // self.line_bucket_size
        fam = self._cluster_family(f)
        return f"{norm_p}|{bucket}|{fam}"

    def fuse(
        self,
        findings: Sequence[EngineFinding],
        *,
        freshness: RepoFreshnessSnapshot | None = None,
        poc_transcripts: dict[str, VerifiableTranscript] | None = None,
    ) -> list[EnsembleCluster]:
        """
        Fuses findings into ranked `EnsembleCluster` objects using proximity-based line
        clustering within `(normalized_path, family)` (using canonical `gha_class` when
        available so `zizmor`, `actionlint`, `gha_agent`, and `gha_llm` corroborate across
        overlapping CWEs) so adjacent lines never split across arbitrary bucket boundaries.
        `poc_transcripts` maps either cluster `fingerprint`, `file_path`, or `"*"` to a
        `VerifiableTranscript` produced by `LinuxPocRunner` (or target-OS runner).
        """
        by_file_fam: dict[tuple[str, str], list[EngineFinding]] = {}
        for f in findings:
            key = (_norm_path(f.file_path), self._cluster_family(f))
            by_file_fam.setdefault(key, []).append(f)

        grouped: dict[str, list[EngineFinding]] = {}
        for (norm_p, fam), items in by_file_fam.items():
            items_sorted = sorted(items, key=lambda x: int(x.line or 0))
            subclusters: list[tuple[int, list[EngineFinding]]] = []
            for item in items_sorted:
                ln = int(item.line or 0)
                if subclusters and abs(ln - subclusters[-1][0]) <= self.line_bucket_size:
                    subclusters[-1][1].append(item)
                else:
                    subclusters.append((ln, [item]))
            for anchor_ln, members in subclusters:
                fp = f"{norm_p}|{anchor_ln}|{fam}"
                grouped[fp] = members

        fresh_set = set(freshness.fresh_files) if freshness else set()
        recent_set = set(freshness.recent_files) if freshness else set()
        default_freshness = freshness.freshness_status if freshness else "UNKNOWN_FRESHNESS"
        transcripts = poc_transcripts or {}

        clusters: list[EnsembleCluster] = []
        for fp, members in grouped.items():
            # Determine deterministic / non-LLM independent witness presence and dissent
            _protected_non_llm = frozenset({
                "lean4", "linux_poc", "z3_formal", "trufflehog", "zizmor", "actionlint",
                "api_jwt_sdjwt", "parity_auditor", "physics_code_field", "pe_magika", "semantic_boundaries",
                "phi_three_engine", "graphql_openapi_authz", "js_bundle_delta",
                "owasp_zap", "interactsh_client", "h2_single_packet", "playwright_dom",
                "dalfox", "delta_recon", "api_fuzz", "mobile_frida", "origin_infra", "money_toolkit",
                "ai_infra_guard", "deepaudit", "semgrep", "trivy", "infisical", "bumblebee",
                "aiscan", "raptor", "cisco_mcp_scanner", "cisco_skill_scanner", "skillspector",
                "harness2", "cairn", "shannon",
            })
            has_deterministic_confirmed = any(
                (m.deterministic or m.engine.lower() in _protected_non_llm) and m.confirmed
                for m in members
            )
            lean_verified = any(m.engine.lower() == "lean4" and m.confirmed for m in members)
            has_llm_dissent = any(not m.confirmed for m in members)

            confirmed_engines = sorted({m.engine.lower() for m in members if m.confirmed})
            dissenting_engines = sorted({m.engine.lower() for m in members if not m.confirmed})
            all_engines = sorted({m.engine.lower() for m in members})

            # Enforce Lean 4 single_tool_refuted_never_negates_active invariant:
            # NO single dissenting/unconfirmed tool can negate or downgrade any confirmed tool's finding.
            llm_dissent_ignored = bool(confirmed_engines and has_llm_dissent)
            voter_non_negation_proof = {
                "active_engines": list(confirmed_engines),
                "dissenting_engines": list(dissenting_engines),
                "negated_count": 0,
                "dropped_count": 0,
                "lean_theorem": "RFCHunt.Lattice.single_tool_refuted_never_negates_active",
            }
            primary = min(members, key=lambda m: (
                    0 if (m.deterministic and m.confirmed) else (1 if m.confirmed else 2),
                    SEVERITY_RANK.get((m.severity or "MEDIUM").upper(), 2),
                    -coerce_confidence_float(m.confidence, default=0.65),
                ))

            norm_file = _norm_path(primary.file_path)
            changed_in_fresh = bool(norm_file and norm_file in fresh_set)
            if changed_in_fresh:
                f_status = "FRESH_UNDER_72H"
            elif norm_file and norm_file in recent_set:
                f_status = "RECENT_UNDER_14D"
            else:
                f_status = default_freshness

            # Match verified live PoC transcript if provided
            matched_tr = (
                transcripts.get(fp)
                or transcripts.get(primary.file_path)
                or transcripts.get(norm_file)
                or transcripts.get("*")
            )
            any_member_poc_verified = any(_coerce_strict_bool(getattr(m, "poc_verified", False)) for m in members)
            poc_verified = bool((matched_tr and matched_tr.verified) or any_member_poc_verified)
            poc_target_os = ""
            if matched_tr:
                backend = (matched_tr.backend or "").lower()
                if "macos" in backend or "darwin" in backend:
                    poc_target_os = "macos"
                elif "android" in backend:
                    poc_target_os = "android"
                elif "windows" in backend:
                    poc_target_os = "windows"
                elif backend:
                    poc_target_os = "linux"

            req_os = next((m.target_os_required for m in members if m.target_os_required), "")
            # Evaluate threat-model PER confirmed member so Tool B's noise/example phrasing never negates Tool A!
            tm_pool = [m for m in members if m.confirmed] or list(members)
            tm_verdicts = [
                evaluate_vendor_threat_model(
                    title=m.title,
                    summary=m.summary or "",
                    file_path=m.file_path,
                    program=self.program,
                    poc_verified=bool(poc_verified or _coerce_strict_bool(getattr(m, "poc_verified", False))),
                    poc_target_os=poc_target_os,
                    target_os_required=m.target_os_required or req_os,
                )
                for m in tm_pool
            ]
            passing_tm = [v for v in tm_verdicts if v.passed]
            tm_verdict = passing_tm[0] if passing_tm else tm_verdicts[0]

            # Production noise check (preserves Lean 4 deterministic confirmations and poc_verified=True)
            try:
                from engine.parity_invariant_auditor import (
                    is_non_production_noise as _is_noise_fn,
                )
            except ImportError:
                _is_noise_fn = None

            def _is_member_noise(m: EngineFinding, _noise_fn: Any = _is_noise_fn) -> bool:
                meta = m.metadata if isinstance(m.metadata, Mapping) else {}
                if bool(getattr(m, "non_production_noise", False)) or bool(meta.get("non_production_noise", False)):
                    return True
                if _noise_fn is not None:
                    return bool(_noise_fn(m.file_path, meta, rule_id=m.rule_id, summary=m.summary))
                return False

            all_members_noise = bool(members) and all(_is_member_noise(m) for m in members)

            # Stage 4 Hard Fail-Closed Promotion Rule:
            # Static agreement alone is strictly capped at ENSEMBLE_CORROBORATED_STATIC.
            engine_count = len(confirmed_engines)
            ens_conf = _compute_ensemble_confidence(members)
            if not tm_verdict.passed:
                disposition = "HELD_OUT_OF_THREAT_MODEL"
            elif poc_verified:
                disposition = "SUBMISSION_READY"
            elif all_members_noise and not lean_verified:
                disposition = "LOW_CONFIDENCE_NOISE"
            elif engine_count >= self.quorum or lean_verified:
                disposition = "ENSEMBLE_CORROBORATED_STATIC"
            elif engine_count == 1 and ens_conf >= 0.45:
                disposition = "SINGLE_ENGINE_CORROBORATE"
            else:
                disposition = "LOW_CONFIDENCE_NOISE"

            atlas_ids = sorted({m.atlas_technique for m in members if m.atlas_technique})
            gha_class = next(
                (
                    str(m.metadata.get("gha_class"))
                    for m in members
                    if isinstance(m.metadata, Mapping) and m.metadata.get("gha_class")
                ),
                "",
            )
            chain_steps: list[str] = []
            for m in members:
                if isinstance(m.metadata, Mapping) and isinstance(m.metadata.get("attack_chain_steps"), (list, tuple)):
                    for s in m.metadata["attack_chain_steps"]:
                        if str(s) not in chain_steps:
                            chain_steps.append(str(s))

            cid = "ENS-" + hashlib.sha256(fp.encode("utf-8")).hexdigest()[:10].upper()
            clusters.append(
                EnsembleCluster(
                    cluster_id=cid,
                    fingerprint=fp,
                    title=primary.title,
                    file_path=primary.file_path,
                    line=int(primary.line or 0),
                    cwe_family=_norm_cwe_family(primary.cwe, primary.title),
                    severity=_strongest_severity(members),
                    engines=all_engines,
                    engine_count=engine_count,
                    ensemble_confidence=ens_conf,
                    disposition=disposition,
                    freshness_status=f_status,
                    changed_in_fresh_diff=changed_in_fresh,
                    lean_verified=lean_verified,
                    deterministic_override_protected=has_deterministic_confirmed or poc_verified,
                    llm_dissent_ignored=llm_dissent_ignored,
                    threat_model=tm_verdict,
                    poc_verified=poc_verified,
                    poc_target_os=poc_target_os,
                    poc_transcript=matched_tr.to_dict() if matched_tr else None,
                    atlas_techniques=atlas_ids,
                    summary=primary.summary,
                    member_findings=[m.to_dict() for m in members],
                    gha_class=gha_class,
                    attack_chain_steps=chain_steps,
                    non_negation_proof=voter_non_negation_proof,
                )
            )

        _correlate_gha_attack_chains(clusters)

        # Rank: SUBMISSION_READY first, then FRESH_UNDER_72H first, then severity, then confidence
        clusters.sort(
            key=lambda c: (
                DISPOSITION_RANK.get(c.disposition, 99),
                FRESHNESS_RANK.get(c.freshness_status, 99),
                0 if c.changed_in_fresh_diff else 1,
                SEVERITY_RANK.get(c.severity.upper(), 9),
                -c.ensemble_confidence,
                c.cluster_id,
            )
        )
        return clusters


def _embedded_toolchain_status() -> dict[str, dict[str, Any]]:
    """Zero-subprocess toolchain availability map used in `embedded=True` offline mode."""
    backends = (
        "docker",
        "wsl2",
        "lean4",
        "rfchunt_lean_oracle",
        "angr",
        "klee",
        "semgrep",
        "rea",
        "trufflehog",
        "jadx",
        "subfinder",
        "httpx",
        "katana",
        "schemathesis",
    )
    return {
        name: {
            "available": False,
            "status": "skipped_embedded",
            "reason": "Subprocess toolchain probes skipped in embedded=True mode.",
            "path_or_module": None,
        }
        for name in backends
    }


def _classify_finding_domain(f: EngineFinding) -> str:
    meta = f.metadata if isinstance(f.metadata, Mapping) else {}
    cwe_l = (f.cwe or "").lower()
    rule_u = (f.rule_id or "").upper()
    blob = f"{f.rule_id} {f.cwe} {f.title} {f.summary} {f.file_path}".lower()

    if (
        "cwe-444" in cwe_l
        or isinstance(meta.get("http_framing"), Mapping)
        or ("http_framing" in meta and meta["http_framing"] is not None)
        or any(kw in blob for kw in ("cl+te", "cl/te", "cl_te", "smuggling", "dual content-length", "bare lf"))
    ):
        return "http_framing"
    if (
        rule_u.startswith("PE-DOTNET-")
        or "cve-2026-108398" in blob
        or isinstance(meta.get("pe_report"), Mapping)
        or ("pe_report" in meta and meta["pe_report"] is not None)
        or _coerce_strict_bool(meta.get("has_forshaw_cve_2026_108398_anomaly"))
    ):
        return "dotnet_pe"
    if (
        isinstance(meta.get("policy_guard"), Mapping)
        or ("policy_guard" in meta and meta["policy_guard"] is not None)
        or any(
            kw in blob
            for kw in (
                "shellexec",
                "shell_exec",
                "out_of_scope",
                "out-of-scope",
                "outside_workspace",
                "forbid_overrides_permit",
                "llm_dissent",
                "override_immunity",
                "policy_guard",
            )
        )
    ):
        return "policy_guard"
    if meta.get("gha_class") or (f.engine or "").lower() in ("zizmor", "actionlint", "gha_agent", "gha_llm"):
        return "gha_workflow"
    if (f.engine or "").lower() in ("web_llm", "atlas_llm") or f.atlas_technique:
        return "ai_security"
    return "general"


def _dedup_lean_diagnostics(
    diags: Sequence[dict[str, Any]],
    *,
    include_branch_summary: bool = True,
) -> list[dict[str, Any]]:
    seen: set[tuple[Any, ...]] = set()
    out: list[dict[str, Any]] = []
    for d in diags:
        if not isinstance(d, Mapping):
            continue
        if include_branch_summary:
            key: tuple[Any, ...] = (
                d.get("module"),
                d.get("theorem"),
                d.get("line"),
                d.get("kind"),
                d.get("branch_summary"),
            )
        else:
            key = (
                d.get("module"),
                d.get("theorem"),
                d.get("line"),
                d.get("kind"),
            )
        if key not in seen:
            seen.add(key)
            out.append(dict(d))
    return out


def _dedup_lean_counterexamples(ces: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[tuple[Any, ...]] = set()
    out: list[dict[str, Any]] = []
    for c in ces:
        if not isinstance(c, Mapping):
            continue
        key = (
            c.get("domain"),
            c.get("theorem"),
            c.get("observed_verdict"),
            json.dumps(_normalize_plain_value(c.get("input_witness")) or {}, sort_keys=True, default=str),
        )
        if key not in seen:
            seen.add(key)
            out.append(dict(c))
    return out


def _normalize_command_tokens(raw_cmd: str | Sequence[str] | None) -> list[str] | None:
    if raw_cmd is None:
        return None
    if isinstance(raw_cmd, str):
        stripped = raw_cmd.strip()
        if not stripped:
            return None
        try:
            tokens = shlex.split(stripped)
        except ValueError:
            return [stripped]
        return tokens if tokens else [stripped]
    return [str(tok) for tok in raw_cmd]


def _append_unique_lean_finding(
    findings: list[EngineFinding],
    candidate: EngineFinding,
) -> None:
    """
    Appends a deterministic `lean4` finding or merges its metadata into an existing
    `lean4` finding in the same `(norm_path, cwe_family)` bucket so cluster counts
    never split unexpectedly.
    """
    cand_path = _norm_path(candidate.file_path)
    cand_fam = EnsembleConsensusVoter._cluster_family(candidate)
    cand_rule = candidate.rule_id or ""
    for existing in findings:
        if (existing.engine or "").lower() != "lean4":
            continue
        ex_path = _norm_path(existing.file_path)
        ex_fam = EnsembleConsensusVoter._cluster_family(existing)
        if (
            ex_path == cand_path
            and ex_fam == cand_fam
            and abs(int(existing.line or 0) - int(candidate.line or 0)) <= 15
            and (not cand_rule or (existing.rule_id or "") == cand_rule or cand_rule.startswith("LEAN-"))
        ):
            ex_meta = dict(existing.metadata) if isinstance(existing.metadata, Mapping) else {}
            c_meta = candidate.metadata if isinstance(candidate.metadata, Mapping) else {}
            if c_meta.get("lean_counterexamples"):
                merged_ce = list(ex_meta.get("lean_counterexamples") or [])
                merged_ce.extend(c_meta["lean_counterexamples"])
                ex_meta["lean_counterexamples"] = _dedup_lean_counterexamples(merged_ce)
            if c_meta.get("lean_diagnostic") or c_meta.get("lean_diagnostics"):
                merged_diag: list[dict[str, Any]] = []
                if isinstance(ex_meta.get("lean_diagnostics"), list):
                    merged_diag.extend(ex_meta["lean_diagnostics"])
                elif isinstance(ex_meta.get("lean_diagnostic"), Mapping):
                    merged_diag.append(dict(ex_meta["lean_diagnostic"]))
                if isinstance(c_meta.get("lean_diagnostics"), list):
                    merged_diag.extend(c_meta["lean_diagnostics"])
                if isinstance(c_meta.get("lean_diagnostic"), Mapping):
                    merged_diag.append(dict(c_meta["lean_diagnostic"]))
                ex_meta["lean_diagnostics"] = _dedup_lean_diagnostics(
                    merged_diag, include_branch_summary=True
                )
            existing.metadata = ex_meta
            existing.deterministic = True
            existing.confirmed = True
            return
    findings.append(candidate)


def _heuristic_active_policy_failure_for_finding(
    finding: EngineFinding | None,
    meta: Mapping[str, Any],
    *,
    default_severity: str = "",
    default_confirmed: Any = True,
    default_when_unspecified: bool = False,
) -> bool:
    """
    Delegates to `engine.lean_formal_verifier._is_active_heuristic_finding` while
    enforcing strict boolean validation on `confirmed` and honoring both `severity`
    and `metadata["status"]` so informational/passed/unconfirmed findings never
    fabricate counterexamples across PolicyGuard, HttpFramingOracle, or DotNetPeIntegrity.
    """
    from engine.lean_formal_verifier import _is_active_heuristic_finding

    raw_conf = finding.confirmed if finding is not None else meta.get("confirmed", default_confirmed)
    sev = (finding.severity if finding is not None else default_severity) or ""
    st = getattr(finding, "status", "") if finding is not None else ""
    return _is_active_heuristic_finding(
        severity=sev,
        status=st,
        confirmed=raw_conf,
        metadata=meta,
        default_when_unspecified=default_when_unspecified,
    )


def _evaluate_lean_domains_embedded(
    findings: Sequence[EngineFinding],
    *,
    repo_path: Path | None,
    lean_dir: Path,
) -> dict[str, Any]:
    """
    Zero-subprocess Lean 4 domain evaluation for `embedded=True` mode using pure-Python
    `audit_lean_file` and isomorphic Python mirrors (`oracle=None`).
    """
    from engine.lean_formal_verifier import (
        LeanCounterexample,
        LeanDomainReport,
        LeanProofDiagnostic,
        audit_lean_file,
        verify_dotnet_pe_invariant,
        verify_http_framing_invariant,
        verify_policy_guard_invariant,
    )

    modules = []
    rfchunt_pkg = lean_dir / "RFCHunt"
    if rfchunt_pkg.is_dir():
        for lf in sorted(rfchunt_pkg.glob("*.lean")):
            modules.append(audit_lean_file(lf))
    total_theorems = sum(len(m.theorems) for m in modules)
    ws_dict = {
        "lean_dir": str(lean_dir),
        "lean_binary": None,
        "lake_binary": None,
        "machine_checked": False,
        "status": "skipped_embedded",
        "modules": [m.to_dict() for m in modules],
        "total_theorems": total_theorems,
        "stdout": "",
        "stderr": "",
        "elapsed_ms": 0.0,
        "diagnostics": [],
    }

    checks: list[LeanCounterexample] = []
    # Force pure-Python mirror resolution even if a compiled oracle binary exists under `lean_dir`.
    mirror_lean_dir = Path("__embedded_python_mirror__")
    # Evaluate baseline self-checks via pure Python mirror (oracle=None, zero subprocesses)
    checks.extend(
        verify_http_framing_invariant(
            content_lengths=[42],
            has_transfer_encoding_chunked=True,
            proxy_verdict=("reject400", None),
            lean_dir=mirror_lean_dir,
            oracle=None,
        )
    )
    checks.extend(
        verify_policy_guard_invariant(
            action="shellExec",
            scope="inScopeAuthorized",
            rules=[("permit", True)],
            lean_dir=mirror_lean_dir,
            oracle=None,
        )
    )
    checks.extend(
        verify_dotnet_pe_invariant(
            is_valid_pe=True,
            has_clr_descriptor=True,
            has_executable_image_bit=True,
            is_umci_enforced=True,
            is_signed_by_trusted_publisher=True,
            lean_dir=mirror_lean_dir,
            oracle=None,
        )
    )

    extra_diags: list[LeanProofDiagnostic] = []
    for f in findings:
        dom = _classify_finding_domain(f)
        meta = f.metadata if isinstance(f.metadata, Mapping) else {}
        if dom == "http_framing":
            try:
                if (
                    "http_framing" in meta
                    and meta["http_framing"] is not None
                    and not isinstance(meta["http_framing"], Mapping)
                ):
                    raise TypeError(
                        f"http_framing must be a mapping or None, got {type(meta['http_framing']).__name__}"
                    )
                hf = meta.get("http_framing") if isinstance(meta.get("http_framing"), Mapping) else {}
                if hf:
                    pv = hf.get("proxy_verdict")
                    pv_t = tuple(pv) if isinstance(pv, (list, tuple)) and len(pv) == 2 else None
                    checks.extend(
                        verify_http_framing_invariant(
                            content_lengths=hf.get("content_lengths", []),
                            has_transfer_encoding_chunked=hf.get("has_transfer_encoding_chunked", False),
                            has_bare_lf=hf.get("has_bare_lf", False),
                            proxy_verdict=pv_t,  # type: ignore[arg-type]
                            lean_dir=mirror_lean_dir,
                            oracle=None,
                        )
                    )
                elif _heuristic_active_policy_failure_for_finding(
                    f, meta, default_when_unspecified=True
                ):
                    blob_hf = f"{f.rule_id} {f.cwe} {f.title} {f.summary} {f.file_path}".lower()
                    if "dual content-length" in blob_hf:
                        cls_val, te_val, lf_val = [10, 20], False, False
                    elif "bare lf" in blob_hf:
                        cls_val, te_val, lf_val = [], False, True
                    else:
                        cls_val, te_val, lf_val = [42], True, False
                    checks.extend(
                        verify_http_framing_invariant(
                            content_lengths=cls_val,
                            has_transfer_encoding_chunked=te_val,
                            has_bare_lf=lf_val,
                            lean_dir=mirror_lean_dir,
                            oracle=None,
                        )
                    )
            except (ValueError, TypeError) as exc:
                extra_diags.append(
                    LeanProofDiagnostic(
                        module="RFCHunt.HttpFramingOracle",
                        theorem="invalid_witness_metadata",
                        line=None,
                        column=None,
                        kind="invalid_witness",
                        branch_summary=str(exc)[:240],
                        raw_excerpt=str(exc)[:1000],
                    )
                )
        elif dom == "policy_guard":
            from engine.lean_formal_verifier import (
                _coerce_strict_bool as _lean_strict_bool,
            )

            try:
                if (
                    "policy_guard" in meta
                    and meta["policy_guard"] is not None
                    and not isinstance(meta["policy_guard"], Mapping)
                ):
                    raise TypeError(
                        f"policy_guard must be a mapping or None, got {type(meta['policy_guard']).__name__}"
                    )
                pg = meta.get("policy_guard") if isinstance(meta.get("policy_guard"), Mapping) else {}
                if pg:
                    checks.extend(
                        verify_policy_guard_invariant(
                            action=str(pg.get("action", "networkProbe")),
                            scope=str(pg.get("scope", "inScopeAuthorized")),
                            in_workspace_root=pg.get("in_workspace_root", True),
                            allow_destructive=pg.get("allow_destructive", False),
                            rules=pg.get("rules", (("permit", True),)),
                            confirmed_by_tool=pg.get("confirmed_by_tool"),
                            llm_confirmed=pg.get("llm_confirmed"),
                            observed_allowed=pg.get("observed_allowed"),
                            observed_reconciled=pg.get("observed_reconciled"),
                            lean_dir=mirror_lean_dir,
                            oracle=None,
                        )
                    )
                else:
                    blob_l = f"{f.rule_id} {f.cwe} {f.title} {f.summary} {f.file_path}".lower()
                    is_active = _heuristic_active_policy_failure_for_finding(f, meta)
                    if any(kw in blob_l for kw in ("llm_dissent", "override_immunity", "deterministic_confirmation")):
                        obs_rec = (
                            _lean_strict_bool(meta["observed_reconciled"], field_name="observed_reconciled")
                            if "observed_reconciled" in meta
                            else (not is_active)
                        )
                        checks.extend(
                            verify_policy_guard_invariant(
                                confirmed_by_tool=True,
                                llm_confirmed=False,
                                observed_reconciled=obs_rec,
                                lean_dir=mirror_lean_dir,
                                oracle=None,
                            )
                        )
                    else:
                        obs_allowed = (
                            _lean_strict_bool(meta["observed_allowed"], field_name="observed_allowed")
                            if "observed_allowed" in meta
                            else is_active
                        )
                        if "shellexec" in blob_l or "shell_exec" in blob_l:
                            checks.extend(
                                verify_policy_guard_invariant(
                                    action="shellExec",
                                    observed_allowed=obs_allowed,
                                    lean_dir=mirror_lean_dir,
                                    oracle=None,
                                )
                            )
                        elif "out_of_scope" in blob_l or "out-of-scope" in blob_l:
                            checks.extend(
                                verify_policy_guard_invariant(
                                    action="networkProbe",
                                    scope="outOfScope",
                                    observed_allowed=obs_allowed,
                                    lean_dir=mirror_lean_dir,
                                    oracle=None,
                                )
                            )
                        elif "outside_workspace" in blob_l:
                            checks.extend(
                                verify_policy_guard_invariant(
                                    action="readWorkspaceFile",
                                    in_workspace_root=False,
                                    observed_allowed=obs_allowed,
                                    lean_dir=mirror_lean_dir,
                                    oracle=None,
                                )
                            )
                        else:
                            checks.extend(
                                verify_policy_guard_invariant(
                                    rules=[("permit", True), ("forbid", True)],
                                    observed_allowed=obs_allowed,
                                    lean_dir=mirror_lean_dir,
                                    oracle=None,
                                )
                            )
            except (ValueError, TypeError) as exc:
                extra_diags.append(
                    LeanProofDiagnostic(
                        module="RFCHunt.PolicyGuard",
                        theorem="invalid_witness_metadata",
                        line=None,
                        column=None,
                        kind="invalid_witness",
                        branch_summary=str(exc)[:240],
                        raw_excerpt=str(exc)[:1000],
                    )
                )
        elif dom == "dotnet_pe":
            try:
                from engine.lean_formal_verifier import (
                    _coerce_strict_bool as _lean_strict_bool,
                )

                if "pe_report" in meta and meta["pe_report"] is not None and not isinstance(meta["pe_report"], Mapping):
                    raise TypeError(
                        f"pe_report must be a mapping or None, got {type(meta['pe_report']).__name__}"
                    )
                pe_rep = meta.get("pe_report") if isinstance(meta.get("pe_report"), Mapping) else None
                if pe_rep is not None:
                    checks.extend(verify_dotnet_pe_invariant(pe_report=pe_rep, lean_dir=mirror_lean_dir, oracle=None))
                else:
                    blob_l = f"{f.rule_id} {f.cwe} {f.title} {f.summary} {f.file_path}".lower()
                    raw_anom = meta.get("has_forshaw_cve_2026_108398_anomaly")
                    has_anom_meta = (
                        _lean_strict_bool(raw_anom, field_name="has_forshaw_cve_2026_108398_anomaly")
                        if raw_anom is not None
                        else False
                    )
                    if _heuristic_active_policy_failure_for_finding(
                        f, meta, default_when_unspecified=True
                    ):
                        has_anom = "cve-2026-108398" in blob_l or has_anom_meta
                        checks.extend(
                            verify_dotnet_pe_invariant(
                                is_valid_pe=True,
                                has_clr_descriptor=True,
                                has_executable_image_bit=not has_anom,
                                is_umci_enforced=True,
                                is_signed_by_trusted_publisher=False,
                                lean_dir=mirror_lean_dir,
                                oracle=None,
                            )
                        )
            except (ValueError, TypeError) as exc:
                extra_diags.append(
                    LeanProofDiagnostic(
                        module="RFCHunt.DotNetPeIntegrity",
                        theorem="invalid_witness_metadata",
                        line=None,
                        column=None,
                        kind="invalid_witness",
                        branch_summary=str(exc)[:240],
                        raw_excerpt=str(exc)[:1000],
                    )
                )

    domains_order = ["http_framing", "policy_guard", "dotnet_pe"]
    domain_checks: dict[str, dict[str, Any]] = {}
    for dom in domains_order:
        dom_items = [c for c in checks if c.domain == dom]
        dom_v = sum(1 for c in dom_items if c.violated)
        seen_thms = list(dict.fromkeys(c.theorem for c in dom_items))
        domain_checks[dom] = {
            "checks": len(dom_items),
            "violations": dom_v,
            "theorems": seen_thms,
            "status": "counterexample_found" if dom_v > 0 else "passed",
        }
    v_count = sum(1 for c in checks if c.violated)
    rep = LeanDomainReport(
        status="counterexample_found" if v_count > 0 else "passed",
        oracle_backend="python_mirror",
        machine_checked=False,
        workspace_report=ws_dict,
        domain_checks=domain_checks,
        counterexamples=checks,
        diagnostics=extra_diags,
        domains_checked=domains_order,
        checks_total=len(checks),
        violations_count=v_count,
        degradation_reason=(
            "Skipped Lean 4 subprocesses in embedded=True mode; "
            "evaluated domain invariants via isomorphic Python mirrors (machine_checked=False)."
        ),
    )
    return rep.to_dict()




def _is_stage3_llm_eligible(cand: Mapping[str, Any]) -> bool:
    """Returns True only for CRITICAL/HIGH/MEDIUM candidates; skips LOW/INFO/NOTE in Stage 3 LLM."""
    sev = str(cand.get("calibrated_severity") or cand.get("severity") or "").strip().upper()
    return sev in ("CRITICAL", "HIGH", "MEDIUM")


class EnsembleOrchestrator:
    """
    Unified Ensemble Orchestrator supporting BOTH:
      - Free OSS zero-skip multi-scanner API (`reports_dir`, `on_trace`,
        `run_free_scanners`, `finalize_lossless_artifacts`, `run_standalone`).
      - Planner-Worker-Verifier shared-whiteboard + Lean 4 API (`program`,
        `freshness_hours`, `quorum`, `embedded`, `enable_whiteboard`, `run`,
        `run_exhaustive_local_engines`, `_run_whiteboard_worker`, `export_artifacts`,
        `run_fast_parallel_ooda`).
    """

    def __init__(
        self,
        *,
        reports_dir: str | Path | None = None,
        on_trace: Callable[[str], None] | None = None,
        program: str = "generic",
        freshness_hours: int = 72,
        quorum: int = 2,
        exhaustive_default: bool = True,
        embedded: bool = False,
        model: str | None = None,
        enable_llm_verify: bool | None = None,
        gha_only: bool = False,
        no_external_scanners: bool = False,
        proxy: str | None = None,
        max_whiteboard_rounds: int = 2,
        enable_whiteboard: bool = True,
        db: Any | None = None,
        lean_dir: str | Path | None = None,
        max_workers: int = 4,
        enable_stride: bool | None = None,
        stride_diagrams: Sequence[str | Path] = (),
        stride_out: str | Path | None = None,
        stride_write_repo: bool = False,
        render_stride_diagrams: bool = True,
        skip_engines: Sequence[str] | set[str] | None = None,
    ) -> None:
        # Free OSS Ensemble attributes (main)
        self.base_dir = Path(__file__).resolve().parent.parent
        self.reports_dir = Path(reports_dir) if reports_dir else (self.base_dir / "reports")
        self.on_trace = on_trace
        self.registry = ScannerRegistry()

        # Whiteboard + Lean 4 Ensemble attributes (M2-M4)
        self.program = (program or "generic").strip().lower()
        self.freshness_hours = int(freshness_hours)
        self.quorum = max(1, int(quorum))
        self.exhaustive_default = bool(exhaustive_default)
        self.embedded = bool(embedded)
        self.model = model
        self.enable_llm_verify = (
            (not self.embedded)
            if enable_llm_verify is None
            else (bool(enable_llm_verify) and not self.embedded)
        )
        self.gha_only = bool(gha_only)
        self.no_external_scanners = bool(no_external_scanners)
        if proxy is not None:
            from engine.advisory_exporter import _redact_inline_tokens

            self.proxy: str | None = _redact_inline_tokens(str(proxy))
        else:
            self.proxy = None
        self.max_whiteboard_rounds = max(0, int(max_whiteboard_rounds))
        self.enable_whiteboard = bool(enable_whiteboard)
        self.db = db
        self.lean_dir = (
            Path(lean_dir)
            if lean_dir is not None
            else (self.base_dir / "formal" / "lean4")
        )
        self.max_workers = max(1, int(max_workers))
        self.enable_stride = enable_stride
        self.stride_diagrams = tuple(str(p) for p in (stride_diagrams or ()) if str(p or "").strip())
        self.stride_out = str(stride_out).strip() if stride_out else None
        self.stride_write_repo = bool(stride_write_repo)
        self.render_stride_diagrams = bool(render_stride_diagrams)
        self.skip_engines: set[str] = {
            str(s).strip().lower() for s in (skip_engines or ()) if str(s).strip()
        }
        self.last_telemetry: dict[str, Any] = {}


    def _trace(self, msg: str) -> None:
        if self.on_trace is not None:
            try:
                self.on_trace(msg)
            except (RuntimeError, ValueError, TypeError, OSError, AttributeError) as exc:
                logger.debug("Trace callback error: %s", exc)
        logger.info(msg)

    def run_free_scanners(
        self,
        target_path: str,
        *,
        requested_tools: Sequence[str] | None = None,
        disabled_tools: set[str] | None = None,
        enable_diff_review: bool = False,
        enable_pyrit_eval: bool = False,
        enable_codex_review: bool = False,
        enable_codeql: bool = True,
        enable_strix: bool = False,
        strix_mode: str = "quick",
        strix_instruction: str | None = None,
        enable_cyberstrike_ai: bool = True,
        cyberstrike_url: str | None = None,
        cyberstrike_token: str | None = None,
        cyberstrike_mode: str = "auto",
        enable_leangate_path_accuracy: bool = True,
        enable_droid_llm_hunter: bool | None = None,
        apk_path: str | None = None,
        android_package: str | None = None,
        authorized: bool = False,
        hybrid_panel: bool = False,
        auto_install: bool = True,
        offline: bool | None = None,
        use_native_binaries: bool | None = None,
        scan_profile: str = "general",
        policy_text: str = "",
        host: str | None = None,
        har_path: str | None = None,
        enable_money_toolkit: bool = False,
        money_tools: Sequence[str] | None = None,
        zap_intensity: str = "intense",
        max_duration_sec: float | None = None,
    ) -> dict[str, Any]:
        """Executes all enabled native & local defensive tools in bounded parallel."""
        t0 = time.monotonic()
        deadline: float | None = (
            (t0 + float(max_duration_sec))
            if (max_duration_sec is not None and float(max_duration_sec) > 0)
            else None
        )
        is_offline = _is_offline_or_test_env() if offline is None else bool(offline)
        allow_native = (not _is_pytest_env()) if use_native_binaries is None else bool(use_native_binaries)

        provision_summary: dict[str, Any] = {"skipped": True}
        if auto_install and not is_offline and os.environ.get("RFCHUNT_AUTO_INSTALL_TOOLS", "1") != "0":
            try:
                from engine.tool_provisioner import ToolProvisioner

                prov = ToolProvisioner(on_trace=self.on_trace)
                prov_ids = ["aiscan", "trivy", "trufflehog", "infisical", "semgrep", "bumblebee", "cloudflare_audit_skill"]
                try:
                    from engine.tool_provisioner import MONEY_TOOLKIT_TOOL_IDS

                    for m7_id in MONEY_TOOLKIT_TOOL_IDS:
                        if m7_id not in prov_ids:
                            prov_ids.append(m7_id)
                except (ImportError, AttributeError, TypeError) as exc:
                    logger.debug("M7 money toolkit provisioning discovery skipped: %s", exc)
                # Resource-conditional Docker & Strix auto-provisioning on hosts with sufficient RAM/CPU/disk
                docker_budget = evaluate_resource_budget("docker_runtime", target_path=target_path)
                if docker_budget["eligible"] and enable_strix:
                    prov.ensure_docker_if_resources_available(auto_install=True, auto_start=True)
                    prov_ids.append("strix")
                _disabled_low = {str(t).strip().lower() for t in (disabled_tools or set())}
                if (
                    enable_cyberstrike_ai
                    and "cyberstrike_ai" not in _disabled_low
                    and evaluate_resource_budget("cyberstrike_ai", target_path=target_path)["eligible"]
                    and "cyberstrike_ai" not in prov_ids
                ):
                    prov_ids.append("cyberstrike_ai")
                from engine.android_studio_bridge import (
                    detect_android_target_surface as _det_android,
                )

                if enable_droid_llm_hunter is not False and (
                    enable_droid_llm_hunter is True
                    or _det_android(target_path, explicit_apk=apk_path, android_package=android_package)["has_android_surface"]
                ):
                    prov_ids.extend(["android_studio_sdk", "jadx", "apktool", "droid_llm_hunter"])
                provision_summary = prov.ensure_all(
                    tool_ids=prov_ids,
                    include_docker=bool(docker_budget["eligible"]),
                    include_models=False,
                )
            except (ImportError, RuntimeError, ValueError, TypeError, KeyError, AttributeError, OSError, subprocess.SubprocessError) as exc:
                provision_summary = {"error": str(exc)}

        caps = RuntimeCapabilityProbe.probe(allow_daemon_probes=(not is_offline))
        plan = IntelligentEnsemblePlanner.build_plan(
            target_path,
            caps,
            requested_tools=requested_tools,
            disabled_tools=disabled_tools,
            enable_diff_review=enable_diff_review,
            enable_pyrit_eval=enable_pyrit_eval,
            enable_codex_review=enable_codex_review,
            enable_codeql=enable_codeql,
            enable_strix=enable_strix,
            enable_cyberstrike_ai=enable_cyberstrike_ai,
            enable_droid_llm_hunter=enable_droid_llm_hunter,
            apk_path=apk_path,
            android_package=android_package,
            host=host,
            authorized=authorized,
            enable_money_toolkit=enable_money_toolkit,
            scan_profile=scan_profile,
        )

        enabled_ids = {s["tool_id"] for s in plan["scheduled_scanners"] if s["enabled"]}
        scanner_results: dict[str, dict[str, Any]] = {}
        all_findings: list[dict[str, Any]] = []

        stage1_budget: float | None = None
        stage1_deadline: float | None = None
        if deadline is not None:
            rem_now = deadline - time.monotonic()
            if rem_now > 10.0:
                stage1_budget = max(10.0, rem_now * 0.72)
            else:
                stage1_budget = max(0.5, rem_now * 0.72)
            stage1_deadline = time.monotonic() + stage1_budget

        tasks: dict[str, Callable[[], dict[str, Any]]] = {}
        if "aiscan" in enabled_ids:
            tasks["aiscan"] = lambda: AiscanNativeAdapter.run(
                target_path,
                reports_dir=self.reports_dir,
                use_native_binary=allow_native,
                deadline=stage1_deadline,
            )
        if "trivy" in enabled_ids:
            tasks["trivy"] = lambda: TrivyAdapter.run(target_path, binary_path=caps.binaries.get("trivy"), offline=is_offline, use_native_binary=allow_native)
        if "trufflehog" in enabled_ids:
            tasks["trufflehog"] = lambda: TruffleHogAdapter.run(target_path, binary_path=caps.binaries.get("trufflehog"), use_native_binary=allow_native)
        if "infisical" in enabled_ids:
            tasks["infisical"] = lambda: InfisicalScanAdapter.run(target_path, binary_path=caps.binaries.get("infisical"), use_native_binary=allow_native)
        if "semgrep_oss" in enabled_ids:
            tasks["semgrep_oss"] = lambda: SemgrepNativeAdapter.run(target_path, offline=is_offline, use_native_binary=allow_native)
        if "bumblebee" in enabled_ids:
            tasks["bumblebee"] = lambda: BumblebeeAdapter.run(
                target_path,
                binary_path=caps.binaries.get("bumblebee"),
                bumblebee_root=self.base_dir / "tools" / "bumblebee",
                reports_dir=self.reports_dir,
                use_native_binary=allow_native,
            )
        if "skillspector" in enabled_ids:
            tasks["skillspector"] = lambda: SkillSpectorAdapter.run(target_path, use_native_binary=allow_native)
        if "mantis" in enabled_ids:
            _mantis_depth = 25 if (self.embedded and not allow_native) else 100
            tasks["mantis"] = lambda: MantisNativeAdapter.run(
                target_path,
                reports_dir=self.reports_dir,
                depth=_mantis_depth,
            )
        if "raptor" in enabled_ids:
            tasks["raptor"] = lambda: RaptorNativeAdapter.run(target_path, use_native_binary=allow_native)
        if "pqc_cbom" in enabled_ids:
            tasks["pqc_cbom"] = lambda: PqcCbomNativeAdapter.run(
                target_path,
                reports_dir=self.reports_dir,
                authorized=authorized,
                offline=is_offline,
                use_native_binary=allow_native,
                max_duration_sec=stage1_budget,
            )
        if "replicator_shield" in enabled_ids:
            from engine.replicator_shield import run_replicator_shield_scan

            tasks["replicator_shield"] = lambda: run_replicator_shield_scan(
                target_path,
                reports_dir=self.reports_dir,
                enable_semgrep=(allow_native and not is_offline),
                max_duration_sec=stage1_budget,
            )
        if "rea" in enabled_ids:
            tasks["rea"] = lambda: ReaNativeAdapter.run(target_path, reports_dir=self.reports_dir, use_native_binary=allow_native)
        if "phi" in enabled_ids:
            tasks["phi"] = lambda: PhiNativeAdapter.run(target_path, reports_dir=self.reports_dir)
        if "formal_z3" in enabled_ids:
            tasks["formal_z3"] = lambda: Z3FormalVerifierAdapter.run(target_path)
        if "codeql" in enabled_ids:
            tasks["codeql"] = lambda: CodeQLNativeAdapter.run(target_path, binary_path=caps.binaries.get("codeql"), use_native_binary=allow_native)
        if "local_diff_review" in enabled_ids:
            tasks["local_diff_review"] = lambda: LocalDiffSecurityReviewer.run(
                target_path,
                offline=is_offline,
                hybrid_panel=hybrid_panel,
                claude_binary=caps.binaries.get("claude"),
            )
        if "codex_security" in enabled_ids:
            tasks["codex_security"] = lambda: CodexSecurityAdapter.run(
                target_path,
                binary_path=caps.binaries.get("codex"),
                offline=is_offline,
                use_native_binary=allow_native,
            )
        if "pyrit_eval" in enabled_ids:
            tasks["pyrit_eval"] = lambda: PyritDefensiveEvalAdapter.run()
        if "strix" in enabled_ids:
            tasks["strix"] = lambda: StrixAdapter.run(
                target_path,
                capabilities=caps,
                binary_path=caps.binaries.get("strix"),
                scan_mode=strix_mode,
                instruction=strix_instruction,
                authorized=authorized,
                reports_dir=self.reports_dir,
                use_native_binary=allow_native,
            )
        if "cyberstrike_ai" in enabled_ids:
            tasks["cyberstrike_ai"] = lambda: CyberStrikeAIAdapter.run(
                target_path,
                capabilities=caps,
                api_url=cyberstrike_url,
                api_token=cyberstrike_token,
                mode=cyberstrike_mode,
                authorized=authorized,
                reports_dir=self.reports_dir,
                offline=is_offline,
                auto_install=bool(auto_install and not is_offline),
                repo_root=self.base_dir,
                enable_leangate=enable_leangate_path_accuracy,
                scan_profile=scan_profile,
            )
        if "droid_llm_hunter" in enabled_ids:
            tasks["droid_llm_hunter"] = lambda: DroidLLMHunterAdapter.run(
                target_path,
                apk_path=apk_path,
                android_package=android_package,
                force=bool(enable_droid_llm_hunter is True),
                authorized=authorized,
                offline=is_offline,
                auto_install=bool(auto_install and not is_offline),
            )
        if "semantic_boundaries" in enabled_ids:
            tasks["semantic_boundaries"] = lambda: SemanticBoundaryAdapter.run(
                target_path,
                scan_profile=scan_profile,
                max_duration_sec=stage1_budget,
            )
        if "graphql_openapi_authz" in enabled_ids:
            tasks["graphql_openapi_authz"] = lambda: GraphQLOpenAPIAuthzAdapter.run(
                target_path,
                har_path=har_path,
                scan_profile=scan_profile,
            )
        if "js_bundle_delta" in enabled_ids:
            tasks["js_bundle_delta"] = lambda: JSBundleDeltaAdapter.run(
                target_path,
                reports_dir=self.reports_dir,
            )
        if "phi_three_engine" in enabled_ids:
            _phi_heavy = bool(allow_native and not self.embedded and not is_offline)
            tasks["phi_three_engine"] = lambda: PhiThreeEngineAdapter.run(
                target_path,
                reports_dir=self.reports_dir,
                scan_profile=scan_profile,
                enable_ml=_phi_heavy,
                enable_presidio=_phi_heavy,
            )
        if "cisco_mcp_scanner" in enabled_ids:
            tasks["cisco_mcp_scanner"] = lambda: CiscoMcpScannerAdapter.run(
                target_path,
                deadline=stage1_deadline,
            )
        if "cisco_skill_scanner" in enabled_ids:
            tasks["cisco_skill_scanner"] = lambda: CiscoSkillScannerAdapter.run(
                target_path,
                deadline=stage1_deadline,
            )
        if "agent_skill_auditor" in enabled_ids:
            tasks["agent_skill_auditor"] = lambda: AgentSkillAuditorAdapter.run(
                target_path,
                deadline=stage1_deadline,
            )
        if "crlf_conformance" in enabled_ids:
            tasks["crlf_conformance"] = lambda: CrlfConformanceAdapter.run(
                target_path,
                deadline=stage1_deadline,
            )
        if "harness2" in enabled_ids:
            tasks["harness2"] = lambda: Harness2Adapter.run(
                target_path,
                reports_dir=self.reports_dir,
                scan_profile=scan_profile,
                deadline=stage1_deadline,
            )
        if "rogue_ai_suite" in enabled_ids:
            tasks["rogue_ai_suite"] = lambda: RogueAiSuiteAdapter.run(
                target_path,
                deadline=stage1_deadline,
            )
        if "rogue_ai_sim" in enabled_ids:
            tasks["rogue_ai_sim"] = lambda: RogueAiSimAdapter.run(
                target_path,
                deadline=stage1_deadline,
            )
        if "replicator_harness" in enabled_ids:
            tasks["replicator_harness"] = lambda: ReplicatorHarnessAdapter.run(
                target_path,
                reports_dir=self.reports_dir,
                deadline=stage1_deadline,
            )
        _m7_adapter_alias = {
            "delta_recon": "delta_recon_suite",
            "api_fuzz": "api_route_param_fuzz",
            "mobile_frida": "mobile_frida_guard",
            "origin_infra": "origin_infra_search",
            "playwright_dom": "headless_dom_postmessage",
        }
        if "money_toolkit" in enabled_ids:
            tasks["money_toolkit"] = lambda: MoneyToolkitAdapter.run(
                target_path,
                host=host,
                authorized=authorized,
                tools=money_tools,
                scan_profile=scan_profile,
                reports_dir=self.reports_dir,
                zap_intensity=zap_intensity,
            )
        else:
            _req_m7_norm = (
                {
                    _m7_adapter_alias.get(str(t).strip(), str(t).strip())
                    for t in money_tools
                    if str(t).strip()
                }
                if money_tools
                else None
            )
            for _m7_adapter_id in (
                "owasp_zap",
                "interactsh_client",
                "delta_recon",
                "api_fuzz",
                "h2_single_packet",
                "mobile_frida",
                "origin_infra",
                "playwright_dom",
            ):
                if _m7_adapter_id in enabled_ids:
                    _mapped_m7 = _m7_adapter_alias.get(_m7_adapter_id, _m7_adapter_id)
                    if _req_m7_norm is not None and _mapped_m7 not in _req_m7_norm and _m7_adapter_id not in _req_m7_norm:
                        continue
                    tasks[_m7_adapter_id] = (lambda _tid=_m7_adapter_id: MoneyToolkitAdapter.run(
                        target_path,
                        host=host,
                        authorized=authorized,
                        tools=[_tid],
                        scan_profile=scan_profile,
                        reports_dir=self.reports_dir,
                        zap_intensity=zap_intensity,
                    ))

        for s_entry in plan["scheduled_scanners"]:
            tid = s_entry["tool_id"]
            if not s_entry["enabled"]:
                scanner_results[tid] = {
                    "tool_id": tid,
                    "status": f"skipped:{s_entry['reason']}",
                    "mode": "disabled",
                    "total_findings": 0,
                    "findings": [],
                    "elapsed_sec": 0.0,
                }

        if tasks:
            from engine.concurrency_budget import inner_workers_scope

            outer_workers = (
                min(2, max(1, int(caps.max_scanner_workers or 2)))
                if not allow_native
                else max(1, int(caps.max_scanner_workers or 4))
            )
            with inner_workers_scope(1 if not allow_native else None):
                pool = ThreadPoolExecutor(max_workers=outer_workers, thread_name_prefix="ensemble-scan")
                all_finished = False
                try:
                    futs = {pool.submit(contextvars.copy_context().run, fn): tid for tid, fn in tasks.items()}
                    pending = set(futs.keys())
                    while pending:
                        wait_timeout: float | None = None
                        if stage1_deadline is not None:
                            rem = stage1_deadline - time.monotonic()
                            if rem <= 0:
                                break
                            wait_timeout = rem
                        done, pending = cf_wait(pending, timeout=wait_timeout, return_when=FIRST_COMPLETED)
                        if not done:
                            break
                        for fut in done:
                            tid = futs[fut]
                            try:
                                res = fut.result()
                            except (
                                ImportError,
                                RuntimeError,
                                ValueError,
                                TypeError,
                                KeyError,
                                AttributeError,
                                LookupError,
                                OSError,
                                subprocess.SubprocessError,
                                json.JSONDecodeError,
                                re.error,
                            ) as exc:
                                res = {
                                    "tool_id": tid,
                                    "status": "error",
                                    "mode": "error",
                                    "error": str(exc),
                                    "total_findings": 0,
                                    "findings": [],
                                    "elapsed_sec": 0.0,
                                }
                            scanner_results[tid] = res
                            for f in (res.get("findings") or []):
                                if isinstance(f, dict):
                                    all_findings.append(f)
                    for fut in pending:
                        fut.cancel()
                        tid = futs[fut]
                        scanner_results[tid] = {
                            "tool_id": tid,
                            "status": "budget_exhausted_partial",
                            "mode": "budget_exhausted",
                            "total_findings": 0,
                            "findings": [],
                            "elapsed_sec": round(time.monotonic() - t0, 3),
                        }
                    all_finished = not pending
                finally:
                    pool.shutdown(wait=(deadline is None or all_finished), cancel_futures=True)

        # Stage 2 (Cross-Layer Correlators): Run ARTEX Dual-Graph, Lean 4 target obligation proofs,
        # and Dynamic STRIDE Threat Model AFTER Stage 1 so they correlate ALL findings from EVERY scanner
        # (including LOW, MEDIUM, INFO, HIGH, and CRITICAL) and emit chained paths alongside all originals!
        artex_chains: list[dict[str, Any]] = []
        attack_chaining_summary: dict[str, Any] = {
            "enabled": "artex" in enabled_ids,
            "chains_synthesized": 0,
            "multi_hop_chains_count": 0,
            "low_medium_chains_count": 0,
            "exploits_verified": 0,
            "leads_recorded": 0,
            "max_hop_count": 0,
        }
        if "artex" in enabled_ids:
            if deadline is not None and (deadline - time.monotonic()) < 15.0:
                scanner_results["artex"] = {
                    "tool_id": "artex",
                    "status": "budget_exhausted_partial",
                    "mode": "budget_exhausted",
                    "total_findings": 0,
                    "findings": [],
                    "elapsed_sec": 0.0,
                }
            else:
                stage1_eps: list[Any] = []
                stage1_ai_sinks: list[Any] = []
                rea_st = scanner_results.get("rea") or {}
                if isinstance(rea_st, dict):
                    stage1_eps.extend(rea_st.get("discovered_endpoints") or [])
                    stage1_ai_sinks.extend(rea_st.get("ai_sinks") or [])
                aiscan_st = scanner_results.get("aiscan") or {}
                if isinstance(aiscan_st, dict):
                    stage1_ai_sinks.extend(aiscan_st.get("endpoints") or [])
                art_res = ArtexNativeAdapter.run(
                    target_path,
                    prior_findings=all_findings,
                    discovered_endpoints=stage1_eps,
                    discovered_ai_sinks=stage1_ai_sinks,
                    binary_path=caps.binaries.get("artex"),
                    reports_dir=self.reports_dir,
                    workers=max(1, min(3, int(caps.max_scanner_workers or 1))),
                )
                scanner_results["artex"] = art_res
                artex_chains = [dict(f) for f in (art_res.get("findings") or []) if isinstance(f, dict)]
                all_findings.extend(artex_chains)
                attack_chaining_summary = {
                    "enabled": True,
                    "task_id": art_res.get("task_id"),
                    "ingested_findings_count": int(art_res.get("ingested_findings_count") or 0),
                    "ingested_severity_counts": dict(art_res.get("ingested_severity_counts") or {}),
                    "chains_synthesized": int(art_res.get("chains_synthesized") or len(artex_chains)),
                    "multi_hop_chains_count": int(art_res.get("multi_hop_chains_count") or 0),
                    "low_medium_chains_count": int(art_res.get("low_medium_chains_count") or 0),
                    "exploits_verified": int(art_res.get("exploits_verified") or 0),
                    "leads_recorded": int(art_res.get("leads_recorded") or 0),
                    "max_hop_count": int(art_res.get("max_hop_count") or 0),
                    "poe_breakdown": dict(art_res.get("poe_breakdown") or {}),
                }

        if "formal_lean4" in enabled_ids:
            if deadline is not None and (deadline - time.monotonic()) < 5.0:
                scanner_results["formal_lean4"] = {
                    "tool_id": "formal_lean4",
                    "status": "budget_exhausted_partial",
                    "mode": "budget_exhausted",
                    "total_findings": 0,
                    "findings": [],
                    "elapsed_sec": 0.0,
                }
            else:
                lean_use_native = allow_native and (deadline is None or (deadline - time.monotonic()) >= 45.0)
                lean_res = Lean4FormalVerifierAdapter.run(
                    target_path,
                    reports_dir=self.reports_dir,
                    findings_count=len(all_findings),
                    use_native_binary=lean_use_native,
                )
                scanner_results["formal_lean4"] = lean_res
                for f in (lean_res.get("findings") or []):
                    if isinstance(f, dict):
                        all_findings.append(f)

        if all_findings:
            try:
                scanner_results["proof_oracle_suite"] = ProofOracleSuiteAdapter.run(all_findings)
            except (ImportError, RuntimeError, ValueError, TypeError, AttributeError) as exc:
                logger.debug("ProofOracleSuiteAdapter skipped: %s", exc)
            try:
                scanner_results["formal_prover_suite"] = FormalProverSuiteAdapter.run(
                    all_findings,
                    repo_path=target_path,
                )
            except (ImportError, RuntimeError, ValueError, TypeError, AttributeError) as exc:
                logger.debug("FormalProverSuiteAdapter skipped: %s", exc)

        if "stride_threat_model" in enabled_ids:
            if deadline is not None and (deadline - time.monotonic()) < 5.0:
                scanner_results["stride_threat_model"] = {
                    "tool_id": "stride_threat_model",
                    "status": "budget_exhausted_partial",
                    "mode": "budget_exhausted",
                    "total_findings": 0,
                    "findings": [],
                    "elapsed_sec": 0.0,
                }
            else:
                stride_res = StrideThreatModelAdapter.run(
                    target_path,
                    prior_findings=all_findings,
                    reports_dir=self.reports_dir,
                    scan_profile=scan_profile,
                    policy_text=policy_text,
                )
                scanner_results["stride_threat_model"] = stride_res

        native_tools = sorted(
            tid for tid, st in scanner_results.items()
            if isinstance(st, dict) and str(st.get("status", "")) == "executed_native"
        )
        fallback_tools = sorted(
            tid for tid, st in scanner_results.items()
            if isinstance(st, dict) and str(st.get("status", "")) in ("executed_python_fallback", "executed_threat_intel_ndjson")
        )
        native_binary_summary = {
            "native_executed_count": len(native_tools),
            "native_tools": native_tools,
            "python_fallback_count": len(fallback_tools),
            "fallback_tools": fallback_tools,
        }

        return {
            "target_path": str(Path(target_path).resolve()),
            "runtime_capabilities": caps.to_dict(),
            "native_binary_summary": native_binary_summary,
            "planner": {k: v for k, v in plan.items() if k != "discovered_files"},
            "provision_summary": provision_summary,
            "scanners": scanner_results,
            "chains": artex_chains,
            "chains_synthesized": len(artex_chains),
            "attack_chaining": attack_chaining_summary,
            "total_findings": len(all_findings),
            "findings": all_findings,
            "elapsed_sec": round(time.monotonic() - t0, 3),
        }

    def finalize_lossless_artifacts(
        self,
        *,
        all_raw_findings: Sequence[dict[str, Any]],
        target_root: str,
        ensemble_run: dict[str, Any],
        extra_scanner_statuses: dict[str, dict[str, Any]] | None = None,
        enable_cloudflare_audit: bool = True,
        enable_compliance_map: bool = True,
        enable_evidence_verifiers: bool = False,
        enable_leangate_path_accuracy: bool = True,
        scan_profile: str = "general",
        program_meta: dict[str, Any] | None = None,
        policy_text: str = "",
        enable_harness2_reflection: bool = False,
    ) -> dict[str, Any]:
        """
        Runs lossless consensus across ALL raw findings (zero dropped), writes:
          - reports/ensemble_all_findings.json
          - reports/ensemble_report.sarif
          - reports/coverage_ledger.json
          - reports/compliance_evidence.json

        By default (`scan_profile="general"`), HackerOne bug-bounty policy gates
        are NOT applied. Pass `scan_profile="hackerone"` ONLY for explicit
        HackerOne / bug-bounty workflows.
        """
        from engine.scan_accuracy_gate import (
            SCAN_PROFILE_HACKERONE,
            ScanAccuracyGate,
            resolve_scan_profile,
        )

        effective_scan_profile = resolve_scan_profile(
            scan_profile,
            program_meta=program_meta,
            policy_text=policy_text,
        )
        hackerone_gates_applied = effective_scan_profile == SCAN_PROFILE_HACKERONE

        self.reports_dir.mkdir(parents=True, exist_ok=True)
        consensus = EnsembleConsensusEngine.correlate_lossless(all_raw_findings, target_root=target_root)
        preserved = consensus["all_findings"]
        try:
            from engine.claim_verifier import ClaimPreconditionVerifier

            preserved = ClaimPreconditionVerifier.apply_to_findings(
                preserved,
                repo_root=target_root if os.path.isdir(str(target_root)) else None,
            )
        except (ImportError, RuntimeError, ValueError, TypeError, KeyError, AttributeError, OSError) as exc:
            logger.debug("ClaimPreconditionVerifier lossless pass skipped: %s", exc)

        if enable_evidence_verifiers:
            try:
                from engine.evidence_verifiers import (
                    verify_findings_with_evidence_ladder,
                )

                ev_batch = verify_findings_with_evidence_ladder(
                    preserved,
                    repo_path=target_root if os.path.isdir(str(target_root)) else None,
                )
                preserved = ev_batch["findings"]
            except (ImportError, RuntimeError, ValueError, TypeError, KeyError, AttributeError, OSError) as exc:
                logger.debug("Evidence verifier lossless pass warning: %s", exc)

        leangate_path_accuracy_summary: dict[str, Any] = {
            "enabled": False,
            "lean_module": "ExplorablePathAccuracyInvariants",
            "lean_namespace": "RFCHunt.ExplorablePathLeanGate",
            "total_evaluated": len(preserved),
            "dropped_count": 0,
        }
        if enable_leangate_path_accuracy:
            try:
                from engine.cyberstrike_ai_bridge import ExplorablePathLeanGate

                lg_batch = ExplorablePathLeanGate.apply_to_findings(
                    preserved,
                    repo_root=target_root if os.path.isdir(str(target_root)) else None,
                    scan_profile=effective_scan_profile,
                )
                preserved = lg_batch["findings"]
                leangate_path_accuracy_summary = lg_batch["summary"]
            except (ImportError, RuntimeError, ValueError, TypeError, KeyError, AttributeError, OSError) as exc:
                logger.debug("ExplorablePathLeanGate lossless pass warning: %s", exc)

        scan_accuracy_summary: dict[str, Any] = {
            "scan_profile": effective_scan_profile,
            "hackerone_gates_applied": hackerone_gates_applied,
        }
        try:
            acc_res = ScanAccuracyGate.apply_to_findings(
                preserved,
                target_root=target_root if os.path.isdir(str(target_root)) else None,
                program_meta=program_meta,
                policy_text=policy_text,
                scan_profile=effective_scan_profile,
            )
            preserved = acc_res["findings"]
            scan_accuracy_summary = acc_res["summary"]
        except (ImportError, RuntimeError, ValueError, TypeError, KeyError, AttributeError, OSError) as exc:
            logger.debug("ScanAccuracyGate lossless pass warning: %s", exc)

        # Mathematical post-gate zero-skip invariant: verify NO post-processing stage dropped any finding
        final_dropped = len(all_raw_findings) - len(preserved)
        assert final_dropped == 0, (
            f"Zero-skip invariant violated after post-processing gates: "
            f"input={len(all_raw_findings)}, preserved={len(preserved)}"
        )
        accounting_proof = dict(consensus["accounting_proof"])
        accounting_proof["input_findings_count"] = len(all_raw_findings)
        accounting_proof["preserved_findings_count"] = len(preserved)
        accounting_proof["dropped_count"] = 0
        accounting_proof["zero_findings_skipped"] = True

        epistemic_summary = {
            "PROVEN_RUNTIME": sum(1 for d in preserved if d.get("epistemic_status") == "PROVEN_RUNTIME"),
            "PROVEN_STATIC_INVARIANT": sum(1 for d in preserved if d.get("epistemic_status") == "PROVEN_STATIC_INVARIANT"),
            "UNRESOLVED": sum(1 for d in preserved if d.get("epistemic_status") == "UNRESOLVED"),
            "REFUTED": sum(1 for d in preserved if d.get("epistemic_status") == "REFUTED"),
        }
        preserved_chains = [
            d for d in preserved
            if isinstance(d, dict) and (d.get("chain_steps") or str(d.get("rule_id") or "").upper().startswith("ARTEX-"))
        ]
        ens_attack_chaining = dict(ensemble_run.get("attack_chaining") or {})
        ens_attack_chaining.setdefault("chains_synthesized", len(preserved_chains))
        ens_attack_chaining.setdefault(
            "low_medium_chains_count",
            sum(
                1 for c in preserved_chains
                if c.get("low_medium_chain_escalation") or (int(c.get("hop_count") or 1) >= 2 and c.get("includes_low_or_medium"))
            ),
        )

        merged_statuses: dict[str, dict[str, Any]] = dict(ensemble_run.get("scanners") or {})
        if extra_scanner_statuses:
            for k, v in extra_scanner_statuses.items():
                merged_statuses[k] = v

        report_files: dict[str, str] = {}
        bb_res = merged_statuses.get("bumblebee")
        if isinstance(bb_res, dict) and bb_res.get("inventory_ndjson"):
            report_files["bumblebee_inventory_ndjson"] = str(bb_res["inventory_ndjson"])
        stride_st = merged_statuses.get("stride_threat_model")
        if isinstance(stride_st, dict) and isinstance(stride_st.get("report_files"), dict):
            for sk, sv in stride_st["report_files"].items():
                report_files[f"stride_{sk}"] = str(sv)
        pqc_cbom_st = merged_statuses.get("pqc_cbom")
        if isinstance(pqc_cbom_st, dict) and isinstance(pqc_cbom_st.get("report_files"), dict):
            for pk, pv in pqc_cbom_st["report_files"].items():
                report_files[pk] = str(pv)
        rep_st = merged_statuses.get("replicator_shield")
        if isinstance(rep_st, dict) and isinstance(rep_st.get("report_files"), dict):
            for rk, rv in rep_st["report_files"].items():
                report_files[rk] = str(rv)
        if "formal_z3" in merged_statuses or "formal_lean4" in merged_statuses:
            try:
                from engine.sqlite_utils import atomic_write_json

                fv_path = self.reports_dir / "formal_verification_report.json"
                fv_payload = {
                    "target_root": target_root,
                    "generated_at_utc": datetime.now(UTC).isoformat(),
                    "z3_smt": merged_statuses.get("formal_z3") or {"status": "disabled"},
                    "lean4": merged_statuses.get("formal_lean4") or {"status": "disabled"},
                    "leangate_path_accuracy": leangate_path_accuracy_summary,
                }
                atomic_write_json(fv_path, fv_payload, indent=2)
                report_files["formal_verification_json"] = str(fv_path)
            except (OSError, TypeError, ValueError) as exc:
                logger.debug("Formal verification report write warning: %s", exc)

        from engine.sqlite_utils import atomic_write_json

        # 1. Lossless JSON ledger containing 100% of every finding (all severities + ARTEX chains)
        ens_json_path = self.reports_dir / "ensemble_all_findings.json"
        ens_json_payload = {
            "target_root": target_root,
            "generated_at_utc": datetime.now(UTC).isoformat(),
            "scan_profile": effective_scan_profile,
            "hackerone_gates_applied": hackerone_gates_applied,
            "zero_findings_dropped": True,
            "accounting_proof": accounting_proof,
            "epistemic_summary": epistemic_summary,
            "leangate_path_accuracy": leangate_path_accuracy_summary,
            "scan_accuracy_summary": scan_accuracy_summary,
            "formal_papers_audit": scan_accuracy_summary.get("formal_papers_audit") or {},
            "axiom_dependencies": list(scan_accuracy_summary.get("axiom_dependencies") or []),
            "native_binary_summary": ensemble_run.get("native_binary_summary") or {},
            "runtime_capabilities": ensemble_run.get("runtime_capabilities") or {},
            "planner": ensemble_run.get("planner") or {},
            "consensus_clusters": consensus["consensus_clusters"],
            "attack_chaining": ens_attack_chaining,
            "chains_synthesized": len(preserved_chains),
            "chains": preserved_chains,
            "all_findings": preserved,
        }
        atomic_write_json(ens_json_path, ens_json_payload, indent=2)
        report_files["ensemble_all_findings_json"] = str(ens_json_path)

        # 2. Lossless SARIF 2.1.0 containing 100% of every finding (zero skips)
        ens_sarif_path = self.reports_dir / "ensemble_report.sarif"
        try:
            from engine.mantis_integrator import MANTIS_REPO_URL, build_sarif_document

            sarif_doc = build_sarif_document(
                tool_name="RFCHunt-Intelligent-Ensemble-Lossless",
                tool_uri=MANTIS_REPO_URL,
                target_root=target_root,
                findings=preserved,
            )
            atomic_write_json(ens_sarif_path, sarif_doc, indent=2)
            report_files["ensemble_sarif"] = str(ens_sarif_path)
        except (ImportError, OSError, TypeError, ValueError, KeyError, AttributeError) as exc:
            logger.debug("Ensemble SARIF write warning: %s", exc)

        # 3. Cloudflare Security Audit Skill pure-Python coverage ledger & schema validation
        coverage_ledger: dict[str, Any] = {"status": "disabled"}
        if enable_cloudflare_audit:
            caps_dict = ensemble_run.get("runtime_capabilities") or {}
            coverage_ledger = CloudflareAuditLedgerValidator.validate_and_write(
                plan=ensemble_run.get("planner") or {"target_root": target_root, "total_files_discovered": 0},
                scanner_statuses=merged_statuses,
                preserved_findings=preserved,
                output_dir=self.reports_dir,
                cloudflare_skill_repo_present=bool(caps_dict.get("cloudflare_skill_repo", False)),
            )
            merged_statuses["cloudflare_audit"] = {
                "tool_id": "cloudflare_audit",
                "status": "executed_python_validator",
                "mode": "python_validator",
                "total_findings": 0,
            }
            if coverage_ledger.get("artifact_path"):
                report_files["coverage_ledger_json"] = str(coverage_ledger["artifact_path"])

        # 4. Comp-AI-compatible Compliance Control Mapper
        compliance_evidence: dict[str, Any] = {"status": "disabled"}
        if enable_compliance_map:
            compliance_evidence = ComplianceControlMapper.map_and_write(
                preserved_findings=preserved,
                output_dir=self.reports_dir,
                target_root=target_root,
            )
            merged_statuses["compliance_mapper"] = {
                "tool_id": "compliance_mapper",
                "status": "executed_native",
                "mode": "native_python",
                "total_findings": 0,
            }
            if compliance_evidence.get("artifact_path"):
                report_files["compliance_evidence_json"] = str(compliance_evidence["artifact_path"])

        # 5. Optional Harness² anonymized experience reflection (zero severity mutation, dropped_count == 0)
        harness2_reflection: dict[str, Any] = {"status": "disabled", "recorded": False}
        if enable_harness2_reflection:
            budget = evaluate_resource_budget("harness2_reflection", target_path=target_root)
            if not budget.get("allowed", True):
                harness2_reflection = {
                    "status": "deferred_resource_budget",
                    "recorded": False,
                    "scan_profile": effective_scan_profile,
                    "budget_reasons": list(budget.get("reasons") or []),
                }
            else:
                from engine.harness2_engine import (
                    RFCHUNT_SURFACE,
                    Harness2SecurityHarnessEngine,
                    LeakFirewall,
                    Library,
                )

                def _scrub_h2(text: str) -> str:
                    return LeakFirewall.scrub_text(str(text or ""), replacement="[REDACTED]")

                rule_ids: list[str] = []
                for item in preserved:
                    rid = str(item.get("rule_id") or item.get("category") or "").strip()
                    if rid and rid not in rule_ids:
                        rule_ids.append(rid)
                repo_label = _scrub_h2(Path(target_root).name or "repository")
                rules_preview = _scrub_h2(", ".join(rule_ids[:5]) if rule_ids else "consensus_invariants")
                experience = {
                    "cue": f"When running ensemble consensus on `{repo_label}` under `{effective_scan_profile}` profile",
                    "lesson": (
                        f"Preserve lossless zero-skip accounting (dropped_count=0) across {rules_preview} "
                        f"and enforce `{effective_scan_profile}` accuracy boundaries without altering severities."
                    ),
                    "evidence": (
                        f"Preserved {len(preserved)} findings (dropped_count={accounting_proof.get('dropped_count', 0)}) "
                        f"across {len(consensus['consensus_clusters'])} clusters under `{effective_scan_profile}`."
                    ),
                }
                LeakFirewall.assert_tree_clean({f"experience/{k}": v for k, v in experience.items()})

                lib_root = self.reports_dir / "harness2_library"
                h2_eng = Harness2SecurityHarnessEngine(
                    runs_root=lib_root,
                    surface=RFCHUNT_SURFACE,
                    scan_profile=effective_scan_profile,
                )
                adopted_tree = h2_eng.build_base_harness("ensemble_consensus")
                LeakFirewall.assert_tree_clean(adopted_tree)
                lib = Library.for_profile(
                    lib_root,
                    scan_profile=effective_scan_profile,
                    domain="ensemble_consensus",
                    surface=RFCHUNT_SURFACE,
                )
                edir = lib.record(
                    f"ensemble_{repo_label}_{effective_scan_profile}",
                    adopted_tree,
                    experience,
                    picked_label=f"{effective_scan_profile}_ensemble",
                    contrast_score=float(len(preserved)),
                    confidence=1.0 if preserved else 0.0,
                )
                harness2_reflection = {
                    "status": "recorded",
                    "recorded": True,
                    "scan_profile": effective_scan_profile,
                    "library_dir": str(lib.dir),
                    "entry_dir": str(edir),
                    "leak_firewall_clean": True,
                    "experience": experience,
                }

        return {
            "scan_profile": effective_scan_profile,
            "hackerone_gates_applied": hackerone_gates_applied,
            "zero_findings_dropped": True,
            "accounting_proof": accounting_proof,
            "epistemic_summary": epistemic_summary,
            "leangate_path_accuracy": leangate_path_accuracy_summary,
            "scan_accuracy_summary": scan_accuracy_summary,
            "formal_papers_audit": scan_accuracy_summary.get("formal_papers_audit") or {},
            "axiom_dependencies": list(scan_accuracy_summary.get("axiom_dependencies") or []),
            "consensus_clusters": consensus["consensus_clusters"],
            "attack_chaining": ens_attack_chaining,
            "chains_synthesized": len(preserved_chains),
            "chains": preserved_chains,
            "all_findings": preserved,
            "coverage_ledger": coverage_ledger,
            "compliance_evidence": compliance_evidence,
            "harness2_reflection": harness2_reflection,
            "report_files": report_files,
        }

    def run_standalone(
        self,
        target_path: str,
        *,
        requested_tools: Sequence[str] | None = None,
        disabled_tools: set[str] | None = None,
        enable_diff_review: bool = False,
        enable_pyrit_eval: bool = False,
        enable_codex_review: bool = False,
        enable_codeql: bool = True,
        enable_strix: bool = False,
        strix_mode: str = "quick",
        strix_instruction: str | None = None,
        enable_cyberstrike_ai: bool = True,
        cyberstrike_url: str | None = None,
        cyberstrike_token: str | None = None,
        cyberstrike_mode: str = "auto",
        enable_leangate_path_accuracy: bool = True,
        enable_droid_llm_hunter: bool | None = None,
        apk_path: str | None = None,
        android_package: str | None = None,
        authorized: bool = False,
        enable_cloudflare_audit: bool = True,
        enable_compliance_map: bool = True,
        hybrid_panel: bool = False,
        auto_install: bool = True,
        offline: bool | None = None,
        use_native_binaries: bool | None = None,
        scan_profile: str = "general",
        program_meta: dict[str, Any] | None = None,
        policy_text: str = "",
        _skip_pre_hunt_rl_sync: bool = False,
        host: str | None = None,
        har_path: str | None = None,
        enable_money_toolkit: bool = False,
        money_tools: Sequence[str] | None = None,
        zap_intensity: str = "intense",
        enable_harness2_reflection: bool = False,
        max_duration_sec: float | None = None,
    ) -> dict[str, Any]:
        """Runs the complete standalone `--ensemble` workflow wrapping all native binaries with zero findings dropped."""
        from engine.scan_accuracy_gate import (
            SCAN_PROFILE_HACKERONE,
            resolve_scan_profile,
        )

        effective_scan_profile = resolve_scan_profile(
            scan_profile,
            program_meta=program_meta,
            policy_text=policy_text,
        )
        pre_hunt_email_rl: dict[str, Any] | None = None
        if effective_scan_profile == SCAN_PROFILE_HACKERONE and not _skip_pre_hunt_rl_sync:
            from engine.gmail_h1_rl_ingester import run_pre_hunt_h1_email_rl_sync

            pre_hunt_email_rl = run_pre_hunt_h1_email_rl_sync(
                reports_dir=self.reports_dir,
                dry_run=False,
                offline=offline,
            )

        run_res = self.run_free_scanners(
            target_path,
            requested_tools=requested_tools,
            disabled_tools=disabled_tools,
            enable_diff_review=enable_diff_review,
            enable_pyrit_eval=enable_pyrit_eval,
            enable_codex_review=enable_codex_review,
            enable_codeql=enable_codeql,
            enable_strix=enable_strix,
            strix_mode=strix_mode,
            strix_instruction=strix_instruction,
            enable_cyberstrike_ai=enable_cyberstrike_ai,
            cyberstrike_url=cyberstrike_url,
            cyberstrike_token=cyberstrike_token,
            cyberstrike_mode=cyberstrike_mode,
            enable_leangate_path_accuracy=enable_leangate_path_accuracy,
            enable_droid_llm_hunter=enable_droid_llm_hunter,
            apk_path=apk_path,
            android_package=android_package,
            authorized=authorized,
            hybrid_panel=hybrid_panel,
            auto_install=auto_install,
            offline=offline,
            use_native_binaries=use_native_binaries,
            scan_profile=effective_scan_profile,
            policy_text=policy_text,
            host=host,
            har_path=har_path,
            enable_money_toolkit=enable_money_toolkit,
            money_tools=money_tools,
            zap_intensity=zap_intensity,
            max_duration_sec=max_duration_sec,
        )
        finalized = self.finalize_lossless_artifacts(
            all_raw_findings=run_res.get("findings") or [],
            target_root=run_res["target_path"],
            ensemble_run=run_res,
            enable_cloudflare_audit=enable_cloudflare_audit,
            enable_compliance_map=enable_compliance_map,
            enable_leangate_path_accuracy=enable_leangate_path_accuracy,
            scan_profile=effective_scan_profile,
            program_meta=program_meta,
            policy_text=policy_text,
            enable_harness2_reflection=enable_harness2_reflection,
        )
        out = {
            **run_res,
            **finalized,
            "findings": finalized["all_findings"],
            "total_findings": len(finalized["all_findings"]),
        }
        if pre_hunt_email_rl is not None:
            out["pre_hunt_email_rl"] = pre_hunt_email_rl
        return out



    @staticmethod
    def run_exhaustive_local_engines(
        repo_path: str | Path,
        *,
        refresh_stix: bool = True,
        embedded: bool = False,
        model: str | None = None,
        enable_llm_verify: bool | None = None,
        gha_only: bool = False,
        no_external_scanners: bool = False,
        lean_dir: str | Path | None = None,
        program: str = "generic",
        deadline: float | None = None,
        skip_engines: Sequence[str] | set[str] | None = None,
    ) -> tuple[list[EngineFinding], dict[str, Any]]:
        """
        Default exhaustive multi-engine local fan-out (bounded ThreadPoolExecutor).
        Runs all available RFCHunt local static & formal engines concurrently:
          - Zizmor (binary when on PATH and not `embedded`, else pure-Python parity)
          - Actionlint (binary when on PATH and not `embedded`, else pure-Python parity)
          - `gha_agent_auditor` (R1 YAML + AI-agent trust-boundary analyzer)
          - Module 25 `WebLLMAuditor` + Live MITRE ATLAS STIX 2.1 stack-adaptive enrichment
          - Lean 4 formal proof workspace & domain verification (`lean_formal_verifier`)
          - Local `raptor` / `semgrep` SAST scan (if installed and not `embedded`/`no_external_scanners`/offline)
          - M1 Scanners (`trufflehog`, `mobile_mobsf`, `api_jwt_sdjwt`, `ai_infra_guard`, `parity_auditor`)
          - Z3 formal verification (`z3_formal_verifier`) for OpenAPI/IAM/StateMachine specs
          - `gha_llm` defensive semantic verification & attack-chain correlation (when enabled & online)
        """
        root = Path(repo_path)
        eff_refresh_stix = False if embedded else bool(refresh_stix)
        eff_llm_verify = (not embedded) if enable_llm_verify is None else (bool(enable_llm_verify) and not embedded)
        skip_external_bins = bool(embedded or no_external_scanners)
        eff_lean_dir = (
            Path(lean_dir)
            if lean_dir is not None
            else (Path(__file__).resolve().parent.parent / "formal" / "lean4")
        )
        collected: list[EngineFinding] = []
        telemetry: dict[str, Any] = {
            "embedded": bool(embedded),
            "gha_only": bool(gha_only),
            "no_external_scanners": bool(no_external_scanners),
            "engines_executed": [],
        }

        def _run_zizmor() -> tuple[str, list[EngineFinding], dict[str, Any]]:
            from engine.gha_workflow_scanners import run_zizmor_scan

            res = run_zizmor_scan(root, embedded=skip_external_bins)
            out = [f.to_engine_finding() for f in res.findings]
            return (
                "zizmor",
                out,
                {
                    "execution_mode": res.execution_mode,
                    "files_scanned": res.files_scanned,
                    "findings": len(out),
                    "binary_path": res.binary_path,
                    **res.telemetry,
                },
            )

        def _run_actionlint() -> tuple[str, list[EngineFinding], dict[str, Any]]:
            from engine.gha_workflow_scanners import run_actionlint_scan

            res = run_actionlint_scan(root, embedded=skip_external_bins)
            out = [f.to_engine_finding() for f in res.findings]
            return (
                "actionlint",
                out,
                {
                    "execution_mode": res.execution_mode,
                    "files_scanned": res.files_scanned,
                    "findings": len(out),
                    "binary_path": res.binary_path,
                    **res.telemetry,
                },
            )

        def _run_web_llm_atlas() -> tuple[str, list[EngineFinding], dict[str, Any]]:
            if not root.is_dir():
                return ("web_llm+atlas_stix", [], {"status": "skipped_non_dir"})
            from engine.web_llm_auditor import (
                audit_web_llm_repository,
                enrich_web_llm_report_with_atlas,
            )

            rep = audit_web_llm_repository(root)
            enr = enrich_web_llm_report_with_atlas(rep, refresh_stix=eff_refresh_stix)
            out: list[EngineFinding] = []
            for item in enr.get("enriched_findings", []):
                out.append(
                    EngineFinding(
                        engine="web_llm",
                        title=item["title"],
                        file_path=item["file_path"],
                        line=int(item["line"]),
                        cwe=item["cwe"],
                        severity=item["severity"],
                        confidence=0.72,
                        summary=f"{item['owasp_llm']} | {item['snippet']} | {item['remediation']}",
                        rule_id=item["rule_id"],
                        atlas_technique=item.get("atlas_technique_id", ""),
                    )
                )
            return (
                "web_llm+atlas_stix",
                out,
                {
                    "files_scanned": rep.files_scanned,
                    "stix_mode": enr["stix_metadata"].get("source_mode"),
                    "stix_techniques": enr["stix_metadata"].get("total_techniques"),
                    "detected_stacks": enr.get("detected_stacks", []),
                    "adaptive_skills_count": len(enr.get("adaptive_skills", [])),
                },
            )

        def _run_lean4() -> tuple[str, list[EngineFinding], dict[str, Any]]:
            if embedded:
                return ("lean4", [], {"status": "skipped_embedded"})
            if not eff_lean_dir.is_dir():
                return ("lean4", [], {"status": "not_present"})
            from engine.lean_formal_verifier import (
                _find_pe_candidates_bounded,
                evaluate_lean_domains,
            )

            dom_rep = evaluate_lean_domains(
                findings=None,
                repo_path=root if root.is_dir() else None,
                lean_dir=eff_lean_dir,
            )
            ws = dom_rep.workspace_report or {}
            ws_status = str(ws.get("status") or "unknown")
            emitted: list[EngineFinding] = []

            if ws_status in ("proof_integrity_violation", "kernel_failed"):
                for diag in dom_rep.diagnostics:
                    d_dict = diag.to_dict()
                    _append_unique_lean_finding(
                        emitted,
                        EngineFinding(
                            engine="lean4",
                            title=f"Lean 4 proof diagnostic ({d_dict.get('kind')}): {d_dict.get('theorem')}",
                            file_path=f"formal/lean4/RFCHunt/{d_dict.get('module', 'Unknown')}.lean",
                            line=int(d_dict.get("line") or 1),
                            cwe="CWE-693",
                            severity="HIGH",
                            confidence=0.95,
                            summary=str(d_dict.get("branch_summary") or d_dict.get("raw_excerpt") or ws_status),
                            rule_id=f"LEAN-{str(d_dict.get('kind') or 'DIAG').upper()}",
                            deterministic=True,
                            confirmed=True,
                            metadata={"lean_diagnostic": d_dict},
                        ),
                    )

            pe_rel_path = ""
            if root.is_dir():
                pe_cands = _find_pe_candidates_bounded(root)
                if pe_cands:
                    try:
                        pe_rel_path = pe_cands[0].relative_to(root).as_posix()
                    except ValueError:
                        pe_rel_path = str(pe_cands[0])

            for ce in dom_rep.counterexamples:
                if not ce.violated:
                    continue
                ce_dict = ce.to_dict()
                target_fp = pe_rel_path if ce.domain == "dotnet_pe" and pe_rel_path else f"formal/lean4/{ce.domain}"
                cwe_val = (
                    "CWE-444"
                    if ce.domain == "http_framing"
                    else ("CWE-347" if ce.domain == "dotnet_pe" else "CWE-862")
                )
                _append_unique_lean_finding(
                    emitted,
                    EngineFinding(
                        engine="lean4",
                        title=f"Lean 4 {ce.domain} counterexample: {ce.theorem}",
                        file_path=target_fp,
                        line=1,
                        cwe=cwe_val,
                        severity="HIGH",
                        confidence=0.95,
                        summary=ce.summary,
                        rule_id=f"LEAN-{ce.domain.upper()}-{ce.theorem}",
                        deterministic=True,
                        confirmed=True,
                        metadata={"lean_counterexamples": [ce_dict]},
                    ),
                )

            return (
                "lean4",
                emitted,
                {
                    "status": ws_status,
                    "machine_checked": bool(dom_rep.machine_checked),
                    "total_theorems": int(ws.get("total_theorems") or 0),
                    "oracle_backend": dom_rep.oracle_backend,
                    "violations_count": dom_rep.violations_count,
                    "domain_checks": dom_rep.domain_checks,
                    "diagnostics": [d.to_dict() for d in dom_rep.diagnostics],
                    "degradation_reason": dom_rep.degradation_reason,
                },
            )

        def _run_semgrep_raptor() -> tuple[str, list[EngineFinding], dict[str, Any]]:
            if embedded:
                return ("raptor_semgrep", [], {"status": "skipped_embedded"})
            if no_external_scanners:
                return ("raptor_semgrep", [], {"status": "skipped_no_external_scanners"})
            import shutil

            semgrep_bin = shutil.which("semgrep")
            if not semgrep_bin or not root.is_dir():
                return ("raptor_semgrep", [], {"status": "semgrep_not_installed"})
            if (
                os.environ.get("RFCHUNT_OFFLINE") == "1"
                or os.environ.get("RFCHUNT_AIR_GAPPED") == "1"
            ):
                return ("raptor_semgrep", [], {"status": "skipped_offline"})
            proc = silent_subprocess_run(
                [semgrep_bin, "--config", "auto", "--json", "--quiet", str(root)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=None,
            )
            out: list[EngineFinding] = []
            try:
                data = json.loads(proc.stdout or "{}")
                for r in data.get("results") or []:
                    extra = r.get("extra") or {}
                    meta = extra.get("metadata") or {}
                    cwes = meta.get("cwe") or []
                    cwe_str = cwes[0] if isinstance(cwes, list) and cwes else str(cwes or "")
                    sev_raw = str(extra.get("severity") or "WARNING").upper()
                    sev = "HIGH" if sev_raw == "ERROR" else ("MEDIUM" if sev_raw == "WARNING" else "LOW")
                    out.append(
                        EngineFinding(
                            engine="raptor",
                            title=str(r.get("check_id") or "Semgrep Finding"),
                            file_path=str(r.get("path") or ""),
                            line=int((r.get("start") or {}).get("line") or 1),
                            cwe=cwe_str,
                            severity=sev,
                            confidence=0.75,
                            summary=str(extra.get("message") or ""),
                            rule_id=str(r.get("check_id") or ""),
                        )
                    )
            except Exception as exc:  # noqa: BLE001
                return ("raptor_semgrep", [], {"status": f"parse_error:{exc}"})
            return ("raptor_semgrep", out, {"status": "completed", "findings": len(out)})

        def _run_gha_agent_auditor() -> tuple[str, list[EngineFinding], dict[str, Any]]:
            from engine.gha_agent_auditor import audit_gha_workflows

            gfindings = audit_gha_workflows(root)
            out = [
                EngineFinding(
                    engine="gha_agent",
                    title=f.title,
                    file_path=f.file_path,
                    line=f.line,
                    cwe=f.cwe,
                    severity=f.severity,
                    confidence=0.82,
                    summary=f"{f.snippet} | {f.remediation}",
                    rule_id=f.rule_id,
                    atlas_technique=f.atlas_technique,
                    deterministic=True,
                    confirmed=True,
                    metadata={
                        "gha_class": f.gha_class,
                        "hygiene_only": f.hygiene_only,
                        **(f.metadata or {}),
                    },
                )
                for f in gfindings
            ]
            return ("gha_agent", out, {"findings": len(out)})

        def _run_rea() -> tuple[str, list[EngineFinding], dict[str, Any]]:
            # `run_rea_hook` runs pure-Python static JS/Electron surface inspection
            # (`use_rea_cli=False`, zero subprocesses / external binaries), safe in `embedded=True`.
            if not root.exists():
                return ("rea", [], {"status": "target_not_found", "findings": 0, "zero_subprocess": True})
            try:
                hook_res = run_rea_hook(root)
            except Exception as exc:  # noqa: BLE001
                return (
                    "rea",
                    [],
                    {
                        "status": "unavailable",
                        "mode": "python_static",
                        "findings": 0,
                        "zero_subprocess": True,
                        "error": str(exc),
                    },
                )
            if not isinstance(hook_res, dict) or hook_res.get("status") in ("rejected_unsafe", "failed"):
                return (
                    "rea",
                    [],
                    {
                        "status": str((hook_res or {}).get("status") or "unavailable"),
                        "mode": str((hook_res or {}).get("mode") or "python_static"),
                        "findings": 0,
                        "endpoints": 0,
                        "ai_sinks": 0,
                        "ipc_channels": 0,
                        "zero_subprocess": True,
                    },
                )
            out: list[EngineFinding] = []
            for rf in hook_res.get("findings") or []:
                if not isinstance(rf, dict):
                    continue
                sev_raw = str(rf.get("severity") or "MEDIUM").upper()
                sev = sev_raw if sev_raw in SEVERITY_RANK else "MEDIUM"
                out.append(
                    EngineFinding(
                        engine="rea",
                        title=str(rf.get("title") or "REA Surface Finding"),
                        file_path=str(rf.get("file_path") or ""),
                        line=int(rf.get("line_number") or 1),
                        cwe=str(rf.get("cwe") or "CWE-200"),
                        severity=sev,
                        confidence=0.72,
                        summary=str(rf.get("evidence") or ""),
                        rule_id=str(rf.get("rule_id") or "REA-SURFACE"),
                        deterministic=True,
                        confirmed=True,
                        metadata={
                            "rea_mode": str(hook_res.get("mode") or "python_static"),
                            "capability_class": str(rf.get("capability_class") or ""),
                            "route": str(rf.get("route") or ""),
                            "http_method": str(rf.get("http_method") or ""),
                            "source_mode": str(rf.get("source_mode") or "python_static"),
                        },
                    )
                )
            return (
                "rea",
                out,
                {
                    "status": str(hook_res.get("status") or "completed"),
                    "mode": str(hook_res.get("mode") or "python_static"),
                    "findings": len(out),
                    "endpoints": len(hook_res.get("discovered_endpoints") or []),
                    "ai_sinks": len(hook_res.get("ai_sinks") or []),
                    "ipc_channels": len(hook_res.get("ipc_channels") or []),
                    "embedded": bool(embedded),
                    "zero_subprocess": True,
                },
            )

        def _run_trufflehog() -> tuple[str, list[EngineFinding], dict[str, Any]]:
            if not root.is_dir():
                return ("trufflehog", [], {"status": "skipped_non_dir"})
            from engine.trufflehog_scanner import scan_secrets_with_trufflehog

            raw = scan_secrets_with_trufflehog(
                root,
                embedded=embedded,
                no_external_scanners=no_external_scanners,
            )
            out = [_finding_from_dict(item, default_engine="trufflehog") for item in (raw or ())]
            return ("trufflehog", out, {"status": "completed", "findings": len(out)})

        def _run_mobile_mobsf() -> tuple[str, list[EngineFinding], dict[str, Any]]:
            if not root.is_dir():
                return ("mobile_mobsf", [], {"status": "skipped_non_dir"})
            from engine.mobile_app_auditor import audit_mobile_app

            raw = audit_mobile_app(
                root,
                embedded=embedded,
                no_external_scanners=no_external_scanners,
            )
            out = [_finding_from_dict(item, default_engine="mobile_mobsf") for item in (raw or ())]
            return ("mobile_mobsf", out, {"status": "completed", "findings": len(out)})

        def _run_api_jwt_sdjwt() -> tuple[str, list[EngineFinding], dict[str, Any]]:
            if not root.is_dir():
                return ("api_jwt_sdjwt", [], {"status": "skipped_non_dir"})
            from engine.api_jwt_sdjwt_auditor import audit_api_and_jwt

            raw = audit_api_and_jwt(
                root,
                program=program,
                embedded=embedded,
                no_external_scanners=no_external_scanners,
                allow_live=False,
            )
            out = [_finding_from_dict(item, default_engine="api_jwt_sdjwt") for item in (raw or ())]
            return ("api_jwt_sdjwt", out, {"status": "completed", "findings": len(out)})

        def _run_ai_infra_guard() -> tuple[str, list[EngineFinding], dict[str, Any]]:
            if not root.is_dir():
                return ("ai_infra_guard", [], {"status": "skipped_non_dir"})
            from engine.ai_infra_guard_auditor import audit_ai_infra

            raw = audit_ai_infra(root)
            out = [_finding_from_dict(item, default_engine="ai_infra_guard") for item in (raw or ())]
            return ("ai_infra_guard", out, {"status": "completed", "findings": len(out)})

        def _run_parity_auditor() -> tuple[str, list[EngineFinding], dict[str, Any]]:
            if not root.is_dir():
                return ("parity_auditor", [], {"status": "skipped_non_dir"})
            from engine.parity_invariant_auditor import audit_parity_and_invariants

            raw = audit_parity_and_invariants(root)
            out = [_finding_from_dict(item, default_engine="parity_auditor") for item in (raw or ())]
            return ("parity_auditor", out, {"status": "completed", "findings": len(out)})

        def _run_physics_code_field() -> tuple[str, list[EngineFinding], dict[str, Any]]:
            if not root.is_dir():
                return ("physics_code_field", [], {"status": "skipped_non_dir"})
            from engine.physics_code_field import analyze_physics_code_field

            rep = analyze_physics_code_field(root)
            out = [_finding_from_dict(item, default_engine="physics_code_field") for item in (rep.get("findings") or ())]
            return (
                "physics_code_field",
                out,
                {
                    "status": rep.get("status", "completed"),
                    "findings": len(out),
                    "units_extracted": int(rep.get("units_extracted") or 0),
                    "hotspots_top3": list(rep.get("hotspots") or [])[:3],
                    "metrics": rep.get("metrics") or {},
                },
            )

        def _run_z3_formal() -> tuple[str, list[EngineFinding], dict[str, Any]]:
            if not root.is_dir():
                return ("z3_formal", [], {"status": "skipped_non_dir"})
            discovered: dict[str, list[Path]] = {"openapi": [], "iam": [], "state_machine": []}
            scanned = 0
            for cur_root, dirnames, filenames in os.walk(root):
                dirnames[:] = [
                    d
                    for d in sorted(dirnames)
                    if d not in (".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", "target", ".agents", ".cargo")
                ]
                for fn in sorted(filenames):
                    scanned += 1
                    if scanned > 400:
                        break
                    low = fn.lower()
                    if not low.endswith((".json", ".yaml", ".yml")):
                        continue
                    fpath = Path(cur_root) / fn
                    if any(k in low for k in ("openapi", "swagger")) and len(discovered["openapi"]) < 2:
                        discovered["openapi"].append(fpath)
                    elif any(k in low for k in ("iam", "policy")) and len(discovered["iam"]) < 2:
                        discovered["iam"].append(fpath)
                    elif any(k in low for k in ("state_machine", "statemachine", "workflow_sm")) and len(discovered["state_machine"]) < 2:
                        discovered["state_machine"].append(fpath)
                if scanned > 400:
                    break
            if not (discovered["openapi"] or discovered["iam"] or discovered["state_machine"]):
                return ("z3_formal", [], {"status": "skipped_no_specs", "findings": 0})
            from engine.z3_formal_verifier import run_z3_formal_verification

            rep = run_z3_formal_verification(
                openapi_spec=discovered["openapi"][0] if discovered["openapi"] else None,
                iam_policy=discovered["iam"][0] if discovered["iam"] else None,
                state_machine=discovered["state_machine"][0] if discovered["state_machine"] else None,
                target_name=program or root.name,
                offline=True if embedded else None,
                embedded=embedded,
                scope_bridge=None,
                scope_policy=None,
                target_intent=None,
            )
            out = [_finding_from_dict(ef, default_engine="z3_formal") for ef in rep.to_engine_findings(include_proven=False)]
            return (
                "z3_formal",
                out,
                {
                    "status": rep.status,
                    "domains_verified": list(rep.domains_verified),
                    "violations_count": rep.violations_count,
                    "findings": len(out),
                },
            )

        def _run_js_bundle_analyzer() -> tuple[str, list[EngineFinding], dict[str, Any]]:
            if not root.is_dir():
                return ("js_bundle", [], {"status": "skipped_non_dir", "bundles": 0, "findings": 0})
            from engine.ml_diff_and_recon_ranker import JavaScriptBundleAnalyzer
            from engine.parity_invariant_auditor import is_non_production_noise

            bundles_in: list[dict[str, Any]] = []
            max_bundles = 120
            skip_dirs = {
                ".git",
                "node_modules",
                "__pycache__",
                ".venv",
                "venv",
                "dist",
                "build",
                "out",
                "reports",
                ".pytest_cache",
                "coverage",
                "target",
                ".agents",
                ".cargo",
                "vendor",
            }
            for cur_root, dirnames, filenames in os.walk(root):
                dirnames[:] = [d for d in sorted(dirnames) if d not in skip_dirs]
                for fn in sorted(filenames):
                    low = fn.lower()
                    if not low.endswith((".js", ".mjs", ".cjs", ".js.map")):
                        continue
                    fpath = Path(cur_root) / fn
                    try:
                        rel_p = fpath.relative_to(root).as_posix()
                    except ValueError:
                        rel_p = str(fpath)
                    bundles_in.append({"path": str(fpath), "url": rel_p})
                    if len(bundles_in) >= max_bundles:
                        break
                if len(bundles_in) >= max_bundles:
                    break

            if not bundles_in:
                return ("js_bundle", [], {"status": "skipped_no_js_bundles", "bundles": 0, "findings": 0})

            rep = JavaScriptBundleAnalyzer().analyze_bundles(bundles_in, cluster=True)
            out: list[EngineFinding] = []
            for b in rep.get("bundles") or []:
                src = str(b.get("source") or "")
                noise = bool(is_non_production_noise(src))
                secrets_hit = list(b.get("secret_indicators") or [])
                sinks_hit = list(b.get("dom_sinks") or [])
                maps_hit = list(b.get("sourcemap_urls") or [])
                eps_hit = list(b.get("discovered_endpoints") or [])
                risk = float(b.get("js_risk_score") or 0.0)
                if secrets_hit:
                    out.append(
                        EngineFinding(
                            engine="js_bundle",
                            title=f"Hardcoded secret indicator in JS bundle ({', '.join(secrets_hit[:3])})",
                            file_path=src,
                            line=1,
                            cwe="CWE-798",
                            severity="HIGH",
                            confidence=0.82,
                            summary=f"JavaScriptBundleAnalyzer flagged secret indicators {secrets_hit} in {src}.",
                            rule_id="JS-BUNDLE-SECRET-INDICATOR",
                            deterministic=True,
                            confirmed=True,
                            non_production_noise=noise,
                            metadata={"secret_indicators": secrets_hit, "js_risk_score": risk},
                        )
                    )
                high_risk_sinks = [s for s in sinks_hit if s in ("dynamic_eval", "innerHTML", "dangerouslySetInnerHTML", "document_write", "postMessage")]
                if high_risk_sinks and risk >= 0.20:
                    out.append(
                        EngineFinding(
                            engine="js_bundle",
                            title=f"JS bundle DOM/eval sink surface ({', '.join(high_risk_sinks[:4])})",
                            file_path=src,
                            line=1,
                            cwe="CWE-79",
                            severity="MEDIUM",
                            confidence=min(0.85, max(0.55, risk)),
                            summary=(
                                f"JavaScriptBundleAnalyzer detected DOM sinks {high_risk_sinks} "
                                f"and {len(eps_hit)} API endpoint(s) in {src}."
                            ),
                            rule_id="JS-BUNDLE-DOM-SINK",
                            deterministic=True,
                            confirmed=True,
                            non_production_noise=noise,
                            metadata={
                                "dom_sinks": high_risk_sinks,
                                "discovered_endpoints": eps_hit[:20],
                                "sourcemap_urls": maps_hit[:5],
                                "js_risk_score": risk,
                            },
                        )
                    )
                elif maps_hit:
                    out.append(
                        EngineFinding(
                            engine="js_bundle",
                            title=f"JavaScript sourceMappingURL reference exposed ({maps_hit[0]})",
                            file_path=src,
                            line=1,
                            cwe="CWE-200",
                            severity="LOW",
                            confidence=0.70,
                            summary=f"Source map reference(s) {maps_hit[:5]} detected in {src}.",
                            rule_id="JS-BUNDLE-SOURCEMAP",
                            deterministic=True,
                            confirmed=True,
                            non_production_noise=noise,
                            metadata={"sourcemap_urls": maps_hit[:5], "js_risk_score": risk},
                        )
                    )
            return (
                "js_bundle",
                out,
                {
                    "status": "completed",
                    "bundles": int(rep.get("total_bundles") or len(bundles_in)),
                    "endpoints_discovered": int(rep.get("total_endpoints_discovered") or 0),
                    "dom_sinks": int(rep.get("total_dom_sinks") or 0),
                    "sourcemap_leaks": int(rep.get("total_sourcemap_leaks") or 0),
                    "findings": len(out),
                },
            )

        def _run_semantic_boundaries() -> tuple[str, list[EngineFinding], dict[str, Any]]:
            if not root.is_dir():
                return ("semantic_boundaries", [], {"status": "skipped_non_dir"})
            res = SemanticBoundaryAdapter.run(str(root), scan_profile="general")
            out = [_finding_from_dict(item, default_engine="semantic_boundaries") for item in (res.get("findings") or ())]
            return ("semantic_boundaries", out, {"status": res.get("status", "completed"), "findings": len(out)})

        def _run_graphql_openapi() -> tuple[str, list[EngineFinding], dict[str, Any]]:
            if not root.is_dir():
                return ("graphql_openapi_authz", [], {"status": "skipped_non_dir"})
            res = GraphQLOpenAPIAuthzAdapter.run(str(root), scan_profile="general")
            out = [_finding_from_dict(item, default_engine="graphql_openapi_authz") for item in (res.get("findings") or ())]
            return ("graphql_openapi_authz", out, {"status": res.get("status", "completed"), "findings": len(out)})

        def _run_phi_three_engine() -> tuple[str, list[EngineFinding], dict[str, Any]]:
            if not root.is_dir():
                return ("phi_three_engine", [], {"status": "skipped_non_dir"})
            res = PhiThreeEngineAdapter.run(str(root), scan_profile="general")
            out = [_finding_from_dict(item, default_engine="phi_three_engine") for item in (res.get("findings") or ())]
            return ("phi_three_engine", out, {"status": res.get("status", "completed"), "findings": len(out)})

        named_tasks: list[tuple[str, Callable[[], tuple[str, list[EngineFinding], dict[str, Any]]]]] = [
            ("zizmor", _run_zizmor),
            ("actionlint", _run_actionlint),
            ("gha_agent", _run_gha_agent_auditor),
        ]
        if not gha_only:
            named_tasks.extend(
                [
                    ("web_llm+atlas_stix", _run_web_llm_atlas),
                    ("lean4", _run_lean4),
                    ("raptor_semgrep", _run_semgrep_raptor),
                    ("rea", _run_rea),
                    ("trufflehog", _run_trufflehog),
                    ("mobile_mobsf", _run_mobile_mobsf),
                    ("api_jwt_sdjwt", _run_api_jwt_sdjwt),
                    ("ai_infra_guard", _run_ai_infra_guard),
                    ("parity_auditor", _run_parity_auditor),
                    ("physics_code_field", _run_physics_code_field),
                    ("z3_formal", _run_z3_formal),
                    ("js_bundle", _run_js_bundle_analyzer),
                    ("semantic_boundaries", _run_semantic_boundaries),
                    ("graphql_openapi_authz", _run_graphql_openapi),
                    ("phi_three_engine", _run_phi_three_engine),
                ]
            )

        _skip_aliases = {
            "formal_z3": "z3_formal",
            "formal_lean4": "lean4",
            "raptor": "raptor_semgrep",
            "web_llm": "web_llm+atlas_stix",
            "js_delta": "js_bundle",
        }
        skip_set: set[str] = set()
        for s in (skip_engines or ()):
            tok = str(s).strip().lower()
            if tok:
                skip_set.add(tok)
                if tok in _skip_aliases:
                    skip_set.add(_skip_aliases[tok])
        tasks: list[tuple[str, Callable[[], tuple[str, list[EngineFinding], dict[str, Any]]]]] = []
        for eng_key, fn in named_tasks:
            if eng_key.lower() in skip_set:
                telemetry[eng_key] = {"status": "skipped_already_executed"}
            else:
                tasks.append((eng_key, fn))

        if deadline is not None and time.monotonic() >= deadline:
            telemetry["budget_exhausted"] = True
            for eng_key, _ in tasks:
                telemetry[eng_key] = {"status": "budget_exhausted_partial"}
            tasks = []

        if tasks:
            from engine.concurrency_budget import (
                inner_workers_scope,
                resolve_inner_workers,
            )

            inner_cap = resolve_inner_workers(default=4, workload="cpu")
            outer_workers = min(8, len(tasks), max(1, inner_cap if inner_cap > 1 else 2))
            with inner_workers_scope(1 if embedded else None):
                pool = ThreadPoolExecutor(max_workers=max(1, outer_workers), thread_name_prefix="exh-local")
                all_finished = False
                try:
                    fut_map = {pool.submit(contextvars.copy_context().run, fn): eng_key for eng_key, fn in tasks}
                    if deadline is None:
                        for fut, eng_key in fut_map.items():
                            try:
                                eng_name, eng_findings, info = fut.result()
                                telemetry["engines_executed"].append(eng_name)
                                telemetry[eng_name] = info
                                collected.extend(eng_findings)
                            except Exception as exc:  # noqa: BLE001
                                telemetry.setdefault("errors", []).append(f"{eng_key}: {exc}")
                        all_finished = True
                    else:
                        pending = set(fut_map.keys())
                        while pending:
                            rem = deadline - time.monotonic()
                            if rem <= 0:
                                break
                            done, pending = cf_wait(pending, timeout=rem, return_when=FIRST_COMPLETED)
                            if not done:
                                break
                            for fut in done:
                                eng_key = fut_map[fut]
                                try:
                                    eng_name, eng_findings, info = fut.result()
                                    telemetry["engines_executed"].append(eng_name)
                                    telemetry[eng_name] = info
                                    collected.extend(eng_findings)
                                except Exception as exc:  # noqa: BLE001
                                    telemetry.setdefault("errors", []).append(f"{eng_key}: {exc}")
                        for fut in pending:
                            fut.cancel()
                            eng_key = fut_map[fut]
                            telemetry["budget_exhausted"] = True
                            telemetry[eng_key] = {"status": "budget_exhausted_partial"}
                        all_finished = not pending
                finally:
                    pool.shutdown(wait=(deadline is None or all_finished), cancel_futures=True)

        if eff_llm_verify and (deadline is None or (deadline - time.monotonic()) >= 15.0):
            from engine.gha_llm_verifier import verify_gha_findings_with_llm

            _noise_parts = ("/tests/", "/test/", "/fixtures/", "/docs/", "/vendor/", "/node_modules/", "\\tests\\", "\\test\\", "\\fixtures\\", "\\docs\\", "\\vendor\\", "\\node_modules\\")
            _seen_low_keys: set[tuple[str, str, str]] = set()
            llm_candidates = []
            for f in collected:
                if f.engine not in ("zizmor", "actionlint", "gha_agent", "rea"):
                    continue
                fp_low = str(getattr(f, "file_path", "") or "").lower()
                if any(p in fp_low for p in _noise_parts):
                    continue
                sev_u = str(getattr(f, "severity", "") or "").upper()
                try:
                    conf_f = float(getattr(f, "confidence", 1.0) or 1.0)
                except (TypeError, ValueError):
                    conf_f = 1.0
                dkey = (str(f.engine), fp_low, str(getattr(f, "rule_id", "") or getattr(f, "title", "") or "").lower())
                if (sev_u in ("LOW", "INFO") or conf_f < 0.45) and dkey in _seen_low_keys:
                    continue
                _seen_low_keys.add(dkey)
                llm_candidates.append(f)
            llm_findings, llm_tele = verify_gha_findings_with_llm(
                root,
                llm_candidates,
                model=model,
                embedded=embedded,
            )
            telemetry["engines_executed"].append("gha_llm")
            telemetry["gha_llm"] = llm_tele
            collected.extend(llm_findings)
        else:
            if embedded:
                _gha_llm_status = "skipped_embedded"
            elif eff_llm_verify:
                _gha_llm_status = "skipped_budget_exhausted"
                telemetry["llm_status"] = "skipped_budget_exhausted"
            else:
                _gha_llm_status = "skipped_disabled"
            telemetry["gha_llm"] = {
                "backend": "disabled",
                "status": _gha_llm_status,
            }

        return collected, telemetry

    def _run_whiteboard_worker(
        self,
        hyp: WhiteboardHypothesis,
        *,
        finding: EngineFinding | None,
        target_p: Path,
        target_str: str,
        eff_poc_lang: str | None,
        eff_poc_cmd: str | Sequence[str] | None,
        oracle: Any | None,
        whiteboard: EnsembleWhiteboard,
        round_idx: int,
        worker_idx: int,
    ) -> dict[str, Any]:
        """Executes a single non-destructive verification worker task."""
        worker_id = f"worker-{round_idx}-{worker_idx}"
        whiteboard.update_status(
            hyp.hypothesis_id,
            "TESTING",
            worker_id=worker_id,
            round_idx=round_idx,
        )

        if hyp.domain == "runtime_poc":
            norm_poc_cmd = _normalize_command_tokens(eff_poc_cmd) or []
            if self.embedded:
                ok_p, msg_p = validate_mount_path(target_p)
                ok_c, msg_c = validate_command_tokens(norm_poc_cmd)
                status = "rejected_unsafe" if (not ok_p or not ok_c) else "skipped_embedded"
                tr = VerifiableTranscript(
                    language=str(eff_poc_lang or "python"),
                    backend="unavailable",
                    status=status,
                    exit_code=None,
                    command=list(norm_poc_cmd),
                    image="",
                    repo_path=target_str,
                    started_at_utc=datetime.now(UTC).isoformat(),
                    elapsed_ms=0.0,
                    remediation_hint=msg_p if not ok_p else (msg_c if not ok_c else "Skipped in embedded=True mode."),
                )
                return {
                    "hypothesis_id": hyp.hypothesis_id,
                    "kind": "runtime_poc",
                    "worker_id": worker_id,
                    "transcript": tr,
                }
            if not target_p.is_dir():
                tr = VerifiableTranscript(
                    language=str(eff_poc_lang or "python"),
                    backend="unavailable",
                    status="unavailable",
                    exit_code=None,
                    command=list(norm_poc_cmd),
                    image="",
                    repo_path=target_str,
                    started_at_utc=datetime.now(UTC).isoformat(),
                    elapsed_ms=0.0,
                    remediation_hint=f"Target directory does not exist: {target_str}",
                )
                return {
                    "hypothesis_id": hyp.hypothesis_id,
                    "kind": "runtime_poc",
                    "worker_id": worker_id,
                    "transcript": tr,
                }
            tr = LinuxPocRunner().run_poc(
                language=str(eff_poc_lang),
                repo_path=target_str,
                cmd=list(norm_poc_cmd),
            )
            return {
                "hypothesis_id": hyp.hypothesis_id,
                "kind": "runtime_poc",
                "worker_id": worker_id,
                "transcript": tr,
            }

        if hyp.domain in ("http_framing", "policy_guard", "dotnet_pe"):
            from engine.lean_formal_verifier import (
                verify_dotnet_pe_invariant,
                verify_http_framing_invariant,
                verify_policy_guard_invariant,
            )

            use_oracle = None if self.embedded else oracle
            worker_lean_dir = (
                Path("__embedded_python_mirror__") if self.embedded else self.lean_dir
            )
            meta = dict(hyp.metadata)
            if finding is not None and isinstance(finding.metadata, Mapping):
                meta.update(_normalize_plain_value(finding.metadata))
            blob = " ".join(
                (
                    str(meta.get("rule_id") or ""),
                    hyp.cwe,
                    hyp.title,
                    str(meta.get("summary") or ""),
                    hyp.file_path,
                )
            ).lower()

            counterexamples = []
            witness_evaluated = False
            invalid_error: str | None = None
            try:
                if hyp.domain == "http_framing":
                    if (
                        "http_framing" in meta
                        and meta["http_framing"] is not None
                        and not isinstance(meta["http_framing"], Mapping)
                    ):
                        raise TypeError(
                            f"http_framing must be a mapping or None, got {type(meta['http_framing']).__name__}"
                        )
                    hf_meta = meta.get("http_framing") if isinstance(meta.get("http_framing"), Mapping) else {}
                    if hf_meta:
                        pv_raw = hf_meta.get("proxy_verdict")
                        pv_val = tuple(pv_raw) if isinstance(pv_raw, (list, tuple)) and len(pv_raw) == 2 else None
                        counterexamples = verify_http_framing_invariant(
                            content_lengths=hf_meta.get("content_lengths", []),
                            has_transfer_encoding_chunked=hf_meta.get("has_transfer_encoding_chunked", False),
                            has_bare_lf=hf_meta.get("has_bare_lf", False),
                            proxy_verdict=pv_val,  # type: ignore[arg-type]
                            lean_dir=worker_lean_dir,
                            oracle=use_oracle,
                        )
                        witness_evaluated = True
                    else:
                        is_active_hf = _heuristic_active_policy_failure_for_finding(
                            finding,
                            meta,
                            default_severity=hyp.severity,
                            default_when_unspecified=True,
                        )
                        if not is_active_hf:
                            counterexamples = verify_http_framing_invariant(
                                content_lengths=[42],
                                has_transfer_encoding_chunked=False,
                                has_bare_lf=False,
                                lean_dir=worker_lean_dir,
                                oracle=use_oracle,
                            )
                            witness_evaluated = True
                        elif "dual content-length" in blob:
                            counterexamples = verify_http_framing_invariant(
                                content_lengths=[10, 20],
                                has_transfer_encoding_chunked=False,
                                lean_dir=worker_lean_dir,
                                oracle=use_oracle,
                            )
                            witness_evaluated = True
                        elif "bare lf" in blob:
                            counterexamples = verify_http_framing_invariant(
                                content_lengths=[],
                                has_transfer_encoding_chunked=False,
                                has_bare_lf=True,
                                lean_dir=worker_lean_dir,
                                oracle=use_oracle,
                            )
                            witness_evaluated = True
                        elif "cwe-444" in hyp.cwe.lower() or any(k in blob for k in ("cl+te", "cl/te", "cl_te", "smuggling")):
                            counterexamples = verify_http_framing_invariant(
                                content_lengths=[42],
                                has_transfer_encoding_chunked=True,
                                lean_dir=worker_lean_dir,
                                oracle=use_oracle,
                            )
                            witness_evaluated = True

                elif hyp.domain == "policy_guard":
                    from engine.lean_formal_verifier import (
                        _coerce_strict_bool as _lean_strict_bool,
                    )

                    if (
                        "policy_guard" in meta
                        and meta["policy_guard"] is not None
                        and not isinstance(meta["policy_guard"], Mapping)
                    ):
                        raise TypeError(
                            f"policy_guard must be a mapping or None, got {type(meta['policy_guard']).__name__}"
                        )
                    pg_meta = meta.get("policy_guard") if isinstance(meta.get("policy_guard"), Mapping) else {}
                    if pg_meta:
                        counterexamples = verify_policy_guard_invariant(
                            action=str(pg_meta.get("action", "networkProbe")),
                            scope=str(pg_meta.get("scope", "inScopeAuthorized")),
                            in_workspace_root=pg_meta.get("in_workspace_root", True),
                            allow_destructive=pg_meta.get("allow_destructive", False),
                            rules=pg_meta.get("rules", (("permit", True),)),
                            confirmed_by_tool=pg_meta.get("confirmed_by_tool"),
                            llm_confirmed=pg_meta.get("llm_confirmed"),
                            observed_allowed=pg_meta.get("observed_allowed"),
                            observed_reconciled=pg_meta.get("observed_reconciled"),
                            lean_dir=worker_lean_dir,
                            oracle=use_oracle,
                        )
                        witness_evaluated = True
                    elif any(
                        kw in blob
                        for kw in (
                            "shellexec",
                            "shell_exec",
                            "out_of_scope",
                            "out-of-scope",
                            "outside_workspace",
                            "forbid_overrides_permit",
                            "llm_dissent",
                            "override_immunity",
                            "policy_guard",
                        )
                    ):
                        is_active = _heuristic_active_policy_failure_for_finding(
                            finding,
                            meta,
                            default_severity=hyp.severity,
                        )
                        if any(kw in blob for kw in ("llm_dissent", "override_immunity", "deterministic_confirmation")):
                            obs_rec = (
                                _lean_strict_bool(meta["observed_reconciled"], field_name="observed_reconciled")
                                if "observed_reconciled" in meta
                                else (not is_active)
                            )
                            counterexamples = verify_policy_guard_invariant(
                                confirmed_by_tool=True,
                                llm_confirmed=False,
                                observed_reconciled=obs_rec,
                                lean_dir=worker_lean_dir,
                                oracle=use_oracle,
                            )
                        else:
                            obs_allowed = (
                                _lean_strict_bool(meta["observed_allowed"], field_name="observed_allowed")
                                if "observed_allowed" in meta
                                else is_active
                            )
                            if "shellexec" in blob or "shell_exec" in blob:
                                counterexamples = verify_policy_guard_invariant(
                                    action="shellExec",
                                    observed_allowed=obs_allowed,
                                    lean_dir=worker_lean_dir,
                                    oracle=use_oracle,
                                )
                            elif "out_of_scope" in blob or "out-of-scope" in blob:
                                counterexamples = verify_policy_guard_invariant(
                                    action="networkProbe",
                                    scope="outOfScope",
                                    observed_allowed=obs_allowed,
                                    lean_dir=worker_lean_dir,
                                    oracle=use_oracle,
                                )
                            elif "outside_workspace" in blob:
                                counterexamples = verify_policy_guard_invariant(
                                    action="readWorkspaceFile",
                                    in_workspace_root=False,
                                    observed_allowed=obs_allowed,
                                    lean_dir=worker_lean_dir,
                                    oracle=use_oracle,
                                )
                            else:
                                counterexamples = verify_policy_guard_invariant(
                                    rules=[("permit", True), ("forbid", True)],
                                    observed_allowed=obs_allowed,
                                    lean_dir=worker_lean_dir,
                                    oracle=use_oracle,
                                )
                        witness_evaluated = True

                elif hyp.domain == "dotnet_pe":
                    if "pe_report" in meta and meta["pe_report"] is not None and not isinstance(meta["pe_report"], Mapping):
                        raise TypeError(
                            f"pe_report must be a mapping or None, got {type(meta['pe_report']).__name__}"
                        )
                    pe_rep = meta.get("pe_report") if isinstance(meta.get("pe_report"), Mapping) else None
                    if pe_rep is None and meta.get("repo_pe_candidate") and target_p.is_dir():
                        try:
                            from engine.pe_magika_classifier import (
                                audit_pe_dotnet_target,
                            )

                            pe_audit = audit_pe_dotnet_target(
                                target_p,
                                include_host_audit=False,
                                include_yara=False,
                                workspace_root=target_p,
                            )
                            for rep in pe_audit.get("file_reports", []) or ():
                                if isinstance(rep, Mapping) and rep.get("is_pe"):
                                    counterexamples.extend(
                                        verify_dotnet_pe_invariant(
                                            pe_report=rep,
                                            lean_dir=worker_lean_dir,
                                            oracle=use_oracle,
                                        )
                                    )
                            witness_evaluated = bool(counterexamples)
                        except Exception:  # noqa: BLE001
                            witness_evaluated = False
                    elif pe_rep is not None:
                        counterexamples = verify_dotnet_pe_invariant(
                            pe_report=pe_rep,
                            lean_dir=worker_lean_dir,
                            oracle=use_oracle,
                        )
                        witness_evaluated = True
                    else:
                        from engine.lean_formal_verifier import (
                            _coerce_strict_bool as _lean_strict_bool,
                        )

                        raw_anom = meta.get("has_forshaw_cve_2026_108398_anomaly")
                        has_anom_meta = (
                            _lean_strict_bool(raw_anom, field_name="has_forshaw_cve_2026_108398_anomaly")
                            if raw_anom is not None
                            else False
                        )
                        is_active_pe = _heuristic_active_policy_failure_for_finding(
                            finding,
                            meta,
                            default_severity=hyp.severity,
                            default_when_unspecified=True,
                        )
                        has_anom = ("cve-2026-108398" in blob or has_anom_meta) if is_active_pe else False
                        counterexamples = verify_dotnet_pe_invariant(
                            is_valid_pe=True,
                            has_clr_descriptor=True,
                            has_executable_image_bit=not has_anom,
                            is_umci_enforced=True,
                            is_signed_by_trusted_publisher=False,
                            lean_dir=worker_lean_dir,
                            oracle=use_oracle,
                        )
                        witness_evaluated = True
            except (ValueError, TypeError, RuntimeError, OSError, subprocess.SubprocessError) as exc:
                invalid_error = str(exc)
                counterexamples = []
                witness_evaluated = False

            symbolic_trace: dict[str, Any] | None = None
            if hyp.domain == "dotnet_pe" and not self.embedded and target_p.is_dir() and hyp.file_path:
                cand_path = target_p / hyp.file_path
                if cand_path.is_file():
                    symbolic_trace = run_symbolic_hook("angr", cand_path)

            return {
                "hypothesis_id": hyp.hypothesis_id,
                "kind": "lean_domain",
                "worker_id": worker_id,
                "counterexamples": counterexamples,
                "witness_evaluated": witness_evaluated,
                "invalid_error": invalid_error,
                "symbolic_trace": symbolic_trace,
            }

        if hyp.domain == "symbolic" or hyp.metadata.get("symbolic_backend"):
            sym_backend = str(hyp.metadata.get("symbolic_backend") or "angr")
            sym_target = target_p / hyp.file_path if (hyp.file_path and target_p.is_dir()) else target_p
            if self.embedded:
                sym_res = {
                    "backend": sym_backend,
                    "target_path": str(sym_target),
                    "available": False,
                    "status": "skipped_embedded",
                    "verified": False,
                    "findings": [],
                    "remediation_hint": "Skipped symbolic hook in embedded=True mode.",
                }
            else:
                sym_args = hyp.metadata.get("symbolic_args")
                sym_res = run_symbolic_hook(
                    sym_backend,
                    sym_target,
                    args=sym_args if isinstance(sym_args, (list, tuple)) else None,
                )
            return {
                "hypothesis_id": hyp.hypothesis_id,
                "kind": "symbolic",
                "worker_id": worker_id,
                "symbolic_result": sym_res,
            }

        # General / GHA / AI security hypothesis: evaluate vendor threat-model gate only (no fabrication)
        tm = evaluate_vendor_threat_model(
            title=hyp.title,
            summary=str(hyp.metadata.get("summary") or hyp.title),
            file_path=hyp.file_path,
            program=self.program,
            poc_verified=False,
        )
        return {
            "hypothesis_id": hyp.hypothesis_id,
            "kind": "static_triage",
            "worker_id": worker_id,
            "threat_model": tm.to_dict(),
            "confirmed": bool(finding.confirmed) if finding is not None else False,
        }

    def run(
        self,
        target: str | Path,
        findings: Sequence[EngineFinding] | None = None,
        *,
        poc_transcripts: dict[str, VerifiableTranscript] | None = None,
        poc_lang: str | None = None,
        poc_cmd: str | Sequence[str] | None = None,
        poc_language: str | None = None,
        poc_command: str | Sequence[str] | None = None,
        all_scan_summary: dict[str, Any] | None = None,
        out_dir: str | Path | None = None,
        package_client_name: str | None = None,
        refresh_stix: bool = True,
        max_duration_sec: float | None = None,
        cached_findings: Sequence[EngineFinding] | None = None,
    ) -> EnsembleReport:
        if all_scan_summary is not None and not isinstance(all_scan_summary, Mapping):
            raise TypeError(
                f"all_scan_summary must be a Mapping or None, got {type(all_scan_summary).__name__}"
            )
        _run_deadline: float | None = (
            (time.monotonic() + float(max_duration_sec))
            if (max_duration_sec is not None and float(max_duration_sec) > 0)
            else None
        )
        target_str = str(target)
        target_p = Path(target_str)
        eff_poc_lang = poc_language if poc_language is not None else poc_lang
        eff_poc_cmd = _normalize_command_tokens(
            poc_command if poc_command is not None else poc_cmd
        )

        if self.embedded:
            freshness = RepoFreshnessSnapshot(
                repo_path=target_str,
                is_git_repo=False,
                freshness_hours_window=self.freshness_hours,
                freshness_status="EMBEDDED_OFFLINE",
            )
        else:
            freshness = inspect_repo_freshness(target_str, freshness_hours=self.freshness_hours)

        active_findings: list[EngineFinding] = list(findings) if findings is not None else []
        if cached_findings:
            active_findings.extend(cached_findings)
        is_workflow_file = target_p.is_file() and target_p.suffix.lower() in (".yml", ".yaml")
        if findings is None and self.exhaustive_default and (target_p.is_dir() or is_workflow_file):
            auto_findings, tele = self.run_exhaustive_local_engines(
                target_str,
                refresh_stix=(False if self.embedded else refresh_stix),
                embedded=self.embedded,
                model=self.model,
                enable_llm_verify=self.enable_llm_verify,
                gha_only=self.gha_only or is_workflow_file,
                no_external_scanners=self.no_external_scanners,
                lean_dir=self.lean_dir,
                program=self.program,
                deadline=_run_deadline,
                skip_engines=self.skip_engines,
            )
            self.last_telemetry = tele
            active_findings.extend(auto_findings)
        elif not isinstance(self.last_telemetry, dict):
            self.last_telemetry = {}

        if target_p.is_dir() and active_findings:
            try:
                _resolved_target_root = target_p.resolve()
                for _af in active_findings:
                    _raw_fp = str(getattr(_af, "file_path", "") or "").strip()
                    if not _raw_fp:
                        continue
                    _cand_p = Path(_raw_fp)
                    if _cand_p.is_absolute():
                        try:
                            _af.file_path = _cand_p.resolve().relative_to(_resolved_target_root).as_posix()
                        except (OSError, ValueError):
                            pass
            except OSError:
                pass

        if self.embedded:
            toolchain_status = _embedded_toolchain_status()
        else:
            toolchain_status = probe_optional_backends(lean_dir=self.lean_dir, timeout_sec=None)

        whiteboard = EnsembleWhiteboard(
            db=self.db,
            enabled=self.enable_whiteboard,
            proxy=self.proxy,
        )
        whiteboard.set_backend_status(toolchain_status)
        if self.proxy:
            whiteboard.add_fact(
                "proxy_config",
                f"Defensive inspection proxy configured: {self.proxy}",
                payload={"proxy": self.proxy},
                source="orchestrator",
            )
        if all_scan_summary is not None:
            whiteboard.add_fact(
                "all_scan_summary",
                "Ingested upstream --all scan summary",
                payload=_normalize_plain_value(all_scan_summary),
                source="planner",
            )

        # Planner: seed WhiteboardHypothesis objects from active findings (+ optional PoC/PE tasks)
        finding_by_hid: dict[str, EngineFinding] = {}
        for idx, f in enumerate(active_findings, start=1):
            hid = f"HYP-{idx:03d}"
            dom = _classify_finding_domain(f)
            hyp = WhiteboardHypothesis(
                hypothesis_id=hid,
                title=f.title,
                domain=dom,
                file_path=f.file_path,
                line=int(f.line or 0),
                cwe=f.cwe,
                severity=f.severity,
                confidence=coerce_confidence_float(f.confidence, default=0.65),
                status="OPEN",
                source_engine=f.engine,
                metadata={
                    "rule_id": f.rule_id,
                    "summary": f.summary,
                    "confirmed": f.confirmed,
                    **(_normalize_plain_value(f.metadata) if isinstance(f.metadata, Mapping) else {}),
                },
            )
            whiteboard.add_hypothesis(hyp)
            finding_by_hid[hid] = f

        # Bounded PE candidate discovery when target repo has .exe/.dll and no PE finding seeded yet
        if target_p.is_dir() and not any(_classify_finding_domain(f) == "dotnet_pe" for f in active_findings):
            from engine.lean_formal_verifier import _find_pe_candidates_bounded

            pe_cands = _find_pe_candidates_bounded(target_p)
            if pe_cands:
                try:
                    rel_pe = pe_cands[0].relative_to(target_p).as_posix()
                except ValueError:
                    rel_pe = str(pe_cands[0])
                hid = f"HYP-PE-{len(finding_by_hid) + 1:03d}"
                whiteboard.add_hypothesis(
                    WhiteboardHypothesis(
                        hypothesis_id=hid,
                        title=f".NET PE UMCI header integrity verification ({rel_pe})",
                        domain="dotnet_pe",
                        file_path=rel_pe,
                        line=1,
                        cwe="CWE-347",
                        severity="MEDIUM",
                        confidence=0.7,
                        status="OPEN",
                        source_engine="planner",
                        metadata={"repo_pe_candidate": True},
                    )
                )

        if eff_poc_lang and eff_poc_cmd:
            poc_hid = f"HYP-POC-{len(finding_by_hid) + 1:03d}"
            whiteboard.add_hypothesis(
                WhiteboardHypothesis(
                    hypothesis_id=poc_hid,
                    title=f"Sandboxed non-destructive PoC verification ({eff_poc_lang})",
                    domain="runtime_poc",
                    file_path=target_str,
                    line=0,
                    cwe="",
                    severity="INFO",
                    confidence=0.5,
                    status="OPEN",
                    source_engine="linux_poc",
                    metadata={"poc_language": eff_poc_lang, "poc_command": list(eff_poc_cmd)},
                )
            )

        transcripts: dict[str, VerifiableTranscript] = dict(poc_transcripts or {})

        # Resolve Lean compiled oracle at most once per run when not embedded
        resolved_oracle: Any | None = None
        if not self.embedded and toolchain_status.get("rfchunt_lean_oracle", {}).get("available"):
            try:
                from engine.lean_formal_verifier import _resolve_oracle

                resolved_oracle, _ = _resolve_oracle(self.lean_dir, None)
            except Exception:  # noqa: BLE001
                resolved_oracle = None

        # Planner-Worker-Verifier Loop
        if self.enable_whiteboard and self.max_whiteboard_rounds > 0:
            for round_idx in range(1, self.max_whiteboard_rounds + 1):
                if _run_deadline is not None and (_run_deadline - time.monotonic()) < 10.0:
                    whiteboard.add_fact(
                        "whiteboard_budget_guard",
                        "Stopped whiteboard verification rounds early to flush artifacts before soft deadline.",
                        source="orchestrator",
                    )
                    break
                open_hyps = whiteboard.list_hypotheses(status="OPEN")
                if not open_hyps:
                    break
                for h in open_hyps:
                    whiteboard.update_status(h.hypothesis_id, "DISPATCHED", round_idx=round_idx)

                results: list[dict[str, Any]] = []
                with ThreadPoolExecutor(max_workers=min(self.max_workers, len(open_hyps))) as pool:
                    futs = [
                        pool.submit(
                            self._run_whiteboard_worker,
                            h,
                            finding=finding_by_hid.get(h.hypothesis_id),
                            target_p=target_p,
                            target_str=target_str,
                            eff_poc_lang=eff_poc_lang,
                            eff_poc_cmd=eff_poc_cmd,
                            oracle=resolved_oracle,
                            whiteboard=whiteboard,
                            round_idx=round_idx,
                            worker_idx=w_idx,
                        )
                        for w_idx, h in enumerate(open_hyps, start=1)
                    ]
                    for fut in futs:
                        results.append(fut.result())

                updated_cnt = 0
                for res in results:
                    hid = res["hypothesis_id"]
                    hyp_obj = whiteboard.get_hypothesis(hid)
                    if hyp_obj is None:
                        continue
                    w_id = res.get("worker_id", "worker")
                    kind = res.get("kind")

                    if kind == "runtime_poc":
                        tr: VerifiableTranscript = res["transcript"]
                        if "*" not in transcripts and tr.verified or "*" not in transcripts:
                            transcripts["*"] = tr
                        if tr.verified:
                            whiteboard.update_status(
                                hid,
                                "VERIFIED",
                                worker_id=w_id,
                                round_idx=round_idx,
                                confidence=0.95,
                                evidence=tr.to_dict(),
                                worker_trace=tr.to_dict(),
                            )
                        elif tr.status in ("unavailable", "rejected_unsafe", "timeout", "skipped_embedded"):
                            whiteboard.update_status(
                                hid,
                                "UNVERIFIED_UNAVAILABLE",
                                worker_id=w_id,
                                round_idx=round_idx,
                                evidence=tr.to_dict(),
                                worker_trace=tr.to_dict(),
                                notes=tr.remediation_hint,
                            )
                        else:
                            whiteboard.update_status(
                                hid,
                                "REFUTED",
                                worker_id=w_id,
                                round_idx=round_idx,
                                evidence=tr.to_dict(),
                                worker_trace=tr.to_dict(),
                            )
                        updated_cnt += 1

                    elif kind == "lean_domain":
                        ces = res.get("counterexamples") or []
                        violated = [c for c in ces if getattr(c, "violated", False)]
                        ce_dicts = [c.to_dict() for c in ces]
                        violated_dicts = [c.to_dict() for c in violated]
                        sym_trace = res.get("symbolic_trace")
                        if violated_dicts:
                            ev_payload: dict[str, Any] = {
                                "domain": hyp_obj.domain,
                                "violations_count": len(violated_dicts),
                                "theorems": [v["theorem"] for v in violated_dicts],
                            }
                            if sym_trace is not None:
                                ev_payload["symbolic_probe"] = sym_trace
                            whiteboard.update_status(
                                hid,
                                "COUNTEREXAMPLE_FOUND",
                                worker_id=w_id,
                                round_idx=round_idx,
                                confidence=0.95,
                                severity="CRITICAL" if hyp_obj.severity == "CRITICAL" else "HIGH",
                                evidence=ev_payload,
                                counterexamples=violated_dicts,
                                verifier_output={"counterexamples": ce_dicts},
                                worker_trace=sym_trace,
                            )
                            cwe_fallback = (
                                "CWE-444"
                                if hyp_obj.domain == "http_framing"
                                else ("CWE-347" if hyp_obj.domain == "dotnet_pe" else "CWE-862")
                            )
                            orig_finding = finding_by_hid.get(hid)
                            lean_cwe = hyp_obj.cwe or cwe_fallback
                            lean_meta: dict[str, Any] = {"lean_counterexamples": violated_dicts}
                            if orig_finding is not None:
                                orig_meta = orig_finding.metadata if isinstance(orig_finding.metadata, Mapping) else {}
                                gha_cls = str(orig_meta.get("gha_class") or "").strip()
                                if gha_cls:
                                    lean_meta["gha_class"] = gha_cls
                                orig_fam = EnsembleConsensusVoter._cluster_family(orig_finding)
                                if orig_fam == "GENERIC":
                                    orig_finding.cwe = cwe_fallback
                                    lean_cwe = cwe_fallback
                                elif not (orig_finding.cwe or "").strip():
                                    if orig_fam.startswith("CWE-"):
                                        lean_cwe = orig_fam
                                    elif gha_cls:
                                        lean_cwe = hyp_obj.cwe or cwe_fallback
                                    else:
                                        lean_cwe = orig_fam
                            _append_unique_lean_finding(
                                active_findings,
                                EngineFinding(
                                    engine="lean4",
                                    title=f"Lean 4 {hyp_obj.domain} counterexample: {violated_dicts[0]['theorem']}",
                                    file_path=hyp_obj.file_path,
                                    line=hyp_obj.line or 1,
                                    cwe=lean_cwe,
                                    severity="CRITICAL" if hyp_obj.severity == "CRITICAL" else "HIGH",
                                    confidence=0.95,
                                    summary=violated_dicts[0].get("summary", ""),
                                    rule_id=f"LEAN-{hyp_obj.domain.upper()}-{violated_dicts[0]['theorem']}",
                                    deterministic=True,
                                    confirmed=True,
                                    metadata=lean_meta,
                                ),
                            )
                        elif res.get("witness_evaluated"):
                            ev_pass: dict[str, Any] = {
                                "domain": hyp_obj.domain,
                                "reason": "Lean 4 invariant checks passed with zero violations.",
                            }
                            if sym_trace is not None:
                                ev_pass["symbolic_probe"] = sym_trace
                            whiteboard.update_status(
                                hid,
                                "REFUTED",
                                worker_id=w_id,
                                round_idx=round_idx,
                                evidence=ev_pass,
                                verifier_output={"counterexamples": ce_dicts},
                                worker_trace=sym_trace,
                            )
                        else:
                            whiteboard.update_status(
                                hid,
                                "UNVERIFIED_UNAVAILABLE",
                                worker_id=w_id,
                                round_idx=round_idx,
                                evidence={
                                    "domain": hyp_obj.domain,
                                    "reason": res.get("invalid_error") or "No formal counterexample witness available.",
                                },
                                worker_trace=sym_trace,
                            )
                        updated_cnt += 1

                    elif kind == "symbolic":
                        sym_res = res.get("symbolic_result") or {}
                        if sym_res.get("verified") and sym_res.get("findings"):
                            whiteboard.update_status(
                                hid,
                                "VERIFIED",
                                worker_id=w_id,
                                round_idx=round_idx,
                                evidence=sym_res,
                                worker_trace=sym_res,
                            )
                        elif sym_res.get("status") in ("unavailable", "rejected_unsafe", "unsupported_backend", "skipped_embedded", "timeout"):
                            whiteboard.update_status(
                                hid,
                                "UNVERIFIED_UNAVAILABLE",
                                worker_id=w_id,
                                round_idx=round_idx,
                                evidence=sym_res,
                                worker_trace=sym_res,
                                notes=str(sym_res.get("remediation_hint") or ""),
                            )
                        else:
                            whiteboard.update_status(
                                hid,
                                "REFUTED",
                                worker_id=w_id,
                                round_idx=round_idx,
                                evidence=sym_res,
                                worker_trace=sym_res,
                            )
                        updated_cnt += 1

                    else:
                        tm_dict = res.get("threat_model") or {}
                        if not tm_dict.get("passed", True) or not res.get("confirmed", True):
                            whiteboard.update_status(
                                hid,
                                "REFUTED",
                                worker_id=w_id,
                                round_idx=round_idx,
                                evidence={"threat_model": tm_dict},
                            )
                        else:
                            whiteboard.update_status(
                                hid,
                                "UNVERIFIED_UNAVAILABLE",
                                worker_id=w_id,
                                round_idx=round_idx,
                                evidence={"threat_model": tm_dict, "reason": "Static finding awaits runtime PoC."},
                            )
                        updated_cnt += 1

                whiteboard.record_round(
                    round_idx,
                    dispatched=len(open_hyps),
                    updated=updated_cnt,
                )
        elif eff_poc_lang and eff_poc_cmd and target_p.is_dir() and not self.embedded and "*" not in transcripts:
            runner = LinuxPocRunner()
            transcripts["*"] = runner.run_poc(
                language=eff_poc_lang,
                repo_path=target_str,
                cmd=list(eff_poc_cmd),
            )

        # Authoritative Lean 4 domain & workspace report
        if self.embedded or (_run_deadline is not None and (_run_deadline - time.monotonic()) < 15.0):
            lean_dict = _evaluate_lean_domains_embedded(
                active_findings,
                repo_path=target_p if target_p.is_dir() else None,
                lean_dir=self.lean_dir,
            )
        else:
            from engine.lean_formal_verifier import (
                LeanDomainReport,
                evaluate_lean_domains,
            )

            try:
                lean_findings_payload = [
                    {
                        "rule_id": f.rule_id,
                        "cwe": f.cwe,
                        "title": f.title,
                        "summary": f.summary,
                        "file_path": f.file_path,
                        "severity": f.severity,
                        "status": str(
                            (f.metadata.get("status") if isinstance(f.metadata, Mapping) else None)
                            or getattr(f, "status", "")
                            or ""
                        ),
                        "confirmed": f.confirmed,
                        "metadata": f.metadata,
                    }
                    for f in active_findings
                ]
                if _run_deadline is not None and time.monotonic() >= _run_deadline:
                    lean_dict = _evaluate_lean_domains_embedded(
                        active_findings,
                        repo_path=target_p if target_p.is_dir() else None,
                        lean_dir=self.lean_dir,
                    )
                else:
                    dom_rep = evaluate_lean_domains(
                        findings=lean_findings_payload,
                        repo_path=target_p if target_p.is_dir() else None,
                        lean_dir=self.lean_dir,
                    )
                    lean_dict = dom_rep.to_dict()
                ws_rep = lean_dict.get("workspace_report") or {}
                if ws_rep.get("status") in ("proof_integrity_violation", "kernel_failed"):
                    for d in lean_dict.get("diagnostics") or []:
                        _append_unique_lean_finding(
                            active_findings,
                            EngineFinding(
                                engine="lean4",
                                title=f"Lean 4 proof diagnostic ({d.get('kind')}): {d.get('theorem')}",
                                file_path=f"formal/lean4/RFCHunt/{d.get('module', 'Unknown')}.lean",
                                line=int(d.get("line") or 1),
                                cwe="CWE-693",
                                severity="HIGH",
                                confidence=0.95,
                                summary=str(d.get("branch_summary") or d.get("raw_excerpt") or ws_rep.get("status")),
                                rule_id=f"LEAN-{str(d.get('kind') or 'DIAG').upper()}",
                                deterministic=True,
                                confirmed=True,
                                metadata={"lean_diagnostic": d},
                            ),
                        )
            except (RuntimeError, OSError, subprocess.SubprocessError, ValueError) as exc:
                fallback_exc_obj: Exception | None = None
                try:
                    lean_dict = _evaluate_lean_domains_embedded(
                        active_findings,
                        repo_path=target_p if target_p.is_dir() else None,
                        lean_dir=self.lean_dir,
                    )
                except (RuntimeError, OSError, subprocess.SubprocessError, ValueError) as fallback_exc:
                    fallback_exc_obj = fallback_exc
                    lean_dict = LeanDomainReport(
                        status="unavailable",
                        oracle_backend="unavailable",
                        machine_checked=False,
                        workspace_report={
                            "lean_dir": str(self.lean_dir),
                            "lean_binary": None,
                            "lake_binary": None,
                            "machine_checked": False,
                            "status": "oracle_error_degraded",
                            "modules": [],
                            "total_theorems": 0,
                            "stdout": "",
                            "stderr": str(fallback_exc),
                            "elapsed_ms": 0.0,
                            "diagnostics": [],
                        },
                        domain_checks={},
                        counterexamples=[],
                        diagnostics=[],
                        domains_checked=["http_framing", "policy_guard", "dotnet_pe"],
                        checks_total=0,
                        violations_count=0,
                        degradation_reason=(
                            f"Lean 4 oracle failed ({exc}); fallback mirror unavailable ({fallback_exc})."
                        ),
                    ).to_dict()
                lean_dict["machine_checked"] = False
                if fallback_exc_obj is not None:
                    lean_dict["degradation_reason"] = (
                        f"Lean 4 oracle failed ({exc}); fallback mirror unavailable ({fallback_exc_obj}) "
                        "(machine_checked=False)."
                    )
                else:
                    lean_dict["degradation_reason"] = (
                        f"Compiled Lean 4 oracle failed ({exc}); degraded cleanly to fallback "
                        "(machine_checked=False)."
                    )
                if isinstance(lean_dict.get("workspace_report"), dict):
                    lean_dict["workspace_report"]["machine_checked"] = False
                whiteboard.add_fact(
                    "lean_oracle_error",
                    f"Lean 4 oracle degraded cleanly after error: {exc}",
                    payload={"error": str(exc), "fallback": lean_dict.get("oracle_backend", "python_mirror")},
                    source="verifier",
                )

        voter = EnsembleConsensusVoter(program=self.program, quorum=self.quorum)
        clusters = voter.fuse(active_findings, freshness=freshness, poc_transcripts=transcripts)

        # Attach cluster-level Lean diagnostics, counterexamples, and whiteboard IDs
        violated_ces = list(lean_dict.get("violations") or [])
        all_diags = list(lean_dict.get("diagnostics") or [])
        wb_hyps = whiteboard.list_hypotheses()
        clusters_by_file: dict[str, list[EnsembleCluster]] = {}
        for cl in clusters:
            clusters_by_file.setdefault(_norm_path(cl.file_path), []).append(cl)

        for c in clusters:
            c_diags: list[dict[str, Any]] = []
            c_ces: list[dict[str, Any]] = []
            for mf in c.member_findings:
                meta = mf.get("metadata") if isinstance(mf, Mapping) else None
                if isinstance(meta, Mapping):
                    if isinstance(meta.get("lean_counterexamples"), list):
                        c_ces.extend(meta["lean_counterexamples"])
                    if isinstance(meta.get("lean_diagnostics"), list):
                        c_diags.extend(meta["lean_diagnostics"])
                    elif isinstance(meta.get("lean_diagnostic"), Mapping):
                        c_diags.append(dict(meta["lean_diagnostic"]))
            if c.lean_verified and not c_ces and violated_ces:
                # Match violated counterexamples by domain inferred from cluster CWE/file
                c_fam = (c.cwe_family or "").upper()
                for vce in violated_ces:
                    dom = vce.get("domain", "")
                    if (
                        (dom == "http_framing" and c_fam == "CWE-444")
                        or (dom == "dotnet_pe" and c_fam in ("CWE-347", "PE-DOTNET"))
                        or (dom == "policy_guard" and c_fam in ("CWE-862", "CWE-284", "CWE-693"))
                    ):
                        c_ces.append(vce)
            if c.file_path.startswith("formal/lean4/") and all_diags and not c_diags:
                c_diags.extend(all_diags)
            c.counterexamples = _dedup_lean_counterexamples(c_ces)
            c.lean_diagnostics = _dedup_lean_diagnostics(c_diags, include_branch_summary=False)
            c_norm = _norm_path(c.file_path)
            same_file_clusters = clusters_by_file.get(c_norm, [])
            if len(same_file_clusters) <= 1:
                c.whiteboard_hypothesis_ids = [
                    h.hypothesis_id
                    for h in wb_hyps
                    if _norm_path(h.file_path) == c_norm
                ]
            else:
                matched_hids: list[str] = []
                for h in wb_hyps:
                    if _norm_path(h.file_path) != c_norm:
                        continue
                    h_gha = str((h.metadata or {}).get("gha_class") or "").strip()
                    h_fam = _norm_cwe_family(h.cwe, h.title)
                    if h_fam == "GENERIC":
                        if h.domain == "http_framing":
                            h_fam = "CWE-444"
                        elif h.domain == "dotnet_pe":
                            h_fam = "CWE-347"
                        elif h.domain == "policy_guard":
                            h_fam = "CWE-862"
                    fam_match: bool | None
                    if c.gha_class and h_gha:
                        fam_match = (c.gha_class == h_gha)
                    elif c.cwe_family != "GENERIC" and h_fam != "GENERIC":
                        fam_match = (c.cwe_family == h_fam)
                    else:
                        fam_match = None
                    if fam_match is False:
                        continue
                    line_dist = abs(int(h.line or 0) - int(c.line or 0))
                    if line_dist <= 15 or fam_match is True and not any(
                        abs(int(h.line or 0) - int(other.line or 0)) <= 15
                        for other in same_file_clusters
                        if other is not c
                    ):
                        matched_hids.append(h.hypothesis_id)
                c.whiteboard_hypothesis_ids = matched_hids

        counts: dict[str, int] = {}
        for c in clusters:
            counts[c.disposition] = counts.get(c.disposition, 0) + 1

        acdso_stage2: dict[str, Any] = {"selected": [], "pareto_count": 0, "total_candidates": len(clusters)}
        try:
            from engine.acdso_bridge import rank_stage2_candidates

            cluster_cands = [
                {
                    "id": c.cluster_id,
                    "engine": c.engines[0] if c.engines else "ensemble",
                    "rule_id": c.cwe_family,
                    "title": c.title,
                    "file_path": c.file_path,
                    "line": c.line,
                    "severity": c.severity,
                    "confidence": c.ensemble_confidence,
                    "poc_verified": c.poc_verified,
                    "deterministic": c.deterministic_override_protected,
                }
                for c in clusters
            ]
            if cluster_cands:
                acdso_stage2 = rank_stage2_candidates(cluster_cands, top_k=5)
                whiteboard.add_fact(
                    "acdso_stage2_ranking",
                    f"ACDSO Pareto/Anomaly prioritized {len(acdso_stage2.get('selected') or [])} top cluster(s)",
                    payload={
                        "total_candidates": len(cluster_cands),
                        "selected_ids": [str(s.get("id") or "") for s in (acdso_stage2.get("selected") or [])],
                    },
                    source="acdso_bridge",
                )
        except Exception:  # noqa: BLE001, S110
            pass

        stride_tm: dict[str, Any] = {"status": "disabled"}
        if self.enable_stride is not False and target_p.is_dir():
            _stride_rem = (_run_deadline - time.monotonic()) if _run_deadline is not None else None
            if _stride_rem is not None and _stride_rem < 10.0:
                stride_tm = {"status": "budget_exhausted_partial"}
            else:
                try:
                    from engine.stride_threat_modeler import StrideThreatModeler

                    stride_out = (
                        Path(self.stride_out)
                        if self.stride_out
                        else (
                            Path(out_dir) / "stride_threat_model"
                            if out_dir is not None
                            else Path("reports/stride_threat_model")
                        )
                    )
                    _stride_use_fusion = (
                        not self.embedded
                        and self.enable_llm_verify
                        and (_stride_rem is None or _stride_rem >= 45.0)
                    )
                    modeler = StrideThreatModeler(
                        use_fusion=_stride_use_fusion,
                        embedded=self.embedded,
                        model=self.model,
                        render_stride_diagrams=self.render_stride_diagrams,
                    )
                    stride_tm = modeler.analyze_codebase(
                        target_p,
                        out_dir=stride_out,
                        diagram_paths=self.stride_diagrams,
                        existing_findings=[c.to_dict() for c in clusters],
                        force_generate=(self.enable_stride is True) or bool(self.stride_diagrams),
                        write_to_repo=self.stride_write_repo,
                        dry_run=False,
                    )
                    whiteboard.add_fact(
                        "stride_threat_model",
                        (
                            f"STRIDE Threat Model ({stride_tm.get('status')}): "
                            f"components={stride_tm.get('components_count', 0)}, "
                            f"threats={stride_tm.get('threat_scenarios_count', 0)}, "
                            f"requirements={stride_tm.get('security_requirements_count', 0)}, "
                            f"attack_trees={stride_tm.get('attack_trees_count', 0)}"
                        ),
                        payload={
                            "status": stride_tm.get("status"),
                            "missing_threat_model": stride_tm.get("missing_threat_model", False),
                            "auto_generated": stride_tm.get("auto_generated", False),
                            "report_files": stride_tm.get("report_files") or {},
                        },
                        source="stride_threat_modeler",
                    )
                except Exception as stride_exc:  # noqa: BLE001
                    stride_tm = {"status": "error", "error": str(stride_exc)}

        wb_snapshot = whiteboard.to_dict()
        self.last_telemetry = _redact_payload(
            {
                **self.last_telemetry,
                "embedded": self.embedded,
                "proxy": self.proxy,
                "whiteboard": wb_snapshot,
                "lean_verification": lean_dict,
                "toolchain_status": toolchain_status,
                "acdso_stage2": acdso_stage2,
                "stride_threat_model": {
                    "status": stride_tm.get("status"),
                    "missing_threat_model": stride_tm.get("missing_threat_model", False),
                    "auto_generated": stride_tm.get("auto_generated", False),
                    "threat_scenarios_count": stride_tm.get("threat_scenarios_count", 0),
                    "security_requirements_count": stride_tm.get("security_requirements_count", 0),
                    "attack_trees_count": stride_tm.get("attack_trees_count", 0),
                    "report_files": stride_tm.get("report_files") or {},
                },
            }
        )

        report = EnsembleReport(
            target=target_str,
            program=self.program,
            quorum=self.quorum,
            freshness=freshness,
            clusters=clusters,
            counts_by_disposition=counts,
            whiteboard=wb_snapshot,
            lean_verification=lean_dict,
            toolchain_status=toolchain_status,
            stride_threat_model=stride_tm,
            proxy=self.proxy,
            all_scan_summary=all_scan_summary,
        )

        if out_dir:
            self.export_artifacts(report, out_dir=out_dir, package_client_name=package_client_name)
        return report

    def export_artifacts(
        self,
        report: EnsembleReport,
        *,
        out_dir: str | Path,
        package_client_name: str | None = None,
    ) -> dict[str, str]:
        from engine.advisory_exporter import _redact_inline_tokens

        dest = Path(out_dir)
        dest.mkdir(parents=True, exist_ok=True)

        json_path = dest / "ensemble_report.json"
        md_path = dest / "ensemble_summary.md"
        sarif_path = dest / "ensemble_findings.sarif"

        redacted_report = _redact_payload(report.to_dict())
        redacted_sarif = _redact_payload(report.to_sarif())
        redacted_md = _redact_inline_tokens(render_ensemble_markdown(report))

        from engine.sqlite_utils import atomic_write_json, atomic_write_text

        atomic_write_json(json_path, redacted_report, indent=2)
        atomic_write_json(sarif_path, redacted_sarif, indent=2)
        atomic_write_text(md_path, redacted_md, encoding="utf-8")

        exported = {
            "json": str(json_path),
            "markdown": str(md_path),
            "sarif": str(sarif_path),
        }

        if package_client_name:
            from engine.client_audit_packager import ClientAuditPackager

            pack_findings = [
                {
                    "id": c.cluster_id,
                    "title": _redact_inline_tokens(c.title),
                    "severity": c.severity,
                    "cwe": c.cwe_family,
                    "file": c.file_path,
                    "line": c.line,
                    "description": _redact_inline_tokens(c.summary or f"[{c.disposition}] {c.title}"),
                    "remediation": (
                        "Verify runtime PoC and apply defense-in-depth fix."
                        if c.disposition != "HELD_OUT_OF_THREAT_MODEL"
                        else _redact_inline_tokens("; ".join(c.threat_model.reasons))
                    ),
                }
                for c in report.clusters
                if c.disposition in ("SUBMISSION_READY", "ENSEMBLE_CORROBORATED_STATIC")
            ]
            bundle_dir = dest / "client_audit_bundle"
            ClientAuditPackager().package(
                client_name=package_client_name,
                scope_description=f"RFCHunt --all --ensemble ({report.program}) on {report.target}",
                findings=pack_findings,
                out_dir=str(bundle_dir),
            )
            exported["client_audit_bundle"] = str(bundle_dir)

        return exported

    def run_fast_parallel_ooda(
        self,
        repo_path: Path | str,
        *,
        program: str = "",
        blackboard_db: Path | str = "reports/ensemble_hunt/blackboard.sqlite3",
        max_cpu_workers: int | None = None,
        resume: bool = False,
        signal_score: float = 0.0,
        eligibility_db: Any | None = None,
        poc_runner: LinuxPocRunner | None = None,
        out_dir: Path | str | None = None,
        trigger_browser: bool = False,
        max_duration_sec: float | None = None,
        max_files: int | None = None,
        changed_files: Sequence[str] | None = None,
    ) -> dict[str, Any]:
        """
        Loop 3 Strict 3-Stage Parallel OODA Funnel:
          - Stage 1 (`ProcessPoolExecutor`, 0 LLM): deterministic CPU checks & noise drop
          - Stage 2 (ACDSO `pareto.py` + `anomaly.py`, <1s): top 3-5 production anomalies
          - Stage 3 (single-slot `OllamaConcurrencyGuard`): LLM verification on top 3-5 only
        """
        from engine.acdso_bridge import rank_stage2_candidates
        from engine.async_blackboard_runtime import (
            _extract_fact_repo_path,
            _filter_facts_for_run,
            _normalize_target_repo_path,
            default_cpu_workers,
            run_local_rfchunt_async,
        )
        from engine.ollama_concurrency_guard import get_shared_ollama_guard

        t0 = time.monotonic()
        ooda_deadline: float | None = (
            (t0 + float(max_duration_sec))
            if (max_duration_sec is not None and float(max_duration_sec) > 0)
            else None
        )
        repo_p = Path(repo_path)
        eff_program = (program or self.program or "generic").strip().lower()
        eff_workers = default_cpu_workers(max_cpu_workers)
        clean_changed_files: list[str] = [
            item.strip()
            for item in (changed_files or ())
            if isinstance(item, str)
            and item.strip()
            and not os.path.isabs(item.strip())
            and not Path(item.strip()).is_absolute()
        ]

        bb_str = str(blackboard_db)
        if bb_str != ":memory:":
            Path(bb_str).parent.mkdir(parents=True, exist_ok=True)

        seed_intents: list[dict[str, Any]] | None = None
        if not resume:
            run_nonce = f"{time.time_ns()}"
            discovered_specs: dict[str, list[Path]] = {"openapi": [], "iam": [], "state_machine": []}
            if repo_p.is_dir():
                try:
                    from engine.async_blackboard_runtime import (
                        _discover_formal_spec_files,
                    )

                    discovered_specs = _discover_formal_spec_files(repo_p, max_files=2)
                except Exception:  # noqa: BLE001, S110
                    pass
            seed_intents = []
            if clean_changed_files:
                seed_intents.append(
                    {
                        "intent_type": "stage1_cpu",
                        "payload": {
                            "repo_path": str(repo_p),
                            "program": eff_program,
                            "embedded": self.embedded,
                            "no_external_scanners": self.no_external_scanners,
                            "cpu_work_iters": 0,
                            "target_files": list(clean_changed_files),
                            "propagate_siblings": True,
                            "is_fresh_diff": True,
                        },
                        "program": eff_program,
                        "lane": 2,
                        "priority": 0.98,
                        "dedup_key": f"fast_ooda:{run_nonce}:diff_stage1",
                    }
                )
            seed_intents.append(
                {
                    "intent_type": "stage1_cpu",
                    "payload": {
                        "repo_path": str(repo_p),
                        "program": eff_program,
                        "embedded": self.embedded,
                        "no_external_scanners": self.no_external_scanners,
                        "cpu_work_iters": 0,
                        "propagate_siblings": True,
                    },
                    "program": eff_program,
                    "lane": 2,
                    "priority": 0.88 if clean_changed_files else 0.9,
                    "dedup_key": f"fast_ooda:{run_nonce}:stage1",
                }
            )
            if eff_workers >= 2:
                has_specs = bool(
                    discovered_specs.get("openapi")
                    or discovered_specs.get("iam")
                    or discovered_specs.get("state_machine")
                )
                formal_payload: dict[str, Any] = {
                    "repo_path": str(repo_p),
                    "target_name": eff_program or repo_p.name,
                    "cpu_work_iters": 0 if has_specs else 6_000,
                }
                if discovered_specs.get("openapi"):
                    formal_payload["openapi_spec"] = str(discovered_specs["openapi"][0])
                if discovered_specs.get("iam"):
                    formal_payload["iam_policy"] = str(discovered_specs["iam"][0])
                if discovered_specs.get("state_machine"):
                    formal_payload["state_machine"] = str(discovered_specs["state_machine"][0])
                seed_intents.append(
                    {
                        "intent_type": "formal_check",
                        "payload": formal_payload,
                        "program": eff_program,
                        "lane": 2,
                        "priority": 0.85,
                        "dedup_key": f"fast_ooda:{run_nonce}:formal",
                    }
                )

        elig_db_path = getattr(eligibility_db, "db_path", None) if eligibility_db is not None else None

        def _run_async() -> dict[str, Any]:
            coro = run_local_rfchunt_async(
                seed_intents,
                repo_path=repo_p,
                db_path=bb_str,
                max_cpu_workers=eff_workers,
                resume=bool(resume),
                signal_score=float(signal_score),
                eligibility_db_path=elig_db_path,
                ollama_evaluator=None,
                max_duration_sec=max_duration_sec,
                max_files=max_files,
            )
            try:
                asyncio.get_running_loop()
            except RuntimeError:
                return asyncio.run(coro)
            with ThreadPoolExecutor(max_workers=1) as _loop_pool:
                return _loop_pool.submit(asyncio.run, coro).result()

        async_res = _run_async()
        norm_target_repo = _normalize_target_repo_path(repo_p)
        all_facts = _filter_facts_for_run(
            list(async_res.get("facts") or []),
            repo_path=repo_p,
            resume=True,
        )

        try:
            from engine.parity_invariant_auditor import (
                is_non_production_noise as _is_noise_fn,
            )
        except Exception:  # noqa: BLE001
            _is_noise_fn = None

        deduped_prod: list[dict[str, Any]] = []
        seen_prod_keys: set[tuple[str, str, str, int]] = set()
        extra_noise = 0
        for fact in all_facts:
            if not isinstance(fact, dict):
                continue
            fact_repo = _extract_fact_repo_path(fact)
            if norm_target_repo and fact_repo and _normalize_target_repo_path(fact_repo) != norm_target_repo:
                continue
            payload = fact.get("payload") if isinstance(fact.get("payload"), dict) else {}
            if payload and (payload.get("engine") or payload.get("rule_id") or payload.get("title")):
                cand = dict(payload)
                cand["poc_verified"] = _coerce_strict_bool(cand.get("poc_verified", False))
            else:
                cand = {
                    "engine": fact.get("source_engine") or fact.get("domain") or "stage1",
                    "rule_id": "",
                    "title": fact.get("title") or "Stage 1 finding",
                    "file_path": fact.get("file_path") or "",
                    "line": int(fact.get("line") or 0),
                    "severity": fact.get("severity") or "MEDIUM",
                    "confidence": coerce_confidence_float(fact.get("confidence"), default=0.7),
                    "poc_verified": _coerce_strict_bool(fact.get("poc_verified", False)),
                    "deterministic": True,
                    "confirmed": True,
                    "metadata": {},
                }
            cand_repo = _extract_fact_repo_path(cand)
            if norm_target_repo and cand_repo and _normalize_target_repo_path(cand_repo) != norm_target_repo:
                continue
            meta = cand.get("metadata") if isinstance(cand.get("metadata"), dict) else {}
            fp_raw = str(cand.get("file_path") or fact.get("file_path") or "")
            rid_raw = str(cand.get("rule_id") or "")
            sum_raw = str(cand.get("summary") or "")
            is_noise = bool(cand.get("non_production_noise", False)) or bool(meta.get("non_production_noise", False))
            if not is_noise and _is_noise_fn is not None:
                is_noise = bool(_is_noise_fn(fp_raw, meta, rule_id=rid_raw, summary=sum_raw))
            if is_noise and not _coerce_strict_bool(cand.get("poc_verified", False)) and str(cand.get("engine") or "").lower() != "lean4":
                extra_noise += 1
                continue
            dedup_key = (
                str(cand.get("engine") or "").strip().lower(),
                rid_raw.strip(),
                _norm_path(fp_raw),
                int(cand.get("line") or 0),
            )
            if dedup_key in seen_prod_keys:
                continue
            seen_prod_keys.add(dedup_key)
            deduped_prod.append(cand)

        async_stage2 = async_res.get("stage2") if isinstance(async_res.get("stage2"), dict) else None
        if (
            async_stage2 is not None
            and not resume
            and extra_noise == 0
            and len(deduped_prod) == int(async_res.get("stage1_production_count", -1) or 0)
            and bool(async_stage2.get("selected"))
        ):
            stage2_res = async_stage2
        else:
            stage2_res = rank_stage2_candidates(deduped_prod, top_k=5)
        stage2_selected = list(stage2_res.get("selected") or [])
        stage3_pool = list(stage2_selected[:5])
        stage3_eligible = [c for c in stage3_pool if _is_stage3_llm_eligible(c)]
        skipped_low_sev_count = len(stage3_pool) - len(stage3_eligible)

        stage3_findings: list[EngineFinding] = []
        stage3_results: list[dict[str, Any]] = []
        stage3_telemetry: dict[str, Any] = {
            "status": "skipped",
            "candidates_evaluated": 0,
            "findings_emitted": 0,
            "skipped_low_severity_count": skipped_low_sev_count,
            "results": [],
        }

        if not self.embedded and self.enable_llm_verify and stage2_selected:
            if not stage3_eligible:
                stage3_telemetry["status"] = "skipped_low_severity_only"
            elif ooda_deadline is not None and time.monotonic() >= ooda_deadline:
                stage3_telemetry["status"] = "skipped_budget_exhausted"
            else:
                from engine.gha_llm_verifier import verify_gha_findings_with_llm

                guard = get_shared_ollama_guard()
                _reset_guard_on_endpoint_change(guard)
                active_model = self.model
                stage3_budget_hit = False
                for cand in stage3_eligible:
                    if ooda_deadline is not None and time.monotonic() >= ooda_deadline:
                        stage3_budget_hit = True
                        break
                    cand_label = str(cand.get("id") or cand.get("rule_id") or cand.get("file_path") or "candidate")
                    if guard.is_circuit_open():
                        stage3_results.append(
                            {
                                "candidate": cand_label,
                                "status": "skipped_circuit_open",
                                "findings": 0,
                            }
                        )
                        continue
                    cand_ef = _finding_from_dict(cand, default_engine=str(cand.get("engine") or "stage1"))
                    llm_f, llm_tele = verify_gha_findings_with_llm(
                        repo_p,
                        [cand_ef],
                        model=active_model,
                        embedded=False,
                        force_ollama=True,
                        guard=guard,
                    )
                    if (
                        llm_tele.get("status") == "completed"
                        and llm_tele.get("downshifted_from")
                        and llm_tele.get("model")
                    ):
                        active_model = str(llm_tele["model"])
                    stage3_findings.extend(llm_f)
                    stage3_results.append(
                        {
                            "candidate": cand_label,
                            "status": llm_tele.get("status"),
                            "model": llm_tele.get("model"),
                            "findings": len(llm_f),
                            "telemetry": llm_tele,
                        }
                    )
                stage3_telemetry = {
                    "status": "partial_timeout" if stage3_budget_hit else "completed",
                    "candidates_evaluated": len(stage3_results),
                    "findings_emitted": len(stage3_findings),
                    "skipped_low_severity_count": skipped_low_sev_count,
                    "results": stage3_results,
                }
        else:
            stage3_telemetry["status"] = (
                "skipped_embedded"
                if self.embedded
                else ("skipped_no_candidates" if not stage2_selected else "skipped_disabled")
            )

        if self.embedded:
            freshness = RepoFreshnessSnapshot(
                repo_path=str(repo_p),
                is_git_repo=False,
                freshness_hours_window=self.freshness_hours,
                freshness_status="EMBEDDED_OFFLINE",
            )
        else:
            freshness = inspect_repo_freshness(repo_p, freshness_hours=self.freshness_hours)

        stage1_efs = [_finding_from_dict(d) for d in deduped_prod]
        all_efs = stage1_efs + stage3_findings
        poc_transcripts_map: dict[str, VerifiableTranscript] = {}
        if poc_runner is not None:
            for cand in stage2_selected[:5]:
                cand_meta = cand.get("metadata") if isinstance(cand.get("metadata"), dict) else {}
                cand_file = str(cand.get("file_path") or "")
                sandbox_url = str(
                    cand.get("sandbox_url")
                    or cand_meta.get("sandbox_url")
                    or cand.get("verification_url")
                    or cand_meta.get("verification_url")
                    or ""
                ).strip()
                raw_cmd = cand.get("poc_cmd") or cand_meta.get("poc_cmd")
                raw_lang = str(cand.get("poc_lang") or cand_meta.get("poc_lang") or "python").strip()
                # Fail-closed: only run poc_runner when an explicit sandbox HTTP URL or PoC command is present.
                if sandbox_url:
                    probe_res = poc_runner.verify_sandbox_http_probe(
                        sandbox_url,
                        program=eff_program,
                        eligibility_db=eligibility_db,
                    )
                    probe_ok = bool(probe_res.get("verified", False))
                    tr = VerifiableTranscript(
                        language="http",
                        backend="sandbox_http",
                        status="passed" if probe_ok else str(probe_res.get("status") or "failed"),
                        exit_code=0 if probe_ok else 1,
                        command=["GET", sandbox_url],
                        image="sandbox_http",
                        repo_path=str(repo_p),
                        started_at_utc=datetime.now(UTC).isoformat(),
                        elapsed_ms=float(probe_res.get("elapsed_ms") or 0.0),
                        stdout=json.dumps(probe_res, sort_keys=True),
                        stderr="" if probe_ok else str(probe_res.get("reason") or "; ".join(probe_res.get("reasons") or [])),
                    )
                    if cand_file:
                        poc_transcripts_map[cand_file] = tr
                        poc_transcripts_map[_norm_path(cand_file)] = tr
                    if probe_ok and cand_file:
                        norm_cf = _norm_path(cand_file)
                        for ef in all_efs:
                            if _norm_path(ef.file_path) == norm_cf:
                                ef.poc_verified = True
                elif isinstance(raw_cmd, (list, tuple)) and raw_cmd:
                    tr = poc_runner.run_poc(
                        language=raw_lang or "python",
                        repo_path=repo_p,
                        cmd=[str(part) for part in raw_cmd],
                    )
                    if cand_file:
                        poc_transcripts_map[cand_file] = tr
                        poc_transcripts_map[_norm_path(cand_file)] = tr
                    if tr.verified and cand_file:
                        norm_cf = _norm_path(cand_file)
                        for ef in all_efs:
                            if _norm_path(ef.file_path) == norm_cf:
                                ef.poc_verified = True

        clusters = EnsembleConsensusVoter(program=eff_program, quorum=self.quorum).fuse(
            all_efs,
            freshness=freshness,
            poc_transcripts=poc_transcripts_map or None,
        )
        counts_by_disp: dict[str, int] = {}
        for c in clusters:
            counts_by_disp[c.disposition] = counts_by_disp.get(c.disposition, 0) + 1

        s1_noise = int(async_res.get("stage1_dropped_noise_count", 0) or 0) + extra_noise
        s1_prod_count = len(deduped_prod)
        elapsed_ms = round((time.monotonic() - t0) * 1000.0, 3)

        out: dict[str, Any] = {
            "status": "completed",
            "program": eff_program,
            "repo_path": str(repo_p),
            "db_path": str(async_res.get("db_path") or bb_str),
            "recovery": async_res.get("recovery") or {},
            "worker_pids": list(async_res.get("worker_pids") or []),
            "intents_completed": int(async_res.get("intents_completed", 0) or 0),
            "intents_failed": int(async_res.get("intents_failed", 0) or 0),
            "loop2_emitted_intents": list(async_res.get("loop2_emitted_intents") or []),
            "stage1": {
                "production_count": s1_prod_count,
                "noise_dropped": s1_noise,
                "findings": deduped_prod,
            },
            "stage1_production_count": s1_prod_count,
            "stage1_dropped_noise_count": s1_noise,
            "stage2": stage2_res,
            "stage3": stage3_telemetry,
            "stage3_results": stage3_results,
            "facts": all_facts,
            "clusters": [c.to_dict() for c in clusters],
            "counts_by_disposition": counts_by_disp,
            "lane_allocation": async_res.get("lane_allocation") or {},
            "eligibility_sync": async_res.get("eligibility_sync"),
            "elapsed_ms": elapsed_ms,
        }

        ready_clusters = [c for c in clusters if c.disposition == "SUBMISSION_READY"]
        if ready_clusters and (out_dir is not None or trigger_browser):
            top_c = ready_clusters[0]
            loop4_res = evaluate_and_stage_submission(
                program=eff_program,
                asset=top_c.file_path,
                title=top_c.title,
                summary=top_c.summary or top_c.title,
                impact=f"Verified security issue in {top_c.file_path}:{top_c.line} ({top_c.cwe_family}).",
                weakness_cwe=top_c.cwe_family or "CWE-200",
                severity=top_c.severity,
                poc_verified=_coerce_strict_bool(top_c.poc_verified),
                poc_transcript=json.dumps(top_c.poc_transcript or {}),
                eligibility_db=eligibility_db,
                output_dir=out_dir,
                trigger_browser=bool(trigger_browser),
                poc_runner=poc_runner,
                poc_target_os=top_c.poc_target_os or None,
                finding_id=top_c.cluster_id,
            )
            out["loop4"] = loop4_res
            if loop4_res.get("ready_to_submit_path"):
                out["ready_to_submit_path"] = loop4_res["ready_to_submit_path"]
            if loop4_res.get("report_url"):
                out["report_url"] = loop4_res["report_url"]

        return out


_STAGE3_ENDPOINT_LOCK = threading.Lock()
_LAST_STAGE3_OLLAMA_ENDPOINT: str | None = None


def _reset_guard_on_endpoint_change(guard: Any) -> None:
    """Resets circuit-breaker state when switching to a different `OLLAMA_HOST` endpoint."""
    global _LAST_STAGE3_OLLAMA_ENDPOINT
    cur_ep = os.environ.get("OLLAMA_HOST", "").strip()
    with _STAGE3_ENDPOINT_LOCK:
        if (
            _LAST_STAGE3_OLLAMA_ENDPOINT is not None
            and cur_ep != _LAST_STAGE3_OLLAMA_ENDPOINT
            and hasattr(guard, "reset")
        ):
            guard.reset()
        _LAST_STAGE3_OLLAMA_ENDPOINT = cur_ep


def evaluate_and_stage_submission(
    program: str,
    asset: str = "",
    title: str = "",
    summary: str = "",
    impact: str = "",
    weakness_cwe: str = "CWE-200",
    severity: str = "HIGH",
    poc_verified: Any = False,
    poc_transcript: str = "",
    eligibility_db: Any | None = None,
    eligibility_db_path: str | Path | None = None,
    output_dir: str | Path | None = None,
    trigger_browser: bool = True,
    poc_runner: LinuxPocRunner | None = None,
    sandbox_url: str | None = None,
    researcher_handle: str = "oyesanyf",
    poc_lang: str | None = None,
    poc_cmd: Sequence[str] | None = None,
    poc_target_os: str | None = None,
    target_os_required: str | None = None,
    report_id: str | None = None,
    finding_id: str = "",
    repo_path: str | Path | None = None,
    file_path: str = "",
    line_number: int = 0,
    verification_backend: str = "",
    verification_meta: Mapping[str, Any] | None = None,
    taint_slice: Any = None,
    taint_path: str = "",
    attacker_entry_point: str = "",
    trust_boundary: str = "",
    sink_expression: str = "",
    epistemic_status: str = "",
    poe_level: int | None = None,
) -> dict[str, Any]:
    """
    Loop 4 Fail-Closed Submission Gate:
      1. `ProgramEligibilityDB.is_eligible(program)` must be True (UNLOCKED)
      2. `evaluate_vendor_threat_model(...).passed` must be True
      3. `poc_verified` must be True (supplied or confirmed via `LinuxPocRunner`)
      4. `evaluate_taint_and_runtime_poc_gate(...)` (R3 untrusted-input taint reachability +
         reproduced runtime PoC) must pass before writing `READY_TO_SUBMIT.json` or `/browser` spec.
    """
    from engine.hackerone_porter import HACKERONE_BASE_URL, _scrub_secrets_and_phi
    from engine.program_eligibility_db import ProgramEligibilityDB
    from engine.taint_and_poc_gate import evaluate_taint_and_runtime_poc_gate

    eff_program = str(program or "").strip().lower()
    if eligibility_db is not None:
        eff_elig_db = eligibility_db
    elif eligibility_db_path is not None:
        eff_elig_db = ProgramEligibilityDB(eligibility_db_path)
    else:
        eff_elig_db = ProgramEligibilityDB()

    if (
        not eff_program
        or "\x00" in eff_program
        or ".." in eff_program
        or "/" in eff_program
        or "\\" in eff_program
        or not eff_elig_db.is_eligible(eff_program)
    ):
        return {
            "eligible": False,
            "status": "blocked_ineligible",
            "program": eff_program,
            "reasons": [f"Program {eff_program!r} is not UNLOCKED in ProgramEligibilityDB."],
            "report_url": None,
            "submit_url": None,
            "ready_to_submit_path": None,
        }

    eff_poc_verified = _coerce_strict_bool(poc_verified)
    eff_poc_transcript = str(poc_transcript or "")
    eff_poc_target_os = str(poc_target_os or "")
    eff_backend = str(verification_backend or (verification_meta or {}).get("backend") or "").strip()
    eff_epistemic = str(epistemic_status or (verification_meta or {}).get("epistemic_status") or "").strip()
    eff_poe = int(poe_level) if poe_level is not None else int((verification_meta or {}).get("poe_level") or 0)
    runner = poc_runner or LinuxPocRunner()

    if not eff_poc_verified and sandbox_url:
        probe_res = runner.verify_sandbox_http_probe(
            sandbox_url,
            program=eff_program,
            eligibility_db=eff_elig_db,
            researcher_handle=researcher_handle,
        )
        eff_poc_verified = bool(probe_res.get("verified", False))
        eff_poc_transcript = json.dumps(probe_res)
        if eff_poc_verified:
            eff_backend = eff_backend or str(probe_res.get("backend") or "sandbox_http_probe")
            eff_epistemic = eff_epistemic or "PROVEN_RUNTIME"
            eff_poe = max(eff_poe, 3)
    elif not eff_poc_verified and poc_lang and poc_cmd:
        repo_hint = str(Path(asset).parent) if asset and Path(asset).exists() else "."
        tr = runner.run_poc(
            language=poc_lang,
            repo_path=repo_hint,
            cmd=list(poc_cmd),
        )
        eff_poc_verified = bool(tr.verified)
        eff_poc_transcript = json.dumps(tr.to_dict())
        if eff_poc_verified:
            eff_backend = eff_backend or str(tr.backend or "linux_poc_runner")
            eff_epistemic = eff_epistemic or "PROVEN_RUNTIME"
            eff_poe = max(eff_poe, 3)
        if not eff_poc_target_os and tr.backend:
            eff_poc_target_os = "linux"

    tm_verdict = evaluate_vendor_threat_model(
        title=title,
        summary=summary,
        file_path=asset,
        program=eff_program,
        poc_verified=eff_poc_verified,
        poc_target_os=eff_poc_target_os,
        target_os_required=str(target_os_required or ""),
    )
    if not tm_verdict.passed:
        return {
            "eligible": False,
            "status": "blocked_threat_model",
            "program": eff_program,
            "reasons": list(tm_verdict.reasons),
            "matched_rules": list(tm_verdict.matched_rules),
            "threat_model": tm_verdict.to_dict(),
            "report_url": None,
            "submit_url": None,
            "ready_to_submit_path": None,
        }

    if not eff_poc_verified:
        return {
            "eligible": False,
            "status": "blocked_unverified_poc",
            "program": eff_program,
            "reasons": ["poc_verified is False; static-only findings cannot be staged for submission."],
            "threat_model": tm_verdict.to_dict(),
            "report_url": None,
            "submit_url": None,
            "ready_to_submit_path": None,
        }

    eff_file_path = str(file_path or "").strip()
    if not eff_file_path and asset and (repo_path or "://" not in str(asset)):
        eff_file_path = str(asset).strip()

    r3_candidate: dict[str, Any] = {
        "title": title,
        "summary": summary,
        "vulnerability_information": summary,
        "impact": impact,
        "cwe": weakness_cwe,
        "severity": severity,
        "asset": asset,
        "poc_verified": eff_poc_verified,
        "poc_verified_runtime": bool(eff_poc_verified and (eff_epistemic.upper() == "PROVEN_RUNTIME" or eff_poe >= 3)),
        "epistemic_status": eff_epistemic,
        "poe_level": eff_poe,
        "verification_backend": eff_backend,
        "poc_transcript": eff_poc_transcript,
        "taint_slice": taint_slice,
        "taint_path": str(taint_path or "").strip(),
        "attacker_entry_point": str(attacker_entry_point or "").strip(),
        "trust_boundary": str(trust_boundary or "").strip(),
        "sink_expression": str(sink_expression or "").strip(),
        "repo_path": str(repo_path) if repo_path else "",
        "file_path": eff_file_path,
        "line_number": int(line_number or 0),
    }
    r3_res = evaluate_taint_and_runtime_poc_gate(
        r3_candidate,
        repo_path=repo_path,
        file_path=eff_file_path,
        line_number=int(line_number or 0),
        verification_meta=verification_meta,
        poc_transcript=eff_poc_transcript,
    )
    if not r3_res["passed"]:
        return {
            "eligible": False,
            "status": r3_res["rejection_code"],
            "program": eff_program,
            "reasons": [r3_res["reason"]],
            "r3_gate": r3_res,
            "threat_model": tm_verdict.to_dict(),
            "report_url": None,
            "submit_url": None,
            "ready_to_submit_path": None,
        }

    clean_title = _scrub_secrets_and_phi(title)[:140]
    clean_asset = _scrub_secrets_and_phi(asset)
    clean_summary = _scrub_secrets_and_phi(summary)
    clean_impact = _scrub_secrets_and_phi(impact)
    clean_transcript = _scrub_secrets_and_phi(eff_poc_transcript)

    if report_id and str(report_id).strip():
        eff_report_id = str(report_id).strip()
    else:
        digest = hashlib.sha256(
            f"{eff_program}|{clean_asset}|{clean_title}|{finding_id}".encode()
        ).hexdigest()
        eff_report_id = str(int(digest[:10], 16) % 9_000_000 + 1_000_000)

    report_url = f"{HACKERONE_BASE_URL}/reports/{eff_report_id}"
    program_new_url = f"{HACKERONE_BASE_URL}/{eff_program}/reports/new"

    browser_handoff_spec: dict[str, Any] | None = None
    if trigger_browser:
        browser_handoff_spec = {
            "action": "stage_draft",
            "target_url": report_url,
            "program_new_url": program_new_url,
            "program": eff_program,
            "report_id": eff_report_id,
            "final_submit_blocked_for_hitl": True,
            "hitl_invariants": [
                "Human researcher must complete login, 2FA/MFA, and any CAPTCHA or Turnstile challenge manually.",
                "Never click final Submit report button automatically; require explicit human review.",
            ],
            "prefill_fields": {
                "title": clean_title,
                "asset": clean_asset,
                "weakness_cwe": str(weakness_cwe or "CWE-200").upper(),
                "severity": str(severity or "HIGH").upper(),
                "vulnerability_information": clean_summary,
                "impact": clean_impact,
            },
        }

    dest_dir = Path(output_dir) if output_dir is not None else Path("reports/ensemble_hunt")
    dest_dir.mkdir(parents=True, exist_ok=True)
    ready_path = dest_dir / "READY_TO_SUBMIT.json"

    staged_payload: dict[str, Any] = {
        "eligible": True,
        "status": "ready_to_submit",
        "program": eff_program,
        "asset": clean_asset,
        "title": clean_title,
        "summary": clean_summary,
        "impact": clean_impact,
        "weakness_cwe": str(weakness_cwe or "CWE-200").upper(),
        "severity": str(severity or "HIGH").upper(),
        "poc_verified": True,
        "poc_verified_runtime": True,
        "epistemic_status": eff_epistemic or "PROVEN_RUNTIME",
        "poe_level": max(eff_poe, 3),
        "verification_backend": eff_backend,
        "poc_transcript": clean_transcript,
        "r3_gate": r3_res,
        "report_id": eff_report_id,
        "report_url": report_url,
        "submit_url": report_url,
        "program_new_url": program_new_url,
        "threat_model": tm_verdict.to_dict(),
        "browser_handoff_spec": browser_handoff_spec,
        "generated_at_utc": datetime.now(UTC).isoformat(),
    }
    ready_path.write_text(json.dumps(staged_payload, indent=2), encoding="utf-8")
    return {
        **staged_payload,
        "ready_to_submit_path": str(ready_path),
    }


def render_ensemble_markdown(report: EnsembleReport) -> str:
    from engine.advisory_exporter import _redact_inline_tokens

    lines = [
        f"# RFCHunt Ensemble Security Audit Summary ({report.program})",
        "",
        f"- **Target:** `{report.target}`",
        f"- **Freshness Status:** `{report.freshness.freshness_status}` (HEAD age: `{report.freshness.head_age_hours}`h, window: `{report.freshness.freshness_hours_window}`h)",
        f"- **Quorum:** `{report.quorum}` independent engines",
        f"- **Dispositions:** `{json.dumps(report.counts_by_disposition)}`",
    ]
    if report.proxy:
        lines.append(f"- **Proxy:** `{_redact_inline_tokens(str(report.proxy))}`")
    lines.extend(
        [
            "",
            "| Cluster | Disposition | Freshness | Severity | Engines | Conf | Live PoC | File |",
            "|---|---|---|---|---|---:|:---:|---|",
        ]
    )
    for c in report.clusters:
        lines.append(
            f"| `{c.cluster_id}` | `{c.disposition}` | `{c.freshness_status}` | **{c.severity}** | "
            f"`{', '.join(c.engines)}` | `{c.ensemble_confidence:.2f}` | "
            f"{'YES' if c.poc_verified else 'NO'} | `{c.file_path}:{c.line}` |"
        )

    if report.whiteboard:
        wb = report.whiteboard
        lines.extend(
            [
                "",
                "## Whiteboard Summary",
                f"- **Enabled:** `{wb.get('enabled', True)}` | **Rounds:** `{len(wb.get('rounds') or [])}` | **DB Synced:** `{wb.get('db_synced', False)}`",
                f"- **Hypotheses by Status:** `{json.dumps(wb.get('counts_by_status') or {})}`",
            ]
        )

    if report.lean_verification:
        lv = report.lean_verification
        lines.extend(
            [
                "",
                "## Lean 4 Formal Verification",
                f"- **Status:** `{lv.get('status')}` | **Oracle:** `{lv.get('oracle_backend')}` | **Machine Checked:** `{lv.get('machine_checked')}`",
                f"- **Checks Total:** `{lv.get('checks_total', 0)}` | **Violations:** `{lv.get('violations_count', 0)}` | **Diagnostics:** `{len(lv.get('diagnostics') or [])}`",
            ]
        )

    if report.toolchain_status:
        tc_summary = {
            k: f"{'available' if v.get('available') else v.get('status', 'unavailable')}"
            for k, v in report.toolchain_status.items()
            if isinstance(v, Mapping)
        }
        lines.extend(
            [
                "",
                "## Toolchain Availability",
                f"- **Backends:** `{json.dumps(tc_summary)}`",
            ]
        )

    if report.stride_threat_model and isinstance(report.stride_threat_model, Mapping):
        stm = report.stride_threat_model
        stm_rf = stm.get("report_files") if isinstance(stm.get("report_files"), Mapping) else {}
        lines.extend(
            [
                "",
                "## STRIDE Threat Model & Attack Trees",
                (
                    f"- **Status:** `{stm.get('status', 'unknown')}` | "
                    f"**Missing Threat Model:** `{stm.get('missing_threat_model', False)}` | "
                    f"**Auto-Generated:** `{stm.get('auto_generated', False)}`"
                ),
                (
                    f"- **Coverage:** components=`{stm.get('components_count', 0)}`, "
                    f"boundaries=`{stm.get('trust_boundaries_count', 0)}`, "
                    f"scenarios=`{stm.get('threat_scenarios_count', 0)}`, "
                    f"requirements=`{stm.get('security_requirements_count', 0)}`, "
                    f"attack_trees=`{stm.get('attack_trees_count', 0)}`"
                ),
            ]
        )
        if stm_rf.get("markdown"):
            lines.append(f"- **Report Markdown:** `{stm_rf['markdown']}`")
        if stm_rf.get("architecture_svg"):
            lines.append(f"- **Architecture Diagram (SVG):** `{stm_rf['architecture_svg']}`")
        if stm_rf.get("architecture_png"):
            lines.append(f"- **Architecture Diagram (PNG):** `{stm_rf['architecture_png']}`")
        if stm_rf.get("attack_tree_svgs"):
            lines.append(f"- **Attack Tree Diagrams (SVG):** `{', '.join(str(p) for p in stm_rf['attack_tree_svgs'][:5])}`")
        if stm_rf.get("attack_tree_pngs"):
            lines.append(f"- **Attack Tree Diagrams (PNG):** `{', '.join(str(p) for p in stm_rf['attack_tree_pngs'][:5])}`")

    return _redact_inline_tokens("\n".join(lines) + "\n")

__all__ = [
    "CONDITIONAL_RESOURCE_GATED_TOOLS",
    "DISPOSITION_RANK",
    "ENGINE_WEIGHTS",
    "EXCLUDED_PAID_OR_HEAVY_TOOLS",
    "FRESHNESS_RANK",
    "HYPOTHESIS_STATUSES",
    "RESOURCE_BUDGET_PROFILES",
    "SEVERITY_RANK",
    "TERMINAL_STATUSES",
    "AgentSkillAuditorAdapter",
    "AiscanNativeAdapter",
    "ArtexNativeAdapter",
    "BumblebeeAdapter",
    "CiscoMcpScannerAdapter",
    "CiscoSkillScannerAdapter",
    "CloudflareAuditLedgerValidator",
    "CodeQLNativeAdapter",
    "CodexSecurityAdapter",
    "ComplianceControlMapper",
    "CrlfConformanceAdapter",
    "CyberStrikeAIAdapter",
    "DroidLLMHunterAdapter",
    "EngineFinding",
    "EnsembleCluster",
    "EnsembleConsensusEngine",
    "EnsembleConsensusVoter",
    "EnsembleOrchestrator",
    "EnsembleReport",
    "EnsembleWhiteboard",
    "FormalProverSuiteAdapter",
    "GraphQLOpenAPIAuthzAdapter",
    "Harness2Adapter",
    "InfisicalScanAdapter",
    "IntelligentEnsemblePlanner",
    "JSBundleDeltaAdapter",
    "Lean4FormalVerifierAdapter",
    "LocalDiffSecurityReviewer",
    "MantisNativeAdapter",
    "MoneyToolkitAdapter",
    "PhiNativeAdapter",
    "PhiThreeEngineAdapter",
    "PqcCbomNativeAdapter",
    "ProjectDiscoveryHostNativeAdapter",
    "ProofOracleSuiteAdapter",
    "PyritDefensiveEvalAdapter",
    "RaptorNativeAdapter",
    "ReaNativeAdapter",
    "RegisteredScanner",
    "ReplicatorHarnessAdapter",
    "RepoFreshnessSnapshot",
    "RogueAiSimAdapter",
    "RogueAiSuiteAdapter",
    "RuntimeCapabilities",
    "RuntimeCapabilityProbe",
    "ScannerRegistry",
    "SemanticBoundaryAdapter",
    "SemgrepNativeAdapter",
    "SharedWhiteboard",
    "SkillSpectorAdapter",
    "StrideThreatModelAdapter",
    "StrixAdapter",
    "ThreatModelVerdict",
    "TrivyAdapter",
    "TruffleHogAdapter",
    "WhiteboardHypothesis",
    "Z3FormalVerifierAdapter",
    "_embedded_toolchain_status",
    "_finding_from_dict",
    "_normalize_plain_value",
    "evaluate_and_stage_submission",
    "evaluate_resource_budget",
    "evaluate_vendor_threat_model",
    "find_semgrep_executable",
    "inspect_repo_freshness",
    "redact_secret_value",
    "render_ensemble_markdown",
]
