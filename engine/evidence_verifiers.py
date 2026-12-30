"""
Multi-Language Evidence-Producing Verification Engine (`engine/evidence_verifiers.py`).
======================================================================================

Adopts testable, language-appropriate evidence-producing verifiers across C/Linux kernel,
Python, JavaScript/TypeScript, Java/Kotlin, Go, Rust, C#/.NET, and PHP to eliminate
unbacked AI bug reports while enforcing RFCHunt's strict 4-state epistemic invariants
(machine-checked 1-to-1 in `formal/lean4/EvidenceVerifierInvariants.lean`):

  1. Epistemic Honesty ("Unconfirmed != False"):
     - Failure to reproduce (or passing property/fuzz/UB/race tests) leaves a finding
       strictly `UNRESOLVED` (`unconfirmed_not_reproduced`), NEVER silently `REFUTED`.
     - Bounded model checker passes (`CBMC` / `Kani`) record `bounded_safe_within_assumptions`
       (`UNRESOLVED`) rather than claiming unbounded bug-freedom.
     - Static triage tools (`Smatch`, `Psalm`) NEVER promote to `PROVEN_RUNTIME`.
     - A bare large allocation alone NEVER establishes a vulnerability without fault-injection
       (`failslab` / `fail_page_alloc`) error-handling failure proof.

  2. Practical AI Verification Workflow ("Fail-Before-Fix / Pass-After-Fix"):
     - `PatchDeltaReproducerVerifier` validates that a candidate test references real target
       code with valid, non-tautological preconditions, FAILS against the unpatched code
       (bug confirmed), and PASSES against the candidate patch (fix certified).

  3. Native-First, Dynamically Resource-Gated Execution (Zero Static Exclusions):
     - Every subprocess uses `shell=False` and `CREATE_NO_WINDOW` on Windows.
     - Heavy tools check `evaluate_resource_budget(...)` live and fall back gracefully to
       in-process Z3 SMT (`engine/proof_oracle_suite.py`) or `UNRESOLVED` provenance.
"""

from __future__ import annotations

import ast
from dataclasses import asdict, dataclass, field
from enum import Enum
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple, Union

from engine.epistemic_state import EpistemicStatus, attach_epistemic_metadata
from engine.host_containment import silent_subprocess_run
from engine.proof_oracle_suite import ProofOracleSuite, STATUS_SAT_WITNESS, STATUS_UNSAT_REFUTED


CREATE_NO_WINDOW: int = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)


class VerifierClass(str, Enum):
    STATIC_TRIAGE = "static_triage"
    BOUNDED_MODEL_CHECKER = "bounded_model_checker"
    DYNAMIC_RUNTIME_PBT = "dynamic_runtime_pbt"
    KERNEL_FAULT_INJECTION = "kernel_fault_injection"
    FORMAL_THEOREM_PROVER = "formal_theorem_prover"


FORMAL_PROVER_TOOL_IDS: Tuple[str, ...] = (
    "lean4_ecosystem",
    "rocq_mathcomp",
    "isabelle_hol",
    "fstar_hacl",
    "dafny",
    "verus",
    "aeneas_charon",
)


class VerifierOutcomeStatus(str, Enum):
    REPRODUCED_COUNTEREXAMPLE = "reproduced_counterexample"
    STATIC_COUNTEREXAMPLE = "static_counterexample"
    STATIC_SUSPICIOUS_PATH = "static_suspicious_path"
    UNCONFIRMED_NOT_REPRODUCED = "unconfirmed_not_reproduced"
    BOUNDED_SAFE_WITHIN_ASSUMPTIONS = "bounded_safe_within_assumptions"
    REFUTED_EXPLICIT_GUARD = "refuted_explicit_guard"
    SKIPPED_TOOL_UNAVAILABLE = "skipped_tool_unavailable"
    SKIPPED_RESOURCE_BUDGET = "skipped_resource_budget"
    ERROR = "error"


TOOL_METADATA: Dict[str, Dict[str, Any]] = {
    "smatch": {
        "language": "c_kernel",
        "verifier_class": VerifierClass.STATIC_TRIAGE.value,
        "oracle_id": "smatch_static",
        "budget_profile": "smatch",
        "binary": "smatch",
        "purpose": "Analyzes kernel C code and tracks variable values to identify suspicious paths (warnings still require validation).",
    },
    "cbmc": {
        "language": "c_kernel",
        "verifier_class": VerifierClass.BOUNDED_MODEL_CHECKER.value,
        "oracle_id": "cbmc_bmc",
        "budget_profile": "cbmc",
        "binary": "cbmc",
        "purpose": "Checks isolated C functions for arithmetic overflow, memory safety, and assertion violations within explicit bounds/assumptions.",
    },
    "syzkaller_kasan": {
        "language": "c_kernel",
        "verifier_class": VerifierClass.DYNAMIC_RUNTIME_PBT.value,
        "oracle_id": "syzkaller_kasan",
        "budget_profile": "syzkaller_kasan",
        "binary": "syz-execprog",
        "purpose": "Fuzzes kernel paths with KASAN to reproduce OOB/UAF memory corruption and produce minimal reproducers.",
    },
    "kernel_fault_injection": {
        "language": "c_kernel",
        "verifier_class": VerifierClass.KERNEL_FAULT_INJECTION.value,
        "oracle_id": "kernel_fault_injection",
        "budget_profile": "kernel_fault_injection",
        "binary": "dmesg",
        "purpose": "Injects allocation failures (failslab/fail_page_alloc) to test error-handling paths; a large allocation alone is not a vulnerability.",
    },
    "hypothesis": {
        "language": "python",
        "verifier_class": VerifierClass.DYNAMIC_RUNTIME_PBT.value,
        "oracle_id": "hypothesis_pbt",
        "budget_profile": "hypothesis",
        "binary": "python",
        "purpose": "Generates edge-case inputs and shrinks failing counterexamples against real Python code properties.",
    },
    "fast_check": {
        "language": "js_ts",
        "verifier_class": VerifierClass.DYNAMIC_RUNTIME_PBT.value,
        "oracle_id": "fast_check_pbt",
        "budget_profile": "fast_check",
        "binary": "node",
        "purpose": "Property-based testing for JS/TS invariants (e.g., unauthorized users never receive protected data).",
    },
    "jazzer": {
        "language": "java_kotlin",
        "verifier_class": VerifierClass.DYNAMIC_RUNTIME_PBT.value,
        "oracle_id": "jazzer_jvm",
        "budget_profile": "docker_runtime",
        "binary": "jazzer",
        "purpose": "Coverage-guided JVM fuzzing with security bug detectors for Java and Kotlin.",
    },
    "go_fuzz_native": {
        "language": "go",
        "verifier_class": VerifierClass.DYNAMIC_RUNTIME_PBT.value,
        "oracle_id": "go_fuzz_native",
        "budget_profile": "go_fuzz_race",
        "binary": "go",
        "purpose": "Native Go fuzzing (`go test -fuzz`) to expose panics, OOB slices, and parser bugs.",
    },
    "go_race_detector": {
        "language": "go",
        "verifier_class": VerifierClass.DYNAMIC_RUNTIME_PBT.value,
        "oracle_id": "go_race_detector",
        "budget_profile": "go_fuzz_race",
        "binary": "go",
        "purpose": "Go dynamic race detector (`go test -race`) for concurrent data-race detection.",
    },
    "miri": {
        "language": "rust",
        "verifier_class": VerifierClass.DYNAMIC_RUNTIME_PBT.value,
        "oracle_id": "miri_ub",
        "budget_profile": "miri",
        "binary": "cargo",
        "purpose": "Detects Undefined Behavior (UB), invalid aliasing, and memory errors during Rust MIR execution.",
    },
    "kani": {
        "language": "rust",
        "verifier_class": VerifierClass.BOUNDED_MODEL_CHECKER.value,
        "oracle_id": "kani_bmc",
        "budget_profile": "kani",
        "binary": "cargo-kani",
        "purpose": "Rust bounded model checker verifying safety properties and synthesizing concrete counterexamples.",
    },
    "coyote": {
        "language": "csharp",
        "verifier_class": VerifierClass.DYNAMIC_RUNTIME_PBT.value,
        "oracle_id": "coyote_concurrency",
        "budget_profile": "coyote",
        "binary": "coyote",
        "purpose": "Explores .NET/C# concurrent execution schedules and produces deterministic bug-reproducing schedules.",
    },
    "psalm": {
        "language": "php",
        "verifier_class": VerifierClass.STATIC_TRIAGE.value,
        "oracle_id": "psalm_taint",
        "budget_profile": "psalm",
        "binary": "psalm",
        "purpose": "Static type & taint analysis for PHP (findings still require runtime validation).",
    },
    "lean4_ecosystem": {
        "language": "lean4",
        "verifier_class": VerifierClass.FORMAL_THEOREM_PROVER.value,
        "oracle_id": "lean4_kernel",
        "budget_profile": "formal_papers_lean_core",
        "binary": "lean",
        "purpose": "Lean 4 v4.36.0 kernel theorem prover with PaperLib & SciLean scientific computing verification.",
    },
    "rocq_mathcomp": {
        "language": "rocq",
        "verifier_class": VerifierClass.FORMAL_THEOREM_PROVER.value,
        "oracle_id": "rocq_kernel",
        "budget_profile": "docker_runtime",
        "binary": "rocq",
        "purpose": "Rocq / Coq + MathComp dependent-type theorem prover for compiler, parser, and algebraic invariants.",
    },
    "isabelle_hol": {
        "language": "isabelle",
        "verifier_class": VerifierClass.FORMAL_THEOREM_PROVER.value,
        "oracle_id": "isabelle_hol_kernel",
        "budget_profile": "docker_runtime",
        "binary": "isabelle",
        "purpose": "Isabelle/HOL + Archive of Formal Proofs (AFP) LCF-kernel protocol and systems verification.",
    },
    "fstar_hacl": {
        "language": "fstar",
        "verifier_class": VerifierClass.FORMAL_THEOREM_PROVER.value,
        "oracle_id": "fstar_smt_kernel",
        "budget_profile": "docker_runtime",
        "binary": "fstar.exe",
        "purpose": "F* + Z3 + HACL* / Low* cryptographic and constant-time systems verification.",
    },
    "dafny": {
        "language": "dafny",
        "verifier_class": VerifierClass.FORMAL_THEOREM_PROVER.value,
        "oracle_id": "dafny_boogie_z3",
        "budget_profile": "coyote",
        "binary": "dafny",
        "purpose": "Dafny SMT/Boogie verification-aware language checking pre/postconditions and loop invariants.",
    },
    "verus": {
        "language": "rust",
        "verifier_class": VerifierClass.FORMAL_THEOREM_PROVER.value,
        "oracle_id": "verus_smt_rust",
        "budget_profile": "miri",
        "binary": "verus",
        "purpose": "Verus linear-ghost-type Rust SMT verifier proving memory, bounds, and arithmetic invariants.",
    },
    "aeneas_charon": {
        "language": "rust",
        "verifier_class": VerifierClass.FORMAL_THEOREM_PROVER.value,
        "oracle_id": "aeneas_lean4_kernel",
        "budget_profile": "docker_runtime",
        "binary": "aeneas",
        "purpose": "Charon MIR->LLBC + Aeneas LLBC->Lean 4 functional translation and kernel proof checking.",
    },
}


# =============================================================================
# 1. Pure Epistemic Gating Kernel (1-to-1 with Lean 4 EvidenceVerifierInvariants)
# =============================================================================

def derive_verifier_epistemic_status(
    *,
    verifier_class: str,
    outcome: str,
    preconditions_valid: bool = True,
    is_large_allocation_only: bool = False,
    fault_injection_failed_error_path: bool = False,
    missing_obligations: int = 0,
    runtime_environment_faithful: bool = True,
) -> str:
    """
    Pure fail-closed epistemic transition mirroring
    `RFCHunt.EvidenceVerifier.deriveVerifierEpistemic` in
    `formal/lean4/EvidenceVerifierInvariants.lean`.
    """
    out = str(outcome or "").strip().lower()
    vc = str(verifier_class or "").strip().lower()

    if out == VerifierOutcomeStatus.REFUTED_EXPLICIT_GUARD.value:
        return EpistemicStatus.REFUTED.value
    if int(missing_obligations) > 0:
        return EpistemicStatus.UNRESOLVED.value
    if vc == VerifierClass.STATIC_TRIAGE.value:
        return EpistemicStatus.UNRESOLVED.value
    if vc == VerifierClass.BOUNDED_MODEL_CHECKER.value:
        if out == VerifierOutcomeStatus.STATIC_COUNTEREXAMPLE.value and bool(preconditions_valid):
            return EpistemicStatus.PROVEN_STATIC_INVARIANT.value
        return EpistemicStatus.UNRESOLVED.value
    if vc == VerifierClass.FORMAL_THEOREM_PROVER.value:
        if out == VerifierOutcomeStatus.STATIC_COUNTEREXAMPLE.value and bool(preconditions_valid):
            return EpistemicStatus.PROVEN_STATIC_INVARIANT.value
        return EpistemicStatus.UNRESOLVED.value
    if vc == VerifierClass.DYNAMIC_RUNTIME_PBT.value:
        if bool(is_large_allocation_only) and not bool(fault_injection_failed_error_path):
            return EpistemicStatus.UNRESOLVED.value
        if (
            out == VerifierOutcomeStatus.REPRODUCED_COUNTEREXAMPLE.value
            and bool(preconditions_valid)
            and bool(runtime_environment_faithful)
        ):
            return EpistemicStatus.PROVEN_RUNTIME.value
        return EpistemicStatus.UNRESOLVED.value
    if vc == VerifierClass.KERNEL_FAULT_INJECTION.value:
        if bool(is_large_allocation_only) and not bool(fault_injection_failed_error_path):
            return EpistemicStatus.UNRESOLVED.value
        if out == VerifierOutcomeStatus.REPRODUCED_COUNTEREXAMPLE.value and bool(preconditions_valid):
            return EpistemicStatus.PROVEN_RUNTIME.value
        return EpistemicStatus.UNRESOLVED.value
    return EpistemicStatus.UNRESOLVED.value


def is_patch_delta_certified(
    *,
    preconditions_valid: bool,
    tautological_test: bool,
    failed_before_fix: bool,
    passed_after_fix: bool,
) -> bool:
    """
    Mirrors `RFCHunt.EvidenceVerifier.isPatchDeltaCertified` in Lean 4:
    Fix certification strictly requires valid preconditions, non-tautological test,
    observed pre-fix failure, and observed post-fix pass.
    """
    return bool(
        preconditions_valid
        and (not tautological_test)
        and failed_before_fix
        and passed_after_fix
    )


@dataclass
class EvidenceVerificationResult:
    """Structured outcome from any multi-language evidence verifier adapter."""

    tool: str
    language: str
    bug_class: str
    verifier_class: str
    status: str
    epistemic_status: str
    independent_oracle_id: str
    preconditions_validated: bool = True
    requires_runtime_validation: bool = False
    large_allocation_only_unverified: bool = False
    fault_injection_failed_error_path: bool = False
    kasan_trace_verified: bool = False
    hardware_dmesg_verified: bool = False
    counterexample: Dict[str, Any] = field(default_factory=dict)
    reproducer_code: str = ""
    command: List[str] = field(default_factory=list)
    evidence: str = ""
    confidence_note: str = ""
    fallback_used: str = ""
    elapsed_ms: float = 0.0
    provenance: Dict[str, Any] = field(default_factory=dict)
    slice_grounded: bool = False
    slice_sha256: str = ""
    slice_lines: List[int] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    def apply_to_finding(self, finding: Dict[str, Any]) -> Dict[str, Any]:
        """
        Returns an enriched copy of `finding` with verifier evidence attached and
        epistemic metadata updated without silently mutating the caller's dict.
        """
        out = dict(finding)
        out["evidence_verifier"] = self.to_dict()
        out["evidence_verifier_status"] = self.status
        oracles = list(out.get("independent_oracles") or [])
        if self.independent_oracle_id and self.independent_oracle_id not in oracles:
            oracles.append(self.independent_oracle_id)
        out["independent_oracles"] = oracles

        if self.reproducer_code:
            out["reproducer_test_code"] = self.reproducer_code
        if self.counterexample:
            out["counterexample_witness"] = dict(self.counterexample)
        if self.kasan_trace_verified:
            out["kasan_trace_verified"] = True
        if self.hardware_dmesg_verified:
            out["hardware_dmesg_verified"] = True
            out["physical_hardware_log"] = True
        if self.fault_injection_failed_error_path:
            out["fault_injection_verified"] = True

        from engine.epistemic_state import is_correlated_oracle_name

        prior_ep = str(finding.get("epistemic_status") or "").strip().upper()
        prior_j = finding.get("status_justification") if isinstance(finding.get("status_justification"), dict) else {}
        prior_indep = [
            str(o)
            for o in (prior_j.get("independent_oracles") or finding.get("independent_oracles") or [])
            if str(o).strip() and not is_correlated_oracle_name(str(o))
        ]
        has_prior_runtime = prior_ep == EpistemicStatus.PROVEN_RUNTIME.value and bool(prior_indep)
        has_prior_proven = prior_ep in (
            EpistemicStatus.PROVEN_RUNTIME.value,
            EpistemicStatus.PROVEN_STATIC_INVARIANT.value,
        ) and bool(prior_indep)

        if self.epistemic_status == EpistemicStatus.PROVEN_RUNTIME.value:
            out["poe_level"] = max(int(out.get("poe_level") or 0), 3)
            out["runtime_poe_verified"] = True
            out["poc_verified_runtime"] = 1
            out["poc_output"] = self.evidence or json.dumps(self.counterexample, ensure_ascii=True)
            out["false_positive"] = False
            out["verified"] = True
            out["reproduced"] = True
            out["verification_status"] = "VERIFIED"
            out["evidence_lane"] = "VERIFIED_EXPLOIT"
            out["finding_tier"] = "VERIFIED_EXPLOIT"
            attach_epistemic_metadata(out, runtime_poe_verified=True)
        elif self.epistemic_status == EpistemicStatus.PROVEN_STATIC_INVARIANT.value:
            cur_poe = int(out.get("poe_level") or 1)
            if not bool(out.get("poc_verified_runtime")) and cur_poe < 2:
                out["poe_level"] = 2
            if not has_prior_runtime:
                attach_epistemic_metadata(out, static_invariant_verified=True)
        elif self.epistemic_status == EpistemicStatus.REFUTED.value:
            out["false_positive"] = True
            out["verification_status"] = "REFUTED"
            out["evidence_lane"] = "REFUTED"
            out["finding_tier"] = "REFUTED"
            attach_epistemic_metadata(out, refuted=True)
        else:
            # UNRESOLVED — explicitly never mark false_positive on non-reproduction,
            # and never demote an already-certified independent PROVEN_STATIC_INVARIANT / PROVEN_RUNTIME finding.
            if out.get("false_positive") is None:
                out["false_positive"] = False
            if not has_prior_proven:
                attach_epistemic_metadata(out)
        return out


@dataclass
class PatchDeltaResult:
    """Structured verdict for the 4-step Fail-Before-Fix / Pass-After-Fix workflow."""

    finding_id: str
    preconditions_valid: bool
    tautological_test: bool
    precondition_issues: List[str] = field(default_factory=list)
    failed_before_fix: bool = False
    passed_after_fix: bool = False
    patch_tested: bool = False
    patch_delta_certified: bool = False
    epistemic_status: str = EpistemicStatus.UNRESOLVED.value
    unpatched_returncode: Optional[int] = None
    patched_returncode: Optional[int] = None
    unpatched_output: str = ""
    patched_output: str = ""
    elapsed_ms: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


# =============================================================================
# 2. Language & Bug-Class Detection + Smart Verification Ladder Planner
# =============================================================================

_KERNEL_CTX_RX = re.compile(
    r"(?:^|/)(?:fs/|drivers/|kernel/|mm/|net/|arch/|sound/|security/|squashfs|procfs|sysfs|oplus)/"
    r"|\b(?:squashfs|kmalloc|kzalloc|kvmalloc|vmalloc|kasan|syzkaller|failslab|fail_page_alloc|skb|ioctl|linux\s+kernel)\b",
    re.IGNORECASE,
)
_LARGE_ALLOC_RX = re.compile(
    r"\b(?:large\s+alloc(?:ation)?|oversized\s+alloc(?:ation)?|kmalloc|kzalloc|kvmalloc|vmalloc|oom|allocation\s+fail(?:ure)?|enomem)\b",
    re.IGNORECASE,
)
_ARITH_OVERFLOW_RX = re.compile(
    r"\b(?:integer\s+overflow|arithmetic\s+overflow|signed\s+overflow|unsigned\s+wrap|underflow|shift\s+overflow|cwe-190|cwe-191)\b",
    re.IGNORECASE,
)
_MEM_CORRUPT_RX = re.compile(
    r"\b(?:out[- ]of[- ]bounds|oob|use[- ]after[- ]free|uaf|heap\s+overflow|stack\s+overflow|slab[- ]out[- ]of[- ]bounds|buffer\s+overflow|memory\s+corruption|double[- ]free|cwe-119|cwe-120|cwe-122|cwe-416|cwe-787)\b",
    re.IGNORECASE,
)
_CONCURRENCY_RX = re.compile(
    r"\b(?:data\s+race|race\s+condition|deadlock|toctou|concurrency|goroutine|async\s+race|cwe-362|cwe-367)\b",
    re.IGNORECASE,
)
_UB_UNSAFE_RX = re.compile(
    r"\b(?:undefined\s+behavior|\bub\b|unsafe\s+block|dangling\s+pointer|stacked\s+borrows|tree\s+borrows|uninitialized\s+memory|aliasing)\b",
    re.IGNORECASE,
)
_AUTHZ_RX = re.compile(
    r"\b(?:authz|authorization|idor|privilege|unauthorized|access\s+control|protected\s+data|tenant\s+isolation|cwe-284|cwe-285|cwe-639|cwe-862|cwe-863)\b",
    re.IGNORECASE,
)
_PATH_TRAV_RX = re.compile(
    r"\b(?:path\s+traversal|directory\s+traversal|sandbox\s+escape|zip[- ]slip|cwe-22)\b",
    re.IGNORECASE,
)


def detect_finding_language(
    finding: Dict[str, Any],
    repo_path: Optional[Union[str, Path]] = None,
) -> str:
    explicit = str(finding.get("language") or "").strip().lower()
    alias_map = {
        "c": "c_cpp",
        "cpp": "c_cpp",
        "c++": "c_cpp",
        "c_kernel": "c_kernel",
        "kernel": "c_kernel",
        "py": "python",
        "python": "python",
        "js": "js_ts",
        "ts": "js_ts",
        "javascript": "js_ts",
        "typescript": "js_ts",
        "js_ts": "js_ts",
        "java": "java_kotlin",
        "kotlin": "java_kotlin",
        "jvm": "java_kotlin",
        "java_kotlin": "java_kotlin",
        "go": "go",
        "golang": "go",
        "rs": "rust",
        "rust": "rust",
        "cs": "csharp",
        "c#": "csharp",
        "csharp": "csharp",
        "dotnet": "csharp",
        ".net": "csharp",
        "php": "php",
        "lean": "lean4",
        "lean4": "lean4",
        "rocq": "rocq",
        "coq": "rocq",
        "isabelle": "isabelle",
        "fstar": "fstar",
        "f*": "fstar",
        "dafny": "dafny",
    }
    blob = " ".join(
        [
            str(finding.get("file_path") or finding.get("file") or ""),
            str(finding.get("title") or ""),
            str(finding.get("description") or "")[:1200],
        ]
    )
    if explicit in alias_map:
        lang = alias_map[explicit]
        if lang == "c_cpp" and _KERNEL_CTX_RX.search(blob):
            return "c_kernel"
        return lang

    fp = str(finding.get("file_path") or finding.get("file") or "").strip().lower()
    ext = Path(fp).suffix.lower() if fp else ""
    if ext in (".c", ".h", ".cc", ".cpp", ".cxx", ".hpp"):
        return "c_kernel" if _KERNEL_CTX_RX.search(blob) else "c_cpp"
    if ext == ".py":
        return "python"
    if ext in (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"):
        return "js_ts"
    if ext in (".java", ".kt", ".kts"):
        return "java_kotlin"
    if ext == ".go":
        return "go"
    if ext == ".rs":
        return "rust"
    if ext in (".cs", ".fs"):
        return "csharp"
    if ext == ".php":
        return "php"
    if ext == ".lean":
        return "lean4"
    if ext == ".v":
        return "rocq"
    if ext == ".thy":
        return "isabelle"
    if ext in (".fst", ".fsti"):
        return "fstar"
    if ext == ".dfy":
        return "dafny"

    if _KERNEL_CTX_RX.search(blob):
        return "c_kernel"

    if repo_path:
        root = Path(repo_path)
        if root.is_dir():
            if (root / "Cargo.toml").exists():
                return "rust"
            if (root / "go.mod").exists():
                return "go"
            if (root / "package.json").exists() or (root / "tsconfig.json").exists():
                return "js_ts"
            if (root / "pom.xml").exists() or (root / "build.gradle").exists() or (root / "build.gradle.kts").exists():
                return "java_kotlin"
            if (root / "composer.json").exists():
                return "php"
            if list(root.glob("*.csproj")) or list(root.glob("*.sln")):
                return "csharp"
            if (root / "Kconfig").exists() or (root / "drivers").is_dir():
                return "c_kernel"
            if (root / "pyproject.toml").exists() or (root / "setup.py").exists() or (root / "requirements.txt").exists():
                return "python"
            if (root / "CMakeLists.txt").exists() or (root / "Makefile").exists():
                return "c_cpp"
    return "python"


def detect_bug_class(finding: Dict[str, Any]) -> str:
    explicit = str(finding.get("bug_class") or "").strip().lower()
    if explicit:
        return explicit
    blob = " ".join(
        [
            str(finding.get("title") or ""),
            str(finding.get("cwe") or ""),
            str(finding.get("description") or "")[:1500],
            str(finding.get("rule_id") or ""),
        ]
    )
    if _LARGE_ALLOC_RX.search(blob) and not _MEM_CORRUPT_RX.search(blob):
        return "large_allocation_oom"
    if _ARITH_OVERFLOW_RX.search(blob):
        return "arithmetic_overflow"
    if _MEM_CORRUPT_RX.search(blob):
        return "memory_corruption"
    if _CONCURRENCY_RX.search(blob):
        return "concurrency_race"
    if _UB_UNSAFE_RX.search(blob):
        return "ub_unsafe_memory"
    if _AUTHZ_RX.search(blob):
        return "authz_access_control"
    if _PATH_TRAV_RX.search(blob):
        return "path_traversal"
    return "general"


def _check_tool_locally_available(tool_name: str) -> Tuple[bool, str]:
    """Read-only availability probe respecting repo-local bin/ and Python modules."""
    if tool_name == "hypothesis":
        found = importlib.util.find_spec("hypothesis") is not None
        return found, sys.executable if found else "python package 'hypothesis' not installed"
    if tool_name == "kernel_fault_injection":
        # Static C error-path audit + fault-injection harness generation always works natively;
        # live debugfs injection requires Linux root/VM.
        return True, "native_harness_and_trace_verifier"
    if tool_name in FORMAL_PROVER_TOOL_IDS:
        try:
            from engine.formal_prover_suite import discover_prover_runtime

            rt = discover_prover_runtime(tool_name)
            if isinstance(rt, dict):
                avail = bool(rt.get("available") or rt.get("installed"))
                loc = str(rt.get("path_or_source") or rt.get("location") or rt.get("detail") or rt.get("mode") or "")
            else:
                avail = bool(getattr(rt, "available", False) or getattr(rt, "installed", False))
                loc = str(
                    getattr(rt, "path_or_source", "")
                    or getattr(rt, "location", "")
                    or getattr(rt, "detail", "")
                    or getattr(rt, "mode", "")
                    or ""
                )
            return avail, (loc or (tool_name if avail else f"{tool_name} runtime not available"))
        except ImportError:
            pass
    meta = TOOL_METADATA.get(tool_name, {})
    binary = str(meta.get("binary") or tool_name)
    repo_root = Path(__file__).resolve().parent.parent
    local_cand = repo_root / "bin" / (f"{binary}.exe" if os.name == "nt" else binary)
    if local_cand.is_file():
        return True, str(local_cand)
    tools_bin_cand = repo_root / "tools" / "bin" / (f"{binary}.exe" if os.name == "nt" else binary)
    if tools_bin_cand.is_file():
        return True, str(tools_bin_cand)
    which_path = shutil.which(binary)
    if which_path:
        if tool_name == "miri":
            # Verify rustup miri component is installed if rustup is present
            rustup = shutil.which("rustup")
            if rustup:
                try:
                    p = silent_subprocess_run(
                        [rustup, "component", "list", "--installed"],
                        capture_output=True,
                        text=True,
                        timeout=None,
                    )
                    if "miri" in (p.stdout or "").lower():
                        return True, f"{which_path} (+nightly miri)"
                    return False, "cargo present but rustup 'miri' component not installed"
                except Exception:
                    return False, "unable to verify rustup miri component"
        return True, which_path
    if tool_name == "kani" and os.environ.get("RFCHUNT_OFFLINE") != "1":
        docker_bin = shutil.which("docker")
        if docker_bin:
            try:
                from engine.tool_provisioner import KANI_DOCKER_IMAGE

                p_img = silent_subprocess_run(
                    [docker_bin, "image", "inspect", KANI_DOCKER_IMAGE, "--format", "{{.Id}}"],
                    capture_output=True,
                    text=True,
                    timeout=None,
                )
                if p_img.returncode == 0 and (p_img.stdout or "").strip():
                    return True, f"docker:{KANI_DOCKER_IMAGE}"
            except Exception:
                pass
    return False, f"binary '{binary}' not found on PATH or repo bin/"


def _safe_budget_check(
    profile: str,
    resources: Optional[Dict[str, Any]] = None,
    *,
    docker_daemon: Optional[bool] = None,
) -> Dict[str, Any]:
    try:
        from engine.ensemble_orchestrator import evaluate_resource_budget

        return evaluate_resource_budget(profile, resources=resources, docker_daemon=docker_daemon)
    except Exception as exc:
        return {"profile": profile, "eligible": True, "reasons": [], "note": str(exc)}


_CRYPTO_CT_BUFFER_PROTO_RX = re.compile(
    r"\b(?:crypto|constant[- ]time|side[- ]channel|timing\s+leak|aead|chacha|poly1305|aes|gcm|sha|hmac|hkdf|"
    r"ecdh|x25519|ed25519|ml[- ]?kem|kyber|dilithium|tls|handshake|protocol|buffer|framing|nonce)\b",
    re.IGNORECASE,
)
_COMPILER_ALGEBRA_PARSER_RX = re.compile(
    r"\b(?:compiler|parser|ast|lexer|algebraic|monoid|associativ|commutativ|equivalence|soundness|round[- ]?trip|deserializ)\b",
    re.IGNORECASE,
)
_SCIENTIFIC_ML_RX = re.compile(
    r"\b(?:scilean|autodiff|gradient|tensor|matrix|floating[- ]?point|numerical|nan|inf|divergence|scientific_ml)\b",
    re.IGNORECASE,
)
_FORMAL_SPEC_CUE_RX = re.compile(
    r"\b(?:verus|aeneas|charon|dafny|lean4|rocq|isabelle|fstar|formal_domain|invariant|precondition|postcondition|contract|spec)\b",
    re.IGNORECASE,
)


def plan_verification_ladder(
    finding: Dict[str, Any],
    *,
    repo_path: Optional[Union[str, Path]] = None,
    resources: Optional[Dict[str, Any]] = None,
    include_formal_provers: Optional[bool] = None,
) -> Dict[str, Any]:
    """
    Returns the recommended ordered verification ladder for a finding based on
    language, bug class, and live host resources (never statically excluding tools).
    """
    lang = detect_finding_language(finding, repo_path=repo_path)
    bug_class = detect_bug_class(finding)
    blob = " ".join(
        [
            str(finding.get("file_path") or finding.get("file") or ""),
            str(finding.get("title") or ""),
            str(finding.get("description") or "")[:1500],
            str(finding.get("formal_domain") or ""),
            str(finding.get("cwe") or ""),
        ]
    )
    formal_domain = str(finding.get("formal_domain") or "").strip().lower()
    want_formal_ext = bool(
        include_formal_provers is True
        or finding.get("include_formal_provers")
        or formal_domain
        or _FORMAL_SPEC_CUE_RX.search(blob)
    )

    if lang in ("c_kernel", "c_cpp"):
        if bug_class == "arithmetic_overflow":
            ladder = ["smatch", "cbmc"]
            rationale = "Suspected C arithmetic overflow: Smatch for initial value-tracking triage, then scoped CBMC bounded model checking (with Z3 BitVec fallback)."
        elif bug_class == "memory_corruption":
            ladder = ["syzkaller_kasan", "cbmc"] if lang == "c_kernel" else ["cbmc", "smatch"]
            rationale = "Suspected memory corruption: syzkaller + KASAN reproducer/trace in test VM (or scoped CBMC harness)."
        elif bug_class == "large_allocation_oom":
            ladder = ["kernel_fault_injection", "smatch"]
            rationale = "Large allocation / OOM path: kernel fault injection (failslab/fail_page_alloc) to test error handling; a large allocation alone does not establish a vulnerability."
        else:
            ladder = ["smatch", "cbmc", "syzkaller_kasan"] if lang == "c_kernel" else ["cbmc", "smatch"]
            rationale = "C/Kernel claim: static value tracking + bounded C model checking + sanitizer reproducer."
        if _CRYPTO_CT_BUFFER_PROTO_RX.search(blob) or formal_domain == "crypto_protocol":
            if "fstar_hacl" not in ladder:
                ladder.append("fstar_hacl")
        if _COMPILER_ALGEBRA_PARSER_RX.search(blob):
            if "rocq_mathcomp" not in ladder:
                ladder.append("rocq_mathcomp")
    elif lang == "python":
        ladder = ["hypothesis"]
        rationale = "Python claim: Hypothesis property-based input generation & counterexample shrinking against actual code."
    elif lang == "js_ts":
        ladder = ["fast_check"]
        rationale = "JS/TS claim: fast-check property-based invariant verification (e.g., unauthorized users never receive protected data)."
    elif lang == "java_kotlin":
        ladder = ["jazzer"]
        rationale = "Java/Kotlin claim: Jazzer coverage-guided JVM fuzzing with security bug detectors."
    elif lang == "go":
        if bug_class == "concurrency_race":
            ladder = ["go_race_detector", "go_fuzz_native"]
            rationale = "Go concurrency claim: `go test -race` data-race detection followed by native Go fuzzing."
        else:
            ladder = ["go_fuzz_native", "go_race_detector"]
            rationale = "Go claim: native `go test -fuzz` input exploration plus `go test -race` concurrency checking."
    elif lang == "rust":
        if bug_class in ("ub_unsafe_memory", "memory_corruption"):
            ladder = ["miri", "kani"]
            if include_formal_provers is True or (include_formal_provers is None and want_formal_ext):
                ladder.extend(["verus", "aeneas_charon"])
            rationale = "Rust unsafe/memory claim: Miri UB detection followed by Kani bounded model checking (Z3 fallback) and Verus/Aeneas formal proofs."
        else:
            ladder = ["kani", "miri"]
            if include_formal_provers is not False:
                ladder.extend(["verus", "aeneas_charon"])
            rationale = "Rust invariant claim: Kani bounded model checking (Z3 fallback), Miri UB execution, and Verus/Aeneas functional proofs."
    elif lang == "csharp":
        ladder = ["coyote"]
        if include_formal_provers is True or (
            include_formal_provers is None and (bug_class != "concurrency_race" or want_formal_ext)
        ):
            ladder.append("dafny")
        rationale = "C#/.NET claim: Microsoft Coyote systematic concurrency schedule exploration & deterministic replay (plus Dafny contract verification)."
    elif lang == "php":
        ladder = ["psalm"]
        rationale = "PHP claim: Psalm static type/taint analysis (findings still require live runtime validation)."
    elif lang == "lean4":
        ladder = ["lean4_ecosystem"]
        rationale = "Lean 4 formal verification claim: kernel-checked Lean 4 + PaperLib/SciLean proof verification."
    elif lang == "rocq":
        ladder = ["rocq_mathcomp"]
        rationale = "Rocq / Coq formal verification claim: dependent-type & MathComp proof verification."
    elif lang == "isabelle":
        ladder = ["isabelle_hol"]
        rationale = "Isabelle/HOL formal verification claim: LCF-kernel & AFP session verification."
    elif lang == "fstar":
        ladder = ["fstar_hacl"]
        rationale = "F* / HACL* formal verification claim: SMT-backed effectful & constant-time verification."
    elif lang == "dafny":
        ladder = ["dafny"]
        rationale = "Dafny formal verification claim: Boogie + Z3 pre/postcondition and invariant checking."
    else:
        ladder = ["hypothesis"]
        rationale = "Default property-based verification ladder."

    # Append matching formal prover when finding targets a formal/protocol/numerical-ML spec
    fp_lower = str(finding.get("file_path") or finding.get("file") or "").strip().lower()
    ext_prover_map = {
        ".lean": "lean4_ecosystem",
        ".v": "rocq_mathcomp",
        ".thy": "isabelle_hol",
        ".fst": "fstar_hacl",
        ".fsti": "fstar_hacl",
        ".dfy": "dafny",
    }
    ext_match = ext_prover_map.get(Path(fp_lower).suffix) if fp_lower else None
    if ext_match and ext_match not in ladder:
        ladder.append(ext_match)
    if (formal_domain == "scientific_ml" or _SCIENTIFIC_ML_RX.search(blob)) and "lean4_ecosystem" not in ladder:
        ladder.append("lean4_ecosystem")
    if formal_domain == "crypto_protocol":
        for p_id in ("fstar_hacl", "isabelle_hol"):
            if p_id not in ladder:
                ladder.append(p_id)

    formal_provers_for_finding: List[str] = [t for t in ladder if t in FORMAL_PROVER_TOOL_IDS]
    if lang == "rust":
        for p_id in ("verus", "aeneas_charon"):
            if p_id not in formal_provers_for_finding:
                formal_provers_for_finding.append(p_id)
    elif lang == "csharp" and "dafny" not in formal_provers_for_finding:
        formal_provers_for_finding.append("dafny")

    roi_profile = str(finding.get("formal_roi_profile") or "").strip().lower()
    raw_pref = finding.get("preferred_provers") or ()
    pref_provers = [str(p).strip().lower() for p in raw_pref if str(p).strip()]
    if pref_provers:
        pref_set = set(pref_provers)
        formal_provers_for_finding = [
            *[p for p in pref_provers if p in formal_provers_for_finding],
            *[p for p in formal_provers_for_finding if p not in pref_set],
        ]
    _exempt_classes = frozenset({
        "http_smuggling",
        "jwt",
        "crypto",
        "crypto_invariant",
        "memory_bounds",
        "memory_corruption",
        "integer_overflow",
        "arithmetic_overflow",
        "path_traversal",
    })
    _exempt_rx = re.compile(
        r"\b(?:http[_ -]?smuggl|desync|cwe-444|jwt|jws|jwe|crypto|cipher|aead|chacha|poly1305|hmac|hkdf|"
        r"memory[_ -]?bound|out[- ]of[- ]bounds|integer[_ -]?overflow|arithmetic[_ -]?overflow|cwe-190|cwe-191|"
        r"path[_ -]?traversal|cwe-22)\b",
        re.IGNORECASE,
    )
    _heavy_formal = frozenset({
        "kani",
        "verus",
        "aeneas_charon",
        "rocq_mathcomp",
        "isabelle_hol",
        "fstar_hacl",
        "scilean",
    })
    if (
        roi_profile == "web_crud"
        and include_formal_provers is not True
        and bug_class not in _exempt_classes
        and not _exempt_rx.search(blob)
    ):
        # Prioritize fast runtime/PBT tools first WITHOUT excluding any formal prover (no tools left behind).
        fast_tools = [t for t in ladder if t not in _heavy_formal]
        heavy_tools = [t for t in ladder if t in _heavy_formal]
        if not fast_tools:
            fallback_pbt = "fast_check" if lang == "js_ts" else ("go_fuzz_native" if lang == "go" else "hypothesis")
            if fallback_pbt in TOOL_METADATA and fallback_pbt not in heavy_tools:
                fast_tools = [fallback_pbt]
        ladder = fast_tools + heavy_tools
        rationale = (
            f"{rationale} (web_crud ROI profile prioritizes fast runtime/PBT first "
            "while keeping all applicable formal provers active)."
        )

    steps: List[Dict[str, Any]] = []
    for tool in ladder:
        meta = TOOL_METADATA[tool]
        avail, loc = _check_tool_locally_available(tool)
        budget = _safe_budget_check(meta["budget_profile"], resources=resources)
        steps.append(
            {
                "tool": tool,
                "verifier_class": meta["verifier_class"],
                "oracle_id": meta["oracle_id"],
                "purpose": meta["purpose"],
                "locally_available": avail,
                "location_or_reason": loc,
                "resource_budget_eligible": bool(budget.get("eligible", True)),
                "resource_budget_reasons": list(budget.get("reasons") or []),
                "z3_fallback_available": tool in ("cbmc", "kani"),
            }
        )

    return {
        "language": lang,
        "bug_class": bug_class,
        "recommended_tools": ladder,
        "formal_provers": formal_provers_for_finding,
        "rationale": rationale,
        "epistemic_policy": (
            "Require a reproducer, failing test, or precise valid-precondition counterexample before escalating. "
            "Failure to reproduce leaves the finding UNRESOLVED (unconfirmed), never automatically false."
        ),
        "steps": steps,
    }


# =============================================================================
# 3. Concrete Output Parsers (Pure & Deterministically Testable)
# =============================================================================

_HYPOTHESIS_FALSIFYING_RX = re.compile(r"Falsifying example:\s*(.+)", re.IGNORECASE)
_FAST_CHECK_FAIL_RX = re.compile(r"Property failed after\s+(\d+)\s+tests?", re.IGNORECASE)
_FAST_CHECK_CE_RX = re.compile(r"Counterexample:\s*(\[[^\n]+\]|[^\n]+)", re.IGNORECASE)
_GO_DATA_RACE_RX = re.compile(r"WARNING:\s*DATA RACE", re.IGNORECASE)
_GO_FUZZ_FAIL_RX = re.compile(r"Failing input written to\s+([^\r\n]+)", re.IGNORECASE)
_MIRI_UB_RX = re.compile(r"error:\s*Undefined Behavior:\s*([^\r\n]+)", re.IGNORECASE)
_KANI_FAIL_RX = re.compile(r"VERIFICATION:-\s*FAILED", re.IGNORECASE)
_KANI_PASS_RX = re.compile(r"VERIFICATION:-\s*SUCCESSFUL", re.IGNORECASE)
_JAZZER_ISSUE_RX = re.compile(
    r"FuzzerSecurityIssue(?:Low|Medium|High|Critical):\s*([^\r\n]+)", re.IGNORECASE
)
_COYOTE_BUG_RX = re.compile(r"Found\s+([1-9]\d*)\s+bug", re.IGNORECASE)
_COYOTE_SCHED_RX = re.compile(r"([^\s\"']+\.schedule)\b", re.IGNORECASE)
_SMATCH_LINE_RX = re.compile(
    r"^(?P<file>[^:\r\n]+):(?P<line>\d+)\s+(?P<func>[^\s(]+)\(\)\s+(?P<level>warn|error):\s*(?P<msg>.+)$",
    re.MULTILINE | re.IGNORECASE,
)
_KASAN_BUG_RX = re.compile(
    r"BUG:\s*KASAN:\s*(?P<kind>[a-zA-Z0-9_-]+)\s+in\s+(?P<symbol>[^\r\n]+)",
    re.IGNORECASE,
)
_KASAN_ACCESS_RX = re.compile(
    r"(?P<op>Read|Write)\s+of\s+size\s+(?P<size>\d+)\s+at\s+addr\s+(?P<addr>[0-9a-fx]+)",
    re.IGNORECASE,
)
_FAULT_INJECT_CRASH_RX = re.compile(
    r"(?:FAULT_INJECTION:\s*forcing\s+a\s+failure|failslab|fail_page_alloc).*?(?:BUG:\s*(?:KASAN|kernel\s+NULL\s+pointer\s+dereference)|Unable\s+to\s+handle\s+kernel\s+NULL|Oops:|use-after-free|slab-out-of-bounds)",
    re.IGNORECASE | re.DOTALL,
)
_C_ALLOC_UNCHECKED_RX = re.compile(
    r"(?P<var>[A-Za-z_]\w*)\s*=\s*(?:kmalloc|kzalloc|kvmalloc|kvzalloc|vmalloc|kcalloc)\s*\([^;]+\)\s*;(?P<after>[\s\S]{0,260})",
    re.MULTILINE,
)


def parse_cbmc_output(stdout: str, stderr: str = "") -> Tuple[str, Dict[str, Any], str]:
    """Parses CBMC `--json-ui` or text output into (VerifierOutcomeStatus, counterexample, summary)."""
    text = (stdout or "").strip()
    combined = f"{text}\n{stderr or ''}".strip()
    # Try JSON UI array first
    if text.startswith("[") or '"result"' in text:
        try:
            payload = json.loads(text)
            items = payload if isinstance(payload, list) else [payload]
            failures: List[Dict[str, Any]] = []
            passed_props = 0
            for item in items:
                if not isinstance(item, dict):
                    continue
                results = item.get("result")
                if isinstance(results, list):
                    for r in results:
                        if not isinstance(r, dict):
                            continue
                        st = str(r.get("status") or "").upper()
                        if st == "FAILURE":
                            failures.append(
                                {
                                    "property": r.get("property", ""),
                                    "description": r.get("description", ""),
                                    "trace_steps": len(r.get("trace") or []),
                                    "trace_sample": (r.get("trace") or [])[:5],
                                }
                            )
                        elif st == "SUCCESS":
                            passed_props += 1
            if failures:
                return (
                    VerifierOutcomeStatus.STATIC_COUNTEREXAMPLE.value,
                    {"cbmc_failures": failures[:5], "failure_count": len(failures)},
                    f"CBMC synthesized {len(failures)} bounded counterexample(s): {failures[0].get('description') or failures[0].get('property')}",
                )
            if passed_props > 0:
                return (
                    VerifierOutcomeStatus.BOUNDED_SAFE_WITHIN_ASSUMPTIONS.value,
                    {"cbmc_properties_checked": passed_props},
                    f"CBMC verified {passed_props} property(ies) within bounded unwind/assumptions (unconfirmed outside bounds).",
                )
        except Exception:
            pass

    if "VERIFICATION FAILED" in combined.upper():
        fail_lines = [ln.strip() for ln in combined.splitlines() if "FAILURE" in ln.upper() or "violated" in ln.lower()]
        return (
            VerifierOutcomeStatus.STATIC_COUNTEREXAMPLE.value,
            {"cbmc_failures": fail_lines[:5]},
            f"CBMC VERIFICATION FAILED: {fail_lines[0] if fail_lines else 'assertion/bounds violation'}",
        )
    if "VERIFICATION SUCCESSFUL" in combined.upper():
        return (
            VerifierOutcomeStatus.BOUNDED_SAFE_WITHIN_ASSUMPTIONS.value,
            {"cbmc_status": "VERIFICATION SUCCESSFUL"},
            "CBMC VERIFICATION SUCCESSFUL within specified bounds/assumptions (does not prove unbounded absence of bugs).",
        )
    return (
        VerifierOutcomeStatus.UNCONFIRMED_NOT_REPRODUCED.value,
        {},
        "CBMC produced no conclusive counterexample; remains unconfirmed.",
    )


def parse_smatch_output(stdout: str, stderr: str = "") -> Tuple[str, Dict[str, Any], str]:
    combined = f"{stdout or ''}\n{stderr or ''}"
    warnings: List[Dict[str, Any]] = []
    for m in _SMATCH_LINE_RX.finditer(combined):
        warnings.append(
            {
                "file": m.group("file").strip(),
                "line": int(m.group("line")),
                "function": m.group("func").strip(),
                "level": m.group("level").lower(),
                "message": m.group("msg").strip(),
            }
        )
    if warnings:
        return (
            VerifierOutcomeStatus.STATIC_SUSPICIOUS_PATH.value,
            {"smatch_warnings": warnings[:10], "warning_count": len(warnings)},
            f"Smatch identified {len(warnings)} suspicious path(s) (static triage only; requires CBMC or runtime reproducer): {warnings[0]['message']}",
        )
    return (
        VerifierOutcomeStatus.UNCONFIRMED_NOT_REPRODUCED.value,
        {"smatch_warnings": []},
        "Smatch reported no warnings on target file; claim remains unconfirmed (not refuted).",
    )


def parse_kasan_syzkaller_trace(trace_text: str) -> Tuple[str, Dict[str, Any], str, bool]:
    """Parses real KASAN / syzkaller crash traces. Returns (status, counterexample, evidence, is_hw_dmesg)."""
    text = str(trace_text or "")
    bug_m = _KASAN_BUG_RX.search(text)
    if bug_m:
        acc_m = _KASAN_ACCESS_RX.search(text)
        has_stack = bool(re.search(r"(?:Call Trace:|#\d+\s+0x|\[<[0-9a-f]+>\])", text, re.IGNORECASE))
        is_hw = bool(re.search(r"(?:\bdmesg\b|\bkmsg\b|\bpstore\b|\bCPU:\s+\d+\s+PID:|Hardware\s+name:|\bsyzkaller\b|\bsyz-executor\b)", text, re.IGNORECASE))
        ce: Dict[str, Any] = {
            "kasan_bug_kind": bug_m.group("kind"),
            "symbol": bug_m.group("symbol").strip(),
            "has_call_trace": has_stack,
        }
        if acc_m:
            ce["access_op"] = acc_m.group("op")
            ce["access_size"] = int(acc_m.group("size"))
            ce["access_addr"] = acc_m.group("addr")
        if has_stack or acc_m:
            return (
                VerifierOutcomeStatus.REPRODUCED_COUNTEREXAMPLE.value,
                ce,
                f"Verified KASAN trace: BUG: KASAN: {ce['kasan_bug_kind']} in {ce['symbol']}",
                is_hw,
            )
    return (
        VerifierOutcomeStatus.UNCONFIRMED_NOT_REPRODUCED.value,
        {},
        "No valid KASAN/syzkaller crash trace with call stack observed; remains unconfirmed.",
        False,
    )


def parse_psalm_json_output(stdout: str) -> Tuple[str, Dict[str, Any], str]:
    text = (stdout or "").strip()
    issues: List[Dict[str, Any]] = []
    if text:
        try:
            data = json.loads(text)
            if isinstance(data, list):
                for item in data:
                    if isinstance(item, dict):
                        issues.append(
                            {
                                "type": item.get("type", ""),
                                "severity": item.get("severity", ""),
                                "file": item.get("file_name", ""),
                                "line": item.get("line_from", 0),
                                "message": item.get("message", ""),
                            }
                        )
        except Exception:
            pass
    if issues:
        return (
            VerifierOutcomeStatus.STATIC_SUSPICIOUS_PATH.value,
            {"psalm_issues": issues[:10], "issue_count": len(issues)},
            f"Psalm statically identified {len(issues)} type/taint issue(s) (requires runtime validation): {issues[0]['type']}",
        )
    return (
        VerifierOutcomeStatus.UNCONFIRMED_NOT_REPRODUCED.value,
        {"psalm_issues": []},
        "Psalm reported no static issues; claim remains unconfirmed (not refuted).",
    )


# =============================================================================
# 4. Safe Subprocess Execution & 12 Native-First Tool Adapters
# =============================================================================

def _run_cmd(
    argv: Sequence[str],
    *,
    cwd: Optional[Union[str, Path]] = None,
    env: Optional[Dict[str, str]] = None,
    timeout: Optional[float] = None,
    subprocess_runner: Optional[Callable[..., subprocess.CompletedProcess]] = None,
) -> subprocess.CompletedProcess:
    runner = subprocess_runner or silent_subprocess_run
    kwargs: Dict[str, Any] = {
        "capture_output": True,
        "text": True,
        "timeout": (int(timeout) if isinstance(timeout, int) else float(timeout)) if timeout is not None else None,
    }
    if cwd is not None:
        kwargs["cwd"] = str(cwd)
    if env is not None:
        kwargs["env"] = env
    if subprocess_runner is not None:
        kwargs["shell"] = False
    return runner(list(argv), **kwargs)


def _resolve_target_file(finding: Dict[str, Any], repo_path: Optional[Union[str, Path]]) -> Optional[Path]:
    raw = str(finding.get("file_path") or finding.get("file") or "").strip()
    if not raw:
        return None
    p = Path(raw)
    if p.is_file():
        return p.resolve()
    if repo_path:
        root = Path(repo_path).resolve()
        cand = (root / raw.replace("\\", "/").lstrip("/")).resolve()
        try:
            if cand == root or cand.is_relative_to(root):
                if cand.is_file():
                    return cand
        except ValueError:
            return None
    return None


def _resolve_formal_handoff_for_finding(finding: Mapping[str, Any]) -> Dict[str, Any]:
    raw_seed = finding.get("formal_seed_inputs")
    if not isinstance(raw_seed, Mapping):
        ce = finding.get("counterexample")
        if isinstance(ce, Mapping) and isinstance(ce.get("typed_seed"), Mapping):
            raw_seed = ce.get("typed_seed")
    if not isinstance(raw_seed, Mapping) or not raw_seed:
        return {}
    try:
        from engine.formal_witness_bridge import TypedCounterexampleSeed, build_runtime_handoff_payloads

        seed = TypedCounterexampleSeed.from_dict(raw_seed)
        if not seed.has_any_seed():
            return {}
        handoff = build_runtime_handoff_payloads(seed, finding=dict(finding))
        handoff["seed"] = seed
        return handoff
    except (ImportError, TypeError, ValueError):
        return {}


def _synthesize_hypothesis_script(
    finding: Dict[str, Any],
    target_file: Path,
    *,
    max_examples: int = 60,
) -> Tuple[str, str]:
    """Generates a targeted Hypothesis property test script against a real Python file."""
    func_hint = str(finding.get("function_name") or finding.get("symbol") or "").strip()
    bug_class = detect_bug_class(finding)
    target_str = str(target_file.resolve())

    handoff = _resolve_formal_handoff_for_finding(finding)
    seed_obj = handoff.get("seed")
    str_examples: List[str] = list(getattr(seed_obj, "url_seeds", []) or []) + list(getattr(seed_obj, "str_seeds", []) or [])
    int_examples: List[int] = list(getattr(seed_obj, "int_seeds", []) or [])
    role_examples: List[Dict[str, Any]] = list(getattr(seed_obj, "role_seeds", []) or [])

    path_ex_lines = ""
    for vec in str_examples:
        path_ex_lines += f"            @example(user_path={vec!r})\n"

    authz_ex_lines = ""
    seen_auth_pairs: set[Tuple[str, str]] = set()
    for rs in role_examples:
        role_val = str(rs.get("role") or rs.get("actor") or rs.get("user") or "guest")
        path_val = str((str_examples[0] if str_examples else "/admin/secret"))
        if (role_val, path_val) not in seen_auth_pairs:
            seen_auth_pairs.add((role_val, path_val))
            authz_ex_lines += f"        @example(role={role_val!r}, path={path_val!r})\n"
    for sv in str_examples:
        if sv.startswith("/"):
            if ("guest", sv) not in seen_auth_pairs:
                seen_auth_pairs.add(("guest", sv))
                authz_ex_lines += f"        @example(role='guest', path={sv!r})\n"

    script = f'''#!/usr/bin/env python3
"""Auto-generated targeted Hypothesis property-based verifier for RFCHunt."""
import importlib.util
import inspect
import json
from pathlib import Path
import sys
import tempfile

from hypothesis import example, given, settings, strategies as st, HealthCheck

TARGET_PATH = Path({target_str!r}).resolve()
FUNC_HINT = {func_hint!r}
BUG_CLASS = {bug_class!r}
MAX_EXAMPLES = {int(max_examples)}
FORMAL_INT_SEEDS = {int_examples!r}
FORMAL_STR_SEEDS = {str_examples!r}


def _load_target():
    spec = importlib.util.spec_from_file_location("_rfchunt_hyp_target", str(TARGET_PATH))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Cannot load module from {{TARGET_PATH}}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["_rfchunt_hyp_target"] = mod
    spec.loader.exec_module(mod)
    return mod


def _pick_function(mod):
    if FUNC_HINT and callable(getattr(mod, FUNC_HINT, None)):
        return FUNC_HINT, getattr(mod, FUNC_HINT)
    for name, fn in inspect.getmembers(mod, inspect.isfunction):
        if fn.__module__ == mod.__name__ and not name.startswith("_"):
            return name, fn
    raise RuntimeError("NO_MATCHING_FUNCTION")


def main():
    mod = _load_target()
    fn_name, fn = _pick_function(mod)
    sig = inspect.signature(fn)
    req_params = [p for p in sig.parameters.values() if p.default is inspect.Parameter.empty]

    if BUG_CLASS == "path_traversal" and len(req_params) == 2:
        with tempfile.TemporaryDirectory(prefix="rfchunt_hyp_") as tmp:
            root = Path(tmp).resolve()
            path_strat = st.one_of(
                st.sampled_from(["../etc/passwd", "a/../../escape.txt", "/etc/passwd", "..\\\\escape.txt"]),
                st.text(alphabet=st.characters(whitelist_categories=("Ll", "Nd"), whitelist_characters="/.\\_-"), min_size=1, max_size=32),
            )

            @settings(max_examples=MAX_EXAMPLES, deadline=None, database=None, suppress_health_check=[HealthCheck.too_slow])
{path_ex_lines}            @given(user_path=path_strat)
            def prop_path_confined(user_path):
                try:
                    res = fn(str(root), user_path)
                except (ValueError, PermissionError, OSError):
                    return
                if res is None:
                    return
                resolved = Path(str(res)).resolve()
                assert resolved == root or resolved.is_relative_to(root), f"Path escaped sandbox: {{user_path!r}} -> {{resolved}}"

            prop_path_confined()
    elif BUG_CLASS == "authz_access_control" and len(req_params) >= 1:
        role_strat = st.sampled_from(["guest", "anonymous", "unauthenticated", "viewer"])
        path_strat = st.sampled_from(["/admin", "/admin/secret", "/internal/billing", "/api/private"])

        @settings(max_examples=MAX_EXAMPLES, deadline=None, database=None, suppress_health_check=[HealthCheck.too_slow])
{authz_ex_lines}        @given(role=role_strat, path=path_strat)
        def prop_unauth_denied(role, path):
            req = {{"role": role, "path": path, "method": "GET", "authz": "deny", "decision": "deny"}}
            try:
                out = fn(req) if len(req_params) == 1 else fn(role, path)
            except (PermissionError, ValueError):
                return
            if isinstance(out, dict):
                assert not (out.get("protected_reached") or out.get("secret") or out.get("status") == 200), (
                    f"Unauthorized role {{role!r}} accessed {{path!r}}: {{out!r}}"
                )
            elif isinstance(out, bool):
                assert out is False, f"Unauthorized role {{role!r}} allowed on {{path!r}}"

        prop_unauth_denied()
    elif BUG_CLASS == "arithmetic_overflow" and len(req_params) >= 1:
        int_strat = st.one_of(st.sampled_from([0, -1, 1, 2**31 - 1, 2**31, 2**32 - 1, 2**32, -2**31]), st.integers(min_value=-2**32, max_value=2**32))

        @settings(max_examples=MAX_EXAMPLES, deadline=None, database=None, suppress_health_check=[HealthCheck.too_slow])
        @given(vals=st.lists(int_strat, min_size=len(req_params), max_size=len(req_params)))
        def prop_no_negative_or_wrap(vals):
            try:
                out = fn(*vals)
            except (ValueError, OverflowError):
                return
            if isinstance(out, int) and all(v >= 0 for v in vals):
                assert out >= 0, f"Non-negative inputs {{vals!r}} wrapped to negative {{out!r}}"

        if FORMAL_INT_SEEDS:
            _n = len(req_params)
            _seed_vec = [FORMAL_INT_SEEDS[i % len(FORMAL_INT_SEEDS)] for i in range(_n)]
            prop_no_negative_or_wrap = example(vals=_seed_vec)(prop_no_negative_or_wrap)
            for _iv in FORMAL_INT_SEEDS:
                prop_no_negative_or_wrap = example(vals=[_iv] * _n)(prop_no_negative_or_wrap)

        prop_no_negative_or_wrap()
    else:
        text_strat = st.one_of(
            st.sampled_from(["", "../secret", "' OR 1=1 --", "\\x00", "A" * 512]),
            st.text(min_size=0, max_size=64),
        )

        @settings(max_examples=MAX_EXAMPLES, deadline=None, database=None, suppress_health_check=[HealthCheck.too_slow])
        @given(vals=st.lists(text_strat, min_size=max(1, len(req_params)), max_size=max(1, len(req_params))))
        def prop_no_unhandled_crash(vals):
            try:
                fn(*vals[:len(req_params)])
            except (ValueError, TypeError, KeyError, PermissionError):
                return

        if FORMAL_STR_SEEDS:
            _k = max(1, len(req_params))
            for _sv in FORMAL_STR_SEEDS:
                prop_no_unhandled_crash = example(vals=[_sv] * _k)(prop_no_unhandled_crash)

        prop_no_unhandled_crash()

    print("RFCHUNT_HYPOTHESIS_PASS:" + json.dumps({{"function": fn_name, "max_examples": MAX_EXAMPLES}}))


if __name__ == "__main__":
    main()
'''
    return script, bug_class


class HypothesisVerifier:
    """Python property-based verifier using Hypothesis edge-case shrinking."""

    @classmethod
    def verify(
        cls,
        finding: Dict[str, Any],
        *,
        repo_path: Optional[Union[str, Path]] = None,
        max_examples: int = 60,
        timeout: Optional[float] = None,
        subprocess_runner: Optional[Callable[..., subprocess.CompletedProcess]] = None,
    ) -> EvidenceVerificationResult:
        t0 = time.monotonic()
        bug_class = detect_bug_class(finding)
        avail, loc = _check_tool_locally_available("hypothesis")
        if not avail and subprocess_runner is None:
            return EvidenceVerificationResult(
                tool="hypothesis",
                language="python",
                bug_class=bug_class,
                verifier_class=VerifierClass.DYNAMIC_RUNTIME_PBT.value,
                status=VerifierOutcomeStatus.SKIPPED_TOOL_UNAVAILABLE.value,
                epistemic_status=EpistemicStatus.UNRESOLVED.value,
                independent_oracle_id="hypothesis_pbt",
                evidence=loc,
                elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
            )

        target_file = _resolve_target_file(finding, repo_path)
        if target_file is None or target_file.suffix.lower() != ".py":
            return EvidenceVerificationResult(
                tool="hypothesis",
                language="python",
                bug_class=bug_class,
                verifier_class=VerifierClass.DYNAMIC_RUNTIME_PBT.value,
                status=VerifierOutcomeStatus.UNCONFIRMED_NOT_REPRODUCED.value,
                epistemic_status=EpistemicStatus.UNRESOLVED.value,
                independent_oracle_id="hypothesis_pbt",
                evidence="No concrete Python target file resolved for Hypothesis property testing; remains unconfirmed.",
                elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
            )

        script, eff_bug_class = _synthesize_hypothesis_script(finding, target_file, max_examples=max_examples)
        tmp_dir = Path(tempfile.mkdtemp(prefix="rfchunt_hyp_"))
        try:
            test_file = tmp_dir / "test_hypothesis_prop.py"
            test_file.write_text(script, encoding="utf-8")
            cmd = [sys.executable, str(test_file)]
            env = os.environ.copy()
            env["PYTHONDONTWRITEBYTECODE"] = "1"
            try:
                proc = _run_cmd(cmd, cwd=target_file.parent, env=env, timeout=timeout, subprocess_runner=subprocess_runner)
            except subprocess.TimeoutExpired:
                return EvidenceVerificationResult(
                    tool="hypothesis",
                    language="python",
                    bug_class=eff_bug_class,
                    verifier_class=VerifierClass.DYNAMIC_RUNTIME_PBT.value,
                    status=VerifierOutcomeStatus.UNCONFIRMED_NOT_REPRODUCED.value,
                    epistemic_status=EpistemicStatus.UNRESOLVED.value,
                    independent_oracle_id="hypothesis_pbt",
                    reproducer_code=script,
                    command=cmd,
                    evidence=f"Hypothesis timed out after {timeout}s; claim remains unconfirmed (not refuted).",
                    elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
                )

            combined = f"{proc.stdout or ''}\n{proc.stderr or ''}"
            falsifying = _HYPOTHESIS_FALSIFYING_RX.search(combined)
            if proc.returncode != 0 and ("NO_MATCHING_FUNCTION" not in combined) and (
                falsifying or "AssertionError" in combined
            ):
                ce_str = falsifying.group(1).strip() if falsifying else combined.strip().splitlines()[-1][:240]
                ep = derive_verifier_epistemic_status(
                    verifier_class=VerifierClass.DYNAMIC_RUNTIME_PBT.value,
                    outcome=VerifierOutcomeStatus.REPRODUCED_COUNTEREXAMPLE.value,
                    preconditions_valid=True,
                )
                return EvidenceVerificationResult(
                    tool="hypothesis",
                    language="python",
                    bug_class=eff_bug_class,
                    verifier_class=VerifierClass.DYNAMIC_RUNTIME_PBT.value,
                    status=VerifierOutcomeStatus.REPRODUCED_COUNTEREXAMPLE.value,
                    epistemic_status=ep,
                    independent_oracle_id="hypothesis_pbt",
                    preconditions_validated=True,
                    counterexample={"falsifying_example": ce_str, "target_file": str(target_file)},
                    reproducer_code=script,
                    command=cmd,
                    evidence=f"Hypothesis falsified property on {target_file.name}: {ce_str}",
                    elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
                )

            # Passing Hypothesis tests increase confidence, NEVER automatically mark false/REFUTED
            ep = derive_verifier_epistemic_status(
                verifier_class=VerifierClass.DYNAMIC_RUNTIME_PBT.value,
                outcome=VerifierOutcomeStatus.UNCONFIRMED_NOT_REPRODUCED.value,
            )
            return EvidenceVerificationResult(
                tool="hypothesis",
                language="python",
                bug_class=eff_bug_class,
                verifier_class=VerifierClass.DYNAMIC_RUNTIME_PBT.value,
                status=VerifierOutcomeStatus.UNCONFIRMED_NOT_REPRODUCED.value,
                epistemic_status=ep,
                independent_oracle_id="hypothesis_pbt",
                reproducer_code=script,
                command=cmd,
                evidence=(
                    f"Hypothesis ran up to {max_examples} examples against {target_file.name} without reproducing the bug."
                ),
                confidence_note="Passing property tests increases confidence, but does not prove the code is bug-free; remains UNRESOLVED.",
                elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
            )
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)


class FastCheckVerifier:
    """JS/TS property-based verifier using fast-check (`fc.assert(fc.property(...))`)."""

    @classmethod
    def synthesize_harness(cls, finding: Dict[str, Any], target_file: Optional[Path]) -> str:
        rel = str(target_file.name) if target_file else str(finding.get("file_path") or "target.js")
        fn_hint = str(finding.get("function_name") or finding.get("symbol") or "handleRequest")
        handoff = _resolve_formal_handoff_for_finding(finding)
        seed_obj = handoff.get("seed")
        fc_pairs: List[List[str]] = []
        if seed_obj is not None:
            roles = [
                str(r.get("role") or r.get("actor") or r.get("user") or next(iter(r.values()), "guest"))
                for r in (getattr(seed_obj, "role_seeds", []) or [])
                if isinstance(r, Mapping)
            ] or ["guest"]
            paths = list(getattr(seed_obj, "url_seeds", []) or []) + [
                s for s in (getattr(seed_obj, "str_seeds", []) or []) if s.startswith("/")
            ] or ["/admin/secret"]
            for r in roles:
                for p in paths:
                    fc_pairs.append([r, p])
            for sv in (getattr(seed_obj, "str_seeds", []) or []):
                if [sv, paths[0]] not in fc_pairs:
                    fc_pairs.append([sv, paths[0]])
        opts_str = (
            f"{{ numRuns: 100, examples: {json.dumps(fc_pairs)} }}"
            if fc_pairs
            else "{ numRuns: 100 }"
        )
        return (
            "// Auto-generated RFCHunt fast-check property harness\n"
            "const fc = require('fast-check');\n"
            f"const target = require('./{rel}');\n"
            f"const fn = target.{fn_hint} || target.default || target;\n"
            "fc.assert(\n"
            "  fc.property(\n"
            "    fc.constantFrom('guest', 'anonymous', 'viewer'),\n"
            "    fc.constantFrom('/admin', '/admin/secret', '/api/private'),\n"
            "    (role, resource) => {\n"
            "      const res = fn({ role, path: resource, authz: 'deny' });\n"
            "      if (res && (res.protectedData || res.status === 200)) {\n"
            "        throw new Error(`Unauthorized role ${role} received protected data for ${resource}`);\n"
            "      }\n"
            "      return true;\n"
            "    }\n"
            "  ),\n"
            f"  {opts_str}\n"
            ");\n"
        )

    @classmethod
    def verify(
        cls,
        finding: Dict[str, Any],
        *,
        repo_path: Optional[Union[str, Path]] = None,
        captured_output: str = "",
        timeout: Optional[float] = None,
        subprocess_runner: Optional[Callable[..., subprocess.CompletedProcess]] = None,
    ) -> EvidenceVerificationResult:
        t0 = time.monotonic()
        bug_class = detect_bug_class(finding)
        target_file = _resolve_target_file(finding, repo_path)
        harness = cls.synthesize_harness(finding, target_file)

        if captured_output:
            combined = captured_output
            cmd: List[str] = ["node", "fast_check_harness.cjs"]
        else:
            avail, loc = _check_tool_locally_available("fast_check")
            if not avail and subprocess_runner is None:
                return EvidenceVerificationResult(
                    tool="fast_check",
                    language="js_ts",
                    bug_class=bug_class,
                    verifier_class=VerifierClass.DYNAMIC_RUNTIME_PBT.value,
                    status=VerifierOutcomeStatus.SKIPPED_TOOL_UNAVAILABLE.value,
                    epistemic_status=EpistemicStatus.UNRESOLVED.value,
                    independent_oracle_id="fast_check_pbt",
                    reproducer_code=harness,
                    evidence=f"Node/fast-check unavailable locally ({loc}); harness synthesized for CI/container execution.",
                    elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
                )
            tmp_dir = Path(tempfile.mkdtemp(prefix="rfchunt_fc_"))
            try:
                h_path = tmp_dir / "fast_check_harness.cjs"
                h_path.write_text(harness, encoding="utf-8")
                cmd = ["node", str(h_path)]
                proc = _run_cmd(
                    cmd,
                    cwd=target_file.parent if target_file else repo_path,
                    timeout=timeout,
                    subprocess_runner=subprocess_runner,
                )
                combined = f"{proc.stdout or ''}\n{proc.stderr or ''}"
            finally:
                shutil.rmtree(tmp_dir, ignore_errors=True)

        fail_m = _FAST_CHECK_FAIL_RX.search(combined)
        ce_m = _FAST_CHECK_CE_RX.search(combined)
        if fail_m or ce_m:
            ce_val = ce_m.group(1).strip() if ce_m else "counterexample_detected"
            ep = derive_verifier_epistemic_status(
                verifier_class=VerifierClass.DYNAMIC_RUNTIME_PBT.value,
                outcome=VerifierOutcomeStatus.REPRODUCED_COUNTEREXAMPLE.value,
                preconditions_valid=True,
            )
            return EvidenceVerificationResult(
                tool="fast_check",
                language="js_ts",
                bug_class=bug_class,
                verifier_class=VerifierClass.DYNAMIC_RUNTIME_PBT.value,
                status=VerifierOutcomeStatus.REPRODUCED_COUNTEREXAMPLE.value,
                epistemic_status=ep,
                independent_oracle_id="fast_check_pbt",
                counterexample={"counterexample": ce_val, "failed_after_tests": int(fail_m.group(1)) if fail_m else 1},
                reproducer_code=harness,
                command=cmd,
                evidence=f"fast-check falsified JS/TS invariant with counterexample: {ce_val}",
                elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
            )
        return EvidenceVerificationResult(
            tool="fast_check",
            language="js_ts",
            bug_class=bug_class,
            verifier_class=VerifierClass.DYNAMIC_RUNTIME_PBT.value,
            status=VerifierOutcomeStatus.UNCONFIRMED_NOT_REPRODUCED.value,
            epistemic_status=EpistemicStatus.UNRESOLVED.value,
            independent_oracle_id="fast_check_pbt",
            reproducer_code=harness,
            command=cmd,
            evidence="fast-check property run did not reproduce a violation; remains unconfirmed.",
            confidence_note="Passing fast-check tests increases confidence, but does not prove the application is bug-free.",
            elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
        )


class CBMCVerifier:
    """C Bounded Model Checker adapter with automatic in-process Z3 BitVec fallback."""

    @classmethod
    def synthesize_harness(cls, finding: Dict[str, Any], target_file: Optional[Path]) -> str:
        fn_name = str(finding.get("function_name") or finding.get("symbol") or "target_fn")
        src_inc = str(target_file.name) if target_file else "target.c"
        return (
            f"/* Auto-generated RFCHunt CBMC bounded harness for {src_inc}::{fn_name} */\n"
            "#include <stdint.h>\n"
            "#include <stddef.h>\n"
            "#include <assert.h>\n"
            "extern uint32_t nondet_u32(void);\n"
            "int main(void) {\n"
            "    uint32_t a = nondet_u32();\n"
            "    uint32_t b = nondet_u32();\n"
            "    __CPROVER_assume(a <= 0x10000000U && b <= 0x10000000U);\n"
            "    /* Invoke isolated target C function under explicit valid input assumptions */\n"
            f"    /* {fn_name}(a, b); */\n"
            "    return 0;\n"
            "}\n"
        )

    @classmethod
    def _z3_bitvec_fallback(
        cls,
        finding: Dict[str, Any],
        bug_class: str,
        harness: str,
        reason: str,
        t0: float,
    ) -> EvidenceVerificationResult:
        template = "wasi_alloc_mul_wraparound" if bug_class == "arithmetic_overflow" else "c_buffer_concat_overrun"
        z3_res = ProofOracleSuite.verify_memory_bounds_aliasing(template=template)
        if z3_res.status == STATUS_SAT_WITNESS:
            status = VerifierOutcomeStatus.STATIC_COUNTEREXAMPLE.value
            ep = derive_verifier_epistemic_status(
                verifier_class=VerifierClass.BOUNDED_MODEL_CHECKER.value,
                outcome=status,
                preconditions_valid=True,
            )
            return EvidenceVerificationResult(
                tool="cbmc",
                language=detect_finding_language(finding),
                bug_class=bug_class,
                verifier_class=VerifierClass.BOUNDED_MODEL_CHECKER.value,
                status=status,
                epistemic_status=ep,
                independent_oracle_id="z3_bitvec_bounds",
                counterexample=dict(z3_res.witness),
                reproducer_code=harness,
                evidence=f"CBMC unavailable ({reason}); in-process Z3 BitVec fallback synthesized bounded witness ({template}).",
                fallback_used="z3_bitvec_bounds",
                elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
            )
        if z3_res.status == STATUS_UNSAT_REFUTED:
            return EvidenceVerificationResult(
                tool="cbmc",
                language=detect_finding_language(finding),
                bug_class=bug_class,
                verifier_class=VerifierClass.BOUNDED_MODEL_CHECKER.value,
                status=VerifierOutcomeStatus.BOUNDED_SAFE_WITHIN_ASSUMPTIONS.value,
                epistemic_status=EpistemicStatus.UNRESOLVED.value,
                independent_oracle_id="z3_bitvec_bounds",
                reproducer_code=harness,
                evidence=f"CBMC unavailable ({reason}); Z3 BitVec template safe within modeled bounds (remains unconfirmed on raw C).",
                fallback_used="z3_bitvec_bounds",
                elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
            )
        return EvidenceVerificationResult(
            tool="cbmc",
            language=detect_finding_language(finding),
            bug_class=bug_class,
            verifier_class=VerifierClass.BOUNDED_MODEL_CHECKER.value,
            status=VerifierOutcomeStatus.SKIPPED_TOOL_UNAVAILABLE.value,
            epistemic_status=EpistemicStatus.UNRESOLVED.value,
            independent_oracle_id="cbmc_bmc",
            reproducer_code=harness,
            evidence=reason,
            fallback_used="z3_bitvec_bounds",
            elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
        )

    @classmethod
    def verify(
        cls,
        finding: Dict[str, Any],
        *,
        repo_path: Optional[Union[str, Path]] = None,
        captured_output: str = "",
        unwind: int = 8,
        timeout: Optional[float] = None,
        resources: Optional[Dict[str, Any]] = None,
        use_z3_fallback: bool = True,
        subprocess_runner: Optional[Callable[..., subprocess.CompletedProcess]] = None,
    ) -> EvidenceVerificationResult:
        t0 = time.monotonic()
        lang = detect_finding_language(finding, repo_path=repo_path)
        bug_class = detect_bug_class(finding)
        target_file = _resolve_target_file(finding, repo_path)
        harness = cls.synthesize_harness(finding, target_file)

        if captured_output:
            status, ce, summary = parse_cbmc_output(captured_output)
            ep = derive_verifier_epistemic_status(
                verifier_class=VerifierClass.BOUNDED_MODEL_CHECKER.value,
                outcome=status,
                preconditions_valid=True,
            )
            return EvidenceVerificationResult(
                tool="cbmc",
                language=lang,
                bug_class=bug_class,
                verifier_class=VerifierClass.BOUNDED_MODEL_CHECKER.value,
                status=status,
                epistemic_status=ep,
                independent_oracle_id="cbmc_bmc",
                counterexample=ce,
                reproducer_code=harness,
                evidence=summary,
                elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
            )

        budget = _safe_budget_check("cbmc", resources=resources)
        if not budget.get("eligible", True) and subprocess_runner is None:
            reason = f"CBMC gated by live resource budget: {', '.join(budget.get('reasons') or [])}"
            if use_z3_fallback:
                return cls._z3_bitvec_fallback(finding, bug_class, harness, reason, t0)
            return EvidenceVerificationResult(
                tool="cbmc",
                language=lang,
                bug_class=bug_class,
                verifier_class=VerifierClass.BOUNDED_MODEL_CHECKER.value,
                status=VerifierOutcomeStatus.SKIPPED_RESOURCE_BUDGET.value,
                epistemic_status=EpistemicStatus.UNRESOLVED.value,
                independent_oracle_id="cbmc_bmc",
                reproducer_code=harness,
                evidence=reason,
                elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
            )

        avail, loc = _check_tool_locally_available("cbmc")
        if not avail and subprocess_runner is None:
            if use_z3_fallback:
                return cls._z3_bitvec_fallback(finding, bug_class, harness, loc, t0)
            return EvidenceVerificationResult(
                tool="cbmc",
                language=lang,
                bug_class=bug_class,
                verifier_class=VerifierClass.BOUNDED_MODEL_CHECKER.value,
                status=VerifierOutcomeStatus.SKIPPED_TOOL_UNAVAILABLE.value,
                epistemic_status=EpistemicStatus.UNRESOLVED.value,
                independent_oracle_id="cbmc_bmc",
                reproducer_code=harness,
                evidence=loc,
                elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
            )

        cmd = [
            loc if avail else "cbmc",
            "--bounds-check",
            "--pointer-check",
            "--signed-overflow-check",
            "--unsigned-overflow-check",
            "--unwind",
            str(max(1, int(unwind))),
            "--json-ui",
            str(target_file) if target_file else "harness.c",
        ]
        proc = _run_cmd(cmd, cwd=target_file.parent if target_file else repo_path, timeout=timeout, subprocess_runner=subprocess_runner)
        status, ce, summary = parse_cbmc_output(proc.stdout or "", proc.stderr or "")
        ep = derive_verifier_epistemic_status(
            verifier_class=VerifierClass.BOUNDED_MODEL_CHECKER.value,
            outcome=status,
            preconditions_valid=True,
        )
        return EvidenceVerificationResult(
            tool="cbmc",
            language=lang,
            bug_class=bug_class,
            verifier_class=VerifierClass.BOUNDED_MODEL_CHECKER.value,
            status=status,
            epistemic_status=ep,
            independent_oracle_id="cbmc_bmc",
            counterexample=ce,
            reproducer_code=harness,
            command=cmd,
            evidence=summary,
            elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
        )


class SmatchVerifier:
    """Linux kernel C static value-tracking verifier (strictly static triage; never PROVEN_RUNTIME)."""

    @classmethod
    def verify(
        cls,
        finding: Dict[str, Any],
        *,
        repo_path: Optional[Union[str, Path]] = None,
        captured_output: str = "",
        timeout: Optional[float] = None,
        subprocess_runner: Optional[Callable[..., subprocess.CompletedProcess]] = None,
    ) -> EvidenceVerificationResult:
        t0 = time.monotonic()
        bug_class = detect_bug_class(finding)
        target_file = _resolve_target_file(finding, repo_path)

        if captured_output:
            status, ce, summary = parse_smatch_output(captured_output)
            cmd: List[str] = ["smatch"]
        else:
            avail, loc = _check_tool_locally_available("smatch")
            if not avail and subprocess_runner is None:
                return EvidenceVerificationResult(
                    tool="smatch",
                    language="c_kernel",
                    bug_class=bug_class,
                    verifier_class=VerifierClass.STATIC_TRIAGE.value,
                    status=VerifierOutcomeStatus.SKIPPED_TOOL_UNAVAILABLE.value,
                    epistemic_status=EpistemicStatus.UNRESOLVED.value,
                    independent_oracle_id="smatch_static",
                    requires_runtime_validation=True,
                    evidence=loc,
                    elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
                )
            cmd = [loc if avail else "smatch", "--no-data", str(target_file or "")]
            proc = _run_cmd(cmd, cwd=target_file.parent if target_file else repo_path, timeout=timeout, subprocess_runner=subprocess_runner)
            status, ce, summary = parse_smatch_output(proc.stdout or "", proc.stderr or "")

        ep = derive_verifier_epistemic_status(
            verifier_class=VerifierClass.STATIC_TRIAGE.value,
            outcome=status,
        )
        return EvidenceVerificationResult(
            tool="smatch",
            language="c_kernel",
            bug_class=bug_class,
            verifier_class=VerifierClass.STATIC_TRIAGE.value,
            status=status,
            epistemic_status=ep,
            independent_oracle_id="smatch_static",
            requires_runtime_validation=True,
            counterexample=ce,
            command=cmd,
            evidence=summary,
            confidence_note="Smatch warnings require CBMC or live KASAN/reproducer validation before escalation.",
            elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
        )


class SyzkallerKasanVerifier:
    """syzkaller + KASAN kernel memory-corruption trace verifier and reproducer runner."""

    @classmethod
    def verify(
        cls,
        finding: Dict[str, Any],
        *,
        captured_trace: str = "",
        reproducer_path: Optional[Union[str, Path]] = None,
        resources: Optional[Dict[str, Any]] = None,
        subprocess_runner: Optional[Callable[..., subprocess.CompletedProcess]] = None,
    ) -> EvidenceVerificationResult:
        t0 = time.monotonic()
        bug_class = detect_bug_class(finding)
        trace_blob = captured_trace or " ".join(
            [str(finding.get("kasan_log") or ""), str(finding.get("dmesg") or ""), str(finding.get("poc_output") or "")]
        )
        if trace_blob.strip():
            status, ce, summary, is_hw = parse_kasan_syzkaller_trace(trace_blob)
            ep = derive_verifier_epistemic_status(
                verifier_class=VerifierClass.DYNAMIC_RUNTIME_PBT.value,
                outcome=status,
                preconditions_valid=True,
            )
            return EvidenceVerificationResult(
                tool="syzkaller_kasan",
                language="c_kernel",
                bug_class=bug_class,
                verifier_class=VerifierClass.DYNAMIC_RUNTIME_PBT.value,
                status=status,
                epistemic_status=ep,
                independent_oracle_id="syzkaller_kasan",
                kasan_trace_verified=(status == VerifierOutcomeStatus.REPRODUCED_COUNTEREXAMPLE.value),
                hardware_dmesg_verified=(status == VerifierOutcomeStatus.REPRODUCED_COUNTEREXAMPLE.value and is_hw),
                counterexample=ce,
                evidence=summary,
                elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
            )

        budget = _safe_budget_check("syzkaller_kasan", resources=resources)
        if not budget.get("eligible", True) and subprocess_runner is None:
            return EvidenceVerificationResult(
                tool="syzkaller_kasan",
                language="c_kernel",
                bug_class=bug_class,
                verifier_class=VerifierClass.DYNAMIC_RUNTIME_PBT.value,
                status=VerifierOutcomeStatus.SKIPPED_RESOURCE_BUDGET.value,
                epistemic_status=EpistemicStatus.UNRESOLVED.value,
                independent_oracle_id="syzkaller_kasan",
                evidence=f"syzkaller+KASAN VM gated by live resource budget: {', '.join(budget.get('reasons') or [])}",
                elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
            )

        avail, loc = _check_tool_locally_available("syzkaller_kasan")
        if not avail and subprocess_runner is None:
            return EvidenceVerificationResult(
                tool="syzkaller_kasan",
                language="c_kernel",
                bug_class=bug_class,
                verifier_class=VerifierClass.DYNAMIC_RUNTIME_PBT.value,
                status=VerifierOutcomeStatus.SKIPPED_TOOL_UNAVAILABLE.value,
                epistemic_status=EpistemicStatus.UNRESOLVED.value,
                independent_oracle_id="syzkaller_kasan",
                evidence=f"syz-execprog unavailable ({loc}); supply a VM/device KASAN dmesg trace to verify.",
                elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
            )

        cmd = [loc if avail else "syz-execprog", str(reproducer_path or "repro.syz")]
        proc = _run_cmd(cmd, timeout=None, subprocess_runner=subprocess_runner)
        status, ce, summary, is_hw = parse_kasan_syzkaller_trace(f"{proc.stdout or ''}\n{proc.stderr or ''}")
        ep = derive_verifier_epistemic_status(
            verifier_class=VerifierClass.DYNAMIC_RUNTIME_PBT.value,
            outcome=status,
            preconditions_valid=True,
        )
        return EvidenceVerificationResult(
            tool="syzkaller_kasan",
            language="c_kernel",
            bug_class=bug_class,
            verifier_class=VerifierClass.DYNAMIC_RUNTIME_PBT.value,
            status=status,
            epistemic_status=ep,
            independent_oracle_id="syzkaller_kasan",
            kasan_trace_verified=(status == VerifierOutcomeStatus.REPRODUCED_COUNTEREXAMPLE.value),
            hardware_dmesg_verified=(status == VerifierOutcomeStatus.REPRODUCED_COUNTEREXAMPLE.value and is_hw),
            counterexample=ce,
            command=cmd,
            evidence=summary,
            elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
        )


class KernelFaultInjectionVerifier:
    """
    Validates allocation-failure error handling using Linux kernel fault injection
    (`failslab` / `fail_page_alloc`). Enforces: a large allocation alone does NOT
    establish a vulnerability unless fault injection triggers a real error-handling bug.
    """

    @classmethod
    def synthesize_fault_injection_script(cls, finding: Dict[str, Any]) -> str:
        target = str(finding.get("file_path") or finding.get("title") or "target_subsystem")
        return (
            "#!/bin/sh\n"
            f"# Non-destructive Linux kernel failslab/fail_page_alloc harness for {target}\n"
            "# Run ONLY inside an isolated KASAN-enabled test VM (never on a production host).\n"
            "set -eu\n"
            "echo 100 > /sys/kernel/debug/failslab/probability\n"
            "echo 5 > /sys/kernel/debug/failslab/times\n"
            "echo 1 > /sys/kernel/debug/failslab/task-filter\n"
            "echo 1 > /proc/self/make-it-fail\n"
            "# Execute reproducer workload here and inspect dmesg for KASAN/NULL deref\n"
            "dmesg | tail -n 120\n"
        )

    @classmethod
    def verify(
        cls,
        finding: Dict[str, Any],
        *,
        repo_path: Optional[Union[str, Path]] = None,
        captured_dmesg: str = "",
    ) -> EvidenceVerificationResult:
        t0 = time.monotonic()
        bug_class = detect_bug_class(finding)
        harness = cls.synthesize_fault_injection_script(finding)
        is_large_alloc = (bug_class == "large_allocation_oom") or bool(
            _LARGE_ALLOC_RX.search(f"{finding.get('title', '')} {finding.get('description', '')}")
        )

        # 1. Check live fault-injection crash trace (dmesg / KASAN under failslab / fail_page_alloc)
        dmesg_blob = captured_dmesg or str(finding.get("fault_injection_dmesg") or finding.get("dmesg") or "")
        if dmesg_blob and _FAULT_INJECT_CRASH_RX.search(dmesg_blob):
            ep = derive_verifier_epistemic_status(
                verifier_class=VerifierClass.KERNEL_FAULT_INJECTION.value,
                outcome=VerifierOutcomeStatus.REPRODUCED_COUNTEREXAMPLE.value,
                preconditions_valid=True,
                is_large_allocation_only=is_large_alloc,
                fault_injection_failed_error_path=True,
            )
            return EvidenceVerificationResult(
                tool="kernel_fault_injection",
                language="c_kernel",
                bug_class=bug_class,
                verifier_class=VerifierClass.KERNEL_FAULT_INJECTION.value,
                status=VerifierOutcomeStatus.REPRODUCED_COUNTEREXAMPLE.value,
                epistemic_status=ep,
                independent_oracle_id="kernel_fault_injection",
                fault_injection_failed_error_path=True,
                kasan_trace_verified=("kasan" in dmesg_blob.lower()),
                hardware_dmesg_verified=True,
                counterexample={"fault_injection_crash_excerpt": dmesg_blob[:400]},
                reproducer_code=harness,
                evidence="Kernel fault injection (failslab/fail_page_alloc) triggered a real error-handling crash/KASAN fault.",
                elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
            )

        # 2. Static C error-path check (looks for unchecked kmalloc/kvmalloc deref vs safe -ENOMEM check)
        target_file = _resolve_target_file(finding, repo_path)
        unchecked_vars: List[str] = []
        checked_vars: List[str] = []
        if target_file is not None and target_file.suffix.lower() in (".c", ".h"):
            src = target_file.read_text(encoding="utf-8", errors="replace")
            for m in _C_ALLOC_UNCHECKED_RX.finditer(src):
                var = m.group("var")
                after = m.group("after")
                has_null_check = bool(
                    re.search(rf"if\s*\(\s*(?:!\s*{re.escape(var)}\b|{re.escape(var)}\s*==\s*NULL|IS_ERR(?:_OR_NULL)?\s*\(\s*{re.escape(var)}\s*\))", after)
                )
                if has_null_check:
                    checked_vars.append(var)
                elif re.search(rf"\b{re.escape(var)}\s*(?:->|\[)", after):
                    unchecked_vars.append(var)

        if checked_vars and not unchecked_vars and is_large_alloc:
            # Explicit NULL/-ENOMEM guard observed in target C file
            return EvidenceVerificationResult(
                tool="kernel_fault_injection",
                language="c_kernel",
                bug_class=bug_class,
                verifier_class=VerifierClass.KERNEL_FAULT_INJECTION.value,
                status=VerifierOutcomeStatus.UNCONFIRMED_NOT_REPRODUCED.value,
                epistemic_status=EpistemicStatus.UNRESOLVED.value,
                independent_oracle_id="kernel_fault_injection",
                large_allocation_only_unverified=True,
                fault_injection_failed_error_path=False,
                counterexample={"checked_allocations": checked_vars},
                reproducer_code=harness,
                evidence=(
                    f"Allocation(s) {checked_vars} explicitly check for NULL/ENOMEM in {target_file.name}. "
                    "A large allocation alone does not establish a vulnerability; run failslab fault injection to verify error unwind."
                ),
                elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
            )

        return EvidenceVerificationResult(
            tool="kernel_fault_injection",
            language="c_kernel",
            bug_class=bug_class,
            verifier_class=VerifierClass.KERNEL_FAULT_INJECTION.value,
            status=VerifierOutcomeStatus.UNCONFIRMED_NOT_REPRODUCED.value,
            epistemic_status=EpistemicStatus.UNRESOLVED.value,
            independent_oracle_id="kernel_fault_injection",
            large_allocation_only_unverified=is_large_alloc,
            fault_injection_failed_error_path=False,
            counterexample={"unchecked_allocations_static": unchecked_vars} if unchecked_vars else {},
            reproducer_code=harness,
            evidence=(
                "No live failslab/fail_page_alloc fault-injection crash proof supplied. "
                "A large allocation alone does not establish a vulnerability; remains UNRESOLVED."
            ),
            elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
        )


class GoFuzzRaceVerifier:
    """Go native fuzzing (`go test -fuzz`) and race detector (`go test -race`)."""

    @classmethod
    def verify(
        cls,
        finding: Dict[str, Any],
        *,
        mode: str = "race",
        repo_path: Optional[Union[str, Path]] = None,
        captured_output: str = "",
        fuzz_time: str = "5s",
        timeout: Optional[float] = None,
        subprocess_runner: Optional[Callable[..., subprocess.CompletedProcess]] = None,
    ) -> EvidenceVerificationResult:
        t0 = time.monotonic()
        bug_class = detect_bug_class(finding)
        is_race = str(mode).lower() in ("race", "go_race_detector")
        tool_name = "go_race_detector" if is_race else "go_fuzz_native"
        oracle_id = tool_name

        if captured_output:
            combined = captured_output
            cmd = ["go", "test", "-race", "./..."] if is_race else ["go", "test", "-fuzz=Fuzz", f"-fuzztime={fuzz_time}", "./..."]
        else:
            avail, loc = _check_tool_locally_available(tool_name)
            if not avail and subprocess_runner is None:
                return EvidenceVerificationResult(
                    tool=tool_name,
                    language="go",
                    bug_class=bug_class,
                    verifier_class=VerifierClass.DYNAMIC_RUNTIME_PBT.value,
                    status=VerifierOutcomeStatus.SKIPPED_TOOL_UNAVAILABLE.value,
                    epistemic_status=EpistemicStatus.UNRESOLVED.value,
                    independent_oracle_id=oracle_id,
                    evidence=loc,
                    elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
                )
            go_bin = loc if avail else "go"
            fuzz_target = str(finding.get("function_name") or "Fuzz")
            cmd = (
                [go_bin, "test", "-race", "-count=1", "./..."]
                if is_race
                else [go_bin, "test", f"-fuzz={fuzz_target}", f"-fuzztime={fuzz_time}", "./..."]
            )
            proc = _run_cmd(cmd, cwd=repo_path, timeout=timeout, subprocess_runner=subprocess_runner)
            combined = f"{proc.stdout or ''}\n{proc.stderr or ''}"

        if _GO_DATA_RACE_RX.search(combined):
            ep = derive_verifier_epistemic_status(
                verifier_class=VerifierClass.DYNAMIC_RUNTIME_PBT.value,
                outcome=VerifierOutcomeStatus.REPRODUCED_COUNTEREXAMPLE.value,
                preconditions_valid=True,
            )
            return EvidenceVerificationResult(
                tool=tool_name,
                language="go",
                bug_class=bug_class,
                verifier_class=VerifierClass.DYNAMIC_RUNTIME_PBT.value,
                status=VerifierOutcomeStatus.REPRODUCED_COUNTEREXAMPLE.value,
                epistemic_status=ep,
                independent_oracle_id="go_race_detector",
                counterexample={"race_report_excerpt": combined[:500]},
                command=cmd,
                evidence="Go race detector (`go test -race`) reproduced a concrete DATA RACE.",
                elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
            )

        fuzz_m = _GO_FUZZ_FAIL_RX.search(combined)
        if fuzz_m or ("FAIL" in combined and "panic:" in combined):
            corpus = fuzz_m.group(1).strip() if fuzz_m else "panic_reproduced"
            ep = derive_verifier_epistemic_status(
                verifier_class=VerifierClass.DYNAMIC_RUNTIME_PBT.value,
                outcome=VerifierOutcomeStatus.REPRODUCED_COUNTEREXAMPLE.value,
                preconditions_valid=True,
            )
            return EvidenceVerificationResult(
                tool=tool_name,
                language="go",
                bug_class=bug_class,
                verifier_class=VerifierClass.DYNAMIC_RUNTIME_PBT.value,
                status=VerifierOutcomeStatus.REPRODUCED_COUNTEREXAMPLE.value,
                epistemic_status=ep,
                independent_oracle_id="go_fuzz_native",
                counterexample={"failing_input_file": corpus},
                command=cmd,
                evidence=f"Native Go fuzzing reproduced a failure: {corpus}",
                elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
            )

        return EvidenceVerificationResult(
            tool=tool_name,
            language="go",
            bug_class=bug_class,
            verifier_class=VerifierClass.DYNAMIC_RUNTIME_PBT.value,
            status=VerifierOutcomeStatus.UNCONFIRMED_NOT_REPRODUCED.value,
            epistemic_status=EpistemicStatus.UNRESOLVED.value,
            independent_oracle_id=oracle_id,
            command=cmd,
            evidence=f"Go {mode} check did not trigger a failure; claim remains unconfirmed.",
            confidence_note="Passing Go fuzz/race runs increases confidence, but does not prove absence of bugs.",
            elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
        )


class RustMiriVerifier:
    """Rust Miri undefined-behavior detector (respects low-RAM CARGO_BUILD_JOBS=1)."""

    @classmethod
    def verify(
        cls,
        finding: Dict[str, Any],
        *,
        repo_path: Optional[Union[str, Path]] = None,
        captured_output: str = "",
        timeout: Optional[float] = None,
        resources: Optional[Dict[str, Any]] = None,
        subprocess_runner: Optional[Callable[..., subprocess.CompletedProcess]] = None,
    ) -> EvidenceVerificationResult:
        t0 = time.monotonic()
        bug_class = detect_bug_class(finding)
        test_name = str(finding.get("function_name") or "").strip()

        if captured_output:
            combined = captured_output
            cmd = ["cargo", "+nightly", "miri", "test"] + ([test_name] if test_name else [])
        else:
            budget = _safe_budget_check("miri", resources=resources)
            if not budget.get("eligible", True) and subprocess_runner is None:
                return EvidenceVerificationResult(
                    tool="miri",
                    language="rust",
                    bug_class=bug_class,
                    verifier_class=VerifierClass.DYNAMIC_RUNTIME_PBT.value,
                    status=VerifierOutcomeStatus.SKIPPED_RESOURCE_BUDGET.value,
                    epistemic_status=EpistemicStatus.UNRESOLVED.value,
                    independent_oracle_id="miri_ub",
                    evidence=f"Miri gated by live resource budget: {', '.join(budget.get('reasons') or [])}",
                    elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
                )
            avail, loc = _check_tool_locally_available("miri")
            if not avail and subprocess_runner is None:
                return EvidenceVerificationResult(
                    tool="miri",
                    language="rust",
                    bug_class=bug_class,
                    verifier_class=VerifierClass.DYNAMIC_RUNTIME_PBT.value,
                    status=VerifierOutcomeStatus.SKIPPED_TOOL_UNAVAILABLE.value,
                    epistemic_status=EpistemicStatus.UNRESOLVED.value,
                    independent_oracle_id="miri_ub",
                    evidence=loc,
                    elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
                )
            cmd = ["cargo", "+nightly", "miri", "test", "-j", "1"] + (["--", test_name] if test_name else [])
            env = os.environ.copy()
            env["CARGO_BUILD_JOBS"] = "1"
            env["CARGO_INCREMENTAL"] = "0"
            env["CARGO_PROFILE_TEST_DEBUG"] = "0"
            proc = _run_cmd(cmd, cwd=repo_path, env=env, timeout=timeout, subprocess_runner=subprocess_runner)
            combined = f"{proc.stdout or ''}\n{proc.stderr or ''}"

        ub_m = _MIRI_UB_RX.search(combined)
        if ub_m:
            ep = derive_verifier_epistemic_status(
                verifier_class=VerifierClass.DYNAMIC_RUNTIME_PBT.value,
                outcome=VerifierOutcomeStatus.REPRODUCED_COUNTEREXAMPLE.value,
                preconditions_valid=True,
            )
            return EvidenceVerificationResult(
                tool="miri",
                language="rust",
                bug_class=bug_class,
                verifier_class=VerifierClass.DYNAMIC_RUNTIME_PBT.value,
                status=VerifierOutcomeStatus.REPRODUCED_COUNTEREXAMPLE.value,
                epistemic_status=ep,
                independent_oracle_id="miri_ub",
                counterexample={"miri_ub": ub_m.group(1).strip()},
                command=cmd,
                evidence=f"Miri detected Undefined Behavior: {ub_m.group(1).strip()}",
                elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
            )
        return EvidenceVerificationResult(
            tool="miri",
            language="rust",
            bug_class=bug_class,
            verifier_class=VerifierClass.DYNAMIC_RUNTIME_PBT.value,
            status=VerifierOutcomeStatus.UNCONFIRMED_NOT_REPRODUCED.value,
            epistemic_status=EpistemicStatus.UNRESOLVED.value,
            independent_oracle_id="miri_ub",
            command=cmd,
            evidence="Miri execution observed no Undefined Behavior on executed paths; remains unconfirmed.",
            confidence_note="Passing Miri tests covers executed inputs only and does not prove absence of UB.",
            elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
        )


class RustKaniVerifier:
    """Rust Kani bounded model checker with Z3 BitVec fallback."""

    @classmethod
    def synthesize_cargo_playback_test(
        cls,
        seed_or_finding: Any,
        finding: Optional[Dict[str, Any]] = None,
    ) -> str:
        from engine.formal_witness_bridge import (
            TypedCounterexampleSeed,
            build_runtime_handoff_payloads,
        )

        if isinstance(seed_or_finding, TypedCounterexampleSeed):
            seed_obj = seed_or_finding
            target_finding = dict(finding or {})
        elif isinstance(seed_or_finding, Mapping):
            if "int_seeds" in seed_or_finding or "byte_seeds" in seed_or_finding or "source_prover" in seed_or_finding:
                seed_obj = TypedCounterexampleSeed.from_dict(seed_or_finding)
                target_finding = dict(finding or {})
            else:
                target_finding = dict(seed_or_finding)
                raw_seed = target_finding.get("formal_seed_inputs") or (
                    (target_finding.get("counterexample") or {}).get("typed_seed")
                    if isinstance(target_finding.get("counterexample"), Mapping)
                    else {}
                )
                seed_obj = TypedCounterexampleSeed.from_dict(raw_seed if isinstance(raw_seed, Mapping) else {})
        else:
            seed_obj = TypedCounterexampleSeed(source_prover="kani")
            target_finding = dict(finding or {})
        return str(build_runtime_handoff_payloads(seed_obj, finding=target_finding).get("rust_test_code") or "")

    @classmethod
    def synthesize_harness(cls, finding: Dict[str, Any], unwind: int = 8) -> str:
        fn_name = str(finding.get("function_name") or "target_fn")
        return (
            "#[cfg(kani)]\n"
            f"#[kani::proof]\n#[kani::unwind({int(unwind)})]\n"
            f"fn verify_{re.sub(r'[^a-zA-Z0-9_]', '_', fn_name)}() {{\n"
            "    let x: u32 = kani::any();\n"
            "    kani::assume(x <= 1_000_000);\n"
            f"    // Call target function {fn_name}(x) and assert safety invariant\n"
            "}\n"
        )

    @classmethod
    def _audit_kani_sources(
        cls,
        finding: Dict[str, Any],
        harness: str,
        repo_path: Optional[Union[str, Path]],
    ) -> Tuple[Dict[str, Any], str]:
        from engine.formal_prover_suite import audit_formal_proof_integrity

        candidates: List[Tuple[str, str]] = []
        custom_src = str(finding.get("proof_source") or "").strip()
        if custom_src:
            candidates.append(("proof_source.rs", custom_src))
        candidates.append(("kani_harness.rs", harness))

        if repo_path:
            root = Path(repo_path)
            if root.is_dir():
                skip_dirs = {"target", ".git", "node_modules", ".venv", "venv", "__pycache__"}
                rs_count = 0
                for dirpath, dirs, filenames in os.walk(root):
                    dirs[:] = sorted(d for d in dirs if d.lower() not in skip_dirs)
                    for fn in sorted(filenames):
                        if not fn.lower().endswith(".rs"):
                            continue
                        fp = Path(dirpath) / fn
                        try:
                            txt = fp.read_text(encoding="utf-8", errors="replace")
                        except OSError:
                            continue
                        candidates.append((str(fp), txt))
                        rs_count += 1
                        if rs_count >= 200:
                            break
                    if rs_count >= 200:
                        break

        last_clean: Dict[str, Any] = {"clean": True, "prover": "kani", "violations": [], "violation_count": 0}
        for label, src_text in candidates:
            audit = audit_formal_proof_integrity("kani", src_text, file_path=label)
            if not audit.get("clean", True):
                return audit, src_text
            last_clean = audit
        return last_clean, harness

    @classmethod
    def verify(
        cls,
        finding: Dict[str, Any],
        *,
        repo_path: Optional[Union[str, Path]] = None,
        captured_output: str = "",
        unwind: int = 8,
        timeout: Optional[float] = None,
        resources: Optional[Dict[str, Any]] = None,
        use_z3_fallback: bool = True,
        subprocess_runner: Optional[Callable[..., subprocess.CompletedProcess]] = None,
    ) -> EvidenceVerificationResult:
        t0 = time.monotonic()
        bug_class = detect_bug_class(finding)
        harness = cls.synthesize_harness(finding, unwind=unwind)

        audit, flagged_src = cls._audit_kani_sources(finding, harness, repo_path)
        if not audit.get("clean", True):
            tokens = ", ".join(str(v.get("token") or "") for v in (audit.get("violations") or [])[:5])
            return EvidenceVerificationResult(
                tool="kani",
                language="rust",
                bug_class=bug_class,
                verifier_class=VerifierClass.BOUNDED_MODEL_CHECKER.value,
                status=VerifierOutcomeStatus.UNCONFIRMED_NOT_REPRODUCED.value,
                epistemic_status=EpistemicStatus.UNRESOLVED.value,
                independent_oracle_id="kani_bmc",
                preconditions_validated=False,
                reproducer_code=flagged_src,
                evidence=(
                    f"Kani anti-cheat proof integrity audit rejected input "
                    f"({audit.get('violation_count', 0)} violation(s): {tokens})."
                ),
                confidence_note="Kani harnesses/targets containing `kani::assume(false)`, `#[kani::stub]`, or Trojan Bidi stay UNRESOLVED.",
                elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
                provenance={"anti_cheat": audit},
            )

        if captured_output:
            combined = captured_output
            cmd = ["cargo", "kani", "--default-unwind", str(unwind)]
        else:
            avail, loc = _check_tool_locally_available("kani")
            use_docker_kani = bool(avail and str(loc).startswith("docker:"))
            budget = _safe_budget_check(
                "kani",
                resources=resources,
                docker_daemon=(True if (use_docker_kani and resources is None) else None),
            )
            if use_docker_kani and subprocess_runner is None and not (repo_path and Path(repo_path).is_dir()):
                avail = False
                loc = "Kani Docker image requires a valid repository directory to mount"
            if (not budget.get("eligible", True) or not avail) and subprocess_runner is None:
                reason = (
                    f"Kani gated by live resource budget: {', '.join(budget.get('reasons') or [])}"
                    if not budget.get("eligible", True)
                    else loc
                )
                if use_z3_fallback:
                    z3_res = ProofOracleSuite.verify_memory_bounds_aliasing(template="wasi_alloc_mul_wraparound")
                    if z3_res.status == STATUS_SAT_WITNESS:
                        ep = derive_verifier_epistemic_status(
                            verifier_class=VerifierClass.BOUNDED_MODEL_CHECKER.value,
                            outcome=VerifierOutcomeStatus.STATIC_COUNTEREXAMPLE.value,
                            preconditions_valid=True,
                        )
                        return EvidenceVerificationResult(
                            tool="kani",
                            language="rust",
                            bug_class=bug_class,
                            verifier_class=VerifierClass.BOUNDED_MODEL_CHECKER.value,
                            status=VerifierOutcomeStatus.STATIC_COUNTEREXAMPLE.value,
                            epistemic_status=ep,
                            independent_oracle_id="z3_bitvec_bounds",
                            counterexample=dict(z3_res.witness),
                            reproducer_code=harness,
                            evidence=f"Kani unavailable ({reason}); Z3 BitVec fallback synthesized bounded counterexample.",
                            fallback_used="z3_bitvec_bounds",
                            elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
                        )
                return EvidenceVerificationResult(
                    tool="kani",
                    language="rust",
                    bug_class=bug_class,
                    verifier_class=VerifierClass.BOUNDED_MODEL_CHECKER.value,
                    status=(
                        VerifierOutcomeStatus.SKIPPED_RESOURCE_BUDGET.value
                        if not budget.get("eligible", True)
                        else VerifierOutcomeStatus.SKIPPED_TOOL_UNAVAILABLE.value
                    ),
                    epistemic_status=EpistemicStatus.UNRESOLVED.value,
                    independent_oracle_id="kani_bmc",
                    reproducer_code=harness,
                    evidence=reason,
                    elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
                )
            if use_docker_kani:
                from engine.tool_provisioner import KANI_DOCKER_IMAGE

                docker_bin = shutil.which("docker") or "docker"
                image_ref = str(loc).split("docker:", 1)[1] or KANI_DOCKER_IMAGE
                mount_src = str(Path(repo_path).resolve()) if repo_path else str(Path.cwd().resolve())
                cmd = [
                    docker_bin,
                    "run",
                    "--rm",
                    "--network=none",
                    "-v",
                    f"{mount_src}:/work",
                    "-w",
                    "/work",
                    image_ref,
                    "cargo",
                    "kani",
                    "--default-unwind",
                    str(max(1, int(unwind))),
                ]
                proc = _run_cmd(cmd, cwd=repo_path, timeout=timeout, subprocess_runner=subprocess_runner)
            else:
                cmd = ["cargo", "kani", "--default-unwind", str(max(1, int(unwind)))]
                env = os.environ.copy()
                env["CARGO_BUILD_JOBS"] = "1"
                env["CARGO_INCREMENTAL"] = "0"
                proc = _run_cmd(cmd, cwd=repo_path, env=env, timeout=timeout, subprocess_runner=subprocess_runner)
            combined = f"{proc.stdout or ''}\n{proc.stderr or ''}"

        if _KANI_FAIL_RX.search(combined):
            ep = derive_verifier_epistemic_status(
                verifier_class=VerifierClass.BOUNDED_MODEL_CHECKER.value,
                outcome=VerifierOutcomeStatus.STATIC_COUNTEREXAMPLE.value,
                preconditions_valid=True,
            )
            ce_payload: Dict[str, Any] = {"kani_output_excerpt": combined[:500]}
            try:
                from engine.formal_witness_bridge import extract_typed_witness

                typed_seed = extract_typed_witness("kani", stdout=combined, raw_witness=ce_payload)
                ce_payload["typed_seed"] = typed_seed.to_dict()
            except (ImportError, TypeError, ValueError):
                pass
            return EvidenceVerificationResult(
                tool="kani",
                language="rust",
                bug_class=bug_class,
                verifier_class=VerifierClass.BOUNDED_MODEL_CHECKER.value,
                status=VerifierOutcomeStatus.STATIC_COUNTEREXAMPLE.value,
                epistemic_status=ep,
                independent_oracle_id="kani_bmc",
                counterexample=ce_payload,
                reproducer_code=harness,
                command=cmd,
                evidence="Kani bounded model checker produced VERIFICATION:- FAILED counterexample.",
                elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
            )
        if _KANI_PASS_RX.search(combined):
            return EvidenceVerificationResult(
                tool="kani",
                language="rust",
                bug_class=bug_class,
                verifier_class=VerifierClass.BOUNDED_MODEL_CHECKER.value,
                status=VerifierOutcomeStatus.BOUNDED_SAFE_WITHIN_ASSUMPTIONS.value,
                epistemic_status=EpistemicStatus.UNRESOLVED.value,
                independent_oracle_id="kani_bmc",
                reproducer_code=harness,
                command=cmd,
                evidence="Kani VERIFICATION:- SUCCESSFUL within unwind/assumptions (unconfirmed outside bounds).",
                elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
            )
        return EvidenceVerificationResult(
            tool="kani",
            language="rust",
            bug_class=bug_class,
            verifier_class=VerifierClass.BOUNDED_MODEL_CHECKER.value,
            status=VerifierOutcomeStatus.UNCONFIRMED_NOT_REPRODUCED.value,
            epistemic_status=EpistemicStatus.UNRESOLVED.value,
            independent_oracle_id="kani_bmc",
            reproducer_code=harness,
            command=cmd,
            evidence="Kani returned no conclusive counterexample; remains unconfirmed.",
            elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
        )


class JazzerTargetedVerifier:
    """Java / Kotlin targeted JVM fuzzing verifier via Jazzer."""

    @classmethod
    def verify(
        cls,
        finding: Dict[str, Any],
        *,
        repo_path: Optional[Union[str, Path]] = None,
        captured_output: str = "",
        timeout: Optional[float] = None,
        subprocess_runner: Optional[Callable[..., subprocess.CompletedProcess]] = None,
    ) -> EvidenceVerificationResult:
        t0 = time.monotonic()
        bug_class = detect_bug_class(finding)
        target_class = str(finding.get("symbol") or finding.get("function_name") or "TargetFuzzer")

        if captured_output:
            combined = captured_output
            cmd = ["jazzer", f"--target_class={target_class}"]
        else:
            avail, loc = _check_tool_locally_available("jazzer")
            if not avail and subprocess_runner is None:
                return EvidenceVerificationResult(
                    tool="jazzer",
                    language="java_kotlin",
                    bug_class=bug_class,
                    verifier_class=VerifierClass.DYNAMIC_RUNTIME_PBT.value,
                    status=VerifierOutcomeStatus.SKIPPED_TOOL_UNAVAILABLE.value,
                    epistemic_status=EpistemicStatus.UNRESOLVED.value,
                    independent_oracle_id="jazzer_jvm",
                    evidence=f"Jazzer CLI unavailable ({loc}); use `fuzz-bridge` Docker Jazzer backend when Docker is enabled.",
                    elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
                )
            cmd = [loc if avail else "jazzer", f"--target_class={target_class}", "-max_total_time=15"]
            proc = _run_cmd(cmd, cwd=repo_path, timeout=timeout, subprocess_runner=subprocess_runner)
            combined = f"{proc.stdout or ''}\n{proc.stderr or ''}"

        iss_m = _JAZZER_ISSUE_RX.search(combined)
        if iss_m:
            ep = derive_verifier_epistemic_status(
                verifier_class=VerifierClass.DYNAMIC_RUNTIME_PBT.value,
                outcome=VerifierOutcomeStatus.REPRODUCED_COUNTEREXAMPLE.value,
                preconditions_valid=True,
            )
            return EvidenceVerificationResult(
                tool="jazzer",
                language="java_kotlin",
                bug_class=bug_class,
                verifier_class=VerifierClass.DYNAMIC_RUNTIME_PBT.value,
                status=VerifierOutcomeStatus.REPRODUCED_COUNTEREXAMPLE.value,
                epistemic_status=ep,
                independent_oracle_id="jazzer_jvm",
                counterexample={"jazzer_issue": iss_m.group(1).strip()},
                command=cmd,
                evidence=f"Jazzer triggered JVM security issue: {iss_m.group(1).strip()}",
                elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
            )
        return EvidenceVerificationResult(
            tool="jazzer",
            language="java_kotlin",
            bug_class=bug_class,
            verifier_class=VerifierClass.DYNAMIC_RUNTIME_PBT.value,
            status=VerifierOutcomeStatus.UNCONFIRMED_NOT_REPRODUCED.value,
            epistemic_status=EpistemicStatus.UNRESOLVED.value,
            independent_oracle_id="jazzer_jvm",
            command=cmd,
            evidence="Jazzer fuzzing run did not reproduce a JVM crash/security detector trigger; remains unconfirmed.",
            elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
        )


class MicrosoftCoyoteVerifier:
    """C# / .NET systematic concurrency schedule explorer (Microsoft Coyote)."""

    @classmethod
    def verify(
        cls,
        finding: Dict[str, Any],
        *,
        assembly_path: str = "",
        repo_path: Optional[Union[str, Path]] = None,
        captured_output: str = "",
        iterations: int = 50,
        timeout: Optional[float] = None,
        subprocess_runner: Optional[Callable[..., subprocess.CompletedProcess]] = None,
    ) -> EvidenceVerificationResult:
        t0 = time.monotonic()
        bug_class = detect_bug_class(finding)
        method = str(finding.get("function_name") or finding.get("symbol") or "").strip()

        if captured_output:
            combined = captured_output
            cmd = ["coyote", "test", assembly_path or "Target.dll", "--iterations", str(iterations)]
        else:
            avail, loc = _check_tool_locally_available("coyote")
            if not avail and subprocess_runner is None:
                return EvidenceVerificationResult(
                    tool="coyote",
                    language="csharp",
                    bug_class=bug_class,
                    verifier_class=VerifierClass.DYNAMIC_RUNTIME_PBT.value,
                    status=VerifierOutcomeStatus.SKIPPED_TOOL_UNAVAILABLE.value,
                    epistemic_status=EpistemicStatus.UNRESOLVED.value,
                    independent_oracle_id="coyote_concurrency",
                    evidence=loc,
                    elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
                )
            cmd = [loc if avail else "coyote", "test", assembly_path or "Target.dll", "--iterations", str(max(1, int(iterations)))]
            if method:
                cmd.extend(["--method", method])
            proc = _run_cmd(cmd, cwd=repo_path, timeout=timeout, subprocess_runner=subprocess_runner)
            combined = f"{proc.stdout or ''}\n{proc.stderr or ''}"

        bug_m = _COYOTE_BUG_RX.search(combined)
        sched_m = _COYOTE_SCHED_RX.search(combined)
        if bug_m:
            ep = derive_verifier_epistemic_status(
                verifier_class=VerifierClass.DYNAMIC_RUNTIME_PBT.value,
                outcome=VerifierOutcomeStatus.REPRODUCED_COUNTEREXAMPLE.value,
                preconditions_valid=True,
            )
            return EvidenceVerificationResult(
                tool="coyote",
                language="csharp",
                bug_class=bug_class,
                verifier_class=VerifierClass.DYNAMIC_RUNTIME_PBT.value,
                status=VerifierOutcomeStatus.REPRODUCED_COUNTEREXAMPLE.value,
                epistemic_status=ep,
                independent_oracle_id="coyote_concurrency",
                counterexample={
                    "bugs_found": int(bug_m.group(1)),
                    "schedule_file": sched_m.group(1) if sched_m else "",
                },
                command=cmd,
                evidence=f"Microsoft Coyote reproduced {bug_m.group(1)} concurrency bug(s)"
                + (f" (replay schedule: {sched_m.group(1)})" if sched_m else ""),
                elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
            )
        return EvidenceVerificationResult(
            tool="coyote",
            language="csharp",
            bug_class=bug_class,
            verifier_class=VerifierClass.DYNAMIC_RUNTIME_PBT.value,
            status=VerifierOutcomeStatus.UNCONFIRMED_NOT_REPRODUCED.value,
            epistemic_status=EpistemicStatus.UNRESOLVED.value,
            independent_oracle_id="coyote_concurrency",
            command=cmd,
            evidence=f"Microsoft Coyote explored {iterations} schedule(s) with 0 bugs found; remains unconfirmed.",
            confidence_note="Bounded schedule exploration increases confidence, but does not prove concurrency bug-freedom.",
            elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
        )


class PsalmVerifier:
    """PHP static type & taint analysis verifier (strictly static triage; never PROVEN_RUNTIME)."""

    @classmethod
    def verify(
        cls,
        finding: Dict[str, Any],
        *,
        repo_path: Optional[Union[str, Path]] = None,
        captured_output: str = "",
        timeout: Optional[float] = None,
        subprocess_runner: Optional[Callable[..., subprocess.CompletedProcess]] = None,
    ) -> EvidenceVerificationResult:
        t0 = time.monotonic()
        bug_class = detect_bug_class(finding)
        target_file = _resolve_target_file(finding, repo_path)

        if captured_output:
            status, ce, summary = parse_psalm_json_output(captured_output)
            cmd = ["psalm", "--taint-analysis", "--output-format=json"]
        else:
            avail, loc = _check_tool_locally_available("psalm")
            if not avail and subprocess_runner is None:
                return EvidenceVerificationResult(
                    tool="psalm",
                    language="php",
                    bug_class=bug_class,
                    verifier_class=VerifierClass.STATIC_TRIAGE.value,
                    status=VerifierOutcomeStatus.SKIPPED_TOOL_UNAVAILABLE.value,
                    epistemic_status=EpistemicStatus.UNRESOLVED.value,
                    independent_oracle_id="psalm_taint",
                    requires_runtime_validation=True,
                    evidence=loc,
                    elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
                )
            cmd = [loc if avail else "psalm", "--taint-analysis", "--output-format=json"]
            if target_file:
                cmd.append(str(target_file))
            proc = _run_cmd(cmd, cwd=repo_path, timeout=timeout, subprocess_runner=subprocess_runner)
            status, ce, summary = parse_psalm_json_output(proc.stdout or "")

        ep = derive_verifier_epistemic_status(
            verifier_class=VerifierClass.STATIC_TRIAGE.value,
            outcome=status,
        )
        return EvidenceVerificationResult(
            tool="psalm",
            language="php",
            bug_class=bug_class,
            verifier_class=VerifierClass.STATIC_TRIAGE.value,
            status=status,
            epistemic_status=ep,
            independent_oracle_id="psalm_taint",
            requires_runtime_validation=True,
            counterexample=ce,
            command=cmd,
            evidence=summary,
            confidence_note="Psalm is a static analyzer; findings still require live runtime validation.",
            elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
        )


# =============================================================================
# 5. Fail-Before-Fix / Pass-After-Fix Precondition & Patch-Delta Verifier
# =============================================================================

class PatchDeltaReproducerVerifier:
    """
    Implements the 4-step evidence-first AI bug-review workflow:
      1. AI identifies a potential bug and writes a targeted test against actual code.
      2. Precondition & non-tautology gate verifies the test calls real target code
         under valid conditions (rejects always-failing tautologies & mock-only stubs).
      3. Runs test against unpatched code -> MUST FAIL to confirm the bug exists.
      4. Optionally runs exact same test against patched code -> MUST PASS to certify fix.
    """

    @staticmethod
    def validate_reproducer_preconditions(
        test_code: str,
        *,
        target_module_hint: str = "",
        target_symbol_hint: str = "",
    ) -> Tuple[bool, bool, List[str]]:
        """Returns (preconditions_valid, tautological_test, issues)."""
        issues: List[str] = []
        src = str(test_code or "").strip()
        if not src:
            return False, True, ["empty_reproducer_test"]
        try:
            tree = ast.parse(src)
        except SyntaxError as exc:
            return False, True, [f"syntax_error: {exc.msg}"]

        imports: List[str] = []
        calls: List[str] = []
        assert_nodes: List[ast.Assert] = []
        unconditional_false_assert = False
        has_dynamic_import = False

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imports.append(alias.name)
            elif isinstance(node, ast.ImportFrom):
                if node.module:
                    imports.append(node.module)
                for alias in node.names:
                    imports.append(alias.name)
            elif isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name):
                    calls.append(node.func.id)
                elif isinstance(node.func, ast.Attribute):
                    calls.append(node.func.attr)
                    if node.func.attr in ("spec_from_file_location", "import_module"):
                        has_dynamic_import = True
            elif isinstance(node, ast.Assert):
                assert_nodes.append(node)
                if isinstance(node.test, ast.Constant) and node.test.value is False:
                    unconditional_false_assert = True

        if not assert_nodes and not any(c.startswith("assert") or c in ("fail", "raises") for c in calls):
            issues.append("missing_assertion_requirement")

        mod_stem = Path(target_module_hint).stem if target_module_hint else ""
        references_target = has_dynamic_import
        if mod_stem and (mod_stem in src or any(mod_stem in imp for imp in imports)):
            references_target = True
        if target_symbol_hint and (target_symbol_hint in calls or target_symbol_hint in src):
            references_target = True
        if not (mod_stem or target_symbol_hint):
            # Require at least one non-stdlib/non-test import or function call beyond assertions
            references_target = bool(imports or calls)

        if not references_target:
            issues.append("test_does_not_reference_target_code")

        tautological = bool(unconditional_false_assert and not references_target) or bool(
            unconditional_false_assert and len(calls) == 0
        )
        if tautological:
            issues.append("tautological_always_fail_test")

        valid = len(issues) == 0 and not tautological
        return valid, tautological, issues

    @classmethod
    def verify_patch_delta(
        cls,
        finding: Dict[str, Any],
        test_code: str,
        *,
        repo_path: Union[str, Path],
        patched_files: Optional[Dict[str, str]] = None,
        timeout: Optional[float] = None,
        subprocess_runner: Optional[Callable[..., subprocess.CompletedProcess]] = None,
    ) -> PatchDeltaResult:
        t0 = time.monotonic()
        fid = str(finding.get("finding_id") or finding.get("rule_id") or "CANDIDATE")
        target_mod = str(finding.get("file_path") or finding.get("file") or "")
        target_sym = str(finding.get("function_name") or finding.get("symbol") or "")

        pre_ok, tautological, issues = cls.validate_reproducer_preconditions(
            test_code,
            target_module_hint=target_mod,
            target_symbol_hint=target_sym,
        )
        if not pre_ok or tautological:
            return PatchDeltaResult(
                finding_id=fid,
                preconditions_valid=pre_ok,
                tautological_test=tautological,
                precondition_issues=issues,
                epistemic_status=EpistemicStatus.UNRESOLVED.value,
                elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
            )

        src_root = Path(repo_path).resolve()
        tmp_base = Path(tempfile.mkdtemp(prefix="rfchunt_patch_delta_"))
        try:
            def _run_in_copy(label: str, overrides: Optional[Dict[str, str]]) -> subprocess.CompletedProcess:
                work = tmp_base / label
                shutil.copytree(
                    src_root,
                    work,
                    ignore=shutil.ignore_patterns(".git", "target", "node_modules", "__pycache__", ".pytest_cache", "runs", "reports"),
                )
                if overrides:
                    for rel_path, new_content in overrides.items():
                        dest = (work / rel_path.replace("\\", "/").lstrip("/")).resolve()
                        if not (dest == work or dest.is_relative_to(work)):
                            raise PermissionError(f"Patched file escapes workspace: {rel_path!r}")
                        dest.parent.mkdir(parents=True, exist_ok=True)
                        dest.write_text(new_content, encoding="utf-8")
                test_path = work / "_rfchunt_repro_test.py"
                test_path.write_text(test_code, encoding="utf-8")
                env = os.environ.copy()
                env["PYTHONDONTWRITEBYTECODE"] = "1"
                env["PYTHONPATH"] = str(work) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
                cmd = [sys.executable, "-m", "pytest", str(test_path), "-q", "--tb=short", "-p", "no:cacheprovider"]
                return _run_cmd(cmd, cwd=work, env=env, timeout=timeout, subprocess_runner=subprocess_runner)

            unpatched_proc = _run_in_copy("unpatched", None)
            failed_before_fix = unpatched_proc.returncode != 0
            unpatched_out = f"{unpatched_proc.stdout or ''}\n{unpatched_proc.stderr or ''}".strip()[:1200]

            patch_tested = bool(patched_files)
            passed_after_fix = False
            patched_rc: Optional[int] = None
            patched_out = ""

            if patched_files:
                patched_proc = _run_in_copy("patched", patched_files)
                patched_rc = patched_proc.returncode
                passed_after_fix = patched_proc.returncode == 0
                patched_out = f"{patched_proc.stdout or ''}\n{patched_proc.stderr or ''}".strip()[:1200]

            certified = is_patch_delta_certified(
                preconditions_valid=pre_ok,
                tautological_test=tautological,
                failed_before_fix=failed_before_fix,
                passed_after_fix=passed_after_fix,
            )
            ep = (
                EpistemicStatus.PROVEN_RUNTIME.value
                if failed_before_fix
                else EpistemicStatus.UNRESOLVED.value
            )
            return PatchDeltaResult(
                finding_id=fid,
                preconditions_valid=pre_ok,
                tautological_test=tautological,
                precondition_issues=issues,
                failed_before_fix=failed_before_fix,
                passed_after_fix=passed_after_fix,
                patch_tested=patch_tested,
                patch_delta_certified=certified,
                epistemic_status=ep,
                unpatched_returncode=unpatched_proc.returncode,
                patched_returncode=patched_rc,
                unpatched_output=unpatched_out,
                patched_output=patched_out,
                elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
            )
        finally:
            shutil.rmtree(tmp_base, ignore_errors=True)


# =============================================================================
# 6. Unified Dispatcher & Batch Runner
# =============================================================================

def run_evidence_verifier(
    finding: Dict[str, Any],
    *,
    tool: Optional[str] = None,
    repo_path: Optional[Union[str, Path]] = None,
    captured_output: str = "",
    resources: Optional[Dict[str, Any]] = None,
    subprocess_runner: Optional[Callable[..., subprocess.CompletedProcess]] = None,
) -> EvidenceVerificationResult:
    """
    Runs a specific verifier tool (or auto-selects the top tool from
    `plan_verification_ladder`) against `finding` and returns an epistemic verdict.
    """
    plan = plan_verification_ladder(finding, repo_path=repo_path, resources=resources)
    selected = str(tool or "").strip().lower()
    if not selected:
        selected = plan["recommended_tools"][0]

    if selected == "hypothesis":
        return HypothesisVerifier.verify(finding, repo_path=repo_path, subprocess_runner=subprocess_runner)
    if selected == "fast_check":
        return FastCheckVerifier.verify(finding, repo_path=repo_path, captured_output=captured_output, subprocess_runner=subprocess_runner)
    if selected == "cbmc":
        return CBMCVerifier.verify(finding, repo_path=repo_path, captured_output=captured_output, resources=resources, subprocess_runner=subprocess_runner)
    if selected == "smatch":
        return SmatchVerifier.verify(finding, repo_path=repo_path, captured_output=captured_output, subprocess_runner=subprocess_runner)
    if selected == "syzkaller_kasan":
        return SyzkallerKasanVerifier.verify(finding, captured_trace=captured_output, resources=resources, subprocess_runner=subprocess_runner)
    if selected == "kernel_fault_injection":
        return KernelFaultInjectionVerifier.verify(finding, repo_path=repo_path, captured_dmesg=captured_output)
    if selected in ("go_race_detector", "go_fuzz_native"):
        return GoFuzzRaceVerifier.verify(
            finding,
            mode="race" if selected == "go_race_detector" else "fuzz",
            repo_path=repo_path,
            captured_output=captured_output,
            subprocess_runner=subprocess_runner,
        )
    if selected == "miri":
        return RustMiriVerifier.verify(finding, repo_path=repo_path, captured_output=captured_output, resources=resources, subprocess_runner=subprocess_runner)
    if selected == "kani":
        return RustKaniVerifier.verify(finding, repo_path=repo_path, captured_output=captured_output, resources=resources, subprocess_runner=subprocess_runner)
    if selected == "jazzer":
        return JazzerTargetedVerifier.verify(finding, repo_path=repo_path, captured_output=captured_output, subprocess_runner=subprocess_runner)
    if selected == "coyote":
        return MicrosoftCoyoteVerifier.verify(finding, repo_path=repo_path, captured_output=captured_output, subprocess_runner=subprocess_runner)
    if selected == "psalm":
        return PsalmVerifier.verify(finding, repo_path=repo_path, captured_output=captured_output, subprocess_runner=subprocess_runner)
    if selected in FORMAL_PROVER_TOOL_IDS:
        meta = TOOL_METADATA.get(selected, {})
        try:
            from engine.formal_prover_suite import run_formal_prover

            prover_res = run_formal_prover(
                selected,
                finding,
                repo_path=repo_path,
                captured_output=captured_output,
                resources=resources,
                subprocess_runner=subprocess_runner,
            )
            if isinstance(prover_res, EvidenceVerificationResult):
                return prover_res
            res_d = prover_res.to_dict() if hasattr(prover_res, "to_dict") else (dict(prover_res) if isinstance(prover_res, dict) else {})
            status_val = str(res_d.get("status") or VerifierOutcomeStatus.UNCONFIRMED_NOT_REPRODUCED.value)
            pre_valid = bool(res_d.get("preconditions_validated", True))
            ep_val = str(
                res_d.get("epistemic_status")
                or derive_verifier_epistemic_status(
                    verifier_class=VerifierClass.FORMAL_THEOREM_PROVER.value,
                    outcome=status_val,
                    preconditions_valid=pre_valid,
                )
            )
            return EvidenceVerificationResult(
                tool=selected,
                language=str(res_d.get("language") or meta.get("language") or plan["language"]),
                bug_class=str(res_d.get("bug_class") or plan["bug_class"]),
                verifier_class=VerifierClass.FORMAL_THEOREM_PROVER.value,
                status=status_val,
                epistemic_status=ep_val,
                independent_oracle_id=str(res_d.get("independent_oracle_id") or meta.get("oracle_id") or selected),
                preconditions_validated=pre_valid,
                counterexample=dict(res_d.get("counterexample") or {}),
                reproducer_code=str(res_d.get("reproducer_code") or ""),
                command=list(res_d.get("command") or []),
                evidence=str(res_d.get("evidence") or ""),
                confidence_note=str(res_d.get("confidence_note") or ""),
                fallback_used=str(res_d.get("fallback_used") or ""),
                elapsed_ms=float(res_d.get("elapsed_ms") or 0.0),
                provenance=dict(res_d.get("provenance") or {}),
            )
        except ImportError as exc:
            return EvidenceVerificationResult(
                tool=selected,
                language=str(meta.get("language") or plan["language"]),
                bug_class=plan["bug_class"],
                verifier_class=VerifierClass.FORMAL_THEOREM_PROVER.value,
                status=VerifierOutcomeStatus.SKIPPED_TOOL_UNAVAILABLE.value,
                epistemic_status=EpistemicStatus.UNRESOLVED.value,
                independent_oracle_id=str(meta.get("oracle_id") or selected),
                evidence=f"formal_prover_suite module unavailable ({exc}).",
            )

    return EvidenceVerificationResult(
        tool=selected or "unknown",
        language=plan["language"],
        bug_class=plan["bug_class"],
        verifier_class=VerifierClass.STATIC_TRIAGE.value,
        status=VerifierOutcomeStatus.ERROR.value,
        epistemic_status=EpistemicStatus.UNRESOLVED.value,
        independent_oracle_id="deterministic_static",
        evidence=f"Unsupported evidence verifier tool '{selected}'.",
    )


_UNIT_TEST_ONLY_SEGMENTS = frozenset(
    {
        "test",
        "tests",
        "__tests__",
        "unit_tests",
        "integration_tests",
        "e2e",
        "spec",
        "specs",
        "fixture",
        "fixtures",
        "__fixtures__",
        "testdata",
        "mock",
        "mocks",
        "__mocks__",
    }
)
_H1_SIMULATOR_AND_NON_PROD_SEGMENTS = frozenset(
    {
        "example",
        "examples",
        "docs",
        "benchmarks",
        "benchmark",
        "simulator",
        "simulators",
        "testnet",
        "devnet",
        "regtest",
        "emulator",
        "emulators",
        "demo",
        "demos",
        "sample",
        "samples",
    }
)
_UNIT_TEST_FILENAME_RX = re.compile(
    r"^(?:test_.+\.py|.+_test\.(?:py|go|rs|ts|js|php)|.+\.(?:spec|test)\.(?:ts|tsx|js|jsx))$",
    re.IGNORECASE,
)
_H1_SIMULATOR_CERT_FILENAME_RX = re.compile(
    r"^(?:ssl_certs_.*|(?:dummy|test|mock|sample|snakeoil|dev|simulator)_certs?\.[A-Za-z0-9]+|"
    r".+_(?:fixture|mock)\.[A-Za-z0-9]+)$",
    re.IGNORECASE,
)
_RANK_SEVERITY_ORDER: Dict[str, int] = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
    "INFO": 4,
    "NONE": 5,
}


def is_non_production_or_simulator_path(
    file_path: str,
    *,
    scan_profile: str = "hackerone",
) -> bool:
    """
    Returns True if `file_path` belongs to a non-production path.
      - Under `scan_profile="general"` (regular pentest): ONLY flags genuine unit-test/mock
        paths so simulator, devnet, demo, sample, and certificate directories remain full-priority
        pentest targets.
      - Under `scan_profile="hackerone"` (bug-bounty): ALSO flags simulator/devnet/testnet/demo/
        sample directories and simulator test-cert files (`chia/simulator/ssl_certs_*.py`).
    Used strictly for verification prioritization and HackerOne gating — never for dropping rows.
    """
    norm = str(file_path or "").replace("\\", "/").strip()
    if not norm:
        return False
    parts = [p.lower() for p in norm.split("/") if p]
    if not parts:
        return False
    is_h1 = str(scan_profile or "hackerone").strip().lower() == "hackerone"
    fname = parts[-1]
    if _UNIT_TEST_FILENAME_RX.match(fname):
        return True
    if is_h1 and _H1_SIMULATOR_CERT_FILENAME_RX.match(fname):
        return True
    segs = _UNIT_TEST_ONLY_SEGMENTS | _H1_SIMULATOR_AND_NON_PROD_SEGMENTS if is_h1 else _UNIT_TEST_ONLY_SEGMENTS
    for seg in parts[:-1]:
        if seg.startswith("pytest-"):
            continue
        if seg in segs:
            return True
    return False


def _effective_candidate_severity(finding: Dict[str, Any], *, include_escalated_chains: bool = True) -> str:
    sev = str(finding.get("calibrated_severity") or finding.get("severity") or "MEDIUM").strip().upper()
    if include_escalated_chains:
        pot = str(finding.get("potential_impact") or finding.get("chain_impact") or "").strip().upper()
        is_chain = bool(
            finding.get("chain_steps")
            or finding.get("low_medium_chain_escalation")
            or int(finding.get("hop_count") or 1) >= 2
            or str(finding.get("rule_id") or "").upper().startswith("ARTEX-")
        )
        if is_chain and pot in ("CRITICAL", "HIGH"):
            if _RANK_SEVERITY_ORDER.get(pot, 5) < _RANK_SEVERITY_ORDER.get(sev, 5):
                return pot
    return sev


def rank_candidates_for_runtime_verification(
    findings: Sequence[Dict[str, Any]],
    *,
    include_escalated_chains: bool = True,
    scan_profile: str = "general",
) -> List[int]:
    """
    Returns finding indices sorted by verification priority, respecting regular pentest
    (`scan_profile="general"`) vs HackerOne bug-bounty (`scan_profile="hackerone"`) profiles:
      - In `hackerone` mode: production paths strictly precede simulator/devnet/demo/test-cert fixtures.
      - In `general` pentest mode: only unit-test/mock fixtures are de-prioritized; simulator/devnet/
        demo paths compete directly by severity and trust-boundary signal.
    """
    eff_profile = str(scan_profile or "general").strip().lower()

    def _score(idx: int) -> Tuple[int, int, int, int, int]:
        f = findings[idx] if isinstance(findings[idx], dict) else {}
        fp = str(f.get("file_path") or f.get("file") or "")
        is_non_prod = 1 if is_non_production_or_simulator_path(fp, scan_profile=eff_profile) else 0
        ep = str(f.get("epistemic_status") or "").strip().upper()
        is_ref = 1 if (ep == EpistemicStatus.REFUTED.value or bool(f.get("false_positive") is True)) else 0
        eff_sev = _effective_candidate_severity(f, include_escalated_chains=include_escalated_chains)
        sev_rank = _RANK_SEVERITY_ORDER.get(eff_sev, 5)

        scanner = str(f.get("scanner") or "").lower()
        corrob = int(f.get("corroborating_scanners_count") or f.get("consensus_count") or 0)
        is_tb = (
            "trustboundary" in scanner
            or "deeprepoaudit" in scanner
            or bool(f.get("trust_category"))
            or bool(f.get("is_cross_file"))
            or corrob >= 2
        )
        is_chain = bool(
            f.get("chain_steps")
            or f.get("low_medium_chain_escalation")
            or int(f.get("hop_count") or 1) >= 2
        )
        if is_tb:
            signal_rank = 0
        elif is_chain:
            signal_rank = 1
        elif str(f.get("evidence_lane") or "").upper() == "DETERMINISTIC_STATIC":
            signal_rank = 2
        else:
            signal_rank = 3
        return (is_non_prod, is_ref, sev_rank, signal_rank, idx)

    return sorted(range(len(findings)), key=_score)


def verify_findings_with_evidence_ladder(
    findings: Sequence[Dict[str, Any]],
    *,
    repo_path: Optional[Union[str, Path]] = None,
    tools_override: Optional[Sequence[str]] = None,
    min_severities: Iterable[str] = ("HIGH", "CRITICAL"),
    resources: Optional[Dict[str, Any]] = None,
    subprocess_runner: Optional[Callable[..., subprocess.CompletedProcess]] = None,
    max_candidates: Optional[int] = None,
    include_escalated_chains: bool = True,
    scan_profile: str = "general",
) -> Dict[str, Any]:
    """
    Sequentially runs the appropriate language/bug-class verification ladder across
    prioritized non-refuted candidate findings (lossless: dropped_count == 0; <=8 GB RAM safe).
    """
    t0 = time.monotonic()
    allowed_sevs = {str(s).strip().upper() for s in min_severities}
    updated_findings: List[Dict[str, Any]] = [dict(f) for f in findings]
    results: List[Dict[str, Any]] = []
    reproduced_cnt = 0
    static_ce_cnt = 0
    unconfirmed_cnt = 0
    skipped_cnt = 0
    budget_capped_cnt = 0
    evaluated_cnt = 0

    ranked_indices = rank_candidates_for_runtime_verification(
        updated_findings,
        include_escalated_chains=include_escalated_chains,
        scan_profile=scan_profile,
    )
    cap = int(max_candidates) if (max_candidates is not None and int(max_candidates) > 0) else None

    for idx in ranked_indices:
        item = updated_findings[idx]
        sev = _effective_candidate_severity(item, include_escalated_chains=include_escalated_chains)
        ep_cur = str(item.get("epistemic_status") or "").strip().upper()
        if (
            sev not in allowed_sevs
            or ep_cur in (EpistemicStatus.REFUTED.value, EpistemicStatus.PROVEN_RUNTIME.value)
        ):
            skipped_cnt += 1
            continue

        if cap is not None and evaluated_cnt >= cap:
            budget_capped_cnt += 1
            skipped_cnt += 1
            continue

        evaluated_cnt += 1
        plan = plan_verification_ladder(item, repo_path=repo_path, resources=resources)
        chosen_tools = [t.strip().lower() for t in (tools_override or plan["recommended_tools"]) if t.strip()]
        best_res: Optional[EvidenceVerificationResult] = None
        _ep_rank = {
            EpistemicStatus.PROVEN_RUNTIME.value: 4,
            EpistemicStatus.REFUTED.value: 3,
            EpistemicStatus.PROVEN_STATIC_INVARIANT.value: 2,
            EpistemicStatus.UNRESOLVED.value: 1,
        }
        for tname in chosen_tools:
            res = run_evidence_verifier(
                item,
                tool=tname,
                repo_path=repo_path,
                resources=resources,
                subprocess_runner=subprocess_runner,
            )
            results.append(res.to_dict())
            if best_res is None or _ep_rank.get(res.epistemic_status, 0) > _ep_rank.get(best_res.epistemic_status, 0):
                best_res = res
            if res.epistemic_status in (EpistemicStatus.PROVEN_RUNTIME.value, EpistemicStatus.REFUTED.value):
                break

        if best_res is not None:
            updated_findings[idx] = best_res.apply_to_finding(item)
            if best_res.status == VerifierOutcomeStatus.REPRODUCED_COUNTEREXAMPLE.value:
                reproduced_cnt += 1
            elif best_res.status == VerifierOutcomeStatus.STATIC_COUNTEREXAMPLE.value:
                static_ce_cnt += 1
            elif best_res.status in (
                VerifierOutcomeStatus.SKIPPED_TOOL_UNAVAILABLE.value,
                VerifierOutcomeStatus.SKIPPED_RESOURCE_BUDGET.value,
            ):
                skipped_cnt += 1
            else:
                unconfirmed_cnt += 1

    return {
        "status": "completed",
        "total_candidates": len(findings),
        "candidates_evaluated": evaluated_cnt,
        "budget_capped_count": budget_capped_cnt,
        "dropped_count": 0,
        "reproduced_runtime_count": reproduced_cnt,
        "static_counterexample_count": static_ce_cnt,
        "unconfirmed_count": unconfirmed_cnt,
        "skipped_count": skipped_cnt,
        "results": results,
        "findings": updated_findings,
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
    }


plan_language_verification_ladder = plan_verification_ladder


__all__ = [
    "CBMCVerifier",
    "EvidenceVerificationResult",
    "FORMAL_PROVER_TOOL_IDS",
    "FastCheckVerifier",
    "GoFuzzRaceVerifier",
    "HypothesisVerifier",
    "JazzerTargetedVerifier",
    "KernelFaultInjectionVerifier",
    "MicrosoftCoyoteVerifier",
    "PatchDeltaReproducerVerifier",
    "PatchDeltaResult",
    "PsalmVerifier",
    "RustKaniVerifier",
    "RustMiriVerifier",
    "SmatchVerifier",
    "SyzkallerKasanVerifier",
    "TOOL_METADATA",
    "VerifierClass",
    "VerifierOutcomeStatus",
    "derive_verifier_epistemic_status",
    "detect_bug_class",
    "detect_finding_language",
    "is_non_production_or_simulator_path",
    "is_patch_delta_certified",
    "parse_cbmc_output",
    "parse_kasan_syzkaller_trace",
    "parse_psalm_json_output",
    "parse_smatch_output",
    "plan_language_verification_ladder",
    "plan_verification_ladder",
    "rank_candidates_for_runtime_verification",
    "run_evidence_verifier",
    "verify_findings_with_evidence_ladder",
]
