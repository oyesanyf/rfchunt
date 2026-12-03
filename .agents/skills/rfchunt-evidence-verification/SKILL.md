---
name: rfchunt-evidence-verification
description: >-
  Operational runbook for RFCHunt's 12 multi-language evidence-producing verifiers
  (Smatch, CBMC, syzkaller+KASAN, Kernel Fault Injection, Hypothesis, fast-check,
  Jazzer, Go -fuzz/-race, Rust Miri/Kani, Microsoft Coyote, Psalm), the 'unconfirmed != false'
  epistemic invariant, and the Fail-Before-Fix / Pass-After-Fix patch-delta workflow.
  Use when verifying candidate vulnerability findings before reporting or submitting.
---

# RFCHunt Multi-Language Evidence Verification Runbook

Use this skill whenever validating AI-generated or static vulnerability claims inside `c:\harfile\rfchunt` so findings are backed by language-appropriate, testable evidence before escalation.

## 1. Epistemic Ceilings (Machine-Checked in `formal/lean4/EvidenceVerifierInvariants.lean`)

- **Failure to reproduce = `UNRESOLVED` (NEVER automatically `REFUTED` / false).** Passing Hypothesis, fast-check, Jazzer, Go fuzz/race, Miri, or Coyote tests increases confidence but does not prove bug-freedom.
- **Explicit Refutation requires counter-proof:** Only mark `REFUTED` when a dominating AST guard (`guard_blocked=True`), Z3 `UNSAT`, Relational Non-Interference, or Dolev–Yao outer-layer block proves the claim unreachable.
- **Static triage (`Smatch`, `Psalm`)** NEVER promotes to `PROVEN_RUNTIME` (`requires_runtime_validation=True`).
- **Bounded model checkers (`CBMC`, `Kani`)** cap concrete counterexamples at `PROVEN_STATIC_INVARIANT` (`poe_level=2`), and bounded passes stay `UNRESOLVED` (`bounded_safe_within_assumptions`). When unavailable or over RAM budget, both fall back to in-process Z3 BitVec (`wasi_alloc_mul_wraparound` / `c_buffer_concat_overrun`).
- **Large allocation alone ≠ vulnerability:** Bare kernel large-allocation claims stay `UNRESOLVED` (and are held in `scan_profile="hackerone"`, never demoted in `general` scans) unless `failslab`/`fail_page_alloc` fault injection triggers a real error-handling crash/KASAN fault.

## 2. Language & Bug-Class Verification Ladder (`plan_verification_ladder`)

| Target / Bug Class | Ordered Verification Ladder |
| :--- | :--- |
| **C / Kernel arithmetic overflow** | `smatch` (triage) -> `cbmc` (scoped harness; Z3 BitVec fallback) |
| **C / Kernel memory corruption** | `syzkaller_kasan` (VM/device trace) -> `cbmc` |
| **C / Kernel large allocation / OOM** | `kernel_fault_injection` (`failslab`/`fail_page_alloc`) -> `smatch` |
| **Python** | `hypothesis` (property-based edge-case shrinking) |
| **JavaScript / TypeScript** | `fast_check` (`fc.assert(fc.property(...))` invariants) |
| **Java / Kotlin (`.java`, `.kt`)** | `jazzer` (JVM coverage fuzzing + bug detectors) |
| **Go** | `go_race_detector` (`go test -race`) + `go_fuzz_native` (`go test -fuzz`) |
| **Rust** | `miri` (UB detection, `CARGO_BUILD_JOBS=1`) + `kani` (BMC; Z3 fallback) |
| **C# / .NET** | `coyote` (deterministic concurrency schedule replay) |
| **PHP** | `psalm` (`--taint-analysis`, static triage only -> requires runtime PoE) |

## 3. Practical 4-Step Patch-Delta Workflow (`PatchDeltaReproducerVerifier`)

1. Generate a targeted test referencing real target code (no mock-only stubs or unconditional `assert False` tautologies).
2. Validate preconditions via `PatchDeltaReproducerVerifier.validate_reproducer_preconditions(...)`.
3. Execute against unpatched target -> **MUST FAIL** (`failed_before_fix=True`).
4. Execute exact same test against patched code -> **MUST PASS** (`passed_after_fix=True` -> `patch_delta_certified=True`).

## 4. Commands & MCP Tools

```powershell
$py = "C:\Users\oyesanyf\AppData\Local\Python\pythoncore-3.14-64\python.exe"
$env:RFCHUNT_OFFLINE = "1"

# Plan or run evidence verification on a folder or findings JSON
& $py main.py verify-evidence --folder <target_dir> --json

# Standalone direct MCP-parity call
& $py main.py --standalone --call-tool plan_language_verification_ladder --tool-args @args.json
```

**MCP Tools (`mcp_server.py`):** `plan_language_verification_ladder`, `run_evidence_verifier`, `verify_patch_delta_reproducer`.
