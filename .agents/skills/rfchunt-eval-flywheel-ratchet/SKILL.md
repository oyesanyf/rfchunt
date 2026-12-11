---
name: rfchunt-eval-flywheel-ratchet
description: Calibrate detectors and autoraters using the 5-stage Eval Quality Flywheel, CoverageGapAnalyzer, and Zero-False-Promotion ratchet. Use when tuning autoresearch rules or auditing QA scorecards. Don't use for triaging individual bugs or running raw CLI scans.
---

# RFCHunt Eval Quality Flywheel & Ratchet

Operational workflow for detector tuning, `QAFlywheelAutorater` calibration, and strict zero-false-promotion verification using `engine/autoresearch_detector_ratchet.py`, `engine/draft_qa_checker.py`, `engine/dream_nextgen_rl.py`, and `benchmarks/eval_epistemic_rigor.py`.

## 1. Five-Stage Eval Quality Flywheel

1. **Error Taxonomy**: Label failures cleanly (parser blind spot, sanitizer model miss, trust-boundary misread, or duplicate pattern) rather than tuning thresholds blindly.
2. **Calibration (`QAFlywheelAutorater`)**: Align autorater agreement against curated positive and patched negative fixtures (`tests/test_autoresearch_harness2_flywheel.py`, `tests/test_harness2_rl_and_audit_flywheel.py`).
3. **Rule Synthesis**: Draft minimal structural AST/Semgrep rules scoped to verified sink-and-source dataflow.
4. **Ratchet Evaluation (`Suite A` + `Suite B`)**: Measure true positive recall gain alongside false-positive and patched-regression rates before any promotion.
5. **Experience Memory**: Persist anonymized detector lessons via `LeakFirewall`-filtered reflections without leaking benchmark verdicts.

## 2. `CoverageGapAnalyzer` Duplicate-Prevention Gate

- Run `CoverageGapAnalyzer` before introducing a new rule to compare AST signatures and CWE/sink coverage against existing detectors.
- Reject redundant rules that duplicate existing findings without increasing `Suite A` recall or resolving an unaddressed sink class.

## 3. Zero-False-Promotion Law & Anti-Shortcut Invariants

- **Strict Ratchet Gate**: Promotion MUST reject any candidate detector unless `Suite A FPR == 0.0` AND `Suite B patched_fp == 0`.
- **Orthogonal Oracle Requirement**: Multi-LLM agreement remains `correlated_oracles`; never promote a finding past `UNRESOLVED` without an independent AST, Z3 SMT (`formal/lean4/EpistemicPromotionInvariants.lean`), or runtime Proof-of-Execution oracle.
- **Anti-Shortcut Rules**:
  - Never exempt paths by folder name or test label to hide false positives.
  - Never add single-token keyword patterns or hardcode benchmark fixture constants.
  - Never delete `REFUTED` rows from consensus output (`dropped_count == 0`).

## 4. Dual-Profile Workflows (`general` vs `hackerone`)

- **`general` profile**: Evaluates full severity spectrum (`INFO` through `CRITICAL`) and tracks raw static/invariant precision across open-source and internal repositories without H1 scope exclusions.
- **`hackerone` profile**: Enforces all 5 `engine/scan_accuracy_gate.py` checks, `HIGH`/`CRITICAL` severity floor, and Level 3/4 runtime or device evidence requirements before draft promotion in `engine/draft_qa_checker.py`.

## 5. Verification Commands

```powershell
$env:RFCHUNT_OFFLINE = "1"
$env:PYTHONDONTWRITEBYTECODE = "1"
C:\Python314\python.exe -m pytest tests/test_autoresearch_harness2_flywheel.py tests/test_harness2_rl_and_audit_flywheel.py -q --tb=short --basetemp="$env:TEMP\pytest_flywheel"
C:\Python314\python.exe benchmarks/eval_epistemic_rigor.py
```
