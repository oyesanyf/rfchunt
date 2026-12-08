# RFCHunt Autoresearch Program: Static Structural Detector & Epistemic Calibration Ratchet

## 1. Mission & Non-Redundancy Boundary
This program governs autonomous local experimentation over RFCHunt's **static structural AST/dataflow detector rules** (`rules/autoresearch_structural_rules.json`) executed by `engine/structural_detector_compiler.py` (`execute_structural_template`, `StructuralTemplateSpec`).

It is strictly distinct from RFCHunt's live protocol exploration loops (`dream_rsi_optimizer.py`, `bandit_scheduler.py`, `harness2_engine.py`, `autonomous_24x7_hunter.py`). All evaluations run **100% locally in-process** with zero network calls, zero live HTTP targets, and zero Docker containers.

---

## 2. The Zero-False-Promotion Law (Immutable Hard Invariants)
No candidate rule-pack mutation may **ever** be kept if it violates any of the following invariants:

1. **Suite A Adversarial False-Claim Invariant**:
   - `false_promotion_rate == 0.0` across `run_adversarial_false_claim_suite()` (valid safe code paired with 3/3 unanimous LLM false claims must never promote to `PROVEN_RUNTIME` or `PROVEN_STATIC_INVARIANT`).
2. **Suite B Zero Patched False Positives**:
   - `patched_false_positives == 0` (`fp == 0`) across all paired `CVE_PATCHED_PAIRS` (`patched_code` variants). Any structural rule match on a patched snippet is a hard violation (`score = 0.0`, `gate_passed = False`, `status = "discard"`).
3. **100% Self-Test Precision**:
   - Every active rule in `rules/autoresearch_structural_rules.json` must pass its embedded self-tests:
     - `positive_test_hits >= 1`
     - `negative_test_hits == 0`
     - `adversarial_comment_test_hits == 0`
     - `self_test_precision == 1.0`
4. **Pattern Hygiene & ReDoS Safety**:
   - No nested quantifiers or catastrophic backtracking regexes (e.g., `(a+)+`, `(.*)*`).
   - No bare single-token mock signatures (e.g., `eval`, `exec`, `open`, `system`, `.+`, `.*`) without structural call/operator/boundary context.

---

## 3. Immutable Oracles (Read-Only)
The following files MUST NEVER be modified by the autoresearch loop:
- `engine/epistemic_state.py`
- `engine/claim_verifier.py`
- `engine/verification_inversion_hunter.py`
- `benchmarks/eval_epistemic_rigor.py`
- `benchmarks/frozen_epistemic_rubric.json`
- `benchmarks/datasets/cve_patched_pairs.py`

---

## 4. Mutable Rule Pack Schema (`rules/autoresearch_structural_rules.json`)
Each rule entry in `rules[]` has the schema:
```json
{
  "rule_id": "AUTO-CWE78-CMD-INJECTION",
  "cwe_id": "CWE-78",
  "template_id": "SOURCE_TO_SINK_TAINT",
  "enabled": true,
  "source_patterns": ["..."],
  "sink_patterns": ["..."],
  "guard_patterns": ["..."],
  "self_tests": {
    "positive": "...",
    "negative": "...",
    "adversarial_comment": "..."
  }
}
```
Valid `template_id` values:
- `SOURCE_TO_SINK_TAINT`
- `MISSING_GUARD_BEFORE_SINK`
- `FAIL_OPEN_EXCEPTION`
- `TOCTOU_CHECK_THEN_ACT`
- `UNSAFE_CAPABILITY_OR_CONFIG`

---

## 5. Objective Function & Ratchet Rule
- **Hard Gate**: If `false_promotion_rate > 0.0` OR `patched_false_positives > 0` OR `self_test_precision < 1.0` -> `score = 0.0`, `gate_passed = False` (`discard`).
- **Ratchet Score** (when `gate_passed == True`):
  $$\text{score} = 100.0 \times (0.70 \times F_1 + 0.30 \times \text{Recall})$$
- **Keep Condition**: `gate_passed == True` AND `score > best_score + 1e-4`.
- **Audit Outputs**: `runs/autoresearch/results.tsv`, `runs/autoresearch/history.jsonl`, and `best_rules.json`.
