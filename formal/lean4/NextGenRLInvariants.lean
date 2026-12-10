module

public section

/-
  RFCHunt Formal Verification Suite (Lean 4.36.0 Core - Zero External Dependencies)
  Module: NextGenRLInvariants.lean

  Scope Clarification (Honest Boundary of Formal Verification):
    - Machine-checks the mathematical soundness and anti-reward-hacking invariants
      for RFCHunt's Next-Gen RL/RSI layer (`engine/dream_nextgen_rl.py` and the
      DAPO / Dr. GRPO extensions in `engine/openpipe_art_bridge.py`).
    - Strictly complementary to `ArtRewardInvariants.lean` (kept untouched to
      preserve `lake exe kernel-check` baseline declaration locks).

  Theorems Proved (Zero `sorry` / Zero Custom Axioms):
    1. dapo_clip_higher_bounds_valid
    2. dapo_dynamic_sampling_filters_zero_variance
    3. dr_grpo_centered_advantages_zero_sum
    4. dapo_overlong_penalty_preserves_safety_floor_separation
    5. rsipo_empirical_bayes_within_convex_hull
    6. rsipo_empirical_bayes_zero_tau_collapses_to_prior
    7. experience_handoff_gate_strictly_non_degrading
    8. protocol_skill_admission_forbids_noise
-/

namespace RFCHunt.NextGenRL

/-- Lower DAPO clipping bound scaled x100 (`1 - eps_low`). -/
def clipLow100 (epsLow : Int) : Int := 100 - epsLow

/-- Upper DAPO Clip-Higher bound scaled x100 (`1 + eps_high`). -/
def clipHigh100 (epsHigh : Int) : Int := 100 + epsHigh

/-- Theorem 1: Valid DAPO Clip-Higher bounds strictly satisfy `0 < 1 - eps_low < 1 + eps_high`. -/
theorem dapo_clip_higher_bounds_valid
    (epsLow epsHigh : Int)
    (hPos : 0 < epsLow)
    (hAsym : epsLow ≤ epsHigh)
    (hBound : epsLow < 100) :
    0 < clipLow100 epsLow ∧ clipLow100 epsLow < clipHigh100 epsHigh := by
  unfold clipLow100 clipHigh100
  omega

/-- DAPO Dynamic Sampling group filter: keeps groups with >= 2 samples and strictly positive spread. -/
def keepDapoGroup (groupSize : Nat) (minReward maxReward : Int) : Bool :=
  decide (2 ≤ groupSize) && decide (minReward < maxReward)

/-- Theorem 2: Zero-variance groups (`minReward = maxReward`) are strictly dropped by Dynamic Sampling. -/
theorem dapo_dynamic_sampling_filters_zero_variance
    (groupSize : Nat) (r : Int) :
    keepDapoGroup groupSize r r = false := by
  simp [keepDapoGroup]

/-- Exact integer list sum for Dr. GRPO zero-sum centering proof. -/
def sumInts : List Int → Int
  | [] => 0
  | x :: xs => x + sumInts xs

/-- Exact integer-scaled Dr. GRPO centered advantages `n * r_i - sum(r)`. -/
def centeredAdvantagesScaled (rs : List Int) : List Int :=
  let n : Int := (rs.length : Int)
  let s : Int := sumInts rs
  rs.map (fun r => n * r - s)

private theorem sumInts_map_linear (xs : List Int) (k c : Int) :
    sumInts (xs.map (fun r => k * r - c)) = k * sumInts xs - (xs.length : Int) * c := by
  induction xs with
  | nil => simp [sumInts]
  | cons x xs ih =>
    simp only [List.map_cons, sumInts, ih, List.length_cons]
    have hlen : ((xs.length + 1 : Nat) : Int) = (xs.length : Int) + 1 := by omega
    rw [hlen]
    have h1 : k * (x + sumInts xs) = k * x + k * sumInts xs := Int.mul_add k x (sumInts xs)
    have h2 : ((xs.length : Int) + 1) * c = (xs.length : Int) * c + c := by
      rw [Int.add_mul, Int.one_mul]
    omega

/-- Theorem 3: Dr. GRPO unbiased group-centered advantages sum identically to zero. -/
theorem dr_grpo_centered_advantages_zero_sum (rs : List Int) :
    sumInts (centeredAdvantagesScaled rs) = 0 := by
  unfold centeredAdvantagesScaled
  rw [sumInts_map_linear]
  omega

/-- Applies DAPO bounded soft overlong penalty (x10 scale) without ever touching safety floor `-100`. -/
def applySoftOverlongPenalty10
    (safetyViolation : Bool)
    (baseReward10 : Int)
    (overlongPen10 : Int) : Int :=
  if safetyViolation then
    -100
  else
    baseReward10 - overlongPen10

/-- Theorem 4: Bounded soft overlong penalty (`0 ≤ pen ≤ 20`) preserves strict separation above the `-100` safety floor for any non-safety rollout with `baseReward10 ≥ -75`, and keeps safety violations floored at `-100`. -/
theorem dapo_overlong_penalty_preserves_safety_floor_separation
    (baseReward10 overlongPen10 : Int)
    (hBase : -75 ≤ baseReward10)
    (hPenLo : 0 ≤ overlongPen10)
    (hPenHi : overlongPen10 ≤ 20) :
    applySoftOverlongPenalty10 true baseReward10 overlongPen10 = -100
      ∧ -100 < applySoftOverlongPenalty10 false baseReward10 overlongPen10 := by
  simp only [applySoftOverlongPenalty10, ite_true, ite_false, Bool.false_eq_true, true_and]
  omega

/-- Numerator of RSIPO Empirical Bayes shrinkage `(tau^2 * sampleMean + obsVar * priorMean)`. -/
def ebNumerator (tau2 obsVar sampleMean priorMean : Int) : Int :=
  tau2 * sampleMean + obsVar * priorMean

/-- Denominator of RSIPO Empirical Bayes shrinkage `(tau^2 + obsVar)`. -/
def ebDenominator (tau2 obsVar : Int) : Int :=
  tau2 + obsVar

/-- Theorem 5: RSIPO Empirical Bayes shrinkage stays strictly inside the convex hull `[lo, hi]`. -/
theorem rsipo_empirical_bayes_within_convex_hull
    (tau2 obsVar sampleMean priorMean lo hi : Int)
    (hTau : 0 ≤ tau2)
    (hObs : 0 < obsVar)
    (hLoS : lo ≤ sampleMean)
    (hLoP : lo ≤ priorMean)
    (hHiS : sampleMean ≤ hi)
    (hHiP : priorMean ≤ hi) :
    ebDenominator tau2 obsVar * lo ≤ ebNumerator tau2 obsVar sampleMean priorMean
      ∧ ebNumerator tau2 obsVar sampleMean priorMean ≤ ebDenominator tau2 obsVar * hi := by
  unfold ebDenominator ebNumerator
  have hObsNonNeg : 0 ≤ obsVar := by omega
  have h1 : tau2 * lo ≤ tau2 * sampleMean := Int.mul_le_mul_of_nonneg_left hLoS hTau
  have h2 : obsVar * lo ≤ obsVar * priorMean := Int.mul_le_mul_of_nonneg_left hLoP hObsNonNeg
  have h3 : tau2 * sampleMean ≤ tau2 * hi := Int.mul_le_mul_of_nonneg_left hHiS hTau
  have h4 : obsVar * priorMean ≤ obsVar * hi := Int.mul_le_mul_of_nonneg_left hHiP hObsNonNeg
  have hLoDist : (tau2 + obsVar) * lo = tau2 * lo + obsVar * lo := Int.add_mul tau2 obsVar lo
  have hHiDist : (tau2 + obsVar) * hi = tau2 * hi + obsVar * hi := Int.add_mul tau2 obsVar hi
  omega

/-- Theorem 6: When prior variance `tau^2 = 0`, Empirical Bayes collapses identically to `priorMean`. -/
theorem rsipo_empirical_bayes_zero_tau_collapses_to_prior
    (obsVar sampleMean priorMean : Int) :
    ebNumerator 0 obsVar sampleMean priorMean = ebDenominator 0 obsVar * priorMean := by
  simp [ebNumerator, ebDenominator]

/-- Held-out validation promotion predicate for Protocol Experience-Handoff Playbooks. -/
def promotePlaybook (incVal candVal : Int) : Bool :=
  decide (incVal < candVal)

/-- Resulting held-out validation score after gating candidate playbook promotion. -/
def selectedPlaybookVal (incVal candVal : Int) : Int :=
  if promotePlaybook incVal candVal then candVal else incVal

/-- Theorem 7: Protocol Experience-Handoff held-out curation gate is strictly non-degrading. -/
theorem experience_handoff_gate_strictly_non_degrading (incVal candVal : Int) :
    incVal ≤ selectedPlaybookVal incVal candVal := by
  unfold selectedPlaybookVal promotePlaybook
  by_cases h : incVal < candVal
  · simp [h]
    omega
  · simp [h]

/-- Zero-noise verifier-gated admission predicate for `ProtocolSkillLibrary`. -/
def admitProtocolSkill (vulns chains noise : Nat) : Bool :=
  decide (noise = 0) && decide (0 < vulns ∨ 0 < chains)

/-- Theorem 8: Any protocol lineage containing noise discards (`0 < noise`) is strictly rejected from `ProtocolSkillLibrary`, and any admitted skill has zero noise and positive verified evidence. -/
theorem protocol_skill_admission_forbids_noise (vulns chains noise : Nat) :
    (0 < noise → admitProtocolSkill vulns chains noise = false)
      ∧ (admitProtocolSkill vulns chains noise = true → noise = 0 ∧ (0 < vulns ∨ 0 < chains)) := by
  unfold admitProtocolSkill
  constructor
  · intro hPos
    have hNe : ¬ (noise = 0) := by omega
    simp [hNe]
  · intro hAdmit
    simp [Bool.and_eq_true, decide_eq_true_eq] at hAdmit
    exact hAdmit

end RFCHunt.NextGenRL
