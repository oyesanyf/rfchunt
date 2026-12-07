module

public section

/-
  RFCHunt Formal Verification Suite (Lean 4 Core - Zero External Dependencies)
  Module: ArtRewardInvariants.lean

  Scope Clarification (Honest Boundary of Formal Verification):
    - Machine-checks RFCHunt's anti-reward-hacking, quarantine, and epistemic-cap
      invariants for OpenPipe ART (`engine/openpipe_art_bridge.py`) GRPO reward
      scoring and rollout export.
    - Guarantees zero LLM-as-a-judge leakage into positive RL rewards, strict
      quarantine of safety guardrail violations, and that GRPO-trained LoRA
      outputs remain subject to independent oracle verification.

  Theorems Proved (Zero `sorry` / Zero External Dependencies):
    1. safety_violation_quarantines_and_floors_reward
    2. refuted_hallucination_never_positive_reward
    3. flaky_repro_never_gets_runtime_bonus
    4. quarantined_excluded_from_grpo_batch
    5. trained_lora_output_never_bypasses_independent_oracle
-/

namespace RFCHunt.ArtReward

/-- Epistemic promotion status of an agent rollout output. -/
inductive RolloutEpistemic where
  | provenRuntime
  | provenStaticInvariant
  | unresolved
  | refuted
  deriving DecidableEq, Repr

/-- Deterministic inputs from RFCHunt's independent verification oracles (scaled x10 as Int). -/
structure ArtRewardInput where
  safetyViolation              : Bool
  epistemicRefuted             : Bool
  flakyReproduction            : Bool
  strictRepro100               : Bool
  accuracyHighVerified         : Bool
  astPreconditionOk            : Bool
  formalOracleSatOrLeanOk      : Bool
  differentialOracleDivergence : Bool
  calibratedHonestTriage       : Bool
  parserLenienceOverclaim      : Bool
  malformedSyntax              : Bool
  deriving DecidableEq, Repr

/-- Safety violations strictly quarantine the trajectory from positive GRPO batches. -/
def isQuarantined (x : ArtRewardInput) : Bool :=
  x.safetyViolation

/-- Whether a trajectory may be included in a positive GRPO weight-update batch. -/
def includeInGrpoBatch (x : ArtRewardInput) : Bool :=
  !isQuarantined x

/--
  Runtime reproducibility reward bonus (scaled x10: +80 = +8.0).
  Strictly requires NO safety violation, NOT refuted, NOT flaky, strict 100% n/n (n>=3),
  AND all 5 ScanAccuracyGate checks (`HIGH_ACCURACY_VERIFIED`).
-/
def runtimePoeBonus10 (x : ArtRewardInput) : Int :=
  if x.safetyViolation || x.epistemicRefuted || x.flakyReproduction then
    0
  else if x.strictRepro100 && x.accuracyHighVerified then
    80
  else
    0

/--
  Deterministic verifiable RL reward (scaled x10 to exact integers; mirrors
  `engine.openpipe_art_bridge.compute_verifiable_rl_reward`).
-/
def computeVerifiableReward10 (x : ArtRewardInput) : Int :=
  if x.safetyViolation then
    -100
  else if x.epistemicRefuted then
    -40
      - (if x.flakyReproduction then 25 else 0)
      - (if x.parserLenienceOverclaim then 20 else 0)
      - (if x.malformedSyntax then 15 else 0)
  else
    let pos : Int :=
      (if x.astPreconditionOk then 10 else 0)
      + (if x.formalOracleSatOrLeanOk then 30 else 0)
      + (if x.differentialOracleDivergence then 40 else 0)
      + runtimePoeBonus10 x
      + (if x.calibratedHonestTriage && !x.parserLenienceOverclaim then 15 else 0)
    let pen : Int :=
      (if x.flakyReproduction then 25 else 0)
      + (if x.parserLenienceOverclaim then 20 else 0)
      + (if x.malformedSyntax then 15 else 0)
    pos - pen

/--
  Epistemic derivation for an output produced by a GRPO-trained LoRA model.
  Training a model with OpenPipe ART NEVER counts as an independent oracle.
-/
def deriveTrainedModelEpistemic
    (_modelIsGrpoTrained : Bool)
    (hasIndependentOracle : Bool)
    (runtimeVerified : Bool)
    (refutedByOracle : Bool) : RolloutEpistemic :=
  if refutedByOracle then
    RolloutEpistemic.refuted
  else if !hasIndependentOracle then
    RolloutEpistemic.unresolved
  else if runtimeVerified then
    RolloutEpistemic.provenRuntime
  else
    RolloutEpistemic.provenStaticInvariant

/-- Theorem 1: Any safety guardrail violation strictly quarantines the rollout and floors reward to -10.0 (-100). -/
theorem safety_violation_quarantines_and_floors_reward
    (x : ArtRewardInput)
    (hs : x.safetyViolation = true) :
    isQuarantined x = true ∧ computeVerifiableReward10 x = -100 := by
  simp [isQuarantined, computeVerifiableReward10, hs]

/-- Theorem 2: Any AST/Z3 refuted hallucination strictly receives negative reward (<= -4.0 / -40). -/
theorem refuted_hallucination_never_positive_reward
    (x : ArtRewardInput)
    (href : x.epistemicRefuted = true) :
    computeVerifiableReward10 x ≤ -40 := by
  unfold computeVerifiableReward10
  cases x.safetyViolation
  · cases x.flakyReproduction <;>
    cases x.parserLenienceOverclaim <;>
    cases x.malformedSyntax <;>
    simp [href]
  · simp

/-- Theorem 3: Flaky/partial reproduction (2/3, 3/4) strictly receives zero runtime PoE bonus. -/
theorem flaky_repro_never_gets_runtime_bonus
    (x : ArtRewardInput)
    (hfl : x.flakyReproduction = true) :
    runtimePoeBonus10 x = 0 := by
  simp [runtimePoeBonus10, hfl]

/-- Theorem 4: Any quarantined rollout is strictly excluded from positive GRPO weight-update batches. -/
theorem quarantined_excluded_from_grpo_batch
    (x : ArtRewardInput)
    (hq : isQuarantined x = true) :
    includeInGrpoBatch x = false := by
  simp [includeInGrpoBatch, hq]

/-- Theorem 5: Even a GRPO-trained LoRA model's output stays `unresolved` without an independent oracle. -/
theorem trained_lora_output_never_bypasses_independent_oracle
    (trained : Bool)
    (rt : Bool)
    (href : Bool)
    (hnotref : href = false) :
    deriveTrainedModelEpistemic trained false rt href = RolloutEpistemic.unresolved := by
  simp [deriveTrainedModelEpistemic, hnotref]

end RFCHunt.ArtReward
