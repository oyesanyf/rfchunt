module

public section

/-
  RFCHunt Formal Verification Suite (Lean 4 Core - Zero External Dependencies)
  Module: EvidenceVerifierInvariants.lean

  Scope Clarification (Honest Boundary of Formal Verification):
    - This Lean 4 module formally machine-checks RFCHunt's epistemic gating and
      routing specification for multi-language evidence-producing verifiers
      (`engine/evidence_verifiers.py`, `engine/epistemic_state.py`, and
      `engine/poe_container_verifier.py`).
    - Target-code vulnerability evidence is produced by language-appropriate
      external/in-process tools (Hypothesis, fast-check, Jazzer, Go -fuzz and -race,
      Miri, Kani, CBMC, Smatch, syzkaller+KASAN, Kernel Fault Injection,
      Microsoft Coyote, Psalm, and Z3 SMT).

  Theorems Proved (Zero `sorry` / Zero External Dependencies):
    1. non_reproduction_never_forces_refuted
    2. non_reproduction_stays_unresolved
    3. bounded_safe_within_assumptions_stays_unresolved
    4. static_triage_only_never_proven_runtime
    5. bmc_counterexample_never_proven_runtime
    6. bmc_counterexample_caps_at_static_invariant
    7. large_allocation_alone_never_proven_runtime
    8. large_allocation_alone_never_bounty_eligible
    9. patch_delta_requires_prefixed_failure_and_valid_preconditions
   10. formal_prover_counterexample_never_proven_runtime
   11. formal_prover_counterexample_caps_at_static_invariant
   12. formal_prover_incomplete_or_missing_obligations_stays_unresolved
   13. synthetic_stub_never_refutes_real_finding
   14. signal_shield_refutation_iff_grounded_unbounded_clean
   15. witness_handoff_requires_runtime_replay_for_proven_runtime
-/

namespace RFCHunt.EvidenceVerifier

/-- Strict 4-state epistemic lattice matching `EpistemicPromotionInvariants.lean`. -/
inductive EpistemicState where
  | provenRuntime
  | provenStaticInvariant
  | unresolved
  | refuted
  deriving DecidableEq, Repr

/-- Tool verification family determining the maximum epistemic promotion ceiling. -/
inductive VerifierClass where
  | staticTriage        -- Smatch, Psalm (static warnings only; require validation)
  | boundedModelChecker -- CBMC, Kani (bounded counterexample -> static invariant)
  | dynamicRuntimePbt   -- Hypothesis, fast-check, Jazzer, Go fuzz/race, Miri, Coyote, syzkaller+KASAN
  | kernelFaultInjection -- failslab / fail_page_alloc error-path verification
  | formalTheoremProver -- Lean 4 (Mathlib/CSLib/SciLean/PaperLib), Rocq/MathComp, Isabelle/HOL+AFP, F*/HACL*, Dafny, Verus, Charon+Aeneas
  deriving DecidableEq, Repr

/-- Normalized outcome emitted by `engine/evidence_verifiers.py`. -/
inductive VerifierOutcome where
  | reproducedCounterexample
  | staticCounterexample
  | staticSuspiciousPath
  | unconfirmedNotReproduced
  | boundedSafeWithinAssumptions
  | refutedExplicitGuard
  | skippedOrError
  deriving DecidableEq, Repr

/-- Submission routing decision mirroring `engine/cash_bounty_tuner.py` & `asset_scope_gate.py`. -/
inductive BountyRoute where
  | bountyEligible
  | runLivePocFirst
  | githubHardeningPr
  | holdDoNotSubmit
  deriving DecidableEq, Repr

/-- Input record for multi-language evidence verifier epistemic gating. -/
structure VerifierGateInput where
  vClass                        : VerifierClass
  outcome                       : VerifierOutcome
  preconditionsValid            : Bool
  isLargeAllocationOnly         : Bool
  faultInjectionFailedErrorPath : Bool
  evidenceStandardMet           : Bool
  missingObligations            : Nat
  runtimeEnvironmentFaithful    : Bool := true
  deriving DecidableEq, Repr

/-- Input record for Fail-Before-Fix / Pass-After-Fix patch-delta verification. -/
structure PatchDeltaInput where
  preconditionsValid : Bool
  tautologicalTest   : Bool
  failedBeforeFix    : Bool
  passedAfterFix     : Bool
  deriving DecidableEq, Repr

/--
  Canonical fail-closed epistemic transition function for multi-language verifiers.
  Matches `engine.evidence_verifiers.derive_verifier_epistemic_status` 1-to-1.
-/
def deriveVerifierEpistemic (x : VerifierGateInput) : EpistemicState :=
  match x.outcome with
  | VerifierOutcome.refutedExplicitGuard => EpistemicState.refuted
  | _ =>
    if x.missingObligations > 0 then
      EpistemicState.unresolved
    else
      match x.vClass with
      | VerifierClass.staticTriage =>
        EpistemicState.unresolved
      | VerifierClass.boundedModelChecker =>
        match x.outcome with
        | VerifierOutcome.staticCounterexample =>
          if x.preconditionsValid then
            EpistemicState.provenStaticInvariant
          else
            EpistemicState.unresolved
        | _ => EpistemicState.unresolved
      | VerifierClass.dynamicRuntimePbt =>
        if x.isLargeAllocationOnly && !x.faultInjectionFailedErrorPath then
          EpistemicState.unresolved
        else
          match x.outcome with
          | VerifierOutcome.reproducedCounterexample =>
            if x.preconditionsValid && x.runtimeEnvironmentFaithful then
              EpistemicState.provenRuntime
            else
              EpistemicState.unresolved
          | _ => EpistemicState.unresolved
      | VerifierClass.kernelFaultInjection =>
        if x.isLargeAllocationOnly && !x.faultInjectionFailedErrorPath then
          EpistemicState.unresolved
        else
          match x.outcome with
          | VerifierOutcome.reproducedCounterexample =>
            if x.preconditionsValid then
              EpistemicState.provenRuntime
            else
              EpistemicState.unresolved
          | _ => EpistemicState.unresolved
      | VerifierClass.formalTheoremProver =>
        match x.outcome with
        | VerifierOutcome.staticCounterexample =>
          if x.preconditionsValid then
            EpistemicState.provenStaticInvariant
          else
            EpistemicState.unresolved
        | _ => EpistemicState.unresolved

/--
  Canonical HackerOne submission routing rule for verified evidence outcomes,
  enforcing that a bare large allocation without fault-injection error-path proof
  is never directly bounty-eligible.
-/
def routeVerifierOutcome (x : VerifierGateInput) : BountyRoute :=
  match x.outcome with
  | VerifierOutcome.refutedExplicitGuard => BountyRoute.holdDoNotSubmit
  | _ =>
    if x.isLargeAllocationOnly && !x.faultInjectionFailedErrorPath then
      BountyRoute.runLivePocFirst
    else if x.evidenceStandardMet && (deriveVerifierEpistemic x == EpistemicState.provenRuntime) then
      BountyRoute.bountyEligible
    else
      BountyRoute.runLivePocFirst

/-- Canonical Fail-Before-Fix / Pass-After-Fix certification predicate. -/
def isPatchDeltaCertified (p : PatchDeltaInput) : Bool :=
  p.preconditionsValid && !p.tautologicalTest && p.failedBeforeFix && p.passedAfterFix

/-- Theorem 1: Failure to reproduce NEVER forces REFUTED across any verifier class. -/
theorem non_reproduction_never_forces_refuted
    (x : VerifierGateInput)
    (h : x.outcome = VerifierOutcome.unconfirmedNotReproduced) :
    deriveVerifierEpistemic x ≠ EpistemicState.refuted := by
  unfold deriveVerifierEpistemic
  rw [h]
  dsimp
  split
  · simp
  · cases x.vClass <;> simp

/-- Theorem 2: Failure to reproduce leaves the finding strictly UNRESOLVED (not false). -/
theorem non_reproduction_stays_unresolved
    (x : VerifierGateInput)
    (h : x.outcome = VerifierOutcome.unconfirmedNotReproduced) :
    deriveVerifierEpistemic x = EpistemicState.unresolved := by
  unfold deriveVerifierEpistemic
  rw [h]
  dsimp
  split
  · rfl
  · cases x.vClass <;> simp

/-- Theorem 3: Bounded safety under assumptions (CBMC/Kani pass) stays strictly UNRESOLVED (does not prove unbounded bug-free or force REFUTED). -/
theorem bounded_safe_within_assumptions_stays_unresolved
    (x : VerifierGateInput)
    (h : x.outcome = VerifierOutcome.boundedSafeWithinAssumptions) :
    deriveVerifierEpistemic x = EpistemicState.unresolved := by
  unfold deriveVerifierEpistemic
  rw [h]
  dsimp
  split
  · rfl
  · cases x.vClass <;> simp

/-- Theorem 4: Static triage tools alone (Smatch, Psalm) NEVER promote to PROVEN_RUNTIME. -/
theorem static_triage_only_never_proven_runtime
    (x : VerifierGateInput)
    (h : x.vClass = VerifierClass.staticTriage) :
    deriveVerifierEpistemic x ≠ EpistemicState.provenRuntime := by
  unfold deriveVerifierEpistemic
  cases x.outcome <;> simp [h]

/-- Theorem 5: Bounded model checkers (CBMC, Kani) NEVER promote directly to PROVEN_RUNTIME without runtime execution. -/
theorem bmc_counterexample_never_proven_runtime
    (x : VerifierGateInput)
    (h : x.vClass = VerifierClass.boundedModelChecker) :
    deriveVerifierEpistemic x ≠ EpistemicState.provenRuntime := by
  unfold deriveVerifierEpistemic
  cases x.outcome <;> simp [h]
  all_goals
    split <;> try simp
    split <;> simp

/-- Theorem 6: A valid CBMC/Kani static counterexample with zero missing obligations caps cleanly at PROVEN_STATIC_INVARIANT. -/
theorem bmc_counterexample_caps_at_static_invariant
    (x : VerifierGateInput)
    (hc : x.vClass = VerifierClass.boundedModelChecker)
    (ho : x.outcome = VerifierOutcome.staticCounterexample)
    (hp : x.preconditionsValid = true)
    (hm : x.missingObligations = 0) :
    deriveVerifierEpistemic x = EpistemicState.provenStaticInvariant := by
  simp [deriveVerifierEpistemic, hc, ho, hp, hm]

/-- Theorem 7: A large allocation alone without fault-injection error-path failure NEVER reaches PROVEN_RUNTIME. -/
theorem large_allocation_alone_never_proven_runtime
    (x : VerifierGateInput)
    (hla : x.isLargeAllocationOnly = true)
    (hno_fi : x.faultInjectionFailedErrorPath = false) :
    deriveVerifierEpistemic x ≠ EpistemicState.provenRuntime := by
  unfold deriveVerifierEpistemic
  cases x.outcome <;> simp [hla, hno_fi]
  all_goals
    split <;> try simp
    cases x.vClass <;> simp
    all_goals
      try (split <;> simp)

/-- Theorem 8: A large allocation alone without fault-injection error-path proof is NEVER bounty-eligible. -/
theorem large_allocation_alone_never_bounty_eligible
    (x : VerifierGateInput)
    (hla : x.isLargeAllocationOnly = true)
    (hno_fi : x.faultInjectionFailedErrorPath = false) :
    routeVerifierOutcome x ≠ BountyRoute.bountyEligible := by
  unfold routeVerifierOutcome
  cases x.outcome <;> simp [hla, hno_fi]

/-- Theorem 9: Patch-delta certification strictly requires valid preconditions, non-tautological test, pre-fix failure, and post-fix pass. -/
theorem patch_delta_requires_prefixed_failure_and_valid_preconditions
    (p : PatchDeltaInput)
    (h : isPatchDeltaCertified p = true) :
    p.preconditionsValid = true ∧
    p.tautologicalTest = false ∧
    p.failedBeforeFix = true ∧
    p.passedAfterFix = true := by
  unfold isPatchDeltaCertified at h
  cases hv : p.preconditionsValid <;>
  cases ht : p.tautologicalTest <;>
  cases hf : p.failedBeforeFix <;>
  cases hp : p.passedAfterFix <;>
  simp_all

/-- Theorem 10: Formal theorem provers (Lean 4, Rocq, Isabelle, F*, Dafny, Verus, Aeneas) NEVER promote directly to PROVEN_RUNTIME without runtime execution. -/
theorem formal_prover_counterexample_never_proven_runtime
    (x : VerifierGateInput)
    (h : x.vClass = VerifierClass.formalTheoremProver) :
    deriveVerifierEpistemic x ≠ EpistemicState.provenRuntime := by
  unfold deriveVerifierEpistemic
  cases x.outcome <;> simp [h]
  all_goals
    split <;> try simp
    split <;> simp

/-- Theorem 11: A valid formal prover counterexample with zero missing obligations caps cleanly at PROVEN_STATIC_INVARIANT. -/
theorem formal_prover_counterexample_caps_at_static_invariant
    (x : VerifierGateInput)
    (hc : x.vClass = VerifierClass.formalTheoremProver)
    (ho : x.outcome = VerifierOutcome.staticCounterexample)
    (hp : x.preconditionsValid = true)
    (hm : x.missingObligations = 0) :
    deriveVerifierEpistemic x = EpistemicState.provenStaticInvariant := by
  simp [deriveVerifierEpistemic, hc, ho, hp, hm]

/-- Theorem 12: Formal theorem prover results with missing obligations, incomplete outcomes, or invalid preconditions stay strictly UNRESOLVED (unless explicitly refuted). -/
theorem formal_prover_incomplete_or_missing_obligations_stays_unresolved
    (x : VerifierGateInput)
    (hc : x.vClass = VerifierClass.formalTheoremProver)
    (hnr : x.outcome ≠ VerifierOutcome.refutedExplicitGuard)
    (hinc : x.missingObligations > 0 ∨ x.outcome ≠ VerifierOutcome.staticCounterexample ∨ x.preconditionsValid = false) :
    deriveVerifierEpistemic x = EpistemicState.unresolved := by
  unfold deriveVerifierEpistemic
  cases ho : x.outcome <;> simp_all
  · intro hm
    rcases hinc with hgt | hp
    · exact absurd hm (Nat.ne_of_gt hgt)
    · exact hp

/-- Input record for formal signal-shield gating on real-code slices. -/
structure SignalShieldInput where
  sliceGrounded      : Bool
  antiCheatClean     : Bool
  guardDischarged    : Bool
  isBoundedOnly      : Bool
  missingObligations : Nat
  deriving DecidableEq, Repr

/--
  Canonical fail-closed signal-shield evaluation function.
  Matches `engine.epistemic_state.evaluate_signal_shield` 1-to-1.
-/
def evaluateSignalShield (s : SignalShieldInput) : EpistemicState :=
  if s.sliceGrounded && s.antiCheatClean && s.guardDischarged && !s.isBoundedOnly && s.missingObligations == 0 then
    EpistemicState.refuted
  else
    EpistemicState.unresolved

/-- Input record for static-to-runtime formal witness handoff gating. -/
structure WitnessHandoffInput where
  staticCounterexampleValid : Bool
  typedWitnessExtracted     : Bool
  runtimeWitnessReproduced  : Bool
  preconditionsValid        : Bool
  deriving DecidableEq, Repr

/--
  Canonical fail-closed witness-handoff epistemic evaluator.
  Matches `engine.epistemic_state.evaluate_witness_handoff` 1-to-1.
-/
def evaluateWitnessHandoff (w : WitnessHandoffInput) : EpistemicState :=
  if w.runtimeWitnessReproduced && w.preconditionsValid then
    EpistemicState.provenRuntime
  else if w.staticCounterexampleValid && w.preconditionsValid then
    EpistemicState.provenStaticInvariant
  else
    EpistemicState.unresolved

/-- Theorem 13: Un-grounded synthetic stubs NEVER refute a real finding. -/
theorem synthetic_stub_never_refutes_real_finding
    (s : SignalShieldInput)
    (h : s.sliceGrounded = false) :
    evaluateSignalShield s ≠ EpistemicState.refuted := by
  simp [evaluateSignalShield, h]

/-- Theorem 14: Signal-shield refutation holds iff the slice is grounded, anti-cheat clean, guard-discharged, unbounded, and has zero missing obligations. -/
theorem signal_shield_refutation_iff_grounded_unbounded_clean
    (s : SignalShieldInput) :
    evaluateSignalShield s = EpistemicState.refuted ↔
      (s.sliceGrounded = true ∧
       s.antiCheatClean = true ∧
       s.guardDischarged = true ∧
       s.isBoundedOnly = false ∧
       s.missingObligations = 0) := by
  unfold evaluateSignalShield
  cases h1 : s.sliceGrounded <;>
  cases h2 : s.antiCheatClean <;>
  cases h3 : s.guardDischarged <;>
  cases h4 : s.isBoundedOnly <;>
  simp

/-- Theorem 15: Promoting a formal witness handoff to PROVEN_RUNTIME strictly requires runtime witness reproduction and valid preconditions. -/
theorem witness_handoff_requires_runtime_replay_for_proven_runtime
    (w : WitnessHandoffInput)
    (h : evaluateWitnessHandoff w = EpistemicState.provenRuntime) :
    w.runtimeWitnessReproduced = true ∧ w.preconditionsValid = true := by
  unfold evaluateWitnessHandoff at h
  cases hr : w.runtimeWitnessReproduced <;>
  cases hp : w.preconditionsValid <;>
  cases hs : w.staticCounterexampleValid <;>
  simp_all

/-- Theorem 16: Dynamic runtime tests executed in an unfaithful substitute runtime (e.g., plain Node.js `undici` instead of `workerd`) NEVER promote to PROVEN_RUNTIME. -/
theorem substitute_runtime_never_proven_runtime
    (x : VerifierGateInput)
    (hc : x.vClass = VerifierClass.dynamicRuntimePbt)
    (hUnfaithful : x.runtimeEnvironmentFaithful = false) :
    deriveVerifierEpistemic x ≠ EpistemicState.provenRuntime := by
  unfold deriveVerifierEpistemic
  cases x.outcome <;> simp [hc, hUnfaithful]
  all_goals
    split <;> try simp
    split <;> simp

end RFCHunt.EvidenceVerifier
