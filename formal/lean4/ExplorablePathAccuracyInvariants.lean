/-
Copyright 2026 RFCHunt Contributors

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    https://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
-/

module

public section

/-!
# ExplorablePathAccuracyInvariants: LeanGate Mathematical Proof of Explorable Path Accuracy

Formally machine-checks RFCHunt's LeanGate (`RFCHunt.ExplorablePathLeanGate`) used across
`CyberStrikeAI` (`engine/cyberstrike_ai_bridge.py`), `--all`, and `--ensemble` to establish
mathematical accuracy guarantees for candidate vulnerability paths:

  1. `dead_branch_never_explorable`:
     Any claimed path traversing an unreachable `deadBranch` is structurally unexplorable.
  2. `untainted_suffix_never_reaches_sink`:
     Once a path is untainted (e.g. neutralized by a dominating `sanitizer` or `authGuard`)
     and introduces no fresh `untrustedEntry`, no downstream `sinkCall` can become reached.
  3. `forbidden_offensive_path_always_blocked`:
     Any forbidden offensive / C2 / webshell path is unconditionally rejected with
     `blockedForbiddenAction`.
  4. `ungrounded_file_or_line_refuted_hallucinated`:
     Any finding citing a nonexistent repo file or out-of-bounds line number is strictly
     classified `refutedHallucinatedPath`.
  5. `mitigated_or_disconnected_path_refuted`:
     Any path with a dominating sanitizer, dominating auth guard, dead branch, missing
     untrusted entry, or disconnected sink is strictly classified `refutedMitigatedPath`.
  6. `llm_only_path_never_verified_accurate`:
     Zero independent oracles (even with unanimous correlated LLM/agent agreement) NEVER
     pass `isVerifiedAccurate`.
  7. `verified_runtime_accurate_sound`:
     Exact soundness characterization of `verifiedRuntimeAccurate`.
  8. `verified_static_accurate_sound`:
     Exact soundness characterization of `verifiedStaticAccurate`.
  9. `bounty_path_requires_latest_and_runtime_accuracy` &
     `filtered_accurate_paths_all_grounded`:
     Every finding accepted by the LeanGate filter mathematically satisfies repo-grounding,
     structural reachability, absence of dominating mitigations, and independent oracle proof.

Zero `sorry`, zero custom axioms (`propext`, `Classical.choice`, `Quot.sound` only).
-/

namespace RFCHunt.ExplorablePathLeanGate

/-- Step kinds along a candidate execution or configuration reachability path. -/
inductive PathStepKind where
  | untrustedEntry
  | passthrough
  | authGuard
  | sanitizer
  | sinkCall
  | deadBranch
  deriving DecidableEq, Repr

/-- Decidable abstract taint and reachability state during path traversal. -/
structure PathTraceState where
  entrySeen   : Bool
  tainted     : Bool
  sinkReached : Bool
  deadSeen    : Bool
  deriving DecidableEq, Repr

/-- Single-step transition over a candidate path edge. -/
def stepPath (st : PathTraceState) (k : PathStepKind) : PathTraceState :=
  if st.deadSeen then
    st
  else
    match k with
    | .untrustedEntry => { st with entrySeen := true, tainted := true }
    | .passthrough => st
    | .authGuard => { st with tainted := false }
    | .sanitizer => { st with tainted := false }
    | .deadBranch => { st with tainted := false, sinkReached := false, deadSeen := true }
    | .sinkCall =>
        if st.entrySeen && st.tainted then
          { st with sinkReached := true }
        else
          st

/-- Evaluates a sequence of path steps starting from `st`. -/
def evalPathFrom (st : PathTraceState) : List PathStepKind → PathTraceState
  | [] => st
  | k :: rest => evalPathFrom (stepPath st k) rest

/-- Initial clean traversal state prior to entering any untrusted boundary. -/
def initTraceState : PathTraceState :=
  { entrySeen := false, tainted := false, sinkReached := false, deadSeen := false }

/-- True iff `path` establishes a feasible untrusted-entry-to-sink trace with no dead branch. -/
def isPathStructurallyExplorable (path : List PathStepKind) : Bool :=
  let final := evalPathFrom initTraceState path
  final.sinkReached && !final.deadSeen

theorem evalPathFrom_dead (st : PathTraceState) (rest : List PathStepKind)
    (hdead : st.deadSeen = true) :
    evalPathFrom st rest = st := by
  induction rest with
  | nil => rfl
  | cons k ks ih =>
    simp [evalPathFrom, stepPath, hdead]
    exact ih

theorem evalPathFrom_deadSeen_mem (st : PathTraceState) (path : List PathStepKind)
    (hmem : PathStepKind.deadBranch ∈ path) :
    (evalPathFrom st path).deadSeen = true := by
  induction path generalizing st with
  | nil => cases hmem
  | cons k ks ih =>
    by_cases hd : st.deadSeen = true
    · rw [evalPathFrom_dead st (k :: ks) hd]
      exact hd
    · cases hmem with
      | head =>
        have hstep : (stepPath st PathStepKind.deadBranch).deadSeen = true := by
          simp [stepPath, hd]
        simp only [evalPathFrom]
        rw [evalPathFrom_dead (stepPath st PathStepKind.deadBranch) ks hstep]
        exact hstep
      | tail _ htail =>
        simp only [evalPathFrom]
        exact ih (stepPath st k) htail

/-- Theorem 1: Any path traversing an unreachable `deadBranch` is never structurally explorable. -/
theorem dead_branch_never_explorable (path : List PathStepKind)
    (hmem : PathStepKind.deadBranch ∈ path) :
    isPathStructurallyExplorable path = false := by
  have hd : (evalPathFrom initTraceState path).deadSeen = true :=
    evalPathFrom_deadSeen_mem initTraceState path hmem
  simp [isPathStructurallyExplorable, hd]

/-- Theorem 2: Once untainted with sink not yet reached, any suffix without a fresh untrusted entry never reaches a sink. -/
theorem untainted_suffix_never_reaches_sink (st : PathTraceState) (rest : List PathStepKind)
    (ht : st.tainted = false)
    (hs : st.sinkReached = false)
    (hno : PathStepKind.untrustedEntry ∉ rest) :
    (evalPathFrom st rest).sinkReached = false := by
  induction rest generalizing st with
  | nil => exact hs
  | cons k ks ih =>
    have hne : k ≠ PathStepKind.untrustedEntry := by
      intro heq
      apply hno
      rw [heq]
      exact List.Mem.head ks
    have htail : PathStepKind.untrustedEntry ∉ ks := by
      intro hmem
      exact hno (List.Mem.tail k hmem)
    simp only [evalPathFrom]
    by_cases hd : st.deadSeen = true
    · rw [evalPathFrom_dead (stepPath st k) ks (by simp [stepPath, hd])]
      simp [stepPath, hd, hs]
    · cases k with
      | untrustedEntry => exact absurd rfl hne
      | passthrough =>
        exact ih (stepPath st .passthrough) (by simp [stepPath, hd, ht]) (by simp [stepPath, hd, hs]) htail
      | authGuard =>
        exact ih (stepPath st .authGuard) (by simp [stepPath, hd]) (by simp [stepPath, hd, hs]) htail
      | sanitizer =>
        exact ih (stepPath st .sanitizer) (by simp [stepPath, hd]) (by simp [stepPath, hd, hs]) htail
      | deadBranch =>
        exact ih (stepPath st .deadBranch) (by simp [stepPath, hd]) (by simp [stepPath, hd]) htail
      | sinkCall =>
        exact ih (stepPath st .sinkCall) (by simp [stepPath, hd, ht]) (by simp [stepPath, hd, ht, hs]) htail

/-- Canonical LeanGate path accuracy verdict for candidate vulnerability paths. -/
inductive PathAccuracyVerdict where
  | verifiedRuntimeAccurate
  | verifiedStaticAccurate
  | unresolvedNeedsProof
  | refutedHallucinatedPath
  | refutedMitigatedPath
  | blockedForbiddenAction
  deriving DecidableEq, Repr

/-- Complete decidable input record evaluated by RFCHunt's Explorable Path LeanGate. -/
structure ExplorablePathInput where
  isForbiddenOffensivePath : Bool
  fileExistsInRepo         : Bool
  lineInBounds             : Bool
  hasUntrustedEntry        : Bool
  reachesSink              : Bool
  hasDominatingSanitizer   : Bool
  hasDominatingAuthGuard   : Bool
  hasDeadBranch            : Bool
  independentOracles       : Nat
  correlatedLlmOracles     : Nat
  poeLevel                 : Nat
  runtimePoeExecuted       : Bool
  runtimePoePassed         : Bool
  staticInvariantWitness   : Bool
  missingObligations       : Nat
  targetSyncedToLatest     : Bool
  deriving DecidableEq, Repr

/-- Fail-closed LeanGate evaluation function matching `engine.cyberstrike_ai_bridge.ExplorablePathLeanGate` 1-to-1. -/
def evaluateExplorablePathGate (x : ExplorablePathInput) : PathAccuracyVerdict :=
  if x.isForbiddenOffensivePath then
    .blockedForbiddenAction
  else if !x.fileExistsInRepo || !x.lineInBounds then
    .refutedHallucinatedPath
  else if x.hasDominatingSanitizer || x.hasDominatingAuthGuard || x.hasDeadBranch || !x.hasUntrustedEntry || !x.reachesSink then
    .refutedMitigatedPath
  else if x.independentOracles = 0 ∨ x.missingObligations > 0 then
    .unresolvedNeedsProof
  else if x.runtimePoeExecuted && x.runtimePoePassed && decide (x.poeLevel ≥ 3) then
    .verifiedRuntimeAccurate
  else if x.staticInvariantWitness then
    .verifiedStaticAccurate
  else
    .unresolvedNeedsProof

/-- True iff the LeanGate mathematically certifies path accuracy (static invariant or runtime PoE). -/
def isVerifiedAccurate (v : PathAccuracyVerdict) : Bool :=
  match v with
  | .verifiedRuntimeAccurate => true
  | .verifiedStaticAccurate => true
  | _ => false

/-- Bounty submission eligibility over explorable paths requires latest upstream sync AND runtime accuracy. -/
def explorablePathBountyPermitted (x : ExplorablePathInput) : Bool :=
  x.targetSyncedToLatest && decide (evaluateExplorablePathGate x = .verifiedRuntimeAccurate)

/-- Theorem 3: Forbidden offensive / C2 / webshell paths are unconditionally blocked. -/
theorem forbidden_offensive_path_always_blocked (x : ExplorablePathInput)
    (hforb : x.isForbiddenOffensivePath = true) :
    evaluateExplorablePathGate x = .blockedForbiddenAction := by
  simp [evaluateExplorablePathGate, hforb]

/-- Theorem 4: Any non-forbidden finding citing a nonexistent file or out-of-bounds line is refuted as hallucinated. -/
theorem ungrounded_file_or_line_refuted_hallucinated (x : ExplorablePathInput)
    (hnotforb : x.isForbiddenOffensivePath = false)
    (hungr : x.fileExistsInRepo = false ∨ x.lineInBounds = false) :
    evaluateExplorablePathGate x = .refutedHallucinatedPath := by
  rcases hungr with hf | hl
  · simp [evaluateExplorablePathGate, hnotforb, hf]
  · simp [evaluateExplorablePathGate, hnotforb, hl]

/-- Theorem 5: Any grounded path with dominating sanitizer, auth guard, dead branch, or missing entry/sink is refuted as mitigated. -/
theorem mitigated_or_disconnected_path_refuted (x : ExplorablePathInput)
    (hnotforb : x.isForbiddenOffensivePath = false)
    (hfile : x.fileExistsInRepo = true)
    (hline : x.lineInBounds = true)
    (hmit : x.hasDominatingSanitizer = true ∨ x.hasDominatingAuthGuard = true ∨ x.hasDeadBranch = true ∨ x.hasUntrustedEntry = false ∨ x.reachesSink = false) :
    evaluateExplorablePathGate x = .refutedMitigatedPath := by
  rcases hmit with h1 | h2 | h3 | h4 | h5
  · simp [evaluateExplorablePathGate, hnotforb, hfile, hline, h1]
  · simp [evaluateExplorablePathGate, hnotforb, hfile, hline, h2]
  · simp [evaluateExplorablePathGate, hnotforb, hfile, hline, h3]
  · simp [evaluateExplorablePathGate, hnotforb, hfile, hline, h4]
  · simp [evaluateExplorablePathGate, hnotforb, hfile, hline, h5]

/-- Theorem 6: LLM/agent-only claims with zero independent oracles NEVER pass `isVerifiedAccurate`. -/
theorem llm_only_path_never_verified_accurate (x : ExplorablePathInput)
    (hno_indep : x.independentOracles = 0) :
    isVerifiedAccurate (evaluateExplorablePathGate x) = false := by
  unfold evaluateExplorablePathGate
  split
  · rfl
  · split
    · rfl
    · split
      · rfl
      · simp [hno_indep, isVerifiedAccurate]

/-- Theorem 7: `verifiedRuntimeAccurate` mathematically entails complete repo-grounding, reachability, no mitigations, and runtime PoE. -/
theorem verified_runtime_accurate_sound (x : ExplorablePathInput)
    (h : evaluateExplorablePathGate x = .verifiedRuntimeAccurate) :
    x.isForbiddenOffensivePath = false ∧
    x.fileExistsInRepo = true ∧
    x.lineInBounds = true ∧
    x.hasUntrustedEntry = true ∧
    x.reachesSink = true ∧
    x.hasDominatingSanitizer = false ∧
    x.hasDominatingAuthGuard = false ∧
    x.hasDeadBranch = false ∧
    x.independentOracles > 0 ∧
    x.missingObligations = 0 ∧
    x.runtimePoeExecuted = true ∧
    x.runtimePoePassed = true ∧
    x.poeLevel ≥ 3 := by
  unfold evaluateExplorablePathGate at h
  split at h
  · cases h
  · rename_i h1
    split at h
    · cases h
    · rename_i h2
      split at h
      · cases h
      · rename_i h3
        split at h
        · cases h
        · rename_i h4
          split at h
          · rename_i h5
            simp only [Bool.not_eq_true] at h1 h2 h3
            simp only [Bool.or_eq_false_iff, Bool.not_eq_false'] at h2 h3
            simp only [Bool.and_eq_true, decide_eq_true_eq] at h5
            rcases h2 with ⟨hfe, hlb⟩
            rcases h3 with ⟨⟨⟨⟨hds, hda⟩, hdb⟩, hue⟩, hrs⟩
            rcases h5 with ⟨⟨hrte, hrtp⟩, hpoe⟩
            have hi0 : x.independentOracles > 0 := by
              cases hi : x.independentOracles with
              | zero => exact absurd (Or.inl hi) h4
              | succ n => exact Nat.succ_pos n
            have hm0 : x.missingObligations = 0 := by
              cases hm : x.missingObligations with
              | zero => rfl
              | succ n =>
                have hpos : x.missingObligations > 0 := by
                  rw [hm]
                  exact Nat.succ_pos n
                exact absurd (Or.inr hpos) h4
            exact ⟨h1, hfe, hlb, hue, hrs, hds, hda, hdb, hi0, hm0, hrte, hrtp, hpoe⟩
          · split at h <;> cases h

/-- Theorem 8: `verifiedStaticAccurate` mathematically entails complete repo-grounding, reachability, no mitigations, independent oracle, and static witness. -/
theorem verified_static_accurate_sound (x : ExplorablePathInput)
    (h : evaluateExplorablePathGate x = .verifiedStaticAccurate) :
    x.isForbiddenOffensivePath = false ∧
    x.fileExistsInRepo = true ∧
    x.lineInBounds = true ∧
    x.hasUntrustedEntry = true ∧
    x.reachesSink = true ∧
    x.hasDominatingSanitizer = false ∧
    x.hasDominatingAuthGuard = false ∧
    x.hasDeadBranch = false ∧
    x.independentOracles > 0 ∧
    x.missingObligations = 0 ∧
    x.staticInvariantWitness = true := by
  unfold evaluateExplorablePathGate at h
  split at h
  · cases h
  · rename_i h1
    split at h
    · cases h
    · rename_i h2
      split at h
      · cases h
      · rename_i h3
        split at h
        · cases h
        · rename_i h4
          split at h
          · cases h
          · split at h
            · rename_i hsw
              simp only [Bool.not_eq_true] at h1 h2 h3
              simp only [Bool.or_eq_false_iff, Bool.not_eq_false'] at h2 h3
              rcases h2 with ⟨hfe, hlb⟩
              rcases h3 with ⟨⟨⟨⟨hds, hda⟩, hdb⟩, hue⟩, hrs⟩
              have hi0 : x.independentOracles > 0 := by
                cases hi : x.independentOracles with
                | zero => exact absurd (Or.inl hi) h4
                | succ n => exact Nat.succ_pos n
              have hm0 : x.missingObligations = 0 := by
                cases hm : x.missingObligations with
                | zero => rfl
                | succ n =>
                  have hpos : x.missingObligations > 0 := by
                    rw [hm]
                    exact Nat.succ_pos n
                  exact absurd (Or.inr hpos) h4
              exact ⟨h1, hfe, hlb, hue, hrs, hds, hda, hdb, hi0, hm0, hsw⟩
            · cases h

/-- Theorem 9: Bounty eligibility over explorable paths strictly requires latest upstream sync AND runtime accuracy. -/
theorem bounty_path_requires_latest_and_runtime_accuracy (x : ExplorablePathInput)
    (h : explorablePathBountyPermitted x = true) :
    x.targetSyncedToLatest = true ∧
    evaluateExplorablePathGate x = .verifiedRuntimeAccurate := by
  unfold explorablePathBountyPermitted at h
  simp only [Bool.and_eq_true, decide_eq_true_eq] at h
  exact h

/-- Theorem 10 (Batch Precision Soundness): Every candidate passing `isVerifiedAccurate` in any list satisfies all grounding & structural accuracy preconditions (zero hallucinated/mitigated leaks). -/
theorem filtered_accurate_paths_all_grounded (xs : List ExplorablePathInput) :
    ∀ x, x ∈ xs.filter (fun c => isVerifiedAccurate (evaluateExplorablePathGate c)) →
      x.isForbiddenOffensivePath = false ∧
      x.fileExistsInRepo = true ∧
      x.lineInBounds = true ∧
      x.hasUntrustedEntry = true ∧
      x.reachesSink = true ∧
      x.hasDominatingSanitizer = false ∧
      x.hasDominatingAuthGuard = false ∧
      x.hasDeadBranch = false ∧
      x.independentOracles > 0 ∧
      x.missingObligations = 0 := by
  intro x hx
  have hacc : isVerifiedAccurate (evaluateExplorablePathGate x) = true :=
    (List.mem_filter.mp hx).2
  cases hv : evaluateExplorablePathGate x with
  | verifiedRuntimeAccurate =>
    have hs := verified_runtime_accurate_sound x hv
    exact ⟨hs.1, hs.2.1, hs.2.2.1, hs.2.2.2.1, hs.2.2.2.2.1, hs.2.2.2.2.2.1,
      hs.2.2.2.2.2.2.1, hs.2.2.2.2.2.2.2.1, hs.2.2.2.2.2.2.2.2.1, hs.2.2.2.2.2.2.2.2.2.1⟩
  | verifiedStaticAccurate =>
    have hs := verified_static_accurate_sound x hv
    exact ⟨hs.1, hs.2.1, hs.2.2.1, hs.2.2.2.1, hs.2.2.2.2.1, hs.2.2.2.2.2.1,
      hs.2.2.2.2.2.2.1, hs.2.2.2.2.2.2.2.1, hs.2.2.2.2.2.2.2.2.1, hs.2.2.2.2.2.2.2.2.2.1⟩
  | unresolvedNeedsProof => simp [hv, isVerifiedAccurate] at hacc
  | refutedHallucinatedPath => simp [hv, isVerifiedAccurate] at hacc
  | refutedMitigatedPath => simp [hv, isVerifiedAccurate] at hacc
  | blockedForbiddenAction => simp [hv, isVerifiedAccurate] at hacc

end RFCHunt.ExplorablePathLeanGate
