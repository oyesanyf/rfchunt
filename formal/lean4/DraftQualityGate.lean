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
# DraftQualityGate: Machine-Checked HackerOne & Draft-Only HITL Quality Gate

Formalizes RFCHunt's pre-staging and pre-portal-sync draft quality gate (`R9`)
as decidable Lean 4 structures, predicates, deterministic rejection reasons,
and machine-checked soundness theorems:

1. `inScopeEligible`: Requires an eligible structured-scope match and rejects
   explicitly out-of-scope targets fail-closed.
2. `epistemicHonest`: Enforces the epistemic PoE cap (`staticAst` and
   `staticFormal` can never claim `PROVEN_RUNTIME` or `poeLevel ≥ 3`;
   `runtimeExploit` requires an executed runtime boundary test and `poeLevel ≤ 3`).
3. `nonNoiseSource`: Rejects Markdown/documentation files and docstring/comment-only
   findings.
4. `substantiatedBoundary`: Rejects proof-oracle-refuted findings and hardcoded
   URL / parameterized JSON false positives, and requires independent
   corroboration (multi-engine, candidate-backed Z3 SAT witness, or runtime
   boundary test).
5. `attachmentAndHitlCompliant`: Enforces strict Draft-Only HITL
   (`autoSubmitForbidden = true`, `submissionAllowed = false`), verification
   archive presence & body enumeration when required, and non-duplication.

Zero `sorry`, zero custom axioms, compatible with `lake build`, `runLinter`,
`axioms`, `module-system`, and `kernel-check`.
-/

namespace DraftQualityGate

/-- Verification basis claimed or established for a candidate finding. -/
inductive VerificationKind where
  | staticAst
  | staticFormal
  | runtimeExploit
  deriving DecidableEq, Repr

/-- Complete decidable record of draft quality & HITL facts evaluated by Lean 4. -/
structure DraftCandidate where
  matchedStructuredScope : Bool
  eligibleForSubmission : Bool
  explicitlyOutOfScope : Bool
  verificationKind : VerificationKind
  claimedPoeLevel : Nat
  claimsProvenRuntime : Bool
  isDocOrMarkdown : Bool
  isDocstringOrComment : Bool
  proofOracleRefuted : Bool
  isHardcodedUrlParameterizedFp : Bool
  hasMultiEngineCorroboration : Bool
  hasZ3SatWitness : Bool
  hasRuntimeBoundaryTest : Bool
  autoSubmitForbidden : Bool
  submissionAllowed : Bool
  requiresArchive : Bool
  archivePresent : Bool
  archiveReferencedInBody : Bool
  isDuplicateIntent : Bool
  deriving DecidableEq, Repr

/-- Gate 1: Target must match an eligible structured scope and not be explicitly out-of-scope. -/
def inScopeEligible (d : DraftCandidate) : Bool :=
  d.matchedStructuredScope && d.eligibleForSubmission && !d.explicitlyOutOfScope

/-- Gate 2: Claimed PoE level and runtime status must stay within the verification kind's epistemic cap. -/
def epistemicHonest (d : DraftCandidate) : Bool :=
  match d.verificationKind with
  | .staticAst => !d.claimsProvenRuntime && decide (d.claimedPoeLevel ≤ 2)
  | .staticFormal => !d.claimsProvenRuntime && decide (d.claimedPoeLevel ≤ 2)
  | .runtimeExploit => d.hasRuntimeBoundaryTest && decide (d.claimedPoeLevel ≤ 3)

/-- Gate 3: Rejects documentation/Markdown files and docstring/comment-only lines. -/
def nonNoiseSource (d : DraftCandidate) : Bool :=
  !d.isDocOrMarkdown && !d.isDocstringOrComment

/-- Gate 4: Rejects refuted or hardcoded-URL parameterized FPs and requires independent corroboration. -/
def substantiatedBoundary (d : DraftCandidate) : Bool :=
  !d.proofOracleRefuted &&
  !d.isHardcodedUrlParameterizedFp &&
  (d.hasMultiEngineCorroboration || d.hasZ3SatWitness || d.hasRuntimeBoundaryTest)

/-- Gate 5: Enforces Draft-Only HITL, verification archive completeness, and cross-cycle deduplication. -/
def attachmentAndHitlCompliant (d : DraftCandidate) : Bool :=
  d.autoSubmitForbidden &&
  !d.submissionAllowed &&
  (!d.requiresArchive || (d.archivePresent && d.archiveReferencedInBody)) &&
  !d.isDuplicateIntent

/-- Master decidable draft quality gate combining all five invariants fail-closed. -/
def evaluateDraftGate (d : DraftCandidate) : Bool :=
  inScopeEligible d &&
  epistemicHonest d &&
  nonNoiseSource d &&
  substantiatedBoundary d &&
  attachmentAndHitlCompliant d

/-- Deterministic, ordered diagnostic rejection codes for any candidate failing the gate. -/
def gateRejectionReasons (d : DraftCandidate) : List String :=
  let r1 := if !d.matchedStructuredScope then ["unmatched_structured_scope"] else []
  let r2 := if !d.eligibleForSubmission then ["ineligible_for_submission"] else []
  let r3 := if d.explicitlyOutOfScope then ["explicitly_out_of_scope"] else []
  let r4 :=
    match d.verificationKind with
    | .staticAst | .staticFormal =>
      (if d.claimsProvenRuntime then ["static_claim_marked_proven_runtime"] else []) ++
      (if !decide (d.claimedPoeLevel ≤ 2) then ["static_claim_poe_level_exceeds_2"] else [])
    | .runtimeExploit =>
      (if !d.hasRuntimeBoundaryTest then ["runtime_claim_missing_boundary_test"] else []) ++
      (if !decide (d.claimedPoeLevel ≤ 3) then ["runtime_claim_poe_level_exceeds_3"] else [])
  let r5 := if d.isDocOrMarkdown then ["noise_doc_or_markdown"] else []
  let r6 := if d.isDocstringOrComment then ["noise_docstring_or_comment"] else []
  let r7 := if d.proofOracleRefuted then ["proof_oracle_refuted"] else []
  let r8 := if d.isHardcodedUrlParameterizedFp then ["hardcoded_url_parameterized_fp"] else []
  let r9 :=
    if !(d.hasMultiEngineCorroboration || d.hasZ3SatWitness || d.hasRuntimeBoundaryTest)
    then ["missing_substantiation_corroboration"]
    else []
  let r10 := if !d.autoSubmitForbidden then ["hitl_auto_submit_not_forbidden"] else []
  let r11 := if d.submissionAllowed then ["hitl_submission_allowed_forbidden"] else []
  let r12 := if d.requiresArchive && !d.archivePresent then ["missing_verification_archive"] else []
  let r13 :=
    if d.requiresArchive && !d.archiveReferencedInBody
    then ["verification_archive_not_referenced_in_body"]
    else []
  let r14 := if d.isDuplicateIntent then ["duplicate_intent"] else []
  r1 ++ r2 ++ r3 ++ r4 ++ r5 ++ r6 ++ r7 ++ r8 ++ r9 ++ r10 ++ r11 ++ r12 ++ r13 ++ r14

/-- Master soundness theorem: passing `evaluateDraftGate` entails all five gate predicates. -/
theorem draft_gate_sound (d : DraftCandidate)
    (h : evaluateDraftGate d = true) :
    inScopeEligible d = true ∧
    epistemicHonest d = true ∧
    nonNoiseSource d = true ∧
    substantiatedBoundary d = true ∧
    attachmentAndHitlCompliant d = true := by
  unfold evaluateDraftGate at h
  simp only [Bool.and_eq_true] at h
  rcases h with ⟨⟨⟨⟨hScope, hEp⟩, hNoise⟩, hSub⟩, hHitl⟩
  exact ⟨hScope, hEp, hNoise, hSub, hHitl⟩

/-- Static AST verification can never claim `PROVEN_RUNTIME` or a PoE level above 2. -/
theorem static_ast_cannot_claim_runtime (d : DraftCandidate)
    (h : evaluateDraftGate d = true)
    (hKind : d.verificationKind = .staticAst) :
    d.claimsProvenRuntime = false ∧ d.claimedPoeLevel ≤ 2 := by
  have hEp : epistemicHonest d = true := (draft_gate_sound d h).2.1
  unfold epistemicHonest at hEp
  rw [hKind] at hEp
  simp only [Bool.and_eq_true, Bool.not_eq_true', decide_eq_true_eq] at hEp
  exact hEp

/-- Every approved draft strictly enforces Draft-Only HITL (`autoSubmitForbidden = true`, `submissionAllowed = false`). -/
theorem draft_gate_requires_hitl (d : DraftCandidate)
    (h : evaluateDraftGate d = true) :
    d.autoSubmitForbidden = true ∧ d.submissionAllowed = false := by
  have hHitl : attachmentAndHitlCompliant d = true := (draft_gate_sound d h).2.2.2.2
  unfold attachmentAndHitlCompliant at hHitl
  simp only [Bool.and_eq_true, Bool.not_eq_true'] at hHitl
  exact ⟨hHitl.1.1.1, hHitl.1.1.2⟩

/-- Every approved draft is in an eligible structured scope and free of doc/comment noise. -/
theorem draft_gate_blocks_noise_and_oos (d : DraftCandidate)
    (h : evaluateDraftGate d = true) :
    d.matchedStructuredScope = true ∧
    d.eligibleForSubmission = true ∧
    d.explicitlyOutOfScope = false ∧
    d.isDocOrMarkdown = false ∧
    d.isDocstringOrComment = false := by
  have hSound := draft_gate_sound d h
  have hScope := hSound.1
  have hNoise := hSound.2.2.1
  unfold inScopeEligible at hScope
  unfold nonNoiseSource at hNoise
  simp only [Bool.and_eq_true, Bool.not_eq_true'] at hScope hNoise
  exact ⟨hScope.1.1, hScope.1.2, hScope.2, hNoise.1, hNoise.2⟩

end DraftQualityGate
