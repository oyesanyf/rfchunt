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
4. `substantiatedBoundary`: Rejects proof-oracle-refuted findings, hardcoded
   URL / parameterized JSON false positives, hardcoded-constant sink
   arguments, and raw scanner/escalation narratives, and requires verified
   untrusted-input taint reachability plus a reproduced runtime boundary PoC
   (`hasMultiEngineCorroboration`, `hasZ3SatWitness`, and `hasDeepAuditEvidence`
   without reproduced runtime execution are never sufficient).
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
  hasDeepAuditEvidence : Bool := false
  hasUntrustedTaintReachability : Bool := false
  usesHardcodedConstantOnly : Bool := false
  isRawEscalationNarrative : Bool := false
  hasReproducedRuntimePoc : Bool := false
  isDeprecatedSdkOrAsset : Bool := false
  isHelperStringOnlyNoDeployedSink : Bool := false
  isUnchainedOpenRedirect : Bool := false
  isOfflineOutboundPathRewriteOnly : Bool := false
  isProgramTestingFreezeActive : Bool := false
  targetSyncedToLatestUpstream : Bool := true
  programSchemaParsed : Bool := true
  violatesProgramSchemaRule : Bool := false
  autoSubmitForbidden : Bool
  submissionAllowed : Bool
  requiresArchive : Bool
  archivePresent : Bool
  archiveReferencedInBody : Bool
  isDuplicateIntent : Bool
  requiresSelfHostedInstanceEvidence : Bool := false
  hasSelfHostedInstanceEvidence : Bool := true
  requiresAiUsageDisclosure : Bool := false
  hasAiUsageDisclosure : Bool := true
  runtimeEnvironmentFaithful : Bool := true
  requiresDeveloperPolicyMisconfig : Bool := false
  deriving DecidableEq, Repr

/-- Gate 1: Target must match an eligible structured scope, not be explicitly out-of-scope or deprecated, not be in an active testing freeze, be synced to latest upstream, and comply with a parsed ProgramScopeSchema. -/
def inScopeEligible (d : DraftCandidate) : Bool :=
  d.matchedStructuredScope &&
  d.eligibleForSubmission &&
  !d.explicitlyOutOfScope &&
  !d.isDeprecatedSdkOrAsset &&
  !d.isProgramTestingFreezeActive &&
  d.targetSyncedToLatestUpstream &&
  d.programSchemaParsed &&
  !d.violatesProgramSchemaRule

/-- Gate 2: Claimed PoE level and runtime status must stay within the verification kind's epistemic cap. -/
def epistemicHonest (d : DraftCandidate) : Bool :=
  match d.verificationKind with
  | .staticAst => !d.claimsProvenRuntime && decide (d.claimedPoeLevel ≤ 2)
  | .staticFormal => !d.claimsProvenRuntime && decide (d.claimedPoeLevel ≤ 2)
  | .runtimeExploit => d.hasRuntimeBoundaryTest && d.runtimeEnvironmentFaithful && decide (d.claimedPoeLevel ≤ 3)

/-- Gate 3: Rejects documentation/Markdown files and docstring/comment-only lines. -/
def nonNoiseSource (d : DraftCandidate) : Bool :=
  !d.isDocOrMarkdown && !d.isDocstringOrComment

/-- Gate 4: Rejects refuted, hardcoded-URL, hardcoded-constant, raw escalation, helper-string-only, unchained open-redirect, offline outbound-path-rewrite, unfaithful substitute-runtime, and developer-policy-misconfig-only FPs, and requires untrusted taint reachability plus a reproduced runtime PoC. -/
def substantiatedBoundary (d : DraftCandidate) : Bool :=
  !d.proofOracleRefuted &&
  !d.isHardcodedUrlParameterizedFp &&
  !d.usesHardcodedConstantOnly &&
  !d.isRawEscalationNarrative &&
  !d.isHelperStringOnlyNoDeployedSink &&
  !d.isUnchainedOpenRedirect &&
  !d.isOfflineOutboundPathRewriteOnly &&
  d.hasUntrustedTaintReachability &&
  d.hasRuntimeBoundaryTest &&
  d.hasReproducedRuntimePoc &&
  d.runtimeEnvironmentFaithful &&
  !d.requiresDeveloperPolicyMisconfig

/-- Gate 5b: Enforces mandatory program-specific evidence & disclosure rules (e.g., self-managed GitLab instance logs/screenshots and OKG AI-usage disclosure). -/
def policyEvidenceCompliant (d : DraftCandidate) : Bool :=
  (!d.requiresSelfHostedInstanceEvidence || d.hasSelfHostedInstanceEvidence) &&
  (!d.requiresAiUsageDisclosure || d.hasAiUsageDisclosure)

/-- Gate 5: Enforces Draft-Only HITL, verification archive completeness, cross-cycle deduplication, and mandatory policy evidence/disclosure rules. -/
def attachmentAndHitlCompliant (d : DraftCandidate) : Bool :=
  d.autoSubmitForbidden &&
  !d.submissionAllowed &&
  (!d.requiresArchive || (d.archivePresent && d.archiveReferencedInBody)) &&
  !d.isDuplicateIntent &&
  policyEvidenceCompliant d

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
  let r3a := if d.isDeprecatedSdkOrAsset then ["deprecated_sdk_or_asset"] else []
  let r3b := if d.isProgramTestingFreezeActive then ["program_testing_freeze_active"] else []
  let r3c := if !d.targetSyncedToLatestUpstream then ["stale_checkout_not_synced_to_latest"] else []
  let r3d := if !d.programSchemaParsed then ["missing_program_scope_schema"] else []
  let r3e := if d.violatesProgramSchemaRule then ["violates_program_scope_schema_rule"] else []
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
  let r8a := if d.usesHardcodedConstantOnly then ["hardcoded_constant_sink"] else []
  let r8b := if d.isRawEscalationNarrative then ["raw_escalation_narrative"] else []
  let r8c := if !d.hasUntrustedTaintReachability then ["missing_untrusted_taint_reachability"] else []
  let r8d := if d.isHelperStringOnlyNoDeployedSink then ["helper_returns_string_no_deployed_sink"] else []
  let r8e := if d.isUnchainedOpenRedirect then ["unchained_open_redirect_ineligible"] else []
  let r8f := if d.isOfflineOutboundPathRewriteOnly then ["offline_outbound_path_rewrite_no_live_authz_impact"] else []
  let r9 :=
    if !(d.hasRuntimeBoundaryTest || d.hasZ3SatWitness || d.hasDeepAuditEvidence)
    then ["static_only_missing_runtime_or_formal_proof"]
    else []
  let r9b :=
    if !(d.hasRuntimeBoundaryTest && d.hasReproducedRuntimePoc)
    then ["missing_reproduced_runtime_poc"]
    else []
  let r9c :=
    if !d.runtimeEnvironmentFaithful
    then ["unfaithful_substitute_runtime_harness"]
    else []
  let r9d :=
    if d.requiresDeveloperPolicyMisconfig
    then ["requires_developer_policy_misconfiguration"]
    else []
  let r10 := if !d.autoSubmitForbidden then ["hitl_auto_submit_not_forbidden"] else []
  let r11 := if d.submissionAllowed then ["hitl_submission_allowed_forbidden"] else []
  let r12 := if d.requiresArchive && !d.archivePresent then ["missing_verification_archive"] else []
  let r13 :=
    if d.requiresArchive && !d.archiveReferencedInBody
    then ["verification_archive_not_referenced_in_body"]
    else []
  let r14 := if d.isDuplicateIntent then ["duplicate_intent"] else []
  let r15 :=
    if d.requiresSelfHostedInstanceEvidence && !d.hasSelfHostedInstanceEvidence
    then ["missing_required_self_hosted_instance_evidence"]
    else []
  let r16 :=
    if d.requiresAiUsageDisclosure && !d.hasAiUsageDisclosure
    then ["missing_required_ai_usage_disclosure"]
    else []
  r1 ++ r2 ++ r3 ++ r3a ++ r3b ++ r3c ++ r3d ++ r3e ++ r4 ++ r5 ++ r6 ++ r7 ++ r8 ++ r8a ++ r8b ++ r8c ++ r8d ++ r8e ++ r8f ++ r9 ++ r9b ++ r9c ++ r9d ++ r10 ++ r11 ++ r12 ++ r13 ++ r14 ++ r15 ++ r16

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
  rcases hHitl with ⟨⟨⟨⟨hForbid, hSub⟩, _⟩, _⟩, _⟩
  exact ⟨hForbid, hSub⟩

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
  rcases hScope with ⟨⟨⟨⟨⟨⟨⟨hMatched, hElig⟩, hOos⟩, _⟩, _⟩, _⟩, _⟩, _⟩
  exact ⟨hMatched, hElig, hOos, hNoise.1, hNoise.2⟩

/-- Static AST multi-engine agreement alone cannot pass without runtime PoC and untrusted taint reachability. -/
theorem static_ast_multi_engine_alone_rejected (d : DraftCandidate)
    (_hKind : d.verificationKind = .staticAst)
    (_hMulti : d.hasMultiEngineCorroboration = true)
    (_hNoZ3 : d.hasZ3SatWitness = false)
    (hNoRt : d.hasRuntimeBoundaryTest = false)
    (_hNoDeep : d.hasDeepAuditEvidence = false) :
    evaluateDraftGate d = false := by
  unfold evaluateDraftGate substantiatedBoundary
  simp [hNoRt]

/-- Hardcoded-constant sink arguments are always rejected by the draft gate. -/
theorem hardcoded_constant_rejected (d : DraftCandidate)
    (hConst : d.usesHardcodedConstantOnly = true) :
    evaluateDraftGate d = false := by
  unfold evaluateDraftGate substantiatedBoundary
  simp [hConst]

/-- Raw scanner/escalation narratives are always rejected by the draft gate. -/
theorem raw_escalation_narrative_rejected (d : DraftCandidate)
    (hRaw : d.isRawEscalationNarrative = true) :
    evaluateDraftGate d = false := by
  unfold evaluateDraftGate substantiatedBoundary
  simp [hRaw]

/-- Candidates lacking untrusted external taint reachability are always rejected. -/
theorem missing_untrusted_taint_rejected (d : DraftCandidate)
    (hNoTaint : d.hasUntrustedTaintReachability = false) :
    evaluateDraftGate d = false := by
  unfold evaluateDraftGate substantiatedBoundary
  simp [hNoTaint]

/-- Static formal Z3 SAT or deep-audit evidence without a reproduced runtime PoC is rejected. -/
theorem missing_reproduced_runtime_poc_rejected (d : DraftCandidate)
    (hNoPoc : d.hasReproducedRuntimePoc = false) :
    evaluateDraftGate d = false := by
  unfold evaluateDraftGate substantiatedBoundary
  simp [hNoPoc]

/-- Every approved draft enforces R3 untrusted taint reachability, non-constant/non-narrative provenance, and reproduced runtime PoC. -/
theorem draft_gate_requires_r3_taint_and_runtime_poc (d : DraftCandidate)
    (h : evaluateDraftGate d = true) :
    d.usesHardcodedConstantOnly = false ∧
    d.isRawEscalationNarrative = false ∧
    d.hasUntrustedTaintReachability = true ∧
    d.hasRuntimeBoundaryTest = true ∧
    d.hasReproducedRuntimePoc = true := by
  have hSub : substantiatedBoundary d = true := (draft_gate_sound d h).2.2.2.1
  unfold substantiatedBoundary at hSub
  simp only [Bool.and_eq_true, Bool.not_eq_true'] at hSub
  rcases hSub with ⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨_, _⟩, hConst⟩, hRaw⟩, _⟩, _⟩, _⟩, hTaint⟩, hRt⟩, hPoc⟩, _⟩, _⟩
  exact ⟨hConst, hRaw, hTaint, hRt, hPoc⟩

/-- Deprecated or archived SDKs/assets (precedent: Shopify #4337770 PHP SDK) are always rejected. -/
theorem deprecated_sdk_rejected (d : DraftCandidate)
    (hDep : d.isDeprecatedSdkOrAsset = true) :
    evaluateDraftGate d = false := by
  unfold evaluateDraftGate inScopeEligible
  simp [hDep]

/-- Active program testing freezes (precedent: Manulife Year-End Testing Freeze) always reject drafts. -/
theorem program_testing_freeze_rejected (d : DraftCandidate)
    (hFrz : d.isProgramTestingFreezeActive = true) :
    evaluateDraftGate d = false := by
  unfold evaluateDraftGate inScopeEligible
  simp [hFrz]

/-- Stale checkouts not synced to latest upstream trunk/main (precedent: Automattic #4340692) are always rejected. -/
theorem stale_checkout_rejected (d : DraftCandidate)
    (hStale : d.targetSyncedToLatestUpstream = false) :
    evaluateDraftGate d = false := by
  unfold evaluateDraftGate inScopeEligible
  simp [hStale]

/-- Pure URL/string-constructor helpers without a deployed redirect/header sink (precedent: Shopify #4337770) are always rejected. -/
theorem helper_string_only_no_sink_rejected (d : DraftCandidate)
    (hHelper : d.isHelperStringOnlyNoDeployedSink = true) :
    evaluateDraftGate d = false := by
  unfold evaluateDraftGate substantiatedBoundary
  simp [hHelper]

/-- Unchained open redirects without verified chained impact (precedent: Shopify #4337770 Ineligible Issues) are always rejected. -/
theorem unchained_open_redirect_rejected (d : DraftCandidate)
    (hRedir : d.isUnchainedOpenRedirect = true) :
    evaluateDraftGate d = false := by
  unfold evaluateDraftGate substantiatedBoundary
  simp [hRedir]

/-- Offline outbound API path/URL rewrites using the caller's own credential without live server authorization bypass proof (precedent: Cloudflare #4337681 N/A) are always rejected. -/
theorem offline_outbound_path_rewrite_only_rejected (d : DraftCandidate)
    (hRewrite : d.isOfflineOutboundPathRewriteOnly = true) :
    evaluateDraftGate d = false := by
  unfold evaluateDraftGate substantiatedBoundary
  simp [hRewrite]

/-- Candidates evaluated without a parsed ProgramScopeSchema are always rejected fail-closed. -/
theorem missing_program_schema_rejected (d : DraftCandidate)
    (hMissing : d.programSchemaParsed = false) :
    evaluateDraftGate d = false := by
  unfold evaluateDraftGate inScopeEligible
  simp [hMissing]

/-- Candidates violating any acceptable-scope or excluded-issue rule from ProgramScopeSchema are always rejected. -/
theorem program_schema_violation_rejected (d : DraftCandidate)
    (hViol : d.violatesProgramSchemaRule = true) :
    evaluateDraftGate d = false := by
  unfold evaluateDraftGate inScopeEligible
  simp [hViol]

/-- Every approved draft requires a parsed ProgramScopeSchema with zero rule violations. -/
theorem draft_gate_requires_program_schema (d : DraftCandidate)
    (h : evaluateDraftGate d = true) :
    d.programSchemaParsed = true ∧ d.violatesProgramSchemaRule = false := by
  have hScope : inScopeEligible d = true := (draft_gate_sound d h).1
  unfold inScopeEligible at hScope
  simp only [Bool.and_eq_true, Bool.not_eq_true'] at hScope
  rcases hScope with ⟨⟨_, hParsed⟩, hNoViol⟩
  exact ⟨hParsed, hNoViol⟩

/-- Drafts lacking mandatory self-hosted installation evidence (e.g., GitLab self-managed instance logs/screenshots) are always rejected. -/
theorem missing_self_hosted_instance_evidence_rejected (d : DraftCandidate)
    (hReq : d.requiresSelfHostedInstanceEvidence = true)
    (hMissing : d.hasSelfHostedInstanceEvidence = false) :
    evaluateDraftGate d = false := by
  unfold evaluateDraftGate attachmentAndHitlCompliant policyEvidenceCompliant
  simp [hReq, hMissing]

/-- Drafts lacking mandatory AI-usage disclosure (e.g., OKG policy AI disclosure requirement) are always rejected. -/
theorem missing_ai_usage_disclosure_rejected (d : DraftCandidate)
    (hReq : d.requiresAiUsageDisclosure = true)
    (hMissing : d.hasAiUsageDisclosure = false) :
    evaluateDraftGate d = false := by
  unfold evaluateDraftGate attachmentAndHitlCompliant policyEvidenceCompliant
  simp [hReq, hMissing]

/-- Every approved draft satisfies all program-mandated self-hosted evidence and AI-disclosure constraints. -/
theorem draft_gate_requires_policy_evidence (d : DraftCandidate)
    (h : evaluateDraftGate d = true) :
    policyEvidenceCompliant d = true := by
  have hHitl : attachmentAndHitlCompliant d = true := (draft_gate_sound d h).2.2.2.2
  unfold attachmentAndHitlCompliant at hHitl
  simp only [Bool.and_eq_true] at hHitl
  exact hHitl.2

/-- Candidates tested in an unfaithful substitute runtime (precedent: Cloudflare #4337618 Node `undici` `redirect: "follow"` vs `workerd` `"manual"`) are always rejected. -/
theorem unfaithful_runtime_harness_rejected (d : DraftCandidate)
    (hUnfaithful : d.runtimeEnvironmentFaithful = false) :
    evaluateDraftGate d = false := by
  unfold evaluateDraftGate substantiatedBoundary
  simp [hUnfaithful]

/-- Candidates whose only fail-open path depends on developer-authored policy misconfiguration (e.g., mixed-case `deniedHosts` against lowercased WHATWG `url.hostname`) are always rejected from bounty drafting. -/
theorem developer_policy_misconfig_only_rejected (d : DraftCandidate)
    (hMisconfig : d.requiresDeveloperPolicyMisconfig = true) :
    evaluateDraftGate d = false := by
  unfold evaluateDraftGate substantiatedBoundary
  simp [hMisconfig]

end DraftQualityGate
