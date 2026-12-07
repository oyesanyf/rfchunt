module

public section

/-
  RFCHunt Formal Verification Suite (Lean 4 Core - Zero External Dependencies)
  Module: ProofOracleInvariants.lean

  Scope Clarification (Honest Boundary of Formal Verification):
    - This Lean 4 module formally machine-checks RFCHunt's gating invariants for
      integrating mathematical proof oracles (`engine/proof_oracle_suite.py`) into
      the 4-state epistemic lattice (`engine/epistemic_state.py`) and submission
      triage router (`engine/cash_bounty_tuner.py`).
    - Target-code vulnerability witnesses and counterexamples are synthesized by
      in-process Z3 5.4.1 (`z3.String`, `z3.BitVec`, bounded temporal unrolling,
      2-copy relational non-interference, differential equivalence, Dolev-Yao)
      and live runtime PoE harnesses.

  Theorems Proved (Zero `sorry` / Zero External Dependencies):
    1. unsat_refuted_forces_refuted
    2. non_interfering_forces_refuted
    3. dy_blocked_forces_refuted
    4. refuting_oracle_blocks_bounty_eligibility
    5. non_interfering_routes_away_from_bounty
    6. sat_witness_without_runtime_never_proven_runtime
    7. sat_witness_without_runtime_caps_at_static_invariant
    8. sat_witness_alone_never_bypasses_evidence_standard
    9. parser_deviation_without_sink_never_bounty_eligible
   10. zero_capability_delta_never_bounty_eligible
   11. mitigated_downstream_sink_never_bounty_eligible
-/

namespace RFCHunt.ProofOracle

/-- Strict 4-state epistemic lattice matching `EpistemicPromotionInvariants.lean`. -/
inductive EpistemicState where
  | provenRuntime
  | provenStaticInvariant
  | unresolved
  | refuted
  deriving DecidableEq, Repr

/-- Mathematical proof oracle verdict from `engine/proof_oracle_suite.py`. -/
inductive ProofVerdict where
  | satWitness
  | unsatRefuted
  | nonInterfering
  | dyBlockedByLayer
  | unknown
  deriving DecidableEq, Repr

/-- Submission routing decision mirroring `engine/cash_bounty_tuner.py`. -/
inductive BountyRoute where
  | bountyEligible
  | runLivePocFirst
  | githubHardeningPr
  | holdDoNotSubmit
  deriving DecidableEq, Repr

/-- True iff the mathematical proof oracle monotonically refutes the claim. -/
def isRefutingVerdict (v : ProofVerdict) : Bool :=
  match v with
  | ProofVerdict.unsatRefuted     => true
  | ProofVerdict.nonInterfering   => true
  | ProofVerdict.dyBlockedByLayer => true
  | ProofVerdict.satWitness       => false
  | ProofVerdict.unknown          => false

/-- Combined gating input record evaluated by epistemic + cash-bounty integration. -/
structure OracleGateInput where
  verdict                : ProofVerdict
  runtimePoeExecuted     : Bool
  runtimePoePassed       : Bool
  poeLevel               : Nat
  evidenceStandardMet    : Bool
  missingObligations     : Nat
  deriving DecidableEq, Repr

/--
  Canonical fail-closed epistemic state derivation when a ProofOracleResult is present.
  Mirrors `engine.epistemic_state.derive_epistemic_status`.
-/
def deriveEpistemicWithOracle (x : OracleGateInput) : EpistemicState :=
  if isRefutingVerdict x.verdict then
    EpistemicState.refuted
  else if x.missingObligations > 0 then
    EpistemicState.unresolved
  else if x.runtimePoeExecuted && x.runtimePoePassed && decide (x.poeLevel ≥ 3) then
    EpistemicState.provenRuntime
  else if x.verdict == ProofVerdict.satWitness then
    EpistemicState.provenStaticInvariant
  else
    EpistemicState.unresolved

/--
  Canonical bounty routing function enforcing monotonic refutation AND
  mandatory Level 3/4 runtime evidence standards.
-/
def routeWithOracle (x : OracleGateInput) : BountyRoute :=
  match x.verdict with
  | ProofVerdict.nonInterfering   => BountyRoute.githubHardeningPr
  | ProofVerdict.unsatRefuted     => BountyRoute.holdDoNotSubmit
  | ProofVerdict.dyBlockedByLayer => BountyRoute.holdDoNotSubmit
  | _ =>
    if x.evidenceStandardMet && x.runtimePoeExecuted && x.runtimePoePassed && decide (x.poeLevel ≥ 3) then
      BountyRoute.bountyEligible
    else
      BountyRoute.runLivePocFirst

/-- Theorem 1: UNSAT reachability/bounds/differential proof strictly forces REFUTED. -/
theorem unsat_refuted_forces_refuted
    (x : OracleGateInput)
    (hv : x.verdict = ProofVerdict.unsatRefuted) :
    deriveEpistemicWithOracle x = EpistemicState.refuted := by
  simp [deriveEpistemicWithOracle, isRefutingVerdict, hv]

/-- Theorem 2: Relational Non-Interference (same-trust-level) strictly forces REFUTED. -/
theorem non_interfering_forces_refuted
    (x : OracleGateInput)
    (hv : x.verdict = ProofVerdict.nonInterfering) :
    deriveEpistemicWithOracle x = EpistemicState.refuted := by
  simp [deriveEpistemicWithOracle, isRefutingVerdict, hv]

/-- Theorem 3: Dolev-Yao outer-layer mitigation strictly forces REFUTED. -/
theorem dy_blocked_forces_refuted
    (x : OracleGateInput)
    (hv : x.verdict = ProofVerdict.dyBlockedByLayer) :
    deriveEpistemicWithOracle x = EpistemicState.refuted := by
  simp [deriveEpistemicWithOracle, isRefutingVerdict, hv]

/-- Theorem 4: Any refuting mathematical verdict strictly blocks bounty eligibility. -/
theorem refuting_oracle_blocks_bounty_eligibility
    (x : OracleGateInput)
    (href : isRefutingVerdict x.verdict = true) :
    routeWithOracle x ≠ BountyRoute.bountyEligible := by
  cases hv : x.verdict <;> simp [isRefutingVerdict, routeWithOracle, hv] at href ⊢

/-- Theorem 5: Relational Non-Interference routes same-trust-level leads to GitHub hardening PRs. -/
theorem non_interfering_routes_away_from_bounty
    (x : OracleGateInput)
    (hv : x.verdict = ProofVerdict.nonInterfering) :
    routeWithOracle x = BountyRoute.githubHardeningPr := by
  simp [routeWithOracle, hv]

/-- Theorem 6: A SAT witness without live runtime PoE NEVER reaches PROVEN_RUNTIME. -/
theorem sat_witness_without_runtime_never_proven_runtime
    (x : OracleGateInput)
    (hv : x.verdict = ProofVerdict.satWitness)
    (hno_rt : x.runtimePoeExecuted = false) :
    deriveEpistemicWithOracle x ≠ EpistemicState.provenRuntime := by
  unfold deriveEpistemicWithOracle
  by_cases hm : x.missingObligations > 0
  · simp [isRefutingVerdict, hv, hm]
  · simp [isRefutingVerdict, hv, hm, hno_rt]

/-- Theorem 7: A SAT witness with complete obligations and no runtime PoE caps at PROVEN_STATIC_INVARIANT. -/
theorem sat_witness_without_runtime_caps_at_static_invariant
    (x : OracleGateInput)
    (hv : x.verdict = ProofVerdict.satWitness)
    (hno_rt : x.runtimePoeExecuted = false)
    (hno_miss : x.missingObligations = 0) :
    deriveEpistemicWithOracle x = EpistemicState.provenStaticInvariant := by
  simp [deriveEpistemicWithOracle, isRefutingVerdict, hv, hno_rt, hno_miss]

/-- Theorem 8: A SAT witness NEVER bypasses EvidenceStandardGate (Level 3/4). -/
theorem sat_witness_alone_never_bypasses_evidence_standard
    (x : OracleGateInput)
    (hv : x.verdict = ProofVerdict.satWitness)
    (hstd : x.evidenceStandardMet = false) :
    routeWithOracle x = BountyRoute.runLivePocFirst := by
  simp [routeWithOracle, hv, hstd]

/--
  Gate 5 specification record for standalone RFC/ABNF parser-lenience findings
  (`engine/parser_sink_gate.py`, precedent: HackerOne Ruby #4246031).
-/
structure ParserSpecGateInput where
  isStandaloneParserFinding      : Bool
  grantsCapabilityBeyondApi      : Bool
  hasUnescapedDownstreamSink     : Bool
  downstreamSinkSanitizesCtl     : Bool
  runtimeSinkPoeVerified         : Bool
  deriving DecidableEq, Repr

/--
  Canonical routing function for Gate 5 (`ParserSpecVsSinkGate`):
  - If downstream sink sanitizes CTL -> `holdDoNotSubmit` (outer layer blocks exploitation).
  - If zero capability delta over documented API design -> `githubHardeningPr`.
  - If no concrete unescaped downstream sink traced -> `githubHardeningPr`.
  - Only an unescaped downstream sink + capability delta + live runtime sink PoE qualifies.
-/
def routeParserSpecFinding (p : ParserSpecGateInput) : BountyRoute :=
  if !p.isStandaloneParserFinding then
    if p.runtimeSinkPoeVerified then BountyRoute.bountyEligible else BountyRoute.runLivePocFirst
  else if p.downstreamSinkSanitizesCtl then
    BountyRoute.holdDoNotSubmit
  else if !p.grantsCapabilityBeyondApi then
    BountyRoute.githubHardeningPr
  else if !p.hasUnescapedDownstreamSink then
    BountyRoute.githubHardeningPr
  else if p.runtimeSinkPoeVerified then
    BountyRoute.bountyEligible
  else
    BountyRoute.runLivePocFirst

/-- Theorem 9: Standalone RFC/ABNF parser deviation without an unescaped downstream sink NEVER reaches bountyEligible. -/
theorem parser_deviation_without_sink_never_bounty_eligible
    (p : ParserSpecGateInput)
    (hsp : p.isStandaloneParserFinding = true)
    (hnosink : p.hasUnescapedDownstreamSink = false) :
    routeParserSpecFinding p ≠ BountyRoute.bountyEligible := by
  unfold routeParserSpecFinding
  cases p.downstreamSinkSanitizesCtl <;> cases p.grantsCapabilityBeyondApi <;>
    simp [hsp, hnosink]

/-- Theorem 10: A standalone parser/serializer finding with zero capability delta over API design NEVER reaches bountyEligible. -/
theorem zero_capability_delta_never_bounty_eligible
    (p : ParserSpecGateInput)
    (hsp : p.isStandaloneParserFinding = true)
    (hnocap : p.grantsCapabilityBeyondApi = false) :
    routeParserSpecFinding p ≠ BountyRoute.bountyEligible := by
  unfold routeParserSpecFinding
  cases p.downstreamSinkSanitizesCtl <;> simp [hsp, hnocap]

/-- Theorem 11: When the downstream sink already sanitizes control characters, routing strictly holds (never bountyEligible). -/
theorem mitigated_downstream_sink_never_bounty_eligible
    (p : ParserSpecGateInput)
    (hsp : p.isStandaloneParserFinding = true)
    (hsan : p.downstreamSinkSanitizesCtl = true) :
    routeParserSpecFinding p = BountyRoute.holdDoNotSubmit := by
  simp [routeParserSpecFinding, hsp, hsan]

end RFCHunt.ProofOracle
