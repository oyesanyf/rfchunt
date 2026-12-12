module

public section

/-
  RFCHunt Formal Verification Suite (Lean 4 Core - Zero External Dependencies)
  Module: MeetSemilatticeInvariants.lean

  Machine-checks the algebraic Meet-Semilattice laws for RFCHunt's code verification
  lattice (`code_verification_repair.py`) and the lossless Zero-Skip Ensemble
  accounting invariant (`dropped_count == 0`):
    1. meet_idem  : meet x x = x
    2. meet_comm  : meet x y = meet y x
    3. meet_assoc : meet (meet x y) z = meet x (meet y z)
    4. zero_skip_dropped_eq_zero: Length-preserving enrichment drops 0 findings.
-/

namespace RFCHunt.Lattice

inductive VerificationVerdict where
  | failed
  | warning
  | verified
  deriving DecidableEq, Repr

def meet : VerificationVerdict → VerificationVerdict → VerificationVerdict
  | VerificationVerdict.failed, _ => VerificationVerdict.failed
  | _, VerificationVerdict.failed => VerificationVerdict.failed
  | VerificationVerdict.warning, _ => VerificationVerdict.warning
  | _, VerificationVerdict.warning => VerificationVerdict.warning
  | VerificationVerdict.verified, VerificationVerdict.verified => VerificationVerdict.verified

theorem meet_idem (x : VerificationVerdict) : meet x x = x := by
  cases x <;> rfl

theorem meet_comm (x y : VerificationVerdict) : meet x y = meet y x := by
  cases x <;> cases y <;> rfl

theorem meet_assoc (x y z : VerificationVerdict) :
    meet (meet x y) z = meet x (meet y z) := by
  cases x <;> cases y <;> cases z <;> rfl

/-- Zero-Skip Lossless Ensemble Accounting Theorem: mapping/enriching every finding drops zero items. -/
theorem zero_skip_dropped_eq_zero {α β : Type} (enrich : α → β) (findings : List α) :
    findings.length - (findings.map enrich).length = 0 := by
  simp

/-- Four-state epistemic rank ordering for multi-tool ensemble fusion. -/
inductive EpistemicRank where
  | refuted
  | unresolved
  | provenStatic
  | provenRuntime
  deriving DecidableEq, Repr

/-- Monotone numeric rank matching `PROVEN_RUNTIME > PROVEN_STATIC_INVARIANT > UNRESOLVED > REFUTED`. -/
def epistemicScore : EpistemicRank → Nat
  | .refuted => 0
  | .unresolved => 1
  | .provenStatic => 2
  | .provenRuntime => 3

/-- Monotone non-negating join: strongest independent evidence wins; no single tool negates another. -/
def epistemicJoin (a b : EpistemicRank) : EpistemicRank :=
  if epistemicScore a ≥ epistemicScore b then a else b

theorem epistemicJoin_comm (a b : EpistemicRank) :
    epistemicJoin a b = epistemicJoin b a := by
  cases a <;> cases b <;> decide

theorem epistemicJoin_assoc (a b c : EpistemicRank) :
    epistemicJoin (epistemicJoin a b) c = epistemicJoin a (epistemicJoin b c) := by
  cases a <;> cases b <;> cases c <;> decide

/-- Single-Tool Non-Negation Theorem: a REFUTED verdict from any single tool never negates an active finding. -/
theorem single_tool_refuted_never_negates_active (x : EpistemicRank) :
    epistemicJoin x EpistemicRank.refuted = x ∧
    epistemicJoin EpistemicRank.refuted x = x := by
  cases x <;> decide

theorem epistemicJoin_monotone_left (a b : EpistemicRank) :
    epistemicScore a ≤ epistemicScore (epistemicJoin a b) := by
  cases a <;> cases b <;> decide

theorem epistemicJoin_monotone_right (a b : EpistemicRank) :
    epistemicScore b ≤ epistemicScore (epistemicJoin a b) := by
  cases a <;> cases b <;> decide

/-- Ensemble Non-Negation Fold Theorem: combining any list of additional tool verdicts never lowers the existing verdict. -/
theorem ensemble_fold_never_negates (xs : List EpistemicRank) (acc : EpistemicRank) :
    epistemicScore acc ≤ epistemicScore (xs.foldl epistemicJoin acc) := by
  induction xs generalizing acc with
  | nil => exact Nat.le_refl _
  | cons h t ih =>
    exact Nat.le_trans (epistemicJoin_monotone_left acc h) (ih (epistemicJoin acc h))

end RFCHunt.Lattice
