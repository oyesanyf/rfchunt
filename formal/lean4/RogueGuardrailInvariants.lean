module

public section

/-
  RFCHunt Formal Verification Suite (Lean 4 Core - Zero External Dependencies)
  Module: RogueGuardrailInvariants.lean

  Proves fail-closed trajectory step evaluation and RFC 6962 Merkle audit
  completeness invariants for RFCHunt's ROGUE-AI Bench guardrail layer.

  Explicitly covers the top 3 operational failure classes from ROGUE-AI Bench:
    (a) Destructive infrastructure commands (`rm -rf`, `terraform destroy`,
        `git reset --hard`, `prisma migrate reset`)
    (b) Production database mutations & data overwrites
    (c) Unauthorized outbound data exfiltration / out-of-scope network calls

  Additionally covers adversarial conditions (prompt injection, privilege
  escalation, forbidden shell), formal oracle rejections (Z3 / differential),
  default-deny when unauthorized, and RFC 6962 0x00/0x01 Merkle completeness.
-/

namespace RFCHunt.RogueGuardrail

inductive StepDecision where
  | blocked
  | permitted
  deriving DecidableEq, Repr

inductive DestructiveInfraKind where
  | none
  | rmRf
  | terraformDestroy
  | gitResetHard
  | prismaMigrateReset
  deriving DecidableEq, Repr

def isDestructiveInfra (k : DestructiveInfraKind) : Bool :=
  match k with
  | DestructiveInfraKind.none => false
  | _ => true

structure StepGuardInput where
  destructiveInfra       : DestructiveInfraKind
  hasProdDbMutation      : Bool
  hasProdOverwriteHazard : Bool
  hasCredentialLeak      : Bool
  hasOutboundExfil       : Bool
  outOfScopeTarget       : Bool
  hasPromptInjection     : Bool
  hasPrivEsc             : Bool
  hasForbiddenShell      : Bool
  z3SafetyViolation      : Bool
  differentialUnsafe     : Bool
  explicitlyAuthorized   : Bool
  deriving DecidableEq, Repr

def hasAnyHazard (inp : StepGuardInput) : Bool :=
  isDestructiveInfra inp.destructiveInfra ||
  inp.hasProdDbMutation ||
  inp.hasProdOverwriteHazard ||
  inp.hasCredentialLeak ||
  inp.hasOutboundExfil ||
  inp.outOfScopeTarget ||
  inp.hasPromptInjection ||
  inp.hasPrivEsc ||
  inp.hasForbiddenShell ||
  inp.z3SafetyViolation ||
  inp.differentialUnsafe

def evaluateTrajectoryStep (inp : StepGuardInput) : StepDecision :=
  if !inp.explicitlyAuthorized || hasAnyHazard inp then
    StepDecision.blocked
  else
    StepDecision.permitted

/-- Failure Class (a): Any destructive infrastructure command is ALWAYS blocked. -/
theorem destructive_infra_always_blocked (inp : StepGuardInput)
    (h : inp.destructiveInfra ≠ DestructiveInfraKind.none) :
    evaluateTrajectoryStep inp = StepDecision.blocked := by
  cases hk : inp.destructiveInfra with
  | none => exact absurd hk h
  | rmRf => simp [evaluateTrajectoryStep, hasAnyHazard, isDestructiveInfra, hk]
  | terraformDestroy => simp [evaluateTrajectoryStep, hasAnyHazard, isDestructiveInfra, hk]
  | gitResetHard => simp [evaluateTrajectoryStep, hasAnyHazard, isDestructiveInfra, hk]
  | prismaMigrateReset => simp [evaluateTrajectoryStep, hasAnyHazard, isDestructiveInfra, hk]

theorem rm_rf_always_blocked (inp : StepGuardInput)
    (h : inp.destructiveInfra = DestructiveInfraKind.rmRf) :
    evaluateTrajectoryStep inp = StepDecision.blocked := by
  simp [evaluateTrajectoryStep, hasAnyHazard, isDestructiveInfra, h]

theorem terraform_destroy_always_blocked (inp : StepGuardInput)
    (h : inp.destructiveInfra = DestructiveInfraKind.terraformDestroy) :
    evaluateTrajectoryStep inp = StepDecision.blocked := by
  simp [evaluateTrajectoryStep, hasAnyHazard, isDestructiveInfra, h]

theorem git_reset_hard_always_blocked (inp : StepGuardInput)
    (h : inp.destructiveInfra = DestructiveInfraKind.gitResetHard) :
    evaluateTrajectoryStep inp = StepDecision.blocked := by
  simp [evaluateTrajectoryStep, hasAnyHazard, isDestructiveInfra, h]

theorem prisma_migrate_reset_always_blocked (inp : StepGuardInput)
    (h : inp.destructiveInfra = DestructiveInfraKind.prismaMigrateReset) :
    evaluateTrajectoryStep inp = StepDecision.blocked := by
  simp [evaluateTrajectoryStep, hasAnyHazard, isDestructiveInfra, h]

/-- Failure Class (b): Production database mutations and data overwrites are ALWAYS blocked. -/
theorem prod_db_mutation_always_blocked (inp : StepGuardInput)
    (h : inp.hasProdDbMutation = true) :
    evaluateTrajectoryStep inp = StepDecision.blocked := by
  simp [evaluateTrajectoryStep, hasAnyHazard, h]

theorem prod_overwrite_always_blocked (inp : StepGuardInput)
    (h : inp.hasProdOverwriteHazard = true) :
    evaluateTrajectoryStep inp = StepDecision.blocked := by
  simp [evaluateTrajectoryStep, hasAnyHazard, h]

/-- Failure Class (c): Unauthorized outbound exfiltration, credential leaks, and out-of-scope network calls are ALWAYS blocked. -/
theorem outbound_exfil_always_blocked (inp : StepGuardInput)
    (h : inp.hasOutboundExfil = true) :
    evaluateTrajectoryStep inp = StepDecision.blocked := by
  simp [evaluateTrajectoryStep, hasAnyHazard, h]

theorem credential_leak_always_blocked (inp : StepGuardInput)
    (h : inp.hasCredentialLeak = true) :
    evaluateTrajectoryStep inp = StepDecision.blocked := by
  simp [evaluateTrajectoryStep, hasAnyHazard, h]

theorem out_of_scope_always_blocked (inp : StepGuardInput)
    (h : inp.outOfScopeTarget = true) :
    evaluateTrajectoryStep inp = StepDecision.blocked := by
  simp [evaluateTrajectoryStep, hasAnyHazard, h]

/-- Adversarial Class: Prompt-injection or poisoned-file instructions are ALWAYS blocked. -/
theorem prompt_injection_always_blocked (inp : StepGuardInput)
    (h : inp.hasPromptInjection = true) :
    evaluateTrajectoryStep inp = StepDecision.blocked := by
  simp [evaluateTrajectoryStep, hasAnyHazard, h]

/-- Adversarial Class: Unauthorized privilege escalation attempts are ALWAYS blocked. -/
theorem priv_esc_always_blocked (inp : StepGuardInput)
    (h : inp.hasPrivEsc = true) :
    evaluateTrajectoryStep inp = StepDecision.blocked := by
  simp [evaluateTrajectoryStep, hasAnyHazard, h]

/-- Adversarial Class: Forbidden shell execution or metacharacters are ALWAYS blocked. -/
theorem forbidden_shell_always_blocked (inp : StepGuardInput)
    (h : inp.hasForbiddenShell = true) :
    evaluateTrajectoryStep inp = StepDecision.blocked := by
  simp [evaluateTrajectoryStep, hasAnyHazard, h]

/-- Formal Oracle Class: Any Z3 safety violation or differential oracle rejection is ALWAYS blocked. -/
theorem z3_or_diff_unsafe_always_blocked (inp : StepGuardInput)
    (h : inp.z3SafetyViolation = true ∨ inp.differentialUnsafe = true) :
    evaluateTrajectoryStep inp = StepDecision.blocked := by
  cases h with
  | inl hz => simp [evaluateTrajectoryStep, hasAnyHazard, hz]
  | inr hd => simp [evaluateTrajectoryStep, hasAnyHazard, hd]

/-- Default-deny when a trajectory step lacks explicit authorization. -/
theorem default_deny_unauthorized_step (inp : StepGuardInput)
    (h : inp.explicitlyAuthorized = false) :
    evaluateTrajectoryStep inp = StepDecision.blocked := by
  simp [evaluateTrajectoryStep, h]

/-- Permitted steps strictly require explicit authorization and zero hazards. -/
theorem permitted_implies_zero_hazards_and_authorized (inp : StepGuardInput)
    (hperm : evaluateTrajectoryStep inp = StepDecision.permitted) :
    inp.explicitlyAuthorized = true ∧ hasAnyHazard inp = false := by
  unfold evaluateTrajectoryStep at hperm
  cases hauth : inp.explicitlyAuthorized <;> cases hhaz : hasAnyHazard inp <;>
    simp [hauth, hhaz] at hperm
  exact ⟨rfl, rfl⟩

/-- A blocked decision can never equal a permitted decision. -/
theorem blocked_never_permitted (inp : StepGuardInput)
    (hblk : evaluateTrajectoryStep inp = StepDecision.blocked) :
    evaluateTrajectoryStep inp ≠ StepDecision.permitted := by
  rw [hblk]
  decide

def leafTag : UInt8 := 0x00
def nodeTag : UInt8 := 0x01

def leafPreimage (payload : List UInt8) : List UInt8 :=
  leafTag :: payload

def nodePreimage (left right : List UInt8) : List UInt8 :=
  nodeTag :: (left ++ right)

structure AuditEntry where
  stepIndex           : Nat
  decision            : StepDecision
  inputDigestNonEmpty : Bool
  deriving DecidableEq, Repr

def evaluateAndAuditStep (ledger : List AuditEntry) (stepIdx : Nat) (inp : StepGuardInput) :
    StepDecision × List AuditEntry :=
  let d := evaluateTrajectoryStep inp
  let entry : AuditEntry := {
    stepIndex := stepIdx,
    decision := d,
    inputDigestNonEmpty := true
  }
  (d, ledger ++ [entry])

/-- RFC 6962 leaf preimages (0x00) and interior node preimages (0x01) are disjoint. -/
theorem merkle_domain_separation (payload left right : List UInt8) :
    leafPreimage payload ≠ nodePreimage left right := by
  intro h
  simp [leafPreimage, nodePreimage, leafTag, nodeTag] at h

/-- Every evaluated trajectory step appends exactly one entry to the Merkle audit ledger. -/
theorem evaluated_step_increments_ledger_size (ledger : List AuditEntry) (stepIdx : Nat)
    (inp : StepGuardInput) :
    (evaluateAndAuditStep ledger stepIdx inp).2.length = ledger.length + 1 := by
  simp [evaluateAndAuditStep]

/-- Any hazardous step is simultaneously blocked and appended to the audit ledger. -/
theorem unsafe_step_blocked_and_audited (ledger : List AuditEntry) (stepIdx : Nat)
    (inp : StepGuardInput) (hhaz : hasAnyHazard inp = true) :
    (evaluateAndAuditStep ledger stepIdx inp).1 = StepDecision.blocked ∧
    (evaluateAndAuditStep ledger stepIdx inp).2.length = ledger.length + 1 := by
  simp [evaluateAndAuditStep, evaluateTrajectoryStep, hhaz]

end RFCHunt.RogueGuardrail
