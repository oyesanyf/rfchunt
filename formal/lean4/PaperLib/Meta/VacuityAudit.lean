/-
Copyright 2026 Google LLC
Adapted for RFCHunt (zero-Mathlib / zero-Batteries Lean 4 core).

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

public meta import Lean
public meta import PaperLib.Meta.Compat
public meta import PaperLib.Meta.Audit

/-!
# `PaperLib.Meta.VacuityAudit` — Semantic Non-Vacuity & Proof-Term Auditor

Provides `#sr_check_nonvacuous` and `#sr_witness` to catch vacuous hypotheses,
syntactically trivial conclusions, and unused explicit propositional hypotheses.
-/

public meta section

namespace PaperLib.Meta.VacuityAudit

open Lean Meta Elab Command Term

/-- True when `e` is a syntactic reflexivity equality `lhs = lhs`. -/
def isSyntacticEqSelf (e : Expr) : Bool :=
  match e.eq? with
  | some (_, lhs, rhs) => lhs == rhs
  | none => false

/-- True when `e` is a syntactic self-inequality `lhs ≠ lhs` or `¬ (lhs = lhs)`. -/
def isSyntacticNeqSelf (e : Expr) : Bool :=
  match e.ne? with
  | some (_, lhs, rhs) => lhs == rhs
  | none =>
    match e.not? with
    | some inner => isSyntacticEqSelf inner
    | none => false

/-- True when `e` is a syntactic excluded-middle tautology (`P ∨ ¬P` or `a = b ∨ a ≠ b`). -/
def isSyntacticExcludedMiddle (e : Expr) : Bool :=
  if !e.isAppOfArity ``Or 2 then
    false
  else
    let lhs := e.appFn!.appArg!
    let rhs := e.appArg!
    let directNot :=
      (match rhs.not? with | some inner => lhs == inner | none => false) ||
      (match lhs.not? with | some inner => rhs == inner | none => false)
    let eqNePair :=
      (match lhs.eq?, rhs.ne? with
       | some (_, a1, b1), some (_, a2, b2) => a1 == a2 && b1 == b2
       | _, _ => false) ||
      (match rhs.eq?, lhs.ne? with
       | some (_, a1, b1), some (_, a2, b2) => a1 == a2 && b1 == b2
       | _, _ => false)
    directNot || eqNePair

/-- Returns descriptions of explicit propositional hypotheses absent from the
beta-reduced, dead-`let`-pruned proof term. -/
def findUnusedExplicitPropHyps (cinfo : ConstantInfo) : MetaM (Array MessageData) := do
  let lvls := cinfo.levelParams.map Level.param
  let ty := cinfo.instantiateTypeLevelParams lvls
  let some _ := cinfo.value?
    | return #[]
  let val := cinfo.instantiateValueLevelParams! lvls
  forallTelescope ty fun xs _ => do
    let mut propHyps : Array (FVarId × MessageData) := #[]
    for x in xs do
      let xDecl ← x.fvarId!.getDecl
      if xDecl.binderInfo.isExplicit then
        let xType ← inferType x
        if ← isProp xType then
          let label : MessageData :=
            if xDecl.userName.isInternal then m!"(_ : {xType})" else m!"{xDecl.userName}"
          propHyps := propHyps.push (x.fvarId!, label)
    if propHyps.isEmpty then
      return #[]
    let applied ← Core.betaReduce (mkAppN val xs)
    let pruned := PaperLib.Meta.Compat.pruneDeadLets applied
    let mut unused : Array MessageData := #[]
    for (fid, label) in propHyps do
      if !PaperLib.Meta.Compat.exprUsesFVar pruned fid then
        unused := unused.push label
    return unused

private def foundationalLogicConsts : List Name :=
  [``Eq, ``Ne, ``Not, ``And, ``Or, ``Iff, ``Exists, ``True, ``False,
   ``Nat, ``Int, ``Bool, ``OfNat.ofNat, ``HAdd.hAdd, ``HMul.hMul, ``HPow.hPow,
   ``LE.le, ``LT.lt, ``GE.ge, ``GT.gt]

/-- Inspects a compiled theorem's type signature and reduced proof term for
vacuous hypotheses, trivial conclusions, and unused explicit hypotheses. -/
elab "#sr_check_nonvacuous " id:ident : command => do
  let declName ← liftCoreM <| realizeGlobalConstNoOverloadWithInfo id
  let env ← getEnv
  let cinfo ← PaperLib.Meta.Audit.verifyConstAxioms env declName
  liftTermElabM do
    let unusedProps ← findUnusedExplicitPropHyps cinfo
    if !unusedProps.isEmpty then
      throwError m!"[PaperLib Non-Vacuity Gate] `{declName}` leaves explicit propositional \
        hypothesis(es) {unusedProps.toList} unused in its reduced kernel proof term."
    forallTelescope cinfo.type fun xs concl => do
      let conclWhnf ← whnfD concl
      if conclWhnf.isConstOf ``True then
        throwError m!"[PaperLib Non-Vacuity Gate] `{declName}` has trivial conclusion `True`."
      if isSyntacticEqSelf concl then
        throwError m!"[PaperLib Non-Vacuity Gate] `{declName}` has tautological reflexivity \
          conclusion `{concl}`."
      if isSyntacticExcludedMiddle concl then
        throwError m!"[PaperLib Non-Vacuity Gate] `{declName}` has tautological excluded-middle \
          conclusion `{concl}`."
      for x in xs do
        let xType ← inferType x
        let xWhnf ← whnfD xType
        if xWhnf.isConstOf ``False then
          throwError m!"[PaperLib Non-Vacuity Gate] `{declName}` assumes `False` directly."
        if isSyntacticNeqSelf xType then
          throwError m!"[PaperLib Non-Vacuity Gate] `{declName}` assumes self-contradictory \
            inequality `{xType}`."

/-- Registers a constructive satisfiability witness theorem `<id>_witness_nonvacuous`
and checks axiom purity and target signature linkage. -/
elab "#sr_witness " id:ident " : " witnessTy:term " := " proofTerm:term : command => do
  let targetName ← liftCoreM <| realizeGlobalConstNoOverloadWithInfo id
  let env0 ← getEnv
  let targetInfo ← PaperLib.Meta.Audit.verifyConstAxioms env0 targetName
  let shortTarget := targetName.getString!
  let witnessId := mkIdent (Name.mkSimple (shortTarget ++ "_witness_nonvacuous"))
  elabCommand (← `(command| theorem $witnessId : $witnessTy := $proofTerm))
  let env ← getEnv
  let wName ← liftCoreM <| realizeGlobalConstNoOverload witnessId
  let wInfo ← PaperLib.Meta.Audit.verifyConstAxioms env wName
  liftTermElabM do
    forallTelescope wInfo.type fun _ wConcl => do
      let wWhnf ← whnfD wConcl
      if wWhnf.isConstOf ``True || isSyntacticEqSelf wConcl || isSyntacticExcludedMiddle wConcl then
        throwError m!"[PaperLib Witness Gate] Witness `{wName}` for `{targetName}` is \
          syntactically trivial (`{wConcl}`)."
    let targetSigConsts := targetInfo.type.getUsedConstantsAsSet
    let wConsts := wInfo.getUsedConstantsAsSet
    let sharesDomainConst :=
      wConsts.contains targetName ||
      targetSigConsts.toList.any fun c =>
        !foundationalLogicConsts.contains c && !c.isInternal && wConsts.contains c
    if !sharesDomainConst then
      throwError m!"[PaperLib Witness Gate] Witness `{wName}` does not reference `{targetName}` \
        or any mathematical definition from `{targetName}`'s signature."

end PaperLib.Meta.VacuityAudit
