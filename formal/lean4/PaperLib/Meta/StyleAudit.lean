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
public meta import PaperLib.Meta.VacuityAudit

/-!
# `PaperLib.Meta.StyleAudit` — Idiomatic Formalization & Proof Style Gate

Provides `#sr_check_idiomatic`, checking zero unused explicit hypotheses
after dead-`let` and dead single-constructor eliminator pruning, non-degenerate
signatures, naming hygiene, and full axiom purity.
-/

public meta section

namespace PaperLib.Meta.StyleAudit

open Lean Meta Elab Command
open PaperLib.Meta.VacuityAudit

private def hasMachinePlaceholderPrefix (s : String) : Bool :=
  s == "problem_to_solve" ||
  s.startsWith "mutant_" ||
  s.startsWith "translated_none_" ||
  s.startsWith "thm_tmp_"

private def isUnfoldableElimWrapper (env : Environment) (fnName : Name) : Bool :=
  fnName == ``Exists.elim ||
  fnName == ``Nonempty.elim ||
  match getMatcherInfoCore? env fnName with
  | some mi => mi.numAlts == 1
  | none =>
    match fnName with
    | .str pfx s =>
      if s == "casesOn" || s == "recOn" || s == "ndrec" || s == "ndrecOn" then
        match env.find? pfx with
        | some (.inductInfo ival) => ival.ctors.length == 1
        | _ => false
      else
        false
    | _ => false

private def peelUnusedBindersPure? : List Bool → Expr → Option Expr
  | [], body => some body.headBeta
  | wantLam :: rest, e =>
    match wantLam, e.headBeta with
    | true, .lam _ _ body _ =>
      match peelUnusedBindersPure? rest body with
      | none => none
      | some inner =>
        if inner.hasLooseBVar 0 then none else some (inner.lowerLooseBVars 1 1)
    | false, .forallE _ _ body _ =>
      match peelUnusedBindersPure? rest body with
      | none => none
      | some inner =>
        if inner.hasLooseBVar 0 then none else some (inner.lowerLooseBVars 1 1)
    | _, _ => none

private def stripUnusedLamsPure? : Nat → Expr → Option Expr
  | 0, body => some body.headBeta
  | k + 1, e =>
    match e.headBeta with
    | .lam _ _ body _ =>
      match stripUnusedLamsPure? k body with
      | none => none
      | some inner =>
        if inner.hasLooseBVar 0 then none else some (inner.lowerLooseBVars 1 1)
    | _ => none

private def wrapDummyLams : Nat → Expr → Expr
  | 0, body => body
  | k + 1, body =>
    .lam .anonymous (mkConst ``True) (wrapDummyLams k (body.liftLooseBVars 0 1)) .default

private def tryCollapseRecAtAuxDepth?
    (numIdxPlusMajor nfields numExtra : Nat)
    (motivePruned minorPruned : Expr) : List Nat → Option Expr
  | [] => none
  | p :: ps =>
    let binderSpec := List.replicate numIdxPlusMajor true ++ List.replicate p false
    if (peelUnusedBindersPure? binderSpec motivePruned).isSome then
      match stripUnusedLamsPure? (nfields + p) minorPruned with
      | some cleanBody => some (wrapDummyLams (p - numExtra) cleanBody)
      | none => tryCollapseRecAtAuxDepth? numIdxPlusMajor nfields numExtra motivePruned minorPruned ps
    else
      tryCollapseRecAtAuxDepth? numIdxPlusMajor nfields numExtra motivePruned minorPruned ps

private abbrev PruneCache := Std.HashMap ExprStructEq Expr

private partial def pruneDeadLetsAndElimsAux
    (env : Environment)
    (defaultFuel fuel : Nat)
    (e : Expr) : StateM PruneCache Expr := do
  if fuel == defaultFuel then
    if let some cached := (← get)[({ val := e } : ExprStructEq)]? then
      return cached
  let res ← compute e
  if fuel == defaultFuel then
    modify fun cache =>
      cache.insert { val := e } res |>.insert { val := res } res
  return res
where
  compute (cur : Expr) : StateM PruneCache Expr := do
    if !cur.isApp then
      match cur with
      | .lam nm ty body bi =>
        return .lam nm
          (← pruneDeadLetsAndElimsAux env defaultFuel defaultFuel ty)
          (← pruneDeadLetsAndElimsAux env defaultFuel defaultFuel body)
          bi
      | .forallE nm ty body bi =>
        return .forallE nm
          (← pruneDeadLetsAndElimsAux env defaultFuel defaultFuel ty)
          (← pruneDeadLetsAndElimsAux env defaultFuel defaultFuel body)
          bi
      | .letE nm ty val body nonDep =>
        let bodyPruned ← pruneDeadLetsAndElimsAux env defaultFuel defaultFuel body
        if !bodyPruned.hasLooseBVar 0 then
          return bodyPruned.lowerLooseBVars 1 1
        else
          return .letE nm
            (← pruneDeadLetsAndElimsAux env defaultFuel defaultFuel ty)
            (← pruneDeadLetsAndElimsAux env defaultFuel defaultFuel val)
            bodyPruned
            nonDep
      | .mdata d b =>
        return .mdata d (← pruneDeadLetsAndElimsAux env defaultFuel defaultFuel b)
      | .proj t i s =>
        return .proj t i (← pruneDeadLetsAndElimsAux env defaultFuel defaultFuel s)
      | _ => return cur
    else
      cur.withApp fun fn args => do
        if fn.isConstOf ``Function.const && args.size >= 4 then
          let kept := args[2]!
          let rest := args.extract 4 args.size
          if rest.isEmpty then
            return ← pruneDeadLetsAndElimsAux env defaultFuel fuel kept
          else if fuel > 0 then
            return ← pruneDeadLetsAndElimsAux env defaultFuel (fuel - 1) (mkAppN kept rest)
        let fn' ← pruneDeadLetsAndElimsAux env defaultFuel defaultFuel fn
        let args' ← args.mapM (pruneDeadLetsAndElimsAux env defaultFuel defaultFuel)
        if fn'.isLambda && !args'.isEmpty && fuel > 0 then
          return ← pruneDeadLetsAndElimsAux env defaultFuel (fuel - 1) (fn'.beta args')
        if fuel > 0 then
          if let .const fnName lvls := fn' then
            if isUnfoldableElimWrapper env fnName then
              if let some cinfo := env.find? fnName then
                if cinfo.hasValue then
                  let val := cinfo.instantiateValueLevelParams! lvls
                  return ← pruneDeadLetsAndElimsAux env defaultFuel (fuel - 1) (val.beta args')
            if let some (.recInfo rval) := env.find? fnName then
              if _h : rval.rules.length = 1 then
                if rval.numMotives == 1 then
                  let rule := rval.rules[0]
                  let motiveIdx := rval.numParams
                  let minorIdx := rval.numParams + 1
                  let majorIdx := rval.getMajorIdx
                  if args'.size > majorIdx && minorIdx < args'.size then
                    let numExtra := args'.size - (majorIdx + 1)
                    let motivePruned := args'[motiveIdx]!
                    let minorPruned := args'[minorIdx]!
                    let candidates :=
                      [numExtra, numExtra + 1, numExtra + 2, numExtra + 3, numExtra + 4]
                    if let some collapsed := tryCollapseRecAtAuxDepth?
                        (rval.numIndices + 1) rule.nfields numExtra motivePruned minorPruned
                        candidates then
                      return ← pruneDeadLetsAndElimsAux env defaultFuel (fuel - 1) collapsed
        return mkAppN fn' args'

/-- Pure DAG-memoized linear-time dead-`let` and dead-eliminator pruner over kernel `Expr`s. -/
def pruneDeadLetsAndElims
    (env : Environment)
    (e : Expr)
    (unfoldFuel : Nat := 32) : Expr :=
  (pruneDeadLetsAndElimsAux env unfoldFuel unfoldFuel e).run' {}

/-- Finds explicit propositional hypotheses unused in subsequent binder types, the
conclusion, and the pruned kernel proof term. -/
def findUnusedExplicitPropHypsStrict (cinfo : ConstantInfo) : MetaM (Array MessageData) := do
  let env ← getEnv
  let lvls := cinfo.levelParams.map Level.param
  let ty := cinfo.instantiateTypeLevelParams lvls
  let some _ := cinfo.value?
    | return #[]
  let val := cinfo.instantiateValueLevelParams! lvls
  forallTelescope ty fun xs concl => do
    let mut propHyps : Array (FVarId × MessageData) := #[]
    for x in xs do
      let xDecl ← x.fvarId!.getDecl
      if xDecl.binderInfo.isExplicit then
        let xType ← inferType x
        if ← isProp xType then
          let usedInSig ← xs.anyM fun y => do
            if y == x then return false
            return (← inferType y).containsFVar x.fvarId!
          let conclUsed := concl.containsFVar x.fvarId!
          if !usedInSig && !conclUsed then
            let label : MessageData :=
              if xDecl.userName.isInternal then m!"(_ : {xType})" else m!"{xDecl.userName}"
            propHyps := propHyps.push (x.fvarId!, label)
    if propHyps.isEmpty then
      return #[]
    let applied ← Core.betaReduce (mkAppN val xs)
    let pruned := pruneDeadLetsAndElims env applied
    let mut unused : Array MessageData := #[]
    for (fid, label) in propHyps do
      if !PaperLib.Meta.Compat.exprUsesFVar pruned fid then
        unused := unused.push label
    return unused

/-- Strict idiomatic style + non-vacuity + kernel axiom gate. -/
elab "#sr_check_idiomatic " id:ident : command => do
  let declName ← liftCoreM <| realizeGlobalConstNoOverloadWithInfo id
  let env ← getEnv
  let cinfo ← PaperLib.Meta.Audit.verifyConstAxioms env declName
  let shortStr := declName.getString!
  if hasMachinePlaceholderPrefix shortStr then
    throwError m!"[PaperLib Style Gate] `{declName}` uses non-idiomatic placeholder name \
      `{shortStr}`; rename to descriptive mathematical `snake_case`."
  liftTermElabM do
    forallTelescope cinfo.type fun xs concl => do
      let conclWhnf ← whnfD concl
      if conclWhnf.isConstOf ``True then
        throwError m!"[PaperLib Style Gate] `{declName}` has trivial conclusion `True`."
      if isSyntacticEqSelf concl then
        throwError m!"[PaperLib Style Gate] `{declName}` has tautological reflexivity \
          conclusion `{concl}`."
      if isSyntacticExcludedMiddle concl then
        throwError m!"[PaperLib Style Gate] `{declName}` has tautological excluded-middle \
          conclusion `{concl}`."
      for x in xs do
        let xType ← inferType x
        let xWhnf ← whnfD xType
        if xWhnf.isConstOf ``False then
          throwError m!"[PaperLib Style Gate] `{declName}` assumes `False`."
        if isSyntacticNeqSelf xType then
          throwError m!"[PaperLib Style Gate] `{declName}` assumes self-contradictory \
            inequality `{xType}`."
    let unusedProps ← findUnusedExplicitPropHypsStrict cinfo
    if !unusedProps.isEmpty then
      throwError m!"[PaperLib Style Gate] `{declName}` leaves explicit hypothesis(es) \
        {unusedProps.toList} unused in its reduced kernel proof term."

end PaperLib.Meta.StyleAudit
