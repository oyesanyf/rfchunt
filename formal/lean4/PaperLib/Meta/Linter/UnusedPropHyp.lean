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

public meta import Lean.Meta.Basic
public meta import Lean.Meta.Match.MatcherInfo
public meta import Lean.Meta.Transform
public meta import PaperLib.Meta.Linter.Common

/-!
# `PaperLib.Meta.Linter.UnusedPropHyp`

Environment linter flagging theorems/lemmas whose explicit propositional
hypotheses `(h : P)` never appear in subsequent binders, the conclusion, or the
beta-reduced, dead-`let` / dead-eliminator-pruned kernel proof term.
-/

public meta section

open Lean Meta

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
    (env : Environment) (defaultFuel fuel : Nat) (e : Expr) : StateM PruneCache Expr := do
  if fuel == defaultFuel then
    if let some cached := (← get)[({ val := e } : ExprStructEq)]? then
      return cached
  let res ← compute e
  if fuel == defaultFuel then
    modify fun cache ↦ cache.insert { val := e } res |>.insert { val := res } res
  return res
where
  compute (cur : Expr) : StateM PruneCache Expr := do
    if !cur.isApp then
      match cur with
      | .lam nm ty body bi =>
        return .lam nm
          (← pruneDeadLetsAndElimsAux env defaultFuel defaultFuel ty)
          (← pruneDeadLetsAndElimsAux env defaultFuel defaultFuel body) bi
      | .forallE nm ty body bi =>
        return .forallE nm
          (← pruneDeadLetsAndElimsAux env defaultFuel defaultFuel ty)
          (← pruneDeadLetsAndElimsAux env defaultFuel defaultFuel body) bi
      | .letE nm ty val body nonDep =>
        let bodyPruned ← pruneDeadLetsAndElimsAux env defaultFuel defaultFuel body
        if !bodyPruned.hasLooseBVar 0 then
          return bodyPruned.lowerLooseBVars 1 1
        else
          return .letE nm
            (← pruneDeadLetsAndElimsAux env defaultFuel defaultFuel ty)
            (← pruneDeadLetsAndElimsAux env defaultFuel defaultFuel val)
            bodyPruned nonDep
      | .mdata d b =>
        return .mdata d (← pruneDeadLetsAndElimsAux env defaultFuel defaultFuel b)
      | .proj t i s =>
        return .proj t i (← pruneDeadLetsAndElimsAux env defaultFuel defaultFuel s)
      | _ => return cur
    else
      cur.withApp fun fn args ↦ do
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
                    let candidates := [numExtra, numExtra + 1, numExtra + 2, numExtra + 3, numExtra + 4]
                    if let some collapsed := tryCollapseRecAtAuxDepth?
                        (rval.numIndices + 1) rule.nfields numExtra motivePruned minorPruned candidates then
                      return ← pruneDeadLetsAndElimsAux env defaultFuel (fuel - 1) collapsed
        return mkAppN fn' args'

/-- Prunes dead `let` bindings, `Function.const` dummy wrappers, and vacuous
single-constructor eliminators from kernel expression `e`. -/
public def pruneDeadLetsAndElims (env : Environment) (e : Expr) (unfoldFuel : Nat := 32) : Expr :=
  (pruneDeadLetsAndElimsAux env unfoldFuel unfoldFuel e).run' {}

private def isIntentionalUnderscoreBinder (userName : Name) : Bool :=
  if userName.isInternal then
    false
  else
    let s := userName.toString
    s.startsWith "_" && s != "_"

/-- Flags theorems/lemmas with explicit propositional hypotheses `(h : P)`
unused in subsequent binder types, the conclusion, and the pruned kernel proof term. -/
@[env_linter] public def unusedExplicitPropHyp : PaperLib.Meta.EnvLinter where
  name := `unusedExplicitPropHyp
  noErrorsFound := "No theorems with unused explicit Prop hypotheses in reduced proof terms"
  errorsFound := "FOUND theorems with unused explicit Prop hypotheses in reduced proof terms"
  test declName := do
    if declName.isInternal || (← PaperLib.Meta.isAutoDecl declName) then return none
    let env ← getEnv
    let some cinfo@(.thmInfo _) := env.find? declName | return none
    let some _ := cinfo.value? | return none
    let lvls := cinfo.levelParams.map Level.param
    let ty := cinfo.instantiateTypeLevelParams lvls
    let val := cinfo.instantiateValueLevelParams! lvls
    forallTelescope ty fun xs concl ↦ do
      let mut propHyps : Array (FVarId × MessageData) := #[]
      for x in xs do
        let xDecl ← x.fvarId!.getDecl
        if xDecl.binderInfo.isExplicit && !isIntentionalUnderscoreBinder xDecl.userName then
          let xType ← inferType x
          if ← isProp xType then
            let usedInSig ← xs.anyM fun y ↦ do
              if y == x then return false
              return (← inferType y).containsFVar x.fvarId!
            let conclUsed := concl.containsFVar x.fvarId!
            if !usedInSig && !conclUsed then
              let lbl := if xDecl.userName.isInternal then m!"(_ : {xType})" else m!"{xDecl.userName}"
              propHyps := propHyps.push (x.fvarId!, lbl)
      if propHyps.isEmpty then return none
      let applied ← Core.betaReduce (mkAppN val xs)
      let pruned := pruneDeadLetsAndElims env applied
      let unused := propHyps.filter fun (fid, _) ↦ !pruned.containsFVar fid
      if unused.isEmpty then return none
      return m!"explicit propositional hypothesis(es) {unused.map Prod.snd |>.toList} unused in reduced kernel proof term"

end
