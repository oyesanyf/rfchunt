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

/-!
# `PaperLib.Meta.Compat` — Cross-Version Lean 4 Compatibility Layer

Isolates toolchain-sensitive `Lean.Meta` / `Lean.Elab` helpers, foundational
axiom allowlists, and DAG-memoized proof-term normalization utilities inside
`PaperLib/Meta/`.
-/

public meta section

namespace PaperLib.Meta.Compat

open Lean Meta

/-- Canonical foundational axioms permitted across `PaperLib` and `RFCHunt`. -/
def foundationalAxioms : List Name :=
  [`propext, `Classical.choice, `Quot.sound]

/-- Canonical constructive ZF axioms permitted when `Classical.choice` is forbidden. -/
def constructiveAxioms : List Name :=
  [`propext, `Quot.sound]

/-- Kernel axioms that are unconditionally forbidden across all declarations. -/
def forbiddenAxioms : List Name :=
  [`sorryAx, `Lean.ofReduceBool, `Lean.trustCompiler]

/-- Returns `true` iff `declName` was defined in the current module rather than imported. -/
def isDefinedInCurrentModule (env : Environment) (declName : Name) : Bool :=
  (env.getModuleIdxFor? declName).isNone && env.constants.map₂.contains declName

/-- Memoization map for `pruneDeadLetsAux`. -/
abbrev PruneCache := Std.HashMap ExprStructEq Expr

/-- DAG-memoized beta + dead-`let`/`have` + `Function.const` reducer over kernel `Expr`s. -/
partial def pruneDeadLetsAux (defaultFuel fuel : Nat) (e : Expr)
    : StateM PruneCache Expr := do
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
          (← pruneDeadLetsAux defaultFuel defaultFuel ty)
          (← pruneDeadLetsAux defaultFuel defaultFuel body)
          bi
      | .forallE nm ty body bi =>
        return .forallE nm
          (← pruneDeadLetsAux defaultFuel defaultFuel ty)
          (← pruneDeadLetsAux defaultFuel defaultFuel body)
          bi
      | .letE nm ty val body nonDep =>
        let body' ← pruneDeadLetsAux defaultFuel defaultFuel body
        if !body'.hasLooseBVar 0 then
          return body'.lowerLooseBVars 1 1
        else
          return .letE nm
            (← pruneDeadLetsAux defaultFuel defaultFuel ty)
            (← pruneDeadLetsAux defaultFuel defaultFuel val)
            body'
            nonDep
      | .mdata _ inner =>
        return ← pruneDeadLetsAux defaultFuel fuel inner
      | .proj t i s =>
        return .proj t i (← pruneDeadLetsAux defaultFuel defaultFuel s)
      | _ => return cur
    else
      cur.withApp fun fn args => do
        if fn.isConstOf ``Function.const && args.size >= 4 then
          let kept := args[2]!
          let rest := args.extract 4 args.size
          if rest.isEmpty then
            return ← pruneDeadLetsAux defaultFuel fuel kept
          else if fuel > 0 then
            return ← pruneDeadLetsAux defaultFuel (fuel - 1) (mkAppN kept rest)
        let fn' ← pruneDeadLetsAux defaultFuel defaultFuel fn
        let args' ← args.mapM (pruneDeadLetsAux defaultFuel defaultFuel)
        if fn'.isLambda && !args'.isEmpty && fuel > 0 then
          return ← pruneDeadLetsAux defaultFuel (fuel - 1) (fn'.beta args')
        return mkAppN fn' args'

/-- Recursively eliminates unused `let`/`have` bindings (`!body'.hasLooseBVar 0`),
beta-reduces lambdas exposed by dead-let removal, and unfolds
`@Function.const α β a b ↦ a`. -/
def pruneDeadLets (e : Expr) (fuel : Nat := 32) : Expr :=
  (pruneDeadLetsAux fuel fuel e).run' {}

/-- Returns whether kernel expression `e` references free variable `fvarId`. -/
@[inline]
def exprUsesFVar (e : Expr) (fvarId : FVarId) : Bool :=
  e.containsFVar fvarId

/-- Declaration constant lookup with uniform error formatting. -/
def findConstInfoOrThrow (env : Environment) (declName : Name) : CoreM ConstantInfo := do
  match env.find? declName with
  | some info => return info
  | none => throwError m!"[PaperLib Compat] Unknown kernel constant `{declName}`."

end PaperLib.Meta.Compat
