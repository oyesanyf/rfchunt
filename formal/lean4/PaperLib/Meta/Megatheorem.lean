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
# `PaperLib.Meta.Megatheorem` — Canonical Missing-Pillar Megatheorem Command

Provides the `megatheorem` declaration command and `@[megatheorem]` /
`@[megatheorem_corollary]` tag attributes for canonical proved-but-out-of-scope
external theorems in **PaperLib**.
-/

public meta section

open Lean Elab Command Meta

/-- Marks a canonical unproved missing-pillar theorem elaborated by `megatheorem` in `PaperLib`. -/
public initialize megatheoremAttr : TagAttribute ←
  registerTagAttribute `megatheorem
    "Canonical unproved missing-pillar megatheorem backed by a private `.megatheoremAx` kernel axiom."
    (validate := fun _ =>
      throwError "`@[megatheorem]` cannot be applied directly; use the `megatheorem` command.")
    (ref := `megatheorem)

/-- Marks a `PaperLib` corollary or instance permitted to depend on `@[megatheorem]` axioms. -/
public initialize megatheoremCorollaryAttr : TagAttribute ←
  registerTagAttribute `megatheorem_corollary
    "Proved PaperLib corollary or instance intentionally depending on megatheorems."
    (ref := `megatheorem_corollary)

/-- Returns `true` when `declName` carries `@[megatheorem]` in `env`. -/
public def hasMegatheoremTag (env : Environment) (declName : Name) : Bool :=
  megatheoremAttr.hasTag env declName

/-- Returns `true` when `declName` carries `@[megatheorem_corollary]` in `env`. -/
public def hasMegatheoremCorollaryTag (env : Environment) (declName : Name) : Bool :=
  megatheoremCorollaryAttr.hasTag env declName

/-- Canonical module declaring the classical Riemann Hypothesis megatheorem. -/
public def zetaRhMegatheoremModule : Name :=
  `PaperLib.NumberTheory.LFunctions.RiemannHypothesis

/-- Canonical module declaring the Dirichlet Generalized Riemann Hypothesis megatheorem. -/
public def dirichletGrhMegatheoremModule : Name :=
  `PaperLib.NumberTheory.LFunctions.GeneralizedRiemannHypothesis

/-- Returns `true` when `mod` is one of the two canonical RH / Dirichlet-GRH modules. -/
public def isConjectureAxiomModule (mod : Name) : Bool :=
  mod == zetaRhMegatheoremModule || mod == dirichletGrhMegatheoremModule

/-- Returns the owning module `Name` for `declName` in `env`. -/
public def declOwningModule (env : Environment) (declName : Name) : Name :=
  match env.getModuleIdxFor? declName with
  | some idx => env.header.moduleNames[idx.toNat]?.getD env.mainModule
  | none => env.mainModule

/-- Returns `true` when `mod` is a non-`Meta` submodule strictly under `PaperLib.*`. -/
public def isAllowedMegatheoremModule (mod : Name) : Bool :=
  (`PaperLib).isPrefixOf mod &&
    mod != `PaperLib &&
    !(`PaperLib.Meta).isPrefixOf mod

private def isCompilerAuxSegment (s : String) : Bool :=
  s.startsWith "_" || s.startsWith "eq_" || s.startsWith "match_" || s.startsWith "proof_"

private partial def stripCompilerAuxParent (n : Name) : Option Name :=
  let base := (privateToUserName? n).getD n
  let rec go (cur : Name) (stripped : Bool) : Option Name :=
    match cur with
    | .str p s =>
      if isCompilerAuxSegment s then
        go p true
      else if stripped then
        some cur
      else
        none
    | .num p _ => go p true
    | .anonymous => none
  go base false

/-- Returns `true` when `declName` (or its same-module parent declaration if
`declName` is a compiler-synthesized proof/match auxiliary) carries
`@[megatheorem]` or `@[megatheorem_corollary]`. -/
public def hasMegatheoremAllowance (env : Environment) (declName : Name) : Bool :=
  if hasMegatheoremTag env declName || hasMegatheoremCorollaryTag env declName then
    true
  else
    match stripCompilerAuxParent declName with
    | some parent =>
      env.getModuleIdxFor? parent == env.getModuleIdxFor? declName &&
        (hasMegatheoremTag env parent || hasMegatheoremCorollaryTag env parent)
    | none => false

/-- Pure kernel-environment check resolving a private `<thm>.megatheoremAx` axiom
in a non-`Meta` `PaperLib.*` module to its paired `@[megatheorem]` theorem `Name`. -/
public def megatheoremTheoremOfAxiom? (env : Environment) (axName : Name) : Option Name := do
  guard (isPrivateName axName)
  let privEnv := env.setExporting false
  let .axiomInfo axVal ← privEnv.find? axName
    | none
  let axMod := declOwningModule privEnv axName
  guard (isAllowedMegatheoremModule axMod)
  let .str thmName "megatheoremAx" ← privateToUserName? axName
    | none
  guard (axName == mkPrivateNameCore axMod (.str thmName "megatheoremAx"))
  let .thmInfo thmVal ← privEnv.find? thmName
    | none
  guard (privEnv.getModuleIdxFor? thmName == privEnv.getModuleIdxFor? axName)
  guard (hasMegatheoremTag privEnv thmName)
  guard (thmVal.levelParams == axVal.levelParams && thmVal.type == axVal.type)
  guard (thmVal.value == mkConst axName (axVal.levelParams.map mkLevelParam))
  return thmName

/-- Returns `true` iff `axName` is a valid `megatheorem`-elaborated kernel axiom in `env`. -/
public def isValidMegatheoremAxiom (env : Environment) (axName : Name) : Bool :=
  (megatheoremTheoremOfAxiom? env axName).isSome

/-- Elaborates `megatheorem foo <sig>` into a monomorphic `private axiom foo.megatheoremAx <sig>`
plus `@[megatheorem] theorem foo <sig>` backed by that private axiom. -/
elab doc?:(docComment)? attrs?:(Parser.Term.attributes)? ("public ")?
    "megatheorem " id:declId sig:declSig : command => do
  let env0 ← getEnv
  let mainMod := env0.mainModule
  if mainMod == `Papers || (`Papers).isPrefixOf mainMod then
    throwError "`megatheorem` is forbidden in `Papers.*`; declare canonical missing pillars in `PaperLib.*`."
  unless isAllowedMegatheoremModule mainMod do
    throwError m!"`megatheorem` is forbidden in `{mainMod}`; declare canonical missing pillars in a non-`Meta` `PaperLib.*` module."
  let (rawId, _) := expandDeclIdCore id
  let axShort := rawId ++ `megatheoremAx
  let axIdent := mkIdentFrom id axShort
  let axDeclId ← match id with
    | `(Parser.Command.declId| $_:ident $[.{$us,*}]?) =>
      `(Parser.Command.declId| $axIdent $[.{$us,*}]?)
    | _ => throwUnsupportedSyntax
  elabCommand (← `(command| $[$doc?]? private axiom $axDeclId $sig))
  let currNs ← getCurrNamespace
  let env ← getEnv
  let privAxName := mkPrivateName env (currNs ++ axShort)
  let some (.axiomInfo axVal) := env.find? privAxName
    | throwError m!"internal error: failed to locate private axiom `{privAxName}`"
  let thmName := currNs ++ rawId
  liftCoreM do
    let propOk ← MetaM.run' (isProp axVal.type)
    unless propOk do
      throwErrorAt sig m!"megatheorem `{thmName}` must have a `Prop` target type, got `{axVal.type}`"
    addDecl <| .thmDecl {
      name := thmName
      levelParams := axVal.levelParams
      type := axVal.type
      value := mkConst privAxName (axVal.levelParams.map mkLevelParam)
    }
    megatheoremAttr.setTag thmName
  addDeclarationRangesFromSyntax thmName (← getRef) id
  liftTermElabM do
    addDocString' thmName id doc?
    if let some attrs := attrs? then
      let attrInsts ← elabDeclAttrs attrs
      for inst in attrInsts do
        if inst.name == `simp then
          throwErrorAt attrs m!"`@[simp]` is forbidden on `megatheorem {thmName}` to prevent silent megatheorem contagion."
      Term.applyAttributes thmName attrInsts

end
