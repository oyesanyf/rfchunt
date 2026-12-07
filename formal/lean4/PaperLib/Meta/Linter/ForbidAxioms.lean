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

public meta import Lean.Util.CollectAxioms
public meta import PaperLib.Meta.Megatheorem
public meta import PaperLib.Meta.Linter.Common

/-!
# `PaperLib.Meta.Linter.ForbidAxioms`

Environment linter forbidding raw `axiom` declarations, `sorryAx`,
`Lean.ofReduceBool`, `Lean.trustCompiler`, and silent megatheorem contagion.
-/

public meta section

open Lean

/-- Foundational axioms permitted across `PaperLib` and `RFCHunt`. -/
@[simp] public def allowedAxioms : Array Name :=
  #[`propext,
    `Classical.choice,
    `Quot.sound]

/-- Restricted axiom set permitted on declarations tagged `@[constructive_zf]`
(forbidding `Classical.choice` and all megatheorems). -/
@[simp] public def constructiveZfAllowedAxioms : Array Name :=
  #[`propext,
    `Quot.sound]

/-- Tag attribute marking constructive ZF declarations whose transitive axiom
cone must exclude `Classical.choice` (`axs ⊆ #[propext, Quot.sound]`). -/
public initialize constructiveZfAttr : TagAttribute ←
  registerTagAttribute `constructive_zf
    "Forbid Classical.choice in this declaration's transitive axiom cone."

/-- Returns `true` when `declName` carries the `@[constructive_zf]` attribute in `env`. -/
public def hasConstructiveZfTag (env : Environment) (declName : Name) : Bool :=
  constructiveZfAttr.hasTag env declName

/-- Checks the transitive axioms of every declaration against `allowedAxioms`,
`constructiveZfAllowedAxioms`, and the `PaperLib` megatheorem anti-contagion rules. -/
@[env_linter, simp] public def forbidExtraAxioms : PaperLib.Meta.EnvLinter where
  name := `forbidExtraAxioms
  noErrorsFound := "No constants with extra axioms"
  errorsFound := "FOUND constants with extra axioms"
  test declName := do
    let env ← getEnv
    let declMod := declOwningModule env declName
    if !isAllowedMegatheoremModule declMod &&
        (hasMegatheoremTag env declName || hasMegatheoremCorollaryTag env declName) then
      return m!"`{declName}` in `{declMod}` carries `@[megatheorem]` or \
        `@[megatheorem_corollary]`; canonical megatheorems and corollaries must live in \
        non-`Meta` `PaperLib.*` modules, never `{declMod}`"
    let c ← getConstInfo declName
    match c with
    | .axiomInfo _ =>
      if allowedAxioms.contains declName || isValidMegatheoremAxiom env declName then
        return none
      return m!"`{declName}` is a forbidden raw `axiom`! Only foundational Lean axioms and \
        `megatheorem` declarations in non-`Meta` `PaperLib.*` modules are permitted"
    | .thmInfo _
    | .defnInfo _
    | .opaqueInfo _ =>
      let axs ← Lean.collectAxioms declName
      if hasConstructiveZfTag env declName then
        unless !axs.all (constructiveZfAllowedAxioms.contains ·) do return none
        return m!"`{declName}` is tagged `@[constructive_zf]` but uses axioms `{axs}` \
          (only `{constructiveZfAllowedAxioms}` allowed)"
      let extra := axs.filter (!allowedAxioms.contains ·)
      if extra.isEmpty then
        return none
      let invalid := extra.filter (!isValidMegatheoremAxiom env ·)
      unless invalid.isEmpty do
        return m!"`{declName}` uses forbidden axiom(s) `{invalid}` \
          (full axiom cone: `{axs}`)"
      let inHorizon := declMod == `PaperLib || (`PaperLib).isPrefixOf declMod
      if inHorizon && !hasMegatheoremAllowance env declName then
        return m!"`{declName}` in `{declMod}` depends on megatheorem axiom(s) `{extra}` \
          without `@[megatheorem_corollary]`! Unmarked `PaperLib` declarations must \
          stay under standard Lean axioms; either prove `{declName}` unconditionally or \
          mark intentional megatheorem consequences `@[megatheorem_corollary]`"
      return none
    | _ => return none

end
