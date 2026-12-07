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

/-!
# `PaperLib.Meta.Audit` — Kernel Axiom Purity & Statement-Lock Gates

Provides `#sr_verify`, `#sr_verify_constructive`, and `#sr_verify_against` for
verifying current-module locality, zero `sorryAx`/custom axioms, constructive
ZF purity, and exact kernel type equivalence against frozen specification targets.
-/

public meta section

namespace PaperLib.Meta.Audit

open Lean Elab Command Meta

/-- Allowed foundational axioms in `PaperLib` and `RFCHunt`. All `sorryAx`, `Lean.ofReduceBool`,
`Lean.trustCompiler`, and user-declared axioms are strictly rejected. -/
def allowedAxioms : List Name :=
  PaperLib.Meta.Compat.foundationalAxioms

/-- Verifies current-module locality, theorem/definition kind, and transitive axiom cone. -/
def verifyConstAxioms (env : Environment) (declName : Name) : CommandElabM ConstantInfo := do
  let info ← liftCoreM <| PaperLib.Meta.Compat.findConstInfoOrThrow env declName
  if !PaperLib.Meta.Compat.isDefinedInCurrentModule env declName then
    throwError m!"[PaperLib Gate] `{declName}` is an external/imported symbol; \
      `#sr_verify` requires a theorem or definition declared in the current module."
  match info with
  | .axiomInfo _ =>
    throwError m!"[PaperLib Gate] Forbidden `axiom` declaration: `{declName}`."
  | .opaqueInfo _ =>
    throwError m!"[PaperLib Gate] Forbidden `opaque` declaration: `{declName}`."
  | .inductInfo _ | .ctorInfo _ | .recInfo _ | .quotInfo _ =>
    throwError m!"[PaperLib Gate] `{declName}` is an inductive/constructor/recursor \
      constant rather than a theorem or definition."
  | .thmInfo _ | .defnInfo _ => pure ()
  let axioms ← collectAxioms declName
  let bad := axioms.toList.filter fun ax =>
    PaperLib.Meta.Compat.forbiddenAxioms.contains ax || !allowedAxioms.contains ax
  if !bad.isEmpty then
    throwError m!"[PaperLib Gate] Disallowed axioms in `{declName}`: {bad}"
  return info

/-- Constructive ZF verification helper (`collectAxioms ⊆ {propext, Quot.sound}`). -/
def verifyConstConstructiveAxioms (env : Environment) (declName : Name) :
    CommandElabM ConstantInfo := do
  let info ← verifyConstAxioms env declName
  let axioms ← collectAxioms declName
  let bad := axioms.toList.filter fun ax =>
    ax == ``Classical.choice ||
    PaperLib.Meta.Compat.forbiddenAxioms.contains ax ||
    !PaperLib.Meta.Compat.constructiveAxioms.contains ax
  if !bad.isEmpty then
    throwError m!"[PaperLib Constructive ZF Gate] `{declName}` depends on non-constructive \
      or forbidden axiom(s) {bad} (e.g. `Classical.choice`)."
  return info

/-- Kernel verification gate: confirms current-module locality, non-axiom/opaque kind,
and transitive axiom purity via `Lean.collectAxioms`. -/
elab "#sr_verify " id:ident : command => do
  let env ← getEnv
  let declName ← liftCoreM <| realizeGlobalConstNoOverload id
  let _ ← verifyConstAxioms env declName

/-- Strict constructive ZF axiom gate forbidding `Classical.choice`. -/
elab "#sr_verify_constructive " id:ident : command => do
  let declName ← liftCoreM <| realizeGlobalConstNoOverloadWithInfo id
  let env ← getEnv
  let _ ← verifyConstConstructiveAxioms env declName

/-- Dual kernel statement-lock & axiom gate against a frozen specification `specId`. -/
elab "#sr_verify_against " proofId:ident specId:ident : command => do
  let env ← getEnv
  let proofName ← liftCoreM <| realizeGlobalConstNoOverload proofId
  let specName ← liftCoreM <| realizeGlobalConstNoOverload specId
  if proofName == specName then
    throwError m!"[PaperLib Gate] `#sr_verify_against` requires a distinct frozen \
      specification constant, got `{proofName}` twice."
  let proofInfo ← verifyConstAxioms env proofName
  let some specInfo := env.find? specName
    | throwError m!"[PaperLib Gate] Reference specification `{specName}` not found."
  if proofInfo.levelParams.length != specInfo.levelParams.length then
    throwError m!"[PaperLib Gate] Universe parameter count mismatch between \
      `{proofName}` and `{specName}`."
  let lvls := specInfo.levelParams.map Level.param
  let proofType := proofInfo.instantiateTypeLevelParams lvls
  let rawSpecType := specInfo.instantiateTypeLevelParams lvls
  let specType ←
    if rawSpecType.consumeMData.isProp then
      match specInfo.value? with
      | some _ => pure (specInfo.instantiateValueLevelParams! lvls)
      | none =>
        throwError m!"[PaperLib Gate] Specification `{specName}` has type `Prop` \
          without a definition body."
    else
      pure rawSpecType
  let eq ← liftTermElabM <| withTransparency .default <| isDefEq proofType specType
  if !eq then
    throwError m!"[PaperLib Gate] Type mismatch between `{proofName}` ({proofType}) \
      and frozen statement `{specType}` ({specType})."

end PaperLib.Meta.Audit
