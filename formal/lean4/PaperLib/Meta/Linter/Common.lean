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

public meta import Lean.Elab.Command
public meta import Lean.Meta.Match.MatcherInfo

/-!
# `PaperLib.Meta.Linter.Common`

Shared `InfoTree` traversal, `MetaM` command-elaboration helpers, and the
zero-Batteries `PaperLib.Meta.EnvLinter` interface for `PaperLib` and `RFCHunt`
environment linters.
-/

public meta section

namespace PaperLib.Meta

open Lean Meta

/-- Zero-Batteries environment linter descriptor mirroring `Batteries.Tactic.Lint.Linter`. -/
structure EnvLinter where
  /-- Symbolic linter identifier. -/
  name : Name := .anonymous
  /-- Summary printed when zero declarations trigger this linter. -/
  noErrorsFound : String := "No linter errors"
  /-- Summary printed when one or more declarations trigger this linter. -/
  errorsFound : String := "Linter errors found"
  /-- Checks a single declaration `declName` and returns `some msg` on violation. -/
  test : Name → MetaM (Option MessageData)

/-- Tag attribute marking `PaperLib.Meta.EnvLinter` declarations for `lake exe runLinter`. -/
public initialize envLinterAttr : TagAttribute ←
  registerTagAttribute `env_linter
    "Registers a zero-Batteries PaperLib environment linter."
    (ref := `env_linter)

/-- Returns `true` for compiler-generated auxiliary declarations skipped by environment linters. -/
def isAutoDecl (declName : Name) : MetaM Bool := do
  let env ← getEnv
  if declName.isInternal || declName.isInternalDetail then
    return true
  if isAuxRecursor env declName || isNoConfusion env declName ||
      isCasesOnRecursor env declName || isBRecOnRecursor env declName then
    return true
  if (getMatcherInfoCore? env declName).isSome then
    return true
  if let .str _ s := declName then
    if s == "inj" || s == "injEq" || s == "sizeOf_spec" || s == "ctorIdx" ||
        s == "noConfusionType" || s == "noConfusion" ||
        s == "elim" || s == "below" || s == "ibelow" || s == "binductionOn" || s == "brecOn" then
      return true
  return false

/-- Evaluates `linters` across `decls`, returning `(linter, #[(decl, msg), ...])` pairs. -/
def runEnvLinters (decls : Array Name) (linters : Array EnvLinter) :
    CoreM (Array (EnvLinter × Array (Name × MessageData))) := do
  let mut out : Array (EnvLinter × Array (Name × MessageData)) := #[]
  for l in linters do
    let mut errs : Array (Name × MessageData) := #[]
    for d in decls do
      if let some msg ← MetaM.run' (l.test d) then
        errs := errs.push (d, msg)
    out := out.push (l, errs)
  return out

end PaperLib.Meta

variable {m : Type → Type} (σ : Type) [Monad m]

open Lean Elab Meta

/-- A copy of `ContextInfo.runMetaM` that preserves messages and current filename. -/
def Lean.Elab.ContextInfo.runMetaMInCommandElabM {α}
    (info : ContextInfo) (lctx : LocalContext) (x : MetaM α) :
    Command.CommandElabM α := do
  let x := (withLocalInstances lctx.decls.toList.reduceOption x).run
    { lctx := lctx } { mctx := info.mctx }
  let initHeartbeats ← IO.getNumHeartbeats
  let ((a, _), st) ←
    x.toIO {
      options := info.options,
      currNamespace := info.currNamespace,
      openDecls := info.openDecls,
      fileName := (← getFileName),
      fileMap := info.fileMap,
      initHeartbeats
    }
    {
      env := info.env,
      ngen := info.ngen,
      infoState := ← getInfoState,
      traceState := ← getTraceState
    }
  modify fun s =>
    { s with
      messages := s.messages ++ st.messages,
      infoState := st.infoState,
      traceState := st.traceState
    }
  return a

/-- Visit nodes in an infotree, scoping `MonadStateOf σ` to each branch. -/
partial def Lean.Elab.InfoTree.visitStateOf [MonadStateOf σ m]
    (visit : ContextInfo → Info → (children : PersistentArray InfoTree) → m Unit) :
    InfoTree → m Unit :=
  go none
where go
  | ctx?, context ctx t => go (ctx.mergeIntoOuter? ctx?) t
  | some ctx, node i cs => do
    let s ← getThe σ
    visit ctx i cs
    discard <| cs.toList.mapM (go <| i.updateContext? ctx)
    set s
  | _, _ => pure ()
