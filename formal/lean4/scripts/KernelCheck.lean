/-
Copyright 2026 Google LLC
Adapted for RFCHunt.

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

import Lean

/-!
# `KernelCheck.lean`: kernel-level hygiene and baseline declaration lock

Inspects compiled module data in the Lean kernel to reject:
- `import all`
- compiler overrides (`@[csimp]`, `@[extern]`, `@[implemented_by]`)
- `unsafe` declarations and `initialize` / `@[init]` hooks
- newly minted axioms or megatheorems (when `--forbid-new-axioms` is passed)
- deletions, signature edits, visibility reductions, or non-proof definition/opaque body edits to
  pre-existing public declarations (when `--baseline <Mod> <Base.lean>` is passed).
-/

open Lean

private def parseMod (s : String) : Name :=
  let flush (c : List Char) (a : Name) :=
    if c.isEmpty then a else .str a (String.ofList c.reverse)
  let rec go : List Char → Bool → List Char → Name → Name
    | [], _, cur, acc => flush cur acc
    | '«' :: r, q, cur, acc => go r true (if q then '«' :: cur else cur) acc
    | '»' :: r, q, cur, acc => go r false (if q then cur else '»' :: cur) acc
    | '.' :: r, true, cur, acc => go r true ('.' :: cur) acc
    | '.' :: r, false, cur, acc => go r false [] (flush cur acc)
    | ch :: r, q, cur, acc => go r q (ch :: cur) acc
  go s.trimAscii.toString.toList false [] .anonymous

private def proofTypeIn? (env : Environment) (lctx : LocalContext) (e : Expr) : IO (Option Expr) := do
  let coreCtx : Core.Context := { fileName := "<kernel-check>", fileMap := default }
  try
    let (res, _) ← ((do
      if ← Meta.isProof e then return some (← Meta.inferType e) else return none
    ).run' { lctx }).toIO coreCtx { env }
    return res
  catch _ =>
    return none

private partial def eqModProofs (baseEnv privEnv : Environment)
    (bLctx fLctx : LocalContext) (b f : Expr) (nextId : Nat) (allowSorry : Bool) : IO Bool := do
  let rec go (bL fL : LocalContext) (be fe : Expr) (nid : Nat) : IO Bool := do
    if be.equal fe then return true
    if allowSorry && be.isAppOf ``sorryAx then return true
    if let (some bTy, some fTy) :=
        (← proofTypeIn? baseEnv bL be, ← proofTypeIn? privEnv fL fe) then
      return ← go bL fL bTy fTy nid
    match be, fe with
    | .mdata _ b', _ => go bL fL b' fe nid
    | _, .mdata _ f' => go bL fL be f' nid
    | .app bf ba, .app ff fa =>
      if !(← go bL fL bf ff nid) then return false
      go bL fL ba fa nid
    | .lam bn bt bb bi, .lam fn ft fb fi =>
      if bi != fi || !(← go bL fL bt ft nid) then return false
      let id : FVarId := { name := .num `_kernel_check nid }
      let fv := Expr.fvar id
      go (bL.mkLocalDecl id bn bt bi) (fL.mkLocalDecl id fn ft fi)
        (bb.instantiate1 fv) (fb.instantiate1 fv) (nid + 1)
    | .forallE bn bt bb bi, .forallE fn ft fb fi =>
      if bi != fi || !(← go bL fL bt ft nid) then return false
      let id : FVarId := { name := .num `_kernel_check nid }
      let fv := Expr.fvar id
      go (bL.mkLocalDecl id bn bt bi) (fL.mkLocalDecl id fn ft fi)
        (bb.instantiate1 fv) (fb.instantiate1 fv) (nid + 1)
    | .letE bn bt bv bb nd, .letE fn ft fv fb nd' =>
      if nd != nd' || !(← go bL fL bt ft nid) || !(← go bL fL bv fv nid) then
        return false
      let id : FVarId := { name := .num `_kernel_check nid }
      let fvar := Expr.fvar id
      go (bL.mkLetDecl id bn bt bv nd) (fL.mkLetDecl id fn ft fv nd')
        (bb.instantiate1 fvar) (fb.instantiate1 fvar) (nid + 1)
    | .proj bt bi bs, .proj ft fi fs =>
      if bt != ft || bi != fi then return false
      go bL fL bs fs nid
    | _, _ => return false
  go bLctx fLctx b f nextId

private def isUserDecl (n : Name) : Bool :=
  !isPrivateName n && !n.isInternalDetail

private def baselineOptions : Options :=
  ({} : Options)
    |>.setBool `pp.unicode.fun true
    |>.setBool `autoImplicit false
    |>.setBool `relaxedAutoImplicit false
    |>.set `maxSynthPendingDepth (3 : Nat)
    |>.setBool `warningAsError false
    |>.setBool `warn.sorry false

private def isLocalMultiCtorInd (env : Environment) (modIdx : ModuleIdx) (ind : Name) : Bool :=
  env.getModuleIdxFor? ind == some modIdx &&
    match env.checked.get.find? ind with
    | some (.inductInfo iv) => iv.ctors.length >= 2
    | _ => false

private def isCompilerCtorIdxImpl (env : Environment) (modIdx : ModuleIdx) : Name → Bool
  | .str (.str ind "ctorIdx") "_impl" => isLocalMultiCtorInd env modIdx ind
  | _ => false

private def isCompilerCtorIdx (env : Environment) (modIdx : ModuleIdx) (n target : Name) : Bool :=
  match n with
  | .str ind "ctorIdx" => target == .str n "_impl" && isLocalMultiCtorInd env modIdx ind
  | _ => false

private unsafe def checkModule
    (mod : Name) (hasBaseline : Bool) (baseEnv? : Option Environment) (forbidNewAxioms : Bool) :
    IO (Array String) := do
  let mut issues : Array String := #[]
  let note (msg : String) : String := s!"{mod}: {msg}"
  if hasBaseline && baseEnv?.isNone then
    issues := issues.push (note "baseline file failed to elaborate")
  let pubEnv? ←
    if baseEnv?.isSome then
      pure (some (← importModules #[{ module := mod }] {} (level := .exported)))
    else
      pure none
  let privEnv := (← importModules #[{ module := mod, importAll := true }] {}).setExporting false
  let some modIdx := privEnv.getModuleIdx? mod
    | return #[s!"{mod}: module not found in environment"]
  let modData := privEnv.header.moduleData[modIdx.toNat]!
  if modData.imports.any (·.importAll) then
    issues := issues.push (note "`import all` is forbidden")
  if !(Compiler.CSimp.ext.ext.getModuleEntries privEnv modIdx).isEmpty then
    issues := issues.push (note "@[csimp] is forbidden")
  let baseLocal : PHashMap Name ConstantInfo := (baseEnv?.map (·.constants.map₂)).getD {}
  let basePriv? : Option Environment := baseEnv?.map (·.setExporting false)
  for name in modData.constNames do
    if let some ci := privEnv.checked.get.find? name then
      if ci.isUnsafe && !isCompilerCtorIdxImpl privEnv modIdx name then
        issues := issues.push (note s!"{name}: unsafe declaration")
      if forbidNewAxioms then
        if let .axiomInfo av := ci then
          let kept ← match basePriv?, baseLocal.find? name with
            | some basePriv, some (.axiomInfo bv) =>
              if bv.levelParams != av.levelParams then pure false
              else eqModProofs basePriv privEnv {} {} bv.type av.type 0 (allowSorry := false)
            | _, _ => pure false
          if !kept then
            issues := issues.push (note s!"{name}: new axiom/megatheorem is forbidden")
    if isExtern privEnv name then
      issues := issues.push (note s!"{name}: @[extern] is forbidden")
    if let some impl := Compiler.getImplementedBy? privEnv name then
      if !isCompilerCtorIdx privEnv modIdx name impl then
        issues := issues.push (note s!"{name}: @[implemented_by] is forbidden")
    if hasInitAttr privEnv name || isIOUnitInitFn privEnv name
        || (getInitFnNameFor? privEnv name).isSome then
      issues := issues.push (note s!"{name}: initialize/@[init] is forbidden")
  if let (some baseEnv, some pubEnv) := (baseEnv?, pubEnv?) then
    let basePub := baseEnv.setExporting true
    let basePriv := baseEnv.setExporting false
    for (name, bci) in baseLocal.toList do
      if isUserDecl name then
        if let some bpub := basePub.find? name then
          match pubEnv.find? name with
          | none => issues := issues.push (note s!"missing locked declaration `{name}`")
          | some fci =>
            let sameSig ←
              if fci.levelParams != bci.levelParams then pure false
              else eqModProofs basePriv privEnv {} {} bci.type fci.type 0 (allowSorry := false)
            if !sameSig then
              issues := issues.push (note s!"altered signature of `{name}`")
            else if bpub.hasValue && !fci.hasValue then
              issues := issues.push (note s!"reduced visibility of `{name}`")
            else match bci, (privEnv.find? name).getD fci with
              | .defnInfo bv, .defnInfo fv =>
                if !(← eqModProofs basePriv privEnv {} {} bv.value fv.value 0 (allowSorry := true)) then
                  issues := issues.push (note s!"altered definition of `{name}`")
              | .opaqueInfo bv, .opaqueInfo fv =>
                if !(← eqModProofs basePriv privEnv {} {} bv.value fv.value 0 (allowSorry := true)) then
                  issues := issues.push (note s!"altered definition of `{name}`")
              | .inductInfo bv, .inductInfo fv =>
                if fv.ctors != bv.ctors then
                  issues := issues.push (note s!"altered constructors of `{name}`")
              | .thmInfo _, .thmInfo _
              | .ctorInfo _, .ctorInfo _ | .recInfo _, .recInfo _
              | .axiomInfo _, .axiomInfo _ | .axiomInfo _, .thmInfo _ => pure ()
              | _, _ => issues := issues.push (note s!"altered kind of `{name}`")
  return issues

private structure CliConfig where
  forbidNewAxioms : Bool := false
  targets : Array (Name × Option String) := #[]

private partial def parseArgs (args : List String) (cfg : CliConfig := {}) :
    Except String CliConfig :=
  match args with
  | [] => .ok cfg
  | "--forbid-new-axioms" :: rest => parseArgs rest { cfg with forbidNewAxioms := true }
  | "--module" :: m :: rest =>
    parseArgs rest { cfg with targets := cfg.targets.push (parseMod m, none) }
  | "--baseline" :: m :: p :: rest =>
    parseArgs rest { cfg with targets := cfg.targets.push (parseMod m, some p) }
  | flag :: _ =>
    .error s!"kernel-check: invalid or incomplete argument `{flag}`"

unsafe def main (args : List String) : IO UInt32 := do
  let cfg ← match parseArgs args with
    | .ok c => pure c
    | .error msg => IO.eprintln msg; return 2
  if cfg.targets.isEmpty then
    IO.eprintln "usage: kernel-check [--forbid-new-axioms] \
      [--module <Mod>]... [--baseline <Mod> <Base.lean>]..."
    return 2
  initSearchPath (← findSysroot)
  let mut prepared : Array (Name × Bool × Option Environment) := #[]
  for (mod, basePath?) in cfg.targets do
    match basePath? with
    | none => prepared := prepared.push (mod, false, none)
    | some basePath =>
      enableInitializersExecution
      let env? ← Elab.runFrontend (← IO.FS.readFile basePath) baselineOptions basePath mod
      prepared := prepared.push (mod, true, env?)
  let mut failed := false
  let mut checkedCount := 0
  for (mod, hasBase, baseEnv?) in prepared do
    checkedCount := checkedCount + 1
    for msg in ← checkModule mod hasBase baseEnv? cfg.forbidNewAxioms do
      IO.eprintln msg
      failed := true
  unless failed do
    IO.println s!"kernel-check: verified {checkedCount} module(s) with zero hygiene/override violations."
  return if failed then 1 else 0
