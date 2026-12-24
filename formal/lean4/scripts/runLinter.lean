/-
Copyright 2026 Google LLC
Adapted for RFCHunt (zero-Mathlib / zero-Batteries pure Lean 4 core).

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
import Lake.CLI.Main
import PaperLib.Meta.Linters

/-!
# Pure-Lean `runLinter` driver for `RFCHunt` and `PaperLib`

Executes all zero-Batteries `PaperLib.Meta.EnvLinter` checks (`forbidExtraAxioms`,
`sorryStatement`, `structurePropField`, `unusedExplicitPropHyp`, alongside
compile-time `setOptionLinter`), transitive axiom / `@[constructive_zf]` /
megatheorem anti-contagion audits, and `PaperLib` docstring checks without
importing `Batteries` or `Mathlib`.
-/

open Lean Core Meta Lake
open System (FilePath)

def rfchuntRootModules : Array Name := #[
  `RFCHunt,
  `ArtRewardInvariants,
  `AuthorizationInvariants,
  `EpistemicPromotionInvariants,
  `EvidenceVerifierInvariants,
  `ExplorablePathAccuracyInvariants,
  `HttpFramingInvariants,
  `MeetSemilatticeInvariants,
  `MerkleAuditInvariants,
  `NextGenRLInvariants,
  `ProofOracleInvariants,
  `ReplicatorContainmentInvariants,
  `RogueGuardrailInvariants,
  `TrustedClosure
]

def getDeclsFilterModuleName (includeModule : Name → Bool) : CoreM (Array Name) := do
  let env ← getEnv
  let modules := env.header.moduleNames.map includeModule
  return env.constants.map₁.fold (init := #[]) fun decls declName _ =>
    if modules[env.const2ModIdx[declName]?.get!]! then decls.push declName else decls

private def linterAllowedAxioms : Array Name := #[`propext, `Classical.choice, `Quot.sound]
private def linterConstructiveZfAllowedAxioms : Array Name := #[`propext, `Quot.sound]

def declOwningMod (env : Environment) (declName : Name) : Name :=
  (env.getModuleIdxFor? declName).bind (env.header.moduleNames[·.toNat]?) |>.getD env.mainModule

def isAllowedMegatheoremMod (mod : Name) : Bool :=
  (`PaperLib).isPrefixOf mod && mod != `PaperLib && !(`PaperLib.Meta).isPrefixOf mod

unsafe def collectTaggedDecls (env : Environment) (extName : Name) : NameSet := Id.run do
  let mut out : NameSet := {}
  for md in env.header.moduleData do
    for (ename, entries) in md.entries do
      if ename == extName then
        for entry in entries do
          out := out.insert (unsafeCast entry : Name)
  return out

private partial def stripCompilerAuxParent (n : Name) : Option Name :=
  let rec go (cur : Name) (stripped : Bool) : Option Name :=
    match cur with
    | .str p s =>
      if #["_", "eq_", "match_", "proof_"].any (s.startsWith ·) then go p true
      else if stripped then some cur else none
    | .num p _ => go p true
    | .anonymous => none
  go ((privateToUserName? n).getD n) false

private def hasMegaAllowance (env : Environment) (megaSet corSet : NameSet) (decl : Name) : Bool :=
  let allowed (d : Name) := megaSet.contains d || corSet.contains d
  allowed decl || (stripCompilerAuxParent decl).any fun parent =>
    env.getModuleIdxFor? parent == env.getModuleIdxFor? decl && allowed parent

private def isValidMegatheoremAx (env : Environment) (megaSet : NameSet) (axName : Name) : Bool :=
  (do
    guard (isPrivateName axName)
    let privEnv := env.setExporting false
    let .axiomInfo axVal ← privEnv.find? axName | none
    let axMod := declOwningMod privEnv axName
    guard (isAllowedMegatheoremMod axMod)
    let .str thmName "megatheoremAx" ← privateToUserName? axName | none
    guard (axName == mkPrivateNameCore axMod (.str thmName "megatheoremAx"))
    let .thmInfo thmVal ← privEnv.find? thmName | none
    guard (privEnv.getModuleIdxFor? thmName == privEnv.getModuleIdxFor? axName)
    guard (megaSet.contains thmName && thmVal.levelParams == axVal.levelParams && thmVal.type == axVal.type)
    guard (thmVal.value == mkConst axName (axVal.levelParams.map mkLevelParam))).isSome

structure LinterConfig where
  showHelp : Bool := false
  noBuild : Bool := false
  fastNoWorkspace : Bool := false
  inShard : Bool := false

def parseLinterArgs (args : List String) : LinterConfig × List String :=
  args.foldl (init := ({}, [])) fun (cfg, specs) arg =>
    match arg with
    | "-h" | "--help"        => ({ cfg with showHelp := true }, specs)
    | "--no-build"           => ({ cfg with noBuild := true }, specs)
    | "--fast-no-workspace"  => ({ cfg with fastNoWorkspace := true }, specs)
    | "--in-shard"           => ({ cfg with inShard := true }, specs)
    | _                      => (cfg, arg :: specs)
  |>.map id List.reverse

def initLinterSearchPath : IO Unit := do
  let mut extra : System.SearchPath := []
  if ((← IO.getEnv "LEAN_PATH").getD "").trimAscii.toString == "" then
    let mut dirs : Array FilePath := #[]
    let rootLib : FilePath := ".lake/build/lib/lean"
    if ← rootLib.isDir then dirs := dirs.push rootLib
    let pkgsDir : FilePath := ".lake/packages"
    if ← pkgsDir.isDir then
      for entry in (← pkgsDir.readDir).qsort (·.fileName < ·.fileName) do
        let lib := entry.path / ".lake" / "build" / "lib" / "lean"
        if ← lib.isDir then dirs := dirs.push lib
    extra := dirs.toList
  Lean.initSearchPath (← Lean.findSysroot) extra

def oleanOrLeanpkgExists (mod : Name) (olean : FilePath) : IO Bool := do
  if ← olean.pathExists then return true
  match mod.components.foldl (fun d _ => d.bind (·.parent)) (some olean) with
  | some dir => (dir / s!"{mod.getRoot}.leanpkg").pathExists
  | none => return false

def findExistingOLean? (mod : Name) : IO (Option FilePath) := do
  let p ← try Lean.findOLean mod catch _ => return none
  return if ← oleanOrLeanpkgExists mod p then some p else none

private def relPathToModuleName (p : FilePath) : Name :=
  ((p.withExtension "").components.filter fun c => c != "" && c != ".").foldl (init := .anonymous)
    fun acc c =>
      let unq :=
        if c.startsWith "«" && c.endsWith "»" && c.length >= 2 then
          ((c.drop 1).dropEnd 1).toString
        else c
      .str acc unq

private partial def collectSubdirLeanModules (dir : FilePath) : IO (Array Name) := do
  if !(← dir.isDir) then return #[]
  let mut acc : Array Name := #[]
  for entry in (← dir.readDir).qsort (·.fileName < ·.fileName) do
    if entry.fileName.startsWith "." then continue
    if ← entry.path.isDir then
      acc := acc ++ (← collectSubdirLeanModules entry.path)
    else if entry.path.extension == some "lean" then
      acc := acc.push (relPathToModuleName entry.path)
  return acc

def resolveGroupForSpec (rawSpec : String) : IO (String × Array Name × (Name → Bool)) := do
  let s0 := rawSpec.trimAscii.toString
  if s0 == "RFCHunt" then
    let mut mods : Array Name := #[]
    for m in rfchuntRootModules do
      if ← (Lean.modToFilePath "." m "lean").pathExists then
        mods := mods.push m
    return ("RFCHunt", mods, fun m => rfchuntRootModules.contains m)
  if s0 == "PaperLib" then
    let head := if ← ("PaperLib.lean" : FilePath).pathExists then #[`PaperLib] else #[]
    let sub ← collectSubdirLeanModules "PaperLib"
    let mods := head ++ sub
    return ("PaperLib", mods, fun m => m == `PaperLib || (`PaperLib).isPrefixOf m)
  let modName := relPathToModuleName (s0.replace "." "/" ++ ".lean")
  return (modName.toString, #[modName], fun m => m == modName || modName.isPrefixOf m)

unsafe def auditAxioms (groupName : String) (decls : Array Name) : CoreM Bool := do
  let env ← getEnv
  let privEnv := env.setExporting false
  let megaSet := collectTaggedDecls env `megatheorem
  let corSet := collectTaggedDecls env `megatheorem_corollary
  let zfSet := collectTaggedDecls env `constructive_zf
  let mut used : NameSet := {}
  let mut errors : Array String := #[]
  for decl in decls do
    let declMod := declOwningMod env decl
    if !isAllowedMegatheoremMod declMod && (megaSet.contains decl || corSet.contains decl) then
      errors := errors.push
        s!"[{groupName}] error: `{decl}` in `{declMod}` carries `@[megatheorem]` or `@[megatheorem_corollary]`"
      continue
    let axs ← collectAxioms decl
    used := axs.foldl (·.insert ·) used
    if zfSet.contains decl then
      let bad := axs.filter (!linterConstructiveZfAllowedAxioms.contains ·)
      unless bad.isEmpty do
        errors := errors.push
          s!"[{groupName}] error: `@[constructive_zf]` declaration `{decl}` depends on forbidden axioms: {bad}"
    else
      let extra := axs.filter (!linterAllowedAxioms.contains ·)
      unless extra.isEmpty do
        let invalid := extra.filter (!isValidMegatheoremAx env megaSet ·)
        if !invalid.isEmpty then
          errors := errors.push s!"[{groupName}] error: `{decl}` depends on forbidden axioms: {invalid}"
        else
          let inPaperLib := declMod == `PaperLib || (`PaperLib).isPrefixOf declMod
          let isSelf := (privEnv.find? decl matches some (.axiomInfo _)) && isValidMegatheoremAx env megaSet decl
          if inPaperLib && !isSelf && !hasMegaAllowance privEnv megaSet corSet decl then
            errors := errors.push
              s!"[{groupName}] error: `{decl}` in `{declMod}` depends on megatheorem axioms {extra} without `@[megatheorem_corollary]`"
  IO.println s!"[{groupName}] Axiom audit: {decls.size} declarations checked; axioms used: {used.toList.map toString}"
  for msg in errors do IO.println msg
  return !errors.isEmpty

unsafe def runPaperLibDocscan (groupName : String) (decls : Array Name) : CoreM Bool := do
  let env ← getEnv
  let megaSet := collectTaggedDecls env `megatheorem
  let undoc ← MetaM.run' do
    let mut missing : Array String := #[]
    for decl in decls do
      let mod := declOwningMod env decl
      if !(`PaperLib).isPrefixOf mod then continue
      if (← PaperLib.Meta.isAutoDecl decl) || isPrivateName decl || (← isInstance decl) || decl.isInternal then continue
      if let .str p s := decl then
        if (← isInstance p) || #["parenthesizer", "formatter", "delaborator", "quot", "noConfusionType"].contains s then
          continue
      let cinfo ← getConstInfo decl
      let kind? : Option String := match cinfo with
        | .axiomInfo .. => if isValidMegatheoremAx env megaSet decl then none else some "axiom"
        | .opaqueInfo .. => some "constant"
        | .defnInfo .. => some "definition"
        | .inductInfo .. => some "inductive"
        | _ => none
      if let some kind := kind? then
        if (← findDocString? env decl).isNone then
          missing := missing.push s!"DOCSCAN {decl} /- {kind} missing documentation string -/"
    return missing
  unless undoc.isEmpty do
    for msg in undoc.qsort (· < ·) do IO.println msg
    IO.println s!"[{groupName}] error: DOCSCAN found {undoc.size} undocumented PaperLib declaration(s)"
  return !undoc.isEmpty

unsafe def runLinterOnGroups
    (cfg : LinterConfig)
    (groups : Array (String × Array Name × (Name → Bool))) : IO Bool := do
  initLinterSearchPath
  let mut seenMods : NameSet := {}
  let mut modules : Array Name := #[]
  for (targetName, mods, _) in groups do
    for m in mods do
      if (← findExistingOLean? m).isNone then
        if cfg.noBuild then
          IO.eprintln s!"[{targetName}] Missing `.olean` for `{m}` (--no-build is set; run `lake build {targetName}` first)."
          IO.Process.exit 1
        else
          let rc ← (← IO.Process.spawn {
            cmd := (← IO.getEnv "LAKE").getD "lake", args := #["build", targetName], stdin := .null
          }).wait
          if rc != 0 then
            IO.eprintln s!"[{targetName}] `lake build {targetName}` failed with exit code {rc}."
            IO.Process.exit 1
      unless seenMods.contains m do
        seenMods := seenMods.insert m
        modules := modules.push m

  let groupName := ", ".intercalate (groups.toList.map (·.1))
  let metaLintersMod := `PaperLib.Meta.Linters
  unsafe Lean.enableInitializersExecution
  let mut imported : NameSet := {}
  let mut imports : Array Import := #[]
  for m in modules do
    unless imported.contains m do
      imported := imported.insert m
      imports := imports.push { module := m, importAll := true }
  unless imported.contains metaLintersMod do
    imports := imports.push { module := metaLintersMod, importAll := true }

  let env ← Runtime.markPersistent <|
    ← importModules imports {} (trustLevel := 1024) (loadExts := true) (leakEnv := true)
  Prod.fst <$> (CoreM.toIO · { fileName := "<runLinter>", fileMap := default } { env }) do
    let decls ← getDeclsFilterModuleName fun m => groups.any fun (_, _, pred) => pred m
    let linters := PaperLib.Meta.Linters.allEnvLinters
    let results ← PaperLib.Meta.runEnvLinters decls linters
    let mut envLintFailed := false
    for (linter, errs) in results do
      if !errs.isEmpty then
        envLintFailed := true
        IO.eprintln s!"[{groupName}] {linter.errorsFound} ({linter.name}):"
        for (d, msg) in errs do
          IO.eprintln s!"  {d}: {← msg.toString}"
      else
        IO.println s!"[{groupName}] {linter.noErrorsFound} ({linter.name})."
    let axiomFailed ← auditAxioms groupName decls
    let docscanFailed ← runPaperLibDocscan groupName decls
    let failed := envLintFailed || axiomFailed || docscanFailed
    unless failed do
      IO.println s!"-- Linting passed for {groupName} ({decls.size} declarations, {linters.size} EnvLinters + SetOption)."
    (← IO.getStdout).flush; (← IO.getStderr).flush
    return failed

unsafe def main (args : List String) : IO Unit := do
  let (cfg, specs) := parseLinterArgs args
  if cfg.showHelp then
    IO.println "Usage: runLinter [--no-build] [--fast-no-workspace] [RFCHunt] [PaperLib]..."
    IO.Process.exit 0
  let targetSpecs := if specs.isEmpty then ["RFCHunt", "PaperLib"] else specs
  let mut groups : Array (String × Array Name × (Name → Bool)) := #[]
  for sp in targetSpecs do
    groups := groups.push (← resolveGroupForSpec sp)
  let failed ← runLinterOnGroups cfg groups
  IO.Process.exit (if failed then 1 else 0)
