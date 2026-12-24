/-
Copyright 2026 Google LLC
Adapted for RFCHunt (Lake-root-aware for RFCHunt + PaperLib).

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
# Shared declaration-ownership and axiom audits for RFCHunt & PaperLib

Audits `RFCHunt` (11 invariant modules + `RFCHunt` root), `PaperLib`, or explicit built modules
(`--module <Mod>`) for duplicate declarations and transitive axiom compliance (`propext`,
`Classical.choice`, `Quot.sound`, plus kernel-verified `PaperLib.*` `.megatheoremAx` constants
gated by `@[megatheorem]`/`@[megatheorem_corollary]`).
-/

open Lean

namespace AxiomAudit

def allowedAxioms : List Name := [``propext, ``Classical.choice, ``Quot.sound]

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

def declOwningMod (env : Environment) (declName : Name) : Name :=
  (env.getModuleIdxFor? declName).bind (env.allImportedModuleNames[·.toNat]?) |>.getD env.mainModule

/-- True iff `mod` is strictly under `PaperLib.*` (excluding root `PaperLib` and `Meta`). -/
def isAllowedMegatheoremMod (mod : Name) : Bool :=
  (`PaperLib).isPrefixOf mod && mod != `PaperLib && !(`PaperLib.Meta).isPrefixOf mod

/-- Return `some thmName` iff `axName` is a private `<thmName>.megatheoremAx` axiom in a
non-`Meta` `PaperLib.*` module paired with an identical `@[megatheorem]` theorem. -/
def megatheoremAxiomInfo? (env : Environment) (megaSet : NameSet) (axName : Name) :
    Option Name := do
  guard (isPrivateName axName)
  let privEnv := env.setExporting false
  let .axiomInfo axVal ← privEnv.checked.get.find? axName | none
  let axMod := declOwningMod privEnv axName
  guard (isAllowedMegatheoremMod axMod)
  let .str thmName "megatheoremAx" ← privateToUserName? axName | none
  guard (axName == mkPrivateNameCore axMod (.str thmName "megatheoremAx"))
  let .thmInfo thmVal ← privEnv.checked.get.find? thmName | none
  guard (privEnv.getModuleIdxFor? thmName == privEnv.getModuleIdxFor? axName)
  guard (megaSet.contains thmName && thmVal.levelParams == axVal.levelParams && thmVal.type == axVal.type)
  guard (thmVal.value == mkConst axName (axVal.levelParams.map mkLevelParam))
  return thmName

def pathToModule (p : System.FilePath) : Name :=
  (p.withExtension "").components.foldl Name.mkStr .anonymous

partial def collectLeanModules (dir : System.FilePath) : IO (Array Name) := do
  if !(← dir.pathExists) then return #[]
  let mut acc := #[]
  for entry in ← dir.readDir do
    if ← entry.path.isDir then
      acc := acc ++ (← collectLeanModules entry.path)
    else if entry.path.extension == some "lean" then
      acc := acc.push (pathToModule entry.path)
  return acc

def auditedModules (roots : Array Name) : IO (Array Name) := do
  let mut acc := #[]
  for root in roots do
    if root == `RFCHunt then
      for m in rfchuntRootModules do
        let fp : System.FilePath := s!"{m}.lean"
        if ← fp.pathExists then
          unless acc.contains m do acc := acc.push m
    else
      let rootStr := root.toString
      let subMods ← collectLeanModules rootStr
      if root == `Papers && subMods.isEmpty then continue
      if ← (s!"{rootStr}.lean" : System.FilePath).pathExists then
        unless acc.contains root do acc := acc.push root
      for sm in subMods do
        unless acc.contains sm do acc := acc.push sm
  return acc

def inAuditedTarget (roots explicitMods : Array Name) (mod : Name) : Bool :=
  (explicitMods ++ roots).any (fun r => mod == r || r.isPrefixOf mod) ||
  (roots.contains `RFCHunt && rfchuntRootModules.contains mod)

structure SharedAxiomsState where
  seen   : NameMap (Array Name) := {}
  axioms : NameSet := {}

abbrev SharedAxiomsM := ReaderT Environment (StateM SharedAxiomsState)

private partial def collectAxiomsShared (c : Name) : SharedAxiomsM Unit := do
  let s ← get
  if let some axs := s.seen.find? c then
    modify fun st => { st with axioms := axs.foldl (·.insert ·) st.axioms }
    return
  let saved := s.axioms
  modify fun st => { st with axioms := {}, seen := st.seen.insert c #[] }
  let collect (e : Expr) : SharedAxiomsM Unit := e.getUsedConstants.forM collectAxiomsShared
  match (← read).checked.get.find? c with
  | some (.axiomInfo v) => modify (fun st => { st with axioms := st.axioms.insert c }) *> collect v.type
  | some (.defnInfo v) | some (.thmInfo v) | some (.opaqueInfo v) => collect v.type *> collect v.value
  | some (.ctorInfo v) | some (.recInfo v) => collect v.type
  | some (.inductInfo v) => collect v.type *> v.ctors.forM collectAxiomsShared
  | some (.quotInfo _) | none => pure ()
  let result := (← get).axioms.toArray.qsort Name.lt
  modify fun st => { seen := st.seen.insert c result, axioms := result.foldl (·.insert ·) saved }

def collectAxiomsBatch (env : Environment) (decls : Array Name) : Array (Name × Array Name) :=
  let go : SharedAxiomsM _ := decls.mapM fun d => do
    collectAxiomsShared d
    return (d, ((← get).seen.find? d).getD #[])
  (go.run (env.setExporting false)).run' {}

abbrev AxiomCacheM := ReaderT Environment (StateM (NameMap Bool))

/-- Memoized check of whether `c` transitively reaches any non-foundational axiom. -/
partial def reachesNonFoundationalAxiom (c : Name) : AxiomCacheM Bool := do
  if let some res := (← get).find? c then return res
  modify (·.insert c false)
  let anyExpr (es : Array Expr) : AxiomCacheM Bool :=
    es.anyM (·.getUsedConstants.anyM reachesNonFoundationalAxiom)
  let res ← match (← read).checked.get.find? c with
    | some (.axiomInfo v) => if !allowedAxioms.contains c then pure true else anyExpr #[v.type]
    | some (.defnInfo v) | some (.thmInfo v) | some (.opaqueInfo v) => anyExpr #[v.type, v.value]
    | some (.ctorInfo v) | some (.recInfo v) => anyExpr #[v.type]
    | some (.inductInfo v) => (anyExpr #[v.type]) <||> v.ctors.anyM reachesNonFoundationalAxiom
    | some (.quotInfo _) | none => pure false
  modify (·.insert c res)
  return res

private partial def stripCompilerAuxParent (n : Name) : Option Name :=
  let rec go (cur : Name) (stripped : Bool) : Option Name :=
    match cur with
    | .str p s =>
      if #["_", "eq_", "match_", "proof_"].any (s.startsWith ·) then go p true
      else if stripped then some cur else none
    | .num p _ => go p true
    | .anonymous => none
  go ((privateToUserName? n).getD n) false

/-- Read serialized `TagAttribute` declaration names directly from `.olean` `ModuleData.entries`. -/
unsafe def collectTaggedDecls (env : Environment) (extName : Name) : NameSet := Id.run do
  let mut out : NameSet := {}
  for md in env.header.moduleData do
    for (ename, entries) in md.entries do
      if ename == extName then
        for entry in entries do
          out := out.insert (unsafeCast entry : Name)
  return out

def hasAllowanceInSets (env : Environment) (megaSet corSet : NameSet) (decl : Name) : Bool :=
  let allowed (d : Name) := megaSet.contains d || corSet.contains d
  allowed decl || (stripCompilerAuxParent decl).any fun parent =>
    env.getModuleIdxFor? parent == env.getModuleIdxFor? decl && allowed parent

private def foundationalBit (c : Name) : UInt8 :=
  if c == ``propext then 1
  else if c == ``Classical.choice then 2
  else if c == ``Quot.sound then 4
  else 0

abbrev FoundationalMaskM := ReaderT Environment (StateM (NameMap UInt8))

/-- Memoized 3-bit mask of foundational axioms (`propext`, `Classical.choice`, `Quot.sound`)
transitively reached by `c`. -/
partial def foundationalAxiomMask (c : Name) : FoundationalMaskM UInt8 := do
  if let some res := (← get).find? c then return res
  modify (·.insert c 0)
  let foldConsts (cs : Array Name) (init : UInt8) : FoundationalMaskM UInt8 := do
    let mut acc := init
    for u in cs do
      if acc == 7 then break
      acc := acc ||| (← foundationalAxiomMask u)
    return acc
  let res ← match (← read).checked.get.find? c with
    | some (.axiomInfo v) => foldConsts v.type.getUsedConstants (foundationalBit c)
    | some (.defnInfo v) | some (.thmInfo v) | some (.opaqueInfo v) =>
      foldConsts v.value.getUsedConstants (← foldConsts v.type.getUsedConstants 0)
    | some (.ctorInfo v) | some (.recInfo v) => foldConsts v.type.getUsedConstants 0
    | some (.inductInfo v) =>
      foldConsts v.ctors.toArray (← foldConsts v.type.getUsedConstants 0)
    | some (.quotInfo _) | none => pure 0
  modify (·.insert c res)
  return res

/-- Audit every declaration defined in `roots` or `explicitMods`. -/
unsafe def auditResults (roots explicitMods : Array Name) :
    CoreM (Nat × Nat × Array String × Array String) := do
  let env ← getEnv
  let privEnv := env.setExporting false
  let megaSet := collectTaggedDecls env `megatheorem
  let corSet := collectTaggedDecls env `megatheorem_corollary
  let modNames := env.allImportedModuleNames
  let (candidates, initMsgs) := env.constants.fold (init := (#[], #[])) fun (cands, msgs) d _ =>
    match (env.getModuleIdxFor? d).bind (modNames[·.toNat]?) with
    | some m =>
      if !inAuditedTarget roots explicitMods m then (cands, msgs)
      else
        let msgs :=
          if !isAllowedMegatheoremMod m && (megaSet.contains d || corSet.contains d) then
            msgs.push s!"  {d} ({m}) → forbidden `@[megatheorem]`/`@[megatheorem_corollary]` tag outside non-`Meta` PaperLib.*"
          else msgs
        (cands.push d, msgs)
    | none => (cands, msgs)
  let mut messages := initMsgs
  let nonPure := (candidates.filterM reachesNonFoundationalAxiom |>.run privEnv).run' {}
  let mut distinctMegaAxs : NameSet := {}
  let mut distinctMegaThms : NameSet := {}
  for (declName, axs) in collectAxiomsBatch env nonPure do
    let extra := axs.filter (!allowedAxioms.contains ·)
    if extra.isEmpty then continue
    let declMod := declOwningMod env declName
    let mut invalid : Array Name := #[]
    for ax in extra do
      if let some thmName := megatheoremAxiomInfo? env megaSet ax then
        distinctMegaAxs := distinctMegaAxs.insert ax
        distinctMegaThms := distinctMegaThms.insert thmName
      else invalid := invalid.push ax
    if !invalid.isEmpty then
      messages := messages.push s!"  {declName} ({declMod}) → disallowed axiom(s) {invalid.toList}"
      continue
    let inPaperLib := declMod == `PaperLib || (`PaperLib).isPrefixOf declMod
    let isSelf := (privEnv.checked.get.find? declName matches some (.axiomInfo _)) &&
      (megatheoremAxiomInfo? env megaSet declName).isSome
    if inPaperLib && !isSelf && !hasAllowanceInSets env megaSet corSet declName then
      messages := messages.push
        s!"  {declName} ({declMod}) → megatheorem contagion without `@[megatheorem_corollary]`: {extra.toList}"
  let usedAxioms : Array String :=
    if !messages.isEmpty then #[]
    else
      let stdMask : UInt8 := ((do
        let mut acc : UInt8 := 0
        for d in candidates do
          if acc == 7 then break
          acc := acc ||| (← foundationalAxiomMask d)
        return acc).run privEnv).run' {}
      let usedStd := (allowedAxioms.filter fun a => (stdMask &&& foundationalBit a) != 0).toArray.map toString
      let usedMegas := (distinctMegaThms.toArray.map toString).qsort (· < ·)
      usedStd ++ usedMegas
  return (candidates.size, distinctMegaAxs.size, usedAxioms, messages)

def report (label : String) (audited megaCount : Nat) (usedAxioms messages : Array String) : IO UInt32 := do
  if messages.isEmpty then
    IO.println s!"axioms: audited {audited} declaration(s) in [{label}]; \
      all within foundational axioms {allowedAxioms} + {megaCount} valid PaperLib megatheorem(s)."
    IO.println s!"axioms-used: {(toJson usedAxioms).compress}"
    return 0
  IO.eprintln s!"axioms: {messages.size} declaration(s) in [{label}] violate axiom/megatheorem policy:"
  messages.forM IO.eprintln
  IO.eprintln s!"foundational allowed: {allowedAxioms}"
  return 1

end AxiomAudit

namespace DuplicateDeclarations

def check (env : Environment) (localModules : NameSet) : IO UInt32 := do
  let modules := env.allImportedModuleNames
  let mut localNames : NameSet := {}
  for i in [:modules.size] do
    if localModules.contains modules[i]! then
      localNames := env.header.moduleData[i]!.constNames.foldl (·.insert ·) localNames
  let mut owners : NameMap Name := {}
  let mut collisions : Array (Name × Name × Name) := #[]
  let mut collisionNames : NameSet := {}
  for i in [:modules.size] do
    let mod := modules[i]!
    for name in env.header.moduleData[i]!.constNames do
      if !localNames.contains name then continue
      match owners.find? name with
      | none => owners := owners.insert name mod
      | some prev =>
        if prev != mod && (localModules.contains mod || localModules.contains prev) then
          collisions := collisions.push (name, prev, mod)
          collisionNames := collisionNames.insert name
        if localModules.contains mod then owners := owners.insert name mod
  let mut explicitNames : NameSet := {}
  unless collisionNames.isEmpty do
    for i in [:modules.size] do
      for (name, _) in declRangeExt.getModuleEntries env i do
        if collisionNames.contains name then explicitNames := explicitNames.insert name
  let mut bad := 0
  for (name, prev, mod) in collisions do
    if explicitNames.contains name || !isReservedName env name then
      IO.eprintln s!"duplicate-declarations: {name} is declared in both {prev} and {mod}"
      bad := bad + 1
  if bad != 0 then
    IO.eprintln "Keep one canonical declaration and import its module from the other files."
    return 1
  IO.println s!"duplicate-declarations: checked {localModules.size} local modules and \
    {modules.size - localModules.size} dependency modules; no duplicate declarations."
  return 0

end DuplicateDeclarations

structure CliConfig where
  roots : Array Name := #[]
  explicitModules : Array Name := #[]

private def usage : String := "usage: axioms [--root <Lib>] [--module <Mod>] [<Lib>...]"

private partial def parseArgs (args : List String) (cfg : CliConfig := {}) : Except String CliConfig :=
  match args with
  | [] => .ok <| if cfg.roots.isEmpty && cfg.explicitModules.isEmpty then { roots := #[`RFCHunt, `PaperLib] } else cfg
  | "--root" :: r :: rest => parseArgs rest { cfg with roots := cfg.roots.push r.toName }
  | "--module" :: m :: rest => parseArgs rest { cfg with explicitModules := cfg.explicitModules.push m.toName }
  | arg :: rest =>
    if arg.startsWith "-" then .error s!"unknown flag: {arg}"
    else parseArgs rest { cfg with roots := cfg.roots.push arg.toName }

unsafe def main (args : List String) : IO UInt32 := do
  if args.any fun a => a == "-h" || a == "--help" then
    IO.println usage
    return 0
  let cfg ← match parseArgs args with
    | .ok v => pure v
    | .error err => IO.eprintln s!"axioms: {err}\n{usage}"; return 2
  try
    initSearchPath (← findSysroot)
    let mut modules ← AxiomAudit.auditedModules cfg.roots
    for m in cfg.explicitModules do
      unless modules.contains m do modules := modules.push m
    if modules.isEmpty then
      throw <| IO.userError s!"no modules found for roots={cfg.roots.toList} modules={cfg.explicitModules.toList}"
    let env ← importModules (modules.map ({ module := ·, importAll := true })) {} (trustLevel := 1024) (loadExts := false)
    let localModules := env.allImportedModuleNames.foldl
      (init := modules.foldl (·.insert ·) ({} : NameSet)) fun s m =>
        if cfg.explicitModules.any fun em => m == em || em.isPrefixOf m then s.insert m else s
    let status ← DuplicateDeclarations.check env localModules
    if status != 0 then return status
    let (audited, megaCount, usedAxioms, messages) ← Prod.fst <$> Core.CoreM.toIO
      (AxiomAudit.auditResults cfg.roots cfg.explicitModules)
      { fileName := "<axioms>", fileMap := default } { env }
    let label := ", ".intercalate ((cfg.roots ++ cfg.explicitModules).toList.map toString)
    AxiomAudit.report label audited megaCount usedAxioms messages
  catch e =>
    IO.eprintln s!"axioms: {e}"
    return 1
