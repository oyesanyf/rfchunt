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
# `module-system`: enforce that every `RFCHunt` and `PaperLib` module opts into `module`

Inspects built `.olean` files with `readModuleData` (`ModuleData.isModule = true`), falling back
to a leading `module` keyword scan on unbuilt peer sources.

Usage: `lake exe module-system [--module <Mod>...] [LibOrMod...]`
-/

open Lean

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

private def unquoteSeg (c : String) : String :=
  if c.startsWith "«" && c.endsWith "»" && c.length >= 2 then ((c.drop 1).dropEnd 1).toString else c

def pathToModule (p : System.FilePath) (stripExt : Bool := true) : Name :=
  let base := if stripExt then p.withExtension "" else p
  (base.components.filter fun s => s != "" && s != ".").foldl (fun n c => .str n (unquoteSeg c)) .anonymous

def parseModuleArg (raw : String) : Name :=
  let s := raw.trimAscii.toString
  if s.isEmpty then .anonymous
  else if s.contains '/' || s.endsWith ".lean" then
    let clean := if s.endsWith "/" then (s.dropEnd 1).toString else s
    pathToModule clean (stripExt := clean.endsWith ".lean")
  else
    let flush (c : List Char) (a : Name) := if c.isEmpty then a else .str a (String.ofList c.reverse)
    let rec go : List Char → Bool → List Char → Name → Name
      | [], _, cur, acc => flush cur acc
      | '«' :: r, q, cur, acc => go r true (if q then '«' :: cur else cur) acc
      | '»' :: r, q, cur, acc => go r false (if q then cur else '»' :: cur) acc
      | '.' :: r, true, cur, acc => go r true ('.' :: cur) acc
      | '.' :: r, false, cur, acc => go r false [] (flush cur acc)
      | ch :: r, q, cur, acc => go r q (ch :: cur) acc
    go s.toList false [] .anonymous

def moduleSourcePath (m : Name) : System.FilePath := Lean.modToFilePath "." m "lean"

def moduleSubdirPath (m : Name) : System.FilePath :=
  System.mkFilePath (m.components.map (·.toString (escape := false)))

partial def collectLeanModules (dir : System.FilePath) : IO (Array Name) := do
  if !(← dir.pathExists) then return #[]
  let mut acc := #[]
  for entry in ← dir.readDir do
    if ← entry.path.isDir then
      acc := acc ++ (← collectLeanModules entry.path)
    else if entry.path.extension == some "lean" then
      acc := acc.push (pathToModule entry.path)
  return acc

def auditedModulesFor (root : Name) : IO (Array Name) := do
  if root == `RFCHunt then
    let mut acc := #[]
    for m in rfchuntRootModules do
      if ← (moduleSourcePath m).pathExists then
        acc := acc.push m
    return acc
  let head := if ← (moduleSourcePath root).pathExists then #[root] else #[]
  return head ++ (← collectLeanModules (moduleSubdirPath root))

@[noinline] def getIsModule (modData : ModuleData) : BaseIO Bool := return modData.isModule

def moduleIsOptedIn (m : Name) : IO (Option Bool) := do
  let oleanPath ← try findOLean m catch _ => return none
  let exists_ ← if ← oleanPath.pathExists then pure true else
    match m.components.foldl (fun d _ => d.bind (·.parent)) (some oleanPath) with
    | some dir => (dir / s!"{m.getRoot}.leanpkg").pathExists
    | none => pure false
  if !exists_ then return none
  let (data, region) ← readModuleData oleanPath
  let isModule ← getIsModule data
  unsafe region.free
  return some isModule

private partial def skipBlockComment (depth : Nat) : List Char → Option (List Char)
  | [] => none
  | '/' :: '-' :: r => skipBlockComment (depth + 1) r
  | '-' :: '/' :: r => if depth == 1 then some r else skipBlockComment (depth - 1) r
  | _ :: r => skipBlockComment depth r

private partial def hasLeadingModuleKeyword : List Char → Bool
  | [] => false
  | '/' :: '-' :: r => (skipBlockComment 1 r).any hasLeadingModuleKeyword
  | '-' :: '-' :: r => hasLeadingModuleKeyword ((r.dropWhile (· != '\n')).drop 1)
  | 'm' :: 'o' :: 'd' :: 'u' :: 'l' :: 'e' :: tail =>
    tail.head?.all fun t => !(t.isAlphanum || t == '_' || t == '\'' || t == '!' || t == '?')
  | c :: r => c.isWhitespace && hasLeadingModuleKeyword r

def moduleSourceHasHeader (m : Name) : IO Bool := do
  let path := moduleSourcePath m
  return (← path.pathExists) && hasLeadingModuleKeyword (← IO.FS.readFile path).toList

private partial def parseCliArgs
    (args : List String) (acc : Array String := #[]) : Except String (Option (Array String)) :=
  match args with
  | [] => .ok (some acc)
  | "-h" :: _ | "--help" :: _ => .ok none
  | "--module" :: m :: rest => parseCliArgs rest (acc.push m)
  | ["--module"] => .error "module-system: `--module` requires a module name argument."
  | arg :: rest =>
    if let some m := arg.dropPrefix? "--module=" then parseCliArgs rest (acc.push m.toString)
    else if arg.startsWith "--" then .error s!"module-system: unknown flag `{arg}` (see `--help`)."
    else parseCliArgs rest (acc.push arg)

def main (args : List String) : IO UInt32 := do
  let rootArgs ← match parseCliArgs args with
    | .ok (some rs) => pure rs
    | .ok none =>
      IO.println "Usage: lake exe module-system [--module <Mod>...] [LibOrMod...]"
      return 0
    | .error msg => IO.eprintln msg; return 2
  initSearchPath (← findSysroot)
  let roots := if rootArgs.isEmpty then #[`RFCHunt, `PaperLib] else rootArgs.map parseModuleArg
  let label := ", ".intercalate (roots.toList.map toString)
  let mut allModules : Array Name := #[]
  for root in roots do
    let modules ← auditedModulesFor root
    if root == `Papers && modules.all (· == `Papers) then
      IO.println "module-system: Papers has 0 submodules yet; skipping."
      continue
    if modules.isEmpty then
      IO.eprintln s!"module-system: found 0 modules under {root} (checked `{moduleSourcePath root}` and `{moduleSubdirPath root}/`)."
      return 1
    allModules := allModules ++ modules

  let mut seen : Std.HashSet Name := {}
  let mut total := 0
  let mut built := 0
  let mut sourceFallback := 0
  let mut bad : Array Name := #[]
  for m in allModules do
    if seen.contains m then continue
    seen := seen.insert m
    total := total + 1
    match ← moduleIsOptedIn m with
    | some ok =>
      built := built + 1
      unless ok do bad := bad.push m
    | none =>
      if ← moduleSourceHasHeader m then sourceFallback := sourceFallback + 1
      else
        IO.eprintln s!"module-system: no `.olean` for {m} and `{moduleSourcePath m}` lacks leading `module` header (did `lake build` run?)"
        bad := bad.push m
  if bad.isEmpty && total > 0 && built == 0 then
    IO.eprintln s!"module-system: found 0 built `.olean` files across {total} module(s) under [{label}] (did `lake build` run?)."
    return 1
  if bad.isEmpty then
    let detail := if sourceFallback == 0 then ""
      else s!" ({built} via .olean, {sourceFallback} unbuilt source(s) via `module` header)"
    IO.println s!"module-system: all {total} module(s) under [{label}] opt into the module system{detail}."
    return 0
  IO.eprintln s!"module-system: {bad.size} of {total} module(s) under [{label}] do not opt \
    into the module system (compiled `.olean` has isModule = false or lacks `module` header):"
  for m in bad do IO.eprintln s!"  {m}"
  IO.eprintln "Add `module` as the first line of each file and use `public import` where needed."
  return 1
