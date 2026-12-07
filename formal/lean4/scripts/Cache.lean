/-
Copyright 2026 Google LLC
Adapted for RFCHunt (Windows-safe Python cache fetcher, zero bash invocation).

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

import Init.System.IO

/-!
# `cache`: Windows-safe FormalPapers prebuilt `.olean` cache fetcher (`lake exe cache get`)

Invokes Python `scripts/lake_cache_fast_get.py` directly (never `bash` on Windows)
when `tools/formal-papers` is present, and respects `RFCHUNT_OFFLINE=1`.
-/

private partial def findFormalPapersCacheScript? (dir : System.FilePath) :
    IO (Option (System.FilePath × System.FilePath)) := do
  let localPy := dir / "scripts" / "lake_cache_fast_get.py"
  if ← localPy.pathExists then
    return some (dir, localPy)
  let toolsFp := dir / "tools" / "formal-papers"
  let toolsPy := toolsFp / "scripts" / "lake_cache_fast_get.py"
  if ← toolsPy.pathExists then
    return some (toolsFp, toolsPy)
  match dir.parent with
  | some parent =>
    if parent == dir then return none else findFormalPapersCacheScript? parent
  | none => return none

private def usage : String :=
  "Usage: lake exe cache <get|get!> [lake_cache_fast_get.py options...]\n\n" ++
  "Fetches prebuilt Lake caches via Windows-safe Python (respects RFCHUNT_OFFLINE=1)."

private def runFetch (extraArgs : List String) : IO UInt32 := do
  if ((← IO.getEnv "RFCHUNT_OFFLINE").getD "") == "1" then
    IO.println "cache: skipped remote fetch because RFCHUNT_OFFLINE=1."
    return 0
  let cwd ← IO.currentDir
  let some (fpRoot, scriptPath) ← findFormalPapersCacheScript? cwd
    | IO.println "cache: zero-Mathlib core mode active (no tools/formal-papers cache fetch required)."
      return 0
  let pyExe := ((← IO.getEnv "RFCHUNT_PYTHON").getD "").trimAscii.toString
  let cmd := if pyExe.isEmpty then "python" else pyExe
  let child ← IO.Process.spawn {
    cmd := cmd
    args := #[scriptPath.toString, "--root", fpRoot.toString] ++ extraArgs.toArray
    stdin := .null
  }
  child.wait

def main (args : List String) : IO UInt32 := do
  match args with
  | [] | ["-h"] | ["--help"] | ["help"] =>
    IO.println usage
    return 0
  | "get" :: rest =>
    runFetch rest
  | "get!" :: rest =>
    runFetch ("--force" :: rest)
  | cmd :: _ =>
    IO.eprintln s!"cache: unknown subcommand `{cmd}`"
    IO.eprintln usage
    return 2
