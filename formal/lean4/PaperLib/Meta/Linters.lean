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

public import PaperLib.Meta.Megatheorem
public import PaperLib.Meta.Linter.Common
public import PaperLib.Meta.Linter.SorryStatement
public import PaperLib.Meta.Linter.SetOption
public import PaperLib.Meta.Linter.ForbidAxioms
public import PaperLib.Meta.Linter.StructurePropField
public import PaperLib.Meta.Linter.UnusedPropHyp

public meta section

namespace PaperLib.Meta.Linters

/-- Canonical array of all zero-Batteries `PaperLib` environment linters executed by `runLinter`. -/
def allEnvLinters : Array PaperLib.Meta.EnvLinter :=
  #[forbidExtraAxioms, sorryStatement, structurePropField, unusedExplicitPropHyp]

end PaperLib.Meta.Linters
