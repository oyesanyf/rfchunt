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

public meta import PaperLib.Meta.Compat
public meta import PaperLib.Meta.Attributes
public meta import PaperLib.Meta.Megatheorem
public meta import PaperLib.Meta.Audit
public meta import PaperLib.Meta.VacuityAudit
public meta import PaperLib.Meta.StyleAudit
public meta import PaperLib.Meta.Linters

/-!
# `PaperLib.Meta.AuditSuite` — Compile-Time Verification of All PaperLib Gates

Exercises `#sr_verify`, `#sr_verify_constructive`, `#sr_verify_against`,
`#sr_check_nonvacuous`, `#sr_witness`, and `#sr_check_idiomatic` during
`lake build` to confirm all adapted `PaperLib.Meta` gates pass under strict
`[leanOptions]`.
-/

public meta section

namespace PaperLib.Meta.AuditSuite

/-- Domain helper decision predicate for compile-time audit verification. -/
@[expose] def strictBoundaryPass (hasAuth : Bool) (isForbid : Bool) : Bool :=
  hasAuth && !isForbid

/-- Frozen specification proposition for `#sr_verify_against`. -/
@[expose] def strictBoundarySpec : Prop :=
  ∀ (a : Bool), strictBoundaryPass a true = false

/-- Proved theorem checking fail-closed forbid dominance without `Classical.choice`. -/
@[sr_security]
theorem strict_boundary_forbid_dominates (a : Bool) (hf : a = true ∨ a = false) :
    strictBoundaryPass a true = false := by
  cases hf with
  | inl h => simp [strictBoundaryPass, h]
  | inr h => simp [strictBoundaryPass, h]

/-- Exact match to `strictBoundarySpec` for `#sr_verify_against`. -/
theorem strict_boundary_matches_spec : strictBoundarySpec := by
  intro a
  cases a <;> rfl

#sr_verify strict_boundary_forbid_dominates
#sr_verify_constructive strict_boundary_forbid_dominates
#sr_verify_against strict_boundary_matches_spec strictBoundarySpec
#sr_check_nonvacuous strict_boundary_forbid_dominates
#sr_check_idiomatic strict_boundary_forbid_dominates
#sr_witness strict_boundary_forbid_dominates : strictBoundaryPass true false = true := rfl

end PaperLib.Meta.AuditSuite
