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

public meta import Lean.Meta.Tactic.Simp

/-!
# `PaperLib.Meta.Attributes` — Domain-Partitioned `simp` Attributes

Registers domain-scoped `simp` attributes using core `Lean.Meta.Tactic.Simp`
(zero Mathlib imports) so canonical normalization rules stay modular without
polluting the global `[simp]` discrimination tree.
-/

public meta section

/-- Algebra-domain `simp` attribute. -/
register_simp_attr sr_algebra
/-- Number-theory-domain `simp` attribute. -/
register_simp_attr sr_number_theory
/-- Analysis-domain `simp` attribute. -/
register_simp_attr sr_analysis
/-- Combinatorics-domain `simp` attribute. -/
register_simp_attr sr_combinatorics
/-- Geometry-domain `simp` attribute. -/
register_simp_attr sr_geometry
/-- Probability-domain `simp` attribute. -/
register_simp_attr sr_probability
/-- Logic-domain `simp` attribute. -/
register_simp_attr sr_logic
/-- Theoretical-computer-science-domain `simp` attribute. -/
register_simp_attr sr_tcs
/-- Special-functions-domain `simp` attribute. -/
register_simp_attr sr_special_fn
/-- Security-invariant-domain `simp` attribute for RFCHunt extensions. -/
register_simp_attr sr_security
