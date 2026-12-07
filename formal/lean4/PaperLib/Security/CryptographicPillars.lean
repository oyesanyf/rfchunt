/-
Copyright 2026 RFCHunt Contributors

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

/-!
# `PaperLib.Security.CryptographicPillars` — Canonical Security Megatheorem Pillars

Demonstrates `PaperLib.Meta.Megatheorem` (`megatheorem` + `@[megatheorem_corollary]`)
for external cryptographic hardness assumptions in `PaperLib.Security.*`, strictly
isolated from the 11 unconditional `RFCHunt` invariant modules.
-/

public section

namespace PaperLib.Security

/-- Predicate modeling preimage-resistant digest equality on distinct inputs. -/
def digestCollisionFree (h : List UInt8 → List UInt8) (a b : List UInt8) : Prop :=
  a ≠ b → h a ≠ h b

/-- External cryptographic assumption: SHA-256 is collision-resistant on short byte inputs. -/
megatheorem sha256_collision_resistance_pillar
    (h : List UInt8 → List UInt8) (a b : List UInt8) :
    digestCollisionFree h a b → a ≠ b → h a ≠ h b

/-- Intentional corollary depending on `sha256_collision_resistance_pillar`. -/
@[megatheorem_corollary]
theorem merkle_leaf_hash_distinct
    (h : List UInt8 → List UInt8) (a b : List UInt8)
    (hcr : digestCollisionFree h a b) (hne : a ≠ b) :
    h a ≠ h b :=
  sha256_collision_resistance_pillar h a b hcr hne

end PaperLib.Security
