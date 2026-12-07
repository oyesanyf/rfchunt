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

/-!
Intentionally empty `module` root for `RFCHunt`.
The 11 RFCHunt formal invariant modules live at top level in `formal/lean4/`
and are listed explicitly in `roots = [...]` in `lakefile.toml` so they
remain executable both via standalone `lean.exe formal/lean4/<Mod>.lean`
and via `lake build`.
-/
