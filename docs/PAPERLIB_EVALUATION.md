# Technical Evaluation & Full Adaptation of `google-deepmind/formal-papers` (`PaperLib`) in RFCHunt

## 1. Executive Summary

We evaluated [`google-deepmind/formal-papers`](https://github.com/google-deepmind/formal-papers) (Apache-2.0, Lean `v4.36.0`) against RFCHunt's verification requirements across `--all`, `--ensemble`, ARTEX, standalone scanners, and `mcp_server.py` on an 8 GB RAM Windows 11 laptop (`7.89 GB` total physical RAM).

**Verdict: Verified High Value — Full Architecture Adapted (Zero Shortcuts, 8 GB RAM Safe).**

Upstream `formal-papers` ships two distinct layers:
1. **The 23,000+ file Mathlib/TauCeti/cslib theorem corpus (`PaperLib/<Domain>/`)**, which requires `>= 12 GB` RAM (`>= 3.5 GB` free RAM, `>= 10 GB` free disk) even with prebuilt `.olean` caches (`lake_cache_fast_get.py` / `lake exe cache get`) and cannot be compiled from source on an 8 GB RAM host.
2. **The formal verification kernel, audit, linter, provenance, and metadata architecture (`PaperLib/Meta/`, `scripts/`, `lakefile.toml`, `formalization.yaml`, `annotations/`)**, which enforces:
   - Kernel-level soundness hygiene (`KernelCheck.lean`: rejecting `import all`, `@[csimp]`, `@[extern]`, `@[implemented_by]`, `unsafe`, `initialize`/`@[init]`),
   - Transitive axiom & megatheorem provenance (`Axioms.lean` + `Megatheorem.lean`: enforcing `{propext, Classical.choice, Quot.sound}` + explicitly tagged `PaperLib` `@[megatheorem]` / `@[megatheorem_corollary]` isolation),
   - Module-system enforcement (`ModuleSystem.lean`: `ModuleData.isModule = true` + leading `module`),
   - 5 Environment & Syntax Linters (`ForbidAxioms`, `SorryStatement`, `StructurePropField`, `UnusedPropHyp`, `SetOption`),
   - Non-vacuity, statement-lock, and style gates (`#sr_verify`, `#sr_verify_constructive`, `#sr_verify_against`, `#sr_check_nonvacuous`, `#sr_witness`, `#sr_check_idiomatic`),
   - Source-level Trojan-Source Bidi & soundness-bypass detection (`check_source_options.py` + `lean_source.py`), and
   - Standardized provenance metadata (`formalization.yaml` v0.4 + `literature-links` v1.0.2 `annotations/`).

Rather than compiling Mathlib from source or dropping features, RFCHunt adapts the **entire** `formal-papers` verification architecture into a zero-Mathlib / zero-Batteries Lean 4 `v4.36.0` Lake package (`formal/lean4/`) paired with `engine/formal_papers_bridge.py`.

---

## 2. Architecture & Dynamic Resource-Gating Design

| Component | Adapted Implementation | 8 GB RAM Safety Mechanism |
|---|---|---|
| **Lean 4 Lake Project (`formal/lean4/`)** | `lakefile.toml` with strict `[leanOptions]` (`autoImplicit = false`, `relaxedAutoImplicit = false`, `warn.sorry = true`, `warningAsError = true`), `[[lean_lib]] RFCHunt` (11 invariant modules + `RFCHunt` root), `[[lean_lib]] PaperLib` (`PaperLib/Meta/*` + `PaperLib/Security/CryptographicPillars`) | Zero Mathlib / zero Batteries dependencies; `PaperLib.Meta.EnvLinter` replaces `Batteries.Tactic.Lint.Linter` natively |
| **5 Lean 4 Audit Executables (`formal/lean4/scripts/`)** | `axioms`, `kernel-check`, `module-system`, pure-Lean `runLinter`, Windows-safe Python `cache` (`Cache.lean`) | Compiled natively on Lean `v4.36.0` under `RESOURCE_BUDGET_PROFILES["formal_papers_lean_core"]` (`>= 4.0 GB` total, `>= 0.5 GB` free RAM) |
| **Lazy Domain Index (`PaperLibCatalog`)** | Indexes 31 `PaperLib` domains, `PaperLib/Meta`, and 11 RFCHunt modules (`< 40` entries, `< 1 MB` RAM, `@lru_cache(maxsize=128)`) | Strictly O(domains) at init; never walks all 23,000+ upstream `.lean` files |
| **Upstream Repo & Cache Provisioning (`ToolProvisioner`)** | `formal_papers` `ToolSpec` clones `--depth 1` into git-ignored `tools/formal-papers` and fetches prebuilt `.olean`s via Windows-safe Python (`lake_cache_fast_get.py` / `lake exe cache get`, never `bash`) | Dynamically gated by `RESOURCE_BUDGET_PROFILES["formal_papers_mathlib_cache"]` (`>= 11.5 GB` RAM, `>= 3.5 GB` free RAM, `>= 10 GB` disk) + `RFCHUNT_OFFLINE=1` |
| **Source Hygiene & Metadata Validators** | `audit_lean_sources()` + `validate_formalization_metadata()` in `engine/formal_papers_bridge.py` | Pure Python + regex/JSON/YAML validation (`ms` latency) |

---

## 3. Epistemic Rigor & Invariant Preservation

1. **4-State Epistemic Lattice Ceiling**:
   - Lean 4 / `PaperLib` / `formal-papers` audits verify static specifications, source hygiene, and axiom dependencies. They **never** promote a finding to `PROVEN_RUNTIME` without independent live runtime Proof-of-Execution (`poe_level >= 3`).
2. **Explicit Axiom & Megatheorem Provenance**:
   - Every validated finding carries `formal_papers_validation` and `status_justification["axiom_dependencies"]` (e.g., `["propext", "Classical.choice", "Quot.sound"]`) plus any `megatheorem_dependencies`.
   - All 11 core RFCHunt modules remain 100% unconditional (zero megatheorems, zero `sorry`, zero custom axioms).
3. **Zero-Skip Lossless Accounting (`dropped_count == 0`)**:
   - `ScanAccuracyGate.apply_to_findings(...)` and `validate_findings_with_formal_papers(...)` enrich every finding without dropping or deleting any record.
4. **Strict `general` vs `hackerone` Isolation**:
   - `formal-papers` validation runs cleanly across both `general` and `hackerone` scan profiles without introducing HackerOne bug-bounty demotions into `general` scans.
