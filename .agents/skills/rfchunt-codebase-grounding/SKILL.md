---
name: rfchunt-codebase-grounding
description: >-
  Grounds AI agents working inside c:\harfile\rfchunt to the real codebase architecture,
  formal Lean 4 <-> Python kernel correspondences, strict general vs. hackerone scan profile
  boundaries, zero-skip lossless accounting, and 8 GB RAM safe verification commands.
  Use before editing engine modules, adding scanners, or making epistemic or security claims.
---

# RFCHunt Codebase Grounding Runbook

Use this skill to anchor code changes, audits, and security claims to verified ground truth inside `c:\harfile\rfchunt`. Never invent file paths, CLI flags, MCP tool names, or test results—verify every claim directly against the modules and verification commands below.

## 1. Authoritative Architecture Map

| Domain | Canonical Source Files | Machine-Checked Lean 4 Counterpart |
| :--- | :--- | :--- |
| **4-State Epistemic Lattice** | `engine/epistemic_state.py` | `formal/lean4/EpistemicPromotionInvariants.lean` |
| **6-Technique Z3 Proof Oracles** | `engine/proof_oracle_suite.py` | `formal/lean4/ProofOracleInvariants.lean` |
| **12 Multi-Language Evidence Verifiers & Patch-Delta** | `engine/evidence_verifiers.py`, `engine/poe_container_verifier.py` | `formal/lean4/EvidenceVerifierInvariants.lean` |
| **4-Stage AI Replicator Shield (Module 25)** | `engine/replicator_shield.py`, `engine/replicator_harness.py`, `engine/host_containment.py`, `rules/semgrep/ai_replicator_defense.yaml` | `formal/lean4/ReplicatorContainmentInvariants.lean` |
| **ROGUE-AI Guardrails & Agent Defense Plugin** | `engine/rogue_ai_guardrail_gate.py`, `engine/bench_plugin.py`, `engine/merkle_audit.py` | `formal/lean4/RogueGuardrailInvariants.lean`, `formal/lean4/MerkleAuditInvariants.lean` |
| **Quantum-Ready CBOM & PQC (Module 24)** | `engine/pqc_cbom_scanner.py`, `rules/semgrep/pqc_cbom_crypto.yaml` | — (CycloneDX 1.6 + Semgrep AST + live TLS wire probe) |
| **Scan Profile Isolation (`general` vs `hackerone`)** | `engine/scan_accuracy_gate.py`, `engine/evidence_standard_gate.py`, `engine/asset_scope_gate.py` | `formal/lean4/AuthorizationInvariants.lean` |
| **Pre-Testing Program Scope & Acceptable-Rules Schema** | `engine/program_scope_schema.py`, `.agents/skills/rfchunt-program-scope-schema/SKILL.md` | `formal/lean4/DraftQualityGate.lean` (`missing_program_schema_rejected`, `program_schema_violation_rejected`, `draft_gate_requires_program_schema`) |
| **Execution, Network & ADB Boundaries** | `engine/execution_policy.py`, `engine/safe_network_validator.py`, `engine/android_studio_bridge.py` | `formal/lean4/TrustedClosure.lean` |
| **Orchestration, CLI & MCP Parity** | `engine/ensemble_orchestrator.py`, `engine/cli_parser.py`, `engine/cli_dispatcher.py`, `engine/cli_cmd_scanners.py`, `engine/cli_common.py`, `mcp_server.py`, `engine/standalone_runtime.py` | — |

## 2. Non-Negotiable Grounding Invariants

1. **Zero-Skip Lossless Accounting**: Every scan and consensus output MUST preserve `dropped_count == 0`. `REFUTED` and `UNRESOLVED` findings remain recorded with `status_justification`, never silently deleted.
2. **Strict `general` vs. `hackerone` Separation**:
   - Default `scan_profile="general"` preserves ALL severities (`INFO`..`CRITICAL`) with **zero** HackerOne bug-bounty demotions.
   - Explicit `scan_profile="hackerone"` enforces STRIDE trust-boundary, 4-tier evidence standard, asset-scope/large-alloc/DoS gates, HIGH/CRITICAL-only floor, and read-only pre-hunt email RL ingestion (`engine/gmail_h1_rl_ingester.py`).
3. **Zero Static Tool Exclusion**: Gate heavy/Docker tools dynamically via `RESOURCE_BUDGET_PROFILES` and `evaluate_resource_budget(...)` in `engine/ensemble_orchestrator.py`.
4. **Execution & OS Safety**: Always `shell=False` + `CREATE_NO_WINDOW` on Windows; keep all environment and `PATH` additions strictly process-scoped (never persist host-wide environment mutations); never commit `.env.local`, `*.db`, `bin/`, `tools/`, or `reports/`.
5. **Single Rule File**: Keep `AGENTS.md` as the only workspace rule file (do not create `GEMINI.md` or `.agents/rules/*`). Put procedural runbooks in `.agents/skills/<name>/SKILL.md`.

## 3. Grounding Verification Commands (8 GB RAM Safe)

Run strictly sequentially with `$env:RFCHUNT_OFFLINE = "1"` and `%TEMP%` `--basetemp`:

```powershell
$py = "C:\Users\oyesanyf\AppData\Local\Python\pythoncore-3.14-64\python.exe"
$env:RFCHUNT_OFFLINE = "1"
$env:PYTHONDONTWRITEBYTECODE = "1"

# 1. Run full AI Replicator + Lean 4 + Skill Grounding Harness
& $py benchmarks\eval_replicator_defense.py --json

# 2. Run Epistemic Rigor Benchmark (Suites A, B, C)
& $py benchmarks\eval_epistemic_rigor.py

# 3. Compile Lean 4 formal invariants (zero sorry)
& "C:\harfile\rfchunt\tools\lean4\lean-4.36.0-windows\bin\lean.exe" formal\lean4\ReplicatorContainmentInvariants.lean
& "C:\harfile\rfchunt\tools\lean4\lean-4.36.0-windows\bin\lean.exe" formal\lean4\EvidenceVerifierInvariants.lean

# 4. Validate Semgrep rulesets (single-worker)
$env:SEMGREP_ENABLE_VERSION_CHECK = "0"
& "C:\Users\oyesanyf\AppData\Local\Python\pythoncore-3.14-64\Scripts\semgrep.exe" --validate --config rules\semgrep\ai_replicator_defense.yaml
```

## 4. Checklist Before Claiming Completion

- [ ] Syntax check (`py_compile`) passes on every edited Python file.
- [ ] Any new CLI command handler is registered in `engine/cli_parser.py`, `engine/cli_dispatcher.py`, AND `register_cli_commands(...)` at the bottom of `engine/cli_cmd_scanners.py`.
- [ ] Any new MCP tool in `mcp_server.py` calls `self._reject_shell_execution(args)` (never expose a raw `command` execution parameter; use `candidate_command` for static inspection) and supports the `folder` alias.
- [ ] Live CLI smoke test (`python main.py <mode> --json`) and targeted `pytest` pass with exit code `0`.
