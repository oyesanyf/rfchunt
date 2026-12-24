---
name: rfchunt-program-scope-schema
description: >-
  Mandatory pre-testing workflow to parse any bug bounty or HackerOne program's scope
  (`policy_scopes`, structured scopes, inline policy, email-discovered rules, and external
  linked criteria URLs such as Shopify's ineligible-issues page) into a canonical executable
  ProgramScopeSchema (`engine/program_scope_schema.py`) and enforce its acceptable/excluded
  rules before testing, cloning, scanning, or drafting. Use ALWAYS before testing any bug
  bounty program.
---

# Mandatory Pre-Testing Program Scope & Acceptable-Rules Schema Runbook

Before testing, cloning, scanning, or drafting findings for **any** bug bounty / HackerOne program, you MUST parse that program's authoritative scope and policy sources into a canonical `ProgramScopeSchema` (`rfchunt.program_scope_schema.v1`) and enforce it as executable rules. Never test a program on memory or guesswork.

## 1. Authoritative Sources Parsed Into `ProgramScopeSchema`

`engine/program_scope_schema.py` deterministically synthesizes all available program sources into a single persisted JSON rulebook (`reports/program_schemas/<handle>.json` with SHA-256 `schema_sha256`):

1. **HackerOne Structured Scopes & `policy_scopes` Pages**:
   - API `structured_scopes` / `scope_exclusions` / `weaknesses` and saved `https://hackerone.com/<handle>/policy_scopes` HTML (including separate `In Scope` / `Out of Scope` heading-scoped tables, GraphQL camelCase payloads, `<script type="application/json">`, `data-react-props`, and `window.__APOLLO_STATE__` / `__NEXT_DATA__`), JSON, or Markdown tables (`parse_policy_scopes_document`).
   - Explicit out-of-scope entries (`eligible_for_submission=False`) **always override** broader wildcards (e.g., `admin.okg.com` excluded under `*.okg.com`), CIDR ranges (`203.0.113.0/24`), and URL path prefixes (`https://example.com/api/` vs `https://example.com/admin/`).
   - Captures per-asset `eligible_for_submission`, `eligible_for_bounty`, `max_severity`, `asset_type`, and `deprecated` flags.
2. **External Linked Program Policy / Criteria URLs**:
   - Automatically discovers external criteria links inside policy text and unwraps nested HackerOne external-link modal URLs (`/redirect?signature=...&url=...`), e.g. `https://www.shopify.com/bugbounty/criteria?q=ineligible-issues`.
   - Parses headings, bullet lists, contrastive clauses, ineligible/eligible vulnerability classes, conditional chaining rules (e.g., CWE-601 open redirect ineligible unless chained to OAuth token theft/account takeover/SSRF — without polluting chain-target CWEs like CWE-287/CWE-79), deprecated SDKs (e.g., `shopify/shopify-api-php`, excluding replacement/migration targets), banned tools, and PoC/severity requirements (`parse_policy_rules_from_document`).
3. **SSRF & Network Safety Guard (Fail-Closed)**:
   - `validate_external_policy_url` and `fetch_external_policy_document` require **HTTPS only**, reject embedded credentials, control characters, non-standard ports, obfuscated numeric/hex/octal/shorthand IPs (`2130706433`, `0x7f000001`, `0177.0.0.1`, `127.1`), and block all RFC1918/loopback/link-local/IMDS (`169.254.169.254`, `::ffff:169.254.169.254`)/CGNAT/ULA hosts via `validate_target_host(..., allow_private=False)` on both the initial URL **and every HTTP redirect hop** (`_NoAutoRedirectHandler`), pinning the validated public IP (`_PinnedIPHTTPSHandler`) to prevent DNS-rebinding TOCTOU while enforcing bounded gzip/deflate decompression and non-2xx rejection.
   - External fetching is strictly **opt-in** (`allow_network=True` / `--program-schema-fetch-external`) and automatically skipped with **zero DNS lookups** under `RFCHUNT_OFFLINE=1`, `dry_run=True`, or `allow_network=False`.
4. **Email-Discovered Rules & Program Eligibility DB**:
   - Automatically merges active testing freezes (e.g., Manulife Year-End Testing Freeze), deprecated SDKs learned from triage emails (`engine/gmail_h1_rl_ingester.py`), and `ProgramEligibilityDB` RoE constraints (automation tier, `max_rps`, required attribution headers, banned tools).

## 2. Fail-Closed Enforcement Points (Automatic Across All Bounty Entrypoints)

Every HackerOne / bug-bounty entrypoint enforces `ProgramScopeSchema` automatically:

| Entrypoint | Module | Pre-Test Target Gate | Finding / Draft Rule Gate |
| :--- | :--- | :--- | :--- |
| **Core Schema Engine** | `engine/program_scope_schema.py` | `enforce_program_schema_before_testing`, `evaluate_target_against_program_schema` | `evaluate_finding_against_program_schema` |
| **HackerOne Autonomous Runner & Porter** | `engine/hackerone_porter.py` | Blocks before cloning or auditing any repo (`HackerOneAutonomousRunner.run_campaign_workflow`) | `check_hackerone_signal_exclusions`, `filter_eligible_findings`, `HackerOnePorter.port_findings`, `evaluate_hackerone_submission_violations` |
| **24/7 Autonomous Hunter** | `engine/autonomous_24x7_hunter.py` | Blocks auto-clone, `batch_targets`, active testing freezes, and live Kitesurf/proxy `target_url` before launching scouts/crawlers (`scan_profile="hackerone"` only; fail-closed) | Passes `program_schema` into eager drafts & `ScanAccuracyGate.apply_to_findings` |
| **Reusable Bounty Audit Pipeline** | `engine/bounty_audit_pipeline.py` | Blocks before `_collect_generalized_bounty_findings` (`scan_profile="hackerone"` only) | Gate 6b + `h1_sev_eligible` + `informative_prevented` SQLite reason |
| **Turnkey Autonomous Hunt Script** | `scripts/autonomous_hunt.py` | Blocks before `sync_watchlist_repo` cloning and in `_audit_single_target` before Stage 2/3 scanners (never bypassed by `--allow-blocked`) | Lossless early return `skipped_program_scope_schema` |
| **Program Flag Orchestrator** | `engine/program_flag_orchestrator.py` | Hydrates schema & pauses on active testing freeze (`paused_testing_freeze`) | Exports `program_scope_schema_sha256` & `schema_excluded_vuln_classes` |
| **Scan Accuracy Gate** | `engine/scan_accuracy_gate.py` | — | Gate 6b under `scan_profile="hackerone"` ONLY (lossless, `dropped_count == 0`) |
| **Lean 4 Formal Draft Gate** | `formal/lean4/DraftQualityGate.lean` & `engine/lean_formal_verifier.py` | — | `programSchemaParsed` & `violatesProgramSchemaRule` (`missing_program_schema_rejected`, `program_schema_violation_rejected`, `draft_gate_requires_program_schema`) |

## 3. Non-Negotiable Profile & Lossless Invariants

- **Strict `general` vs. `hackerone` Separation**: Under default `scan_profile="general"`, `ProgramScopeSchema` rules MUST NEVER demote or exclude findings; all severities (`INFO`..`CRITICAL`) remain intact.
- **Zero-Skip Lossless Accounting**: `evaluate_finding_against_program_schema` and `ScanAccuracyGate` NEVER drop findings (`dropped_count == 0`); blocked findings remain recorded with structured `program_schema_verdict`.
- **Draft-Only HITL Law**: Parsing or passing a `ProgramScopeSchema` NEVER authorizes automated HackerOne submission (`submission_allowed=False`, `auto_submit_forbidden=True`).

## 4. CLI & MCP Invocation Examples

### CLI (`program-schema` / `--program-schema`)

```powershell
# 1. Dry-run schema build with external criteria URL (zero disk writes, zero network)
python main.py program-schema --hackerone-program shopify `
  --program-policy-url "https://www.shopify.com/bugbounty/criteria?q=ineligible-issues" `
  --dry-run --json

# 2. Parse a saved HackerOne policy_scopes HTML/JSON/Markdown file & evaluate a target folder
python main.py program-schema --hackerone-program okg `
  --program-policy-scopes-file okg_policy_scopes.html `
  --folder .\target_repo --json

# 3. Evaluate candidate findings JSON losslessly against a program's schema
python main.py program-schema --hackerone-program shopify `
  --hackerone-policy-file shopify_policy.md `
  --findings-json reports\combined_audit_summary.json --json

# 4. Opt-in online HTTPS fetch of discovered external criteria URLs (SSRF-guarded)
python main.py program-schema --hackerone-program shopify `
  --program-policy-url "https://www.shopify.com/bugbounty/criteria?q=ineligible-issues" `
  --program-schema-fetch-external --json
```

### MCP & Standalone Direct Tool Parity (`--call-tool`)

- `build_program_scope_schema`: Build/persist canonical `ProgramScopeSchema` from `program_handle`, `policy_text`, `policy_scopes_html` / `policy_scopes_path`, `structured_scopes`, `scope_exclusions`, `weaknesses`, `external_policy_urls`, and `external_policy_docs`.
- `evaluate_program_scope_schema`: Run fail-closed pre-testing target check (`folder`/`repo_path`/`target_repo`/`host`/`target_url`, `mode="static"|"live"`, `target_synced_to_latest`) and/or lossless `findings` evaluation.

```powershell
python main.py --call-tool build_program_scope_schema --tool-args '{"program_handle":"shopify","dry_run":true}'
python main.py --call-tool evaluate_program_scope_schema --tool-args '{"program_handle":"shopify","target_repo":"shopify/shopify-api-php","dry_run":true}'
```

## 5. Verification Commands (8 GB RAM Safe, Sequential)

```powershell
$env:RFCHUNT_OFFLINE = "1"
$env:PYTHONDONTWRITEBYTECODE = "1"
python -m pytest tests\test_program_scope_schema.py tests\test_program_scope_schema_regression.py tests\test_lean_formal_verifier.py -q --tb=short --basetemp="$env:TEMP\pytest_prog_schema"
```
