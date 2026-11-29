# RFCHunt Standalone CLI Guide (Zero Antigravity Required)

RFCHunt runs **100% natively from any plain terminal** (Windows CMD, PowerShell, Linux/macOS/WSL bash, SSH servers, or CI/CD pipelines) with **zero dependency on Antigravity, MCP clients, `~/.gemini/*` directories, or IDE plugins**.

---

## 1. Zero-PATH Launchers & Optional Package Install

Run RFCHunt directly from the repository root without modifying system `PATH` or Windows Registry:

- **Windows (PowerShell & CMD — zero ExecutionPolicy friction)**: `.\rfchunt.cmd --standalone-doctor`
- **Windows PowerShell Core (`pwsh` / RemoteSigned)**: `.\rfchunt.ps1 --standalone-doctor`
- **Linux / macOS / WSL**: `./rfchunt --standalone-doctor`
- **Direct Python**: `python -u rfc_hunt_swarm.py --standalone --standalone-doctor`
- **Optional Editable Package Install** (`pyproject.toml`):
  ```bash
  pip install -e . --no-deps
  rfchunt --standalone-doctor
  ```

Every wrapper automatically sets `RFCHUNT_STANDALONE=1`, which isolates RFCHunt from `~/.gemini/*` and any Antigravity IDE plugins.

---

## 2. Verify Readiness (`--standalone-doctor`)

```bash
./rfchunt --standalone-doctor
./rfchunt --standalone-doctor --json
```

Verifies all 10 pillars without Antigravity:
1. Python 3.11+ runtime & pinned dependencies (`z3-solver`, `semgrep`, `mcp==1.29.0`, `opentelemetry-api==1.37.0`, `loguru`, `pytest`)
2. Cross-platform zero-PATH launchers & `pyproject.toml`
3. Native binaries & isolated toolchains (`bin/*`, `tools/lean4`, `tools/jadx`, `tools/apktool`, `tools/android/platform-tools/adb`, `tools/droid-llm-hunter`, `uv`, `semgrep`, Cisco AI Defense scanners)
4. Formal verification oracles (Z3 SMT + portable Lean 4 kernel across all 8 `.lean` modules)
5. Standalone LLM inference (`Ollama` / `vLLM` OpenAI-compatible discovery)
6. Standalone read-only HackerOne email RL backends (`imap`, `gmail_api`, local `.mbox`/`.eml`/`.json`)
7. OpenPipe ART v0.5.24 hardware-agnostic tier (`export_only` → 16 GB QLoRA → 24 GB LoRA → 48 GB+ vLLM / remote `ServerlessBackend`)
8. Standalone HackerOne API + Playwright HITL browser + SQLite ticket store + pure-stdlib GitHub REST dedup
9. 100% (56/56) direct MCP-to-CLI tool parity via `--list-tools` and `--call-tool`
10. Strict Antigravity isolation (`antigravity_required: false`)

---

## 3. Universal 56/56 Direct Tool Parity (Zero MCP Server Needed)

Every single tool exposed in `mcp_server.py` can be listed and executed directly in-process from any shell without starting an MCP server or using Antigravity:

```bash
# List all 56 tools
./rfchunt --list-tools

# Invoke ANY tool directly in-process with JSON args (or @args.json)
./rfchunt --call-tool art_rl_status --tool-args '{"probe_endpoints": false}'
./rfchunt --call-tool android_studio_status --tool-args '{"include_adb_devices": false}'
./rfchunt --call-tool run_formal_verification --tool-args '{"folder": "."}'
./rfchunt --call-tool run_mathematical_proof_oracle --tool-args '{"technique": "dolev_yao", "template": "parser_downstream_sink_reachability", "params": {}}'
```

First-class CLI shortcuts are also available for every module:

```bash
./rfchunt --art-status
./rfchunt --android-studio-status
./rfchunt --proof-oracle --findings-json reports/ensemble_all_findings.json
./rfchunt --cisco-scan-skill ./path/to/skill
./rfchunt --cisco-scan-mcp ./mcp_server.py
./rfchunt --audit-skill ./path/to/SKILL.md
./rfchunt --verify-repair-python ./detector.py
./rfchunt --list-arxiv-detectors
./rfchunt --list-last30days-skills
```

---

## 4. Standalone Read-Only HackerOne Email RL Feedback (Zero Gmail Plugin)

Copy `.env.standalone.example` to `.env.local` (gitignored) and pick **any** of the three Antigravity-free read-only transports:

### Option A — Standard IMAP4_SSL (Gmail App Password, Fastmail, Proton Bridge, Outlook)
Strictly protocol-enforced read-only (`IMAP EXAMINE` + `BODY.PEEK[]` — never marks read, moves, or deletes mail):
```bash
# In .env.local:
# RFCHUNT_IMAP_HOST=imap.gmail.com
# RFCHUNT_IMAP_PORT=993
# RFCHUNT_IMAP_USER=you@gmail.com
# RFCHUNT_IMAP_PASSWORD=your-16-char-app-password
./rfchunt --art-sync-gmail --art-mail-source imap --art-gmail-max 30
```

### Option B — Standalone Google Gmail REST API v1 (`gmail.readonly` Only)
One-time interactive CLI loopback OAuth2 authorization (saves refreshable token to `.rfchunt/gmail_readonly_token.json`, gitignored):
```bash
./rfchunt --art-gmail-auth --art-gmail-client-secrets /path/to/client_secret.json
./rfchunt --art-sync-gmail --art-mail-source gmail_api --art-gmail-max 30
```

### Option C — 100% Offline Local Archive (`.mbox`, `.eml` directory, or `.json`/`.jsonl`)
Zero network access and zero credentials required (works even with `RFCHUNT_OFFLINE=1`):
```bash
./rfchunt --art-sync-gmail --art-mail-path /path/to/hackerone_takeout.mbox
./rfchunt --art-sync-gmail --art-mail-path /path/to/saved_emls_dir/
```

All three transports enforce:
- Strict `@hackerone.com` sender allowlist (blocks personal mail and untrusted prompt injection)
- Module 22 **RedactX-v3 + Presidio + GLiNER** PHI/PII/secret scrubbing
- Strictly anonymized structured-label-only `.art.jsonl` export (`nda_local_only=True`, `contains_raw_email_text=False`)
- Hard Confidentiality Airlock (`PermissionError` if any cloud/remote RL server attempts to upload `nda_local_only=True` trajectories)
- Beta(2,2) + `>= 0.35` class-imbalance over-refusal floor + local SQLite `HackerOneTicketStore` backfill

---

## 5. Core Auditing, Formal Verification, Android & OpenPipe ART Workflows

```bash
# 1. Native-First Zero-Skip Ensemble Scan + OpenPipe ART Trajectory Logging
./rfchunt --mode ensemble --folder /path/to/repo --art-log-trajectories

# 2. Full Unified Local Code Audit (--all) with 5-Gate Accuracy Gate & Droid-LLM-Hunter
./rfchunt --all --folder /path/to/android-or-backend-repo --art-log-trajectories

# 3. Standalone Z3 SMT + Portable Lean 4 Formal Verification & Dynamic STRIDE
./rfchunt --formal --folder /path/to/repo
./rfchunt --stride --folder /path/to/repo

# 4. Standalone Android APK / Source Scan (Android Studio JBR + JADX + Apktool + Droid-LLM-Hunter)
./rfchunt --droid-llm-hunter --apk /path/to/app.apk
./rfchunt --android-studio-status

# 5. Export Dream-RSI Replay Pool, Stage GPU Handoff Bundles & Train via OpenPipe ART
#    (stays safely in export_only on 8 GB RAM / 0 GB VRAM; hands off cleanly to 16+ GB VRAM / self-hosted ART)
./rfchunt --art-export-replay reports/art_trajectories/dream_export.art.jsonl
./rfchunt --art-export-bundle reports/art_handoff --dry-run
./rfchunt --art-export-bundle reports/art_handoff --art-exclude-nda
./rfchunt --art-status --art-dataset reports/art_handoff/rfchunt_art_bundle_local_gpu.art.jsonl
./rfchunt --art-train --art-dataset reports/art_handoff/rfchunt_art_bundle_local_gpu.art.jsonl

# 6. Standalone HackerOne Triage, Tickets, API & Visible Playwright HITL Browser
./rfchunt --hackerone --hackerone-program common_codes --folder /path/to/repo --hackerone-cool-off --dedup-live-github
./rfchunt --hackerone-tickets
./rfchunt --hackerone-queue
```
