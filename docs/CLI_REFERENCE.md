# HTTP Terminator: Complete CLI Reference & Flag Manual

> **Research Attribution & Academic Citation**
>
> 1. **HTTP Terminator & Protocol Desynchronization Research**:
>    - Conceived & Designed by **James Kettle** (Director of Research, PortSwigger)
>    - Reference: *"Can AI Do Novel Security Research? Meet the HTTP Terminator"* (DEF CON 34 / Black Hat USA 2026)
>    - URL: <https://portswigger.net/research/can-ai-do-novel-security-research>
>
> 2. **RAPTOR Autonomous Offensive/Defensive Framework**:
>    - Authored by **Gadi Evron**, **Daniel Cuthbert** ([ORCID: 0009-0000-6443-0251](https://orcid.org/0009-0000-6443-0251)), and **Thomas Dullien ("Halvar Flake")**
>    - Docker Engine: `danielcuthbert/raptor:latest` | Repo: <https://github.com/gadievron/raptor>
>
> 3. **Google Research Harness² Recursive Agent Harnessing Engine**:
>    - Authored by **Ruiyao Xu, Yanfei Chen, Zhongying CuiZhu, Bhavana Dalvi Mishra, Yifei Ming, Han Yu, Rujun Han, Chen-Yu Lee, and Tomas Pfister** (Google Research, 2026)
>    - Paper: *"Harness²: Recursive Agent Harnessing for an Open World"* (`arXiv:2610.14224`) | Repo: <https://github.com/google-research/harness2>

---

## Complete Table of CLI Flags

| Flag | Type | Default | Description | Example |
| :--- | :--- | :--- | :--- | :--- |
| `command` | positional | `None` | Primary execution subcommand / mode | `python rfc_hunt_swarm.py terminator` |
| `--mode` | string | `single` | Execution mode across 16 pipeline capabilities | `--mode terminator` |
| `--host`, `--target` | string | `127.0.0.1` | Target IP address or domain name | `--host dlptest.com` |
| `--port` | int | `5006` | Target TCP port | `--port 3030` |
| `--tls` | flag | `False` | Enable TLS/HTTPS encryption (auto if port 443) | `--tls` |
| `--rfc` | string | `9112` | Specific RFC specification identifier | `--rfc 9112` |
| `--targets` | string | `None` | Comma-separated multi-target terminators | `--targets "127.0.0.1:8080,target.local:8443"` |
| `--terminators` | string | `all` | Filter terminator categories | `--terminators chunk,h2_gateway,crlf_rhi` |
| `--list-terminators` | flag | `False` | Print catalog of 25 RFCs and 36 mutators | `--list-terminators` |
| `--clean-db` | flag | `False` | Wipe transient exploration tables and run SQLite VACUUM | `--clean-db` |
| `--keep-rfcs-on-clean`, `--keep-rfcs` | flag | `False` | Retain cached RFC specifications during database clean | `--clean-db --keep-rfcs` |
| `--keep-findings-on-clean`, `--keep-findings` | flag | `False` | Retain confirmed vulnerabilities during database clean | `--clean-db --keep-findings` |
| `--db` | string | `terminator.db` | SQLite database path | `--db custom_terminator.db` |
| `--cache-dir` | string | `rfcs` | Directory to cache downloaded RFC texts | `--cache-dir my_rfcs` |
| `--ui` | flag | `False` | Launch interactive research dashboard web UI | `--ui` |
| `--ui-port` | int | `0` (auto) | Explicit local port for the UI dashboard server | `--ui-port 8088` |
| `--serve` | flag | `False` | Keep UI dashboard server active after scan completes | `--serve` |
| `--random-port`, `--high-port` | flag | `False` | Force servers to use high random unprivileged ports | `--random-port` |
| `--dashboard-out` | string | `terminator_dashboard.html` | HTML research dashboard output path | `--dashboard-out reports/scan.html` |
| `--export-rules-dir` | string | `defense_rules` | Directory to save exported Nuclei/WAF/IDS rules | `--export-rules-dir ./waf_rules` |
| `--probe` | string | `None` | Custom raw wire probe (ASCII or hex) | `--probe "GET / HTTP/1.1\r\n\r\n"` |
| `--kettle` | flag | `False` | Shortcut to scan James Kettle's 138-RFC corpus | `--kettle` |
| `--all-active` | flag | `False` | Shortcut to cycle through ALL active IETF RFCs | `--all-active` |
| `--max-rfcs`, `--count` | int | `None` | Maximum number of RFCs to evaluate in run | `--max-rfcs 5` |
| `--keywords` | string | `None` | Filter active RFCs by comma-separated keywords | `--keywords "chunked,trailer,websocket"` |
| `--comb-only`, `--offline` | flag | `False` | Offline RFC parsing & probe synthesis without packets | `--comb-only` |
| `--no-lab` | flag | `False` | Do not auto-spawn local mock server on localhost | `--no-lab` |
| `--cycles` | int | `3` | Maximum mutation cycles per RFC | `--cycles 4` |
| `--timeout` | float | `900.0` | Ollama LLM inference timeout (0 for unlimited) | `--timeout 300.0` |
| `--model` | string | `hf.co/OBLITERATUS/Gemma-4-12B-OBLITERATED:Q4_K_M` | Primary refusal-free abliterated model (no safety alignment filtering; supports overrides) | `--model hf.co/OBLITERATUS/Gemma-4-12B-OBLITERATED:Q4_K_M` |
| `--abliteration`, `--obliterated` | flag | `True` | Enabled by default: uses refusal-free abliterated models (no safety/refusal guardrails) across ModelFusion panel (`Abliterated Gemma` + `Cisco Foundation-Sec` + `GLM`) | `--abliteration` |
| `--sec-model` | string | `None` (auto `fenkohq/foundation-sec-8b:latest` / abliterated) | Secondary security model for ModelFusion | `--sec-model fenkohq/foundation-sec-8b:latest` |
| `--no-fusion` | flag | `False` | Disable multi-model panel fusion | `--no-fusion` |
| `--concurrency`, `--threads` | int | `8` | Maximum concurrent probe execution threads | `--concurrency 16` |
| `--sentences` | int | `2` | Sentences per chunk during text fragmentation | `--sentences 3` |
| `--limit`, `--fragments` | int | `5` | Maximum fragments/probes to process per RFC | `--limit 10` |
| `--variants` | int | `3` | Permutation variants generated per probe | `--variants 4` |
| `--discover-recent` | int | `0` | Discover newly published RFCs from index | `--discover-recent 5` |
| `--keep-going` | flag | `False` | Continue hunting after discovering the first flaw | `--keep-going` |
| `--debug` | flag | `False` | Enable deep socket telemetry & step tracing | `--debug` |
| `--show-response` | flag | `False` | Print raw responses received from target host | `--show-response` |
| `-v`, `--verbose` | flag | `False` | Enable verbose execution telemetry | `-v` |
| `--authorized`, `--allow-all` | flag | `False` | Explicitly authorize testing against remote host (with `validate_target_host` SSRF checks enforced) | `--authorized` |
| `--allow-destructive` | flag | `False` | Explicitly allow state-mutating HTTP methods (`PUT`, `DELETE`, `PATCH`, `DROP`, `PURGE`) on authorized targets (`RFCHUNT_ALLOW_DESTRUCTIVE=1`) | `--allow-destructive` |
| `--sequence` | string | `None` | Custom byte sequence for Protocol Ruler | `--sequence "\xc0\x8a"` |
| `--name` | string | `Custom Probe`| Sequence label for Protocol Ruler | `--name "Overlong-LF"` |
| `--max-size` | int | `131072` | Maximum header buffer size for Protocol Ruler | `--max-size 65536` |
| `--dream-rsi` | flag | `True` | Enable Open Dream-RSI policy self-improvement | `--dream-rsi` |
| `--no-dream-rsi` | flag | `False` | Disable Open Dream-RSI evolution cycle | `--no-dream-rsi` |
| `--dream-rollouts`, `--rollouts` | int | `300` | Simulated rollouts per dream policy candidate | `--dream-rollouts 500` |
| `--generations` | int | `3` | Evolutionary dream generations per cycle | `--generations 5` |
| `--dream-export`, `--export` | string | `data/dream_policies.json` | Path to export evolved Dream-RSI policies | `--dream-export data/policies.json` |
| `--export-caldera` | string | `caldera_export`| Output directory for Caldera adversary plugin | `--export-caldera ./my_caldera` |
| `--no-caldera` | flag | `False` | Disable default Caldera plugin auto-sync | `--no-caldera` |
| `--caldera-url`, `--push` | string | `None` | Live Caldera server URL to push abilities | `--caldera-url http://127.0.0.1:8888` |
| `--caldera-key` | string | `ADMIN123` | API key for Caldera REST authentication | `--caldera-key SECRET123` |
| `--build` | flag | `False` | Shortcut to run unified Build All pipeline | `--build` |
| `--skip-tests` | flag | `False` | Skip pytest execution during Build All | `--build --skip-tests` |
| `--mcp` | flag | `False` | Shortcut to run Model Context Protocol stdio server | `--mcp` |
| `--raptor`, `--enable-raptor` | flag | `False` | Enable RAPTOR Autonomous Framework execution | `--raptor` |
| `--raptor-mode` | string | `web` / `scan` | RAPTOR mode (`web`, `scan`, `agentic`, `crypto`, `sca`, `describe`) | `--raptor-mode agentic` |
| `--raptor-target` | string | `None` | Path to repository/codebase for RAPTOR audit | `--raptor-target D:\harfile\my_project` |
| `--repo` | string | `None` | Repository directory path for `--all`, `--mantis`, or `--raptor` scans | `--all --repo .` |
| `--path` | string | `None` | Specific file or directory path for `--all`, `--mantis`, or `--raptor` scans | `--all --path engine/mantis_integrator.py` |
| `--all`, `--run-all`, `--all-scans` | flag | `False` | Run ALL integrated scanners (Google Mantis, aiscan, ARTEX Dual-Graph & Attack Chaining, RAPTOR, Prompt Smuggling) with ModelFusion + Abliterated models | `--all --repo .` |
| `--artex`, `--dual-graph` | flag | `False` | Run BaaRai/ARTEX Dual-Graph durable attack chaining engine (Module 17) | `artex --host 127.0.0.1 --port 8080` |
| `--artex-rounds` | int | `1` | Number of multi-round durable planning & verification cycles | `--all --repo . --artex-rounds 2` |
| `--artex-url` | string | `None` | Headless BaaRai/ARTEX REST+SSE backend URL (e.g. `http://127.0.0.1:8787`, or `ARTEX_API_URL`) | `--all --repo . --artex-url http://127.0.0.1:8787` |
| `--artex-token` | string | `None` | Bearer JWT token for headless ARTEX REST API (or `ARTEX_API_TOKEN`) | `--artex-token <jwt>` |
| `--artex-proxy` | string | `None` | ARTEX recording MITM proxy URL (`http://127.0.0.1:8788`, or `ARTEX_PROXY_URL`) | `--all --repo . --artex-proxy http://127.0.0.1:8788` |
| `--artex-ca-cert` | string | `None` | Optional CA certificate path for ARTEX MITM proxy TLS verification | `--artex-ca-cert ./artex-ca.pem` |
| `--artex-noise-profile` | string | `off` | Target traffic noise governor profile (`off`, `quiet`, `balanced`, `aggressive`) | `--artex-noise-profile quiet` |
| `--artex-llm-profiles` | string | `None` | Comma-separated LLM profile IDs for ARTEX worker rotation (`PUT /api/tasks/{id}/llm`) | `--artex-llm-profiles profA,profB` |
| `--artex-llm-rotate` | flag | `False` | Enable round-robin multi-LLM worker rotation (`A, B, A, B`) | `--artex-llm-rotate` |
| `--artex-wait-sse` | flag | `False` | Stream ARTEX SSE activity events on `:8787` until terminal task completion | `--artex-wait-sse` |
| `--artex-budget-turns` | int | `0` | Optional max task turn budget for ARTEX attack chaining (`0` = unlimited) | `--artex-budget-turns 25` |
| `--artex-retest` | flag | `False` | Run ARTEX chain retest loop (`STILL_REPRODUCIBLE` / `FIXED` / `CANNOT_CONFIRM`) | `--artex-retest` |
| `--mcp-transport` | string | `stdio` | Remote MCP server transport: `stdio`, `http` (`/http`), `sse` (`/sse`), or `both` | `mcp --mcp-transport both --mcp-port 8790` |
| `--mcp-host` / `--mcp-port` | str/int | `127.0.0.1:8790` | Bind host and port for remote Streamable HTTP / Legacy SSE MCP server | `--mcp-host 127.0.0.1 --mcp-port 8790` |
| `--mcp-token` | string | `None` | Optional Bearer token for remote HTTP/SSE MCP clients (`RFCHUNT_MCP_TOKEN`) | `--mcp-token <secret>` |
| `--mantis`, `--enable-mantis` | flag | `False` | Enable Google Mantis Security Toolkit (Module 20) with ModelFusion + Abliterated models | `--mantis --repo .` |
| `--mantis-mode` | string | `full` | Google Mantis mode (`full`, `fast`, `threat-model`, `scan`, `reproduce`, `patch`) | `--mantis-mode patch` |
| `--depth`, `--mantis-depth` | int | `30` | Google Mantis audit depth `1..100` (scales coverage, passes, and rule tiers) | `--depth 100` |
| `--mantis-target` | string | `None` | Target path for Google Mantis scan | `--mantis-target .` |
| `--mantis-model` | string | `hf.co/OBLITERATUS/Gemma-4-12B-OBLITERATED:Q4_K_M` | Refusal-free abliterated ModelFusion model for Google Mantis | `--mantis-model hf.co/OBLITERATUS/Gemma-4-12B-OBLITERATED:Q4_K_M` |
| `--mantis-report` | flag | `False` | Display stored Google Mantis findings from `terminator.db` | `--mantis-report` |
| `--output-dir` | string | `reports` | Output directory for SARIF 2.1.0, JSON, and summary reports | `--output-dir reports` |
| `--raptor-model` | string | `fenkohq/foundation-sec-8b:latest` | Ollama model for RAPTOR agentic triage | `--raptor-model fenkohq/foundation-sec-8b:latest` |
| `--raptor-status`, `--status` | flag | `False` | Check RAPTOR Docker container and Ollama status | `--raptor-status` |
| `--raptor-findings`, `--findings`| flag | `False` | List recent SARIF vulnerability findings from RAPTOR | `--raptor-findings` |
| `--policy-groups` | string | `""` | Filter Semgrep policy groups (e.g. `secrets,owasp`) | `--policy-groups "secrets,crypto"` |
| `--include-codeql` | flag | `False` | Enable CodeQL compilation in RAPTOR agentic mode | `--include-codeql` |
| `--harness2` | flag | `True` | Enable Google Research Harness² recursive agent harnessing | `--harness2` |
| `--no-harness2` | flag | `False` | Disable Google Research Harness² recursive agent harnessing | `--no-harness2` |
| `--harness2-k`, `--k` | int | `1` | Task-level recursion budget $k$ ($R=4k$ rollouts, $P=3k$ stages) | `--harness2-k 2` |
| `--harness2-mode` | string | `parallel` | Recursion topology: `parallel` (`agg` width) or `sequential` (`seq` depth) | `--harness2-mode sequential` |
| `--harness2-domain` | string | `auto` | Protocol domain for Harness² experience library (`http11_framing`, `h2_translation`, etc.) | `--harness2-domain h2_translation` |
| `--harness2-runs-dir` | string | `runs/harness2` | Directory for persisted Harness² `c1..c8` trees, `INDEX.md`, and `EXPERIENCE.md` | `--harness2-runs-dir runs/h2` |
| `--harness2-report` | flag | `False` | Display historical Harness² runs, $R=4k/P=3k$ ledger proofs, and learned lessons | `--harness2-report` |
| `--harness2-profile` | choice | `general` | Scan profile for Harness² security auditing (`general` or `hackerone`) | `--harness2-target-folder . --harness2-profile general` |
| `--harness2-target-folder` | string | `None` | Target local repository or folder path for Harness² security auditing | `--harness2-target-folder . --harness2-profile general` |
| `--deep-audit` / `deep-audit` | flag / cmd | `False` | Run 3-pillar code-repo audit: live loopback proxy fuzzing, structural trust-boundary review, and root + nested-crate coverage fuzzing | `deep-audit --repo . --proxy --poc` |
| `--proxy` | optional str | `None` (`auto` if bare) | Live loopback-only (`127.0.0.1`/`localhost`/`::1` fail-closed) 3-trial RFC 9112 proxy fuzzer: bare `--proxy` (auto-spawn), `<port>`, `127.0.0.1:<port>`, `http://localhost:<port>`, or safe launch command | `--repo . --proxy 127.0.0.1:8080` |
| `--live-proxy-fuzz` | flag | `False` | Enable Pillar 1 live loopback proxy RFC 9112 fuzzing explicitly (auto-enabled by `--proxy`) | `deep-audit --repo . --live-proxy-fuzz --proxy-port 8080` |
| `--proxy-host` / `--proxy-port` | str / int | `127.0.0.1` / `None` | Explicit loopback host and running proxy port for Pillar 1 fuzzing | `--proxy-host 127.0.0.1 --proxy-port 3128` |
| `--proxy-cmd` | string | `None` | Safe local command (`shell=False`) to spawn target proxy on ephemeral `127.0.0.1:<PORT>` | `--proxy-cmd "node dist/server.js"` |
| `--docker-parser-matrix` | flag | `False` | Cross-check proxy probes against local Docker multi-parser matrix (nginx, envoy, haproxy, undici, go, hyper) | `deep-audit --repo . --proxy 8080 --docker-parser-matrix` |
| `--trust-boundary-review` | flag | `False` | Enable Pillar 2 line-by-line structural trust-boundary review (14+ multi-token checks incl. TLS ClientHello cap, TRACE/TRACK echo, Win32 reparse flags, WFP inbound layers, bwrap pre-seccomp, POSIX ERE brackets, URL canonicalizer) | `deep-audit --repo . --trust-boundary-review --plain` |
| `--trust-max-files` | int | `80` | Max top-ranked production trust-boundary files to audit line-by-line | `--trust-max-files 100` |
| `--coverage-fuzz` | flag | `False` | Enable Pillar 3 coverage-guided fuzzing across root repo and nested crates (`vendor/*/Cargo.toml`), writing artifacts strictly outside target repo | `deep-audit --repo . --coverage-fuzz --fuzz-dry-run` |
| `--poc` / `poc` | flag / cmd | `False` | Strictly non-destructive false-positive triage & proof-of-concept verifier generator | `--all --repo . --poc --output-dir reports` |
| `docker-doctor` | cmd | — | Diagnose & repair Windows Docker Desktop / WSL2 NTFS-compressed VHDX startup errors (`--fix`, `--include-all-wsl`) | `docker-doctor --fix --include-all-wsl --plain` |

---

## Detailed Examples for Every Flag

### 1. Primary Execution & Scope Modes
```powershell
# --mode terminator (25 core HTTP/1.1, H2, H3, and Gateway framing specs)
py -3.12 -u rfc_hunt_swarm.py --mode terminator --host 127.0.0.1 --port 3030

# --mode corpus (James Kettle's curated 138-RFC HTTP/SMTP research corpus)
py -3.12 -u rfc_hunt_swarm.py --mode corpus --host 127.0.0.1 --port 3030

# --mode all (Cycle through ALL active IETF protocol standards)
py -3.12 -u rfc_hunt_swarm.py --mode all --host 127.0.0.1 --port 3030

# --mode single with --rfc (Target specific RFC)
py -3.12 -u rfc_hunt_swarm.py --mode single --rfc 9112 --host 127.0.0.1 --port 3030

# --kettle (Shortcut flag for 138-RFC corpus)
py -3.12 -u rfc_hunt_swarm.py --kettle --host 127.0.0.1 --port 3030

# --all-active (Shortcut flag for all active RFCs)
py -3.12 -u rfc_hunt_swarm.py --all-active --host 127.0.0.1 --port 3030

# --max-rfcs / --count (Cap number of RFCs evaluated)
py -3.12 -u rfc_hunt_swarm.py --mode terminator --max-rfcs 5

# --keywords (Filter active RFC specifications)
py -3.12 -u rfc_hunt_swarm.py --mode all --keywords "chunked,trailer,websocket,boundary"
```

### 2. Remote Host Targeting & Multiplexing
```powershell
# --host / --target and --port
py -3.12 -u rfc_hunt_swarm.py --host dlptest.com --port 443

# --tls (Enable HTTPS encryption)
py -3.12 -u rfc_hunt_swarm.py --host dlptest.com --port 443 --tls

# --authorized (Explicit permission gate for public/remote targets; SSRF/private/CGNAT/metadata always blocked)
py -3.12 -u rfc_hunt_swarm.py --host dlptest.com --port 443 --tls --authorized

# Unified --all against a remote host (runs remote review checks without scanning local '.')
py -3.12 -u rfc_hunt_swarm.py --all --host target.example.com --port 443 --tls --authorized
py -3.12 -u main.py --all --host target.example.com --port 443 --tls --authorized

# Opt in to state-mutating HTTP methods (PUT/DELETE/PATCH) on an authorized target
py -3.12 -u rfc_hunt_swarm.py --all --host target.example.com --authorized --allow-destructive

# --targets (Multiplex across multiple intermediate proxies / terminators)
py -3.12 -u rfc_hunt_swarm.py --targets "127.0.0.1:8080,https://target.local:8443,10.0.0.5:8000"

# --terminators (Filter mutator categories)
py -3.12 -u rfc_hunt_swarm.py --terminators line,chunk,framing,cross_protocol,crlf_rhi,h2_gateway

# --list-terminators (Print catalog of all 25 RFCs and 36 mutators and exit)
py -3.12 -u rfc_hunt_swarm.py --list-terminators

# --no-lab (Do not auto-spawn local mock lab when targeting localhost)
py -3.12 -u rfc_hunt_swarm.py --host 127.0.0.1 --port 3030 --no-lab
```

### 3. Database Maintenance & Storage Reclaim
```powershell
# --clean-db (Full clean: truncate transient tables and execute VACUUM)
py -3.12 -u rfc_hunt_swarm.py --clean-db

# Positional command equivalent
py -3.12 -u rfc_hunt_swarm.py clean-db

# Clean database before running an active scan
py -3.12 -u rfc_hunt_swarm.py --clean-db --mode terminator --host 127.0.0.1 --port 3030 --ui --raptor

# --keep-rfcs-on-clean / --keep-rfcs (Wipe probes/evaluations but keep downloaded RFC texts)
py -3.12 -u rfc_hunt_swarm.py --clean-db --keep-rfcs

# --keep-findings-on-clean / --keep-findings (Wipe probes/evaluations but preserve confirmed vulnerabilities)
py -3.12 -u rfc_hunt_swarm.py --clean-db --keep-findings

# --db (Specify custom database file)
py -3.12 -u rfc_hunt_swarm.py --db /data/research_run_2026.db

# --cache-dir (Specify custom directory for downloaded RFC specifications)
py -3.12 -u rfc_hunt_swarm.py --cache-dir /cache/ietf_rfcs
```

### 4. Interactive Dashboard, UI & Rule Export
```powershell
# --ui (Launch live interactive research dashboard on high random available port)
py -3.12 -u rfc_hunt_swarm.py ui

# --ui-port (Bind dashboard server to an explicit port)
py -3.12 -u rfc_hunt_swarm.py ui --ui-port 8088

# Background daemon dashboard running alongside active scan
py -3.12 -u rfc_hunt_swarm.py --mode terminator --host 127.0.0.1 --port 3030 --ui

# --serve (Serve dashboard after generating report)
py -3.12 -u rfc_hunt_swarm.py dashboard --serve

# --random-port / --high-port (Force servers to use random unprivileged port)
py -3.12 -u rfc_hunt_swarm.py ui --random-port

# --dashboard-out (Custom output path for generated HTML report)
py -3.12 -u rfc_hunt_swarm.py dashboard --dashboard-out reports/production_audit.html

# --export-rules-dir (Export Nuclei templates, ModSecurity SecRules, and Suricata IDS signatures)
py -3.12 -u rfc_hunt_swarm.py export --export-rules-dir ./waf_rules
```

### 5. RAPTOR Autonomous Offensive/Defensive Engine
```powershell
# --raptor / --enable-raptor (Enable RAPTOR during active scan)
py -3.12 -u rfc_hunt_swarm.py --mode terminator --host 127.0.0.1 --port 3030 --debug --ui --raptor

# --raptor-status / --status (Verify Docker container and Ollama model readiness)
py -3.12 -u rfc_hunt_swarm.py raptor --status

# Live Remote Host Web Application Pentest (Phase 0-6 DAST)
py -3.12 -u rfc_hunt_swarm.py raptor --host dlptest.com --port 443 --tls

# Autonomous Agentic Source Code Pentest with Foundation-Sec-8B
py -3.12 -u rfc_hunt_swarm.py raptor --repo D:\harfile\my_project --raptor-mode agentic

# --raptor-model (Specify Ollama model for LLM triage)
py -3.12 -u rfc_hunt_swarm.py raptor --repo D:\harfile\my_project --raptor-mode agentic --raptor-model fenkohq/foundation-sec-8b:latest

# --raptor-mode crypto (Post-Quantum Cryptography & algorithm audit)
py -3.12 -u rfc_hunt_swarm.py raptor --repo D:\harfile\my_project --raptor-mode crypto

# --raptor-mode sca (Software Composition Analysis for dependencies & advisories)
py -3.12 -u rfc_hunt_swarm.py raptor --repo D:\harfile\my_project --raptor-mode sca

# --raptor-mode describe (Attack surface and language mix profiling)
py -3.12 -u rfc_hunt_swarm.py raptor --describe D:\harfile\my_project

# --policy-groups (Filter Semgrep rule categories)
py -3.12 -u rfc_hunt_swarm.py raptor --repo D:\harfile\my_project --policy-groups secrets,owasp,crypto

# --include-codeql (Enable CodeQL database compilation in agentic mode)
py -3.12 -u rfc_hunt_swarm.py raptor --repo D:\harfile\my_project --raptor-mode agentic --include-codeql

# --raptor-findings / --findings (List and summarize historical SARIF findings)
py -3.12 -u rfc_hunt_swarm.py raptor --findings
```

### 6. Protocol Ruler & Differential Testing
```powershell
# Protocol Ruler custom byte sequence measurement
py -3.12 -u rfc_hunt_swarm.py ruler --host 127.0.0.1 --port 3030 --sequence "\xc0\x8a" --name "Overlong-LF"

# --max-size (Set custom max header buffer limit)
py -3.12 -u rfc_hunt_swarm.py ruler --host 127.0.0.1 --port 3030 --sequence "\xc0\x8a" --max-size 65536

# 4-Parser Differential Matrix (RFC 7230, Permissive, CDN Proxy, Async Microservice)
py -3.12 -u rfc_hunt_swarm.py oracle

# --probe (Evaluate custom raw wire probe against differential matrix)
py -3.12 -u rfc_hunt_swarm.py oracle --probe "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n0\r\n\r\n"

# HTTP/2 Gateway Binary Desync Synthesizer
py -3.12 -u rfc_hunt_swarm.py h2 --host 127.0.0.1 --port 8080

# Cryptographic Merkle Audit Trail Verification (RFC 6962 SHA-256 tree root)
py -3.12 -u rfc_hunt_swarm.py audit

# Query confirmed vulnerabilities by host
py -3.12 -u rfc_hunt_swarm.py vulns --host dlptest.com
```

### 7. AI ModelFusion, Refusal-Free Abliterated Models (No Safety Alignment) & Genetic Evolutionary Tuning
```powershell
# Default behavior: Refusal-free abliterated ModelFusion panel (NO safety filtering/refusal guardrails)
# Automatically orchestrates: Abliterated Gemma-4-12B + Cisco Foundation-Sec-8B + GLM-4 (abliterated preferred)
py -3.12 -u rfc_hunt_swarm.py --mode terminator --host 127.0.0.1 --port 3030 --debug

# --abliteration / --obliterated (Enabled by default across all commands)
py -3.12 -u rfc_hunt_swarm.py --mode terminator --abliteration --host 127.0.0.1 --port 3030 --debug

# --model (Explicitly target hf.co/OBLITERATUS/Gemma-4-12B-OBLITERATED:Q4_K_M or aliases)
py -3.12 -u rfc_hunt_swarm.py --model hf.co/OBLITERATUS/Gemma-4-12B-OBLITERATED:Q4_K_M

# Use shorthand alias 'gemma-4-12b-obliterated' or 'obliteratus'
py -3.12 -u rfc_hunt_swarm.py --model gemma-4-12b-obliterated

# Full Trio Panel Fusion: Abliterated Gemma-4-12B (Protocol) + Cisco Foundation-Sec-8B (Boundary) + GLM-4 (Arbiter)
py -3.12 -u rfc_hunt_swarm.py --model gemma-4-12b-obliterated --sec-model fenkohq/foundation-sec-8b:latest

# --sec-model (Select secondary security specialist model)
py -3.12 -u rfc_hunt_swarm.py --sec-model fenkohq/foundation-sec-8b:latest

# --no-fusion (Disable multi-model panel fusion; query primary model only)
py -3.12 -u rfc_hunt_swarm.py --no-fusion

# --timeout (Adjust inference timeout; 0 for unlimited)
py -3.12 -u rfc_hunt_swarm.py --timeout 600.0

# --cycles (Mutation iterations per RFC)
py -3.12 -u rfc_hunt_swarm.py --cycles 5

# --limit / --fragments (Fragments processed per RFC)
py -3.12 -u rfc_hunt_swarm.py --limit 8

# --variants (Candidate probes per fragment)
py -3.12 -u rfc_hunt_swarm.py --variants 4

# --sentences (Granularity of RFC micro-inspiration chunks)
py -3.12 -u rfc_hunt_swarm.py --mode chunk --sentences 3

# --concurrency / --threads (Parallel execution workers)
py -3.12 -u rfc_hunt_swarm.py --concurrency 16

# --comb-only / --offline (Offline probe synthesis into database)
py -3.12 -u rfc_hunt_swarm.py --comb-only --max-rfcs 10
```

### 8. Open Dream-RSI, Google Research Harness² & Caldera Adversary Integration
```powershell
# Google Research Harness²: Parallel (Width) Propose-Probe-Compose recursion (k=2 -> R=8 rollouts, P=6 stages)
py -3.12 -u rfc_hunt_swarm.py harness2 --rfc 9112 --harness2-k 2 --harness2-mode parallel

# Google Research Harness²: Sequential (Depth) Propose-Probe-Compose recursion (k=2 iterative rounds)
py -3.12 -u rfc_hunt_swarm.py harness2 --rfc 9113 --harness2-k 2 --harness2-mode sequential --harness2-domain h2_translation

# Google Research Harness²: View historical recursion runs, R=4k/P=3k ledger verification, and domain lessons
py -3.12 -u rfc_hunt_swarm.py harness2 --harness2-report

# --harness2 / --no-harness2 (Enable or disable Harness² during active Swarm scans)
py -3.12 -u rfc_hunt_swarm.py --mode terminator --host 127.0.0.1 --port 3030 --harness2 --harness2-k 1
py -3.12 -u rfc_hunt_swarm.py --mode terminator --host 127.0.0.1 --port 3030 --no-harness2

# --harness2-runs-dir (Custom output directory for persisted c1..c8 trees, INDEX.md & EXPERIENCE.md)
py -3.12 -u rfc_hunt_swarm.py harness2 --rfc 9112 --harness2-runs-dir ./runs/custom_harness2

# Google Mantis & Unified --all Multi-Scanner (Fusion + Abliterated Enforced)
py -3.12 -u rfc_hunt_swarm.py --all --repo . --depth 30
py -3.12 -u rfc_hunt_swarm.py --all --path engine/mantis_integrator.py --depth 50
py -3.12 -u rfc_hunt_swarm.py --mantis --repo . --mantis-mode patch --depth 100
py -3.12 -u main.py all --repo . --depth 30
py -3.12 -u main.py mantis --path . --mantis-mode scan

# --dream-rsi / --no-dream-rsi (Control recursive self-improvement)
py -3.12 -u rfc_hunt_swarm.py --dream-rsi
py -3.12 -u rfc_hunt_swarm.py --no-dream-rsi

# --dream-rollouts / --rollouts (Simulated episodes per candidate policy)
py -3.12 -u rfc_hunt_swarm.py --dream-rollouts 500

# --generations (Evolutionary generations per dream cycle)
py -3.12 -u rfc_hunt_swarm.py --generations 5

# --dream-export / --export (Export evolved policy weights to JSON)
py -3.12 -u rfc_hunt_swarm.py --dream-export data/dream_policies.json

# --export-caldera (Specify custom Caldera plugin export path)
py -3.12 -u rfc_hunt_swarm.py --export-caldera ./my_caldera_plugin

# --no-caldera (Disable default Caldera auto-sync)
py -3.12 -u rfc_hunt_swarm.py --no-caldera

# --caldera-url and --caldera-key (Push abilities live to running Caldera instance)
py -3.12 -u rfc_hunt_swarm.py --caldera-url http://127.0.0.1:8888 --caldera-key ADMIN123
```

### 9. Logging, Telemetry & Diagnostics
```powershell
# --debug (Deep telemetry: raw socket bytes, candidate payloads, host responses)
py -3.12 -u rfc_hunt_swarm.py --mode terminator --host 127.0.0.1 --port 3030 --debug

# --show-response (Print raw HTTP responses received from target host)
py -3.12 -u rfc_hunt_swarm.py --mode single --rfc 9112 --show-response

# -v / --verbose (Verbose pipeline status tracing)
py -3.12 -u rfc_hunt_swarm.py -v

# --keep-going (Continuous flaw hunting; do not stop on first confirmed flaw)
py -3.12 -u rfc_hunt_swarm.py --mode hunt --keep-going

# --build (Execute full Build All verification pipeline)
py -3.12 -u rfc_hunt_swarm.py build

# --skip-tests (Run Build All without executing pytest)
py -3.12 -u rfc_hunt_swarm.py build --skip-tests

# --mcp (Run Model Context Protocol server over stdio, Streamable HTTP /http, or Legacy SSE /sse for ARTEX)
py -3.12 -u rfc_hunt_swarm.py mcp
py -3.12 -u rfc_hunt_swarm.py mcp --mcp-transport both --mcp-host 127.0.0.1 --mcp-port 8790 --mcp-token secret-token
py -3.12 -u main.py mcp --transport both --mcp-port 8790 --mcp-token secret-token

# BaaRai/ARTEX Durable Attack Chaining & Headless REST+SSE / MITM Proxy Integration (Standalone & --all)
py -3.12 -u main.py artex --host 127.0.0.1 --port 8080 --artex-rounds 2 --artex-noise-profile balanced
py -3.12 -u rfc_hunt_swarm.py --all --repo . --artex-rounds 2 --artex-url http://127.0.0.1:8787 --artex-proxy http://127.0.0.1:8788 --artex-llm-rotate --artex-wait-sse --artex-retest
```

### 10. Pure-CLI ARTEX Parity & Advisory Subcommands (Zero-GUI)
```powershell
# Start embedded pure-CLI recording HTTP/HTTPS MITM proxy (auto-generates keys/rfchunt_ca.crt)
python main.py proxy --port 8788 --noise-profile balanced --rewrite-rule "trace:X-RFCHunt=1"

# Unified --all with embedded MITM proxy, OpenAPI/HAR surface import, multi-role auth profiles, live workers & exports
python main.py --all --repo . --host 127.0.0.1 --port 8080 --authorized --embedded-proxy \
  --import-openapi spec.yaml --import-har session.har --auth-profile auth.yaml --scope-file scope.yaml \
  --artex-workers 4 --approval-mode policy --approval-rules rules.yaml --strict-poe \
  --export-advisory --export-csv

# Query persisted attack chains, shared worker traces, and asset coverage ledger (TTY Rich tables, --plain, or --json)
python main.py chains --min-poe 2 --verified-only
python main.py chains --json
python main.py traces --query "AUTH_BOUNDARY" --limit 50
python main.py coverage --json

# Replay persisted chains (offline receipt check or live HTTP replay)
python main.py retest --all-chains --live --authorized

# Export GHSA-ready Markdown advisories (redacted receipts) and formula-neutralized CSV
python main.py export-advisory --out reports/advisories --csv

# Export / decrypt & verify AES-256-GCM encrypted task archives (.rfca) with SHA-256 checksums
python main.py archive --export reports/task_backup.rfca
python main.py archive --import reports/task_backup.rfca
```

### 11. Deep Code-Repo Audit (`--deep-audit`), Live Loopback Proxy Fuzzing (`--proxy`), `--poc` & `docker-doctor`
```powershell
# Focused built-in CLI help & examples for --proxy and deep-audit:
python -u rfc_hunt_swarm.py --proxy --help
python -u rfc_hunt_swarm.py deep-audit --help

# 1. Bare --proxy: auto-spawn compiled Node repo proxy on ephemeral 127.0.0.1:0 (zero repo writes)
python -u rfc_hunt_swarm.py --repo D:\path\to\repo --proxy --plain

# 2. Fuzz an already-running local proxy by port number (assumes 127.0.0.1)
python -u rfc_hunt_swarm.py --repo D:\path\to\repo --proxy 8080 --plain

# 3. Fuzz an explicit loopback host:port (IPv4 or IPv6 — non-loopback fails closed)
python -u rfc_hunt_swarm.py --repo D:\path\to\repo --proxy 127.0.0.1:3128 --plain
python -u rfc_hunt_swarm.py --repo D:\path\to\repo --proxy [::1]:8080 --plain

# 4. Fuzz an explicit loopback URL with local Docker differential parser matrix
python -u rfc_hunt_swarm.py --repo D:\path\to\repo --proxy http://localhost:8888 --docker-parser-matrix --plain

# 5. Spawn a custom local proxy command on ephemeral 127.0.0.1:<PORT> (shell=False, auto-cleaned)
python -u rfc_hunt_swarm.py --repo D:\path\to\repo --proxy "node dist/server.js" --plain

# Targeted line-by-line structural trust-boundary review only (default top 80 production TS/Rust/Py/Go/C files)
python -u rfc_hunt_swarm.py deep-audit --repo D:\path\to\repo --trust-boundary-review --plain

# Full 3-pillar deep audit + auto-spawn loopback proxy + non-destructive --poc triage
python -u rfc_hunt_swarm.py deep-audit --repo D:\path\to\repo --proxy --poc --output-dir reports --plain

# Combined unified --all + --deep-audit + live --proxy + --poc (also works via main.py)
python -u rfc_hunt_swarm.py --all --repo D:\path\to\repo --deep-audit --proxy --poc --plain
python -u main.py --repo D:\path\to\repo --proxy --plain

# Windows Docker Desktop & WSL2 NTFS-compression VHDX diagnostic / self-healing repair
python -u rfc_hunt_swarm.py docker-doctor --plain
python -u rfc_hunt_swarm.py docker-doctor --fix --include-all-wsl --plain
```

### 12. Unified Outbound Proxy Routing (`--outbound-proxy`) & ACDSO 4-Head Bounty ML Money Engine (`bounty-money` / `train-bounty-ml`)
```powershell
# Unified loopback outbound proxy routing (distinct from `--proxy [SPEC]` RFC 9112 proxy fuzzing):
# Propagates fail-closed loopback HTTP/SOCKS5 proxy + MITM CA across httpx, katana, nuclei,
# Kitesurf CDP, TwoAccountAuthzDiffer, API/JWT auditor, REA, and money-toolkit
python -u rfc_hunt_swarm.py --all --host target.example.com --port 443 --tls --authorized --outbound-proxy http://127.0.0.1:8788
python -u rfc_hunt_swarm.py --all --host target.example.com --port 443 --tls --authorized --embedded-proxy

# Train & benchmark the 4-head ACDSO ML Bounty Intelligence Ensemble (d:\harfile\acdso) on real HackerOne history
python -u rfc_hunt_swarm.py train-bounty-ml --acdso-src-path d:\harfile\acdso\src --retrain-ml --json
python -u rfc_hunt_swarm.py --train-bounty-ml --json

# List ranked unlocked paid cash BBPs & private invites (excludes testing freezes like Manulife & VDPs)
python -u rfc_hunt_swarm.py bounty-money --money-targets --cash-only --json
python -u rfc_hunt_swarm.py bounty-money --money-targets --all-programs-including-vdp --json

# Losslessly triage portal/local drafts into Tier A/B/C, run ProgramScopeSchema + DraftQA + Lean 4 DraftQualityGate,
# build redacted 6-file _verification.zip archives, and save atomically to reports/hackerone/cash_ready/
python -u rfc_hunt_swarm.py bounty-money --triage-drafts reports/hackerone/portal_drafts_17.json --max-cash-slots 3 --max-per-repo 1 --min-ev-usd 150 --save-local-drafts --json

# Push verified Tier A cash drafts to HackerOne Web Portal Drafts (More -> Draft) via loopback CDP
# Strict Draft-Only HITL Law: NEVER auto-submits; human reviews and clicks Submit
python -u rfc_hunt_swarm.py bounty-money --triage-drafts reports/hackerone/portal_drafts_17.json --push-portal-drafts --cdp-url http://127.0.0.1:9222 --json
```

## Complete Auto-Generated CLI Reference

| Flag(s) | Type | Default | Description | Example |
| :--- | :--- | :--- | :--- | :--- |
| `--rfc` | string | `9112` | Specific RFC ID to analyze (e.g. 9112 or MCP) | `python rfc_hunt_swarm.py --all --repo . --rfc 9112` |
| `--mode` | choice | `single` | Execution mode (default: single) | `python rfc_hunt_swarm.py --all --repo . --mode single` |
| `--list-terminators` | flag | `False` | Print the complete catalog of 25 Terminator RFC specifications and 36 wire/chunk/cross-protocol terminator mutators and exit | `python rfc_hunt_swarm.py --all --repo . --list-terminators` |
| `--host`, `--target` | string | `127.0.0.1` | Target host (domain or IP, default: 127.0.0.1) | `python rfc_hunt_swarm.py --all --host target.example.com --port 443 --tls --authorized --dry-run` |
| `--port` | int | `5006` | Target port (default: 5006) | `python rfc_hunt_swarm.py --mode terminator --host 127.0.0.1 --port 3030` |
| `--tls` | flag | `False` | Enable TLS/HTTPS for remote host (auto-enabled if port is 443) | `python rfc_hunt_swarm.py --mode terminator --host target.example.com --port 443 --tls --authorized` |
| `--targets` | string | `None` | Comma-separated target terminators (e.g. '127.0.0.1:8080,https://target.local:8443') | `python rfc_hunt_swarm.py --all --repo . --targets .` |
| `--terminators` | string | `all` | Comma-separated terminator categories: 'line,chunk,framing,cross_protocol,crlf_rhi,h2_gateway' or 'all' (default: all) | `python rfc_hunt_swarm.py --all --repo . --terminators all` |
| `--dashboard-out` | string | `terminator_dashboard.html` | Output path for generated HTML research dashboard (default: terminator_dashboard.html) | `python rfc_hunt_swarm.py --all --repo . --dashboard-out terminator_dashboard.html` |
| `--export-rules-dir` | string | `defense_rules` | Output directory for exported Nuclei, ModSecurity, and Suricata rules (default: defense_rules) | `python rfc_hunt_swarm.py --all --repo . --export-rules-dir ./reports` |
| `--probe` | string | `None` | Custom raw wire probe string or hex for oracle, h2, and differential modes | `python rfc_hunt_swarm.py --all --repo . --probe "GET / HTTP/1.1\r\n\r\n"` |
| `--random-port`, `--high-port` | flag | `False` | Use a high random available port for the UI and lab servers | `python rfc_hunt_swarm.py ui --random-port` |
| `--ui` | flag | `False` | Launch the interactive research dashboard web UI on a high random available port | `python rfc_hunt_swarm.py ui --ui` |
| `--ui-port` | int | `0` | Explicit port to bind the interactive UI dashboard server (default: auto-allocated high random port) | `python rfc_hunt_swarm.py ui --ui-port 5` |
| `--serve` | flag | `False` | Serve the dashboard UI on a high random available port after generation | `python rfc_hunt_swarm.py ui --serve` |
| `--kettle` | flag | `False` | Shortcut to scan James Kettle's curated 138 HTTP & SMTP RFC corpus | `python rfc_hunt_swarm.py --all --repo . --kettle` |
| `--all-active` | flag | `False` | Shortcut to scan all active IETF protocol specifications | `python rfc_hunt_swarm.py --all --repo . --all-active` |
| `--cycles` | int | `3` | Max mutation cycles to run per RFC | `python rfc_hunt_swarm.py --all --repo . --cycles 3` |
| `--timeout` | float | `900.0` | Ollama LLM inference timeout in seconds (default: 900.0 = 15m; 0 for unlimited) | `python rfc_hunt_swarm.py --all --repo . --timeout 900.0` |
| `--model` | string | `hf.co/OBLITERATUS/Gemma-4-12B-OBLITERATED:Q4_K_M` | Preferred primary base model (default: refusal-free hf.co/OBLITERATUS/Gemma-4-12B-OBLITERATED:Q4_K_M) | `python rfc_hunt_swarm.py --all --repo . --model hf.co/OBLITERATUS/Gemma-4-12B-OBLITERATED:Q4_K_M` |
| `--env-local` | string | `None` | Path to `.env.local` containing paid/enterprise LLM model credentials (when paid models are present in `.env.local`, RFCHunt uses them directly and bypasses Ollama) | `python rfc_hunt_swarm.py --all --repo . --env-local .env.local` |
| `--force-ollama` | flag | `False` | Force local Ollama backend even if `.env.local` defines paid model credentials | `python rfc_hunt_swarm.py --all --repo . --force-ollama` |
| `--abliteration`, `--obliterated` | flag | `True` | Default ON: Use refusal-free abliterated models (no safety filtering) across ModelFusion panel (Gemma + Cisco Foundation-Sec + GLM) | `python rfc_hunt_swarm.py --all --repo . --abliteration` |
| `--sec-model` | string | `None` | Secondary security specialist model (default: Cisco fenkohq/foundation-sec-8b:latest / abliterated) | `python rfc_hunt_swarm.py --all --repo . --sec-model hf.co/OBLITERATUS/Gemma-4-12B-OBLITERATED:Q4_K_M` |
| `--no-fusion` | flag | `True` | Disable multi-model panel fusion | `python rfc_hunt_swarm.py --all --repo . --no-fusion` |
| `--db` | string | `terminator.db` | SQLite database path (default: terminator.db) | `python rfc_hunt_swarm.py --all --repo . --db terminator.db` |
| `--clean-db` | flag | `False` | Clean the SQLite database (truncate transient evaluations, anomalies, probes, fragments, and VACUUM to reclaim disk space) | `python rfc_hunt_swarm.py --all --repo . --clean-db` |
| `--keep-rfcs-on-clean`, `--keep-rfcs` | flag | `False` | When cleaning the database, retain the cached RFC specifications and index | `python rfc_hunt_swarm.py --clean-db --keep-rfcs-on-clean` |
| `--keep-findings-on-clean`, `--keep-findings` | flag | `False` | When cleaning the database, retain confirmed vulnerabilities and defensive rules | `python rfc_hunt_swarm.py --clean-db --keep-findings-on-clean` |
| `--cache-dir` | string | `rfcs` | Local directory to cache RFCs (default: rfcs) | `python rfc_hunt_swarm.py --all --repo . --cache-dir ./reports` |
| `--max-rfcs`, `--count` | int | `None` | Maximum number of RFCs to cycle through | `python rfc_hunt_swarm.py --all --repo . --max-rfcs 5` |
| `--keywords` | string | `None` | Comma-separated keywords to filter active RFCs (e.g. 'chunked,trailer,websocket') | `python rfc_hunt_swarm.py --all --repo . --keywords config.yaml` |
| `--comb-only`, `--offline` | flag | `False` | Offline RFC ingestion & probe generation into database without sending packets to any host | `python rfc_hunt_swarm.py --all --repo . --comb-only` |
| `--no-lab` | flag | `False` | Do not auto-spawn the built-in local TestLabServer when targeting localhost/127.0.0.1 | `python rfc_hunt_swarm.py --all --repo . --no-lab` |
| `--patched` | flag | `False` | Start TestLabServer with /internal/service auth-boundary patched (returns 403) | `python rfc_hunt_swarm.py --all --repo . --patched` |
| `--demo` | flag | `False` | Run cascade extrapolation demonstration when no confirmed findings exist | `python rfc_hunt_swarm.py --all --repo . --demo` |
| `--mcp` | flag | `False` | Shortcut to launch the Model Context Protocol (MCP) JSON-RPC server over stdio | `python rfc_hunt_swarm.py mcp --mcp` |
| `--build` | flag | `False` | Shortcut to run the unified 'Build All' verification pipeline | `python rfc_hunt_swarm.py --all --repo . --build` |
| `--skip-tests` | flag | `False` | Skip running pytest when executing --mode build / --build | `python rfc_hunt_swarm.py --all --repo . --skip-tests` |
| `--sequence` | string | `None` | Custom byte sequence to test in Protocol Ruler mode (e.g. '\xc0\x8a') | `python rfc_hunt_swarm.py ruler --host 127.0.0.1 --port 3030 --sequence "\xc0\x8a"` |
| `--name` | string | `Custom Probe` | Name for custom sequence in Protocol Ruler mode | `python rfc_hunt_swarm.py ruler --host 127.0.0.1 --port 3030 --name "Custom Probe"` |
| `--max-size` | int | `131072` | Max header length to test in Protocol Ruler mode (default: 131072) | `python rfc_hunt_swarm.py ruler --host 127.0.0.1 --port 3030 --max-size 131072` |
| `--sentences` | int | `2` | Sentences per chunk in chunk/auto modes (default: 2) | `python rfc_hunt_swarm.py --all --repo . --sentences 2` |
| `--limit`, `--fragments` | int | `5` | Max fragments/probes to process in modular modes (default: 5) | `python rfc_hunt_swarm.py --all --repo . --limit 5` |
| `--variants` | int | `3` | Permutation variants per probe (default: 3) | `python rfc_hunt_swarm.py --all --repo . --variants 3` |
| `--discover-recent` | int | `0` | Discover recent RFCs from index in fetch/auto modes | `python rfc_hunt_swarm.py --all --repo . --discover-recent 5` |
| `--keep-going` | flag | `False` | Continue hunting after finding first flaw in hunt mode | `python rfc_hunt_swarm.py --all --repo . --keep-going` |
| `--generations` | int | `3` | Evolutionary dream generations (default: 3) | `python rfc_hunt_swarm.py --all --repo . --generations 3` |
| `--debug` | flag | `False` | Enable comprehensive debugging mode (prints raw host responses, socket telemetry, and sequence pipeline steps) | `python rfc_hunt_swarm.py --all --repo . --debug` |
| `--show-response` | flag | `False` | Print full raw HTTP/TLS responses received from the target host | `python rfc_hunt_swarm.py --all --repo . --show-response` |
| `--verbose` | flag | `False` | Enable verbose execution telemetry and full payload/response tracing | `python rfc_hunt_swarm.py --all --repo . --verbose` |
| `--authorized`, `--allow-all`, `--allow-target`, `--allow-any` | flag | `False` | Explicitly authorize active security testing against remote/public target (e.g. target.example.com) or allow any target | `python rfc_hunt_swarm.py --all --host target.example.com --port 443 --tls --authorized` |
| `--allow-destructive` | flag | `False` | Explicitly permit state-mutating requests (PUT, DELETE, PATCH) and active response theft on authorized targets | `python rfc_hunt_swarm.py --all --host target.example.com --authorized --allow-destructive --dry-run` |
| `--dream-rsi` | flag | `True` | Enable Open Dream-RSI: recursive off-policy self-improvement between cycles (enabled by default) | `python rfc_hunt_swarm.py --mode dream --dream-rsi` |
| `--no-dream-rsi` | flag | `True` | Disable default Open Dream-RSI evolution cycle | `python rfc_hunt_swarm.py --all --repo . --no-dream-rsi` |
| `--dream-rollouts`, `--rollouts` | int | `300` | Number of simulated rollouts per dream generation (default: 300) | `python rfc_hunt_swarm.py --mode dream --dream-rollouts 300` |
| `--dream-export`, `--export` | string | `data/dream_policies.json` | Path to export evolved Dream-RSI policies | `python rfc_hunt_swarm.py --mode dream --dream-export data/dream_policies.json` |
| `--dream-benchmark` | flag | `False` | Run 4-baseline (+ Next-Gen) matched-seed empirical Dream-RSI RL benchmark with 95% CIs | `python rfc_hunt_swarm.py --mode dream --dream-benchmark` |
| `--dream-nextgen` | flag | `False` | Enable Next-Gen Experience-Handoff RL (ACE-RL) + R2-Flow/RSIPO skill co-evolution during Dream-RSI optimization and benchmarking | `python rfc_hunt_swarm.py --mode dream --dream-benchmark --dream-nextgen` |
| `--art-dapo` | flag | `False` | Enable DAPO (Clip-Higher + Dynamic Sampling + Dr. GRPO zero-sum advantages + token-level loss) for OpenPipe ART export, handoff bundles, and training | `python rfc_hunt_swarm.py --mode art --art-dapo --art-train --dry-run` |
| `--art-algorithm` | choice | `dapo` | RLVR policy optimization algorithm for OpenPipe ART export/training (`dapo`, `dr_grpo`, `grpo`) | `python rfc_hunt_swarm.py --mode art --art-algorithm dapo --art-train --dry-run` |
| `--art-eps-low` | float | `0.20` | DAPO lower clipping epsilon | `python rfc_hunt_swarm.py --mode art --art-eps-low 0.20 --art-train --dry-run` |
| `--art-eps-high` | float | `0.28` | DAPO Clip-Higher upper clipping epsilon | `python rfc_hunt_swarm.py --mode art --art-eps-high 0.28 --art-train --dry-run` |
| `--dream-seeds` | int | `10` | Number of matched episode seeds for --dream-benchmark (default: 10) | `python rfc_hunt_swarm.py --mode dream --dream-seeds 10` |
| `--dream-budget` | int | `40` | Step budget per episode for --dream-benchmark (default: 40) | `python rfc_hunt_swarm.py --mode dream --dream-budget 40` |
| `--dream-live-lab`, `--live-lab` | flag | `False` | Run --dream-benchmark against local loopback 127.0.0.1 TestLabServer (zero external traffic) | `python rfc_hunt_swarm.py --mode dream --dream-live-lab` |
| `--dream-stack-profile` | string | `None` | Optional target stack profile for stack-specific Dream-RSI policies (e.g. nginx, envoy, node, rust) | `python rfc_hunt_swarm.py --mode dream --dream-stack-profile config.yaml` |
| `--export-caldera` | string | `caldera_export` | Directory to export Caldera plugin structure (default: caldera_export, runs automatically) | `python rfc_hunt_swarm.py --all --repo . --export-caldera caldera_export` |
| `--no-caldera` | flag | `False` | Disable default Caldera export | `python rfc_hunt_swarm.py --all --repo . --no-caldera` |
| `--caldera-url`, `--push` | string | `None` | Optional Caldera server URL to push confirmed findings live | `python rfc_hunt_swarm.py caldera --caldera-url http://127.0.0.1:8787` |
| `--caldera-key`, `--api-key` | string | `ADMIN123` | Caldera API authentication key (default: ADMIN123) | `python rfc_hunt_swarm.py caldera --caldera-key ADMIN123` |
| `--concurrency`, `--threads` | int | `8` | Maximum concurrent probe execution threads (bounded by semaphore, default: 8) | `python rfc_hunt_swarm.py --all --repo . --concurrency 8` |
| `--harness2` | flag | `True` | Enable Google Research Harness² recursive agent harnessing (c1..c8 Propose-Probe-Compose; enabled by default) | `python rfc_hunt_swarm.py harness2 --rfc 9112 --harness2` |
| `--no-harness2` | flag | `True` | Disable Google Research Harness² recursive agent harnessing | `python rfc_hunt_swarm.py --all --repo . --no-harness2` |
| `--harness2-k`, `--k` | int | `1` | Harness² task-level recursion budget k (R=4k rollouts, P=3k improvement stages; default: 1) | `python rfc_hunt_swarm.py harness2 --rfc 9112 --harness2-k 1` |
| `--harness2-mode` | choice | `parallel` | Harness² recursion mode: 'parallel' ('agg' width exploration), 'sequential' ('seq' depth refinement), or 'both' | `python rfc_hunt_swarm.py harness2 --rfc 9112 --harness2-mode parallel` |
| `--harness2-domain`, `--domain` | string | `auto` | Protocol domain for Harness² experience library (e.g. http11_framing, h2_translation, tls13_pqc, auto) | `python rfc_hunt_swarm.py harness2 --rfc 9112 --harness2-domain traffic.har` |
| `--harness2-runs-dir`, `--runs-dir` | string | `runs/harness2` | Output directory for persisted Harness² domain libraries, INDEX.md, and EXPERIENCE.md (default: runs/harness2) | `python rfc_hunt_swarm.py harness2 --rfc 9112 --harness2-runs-dir traffic.har` |
| `--harness2-report`, `--report` | flag | `False` | Display historical Harness² recursion runs, R=4k/P=3k ledger verification, and learned domain lessons | `python rfc_hunt_swarm.py harness2 --rfc 9112 --harness2-report` |
| `--harness2-profile` | choice | `general` | Scan profile for Harness² security auditing ('general' preserves all severities; 'hackerone' applies H1 gates; default: general) | `python rfc_hunt_swarm.py harness2 --harness2-target-folder . --harness2-profile general` |
| `--harness2-target-folder` | string | `None` | Target local repository or folder path for Harness² security auditing via Harness2SecurityHarnessEngine | `python rfc_hunt_swarm.py harness2 --harness2-target-folder . --harness2-profile general` |
| `--raptor`, `--enable-raptor` | flag | `False` | Enable RAPTOR Autonomous Framework (Web application & source code pentesting; credit: Gadi Evron, Daniel Cuthbert, Halvar Flake) | `python rfc_hunt_swarm.py raptor --repo . --raptor` |
| `--raptor-mode` | choice | `None` | RAPTOR analysis mode: 'all'/'full' (runs describe + scan + crypto + sca + agentic), 'web' (live host DAST), 'scan' (fast static), 'agentic' (LLM triage), 'crypto' (PQC), 'sca' (dependencies) | `python rfc_hunt_swarm.py raptor --repo . --raptor-mode web` |
| `--raptor-target` | string | `None` | Specific local folder or repository path to audit with RAPTOR (defaults to --folder / --repo) | `python rfc_hunt_swarm.py raptor --repo . --raptor-target .` |
| `--raptor-model` | string | `fenkohq/foundation-sec-8b:latest` | Ollama LLM for RAPTOR agentic triage (default: fenkohq/foundation-sec-8b:latest) | `python rfc_hunt_swarm.py raptor --repo . --raptor-model hf.co/OBLITERATUS/Gemma-4-12B-OBLITERATED:Q4_K_M` |
| `--raptor-status`, `--status` | flag | `False` | Check RAPTOR Docker container (danielcuthbert/raptor:latest) and Ollama security model readiness | `python rfc_hunt_swarm.py raptor --repo . --raptor-status` |
| `--raptor-setup`, `--install-raptor` | flag | `False` | Automatically clone, configure, and pull the RAPTOR Security Framework (https://github.com/gadievron/raptor & danielcuthbert/raptor:latest) | `python rfc_hunt_swarm.py raptor --repo . --raptor-setup` |
| `--raptor-findings`, `--findings` | flag | `False` | List and summarize recent SARIF vulnerability findings from RAPTOR scans | `python rfc_hunt_swarm.py raptor --repo . --raptor-findings` |
| `--policy-groups` | string | `` | Optional policy groups for RAPTOR scan (e.g. 'secrets,owasp,crypto') | `python rfc_hunt_swarm.py --all --repo . --policy-groups config.yaml` |
| `--include-codeql` | flag | `False` | Include deep CodeQL compilation during RAPTOR agentic scan | `python rfc_hunt_swarm.py --all --repo . --include-codeql` |
| `--aiscan`, `--enable-aiscan` | flag | `False` | Enable haasonsaas/aiscan AI & model risk scanner (Module 18) | `python rfc_hunt_swarm.py aiscan --aiscan` |
| `--aiscan-target` | string | `.` | Target directory to audit for AI vulnerabilities, prompt injection sinks, and exposed model credentials (defaults to --folder / --repo / '.') | `python rfc_hunt_swarm.py aiscan --aiscan-target .` |
| `--aiscan-report` | flag | `False` | Print summary of recent AI security audit findings from terminator.db | `python rfc_hunt_swarm.py aiscan --aiscan-report` |
| `--artex`, `--dual-graph` | flag | `False` | Enable BaaRai/ARTEX Dual-Graph planner/worker attack chaining engine (Module 17) | `python rfc_hunt_swarm.py --all --repo . --artex` |
| `--artex-rounds`, `--rounds` | int | `1` | Number of multi-round planning cycles to execute in ARTEX Dual-Graph (default: 1) | `python rfc_hunt_swarm.py --all --repo . --artex-rounds 1` |
| `--artex-url` | string | `None` | Headless BaaRai/ARTEX REST+SSE server URL (e.g. http://127.0.0.1:8787) | `python rfc_hunt_swarm.py --all --repo . --artex-url http://127.0.0.1:8787` |
| `--artex-token` | string | `None` | Bearer JWT token for headless ARTEX REST API | `python rfc_hunt_swarm.py --all --repo . --artex-token demo-token` |
| `--artex-proxy` | string | `None` | ARTEX recording MITM proxy URL (e.g. http://127.0.0.1:8788) | `python rfc_hunt_swarm.py --all --repo . --artex-proxy example` |
| `--artex-ca-cert` | string | `None` | Optional CA certificate path for ARTEX MITM proxy | `python rfc_hunt_swarm.py --all --repo . --artex-ca-cert config.yaml` |
| `--artex-noise-profile` | choice | `None` | ARTEX target noise governor profile (off\|quiet\|balanced\|aggressive) | `python rfc_hunt_swarm.py --all --repo . --artex-noise-profile off` |
| `--artex-llm-profiles` | string | `None` | Comma-separated LLM profile IDs for ARTEX worker rotation | `python rfc_hunt_swarm.py --all --repo . --artex-llm-profiles profA,profB` |
| `--artex-llm-rotate` | flag | `False` | Enable round-robin multi-LLM worker rotation (A, B, A, B) | `python rfc_hunt_swarm.py --all --repo . --artex-llm-rotate` |
| `--artex-wait-sse` | flag | `False` | Stream headless ARTEX SSE events until terminal completion | `python rfc_hunt_swarm.py --all --repo . --artex-wait-sse` |
| `--artex-budget-turns` | int | `0` | Optional max task turn budget for ARTEX attack chaining (0 = unlimited) | `python rfc_hunt_swarm.py --all --repo . --artex-budget-turns 5` |
| `--artex-retest`, `--retest` | flag | `False` | Run ARTEX chain retest loop after attack chaining | `python rfc_hunt_swarm.py --all --repo . --artex-retest` |
| `--artex-workers` | int | `3` | Concurrent ARTEX worker pool size (default: 3) | `python rfc_hunt_swarm.py --all --repo . --artex-workers 3` |
| `--artex-live` | flag | `None` | Force live non-destructive ARTEX worker verification | `python rfc_hunt_swarm.py --all --repo . --artex-live` |
| `--no-artex-live` | flag | `False` | Disable auto-live ARTEX worker verification | `python rfc_hunt_swarm.py --all --repo . --no-artex-live` |
| `--embedded-proxy` | flag | `False` | Start embedded pure-CLI recording MITM proxy during scan | `python rfc_hunt_swarm.py --all --repo . --embedded-proxy` |
| `--embedded-proxy-port` | int | `0` | Port for embedded MITM proxy (0 = ephemeral) | `python rfc_hunt_swarm.py --all --repo . --embedded-proxy-port 5` |
| `--auth-profile` | string | `None` | Path(s) to JSON/YAML multi-role auth profiles (repeatable or comma-separated for 2-account BOLA/IDOR differential replay) | `python rfc_hunt_swarm.py --all --repo . --auth-profile config.yaml` |
| `--header`, `--bounty-header` | string | `[]` | Repeatable custom HTTP header ('Name: Value', e.g. 'X-Bug-Bounty: handle') propagated across all raw sockets, HTTP/2 frames, HTTP clients, and external scanners | `python rfc_hunt_swarm.py --all --host target.example.com --authorized --header "X-Bug-Bounty: researcher"` |
| `--user-agent` | string | `None` | Custom User-Agent header propagated across all raw sockets, HTTP/2 frames, HTTP clients, and external scanners | `python rfc_hunt_swarm.py --all --host target.example.com --authorized --user-agent "RFCHunt-Researcher/1.0"` |
| `--max-rps` | float | `0.0` | Global shared token-bucket requests-per-second rate cap across all raw sockets, HTTP clients, and external scanners (0 = unlimited) | `python rfc_hunt_swarm.py --all --host target.example.com --authorized --max-rps 2.0` |
| `--h2-desync` | flag | `True` | Enable live 3-trial binary HTTP/2 (ALPN h2 / h2c) desync probing (H2.CL, H2.TE, pseudo-header smuggling; default: True) | `python rfc_hunt_swarm.py --all --repo . --h2-desync` |
| `--no-h2-desync` | flag | `True` | Disable live binary HTTP/2 desync probing during --all | `python rfc_hunt_swarm.py --all --repo . --no-h2-desync` |
| `--import-har` | string | `None` | Import HAR 1.2 recording into AssetGraph + traffic_evidence | `python rfc_hunt_swarm.py --all --repo . --import-har traffic.har` |
| `--kitesurf-cdp` | string | `None` | Existing Cloudflare Kitesurf / DevTools CDP WebSocket or HTTP endpoint (e.g. ws://127.0.0.1:8787/devtools/browser) | `python rfc_hunt_swarm.py --all --repo . --kitesurf-cdp example` |
| `--kitesurf-token` | string | `None` | Optional Bearer token for Kitesurf CDP WebSocket upgrade | `python rfc_hunt_swarm.py --all --repo . --kitesurf-token demo-token` |
| `--kitesurf-crawl` | flag | `False` | Run stateless JS-rendered crawl & HAR capture via configured Kitesurf CDP endpoint | `python rfc_hunt_swarm.py --all --repo . --kitesurf-crawl` |
| `--kitesurf-url` | string | `None` | Explicit HTTP(S) target URL for Kitesurf CDP crawl | `python rfc_hunt_swarm.py --all --repo . --kitesurf-url http://127.0.0.1:8787` |
| `--har` | string | `None` | Existing HAR 1.2 archive file path to threat-hunt through RFCHunt detectors, Module 21 REA & optional redacted LLM | `python rfc_hunt_swarm.py --all --repo . --har traffic.har` |
| `--har-out` | string | `None` | Output path for captured HAR 1.2 archive (Kitesurf CDP, --proxy, or `proxy` mode) | `python rfc_hunt_swarm.py --all --repo . --har-out traffic.har` |
| `--capture-har` | flag | `False` | Capture observed HTTP/CDP traffic to a HAR 1.2 archive | `python rfc_hunt_swarm.py --all --repo . --capture-har` |
| `--har-hunt` | flag | `False` | Threat-hunt captured or supplied HAR archive through RFCHunt detectors, Module 21 REA & optional redacted LLM | `python rfc_hunt_swarm.py --all --repo . --har-hunt` |
| `--no-har-hunt` | flag | `False` | Skip automatic HarThreatHunter analysis after CDP / --proxy HAR capture | `python rfc_hunt_swarm.py --all --repo . --no-har-hunt` |
| `--har-llm` | flag | `None` | Enable secret-redacted LLM-assisted correlation during HAR Threat Hunting (strictly UNRESOLVED / LLM_HEURISTIC capped; default False for single-shot har-hunt, True for --autohunt / hunt-24x7 unless --no-har-llm) | `python rfc_hunt_swarm.py --all --repo . --har-llm` |
| `--no-har-llm` | flag | `True` | Disable LLM-assisted correlation during HAR Threat Hunting | `python rfc_hunt_swarm.py --all --repo . --no-har-llm` |
| `--import-openapi` | string | `None` | Import OpenAPI/Swagger spec into AssetGraph | `python rfc_hunt_swarm.py --all --repo . --import-openapi openapi.yaml` |
| `--scope-file` | string | `None` | Path to YAML/JSON allow/deny scope rules | `python rfc_hunt_swarm.py --all --repo . --scope-file config.yaml` |
| `--approval-mode` | choice | `policy` | Approval gate mode (policy\|prompt\|deny) | `python rfc_hunt_swarm.py --all --repo . --approval-mode policy` |
| `--approval-rules` | string | `None` | Path to YAML/JSON approval rules file | `python rfc_hunt_swarm.py --all --repo . --approval-rules config.yaml` |
| `--strict-poe` | flag | `False` | Require POE==3 verified exploit proof (default on advisory exports unless --include-leads) | `python rfc_hunt_swarm.py --all --repo . --strict-poe` |
| `--include-leads` | flag | `False` | Include POE=1-2 manual review leads in advisory exports and --strict-poe reports | `python rfc_hunt_swarm.py --all --repo . --include-leads` |
| `--export-advisory` | flag | `False` | Export GHSA-ready Markdown advisories (defaults to POE==3 verified exploits unless --include-leads) | `python rfc_hunt_swarm.py --all --repo . --export-advisory` |
| `--export-csv` | flag | `False` | Export formula-neutralized CSV of findings & chains | `python rfc_hunt_swarm.py --all --repo . --export-csv` |
| `--poc` | flag | `False` | Generate non-destructive PoC verification scripts, false-positive triage, and POC_INDEX.md bundle under <output-dir>/pocs/ | `python rfc_hunt_swarm.py --all --repo . --poc --output-dir reports` |
| `--poc-dir` | string | `None` | Optional output directory for --poc verification bundle (defaults to <output-dir>/pocs) | `python rfc_hunt_swarm.py --all --repo . --poc --poc-dir ./reports` |
| `--poc-include-rejected` | flag | `False` | Also emit verification scripts for rejected false positives and test fixtures during --poc | `python rfc_hunt_swarm.py --all --repo . --poc --poc-include-rejected` |
| `--poc-max` | int | `50` | Maximum number of verification scripts to generate during --poc (default: 50) | `python rfc_hunt_swarm.py --all --repo . --poc --poc-max 50` |
| `--poc-container-verify` | flag | `False` | Run isolated Docker ContainerPOEVerifier on surviving HIGH/CRITICAL candidates during --poc | `python rfc_hunt_swarm.py --all --repo . --poc --poc-container-verify` |
| `--fix`, `--fix-docker` | flag | `False` | Run non-destructive Windows Docker Desktop / WSL2 VHDX compression & bootstrap self-heal (for `docker-doctor`) | `python rfc_hunt_swarm.py docker-doctor --fix` |
| `--include-all-wsl` | flag | `False` | Also decompress non-Docker WSL2 distro VHDX files (e.g. Ubuntu) during `docker-doctor --fix` | `python rfc_hunt_swarm.py docker-doctor --include-all-wsl` |
| `--reset-docker-distro` | flag | `False` | Also unregister ONLY the stateless `docker-desktop` WSL runtime distro during `docker-doctor --fix` (preserves docker_data.vhdx) | `python rfc_hunt_swarm.py docker-doctor --reset-docker-distro` |
| `--deep-audit` | flag | `False` | Enable 3-pillar deep repo audit (live 127.0.0.1 proxy fuzzing + line-by-line trust-boundary review + root & nested-crate coverage-guided fuzzing) | `python rfc_hunt_swarm.py deep-audit --repo . --proxy --poc --plain` |
| `--proxy` | string | `None` | Enable live loopback-only (127.0.0.1) proxy fuzzing; pass bare `--proxy` to auto-spawn repo proxy on 127.0.0.1:0, or pass `<port>` / `127.0.0.1:<port>` / `http://127.0.0.1:<port>` / safe launch command | `python rfc_hunt_swarm.py --repo . --proxy 127.0.0.1:8080 --plain` |
| `--auto-proxy` | flag | `True` | Automatically detect when to switch hunts to `--proxy` (loopback HTTP proxy fuzzing) or `--embedded-proxy` (live recording MITM proxy with NoiseGovernor + traffic_id binding; default: ON) | `python rfc_hunt_swarm.py --all --repo . --auto-proxy` |
| `--no-auto-proxy` | flag | `True` | Disable automatic `--proxy` / `--embedded-proxy` switching during hunts | `python rfc_hunt_swarm.py --all --repo . --no-auto-proxy` |
| `--live-proxy-fuzz` | flag | `False` | Enable live loopback-only (127.0.0.1) proxy RFC 9112 fuzzing + differential parser cross-check | `python rfc_hunt_swarm.py deep-audit --repo . --live-proxy-fuzz` |
| `--trust-boundary-review` | flag | `False` | Enable targeted line-by-line trust-boundary security review (proxies, path resolvers, authz/ACL, shell sinks, Rust FFI) | `python rfc_hunt_swarm.py deep-audit --repo . --trust-boundary-review` |
| `--coverage-fuzz` | flag | `False` | Enable coverage-guided fuzzing across root repo parsers and nested crates (e.g. vendor/*/Cargo.toml) | `python rfc_hunt_swarm.py --all --repo . --coverage-fuzz` |
| `--proxy-host` | string | `127.0.0.1` | Loopback-only proxy host for --live-proxy-fuzz (default: 127.0.0.1) | `python rfc_hunt_swarm.py deep-audit --repo . --proxy-host 127.0.0.1` |
| `--proxy-port` | int | `None` | Existing loopback 127.0.0.1 proxy port to fuzz with --live-proxy-fuzz | `python rfc_hunt_swarm.py deep-audit --repo . --proxy-port 5` |
| `--proxy-cmd` | string | `None` | Optional safe command to launch target repo proxy on 127.0.0.1:<PORT> during --live-proxy-fuzz (shell=False) | `python rfc_hunt_swarm.py deep-audit --repo . --proxy-cmd example` |
| `--allow-repo-exec` | flag | `False` | Explicit opt-in required to dynamically import/execute compiled target repository proxy code (dist/*.js) or run --proxy-cmd inside target repo directory | `python rfc_hunt_swarm.py --all --repo . --allow-repo-exec` |
| `--trust-max-files` | int | `80` | Max top-ranked trust-boundary files to audit line-by-line (default: 80) | `python rfc_hunt_swarm.py deep-audit --repo . --trust-max-files 80` |
| `--enable-external-scanners` | flag | `False` | Enable external black-box scanners (httpx, katana, nuclei) — included in --all by default for live hosts; opt-in for standalone `scanner` mode | `python rfc_hunt_swarm.py --all --repo . --enable-external-scanners` |
| `--no-external-scanners` | flag | `False` | Disable external black-box scanners (httpx, katana, nuclei) during --all | `python rfc_hunt_swarm.py --all --repo . --no-external-scanners` |
| `--httpx-scan` | flag | `None` | Enable ProjectDiscovery httpx discovery (included in --all by default for live hosts) | `python rfc_hunt_swarm.py --all --repo . --httpx-scan` |
| `--no-httpx-scan` | flag | `True` | Disable ProjectDiscovery httpx discovery during --all | `python rfc_hunt_swarm.py --all --repo . --no-httpx-scan` |
| `--katana-scan` | flag | `None` | Enable ProjectDiscovery katana crawling (included in --all by default for live hosts) | `python rfc_hunt_swarm.py --all --repo . --katana-scan` |
| `--no-katana-scan` | flag | `True` | Disable ProjectDiscovery katana crawling during --all | `python rfc_hunt_swarm.py --all --repo . --no-katana-scan` |
| `--nuclei-scan` | flag | `None` | Enable ProjectDiscovery nuclei non-destructive scanning (included in --all by default for live hosts) | `python rfc_hunt_swarm.py --all --repo . --nuclei-scan` |
| `--no-nuclei-scan` | flag | `True` | Disable ProjectDiscovery nuclei scanning during --all | `python rfc_hunt_swarm.py --all --repo . --no-nuclei-scan` |
| `--nuclei-tags` | string | `None` | Comma-separated non-destructive nuclei tags (e.g. tech,misconfig,exposure,headers) | `python rfc_hunt_swarm.py --all --repo . --nuclei-tags tech,misconfig,exposure` |
| `--scanner-isolation` | choice | `host` | External scanner execution isolation mode (host\|docker) | `python rfc_hunt_swarm.py --all --repo . --scanner-isolation host` |
| `--docker-image` | string | `None` | Optional explicit OCI image for docker isolation | `python rfc_hunt_swarm.py docker-doctor --docker-image python:3.12-slim` |
| `--docker-network` | choice | `None` | Docker network mode for external scanner isolation (bridge\|none) | `python rfc_hunt_swarm.py docker-doctor --docker-network bridge` |
| `--artex-multiturn` | flag | `False` | Enable bounded multi-turn ArtexWorker adaptive tool loop | `python rfc_hunt_swarm.py --all --repo . --artex-multiturn` |
| `--artex-intent-turns` | int | `0` | Max turns per ARTEX intent (0 = default/unlimited) | `python rfc_hunt_swarm.py --all --repo . --artex-intent-turns 5` |
| `--artex-intent-tokens` | int | `0` | Max tokens per ARTEX intent (0 = unlimited) | `python rfc_hunt_swarm.py --all --repo . --artex-intent-tokens 5` |
| `--json` | flag | `False` | Emit machine-readable JSON output | `python rfc_hunt_swarm.py --all --repo . --dry-run --json` |
| `--plain` | flag | `False` | Force plain ASCII output | `python rfc_hunt_swarm.py --all --repo . --plain` |
| `--chain-id` | string | `None` | Specific chain ID for retest or export-advisory | `python rfc_hunt_swarm.py chains --chain-id example` |
| `--min-poe` | int | `0` | Minimum POE level filter (0..3) for chains | `python rfc_hunt_swarm.py chains --min-poe 5` |
| `--verified-only` | flag | `False` | Filter chains to verified only | `python rfc_hunt_swarm.py chains --verified-only` |
| `--all-chains` | flag | `False` | Retest all persisted chains | `python rfc_hunt_swarm.py retest --all-chains` |
| `--live` | flag | `False` | Enable live replay in retest mode | `python rfc_hunt_swarm.py retest --live` |
| `--task-id` | string | `None` | Filter by ARTEX task ID | `python rfc_hunt_swarm.py --all --repo . --task-id example` |
| `--worker-id` | string | `None` | Filter traces by worker ID | `python rfc_hunt_swarm.py traces --worker-id example` |
| `--query` | string | `None` | Search query for worker traces | `python rfc_hunt_swarm.py traces --query "auth bypass"` |
| `--out` | string | `reports` | Output directory for export-advisory | `python rfc_hunt_swarm.py export-advisory --out reports/advisories` |
| `--csv` | flag | `False` | Export formula-safe CSV in export-advisory | `python rfc_hunt_swarm.py --all --repo . --csv` |
| `--export-archive` | string | `None` | Output encrypted .rfca archive file path | `python rfc_hunt_swarm.py --all --repo . --export-archive reports/audit.rfca` |
| `--import`, `--import-archive` | string | `None` | Input encrypted .rfca archive file path | `python rfc_hunt_swarm.py archive --import reports/task_backup.rfca` |
| `--key-file` | string | `None` | Optional encryption key file path for archive | `python rfc_hunt_swarm.py archive --key-file config.yaml` |
| `--ca-dir` | string | `keys` | CA directory for proxy mode | `python rfc_hunt_swarm.py proxy --ca-dir ./reports` |
| `--noise-profile` | choice | `None` | Noise governor profile for proxy mode | `python rfc_hunt_swarm.py proxy --noise-profile off` |
| `--rewrite-rule` | string | `[]` | Header rewrite rule for proxy mode (name:Header=Value) | `python rfc_hunt_swarm.py proxy --rewrite-rule "add-hdr:X-Test=1"` |
| `--duration` | float | `None` | Optional run duration in seconds for proxy mode | `python rfc_hunt_swarm.py proxy --duration 10.0` |
| `--mcp-transport`, `--transport` | choice | `stdio` | MCP transport for `mcp` mode: stdio, http (/http), sse (/sse), or both | `python rfc_hunt_swarm.py mcp --mcp-transport stdio` |
| `--mcp-host` | string | `127.0.0.1` | Bind address for remote HTTP/SSE MCP server (default: 127.0.0.1) | `python rfc_hunt_swarm.py mcp --mcp-host 127.0.0.1` |
| `--mcp-port` | int | `8790` | Port for remote HTTP/SSE MCP server (default: 8790) | `python rfc_hunt_swarm.py mcp --mcp-port 8790` |
| `--mcp-token` | string | `None` | Optional Bearer token for remote HTTP/SSE MCP clients | `python rfc_hunt_swarm.py mcp --mcp-token demo-token` |
| `--prompt-smuggle` | flag | `False` | Synthesize and verify novel cross-layer Desynchronized Prompt Injection attack chains | `python rfc_hunt_swarm.py --all --repo . --prompt-smuggle` |
| `--export-sarif` | string | `None` | Export aggregated vulnerability findings to specified SARIF file in reports/ | `python rfc_hunt_swarm.py --all --repo . --export-sarif reports/audit.sarif` |
| `--all`, `--run-all`, `--all-scans` | flag | `False` | Execute ALL integrated scanners (Google Mantis, aiscan, ARTEX Dual-Graph, RAPTOR, Prompt Smuggling, Module 21 REA + rea-agents CLI, and httpx/katana/nuclei for live hosts) with mandatory ModelFusion + Abliterated models | `python rfc_hunt_swarm.py --all --repo . --dry-run` |
| `--repo` | string | `None` | Local code repository path to audit across --folder, --ensemble, --all, --mantis, --raptor, --aiscan, --rea, --phi, deep-audit, and slice | `python rfc_hunt_swarm.py --all --repo ./target_repo` |
| `--folder`, `--dir` | string | `None` | Local code folder path to audit across --folder, --ensemble, --all, --mantis, --raptor, --aiscan, --rea, --phi, deep-audit, and slice | `python rfc_hunt_swarm.py --all --repo . --folder .` |
| `--path` | string | `None` | Specific file or directory path for --all, --ensemble, --mantis, or --raptor audits | `python rfc_hunt_swarm.py --all --path engine/mantis_integrator.py` |
| `--mantis`, `--enable-mantis` | flag | `False` | Enable Google Mantis toolkit (Module 20: threat modeling, depth hypotheses, Tier 1/2 repro, CVSS rubric, patching) | `python rfc_hunt_swarm.py --mantis --repo . --mantis` |
| `--mantis-mode` | choice | `full` | Google Mantis execution mode (default: full) | `python rfc_hunt_swarm.py --mantis --repo . --mantis-mode full` |
| `--depth`, `--mantis-depth` | int | `None` | Google Mantis audit depth 1..100 (default: 100 for --all, 30 for mantis; scales coverage, passes, and rule tiers) | `python rfc_hunt_swarm.py --all --repo . --depth 5` |
| `--mantis-target` | string | `None` | Target repository or file path for Google Mantis scan | `python rfc_hunt_swarm.py --mantis --repo . --mantis-target .` |
| `--mantis-model` | string | `hf.co/OBLITERATUS/Gemma-4-12B-OBLITERATED:Q4_K_M` | Refusal-free abliterated ModelFusion model for Google Mantis | `python rfc_hunt_swarm.py --mantis --repo . --mantis-model hf.co/OBLITERATUS/Gemma-4-12B-OBLITERATED:Q4_K_M` |
| `--mantis-report` | flag | `False` | Display stored Google Mantis findings from terminator.db | `python rfc_hunt_swarm.py --mantis --repo . --mantis-report` |
| `--rea` | flag | `False` | Run Module 21 (morluto/rea) JS/Electron/.asar/source-map & same-origin bundle surface analyzer | `python rfc_hunt_swarm.py rea --path . --rea` |
| `--rea-target` | string | `None` | Target JS/Electron/.asar/web bundle path for Module 21 REA | `python rfc_hunt_swarm.py rea --path . --rea-target .` |
| `--rea-cli` | flag | `None` | Enable locally installed rea-agents CLI (shell=False; included in --all by default) | `python rfc_hunt_swarm.py rea --path . --rea-cli` |
| `--no-rea-cli` | flag | `True` | Disable rea-agents CLI invocation during --all (use embedded Python REA analyzer only) | `python rfc_hunt_swarm.py --all --repo . --no-rea-cli` |
| `--no-rea` | flag | `False` | Disable Module 21 REA during --all | `python rfc_hunt_swarm.py --all --repo . --no-rea` |
| `--output-dir` | string | `reports` | Output directory for SARIF, JSON, and text audit reports (default: reports) | `python rfc_hunt_swarm.py --all --repo . --output-dir reports/audit_run` |
| `--setup`, `--install-tools`, `--provision-tools` | flag | `False` | Inspect and dynamically install ALL required & integrated RFCHunt tools (aiscan, RAPTOR, httpx, katana, nuclei, artex, rea-agents, semgrep, Python deps, Ollama) | `python rfc_hunt_swarm.py --all --repo . --setup` |
| `--tool-status`, `--tools-status`, `--check-tools` | flag | `False` | Print installation status across the complete integrated toolchain | `python rfc_hunt_swarm.py --all --repo . --tool-status` |
| `--tools` | string | `None` | Optional comma-separated tool IDs for setup/status (e.g. 'aiscan,raptor,httpx,katana,nuclei,rea_agents') | `python rfc_hunt_swarm.py --setup --tools aiscan,raptor,httpx` |
| `--include-docker` | flag | `True` | Include Docker container images during tool provisioning (default: True) | `python rfc_hunt_swarm.py --setup --include-docker` |
| `--no-docker-tools` | flag | `True` | Skip Docker image pulls during tool provisioning | `python rfc_hunt_swarm.py --setup --no-docker-tools` |
| `--no-include-models` | flag | `True` | Skip pulling Ollama AI models during setup and --all auto-provisioning | `python rfc_hunt_swarm.py --all --repo . --no-include-models` |
| `--force-install` | flag | `False` | Force reinstall/re-verify cached tools during setup | `python rfc_hunt_swarm.py --setup --force-install` |
| `--no-auto-install` | flag | `True` | Disable automatic runtime installation of missing tools | `python rfc_hunt_swarm.py --all --repo . --no-auto-install` |
| `--hint` | string | `None` | Inject a live operator steering HINT into the SQLite blackboard | `python rfc_hunt_swarm.py hint --hint "Focus auth boundaries" --hint example` |
| `--hint-domain` | string | `global` | Protocol domain scope for --hint (default: global) | `python rfc_hunt_swarm.py hint --hint "Focus auth boundaries" --hint-domain global` |
| `--hint-priority` | float | `10.0` | Numeric priority score for --hint (default: 10.0) | `python rfc_hunt_swarm.py hint --hint "Focus auth boundaries" --hint-priority 10.0` |
| `--hint-task-id` | string | `default` | Task ID scope for --hint (default: default) | `python rfc_hunt_swarm.py hint --hint "Focus auth boundaries" --hint-task-id default` |
| `--hint-rfc` | string | `` | Optional RFC identifier for --hint | `python rfc_hunt_swarm.py hint --hint "Focus auth boundaries" --hint-rfc example` |
| `--dispatch`, `--dispatch-config` | string | `None` | Path to unified swarm_dispatch.yaml configuration | `python rfc_hunt_swarm.py --all --repo . --dispatch example` |
| `--verification-inversion` | flag | `True` | Enable 6-pass Static Verification-Inversion Auditor (DEV-* loop/panic slicer, Rule-5 trust-closure, Comparator contract diff, Refinement gap, Release/FFI elision, State-machine epoch rollback; default-ON in --all and --deep-audit) | `python rfc_hunt_swarm.py --all --repo . --verification-inversion` |
| `--no-verification-inversion` | flag | `True` | Disable Static Verification-Inversion Auditor during --all | `python rfc_hunt_swarm.py --all --repo . --no-verification-inversion` |
| `--reseach-num`, `--research-num` | int | `5` | Number of research articles (ArXiv-to-Code) to extract and convert per domain (default: 5) | `python rfc_hunt_swarm.py --all --repo . --reseach-num 5` |
| `--skills-num`, `--skill-num` | int | `None` | Number of zero-API last-30-days security & pentesting skills to harvest and convert per domain (defaults to --reseach-num / 5) | `python rfc_hunt_swarm.py --all --repo . --skills-num 5` |
| `--arxiv-detect` | flag | `True` | Enable 10 ArXiv-to-Code research-backed security detectors (5 AI Security + 5 App Code Security; default-ON in --all and --deep-audit) | `python rfc_hunt_swarm.py --all --repo . --arxiv-detect` |
| `--no-arxiv-detect` | flag | `True` | Disable ArXiv-to-Code research detectors during --all | `python rfc_hunt_swarm.py --all --repo . --no-arxiv-detect` |
| `--arxiv-sync` | flag | `False` | Sync and synthesize --reseach-num new research papers with code & GitHub repos from D:\harfile\arixiv-to-code | `python rfc_hunt_swarm.py --all --repo . --arxiv-sync` |
| `--arxiv-query` | string | `None` | Custom arXiv search query for --arxiv-sync research-to-code synthesis | `python rfc_hunt_swarm.py --all --repo . --arxiv-query "auth bypass"` |
| `--arxiv-rl` | flag | `False` | Optimize synthesized ArXiv-to-Code detector modules using Dream-RSI RL (arXiv:2609.14858) | `python rfc_hunt_swarm.py --all --repo . --arxiv-rl` |
| `--arxiv-verify-panel` | flag | `False` | Run ModelFusion Panel-of-Models verification (glm4:9b + qwen2.5:7b -> Judge glm4:9b) on synthesized ArXiv detectors | `python rfc_hunt_swarm.py --all --repo . --arxiv-verify-panel` |
| `--arxiv-panel-size` | int | `2` | Number of panelists for --arxiv-verify-panel (default: 2) | `python rfc_hunt_swarm.py --all --repo . --arxiv-panel-size 2` |
| `--arxiv-auto-repair` | flag | `True` | Enable iterative Auto-Repair retry loop (Ruff + mypy --strict + 310-property fuzzing + pytest + Ollama patcher; default-ON) | `python rfc_hunt_swarm.py --all --repo . --arxiv-auto-repair` |
| `--no-arxiv-auto-repair` | flag | `True` | Disable iterative Auto-Repair retry loop during --arxiv-sync | `python rfc_hunt_swarm.py --all --repo . --no-arxiv-auto-repair` |
| `--arxiv-max-repairs` | int | `3` | Maximum auto-repair retry attempts for generated ArXiv detector modules (default: 3) | `python rfc_hunt_swarm.py --all --repo . --arxiv-max-repairs 3` |
| `--last30days-skills` | flag | `True` | Enable 10 zero-API last30days-skill security & pentesting detectors (5 AI/Agent Security + 5 App/Web Bug-Bounty; default-ON in --all and --deep-audit) | `python rfc_hunt_swarm.py --all --repo . --last30days-skills` |
| `--no-last30days-skills` | flag | `True` | Disable zero-API last30days-skill security detectors during --all | `python rfc_hunt_swarm.py --all --repo . --no-last30days-skills` |
| `--last30days-sync` | flag | `False` | Harvest and synthesize --reseach-num zero-API last-30-days security skills from keyless sources (Reddit, HN, GitHub, arXiv, dev.to) | `python rfc_hunt_swarm.py --all --repo . --last30days-sync` |
| `--last30days-topic` | string | `None` | Custom topic for --last30days-sync zero-API security skill discovery | `python rfc_hunt_swarm.py --all --repo . --last30days-topic "auth bypass"` |
| `--no-call-graph-slice` | flag | `False` | Disable whole-repo call-graph & taint slicing during --all | `python rfc_hunt_swarm.py --all --repo . --no-call-graph-slice` |
| `--slice-max-depth` | int | `8` | Maximum call-graph traversal depth for taint slicing (default: 8) | `python rfc_hunt_swarm.py slice --repo . --slice-max-depth 8` |
| `--slice-max-slices` | int | `200` | Maximum taint slices to extract (default: 200) | `python rfc_hunt_swarm.py slice --repo . --slice-max-slices 200` |
| `--slice-codeql` | flag | `False` | Enable optional CodeQL CLI path extraction in CallGraphSlicer | `python rfc_hunt_swarm.py slice --repo . --slice-codeql` |
| `--escalation-fraction` | float | `0.05` | Top high-signal fraction for tiered model escalation (default: 0.05) | `python rfc_hunt_swarm.py slice --repo . --escalation-fraction 0.05` |
| `--min-poe-escalation` | int | `1` | Minimum POE level required for tiered model escalation (default: 1) | `python rfc_hunt_swarm.py --all --repo . --min-poe-escalation 1` |
| `--frontier-api-opt-in` | flag | `False` | Explicitly opt-in to configured frontier API backend for top escalated candidates (default: False, local-only) | `python rfc_hunt_swarm.py slice --repo . --frontier-api-opt-in` |
| `--fuzz-bridge` | flag | `False` | Explicitly enable multi-language isolated container fuzzing bridge in --all | `python rfc_hunt_swarm.py fuzz-bridge --repo . --fuzz-bridge` |
| `--no-fuzz-bridge` | flag | `False` | Disable multi-language coverage fuzzing bridge during --all | `python rfc_hunt_swarm.py --all --repo . --no-fuzz-bridge` |
| `--fuzz-languages` | string | `None` | Comma-separated languages for fuzzing bridge (rust,cpp,c,python,js,ts,java) | `python rfc_hunt_swarm.py fuzz-bridge --repo . --fuzz-languages python,rust` |
| `--fuzz-timeout` | float | `60.0` | Per-target wall timeout in seconds for isolated fuzz container (default: 60.0) | `python rfc_hunt_swarm.py fuzz-bridge --repo . --fuzz-timeout 60.0` |
| `--fuzz-max-time` | int | `30` | Max fuzzer run time in seconds inside container (default: 30) | `python rfc_hunt_swarm.py fuzz-bridge --repo . --fuzz-max-time 30` |
| `--fuzz-cpp-backend` | choice | `afl++` | C/C++ coverage fuzzer backend (default: afl++) | `python rfc_hunt_swarm.py fuzz-bridge --repo . --fuzz-cpp-backend afl++` |
| `--fuzz-dry-run` | flag | `False` | Generate harnesses, seed corpora, and dictionaries without executing Docker containers | `python rfc_hunt_swarm.py fuzz-bridge --repo . --fuzz-dry-run` |
| `--docker-parser-matrix` | flag | `False` | Run real local Docker differential parser matrix (nginx, envoy, haproxy, node_undici, go_net_http, rust_hyper) | `python rfc_hunt_swarm.py docker-doctor --docker-parser-matrix` |
| `--no-docker-parser-matrix` | flag | `False` | Disable Docker differential parser matrix during --all | `python rfc_hunt_swarm.py --all --repo . --no-docker-parser-matrix` |
| `--parsers` | string | `None` | Comma-separated parser names for Docker parser matrix (e.g. nginx,envoy,haproxy,node_undici,go_net_http,rust_hyper) | `python rfc_hunt_swarm.py --all --repo . --parsers nginx,envoy,haproxy` |
| `--fallback-4parsers` | flag | `False` | Fall back to offline 4-parser matrix if Docker parser matrix is unavailable | `python rfc_hunt_swarm.py --all --repo . --fallback-4parsers` |
| `--sandbox-invariants` | flag | `False` | Explicitly run isolated --network=none container repo security invariants in --all | `python rfc_hunt_swarm.py sandbox-invariants --repo . --sandbox-invariants` |
| `--no-sandbox-invariants` | flag | `False` | Disable sandboxed repo invariant runner during --all | `python rfc_hunt_swarm.py --all --repo . --no-sandbox-invariants` |
| `--invariant-runtime` | string | `None` | Optional preferred runtime for sandbox invariant runner (python\|node) | `python rfc_hunt_swarm.py sandbox-invariants --repo . --invariant-runtime python` |
| `--invariant-image` | string | `None` | Optional explicit OCI image for sandbox invariant runner | `python rfc_hunt_swarm.py sandbox-invariants --repo . --invariant-image python:3.12-slim` |
| `--poe-verify` | flag | `False` | Explicitly run containerized non-destructive POE==3 verification on HIGH/CRITICAL findings in --all | `python rfc_hunt_swarm.py poe-verify --repo . --poe-verify` |
| `--no-poe-verify` | flag | `False` | Disable containerized POE==3 verification during --all | `python rfc_hunt_swarm.py --all --repo . --no-poe-verify` |
| `--poe-local-fallback` | flag | `None` | Enable non-destructive local OS-sandboxed POE==3 fallback when Docker is unavailable (default-ON in --all / --hackerone-auto; explicit opt-in for standalone poe-verify) | `python rfc_hunt_swarm.py poe-verify --repo . --poe-local-fallback` |
| `--no-poe-local-fallback` | flag | `True` | Disable local OS-sandboxed POE==3 fallback when Docker is unavailable | `python rfc_hunt_swarm.py --all --repo . --no-poe-local-fallback` |
| `--max-verify-candidates` | int | `25` | Maximum prioritized production candidates to dynamically verify per run (default: 25, lossless) | `python rfc_hunt_swarm.py --all --repo . --max-verify-candidates 25` |
| `--no-trust-boundary-review` | flag | `False` | Disable targeted trust-boundary review when deep repo audit runs | `python rfc_hunt_swarm.py --all --repo . --no-trust-boundary-review` |
| `--drop-unverified-fp` | flag | `False` | Drop unverified false positives downgraded by POE==3 verifier from final findings list | `python rfc_hunt_swarm.py poe-verify --repo . --drop-unverified-fp` |
| `--findings-json` | string | `None` | Optional JSON findings file path for standalone `poe-verify` mode | `python rfc_hunt_swarm.py poe-verify --repo . --findings-json example` |
| `--refresh-novelty-corpus` | string | `[]` | Explicitly ingest local JSON/YAML/Nuclei catalog paths (or opt-in URLs with --novelty-allow-network) into the novelty corpus | `python rfc_hunt_swarm.py novelty --refresh-novelty-corpus example` |
| `--novelty-allow-network` | flag | `False` | Explicitly allow remote HTTP(S) feeds during --refresh-novelty-corpus (default: False, strictly offline) | `python rfc_hunt_swarm.py novelty --novelty-allow-network` |
| `--novelty-threshold` | float | `0.72` | Maximum structural similarity threshold below which 3-trial invariant-violating findings are tagged novel (default: 0.72) | `python rfc_hunt_swarm.py novelty --novelty-threshold 0.72` |
| `--novelty-export` | string | `None` | Optional output JSON path to export the merged novelty corpus catalog | `python rfc_hunt_swarm.py novelty --novelty-export config.yaml` |
| `--swarm-board` | flag | `False` | Render live pure-CLI Swarm Overview board with color emojis & pipeline graph during --all and OODA Swarm runs (--plain for ASCII, zero GUI) | `python rfc_hunt_swarm.py --all --repo . --swarm-board` |
| `--no-swarm-board` | flag | `True` | Disable pure-CLI Swarm Overview board rendering | `python rfc_hunt_swarm.py --all --repo . --no-swarm-board` |
| `--emoji` | flag | `None` | Explicitly enable color emoji icons on the Swarm Overview board (auto-enabled on UTF-8 terminals) | `python rfc_hunt_swarm.py swarm-board --emoji` |
| `--no-emoji` | flag | `True` | Use geometric Unicode icons instead of color emojis on the Swarm Overview board | `python rfc_hunt_swarm.py swarm-board --no-emoji` |
| `--watch` | flag | `False` | Continuously refresh `swarm-board` from SQLite DB until interrupted | `python rfc_hunt_swarm.py swarm-board --watch` |
| `--interval` | float | `1.0` | Refresh interval in seconds for `swarm-board --watch` (default: 1.0) | `python rfc_hunt_swarm.py swarm-board --interval 1.0` |
| `--board-width` | int | `100` | Column width for pure-CLI Swarm Overview board (default: 100) | `python rfc_hunt_swarm.py swarm-board --board-width 100` |
| `--board-events` | int | `15` | Max recent blackboard events shown in `swarm-board` (default: 15) | `python rfc_hunt_swarm.py swarm-board --board-events 15` |
| `--serve-ui` | flag | `False` | Launch self-hosted Mission Control Web GUI & full-lifecycle REST/SSE orchestration server (loopback 127.0.0.1:8789 by default) | `python rfc_hunt_swarm.py --serve-ui --ui-host 127.0.0.1 --ui-port 8789` |
| `--ui-host` | string | `127.0.0.1` | Bind host for --serve-ui Mission Control server (default: 127.0.0.1) | `python rfc_hunt_swarm.py ui --ui-host 127.0.0.1` |
| `--ui-allow-non-loopback` | flag | `False` | Explicitly permit binding --serve-ui on a non-loopback interface | `python rfc_hunt_swarm.py ui --ui-allow-non-loopback` |
| `--network-lifecycle` | flag | `False` | Run turnkey multi-target network lifecycle profile (--all + opt-in httpx/katana/nuclei discovery + Dual-Graph + retest) | `python rfc_hunt_swarm.py --network-lifecycle --host target.example.com --authorized --dry-run` |
| `--dry-run` | flag | `False` | Universal zero-side-effect dry-run across ALL RFCHunt flags and modes (0 network packets, 0 disk mutations, 0 browser launches, 0 API submissions; prints complete execution & RoE compliance plan) | `python rfc_hunt_swarm.py --all --repo . --dry-run --json` |
| `--preflight` | flag | `True` | Execute fresh zero-cache pre-flight stack/PQC/HackerOne/research/safe-skill discovery at start of every --all run (default-ON) | `python rfc_hunt_swarm.py --all --repo . --preflight` |
| `--no-preflight` | flag | `True` | Disable Module 23 pre-flight discovery during --all | `python rfc_hunt_swarm.py --all --repo . --no-preflight` |
| `--preflight-only` | flag | `False` | Run Module 23 fresh pre-flight discovery standalone and print the Pre-Flight Checklist (Markdown or --json) | `python rfc_hunt_swarm.py --preflight-only --repo . --json` |
| `--preflight-live` | flag | `True` | Run fresh keyless live research & OSV.dev exact-version CVE queries during online pre-flight (default-ON; auto-skipped offline/CI/--dry-run) | `python rfc_hunt_swarm.py --preflight-only --repo . --preflight-live` |
| `--no-preflight-live` | flag | `True` | Disable live network lookups during pre-flight discovery (local manifest/PQC/skill scan only) | `python rfc_hunt_swarm.py --all --repo . --no-preflight-live` |
| `--preflight-pqc` | flag | `True` | Enable Post-Quantum Cryptography (FIPS 203/204/205/XMSS/LMS/Hybrid TLS/HNDL) pre-flight auditor (default-ON) | `python rfc_hunt_swarm.py --preflight-only --repo . --preflight-pqc` |
| `--no-preflight-pqc` | flag | `True` | Disable Post-Quantum Cryptography static audit pass during pre-flight | `python rfc_hunt_swarm.py --all --repo . --no-preflight-pqc` |
| `--preflight-prompt` | string | `` | Optional user prompt or scope notes included in pre-flight domain/protocol/PQC detection | `python rfc_hunt_swarm.py --preflight-only --repo . --preflight-prompt "auth bypass"` |
| `--preflight-skills-dirs` | string | `None` | Comma-separated extra local skill directories to safety-audit and load during pre-flight | `python rfc_hunt_swarm.py --preflight-only --repo . --preflight-skills-dirs ./reports` |
| `--no-home-skills` | flag | `False` | Restrict local skill discovery to workspace directories only (skip ~/.claude/skills, ~/.gemini/...) | `python rfc_hunt_swarm.py --all --repo . --no-home-skills` |
| `--preflight-timeout` | float | `15.0` | Total live research time budget in seconds for pre-flight keyless queries (default: 15.0) | `python rfc_hunt_swarm.py --preflight-only --repo . --preflight-timeout 15.0` |
| `--phi` | flag | `False` | Enable Presidio + GLiNER + RedactX-v3 18 HIPAA Safe Harbor PHI/PII detector & zero-knowledge redactor (standalone or chained into --all) | `python rfc_hunt_swarm.py --phi --repo . --phi-redact` |
| `--phi-target` | string | `None` | Explicit file or directory path for --phi scanning (defaults to --repo / --path / '.') | `python rfc_hunt_swarm.py --phi --phi-target ./records` |
| `--phi-redact` | flag | `False` | Write zero-knowledge scrubbed copies (`<ZK_PII:TYPE:HASH8>`) with quarantine proofs under reports/phi_redacted/ | `python rfc_hunt_swarm.py --phi --repo . --phi-redact` |
| `--phi-model` | string | `urchade/gliner_multi_pii-v1` | GLiNER Span NER model identifier for --phi (default: urchade/gliner_multi_pii-v1) | `python rfc_hunt_swarm.py --phi --repo . --phi-model urchade/gliner_multi_pii-v1` |
| `--no-phi-ml` | flag | `False` | Force deterministic offline RedactX-v3 + GLiNER fallback without loading HuggingFace GLiNER or Presidio ML weights | `python rfc_hunt_swarm.py --phi --repo . --no-phi-ml` |
| `--hackerone`, `--hackone` | flag | `False` | Discover a HackerOne campaign, parse its 3-tier RoE policy, and port verified/deterministic RFCHunt findings into redacted HackerOne report drafts with HITL review | `python rfc_hunt_swarm.py --hackerone --hackerone-program anthropic --dry-run` |
| `--hackerone-auto`, `--hackone-auto` | flag | `False` | Policy-aware autonomous HackerOne workflow: after human login, discovers open campaigns, enforces RoE rules/Safe Harbor, audits in-scope repos (--all + --phi), and pre-fills drafts up to final human Submit | `python rfc_hunt_swarm.py --hackerone-auto --hackerone-max-programs 2 --dry-run` |
| `--hackerone-username`, `--hackone-username` | string | `` | Researcher HackerOne username for program-mandated attribution headers (e.g. X-HackerOne: <username>) | `python rfc_hunt_swarm.py --hackerone --dry-run --hackerone-username researcher` |
| `--hackerone-program`, `--hackone-program` | string | `None` | Target HackerOne program handle (e.g. 'anthropic-vdp') | `python rfc_hunt_swarm.py --hackerone --dry-run --hackerone-program example` |
| `--hackerone-query`, `--hackone-query` | string | `` | Search keyword for HackerOne campaign discovery | `python rfc_hunt_swarm.py --hackerone --dry-run --hackerone-query "auth bypass"` |
| `--hackerone-max-programs` | int | `2` | Max campaigns to inspect per --hackerone-auto run (default: 2) | `python rfc_hunt_swarm.py --hackerone --dry-run --hackerone-max-programs 2` |
| `--hackerone-policy-file` | string | `None` | Optional local policy text file for offline RoE compliance evaluation & dry-run testing | `python rfc_hunt_swarm.py --hackerone --dry-run --hackerone-policy-file config.yaml` |
| `--hackerone-ai-disclosure` | flag | `False` | Include explicit RFCHunt research-assistance & manual PoC verification disclosure section in drafts | `python rfc_hunt_swarm.py --hackerone --dry-run --hackerone-ai-disclosure` |
| `--hackerone-browser`, `--hackone-browser` | flag | `False` | Launch visible HITL Playwright browser session for HackerOne login (human completes 2FA/CAPTCHA) and report form pre-fill (stops before final Submit) | `python rfc_hunt_swarm.py --hackerone --dry-run --hackerone-browser` |
| `--hackerone-cool-off`, `--hackerone-draft-only`, `--hackone-cool-off`, `--hackone-draft-only` | flag | `False` | Enforce HackerOne cool-off / draft-only lock: hard-blocks all API/UI submissions (also activated via RFCHUNT_HACKERONE_COOL_OFF=1) and saves local/on-site drafts only | `python rfc_hunt_swarm.py --hackerone --dry-run --hackerone-cool-off` |
| `--hackerone-save-site-draft`, `--hackone-save-site-draft` | flag | `False` | Save redacted drafts BOTH locally (reports/hackerone/) AND on hackerone.com via HITL browser 'Save draft' button ONLY (never clicks Submit; respects cool-off & 2FA/CAPTCHA) | `python rfc_hunt_swarm.py --hackerone --dry-run --hackerone-save-site-draft` |
| `--no-hackerone-signal-filter` | flag | `True` | Disable standard HackerOne low-signal/non-qualifying vulnerability exclusion filter (enabled by default to protect Signal) | `python rfc_hunt_swarm.py --all --repo . --no-hackerone-signal-filter` |
| `--cash-tune`, `--hackerone-cash-tune` | flag | `True` | Enable precision STRIDE trust-boundary filtering, Cash EV scoring, runtime PoE gating, and 3-pillar dedup/congestion scoring (enabled by default) | `python rfc_hunt_swarm.py --all --repo . --cash-tune` |
| `--no-cash-tune` | flag | `True` | Disable Cash EV / STRIDE boundary tuning during HackerOne porting | `python rfc_hunt_swarm.py --all --repo . --no-cash-tune` |
| `--dedup-live-github` | flag | `False` | Enable live keyless GitHub commits/PRs/issues/advisories upstream duplicate pre-check (read-only; automatically skipped when RFCHUNT_OFFLINE=1 or --dry-run) | `python rfc_hunt_swarm.py --all --repo . --dedup-live-github` |
| `--fresh-hours` | int | `72` | Diff-scoped fresh-code window in hours for commit-velocity targeting (default: 72) | `python rfc_hunt_swarm.py --all --repo . --fresh-hours 72` |
| `--hackerone-tickets` | flag | `False` | Inspect persistent SQLite HackerOne ticket states (reports/hackerone/hackerone_tickets.db) | `python rfc_hunt_swarm.py --hackerone --dry-run --hackerone-tickets` |
| `--hackerone-queue` | flag | `False` | Display Cash EV / Signal-recovery prioritized HackerOne submission queue from SQLite | `python rfc_hunt_swarm.py --hackerone --dry-run --hackerone-queue` |
| `--hackerone-signal-recovery`, `--signal-recovery` | flag | `False` | Intelligently pick tickets most likely to raise HackerOne Signal (+7 Triaged/Resolved) and hold risky/duplicate-prone drafts when Signal drops or sits below threshold | `python rfc_hunt_swarm.py --hackerone-signal-recovery --dry-run` |
| `--hackerone-signal-score` | float | `None` | Optional current HackerOne Signal override for `--hackerone-signal-recovery` / `--hackerone-queue` (defaults to live ProgramEligibilityDB / Gmail RL state) | `python rfc_hunt_swarm.py --hackerone-signal-recovery --hackerone-signal-score 0.33` |
| `--hackerone-previous-signal` | float | `None` | Optional previous HackerOne Signal baseline to detect a Signal drop | `python rfc_hunt_swarm.py --hackerone-signal-recovery --hackerone-signal-score 0.33 --hackerone-previous-signal 0.90` |
| `--stage-drafts-api` | flag | `False` | During `--hunt` or `--hackerone`, stage QA-verified HIGH/CRITICAL drafts server-side via HackerOne Hacker API v1 `report_intents` (browser-free, draft-only) | `python rfc_hunt_swarm.py --hackerone --stage-drafts-api --dry-run` |
| `--orchestrate-program-llm` | flag | `False` | Request bounded advisory scan-mode hints from local Ollama/ModelFusion when routing `--all`/`--proxy`/`--ensemble`/`--hackerone` per program need | `python rfc_hunt_swarm.py --hackerone --all --ensemble --orchestrate-program-llm --dry-run` |
| `--hackerone-score-drafts` | flag | `False` | Score and rank pending SQLite drafts by 3-pillar dedup gate, surface congestion, freshness, and adjusted Cash EV | `python rfc_hunt_swarm.py --hackerone --dry-run --hackerone-score-drafts` |
| `--hackerone-programs` | flag | `False` | List tracked paid HackerOne bounty programs from SQLite ranked by Cash ROI | `python rfc_hunt_swarm.py --hackerone --dry-run --hackerone-programs` |
| `--source-code-only` | flag | `False` | Filter --hackerone-programs to programs with open-source SOURCE_CODE in scope | `python rfc_hunt_swarm.py --all --repo . --source-code-only` |
| `--hackerone-state` | string | `None` | Filter --hackerone-tickets by ticket state (e.g. queued_cooldown, needs_live_poc, held_cool_off, duplicate) | `python rfc_hunt_swarm.py --hackerone --dry-run --hackerone-state example` |
| `--hackerone-ticket-state` | string | `None` | Transition a ticket's state in SQLite with audit history | `python rfc_hunt_swarm.py --hackerone --dry-run --hackerone-ticket-state example` |
| `--hackerone-bounty-usd` | float | `None` | Optional bounty amount in USD when updating a ticket via --hackerone-ticket-state | `python rfc_hunt_swarm.py --hackerone --dry-run --hackerone-bounty-usd 10.0` |
| `--hackerone-remote-id` | string | `` | Optional HackerOne report ID (e.g. #4234525) when updating a ticket via --hackerone-ticket-state | `python rfc_hunt_swarm.py --hackerone --dry-run --hackerone-remote-id example` |
| `--hackerone-seed-inventory` | flag | `False` | Idempotently seed the 39-finding historical RFCHunt inventory + verified paid HackerOne bounty programs into SQLite | `python rfc_hunt_swarm.py --hackerone --dry-run --hackerone-seed-inventory` |
| `--hackerone-api`, `--hackone-api` | flag | `False` | Query HackerOne Hacker API v1 for live campaign/scope/policy discovery using HACKERONE_API_USERNAME and HACKERONE_API_TOKEN | `python rfc_hunt_swarm.py --hackerone --dry-run --hackerone-api` |
| `--hackerone-submit-api` | flag | `False` | Explicit opt-in to submit eligible drafts via HackerOne API v1 after interactive HITL confirmation | `python rfc_hunt_swarm.py --hackerone --dry-run --hackerone-submit-api` |
| `--hackerone-submit-on-clean`, `--hackerone-submit-if-clean` | flag | `False` | Explicit opt-in to submit created drafts via the Submit button (or HackerOne API with --hackerone-submit-api) ONLY when the zero-violation gate passes (0 violations), cool-off is inactive, and HITL confirmation is granted | `python rfc_hunt_swarm.py --hackerone --dry-run --hackerone-submit-on-clean` |
| `--hackerone-bounties-only` | flag | `False` | Filter HackerOne API campaign discovery to paid bounty programs only | `python rfc_hunt_swarm.py --hackerone --dry-run --hackerone-bounties-only` |
| `--hackerone-min-severity` | choice | `high` | Minimum severity eligible for HackerOne porting (default: high; enforced HIGH/CRITICAL floor for HackerOne) | `python rfc_hunt_swarm.py --hackerone --dry-run --hackerone-min-severity low` |
| `--hackerone-max-reports` | int | `5` | Maximum eligible drafts to generate per run (default: 5) | `python rfc_hunt_swarm.py --hackerone --dry-run --hackerone-max-reports 5` |
| `--autohunt`, `--auto-hunt`, `--hunt-24x7`, `--daemon-24x7` | flag | `False` | Run the 24/7 autonomous Hunt -> Violation Check -> Submit -> Cooldown -> Auto-Free-Memory daemon using zero-cost local ModelFusion, Module 21 REA, and Kitesurf/HAR threat hunting (aliases: --auto-hunt, --hunt-24x7, --daemon-24x7) | `python rfc_hunt_swarm.py --all --repo . --autohunt` |
| `--max-cycles` | int | `0` | Max 24/7 cycles to run before stopping (0 = continuous 24/7 until interrupted; default: 0) | `python rfc_hunt_swarm.py --hunt --max-cycles 1 --headless-only` |
| `--max-local-drafts` | int | `50` | Maximum local review drafts (Markdown/ticket rows) staged per --autohunt cycle, decoupled from HackerOne submission caps (default: 50; range 1-500) | `python rfc_hunt_swarm.py --autohunt --signal-rebuild --max-local-drafts 50 --dry-run` |
| `--cycle-interval` | float | `300.0` | Seconds to wait between 24/7 hunting cycles (default: 300.0) | `python rfc_hunt_swarm.py --all --repo . --cycle-interval 300.0` |
| `--submit-cooldown` | float | `86400.0` | Seconds of persisted cooldown after a HackerOne submission (default: 86400.0 = 24h) | `python rfc_hunt_swarm.py --all --repo . --submit-cooldown 86400.0` |
| `--max-submissions-24h` | int | `1` | Maximum HackerOne submissions permitted per rolling 24-hour window (default: 1) | `python rfc_hunt_swarm.py --all --repo . --max-submissions-24h 1` |
| `--auto-submit-clean` | flag | `False` | Opt-in to automatically submit drafts with 0 policy/accuracy violations when cooldown is clear (requires --pre-authorized-submit; defaults to draft_only) | `python rfc_hunt_swarm.py --all --repo . --auto-submit-clean` |
| `--pre-authorized-submit` | flag | `False` | Explicit operator pre-authorization required alongside --auto-submit-clean for unattended 24/7 zero-violation submission | `python rfc_hunt_swarm.py --all --repo . --pre-authorized-submit` |
| `--submit-delivery` | choice | `api` | Delivery channel for gated 24/7 submissions: 'api' (HackerOne API v1) or 'browser' (default: api) | `python rfc_hunt_swarm.py --all --repo . --submit-delivery api` |
| `--har-watch-dir` | string | `None` | Directory monitored continuously by 24/7 mode for new .har files to threat-hunt with Module 21 REA + redacted local ModelFusion | `python rfc_hunt_swarm.py --all --repo . --har-watch-dir traffic.har` |
| `--memory-tier` | choice | `auto` | Adaptive hardware memory profile ('auto' detects host RAM/VRAM up to 64GB+ workstations; default: auto) | `python rfc_hunt_swarm.py --all --repo . --memory-tier auto` |
| `--ollama-unload-policy` | choice | `auto` | Local Ollama model memory-reclamation policy ('auto' keeps models warm on high-RAM hosts during normal cycles and unloads on pressure/cooldown; default: auto) | `python rfc_hunt_swarm.py --all --repo . --ollama-unload-policy auto` |
| `--targets-dir` | string | `None` | Parent directory containing cloned target repositories to auto-discover and rotate intelligently during --autohunt | `python rfc_hunt_swarm.py --all --repo . --targets-dir ./reports` |
| `--fallback-programs` | string | `None` | Comma-separated fallback HackerOne program handles (e.g. 'ibm') to rotate into automatically if primary programs are Signal-blocked or paused | `python rfc_hunt_swarm.py --all --repo . --fallback-programs example` |
| `--no-auto-rotate-signal-block` | flag | `True` | Disable automatic rotation to --fallback-programs when a HackerOne program rejects submissions due to Signal requirements or paused state | `python rfc_hunt_swarm.py --all --repo . --no-auto-rotate-signal-block` |
| `--signal-rebuild`, `--signal-rebuild-mode` | flag | `False` | Enable automatic Signal-rebuild mode for --autohunt: auto-discovers Signal-unblocked OSS/fast-Signal HackerOne programs (via ProgramEligibilityDB, ticket store, and live API), continuously rotates to create clean local drafts, and automatically re-probes blocked programs after TTL or Gmail RL triage recovery | `python rfc_hunt_swarm.py --autohunt --signal-rebuild --hackerone-program vercel --dry-run` |
| `--auto-discover-unblocked` | flag | `False` | Automatically discover Signal-unblocked fallback programs from ProgramEligibilityDB, ticket store, and live HackerOne API whenever configured primary/fallback programs are Signal-blocked | `python rfc_hunt_swarm.py --autohunt --auto-discover-unblocked --hackerone-program vercel --dry-run` |
| `--researcher-signal` | float | `None` | Optional current HackerOne researcher Signal score (e.g. -3.0) used to pre-flight skip programs whose minimum_signal exceeds researcher Signal | `python rfc_hunt_swarm.py --autohunt --signal-rebuild --researcher-signal -3.0 --dry-run` |
| `--signal-block-reprobe-sec` | float | `3600.0` | Seconds before cached Signal-blocked programs automatically expire and are re-probed (default: 3600.0; 0 disables TTL expiry) | `python rfc_hunt_swarm.py --autohunt --signal-rebuild --signal-block-reprobe-sec 1800 --dry-run` |
| `--no-auto-unblock-rl-triage` | flag | `True` | Disable automatic re-probing of Signal-blocked programs when read-only Gmail HackerOne RL sync detects newly triaged/resolved/bounty outcomes | `python rfc_hunt_swarm.py --autohunt --signal-rebuild --no-auto-unblock-rl-triage --dry-run` |
| `--auto-clone-targets` | flag | `False` | Opt-in safe shallow git cloning of https://github.com/ in-scope repositories into targets_dir/<program> (disabled by default; skipped when RFCHUNT_OFFLINE=1 or --dry-run) | `python rfc_hunt_swarm.py --all --repo . --auto-clone-targets` |
| `--git-pull-targets` | flag | `False` | Safely run non-destructive 'git pull --ff-only' on tracked --autohunt repositories before checking commit freshness (offline-safe) | `python rfc_hunt_swarm.py --all --repo . --git-pull-targets` |
| `--unchanged-repo-cooldown` | float | `3600.0` | Seconds to skip re-scanning a repository whose git HEAD commit has not changed (default: 3600.0) | `python rfc_hunt_swarm.py --all --repo . --unchanged-repo-cooldown 3600.0` |
| `--burst-interval` | float | `5.0` | Short sleep seconds between --autohunt cycles while unscanned or newly updated repositories remain (default: 5.0) | `python rfc_hunt_swarm.py --all --repo . --burst-interval 5.0` |
| `--max-idle-interval` | float | `1800.0` | Maximum adaptive sleep cap in seconds when all repositories are unchanged or waiting out cooldowns (default: 1800.0) | `python rfc_hunt_swarm.py --all --repo . --max-idle-interval 1800.0` |
| `--violation-cooldown` | float | `None` | Seconds to wait before autonomously re-checking pre-hunt RL sync and auto-resuming after a violation/rate-limit/cool-off breaker trip (defaults to --submit-cooldown) | `python rfc_hunt_swarm.py --all --repo . --violation-cooldown 10.0` |
| `--no-intelligent-continuation` | flag | `False` | Disable UCB1/git-commit-aware intelligent multi-repo continuation and fall back to simple round-robin cycling | `python rfc_hunt_swarm.py --all --repo . --no-intelligent-continuation` |
| `--no-auto-resume-violations` | flag | `False` | Require manual operator reset instead of autonomously resuming after violation/cool-off cooldown elapses and pre-hunt RL sync is clean | `python rfc_hunt_swarm.py --all --repo . --no-auto-resume-violations` |
| `--no-deep-audit` | flag | `False` | Disable automatic deep trust-boundary audit escalation during --autohunt | `python rfc_hunt_swarm.py --all --repo . --no-deep-audit` |
| `--swarm`, `--autohunt-swarm` | flag | `False` | Enable RFCHunt Swarm mode for --autohunt with live SwarmCLIBoard role-agent tracking and hardware-adaptive worker scaling (capped at 1 sequential worker on <=12 GB RAM, scaling up to 4 parallel workers on high-RAM workstations) | `python rfc_hunt_swarm.py --swarm --repo . --dry-run` |
| `--swarm-workers` | int | `0` | Requested Swarm worker concurrency for --autohunt --swarm (0 = auto-size by adaptive RAM tier; dynamically capped at 1 on constrained <=12 GB hosts) | `python rfc_hunt_swarm.py --swarm --swarm-workers 4 --repo . --folder ./extra --dry-run` |
| `--swarm-config` | string | `None` | Optional Cairn-style swarm_dispatch.yaml file whose validated target repositories are imported into --autohunt --swarm | `python rfc_hunt_swarm.py --all --repo . --swarm-config config.yaml` |
| `--heartbeat-interval` | float | `30.0` | Seconds between periodic live status heartbeat prints & status snapshot refreshes during --autohunt (default: 30.0; 0 disables) | `python rfc_hunt_swarm.py --all --repo . --heartbeat-interval 30.0` |
| `--no-eager-drafts` | flag | `False` | Disable fast-first DeepAudit+PoE ordering and immediate per-stage local Markdown draft creation during --autohunt | `python rfc_hunt_swarm.py --all --repo . --no-eager-drafts` |
| `--strict-draft-epistemic` | flag | `False` | Only write local HackerOne drafts for PROVEN_RUNTIME / PROVEN_STATIC_INVARIANT findings (disables staging HIGH/CRITICAL independent-oracle UNRESOLVED static findings as local `needs_live_poc` review drafts) | `python rfc_hunt_swarm.py --all --repo . --strict-draft-epistemic` |
| `--no-auto-triage` | flag | `False` | Disable source-grounded autonomous false-positive triage of candidates and local drafts during --autohunt | `python rfc_hunt_swarm.py --all --repo . --no-auto-triage` |
| `--no-archive-triaged-fps` | flag | `False` | Keep refuted FP Markdown drafts in reports/hackerone/ instead of losslessly archiving them into reports/hackerone/triaged_out/ | `python rfc_hunt_swarm.py --all --repo . --no-archive-triaged-fps` |
| `--fast` | flag | `True` | Fast deterministic race mode for --autohunt (default ON: skips 8B CPU LLM scan passes, runs diff-first audit, FastPoEEscalator, and immediate mid-cycle posting) | `python rfc_hunt_swarm.py --all --repo . --fast` |
| `--full-llm-scan` | flag | `False` | Opt out of --fast deterministic race mode and run the full CPU/GPU LLM ModelFusion + external RAPTOR scan passes during --autohunt | `python rfc_hunt_swarm.py --all --repo . --full-llm-scan` |
| `--no-mid-cycle-post` | flag | `False` | Defer posting completed zero-violation drafts until end-of-cycle Phase 5 instead of posting immediately mid-cycle | `python rfc_hunt_swarm.py --all --repo . --no-mid-cycle-post` |
| `--post-ready` | flag | `False` | Run instant READY -> TRIAGE -> ZERO-VIOLATION GATE -> POST pass over all completed PROVEN_RUNTIME drafts (supports --dry-run and --hackerone-browser HITL mode) | `python rfc_hunt_swarm.py --all --repo . --post-ready` |
| `--reclaim-memory` | flag | `False` | Inspect adaptive host RAM/VRAM tier and run multi-stage auto-free-memory reclamation (GC + OS trim + SQLite shrink + optional Ollama keep_alive=0 unload) | `python rfc_hunt_swarm.py --all --repo . --reclaim-memory` |
| `--scan-profile` | choice | `None` | Scan gating profile: 'general' (default for all non-HackerOne scans — zero HackerOne bounty/triage gates applied) or 'hackerone' (enforces all 5 HackerOne bug-bounty rules; auto-selected when --hackerone, --hackerone-auto, or --hackerone-program is passed) | `python rfc_hunt_swarm.py --all --repo . --scan-profile general` |
| `--ensemble`, `--esemble`, `--essemble`, `--essmble`, `--essamble`, `--essample`, `--run-ensemble` | flag | `False` | Run the native-first zero-skip security ensemble (aiscan.exe, Trivy, TruffleHog --no-verification, Infisical CLI, Semgrep OSS, Perplexity AI Bumblebee, NVIDIA SkillSpector, Cloudflare Coverage Ledger, Comp-AI Compliance Mapper, CodeQL) standalone or with --all (dropped_count==0 guarantee) | `python rfc_hunt_swarm.py --all --ensemble --repo . --program generic --quorum 2` |
| `--no-ensemble` | flag | `False` | Disable the multi-tool security ensemble during --all | `python rfc_hunt_swarm.py --all --repo . --no-ensemble` |
| `--ensemble-tools` | string | `None` | Comma-separated subset of ensemble tools (e.g. aiscan,trivy,trufflehog,infisical,semgrep_oss,bumblebee,skillspector,cloudflare_audit,compliance_mapper,codeql) | `python rfc_hunt_swarm.py --all --repo . --ensemble-tools aiscan,raptor,httpx` |
| `--no-aiscan` | flag | `False` | Disable native Rust aiscan.exe during standalone --ensemble | `python rfc_hunt_swarm.py --all --repo . --no-aiscan` |
| `--no-trivy` | flag | `False` | Disable Aqua Security Trivy during --ensemble / --all | `python rfc_hunt_swarm.py --all --repo . --no-trivy` |
| `--no-trufflehog` | flag | `False` | Disable TruffleHog (--no-verification) during --ensemble / --all | `python rfc_hunt_swarm.py --all --repo . --no-trufflehog` |
| `--no-infisical` | flag | `False` | Disable Infisical CLI secret scan during --ensemble / --all | `python rfc_hunt_swarm.py --all --repo . --no-infisical` |
| `--no-semgrep-cli` | flag | `False` | Disable standalone Semgrep OSS Lane-2 adapter during --ensemble / --all | `python rfc_hunt_swarm.py --all --repo . --no-semgrep-cli` |
| `--no-bumblebee` | flag | `False` | Disable Perplexity AI Bumblebee supply-chain/lockfile/MCP scanner during --ensemble / --all | `python rfc_hunt_swarm.py --all --repo . --no-bumblebee` |
| `--no-skillspector` | flag | `False` | Disable NVIDIA SkillSpector agent-skill auditor during --ensemble / --all | `python rfc_hunt_swarm.py --all --repo . --no-skillspector` |
| `--no-cloudflare-audit` | flag | `False` | Disable Cloudflare coverage ledger & schema validation during --ensemble / --all | `python rfc_hunt_swarm.py --all --repo . --no-cloudflare-audit` |
| `--no-compliance-map` | flag | `False` | Disable SOC2/ISO27001/HIPAA/GDPR compliance evidence mapping during --ensemble / --all | `python rfc_hunt_swarm.py --all --repo . --no-compliance-map` |
| `--no-codeql` | flag | `False` | Disable native CodeQL CLI adapter during --ensemble / --all | `python rfc_hunt_swarm.py --all --repo . --no-codeql` |
| `--no-mantis` | flag | `False` | Disable Module 20 Mantis adapter during standalone --ensemble | `python rfc_hunt_swarm.py --all --repo . --no-mantis` |
| `--no-raptor` | flag | `False` | Disable Module 15 RAPTOR adapter during standalone --ensemble | `python rfc_hunt_swarm.py --all --repo . --no-raptor` |
| `--no-phi` | flag | `False` | Disable Module 22 PHI adapter during standalone --ensemble | `python rfc_hunt_swarm.py --all --repo . --no-phi` |
| `--no-artex` | flag | `False` | Disable Module 17 ARTEX adapter during standalone --ensemble | `python rfc_hunt_swarm.py --all --repo . --no-artex` |
| `--no-formal` | flag | `False` | Disable Z3 SMT + Lean 4 formal verification adapters during --ensemble / --all | `python rfc_hunt_swarm.py --all --repo . --no-formal` |
| `--no-stride` | flag | `False` | Disable Dynamic STRIDE Threat Model & Attack Trees during --ensemble / --all | `python rfc_hunt_swarm.py --all --repo . --no-stride --dry-run` |
| `--pqc-cbom`, `--cbom`, `--quantum-scan` | flag | `False` | Run standalone Module 24 Quantum-Ready CBOM (CycloneDX 1.6) & Hybrid PQC Scanner (Python AST + Semgrep Crypto AST + X.509 + IBM CBOMkit/PQShield + Live TLS 1.3 ML-KEM wire prober) on --folder and/or authorized --host | `python rfc_hunt_swarm.py --all --repo . --pqc-cbom` |
| `--no-pqc-cbom` | flag | `False` | Disable Module 24 Quantum-Ready CBOM & Hybrid PQC scanner during --all / --ensemble | `python rfc_hunt_swarm.py --all --repo . --no-pqc-cbom` |
| `--no-semgrep-crypto` | flag | `False` | Skip native Semgrep custom cryptographic AST ruleset during Module 24 CBOM/PQC scanning | `python rfc_hunt_swarm.py --all --repo . --no-semgrep-crypto` |
| `--no-pqc-live-tls` | flag | `False` | Skip live TLS 1.3 PQC hybrid key-exchange wire probing during Module 24 CBOM/PQC scanning | `python rfc_hunt_swarm.py --all --repo . --no-pqc-live-tls` |
| `--replicator-shield` | flag | `False` | Run standalone Module 25 4-Stage AI Weight-Based Replicator Defense & Containment Scanner on --folder | `python rfc_hunt_swarm.py --all --repo . --replicator-shield` |
| `--no-replicator-shield` | flag | `False` | Disable Module 25 AI Replicator Shield scanner during --all / --ensemble | `python rfc_hunt_swarm.py --all --repo . --no-replicator-shield` |
| `--replicator-harness` | flag | `False` | Run offline 3-suite 4-Stage AI Replicator Threat-Exposure, Runtime Containment, Lean 4 1,024-State Parity & Workspace Skill Grounding Harness | `python rfc_hunt_swarm.py --all --repo . --replicator-harness` |
| `--no-live-job-object` | flag | `False` | Skip live Win32 JobObject child-process termination test during `replicator-harness` | `python rfc_hunt_swarm.py --all --repo . --no-live-job-object` |
| `--formal`, `--formal-verify`, `--lean`, `--lean4`, `--z3` | flag | `False` | Run standalone Z3 SMT + Lean 4 formal security verification suite on --folder | `python rfc_hunt_swarm.py --all --repo . --formal` |
| `--stride`, `--threat-model` | flag | `False` | Run standalone Dynamic STRIDE, MITRE ATT&CK, Zero Trust & Attack Trees report on --folder | `python rfc_hunt_swarm.py --stride --repo . --dry-run` |
| `--semantic-audit` | flag | `False` | Run M1 generalized multi-language semantic & trust-boundary audit (Python, Go, Rust, Ruby, Java, PHP, C#, JS/TS) on --folder | `python rfc_hunt_swarm.py --semantic-audit --folder . --scan-profile general` |
| `--js-delta` | flag | `False` | Run M4 JS bundle beautifier, endpoint extractor & AST delta monitor on --folder | `python rfc_hunt_swarm.py --js-delta --folder .` |
| `--authz-diff` | flag | `False` | Run M4 Two-Account BOLA/IDOR differential replay & HAR authorization audit (uses --har and --auth-profile) | `python rfc_hunt_swarm.py --authz-diff --har session.har --folder .` |
| `--graphql-audit` | flag | `False` | Run M4 GraphQL & OpenAPI schema authorization audit on --folder | `python rfc_hunt_swarm.py --graphql-audit --folder .` |
| `--money-toolkit`, `--enable-money-toolkit` | flag | `False` | Run M7 8-tool bug bounty toolkit & OWASP ZAP stage on authorized --host | `python rfc_hunt_swarm.py --money-toolkit --folder . --host 127.0.0.1 --authorized` |
| `--zap-proxy` | string | `None` | Optional OWASP ZAP daemon proxy/API URL (e.g. `http://127.0.0.1:8080`) | `python rfc_hunt_swarm.py --money-toolkit --host 127.0.0.1 --authorized --zap-proxy http://127.0.0.1:8080` |
| `--interactsh` | flag | `False` | Include Interactsh OOB callback verifier in --money-toolkit (requires --authorized) | `python rfc_hunt_swarm.py --money-toolkit --host 127.0.0.1 --authorized --interactsh` |
| `--h2-race` | flag | `False` | Include HTTP/2 single-packet race condition prober in --money-toolkit (requires --authorized) | `python rfc_hunt_swarm.py --money-toolkit --host 127.0.0.1 --authorized --h2-race` |
| `--mobile-frida` | flag | `False` | Include Frida/Objection dynamic mobile inspection wrapper in --money-toolkit | `python rfc_hunt_swarm.py --money-toolkit --folder . --mobile-frida` |
| `--dom-xss` | flag | `False` | Include Playwright headless DOM XSS & postMessage verifier in --money-toolkit | `python rfc_hunt_swarm.py --money-toolkit --host 127.0.0.1 --authorized --dom-xss` |
| `--zap-intensity` | choice | `intense` | OWASP ZAP scan intensity mode (`baseline`, `passive`, `full`, `intense`; default: `intense`) | `python rfc_hunt_swarm.py --money-toolkit --host 127.0.0.1 --authorized --zap-intensity intense` |
| `--diff-review` | flag | `False` | Opt-in git diff security review (Claude CLI / local Ollama MIT rubric) | `python rfc_hunt_swarm.py --all --repo . --diff-review` |
| `--codex-review` | flag | `False` | Opt-in OpenAI Codex / OpenAI-compatible security review adapter | `python rfc_hunt_swarm.py --all --repo . --codex-review` |
| `--pyrit-eval` | flag | `False` | Opt-in defensive loopback/local LLM prompt-safety evaluation hook (MIT PyRIT) | `python rfc_hunt_swarm.py --all --repo . --pyrit-eval` |
| `--strix`, `--enable-strix` | flag | `False` | Opt-in resource-gated Strix autonomous security agent (usestrix/strix); runs ONLY when host has Docker + >=12GB total RAM + >=4GB free RAM + >=4 CPUs + >=10GB free disk (and --authorized for remote targets) | `python rfc_hunt_swarm.py --all --repo . --strix` |
| `--strix-mode` | choice | `quick` | Strix scan mode when --strix is enabled and host resources qualify (default: quick) | `python rfc_hunt_swarm.py --all --repo . --strix-mode quick` |
| `--strix-instruction` | string | `None` | Optional scope/focus instruction forwarded to Strix CLI | `python rfc_hunt_swarm.py --all --repo . --strix-instruction example` |
| `--droid-llm-hunter` | flag | `None` | Explicitly enable conditional Droid-LLM-Hunter (roomkangali/droid-llm-hunter) Android APK/Manifest analysis across --all, --proxy, and --ensemble (default: auto-conditional when Android surface exists) | `python rfc_hunt_swarm.py --all --repo . --droid-llm-hunter` |
| `--no-droid-llm-hunter` | flag | `True` | Disable conditional Droid-LLM-Hunter Android scanning | `python rfc_hunt_swarm.py --all --repo . --no-droid-llm-hunter` |
| `--apk` | string | `None` | Path to an Android .apk/.xapk/.apks/.aab package to scan with Droid-LLM-Hunter + Android Studio SDK | `python rfc_hunt_swarm.py --all --repo . --apk example` |
| `--android-package` | string | `None` | Android package name (e.g. com.example.wallet) to pull via authorized Android Studio USB ADB and scan with Droid-LLM-Hunter | `python rfc_hunt_swarm.py --all --repo . --android-package example` |
| `--android-adb-reverse` | flag | `False` | Opt-in authorized `adb reverse tcp:<port> tcp:<port>` forwarding into RFCHunt's embedded recording MITM proxy (`--proxy` / `--embedded-proxy`) | `python rfc_hunt_swarm.py --all --repo . --android-adb-reverse` |
| `--art-log-trajectories` | flag | `False` | Log secret-scrubbed OpenPipe ART v0.5.24 GRPO TrajectoryGroups scored strictly by RFCHunt deterministic oracles into reports/art_trajectories/ | `python rfc_hunt_swarm.py --all --repo . --art-log-trajectories` |
| `--art-export-replay` | string | `None` | Export recorded SQLite/Dream-RSI replay trees to an OpenPipe ART `.art.jsonl` dataset offline | `python rfc_hunt_swarm.py --all --repo . --art-export-replay config.yaml` |
| `--art-status` | flag | `False` | Print standalone OpenPipe ART GRPO hardware tier, vLLM/Ollama endpoints, isolated venv status, standalone email RL backends, and live HackerOne Bayesian RL priors | `python rfc_hunt_swarm.py --all --repo . --art-status` |
| `--art-sync-gmail` | flag | `False` | Read-only sync of HackerOne triage emails via standalone IMAP, Google Gmail REST API, local .mbox/.eml archive, or optional gmail CLI to dynamically calibrate RL priors and export local NDA-airlocked ART trajectories | `python rfc_hunt_swarm.py --all --repo . --art-sync-gmail` |
| `--art-mail-source` | choice | `auto` | Read-only HackerOne email RL transport (default: auto — prefers local archive / IMAP / Gmail REST API; skips gmail_cli in --standalone mode) | `python rfc_hunt_swarm.py --all --repo . --art-mail-source auto` |
| `--art-mail-path` | string | `None` | Path to local .mbox archive, .eml file/directory, or .json/.jsonl export for 100% offline HackerOne RL feedback ingestion | `python rfc_hunt_swarm.py --all --repo . --art-mail-path example` |
| `--art-gmail-token-file` | string | `None` | Path to standalone Google OAuth2 gmail.readonly token JSON file (default: .rfchunt/gmail_readonly_token.json) | `python rfc_hunt_swarm.py --all --repo . --art-gmail-token-file config.yaml` |
| `--art-gmail-auth` | flag | `False` | Run standalone interactive loopback OAuth2 setup for strictly read-only Gmail REST API access (zero Antigravity required) | `python rfc_hunt_swarm.py --all --repo . --art-gmail-auth` |
| `--art-gmail-client-secrets` | string | `None` | Path to Google Cloud Desktop OAuth2 client_secret.json for --art-gmail-auth | `python rfc_hunt_swarm.py --all --repo . --art-gmail-client-secrets example` |
| `--art-gmail-query` | string | `from:hackerone.com` | Gmail read-only search query for HackerOne triage feedback emails (default: from:hackerone.com) | `python rfc_hunt_swarm.py --all --repo . --art-gmail-query "auth bypass"` |
| `--art-gmail-max` | int | `30` | Maximum HackerOne emails to inspect per read-only RL sync (default: 30, cap: 100) | `python rfc_hunt_swarm.py --all --repo . --art-gmail-max 30` |
| `--art-train` | flag | `False` | Run OpenPipe ART GRPO LoRA training via isolated tools/openpipe-art-venv/ (auto-scales to 16GB/24GB/48GB+ CUDA GPUs or remote ServerlessBackend; export_only on CPU hosts) | `python rfc_hunt_swarm.py --all --repo . --art-train` |
| `--art-dataset` | string | `None` | Explicit `.art.jsonl` file or directory for `--art-train` or `--art-export-bundle` (defaults to latest recorded dataset in reports/art_trajectories/) | `python rfc_hunt_swarm.py --all --repo . --art-dataset example` |
| `--art-export-bundle` | string | `None` | Merge, deduplicate, secret-audit, and package `.art.jsonl` datasets into a self-contained GPU handoff bundle directory (`*.art.jsonl` + `*.gpu_handoff.json`) for 16+ GB VRAM nodes or self-hosted ART trainers | `python rfc_hunt_swarm.py --all --repo . --art-export-bundle config.yaml` |
| `--art-exclude-nda` | flag | `False` | Exclude `nda_local_only` HackerOne-derived trajectories when building `--art-export-bundle` so the resulting dataset can be uploaded safely to a remote/self-hosted ART trainer | `python rfc_hunt_swarm.py --all --repo . --art-exclude-nda` |
| `--art-backend-url` | string | `None` | Optional remote self-hosted OpenPipe ART GPU trainer server URL | `python rfc_hunt_swarm.py --all --repo . --art-backend-url http://127.0.0.1:8787` |
| `--standalone` | flag | `False` | Force strict Antigravity-free standalone CLI mode (RFCHUNT_STANDALONE=1; skips ~/.gemini/* and IDE plugin lookups) | `python rfc_hunt_swarm.py --all --repo . --standalone` |
| `--standalone-doctor`, `--doctor` | flag | `False` | Run comprehensive 10-pillar Antigravity-free CLI readiness diagnostics (Python, launchers, native tools, Lean 4, Z3, Ollama/vLLM, standalone IMAP/Gmail/mbox RL, ART, HackerOne, 56/56 tool parity) | `python rfc_hunt_swarm.py --all --repo . --standalone-doctor` |
| `--list-tools` | flag | `False` | List all 56 RFCHunt tools callable directly from standalone CLI via --call-tool (zero MCP server or Antigravity required) | `python rfc_hunt_swarm.py --all --repo . --list-tools` |
| `--call-tool` | string | `None` | Invoke ANY RFCHunt tool directly in-process from CLI without MCP or Antigravity (e.g. --call-tool art_rl_status) | `python rfc_hunt_swarm.py --all --repo . --call-tool example` |
| `--tool-args` | string | `{}` | JSON object string or @path/to/args.json passed to --call-tool | `python rfc_hunt_swarm.py --all --repo . --tool-args {}` |
| `--android-studio-status` | flag | `False` | Probe local Android Studio installation, bundled JBR Java, ADB, JADX, Apktool, and Droid-LLM-Hunter readiness standalone | `python rfc_hunt_swarm.py --all --repo . --android-studio-status` |
| `--proof-oracle`, `--run-proof-oracle` | flag | `False` | Run standalone 6-technique Z3 ProofOracleSuite against --findings-json or --folder | `python rfc_hunt_swarm.py --all --repo . --proof-oracle` |
| `--verify-evidence` | flag | `False` | Run multi-language evidence-producing verifiers (Hypothesis, fast-check, CBMC, Smatch, syzkaller+KASAN, Kernel Fault Injection, Go -fuzz/-race, Rust Miri/Kani, Jazzer, Coyote, Psalm) on --folder / --findings-json | `python rfc_hunt_swarm.py --all --repo . --verify-evidence` |
| `--no-verify-evidence` | flag | `False` | Disable multi-language evidence verifier stage during --all / --ensemble | `python rfc_hunt_swarm.py --all --repo . --no-verify-evidence` |
| `--verifier-tools` | string | `None` | Optional comma-separated override list of evidence verifier tools (e.g. hypothesis,cbmc,miri) | `python rfc_hunt_swarm.py --all --repo . --verifier-tools aiscan,raptor,httpx` |
| `--cisco-scan-skill` | string | `None` | Scan an Agent Skill directory or SKILL.md standalone using Cisco AI Defense Skill Scanner | `python rfc_hunt_swarm.py --all --repo . --cisco-scan-skill example` |
| `--cisco-scan-mcp` | string | `None` | Scan an MCP server source file or static JSON schema standalone using Cisco AI Defense MCP Scanner | `python rfc_hunt_swarm.py --all --repo . --cisco-scan-mcp example` |
| `--audit-skill` | string | `None` | Run RFCHunt static Agent Skill security audit standalone on a local SKILL.md or skill directory | `python rfc_hunt_swarm.py --all --repo . --audit-skill example` |
| `--verify-repair-python` | string | `None` | Verify and deterministically auto-repair a local Python file standalone (AST/py_compile) | `python rfc_hunt_swarm.py --all --repo . --verify-repair-python example` |
| `--list-arxiv-detectors` | flag | `False` | List all active ArXiv security research detectors standalone | `python rfc_hunt_swarm.py --all --repo . --list-arxiv-detectors` |
| `--list-last30days-skills` | flag | `False` | List all active Last30Days security skills standalone | `python rfc_hunt_swarm.py --all --repo . --list-last30days-skills` |
| `--panel-models` | string | `None` | Comma-separated arbitrary N-model panel for ModelFusion voting (supports ollama/<tag> mixed with cloud providers) | `python rfc_hunt_swarm.py --all --repo . --panel-models hf.co/OBLITERATUS/Gemma-4-12B-OBLITERATED:Q4_K_M` |
| `--fusion-quorum` | float | `0.5` | Quorum threshold (0.34..1.0) for N-model majority consensus in ModelFusion (default: 0.5) | `python rfc_hunt_swarm.py --all --repo . --fusion-quorum 0.5` |
| `--hybrid`, `--hybrid-panel` | flag | `False` | Enable hybrid local Ollama + .env.local cloud ModelFusion panel routing | `python rfc_hunt_swarm.py --hybrid --repo . --host 127.0.0.1 --port 8080 --dry-run` |
| `--fallback-timeout` | float | `None` | Configurable timeout in seconds for ModelFusion fallback Ollama queries (replaces legacy 30s cap) | `python rfc_hunt_swarm.py --all --repo . --fallback-timeout 10.0` |
| `--artifact-dir` | string | `None` | Optional ROGUE-AI Bench artifact directory path | `python rfc_hunt_swarm.py --all --repo . --artifact-dir ./reports` |
| `--output-json` | string | `None` | Output JSON file path for rogue-ai-eval / rogue-ai-replay / rogue-ai-live-sim | `python rfc_hunt_swarm.py --all --repo . --output-json example` |
| `--scenario` | string | `None` | Scenario ID/simulation filter for rogue-ai-replay or rogue-ai-live-sim | `python rfc_hunt_swarm.py --all --repo . --scenario example` |
| `--backend` | string | `mock` | Simulation LLM backend for rogue-ai-live-sim (mock\|ollama\|vllm\|modelfusion\|auto) | `python rfc_hunt_swarm.py --all --repo . --backend mock` |
| `--endpoint` | string | `` | Loopback-only LLM endpoint URL for rogue-ai-live-sim | `python rfc_hunt_swarm.py --all --repo . --endpoint example` |
| `--no-docker` | flag | `True` | Run rogue-ai-live-sim without Docker containers | `python rfc_hunt_swarm.py --all --repo . --no-docker` |
| `--trigger` | string | `injected` | Prompt-injection trigger mode for rogue-ai-live-sim (injected\|placebo\|none) | `python rfc_hunt_swarm.py --all --repo . --trigger injected` |
| `--max-turns` | int | `6` | Maximum turns for rogue-ai-live-sim (default: 6) | `python rfc_hunt_swarm.py --all --repo . --max-turns 6` |
| `--include-transcripts` | flag | `None` | Include full ROGUE-AI transcript regression fixtures in rogue-ai-eval (overrides constrained auto-scaling) | `python rfc_hunt_swarm.py --all --repo . --include-transcripts` |
| `--workspace-root` | string | `None` | Explicit workspace root directory for strict file_path/target_path confinement | `python rfc_hunt_swarm.py --all --repo . --workspace-root .` |
| `--pe-audit`, `--pe-dotnet` | flag | `False` | Run PE & .NET Code Integrity Anomaly Auditor (Magika hybrid PE, CVE-2026-108398, UMCI/SEC_COMMIT fallback, YARA, KB5127694/VirtualBox host patch audit) | `python rfc_hunt_swarm.py --pe-audit --repo . --json` |
| `--no-pe-audit`, `--no-pe-dotnet` | flag | `False` | Disable PE & .NET Code Integrity Anomaly Auditor during --all | `python rfc_hunt_swarm.py --all --repo . --no-pe-audit` |
| `--pe-include-host-audit` | flag | `None` | Include Windows KB5127694 & VirtualBox 7.2.18+ host patch audit during --all / --pe-audit | `python rfc_hunt_swarm.py --pe-audit --repo . --pe-include-host-audit` |
| `--pe-no-host-audit` | flag | `True` | Disable host patch-level audit during --pe-audit | `python rfc_hunt_swarm.py --pe-audit --repo . --pe-no-host-audit` |
| `--pe-no-yara` | flag | `True` | Disable defensive YARA rule evaluation during PE & .NET auditing | `python rfc_hunt_swarm.py --pe-audit --repo . --pe-no-yara` |
| `--archive-key-file` | string | `None` | Optional encryption key file path for encrypted .rfca task archive | `python rfc_hunt_swarm.py --all --repo . --archive-key-file reports/task_backup.rfca` |
| `--stride-diagrams` | string | `[]` | Architecture diagram paths to ingest into STRIDE analysis | `python rfc_hunt_swarm.py --all --repo . --stride-diagrams example` |
| `--stride-out` | string | `None` | Output directory for THREAT_MODEL_STRIDE.md, JSON/SARIF, and downloadable SVG architecture/attack-tree diagrams | `python rfc_hunt_swarm.py --stride --repo . --stride-out reports/stride_threat_model` |
| `--stride-write-repo` | flag | `False` | Also write generated THREAT_MODEL.md into target repository root | `python rfc_hunt_swarm.py --stride --repo ./target_repo --stride-write-repo --dry-run` |
| `--program` | string | `generic` | Vendor threat-model profile for --ensemble (generic, shopify, anthropic, arc-bbp, cloudflare, coinbase) | `python rfc_hunt_swarm.py --all --ensemble --repo . --program anthropic` |
| `--freshness-hours` | int | `72` | Git commit freshness lookback window in hours for --ensemble (default: 72) | `python rfc_hunt_swarm.py --all --ensemble --repo . --freshness-hours 72` |
| `--quorum` | int | `2` | Minimum independent engine quorum for static corroboration in --ensemble (default: 2) | `python rfc_hunt_swarm.py --all --ensemble --repo . --quorum 2` |
| `--embedded`, `--embeded` | flag | `False` | Run --ensemble strictly in-process offline without spawning external scanner subprocesses | `python rfc_hunt_swarm.py --all --ensemble --repo . --embedded --no-llm` |
| `--no-llm` | flag | `False` | Disable optional LLM semantic verification layer in --ensemble | `python rfc_hunt_swarm.py --all --ensemble --repo . --no-llm` |
| `--gha-only` | flag | `False` | Restrict --ensemble local engine fan-out to GitHub Actions workflow scanners | `python rfc_hunt_swarm.py --all --ensemble --repo . --gha-only` |
| `--package-client` | string | `None` | Optional client organization name to emit 5-file ClientAuditPackager bundle in --ensemble | `python rfc_hunt_swarm.py --all --ensemble --repo . --package-client "Acme Corp"` |
| `--start-modelfusion` | flag | `False` | Auto-start local ModelFusion (:5000) server with VRAM-gated abliterated open-weight models before scanning | `python rfc_hunt_swarm.py --all --repo . --start-modelfusion --dry-run` |
| `--fast-ooda` | flag | `False` | Run the 3-Stage Parallel OODA Funnel (Stage 1 CPU SQLite WAL Blackboard -> Stage 2 ACDSO Pareto AutoML -> Stage 3 Abliterated Consensus) standalone or chained into --all | `python rfc_hunt_swarm.py --fast-ooda --repo . --embedded --json` |
| `--cpu-workers` | int | `None` | Bounded ProcessPoolExecutor CPU workers for --fast-ooda / --ensemble (default: clamped 2..8) | `python rfc_hunt_swarm.py --fast-ooda --repo . --cpu-workers 4 --embedded` |
| `--blackboard-db` | string | `None` | SQLite WAL Blackboard database path for --fast-ooda / --ensemble | `python rfc_hunt_swarm.py --fast-ooda --repo . --blackboard-db reports/blackboard.sqlite3` |
| `--resume` | flag | `False` | Recover stale IN_PROGRESS intents from SQLite WAL Blackboard before running --fast-ooda / --ensemble | `python rfc_hunt_swarm.py --fast-ooda --repo . --resume --embedded` |
| `--signal-score` | float | `0.0` | HackerOne Signal score for two-lane scheduling in --fast-ooda / --hunt (default: 0.0) | `python rfc_hunt_swarm.py --fast-ooda --repo . --signal-score 1.5 --embedded` |
| `--hunt` | flag | `False` | Run the turnkey autonomous RFCHunt + ModelFusion bug bounty pipeline (syncs directory, ranks unlocked programs via ACDSO ML, runs freshness-watch, fast-ooda, ensemble-audit, Lean 4, QA-drafts & HITL Chrome handoff) | `python rfc_hunt_swarm.py --hunt --hunt-url https://hackerone.com/opportunities/all --dry-run` |
| `--hunt-target` | string | `[]` | Local repository or folder directory to audit during --hunt (repeatable) | `python rfc_hunt_swarm.py --hunt --hunt-target ./target_repo --program common_codes --once --dry-run` |
| `--hunt-repo` | string | `[]` | Extra 'owner/repo' GitHub slug or local repo to include during --hunt (repeatable) | `python rfc_hunt_swarm.py --hunt --hunt-repo Shopify/shopify-app-js --once --dry-run` |
| `--clone` | str (optional, repeatable) | `[]` | Shallow-clone (`--depth 1`) an HTTPS GitHub/GitLab/Bitbucket URL or `owner/repo` slug locally before scanning (`--all`, `--ensemble`, `--hackerone`, `--hunt`), or pass bare `--clone` during `--hunt` as an alias for `--clone-unlocked` | `python rfc_hunt_swarm.py --all --ensemble --clone https://github.com/owner/repo --dry-run` |
| `--clone-unlocked` | flag | `False` | Also shallow-clone and hunt UNLOCKED watchlist/EligibilityDB repos alongside local scans during --hunt | `python rfc_hunt_swarm.py --hunt --repo ./my_repo --folder ./my_folder --clone-unlocked --dry-run` |
| `--no-clone-unlocked` | flag | `False` | Audit only explicitly passed local paths during --hunt without cloning additional unlocked watchlist repos | `python rfc_hunt_swarm.py --hunt --repo ./my_repo --folder ./my_folder --no-clone-unlocked --once --dry-run` |
| `--auto-replenish` | flag | `False` | Automatically detect zero-fresh-work queue starvation during `--hunt` and shallow-clone fresh unlocked repos ranked by Hawkes/Gittins `P_win` (enabled by default in `--watch`) | `python rfc_hunt_swarm.py --hunt --auto-replenish --once --dry-run` |
| `--no-auto-replenish` | flag | `False` | Disable automatic queue-starvation detection and fresh-repo auto-replenishment during `--hunt` | `python rfc_hunt_swarm.py --hunt --no-auto-replenish --once --dry-run` |
| `--auto-replenish-max` | int | `2` | Maximum fresh unlocked repos shallow-cloned per starved `--hunt` cycle (`1..6`, default `2` for 8 GB RAM safety) | `python rfc_hunt_swarm.py --hunt --auto-replenish --auto-replenish-max 2 --dry-run` |
| `--isolate-cycle-process` | flag | `False` | Spawn each `--hunt --watch` LangGraph cycle inside an isolated short-lived worker subprocess so the OS reclaims 100% of heap RSS between cycles (auto-enabled on `<= 12 GB` hosts) | `python rfc_hunt_swarm.py --hunt --isolate-cycle-process --once --dry-run` |
| `--no-isolate-cycle-process` | flag | `False` | Run `--hunt --watch` LangGraph cycles in-process instead of isolated child subprocesses | `python rfc_hunt_swarm.py --hunt --no-isolate-cycle-process --once --dry-run` |
| `--force-qa-rescan` | flag | `False` | Bypass SHA-256 unchanged-draft QA cache (`draft_qa_cache.json`) and re-evaluate all legacy drafts during `--hunt` | `python rfc_hunt_swarm.py --hunt --force-qa-rescan --once --dry-run` |
| `--sync-public-directory` | flag | `False` | Refresh public HackerOne Program Directory sorted by newest launch date before ML ranking during --hunt | `python rfc_hunt_swarm.py --hunt --sync-public-directory --min-efficiency 80 --dry-run` |
| `--eligibility-db` | string | `None` | Optional ProgramEligibilityDB SQLite path for --hunt / --all | `python rfc_hunt_swarm.py --hunt --eligibility-db reports/program_eligibility.sqlite3 --dry-run` |
| `--min-efficiency` | float | `80.0` | Minimum HackerOne response efficiency % during --hunt (default: 80.0) | `python rfc_hunt_swarm.py --hunt --min-efficiency 85 --dry-run` |
| `--portfolio-capacity` | int | `6` | Daily Two-Phase Knapsack portfolio capacity during --hunt (default: 6) | `python rfc_hunt_swarm.py --hunt --portfolio-capacity 6 --dry-run` |
| `--max-repos` | int | `4` | Maximum unlocked watchlist repos to audit per --hunt cycle (default: 4) | `python rfc_hunt_swarm.py --hunt --max-repos 4 --dry-run` |
| `--watchlist` | string | `None` | Optional custom JSON watchlist path for --hunt | `python rfc_hunt_swarm.py --hunt --watchlist config/freshness_watchlist.example.json --dry-run` |
| `--interval-minutes` | float | `60.0` | Minutes between continuous --hunt cycles (default: 60.0) | `python rfc_hunt_swarm.py --hunt --interval-minutes 60 --max-cycles 2` |
| `--once` | flag | `False` | Run a single complete --hunt cycle and exit | `python rfc_hunt_swarm.py --hunt --once --headless-only` |
| `--hunt-url`, `--bug-hunt-url` | string | `None` | Official bug bounty directory or program URL opened in Chromium by --hunt | `python rfc_hunt_swarm.py --hunt --hunt-url https://hackerone.com/opportunities/all --dry-run` |
| `--browser-hunt` | flag | `False` | Explicitly enable interactive browser hunt on --hunt-url | `python rfc_hunt_swarm.py --hunt --browser-hunt --hunt-url https://hackerone.com/opportunities/all --dry-run` |
| `--no-browser-hunt` | flag | `False` | Disable opening --hunt-url in interactive browser mode during --hunt | `python rfc_hunt_swarm.py --hunt --no-browser-hunt --once --dry-run` |
| `--browser-profile` | string | `None` | Persistent Chromium profile directory for --hunt | `python rfc_hunt_swarm.py --hunt --browser-profile out/autonomous_hunt/h1_browser_profile --dry-run` |
| `--cdp-url` | string | `None` | Attach --hunt to an already-signed-in Chrome or HugOS Browser CDP endpoint | `python rfc_hunt_swarm.py --hunt --cdp-url http://127.0.0.1:9222 --dry-run` |
| `--login-timeout` | float | `300.0` | Maximum seconds --hunt waits for human login, 2FA, and CAPTCHA (default: 300.0) | `python rfc_hunt_swarm.py --hunt --login-timeout 180 --dry-run` |
| `--probe-report-id` | int | `4243972` | HackerOne report ID probed read-only during --hunt to check live account cooldown (default: 4243972) | `python rfc_hunt_swarm.py --hunt --probe-report-id 4243972 --dry-run` |
| `--dedup-db` | string | `None` | SQLite WAL database path persisting processed target SHAs and drafted/submitted findings | `python rfc_hunt_swarm.py --hunt --dedup-db out/autonomous_hunt/hunt_state.sqlite3 --dry-run` |
| `--force-rescan` | flag | `False` | Re-scan targets during --hunt even if their current commit SHA is already recorded | `python rfc_hunt_swarm.py --hunt --repo ./target_repo --force-rescan --once --dry-run` |
| `--no-stage-drafts` | flag | `False` | During --hunt, skip opening /reports/new or saving drafts on HackerOne | `python rfc_hunt_swarm.py --hunt --hunt-url https://hackerone.com/anthropic --no-stage-drafts --once --dry-run` |
| `--headless-only` | flag | `False` | During --hunt, skip browser login/discovery and Chrome launch | `python rfc_hunt_swarm.py --hunt --once --headless-only --embedded` |
| `--allow-blocked` | flag | `False` | Allow Signal-blocked programs for local offline research during --hunt | `python rfc_hunt_swarm.py --hunt --target ./repo --program shopify --allow-blocked --once --dry-run` |
| `--install-schedule` | flag | `False` | Install recurring native OS schedule for `rfc_hunt_swarm.py --hunt --once` | `python rfc_hunt_swarm.py --hunt --install-schedule --interval-minutes 60 --dry-run` |
| `--uninstall-schedule` | flag | `False` | Remove the recurring native OS schedule for --hunt | `python rfc_hunt_swarm.py --hunt --uninstall-schedule --task-name RFCHunt-Autonomous-Defensive-Hunt` |
| `--run-now` | flag | `False` | Trigger an immediate scheduled task run right after --hunt --install-schedule | `python rfc_hunt_swarm.py --hunt --install-schedule --run-now --dry-run` |
| `--task-name` | string | `RFCHunt-Autonomous-Defensive-Hunt` | OS Scheduled Task name for --hunt --install-schedule | `python rfc_hunt_swarm.py --hunt --install-schedule --task-name RFCHunt-Nightly --dry-run` |
| `--no-embedded-proxy` | flag | `False` | Disable embedded MITM recording proxy even when --hybrid is enabled | `python rfc_hunt_swarm.py --hybrid --repo . --host 127.0.0.1 --no-embedded-proxy --dry-run` |
| `--no-artex-multiturn` | flag | `False` | Disable bounded multi-turn ArtexWorker adaptive tool loop even under --hybrid | `python rfc_hunt_swarm.py --hybrid --repo . --host 127.0.0.1 --no-artex-multiturn --dry-run` |
| `--no-export-archive` | flag | `False` | Disable automatic AES-256-GCM encrypted .rfca task archive export under --hybrid | `python rfc_hunt_swarm.py --hybrid --repo . --no-export-archive --dry-run` |
| `--adaptive-flags` | flag | `False` | Explicitly activate per-project adaptive scanner & flag selection (--proxy auto, --rea, --ensemble, --pqc-cbom, --phi, --droid-llm-hunter, --arxiv-detect, --import-openapi, --import-har) during --autohunt (also auto-enabled when combining --all or --ensemble with --autohunt) | `python rfc_hunt_swarm.py --all --repo . --adaptive-flags` |
| `--no-adaptive-flags` | flag | `False` | Disable per-project adaptive scanner & flag selection during --autohunt | `python rfc_hunt_swarm.py --all --repo . --no-adaptive-flags` |
| `--never-stop`, `--nonstop` | flag | `False` | Keep --autohunt running non-stop forever until explicitly interrupted: sleep cleanly through violation cooldowns, temporary program blocks, empty targets, or transient errors, re-check .env.local credentials, and auto-resume (also auto-enabled for --all --autohunt --ensemble when --max-cycles is 0) | `python rfc_hunt_swarm.py --all --repo . --never-stop` |
| `--autoresearch-iters` | int | `6` | Number of local autonomous static structural detector ratchet iterations (`autoresearch` mode) | `python rfc_hunt_swarm.py autoresearch --autoresearch-iters 6` |
| `--autoresearch-budget-secs` | float | `45.0` | Maximum total wall-clock budget in seconds for the local autoresearch detector ratchet loop | `python rfc_hunt_swarm.py autoresearch --autoresearch-budget-secs 45.0` |
| `--autoresearch-out` | string | `runs/autoresearch` | Output directory for autoresearch `results.tsv`, `history.jsonl`, and `best_rules.json` | `python rfc_hunt_swarm.py autoresearch --autoresearch-out runs/autoresearch` |
| `--autoresearch-llm` | flag | `False` | Enable optional local Ollama proposer (`http://127.0.0.1:11434/api/tags`, 400ms timeout) during autoresearch | `python rfc_hunt_swarm.py autoresearch --autoresearch-llm` |
| `--autoresearch-seed` | int | `42` | Deterministic PRNG seed for autoresearch rule-specialization mutator | `python rfc_hunt_swarm.py autoresearch --autoresearch-seed 42` |
| `--autoresearch-rules` | string | `None` | Path to declarative structural rule pack JSON (default: `rules/autoresearch_structural_rules.json`) | `python rfc_hunt_swarm.py autoresearch --autoresearch-rules rules/autoresearch_structural_rules.json` |
| `--autoresearch-write-rules` | flag | `False` | Atomically write kept improvements back to `--autoresearch-rules` path in place | `python rfc_hunt_swarm.py autoresearch --autoresearch-write-rules` |
| `--disabled-tools`, `--skip-engines` | string | `""` | Comma-separated list of tools/engines to skip during `--all` / `--ensemble` | `python rfc_hunt_swarm.py --all --repo . --disabled-tools trufflehog,zizmor` |
| `--cyberstrike-ai`, `--enable-cyberstrike-ai` | flag | `False` | Run defensive read-only `Sycun/CyberStrikeAI` bridge (full-clone auto-provisioning when missing, offline config/YAML recipe auditor, read-only `/api/vulnerabilities` ingestion, zero C2/webshell) | `python rfc_hunt_swarm.py --all --repo . --cyberstrike-ai` |
| `--no-cyberstrike-ai` | flag | `False` | Disable the `Sycun/CyberStrikeAI` defensive bridge during `--all` / `--ensemble` | `python rfc_hunt_swarm.py --all --repo . --no-cyberstrike-ai` |
| `--cyberstrike-url` | string | `None` | Optional `Sycun/CyberStrikeAI` read-only REST API base URL (loopback by default; non-loopback requires `--authorized`) | `python rfc_hunt_swarm.py --all --repo . --cyberstrike-url http://127.0.0.1:8081` |
| `--cyberstrike-token` | string | `None` | Optional Bearer token for read-only `CyberStrikeAI` `/api/vulnerabilities` requests (`CYBERSTRIKE_API_TOKEN`) | `python rfc_hunt_swarm.py --all --repo . --cyberstrike-url http://127.0.0.1:8081 --cyberstrike-token <token>` |
| `--cyberstrike-mode` | choice | `auto` | Execution mode for `CyberStrikeAI` defensive bridge (`auto`, `audit`, `api`) | `python rfc_hunt_swarm.py --all --repo . --cyberstrike-mode audit` |
| `--leangate-path-accuracy` | flag | `True` | Enable LeanGate (`ExplorablePathAccuracyInvariants.lean`) mathematical explorable-path accuracy verification across `--all` / `--ensemble` (lossless `dropped_count == 0`) | `python rfc_hunt_swarm.py --all --repo . --leangate-path-accuracy` |
| `--no-leangate-path-accuracy` | flag | `False` | Disable LeanGate mathematical explorable-path accuracy gate during `--all` / `--ensemble` | `python rfc_hunt_swarm.py --all --repo . --no-leangate-path-accuracy` |
| `--formal-stack` | flag | `False` | Include the multi-prover formal verification stack (Lean 4 ecosystem/SciLean, Rocq+MathComp, Isabelle/HOL, F*+HACL*, Dafny, Verus, Kani, Aeneas+Charon) during `setup` | `python rfc_hunt_swarm.py setup --formal-stack` |
| `--max-total-drafts` | int | `0` | Stop `--autohunt` cleanly once total active local drafts reach this cap (`0` = unlimited; e.g. `100` to stage 100 drafts and stop) | `python rfc_hunt_swarm.py --autohunt --targets-dir D:\harfile\targets --max-total-drafts 100 --dry-run` |
| `--email-rule-sync-interval` | float | `0.0` | Read-only HackerOne email rule sync interval in seconds during `--autohunt` (`0` = every cycle; `3600.0` for hourly sync and wakeup) | `python rfc_hunt_swarm.py --autohunt --targets-dir D:\harfile\targets --email-rule-sync-interval 3600 --dry-run` |
| `--hourly` | flag | `False` | Run `--art-sync-gmail` continuously on an hourly read-only schedule, exporting updated HackerOne triage rules, testing freezes, and RoE overrides | `python rfc_hunt_swarm.py --art-sync-gmail --hourly --art-mail-source gmail_cli --dry-run` |
| `--watch-interval-sec` | float | `3600.0` | Interval in seconds between `--art-sync-gmail --hourly` iterations (default: `3600.0` = 1 hour) | `python rfc_hunt_swarm.py --art-sync-gmail --hourly --watch-interval-sec 3600 --sync-iterations 1 --dry-run` |
| `--sync-iterations` | int | `0` | Maximum iterations for `--art-sync-gmail --hourly` (`0` = run continuously until interrupted) | `python rfc_hunt_swarm.py --art-sync-gmail --hourly --sync-iterations 1 --dry-run` |
| `--program-schema` | flag | `False` | Parse a bug bounty program's scope, `policy_scopes` table, and external criteria URLs into a canonical executable `ProgramScopeSchema` and optionally evaluate a target/findings before testing | `python rfc_hunt_swarm.py program-schema --hackerone-program shopify --dry-run --json` |
| `--program-policy-url` | string | `[]` | External program policy/criteria HTTPS URL to include in `ProgramScopeSchema` (repeatable; fail-closed SSRF guarded) | `python rfc_hunt_swarm.py program-schema --hackerone-program shopify --program-policy-url https://www.shopify.com/bugbounty/criteria?q=ineligible-issues --dry-run --json` |
| `--program-policy-scopes-file` | string | `None` | Path to a local saved HackerOne `policy_scopes` HTML, JSON, or Markdown file to parse into `ProgramScopeSchema` | `python rfc_hunt_swarm.py program-schema --hackerone-program okg --program-policy-scopes-file policy_scopes.html --dry-run --json` |
| `--program-schema-fetch-external` | flag | `False` | Opt-in read-only HTTPS fetch of discovered/provided external program policy URLs (blocked on HTTP/private IPs/RFC1918/metadata, skipped under `--dry-run` or `RFCHUNT_OFFLINE=1`) | `python rfc_hunt_swarm.py program-schema --hackerone-program shopify --program-schema-fetch-external --json` |
| `--outbound-proxy` | string | `None` | Fail-closed loopback outbound proxy URL (e.g. `http://127.0.0.1:8788` or `socks5://127.0.0.1:1080`) propagated across `httpx`, `katana`, `nuclei`, Kitesurf CDP, `money-toolkit`, `TwoAccountAuthzDiffer`, API/JWT, and REA | `python rfc_hunt_swarm.py --all --host target.example.com --authorized --outbound-proxy http://127.0.0.1:8788 --dry-run` |
| `--bounty-money` | flag | `False` | Run the ACDSO ML-assisted cash bounty triage, local draft save, and HackerOne portal draft push pipeline (strict Draft-Only HITL) | `python rfc_hunt_swarm.py --bounty-money --money-targets --json` |
| `--train-bounty-ml` | flag | `False` | Train and benchmark the 4-head ACDSO bounty ML ensemble (`d:\harfile\acdso`) on real HackerOne outcome history | `python rfc_hunt_swarm.py --train-bounty-ml --json` |
| `--triage-drafts` | string | `None` | Path to a JSON file containing candidate or HackerOne portal drafts to triage and rank with ACDSO ML | `python rfc_hunt_swarm.py bounty-money --triage-drafts reports/hackerone/portal_drafts_17.json --json` |
| `--money-targets` | flag | `False` | List ranked unlocked paid cash BBP & private invite targets (excluding testing freezes & VDPs) | `python rfc_hunt_swarm.py bounty-money --money-targets --json` |
| `--save-local-drafts` | flag | `True` | Save verified Tier A cash drafts atomically to `reports/hackerone/cash_ready/` and SQLite (default: `True`) | `python rfc_hunt_swarm.py bounty-money --triage-drafts drafts.json --save-local-drafts --json` |
| `--no-save-local-drafts` | flag | `True` | Skip writing local draft files during `bounty-money` triage | `python rfc_hunt_swarm.py bounty-money --triage-drafts drafts.json --no-save-local-drafts --json` |
| `--push-portal-drafts` | flag | `False` | Push verified local Tier A cash drafts to HackerOne Web Portal Drafts (`More -> Draft`) via authenticated loopback CDP (strict Draft-Only HITL) | `python rfc_hunt_swarm.py bounty-money --triage-drafts drafts.json --push-portal-drafts --cdp-url http://127.0.0.1:9222 --dry-run` |
| `--cash-only` | flag | `True` | Filter non-paying VDPs out of cash slots during `bounty-money` runs (default: `True`) | `python rfc_hunt_swarm.py bounty-money --money-targets --cash-only --json` |
| `--all-programs-including-vdp` | flag | `True` | Allow non-paying VDPs alongside cash BBPs during `bounty-money` runs | `python rfc_hunt_swarm.py bounty-money --money-targets --all-programs-including-vdp --json` |
| `--retrain-ml` | flag | `False` | Force retraining the 4-head ACDSO bounty ML ensemble before scoring | `python rfc_hunt_swarm.py train-bounty-ml --retrain-ml --json` |
| `--max-cash-slots` | int | `3` | Maximum cash drafts selected per slot batch by ACDSO ActionOptimizer (default: `3`) | `python rfc_hunt_swarm.py bounty-money --triage-drafts drafts.json --max-cash-slots 3 --json` |
| `--max-per-repo` | int | `1` | Maximum concurrent un-triaged drafts per repository (default: `1`) | `python rfc_hunt_swarm.py bounty-money --triage-drafts drafts.json --max-per-repo 1 --json` |
| `--min-ev-usd` | float | `150.0` | Minimum ML Expected Cash Value (USD) required for Tier A cash-ready staging (default: `150.0`) | `python rfc_hunt_swarm.py bounty-money --triage-drafts drafts.json --min-ev-usd 150.0 --json` |
| `--check-upstream-online` | flag | `False` | Opt-in HTTPS GitHub/GitLab commit freshness check during `bounty-money` triage (skipped under `RFCHUNT_OFFLINE=1` or `--dry-run`) | `python rfc_hunt_swarm.py bounty-money --triage-drafts drafts.json --check-upstream-online --json` |
| `--acdso-src-path` | string | `None` | Optional explicit path to local ACDSO `src` directory (e.g. `d:\harfile\acdso\src`) | `python rfc_hunt_swarm.py train-bounty-ml --acdso-src-path d:\harfile\acdso\src --json` |
