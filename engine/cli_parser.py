"""
RFCHunt Unified CLI Argument Parser & Help Printers (`engine/cli_parser.py`)
============================================================================

Defines `ALL_MODES`, `build_swarm_parser`, `parse_swarm_arguments`, argv normalizers,
and dedicated subcommand help printers extracted from `rfc_hunt_swarm.py`.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import sys
from typing import Dict, List, Optional, Tuple

from engine.cli_common import (
    _SingleOrMultiStoreAction,
    _TrackExplicitStore,
)


def print_harness2_help():
    """Prints the comprehensive manual for Google Research Harness² integration."""
    help_text = r"""
===============================================================================
HARNESS²: Recursive Agent Harnessing for an Open World (Google Research)
Integrated Two-Level Recursive Agent Optimization Engine
===============================================================================

CREDIT & CITATION:
------------------
  @article{xu2026harness2,
    title   = {Harness$^2$: Recursive Agent Harnessing for an Open World},
    author  = {Xu, Ruiyao and Chen, Yanfei and CuiZhu, Zhongying and Dalvi Mishra, Bhavana
               and Ming, Yifei and Yu, Han and Han, Rujun and Lee, Chen-Yu and Pfister, Tomas},
    journal = {arXiv preprint arXiv:2610.14224},
    year    = {2026},
    url     = {https://arxiv.org/abs/2610.14224}
  }
  Official Repository: https://github.com/google-research/harness2
  License            : Apache-2.0

ARCHITECTURE IN RFCHUNT:
------------------------
  1. Eight Editable Harness Components (c1..c8 SurfaceSpec):
     - c1: systemprompt.md                   (Core micro-inspiration directive)
     - c2: guardrails.md                     (Anti-anchoring rules & auto-triggered skills)
     - c3: LongTermMEMORY.md                 (Cross-RFC empirical protocol memory)
     - c4: tool_descriptions/tool_guidance.md(3-Step Canary, Ruler & Oracle guidance)
     - c5: sub_agents/<name>/AGENT.md        (Delegated specialist subagents)
     - c6: skills/<name>/SKILL.md            (Reusable protocol audit workflows)
     - c7: scripts/<name>.py                 (Deterministic wire-framing Python helpers)
     - c8: plugin/<name>.ts                  (In-loop protocol framing enforcement)

  2. Task-Level Recursion (Propose -> Probe -> Compose):
     - Refines c1..c8 through contrastive behavioral probing without ground-truth labels.
     - Enforces strict budget accounting: R = 4k rollouts and P = 3k stages.
     - Supports 'parallel' ('agg' width exploration) and 'sequential' ('seq' depth refinement).

  3. Harnessing-Level Recursion (Per-Domain Experience Library):
     - Persists adopted c1..c8 trees, INDEX.md, and EXPERIENCE.md (cue, lesson, evidence)
       under runs/harness2/<run_tag>/<mode>/<domain>/ to guide future unseen RFCs.

  4. Local Folder Security Harnessing (--harness2-target-folder & --harness2-profile):
     - Audits local repositories via Harness2SecurityHarnessEngine with strict
       'general' (all severities, zero H1 exclusions) vs 'hackerone' (5 H1 gates) profiles.

EXAMPLES:
---------
  1. Run Parallel Harness² Recursion (k=2 -> R=8 rollouts, P=6 stages) on RFC 9112:
     python -u rfc_hunt_swarm.py harness2 --rfc 9112 --harness2-k 2 --harness2-mode parallel

  2. Run Sequential Harness² Recursion (k=2 depth rounds) on RFC 9113 (H2 Translation):
     python -u rfc_hunt_swarm.py harness2 --rfc 9113 --harness2-k 2 --harness2-mode sequential

  3. Run Harness² Security Audit on a Local Folder with General or HackerOne Profile:
     python -u rfc_hunt_swarm.py harness2 --harness2-target-folder . --harness2-profile general --harness2-k 1 --json
     python -u rfc_hunt_swarm.py harness2 --harness2-target-folder ./app --harness2-profile hackerone --harness2-k 1

  4. View Historical Harness² Runs, Ledger Verification & Learned Domain Lessons:
     python -u rfc_hunt_swarm.py harness2 --harness2-report

  5. Run Full Terminator Swarm with Harness² Active:
     python -u rfc_hunt_swarm.py --mode terminator --host 127.0.0.1 --port 3030 --harness2 --harness2-k 1
===============================================================================
"""
    print(help_text)


ALL_MODES = [
    "single", "terminator", "corpus", "all", "all_scans", "pqc", "ruler",
    "build", "setup", "install-tools", "install", "lab", "mcp", "hunt", "auto", "start",
    "fetch", "chunk", "generate", "permute", "evaluate",
    "weaponize", "cascade", "dream", "caldera", "harness2", "hint",
    "dashboard", "export", "oracle", "differential", "h2", "http2", "audit", "merkle",
    "ui", "vulns", "findings", "list", "raptor", "mantis", "rea", "clean", "clean-db",
    "aiscan", "ai", "artex", "artex-loop", "chain", "dual_graph", "dual-graph", "smuggle", "prompt_smuggle",
    "scanner", "proxy", "retest", "chains", "traces", "coverage", "export-advisory", "archive",
    "slice", "call-graph", "call_graph", "fuzz", "fuzz-bridge", "fuzz_bridge",
    "invariants", "sandbox-invariants", "sandbox_invariants", "poe-verify", "poe_verify",
    "poc", "poc-verify", "poc_verify", "docker-doctor", "docker_doctor", "doctor-docker",
    "deep-audit", "deep_audit",
    "novelty", "novelty-refresh", "novelty_refresh", "swarm-board", "swarm_board", "board",
    "phi", "preflight", "hackerone", "hackone", "ensemble", "esemble", "essmble", "essamble", "formal", "formal-verify", "lean", "lean4", "z3", "stride", "threat-model",
    "pqc-cbom", "pqc_cbom", "cbom", "quantum", "quantum-scan",
    "replicator-shield", "replicator_shield",
    "replicator-harness", "replicator_harness",
    "verify-evidence", "verify_evidence",
    "rogue-ai-eval", "rogue_ai_eval", "rogue-ai-replay", "rogue_ai_replay", "rogue-ai-live-sim", "rogue_ai_live_sim",
    "doctor", "standalone-doctor", "standalone_doctor",
    "kitesurf", "har-hunt", "har_hunt",
    "autohunt", "auto-hunt", "auto_hunt", "hunt-24x7", "hunt_24x7", "daemon", "daemon-24x7", "24x7",
    "post-ready", "post_ready",
    "reclaim-memory", "reclaim_memory",
    "pe-audit", "pe_audit", "pe-dotnet", "pe_dotnet",
    "fast-ooda", "fast_ooda", "autonomous-hunt", "autonomous_hunt",
    "autoresearch",
    "semantic-audit", "semantic_audit",
    "js-delta", "js_delta",
    "program-schema", "program_schema",
    "authz-diff", "authz_diff",
    "graphql-audit", "graphql_audit",
    "money-toolkit", "money_toolkit",
    "bounty-money", "bounty_money",
    "train-bounty-ml", "train_bounty_ml",
]


def build_swarm_parser() -> argparse.ArgumentParser:
    """Builds the comprehensive argument parser for rfc_hunt_swarm.py."""
    parser = argparse.ArgumentParser(
        description=r"""
===============================================================================
RFC HUNT SWARM: Unified Autonomous Protocol Research & Compliance Engine
===============================================================================
The unified primary CLI entrypoint combining:
  - 12-Agent LangGraph Protocol Research Swarm (rfc_hunt_swarm.py)
  - One-Click Local Test Lab Auto-Launcher & Continuous Flaw Hunter (start.py)
  - Modular Pipeline, Build-All Verification, Dream-RSI & Caldera CLI (main.py)
  - 4-Parser Differential Matrix, Exploit Exporter & Dashboard Generator
  - RAPTOR Autonomous Offensive/Defensive Research Framework Integration
  - Google Research Harness² Recursive Agent Harnessing (c1..c8 Propose-Probe-Compose)

METHODOLOGY ATTRIBUTIONS:
-------------------------
1. HTTP Terminator & Protocol Desynchronization Research:
   - Inspired by James Kettle (Director of Research, PortSwigger)
   - "Can AI Do Novel Security Research? Meet the HTTP Terminator"
   - https://portswigger.net/research/can-ai-do-novel-security-research

2. RAPTOR Autonomous Security & Pentesting Framework:
   - Authored by Gadi Evron, Daniel Cuthbert, and Thomas Dullien (Halvar Flake)
   - Project: https://github.com/gadievron/raptor
   - Engine: danielcuthbert/raptor:latest (Docker Container)
   - Integrates Semgrep, CodeQL, web DAST, and local LLM exploitability triage.

3. Google Research Harness² (Recursive Agent Harnessing for an Open World):
   - Authored by Ruiyao Xu, Yanfei Chen, Zhongying CuiZhu, Bhavana Dalvi Mishra,
     Yifei Ming, Han Yu, Rujun Han, Chen-Yu Lee, and Tomas Pfister (Google Research, 2026)
   - Paper: arXiv:2610.14224 | Repo: https://github.com/google-research/harness2
   - Two-level recursive agent harnessing across 8 editable components (c1..c8).
""",
        epilog=r"""
===============================================================================
PRIMARY WORKFLOW EXAMPLES (All run directly via rfc_hunt_swarm.py):
===============================================================================

1. Scan the 25-RFC Terminator Suite against a Live Host with Debug Telemetry & RAPTOR:
   python -u rfc_hunt_swarm.py --mode terminator --host 127.0.0.1 --port 3030 --debug --ui --raptor

2. Clean and Compact the Database to Reclaim Disk Space:
   python -u rfc_hunt_swarm.py --clean-db
   python -u rfc_hunt_swarm.py --clean-db --mode terminator --host 127.0.0.1 --port 3030

3. Google Research Harness² Recursive Agent Harnessing (Parallel & Sequential):
   python -u rfc_hunt_swarm.py harness2 --rfc 9112 --harness2-k 2 --harness2-mode parallel
   python -u rfc_hunt_swarm.py harness2 --rfc 9113 --harness2-k 2 --harness2-mode sequential
   python -u rfc_hunt_swarm.py harness2 --harness2-report

4. Scan James Kettle's Full 138-RFC Research Corpus against a Remote Host:
   python -u rfc_hunt_swarm.py --mode corpus --host remote-target.com --port 443 --tls --concurrency 8 --debug

5. Discover & Scan ALL Active IETF Protocol Specifications:
   python -u rfc_hunt_swarm.py --mode all --host remote-target.com --port 443 --tls --concurrency 8 --debug

6. RAPTOR Autonomous Pentesting & Web DAST (Evron, Cuthbert, Dullien / Halvar Flake):
   python -u rfc_hunt_swarm.py raptor --status
   python -u rfc_hunt_swarm.py raptor --host vanguardngr.com --port 443 --tls
   python -u rfc_hunt_swarm.py raptor --repo D:\\harfile\\my_project --raptor-mode agentic
   python -u rfc_hunt_swarm.py raptor --findings

7. Launch Interactive Mission Control Dashboard Web UI:
   python -u rfc_hunt_swarm.py ui --ui-port 8088

8. Protocol Ruler Byte-Transformation Measurement (James Kettle Technique):
   python -u rfc_hunt_swarm.py ruler --host 127.0.0.1 --port 3030 --sequence "\\xc0\\x8a" --name "Overlong-LF"

9. Export Confirmed Vulnerabilities to Nuclei, ModSecurity & Suricata Rules:
   python -u rfc_hunt_swarm.py export --export-rules-dir ./defense_rules

10. Run Unified 'Build All' Pipeline:
   python -u rfc_hunt_swarm.py build --skip-tests

===============================================================================
EXHAUSTIVE FLAG-BY-FLAG REFERENCE & EXAMPLES FOR EVERY FLAG:
===============================================================================

1. EXECUTION MODE & SCOPE FLAGS:
   --mode MODE              Execution mode: single, terminator, corpus, all, ruler, harness2, build, lab, mcp, hunt, auto, ui
                            Example: python -u rfc_hunt_swarm.py --mode terminator --host 127.0.0.1 --port 3030
   --rfc RFC_ID             Specific RFC ID to analyze (default: 9112)
                            Example: python -u rfc_hunt_swarm.py --mode single --rfc 7230 --host 127.0.0.1 --port 3030
   --kettle                 Shortcut flag to scan James Kettle's curated 138 HTTP & SMTP corpus
                            Example: python -u rfc_hunt_swarm.py --kettle --host 127.0.0.1 --port 3030
   --all-active             Shortcut flag to cycle through all active IETF protocol specifications
                            Example: python -u rfc_hunt_swarm.py --all-active --host 127.0.0.1 --port 3030
   --max-rfcs, --count N    Cap the maximum number of RFCs evaluated in this run
                            Example: python -u rfc_hunt_swarm.py --mode terminator --max-rfcs 5
   --keywords KW            Comma-separated keywords to filter active RFC specifications
                            Example: python -u rfc_hunt_swarm.py --mode all --keywords "chunked,trailer,websocket"
   --discover-recent N      Discover newly published RFCs from the live IETF index
                            Example: python -u rfc_hunt_swarm.py --mode fetch --discover-recent 5
   --list-terminators       Print catalog of 25 Terminator RFCs and 36 mutators and exit
                            Example: python -u rfc_hunt_swarm.py --list-terminators

2. TARGET SPECIFICATION & MULTIPLEXING FLAGS:
   --host, --target HOST    Target domain or IP address (default: 127.0.0.1)
                            Example: python -u rfc_hunt_swarm.py --host dlptest.com --port 443 --tls
   --port PORT              Target TCP port (default: 5006)
                            Example: python -u rfc_hunt_swarm.py --host 127.0.0.1 --port 3030
   --tls                    Enable TLS/HTTPS encryption (auto-enabled if port is 443)
                            Example: python -u rfc_hunt_swarm.py --host dlptest.com --port 443 --tls
   --authorized             Explicitly authorize testing against remote or public targets
                            Example: python -u rfc_hunt_swarm.py --host dlptest.com --port 443 --tls --authorized
   --targets TARGETS        Comma-separated list of multiple target terminators
                            Example: python -u rfc_hunt_swarm.py --targets "127.0.0.1:8080,https://target.local:8443"
   --terminators CATS       Filter mutator categories: line,chunk,framing,cross_protocol,crlf_rhi,h2_gateway
                            Example: python -u rfc_hunt_swarm.py --terminators line,chunk,framing,cross_protocol
   --no-lab                 Do not auto-spawn local mock TestLabServer when targeting localhost
                            Example: python -u rfc_hunt_swarm.py --host 127.0.0.1 --port 3030 --no-lab

3. DATABASE MAINTENANCE & STORAGE RECLAIM FLAGS:
   --clean-db               Truncate transient evaluation, probe, and anomaly tables and run SQLite VACUUM
                            Example: python -u rfc_hunt_swarm.py --clean-db
                            Example: python -u rfc_hunt_swarm.py --clean-db --mode terminator --host 127.0.0.1 --port 3030
   --keep-rfcs              When cleaning the database, retain cached RFC specifications and index
                            Example: python -u rfc_hunt_swarm.py --clean-db --keep-rfcs
   --keep-findings          When cleaning the database, retain confirmed vulnerabilities and defensive rules
                            Example: python -u rfc_hunt_swarm.py --clean-db --keep-findings
   --db DB_PATH             Specify custom SQLite database path (default: terminator.db)
                            Example: python -u rfc_hunt_swarm.py --db /data/terminator_prod.db
   --cache-dir DIR          Local directory to cache RFC texts (default: rfcs)
                            Example: python -u rfc_hunt_swarm.py --cache-dir /cache/rfcs

4. DASHBOARD, UI & RULE EXPORT FLAGS:
   --ui                     Launch the interactive research dashboard web UI on an available port
                            Example: python -u rfc_hunt_swarm.py ui
                            Example: python -u rfc_hunt_swarm.py --mode terminator --host 127.0.0.1 --port 3030 --ui
   --ui-port PORT           Explicit port to bind the interactive UI dashboard server
                            Example: python -u rfc_hunt_swarm.py ui --ui-port 8088
   --serve                  Serve the dashboard UI after report generation completes
                            Example: python -u rfc_hunt_swarm.py dashboard --serve
   --random-port            Force servers to bind to high random unprivileged ports (10000-65000)
                            Example: python -u rfc_hunt_swarm.py ui --random-port
   --dashboard-out PATH     Custom output path for generated HTML report (default: terminator_dashboard.html)
                            Example: python -u rfc_hunt_swarm.py dashboard --dashboard-out reports/audit.html
   --export-rules-dir DIR   Output directory for exported Nuclei, ModSecurity, and Suricata rules
                            Example: python -u rfc_hunt_swarm.py export --export-rules-dir ./defense_rules

5. RAPTOR AUTONOMOUS SECURITY FRAMEWORK FLAGS:
   --raptor                 Enable RAPTOR autonomous framework during active testing
                            Example: python -u rfc_hunt_swarm.py --mode terminator --host 127.0.0.1 --port 3030 --raptor
   --raptor-status          Verify RAPTOR Docker container and Ollama security models
                            Example: python -u rfc_hunt_swarm.py raptor --status
   --raptor-mode MODE       RAPTOR mode: web, scan, agentic, crypto, sca, describe
                            Example: python -u rfc_hunt_swarm.py raptor --repo D:\harfile\my_project --raptor-mode agentic
   --repo, --raptor-target  Path to local codebase or project to audit with RAPTOR
                            Example: python -u rfc_hunt_swarm.py raptor --repo D:\harfile\my_project
   --raptor-model MODEL     Ollama model for agentic triage (default: fenkohq/foundation-sec-8b:latest)
                            Example: python -u rfc_hunt_swarm.py raptor --repo D:\harfile\app --raptor-model fenkohq/foundation-sec-8b:latest
   --raptor-findings        List and summarize recent SARIF vulnerability findings from RAPTOR
                            Example: python -u rfc_hunt_swarm.py raptor --findings
   --policy-groups GROUPS   Filter Semgrep policy groups (e.g. 'secrets,owasp,crypto')
                            Example: python -u rfc_hunt_swarm.py raptor --repo D:\harfile\app --policy-groups secrets,owasp
   --include-codeql         Enable deep CodeQL compilation during RAPTOR agentic scan
                            Example: python -u rfc_hunt_swarm.py raptor --repo D:\harfile\app --raptor-mode agentic --include-codeql

6. PROTOCOL RULER & DIFFERENTIAL MATRIX FLAGS:
   --sequence BYTES         Custom byte sequence to measure in Protocol Ruler mode (e.g. '\xc0\x8a')
                            Example: python -u rfc_hunt_swarm.py ruler --host 127.0.0.1 --port 3030 --sequence "\\xc0\\x8a"
   --name NAME              Name for custom sequence in Protocol Ruler mode
                            Example: python -u rfc_hunt_swarm.py ruler --sequence "\\xc0\\x8a" --name "Overlong-LF"
   --max-size BYTES         Max header buffer length to test in Protocol Ruler mode (default: 131072)
                            Example: python -u rfc_hunt_swarm.py ruler --max-size 65536
   --probe PROBE_STR        Custom raw wire probe string or hex for oracle, h2, and differential modes
                            Example: python -u rfc_hunt_swarm.py oracle --probe "GET / HTTP/1.1\\r\\n\\r\\n"

7. AI MODELFUSION & EXPLORATION TUNING FLAGS:
   --model MODEL            Preferred primary base model (default: hf.co/OBLITERATUS/Gemma-4-12B-OBLITERATED:Q4_K_M)
                            Example: python -u rfc_hunt_swarm.py --model hf.co/OBLITERATUS/Gemma-4-12B-OBLITERATED:Q4_K_M
   --sec-model MODEL        Secondary security model for ModelFusion panel (default: fenkohq/foundation-sec-8b:latest; GLM arbiter: glm4:9b / abliterated GLM)
                            Example: python -u rfc_hunt_swarm.py --sec-model fenkohq/foundation-sec-8b:latest
   --no-fusion              Disable multi-model panel fusion (query primary model only)
                            Example: python -u rfc_hunt_swarm.py --no-fusion
   --timeout SECONDS        Ollama inference timeout in seconds (default: 900.0; 0 for unlimited)
                            Example: python -u rfc_hunt_swarm.py --timeout 300.0
   --cycles N               Maximum mutation cycles to run per RFC (default: 3)
                            Example: python -u rfc_hunt_swarm.py --cycles 4
   --limit, --fragments N   Maximum fragments/probes to process per RFC (default: 5)
                            Example: python -u rfc_hunt_swarm.py --limit 8
   --variants N             Permutation variants per probe (default: 3)
                            Example: python -u rfc_hunt_swarm.py --variants 4
   --sentences N            Sentences per chunk in chunking mode (default: 2)
                            Example: python -u rfc_hunt_swarm.py --mode chunk --sentences 3
   --concurrency N          Maximum concurrent probe execution threads (default: 8)
                            Example: python -u rfc_hunt_swarm.py --concurrency 16
   --comb-only, --offline   Offline RFC ingestion & probe synthesis without sending network packets
                            Example: python -u rfc_hunt_swarm.py --comb-only --max-rfcs 10

8. DREAM-RSI, HARNESS² & CALDERA ADVERSARY EMULATION FLAGS:
   --harness2               Enable Google Research Harness² recursive agent harnessing (default: True)
                            Example: python -u rfc_hunt_swarm.py --mode terminator --host 127.0.0.1 --port 3030 --harness2
   --no-harness2            Disable Google Research Harness² recursive agent harnessing
                            Example: python -u rfc_hunt_swarm.py --mode terminator --no-harness2
   --harness2-k K           Task-level recursion budget k (R=4k rollouts, P=3k stages; default: 1)
                            Example: python -u rfc_hunt_swarm.py harness2 --rfc 9112 --harness2-k 2
   --harness2-mode MODE     Harness² recursion mode: 'parallel' ('agg' width) or 'sequential' ('seq' depth)
                            Example: python -u rfc_hunt_swarm.py harness2 --rfc 9112 --harness2-mode sequential --harness2-k 2
   --harness2-domain DOM    Protocol domain for Harness² experience library (default: auto)
                            Example: python -u rfc_hunt_swarm.py harness2 --rfc 9113 --harness2-domain h2_translation
   --harness2-runs-dir DIR  Output directory for Harness² c1..c8 trees, INDEX.md & EXPERIENCE.md (default: runs/harness2)
                            Example: python -u rfc_hunt_swarm.py harness2 --harness2-runs-dir ./runs/custom_h2
   --harness2-report        Display historical Harness² runs, ledger proofs, and learned domain lessons
                            Example: python -u rfc_hunt_swarm.py harness2 --harness2-report
   --dream-rsi              Enable Open Dream-RSI: recursive off-policy self-improvement (default: True)
                            Example: python -u rfc_hunt_swarm.py --dream-rsi
   --no-dream-rsi           Disable default Open Dream-RSI evolution cycle
                            Example: python -u rfc_hunt_swarm.py --no-dream-rsi
   --dream-rollouts N       Number of simulated rollouts per dream generation (default: 300)
                            Example: python -u rfc_hunt_swarm.py --dream-rollouts 500
   --generations N          Evolutionary dream generations (default: 3)
                            Example: python -u rfc_hunt_swarm.py --generations 5
   --dream-export PATH      Path to export evolved Dream-RSI policies (default: data/dream_policies.json)
                            Example: python -u rfc_hunt_swarm.py --dream-export data/dream_policies.json
   --export-caldera DIR     Directory to export Caldera plugin structure (default: caldera_export)
                            Example: python -u rfc_hunt_swarm.py --export-caldera ./my_caldera
   --no-caldera             Disable default Caldera export
                            Example: python -u rfc_hunt_swarm.py --no-caldera
   --caldera-url URL        Caldera server URL to push confirmed findings live
                            Example: python -u rfc_hunt_swarm.py --caldera-url http://127.0.0.1:8888
   --caldera-key KEY        Caldera API authentication key (default: ADMIN123)
                            Example: python -u rfc_hunt_swarm.py --caldera-url http://127.0.0.1:8888 --caldera-key ADMIN123

9. TELEMETRY, LOGGING & PIPELINE SHORTCUT FLAGS:
   --debug                  Enable comprehensive debugging mode (prints raw host responses and telemetry)
                            Example: python -u rfc_hunt_swarm.py --mode terminator --host 127.0.0.1 --port 3030 --debug
   --show-response          Print full raw HTTP/TLS responses received from target host
                            Example: python -u rfc_hunt_swarm.py --mode single --rfc 9112 --show-response
   -v, --verbose            Enable verbose execution telemetry and payload/response tracing
                            Example: python -u rfc_hunt_swarm.py -v
   --keep-going             Continue hunting after finding first flaw in hunt mode
                            Example: python -u rfc_hunt_swarm.py --mode hunt --keep-going
   --build                  Shortcut to run the unified 'Build All' verification pipeline
                            Example: python -u rfc_hunt_swarm.py --build
   --skip-tests             Skip running pytest when executing --mode build / --build
                            Example: python -u rfc_hunt_swarm.py --build --skip-tests
   --mcp                    Shortcut to launch the Model Context Protocol (MCP) JSON-RPC server over stdio
                            Example: python -u rfc_hunt_swarm.py --mcp

10. BLACKBOARD RUNTIME HINTS & YAML SWARM DISPATCHER FLAGS:
   --hint TEXT              Inject a live operator steering HINT onto the SQLite blackboard (standalone or combined with scan)
                            Example: python -u rfc_hunt_swarm.py hint --hint "Focus on TE+CL ambiguity" --hint-domain http11_framing
   --hint-domain DOM        Protocol domain scope for injected HINT (default: global)
   --hint-priority N        Numeric priority score for injected HINT (default: 10.0)
   --hint-task-id ID        Task ID scope for injected HINT (default: default)
   --hint-rfc RFC           Optional RFC number associated with the HINT
   --dispatch, --dispatch-config PATH
                            Execute a Cairn-style swarm_dispatch.yaml configuration with per-target workspace isolation
                            Example: python -u rfc_hunt_swarm.py --dispatch swarm_dispatch.yaml

11. UNIFIED --all DEFAULT-ON TOOLCHAIN & OPT-OUT FLAGS:
   --all                    Runs Google Mantis, aiscan, RAPTOR, ARTEX Dual-Graph, Prompt Smuggling, Module 21 REA
                            (including rea-agents CLI by default), and live-host httpx/katana/nuclei (non-destructive tags)
                            by default with dynamic Ollama & tool provisioning.
   --no-external-scanners   Opt out of httpx, katana, and nuclei during --all
   --no-httpx-scan          Opt out of ProjectDiscovery httpx discovery during --all
   --no-katana-scan         Opt out of ProjectDiscovery katana crawling during --all
   --no-nuclei-scan         Opt out of ProjectDiscovery nuclei template scanning during --all
   --no-rea-cli             Opt out of locally installed rea-agents CLI during --all (keep embedded Python REA analyzer)
   --no-include-models      Skip dynamic Ollama AI model pulls during --setup and --all auto-provisioning

12. AIxCC SECURITY ENGINES, REPLAY-TREE DREAM-RSI BENCHMARK & PURE-CLI SWARM BOARD:
   slice / call-graph       Whole-repo multi-language call-graph & taint slicer + tiered model escalation
   fuzz-bridge              Isolated --network=none container coverage fuzzing bridge (cargo-fuzz, AFL++/LibAFL, Atheris, Jazzer)
   sandbox-invariants       Isolated --network=none container security invariant runner persisting Cairn FACTs
   poe-verify               Containerized non-destructive POE==3 verifier (promotes verified findings, downgrades FPs)
   oracle --docker-parser-matrix
                            Real local Docker differential parser matrix (nginx, envoy, haproxy, undici, go, hyper)
   novelty / --refresh-novelty-corpus PATH
                            Offline structural novelty corpus & explicit local/opt-in feed refresh
   --mode dream --dream-benchmark [--dream-live-lab] [--dream-seeds 10] [--dream-budget 40]
                            4-baseline matched-seed empirical Dream-RSI RL benchmark with exact Student-t 95% CIs
   swarm-board [--watch --interval 1.0] [--plain] [--json]
                            Pure-CLI Swarm Overview & live terminal status board (zero GUI, Unicode icons / --plain ASCII)

13. DEEP CODE-REPO AUDIT (--deep-audit), LIVE LOOPBACK PROXY FUZZING (--proxy), --poc & DOCKER DOCTOR:
   --proxy [SPEC]           Live loopback-only (127.0.0.1/localhost/::1 fail-closed) 3-trial RFC 9112 proxy fuzzer
                            (5 accepted forms: bare `--proxy` auto-spawns compiled repo proxy on 127.0.0.1:0,
                            `<port>`, `127.0.0.1:<port>` / `[::1]:<port>`, `http://localhost:<port>`, or safe launch command).
                            Examples:
                              python -u rfc_hunt_swarm.py --repo /path/to/repo --proxy --plain
                              python -u rfc_hunt_swarm.py deep-audit --repo /path/to/repo --proxy 8080 --plain
                              python -u rfc_hunt_swarm.py --repo /path/to/repo --proxy 127.0.0.1:3128 --docker-parser-matrix
                              python -u rfc_hunt_swarm.py --repo /path/to/repo --proxy "node server.js" --plain
                              python -u rfc_hunt_swarm.py --proxy --help   (prints focused --proxy / deep-audit guide)
   deep-audit / --deep-audit
                            3-pillar code-repo audit: (1) live 127.0.0.1 proxy fuzzing, (2) line-by-line structural
                            trust-boundary review (TLS ClientHello version cap, TRACE/TRACK credential echo, Win32
                            CreateFile reparse-point flags, WFP inbound/listen layers, Linux bwrap pre-seccomp shell,
                            POSIX ERE bracket escaping, URL host canonicalizer stripping), and (3) root + nested-crate
                            coverage-guided fuzzing (strictly read-only against target repo).
                            Examples:
                              python -u rfc_hunt_swarm.py deep-audit --repo /path/to/repo --proxy --poc --plain
                              python -u rfc_hunt_swarm.py deep-audit --repo /path/to/repo --trust-boundary-review --plain
                              python -u rfc_hunt_swarm.py --all --repo /path/to/repo --deep-audit --proxy --poc --plain
   --trust-boundary-review  Run Pillar 2 line-by-line structural trust-boundary review (--trust-max-files 80 default)
   --coverage-fuzz          Run Pillar 3 coverage-guided fuzzing across root + nested crates (vendor/*/Cargo.toml)
   poc / --poc              Strictly non-destructive false-positive triage & proof-of-concept verification generator
                            Example: python -u rfc_hunt_swarm.py --all --repo . --poc --output-dir reports --plain
   docker-doctor [--fix] [--include-all-wsl]
                            Windows Docker Desktop & WSL2 NTFS-compression VHDX diagnostic and self-healing repair
                            Example: python -u rfc_hunt_swarm.py docker-doctor --fix --include-all-wsl --plain
===============================================================================
""",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "command",
        nargs="?",
        choices=ALL_MODES,
        default=None,
        help="Optional positional mode/subcommand (e.g. build, ruler, lab, mcp, hunt, auto, terminator, start, dashboard, export, oracle, h2, audit, ui, harness2, raptor)",
    )
    parser.add_argument(
        "target_arg",
        nargs="?",
        default=None,
        help="Optional positional target folder path or host (e.g. 'python -u rfc_hunt_swarm.py raptor D:\\any\\folder')",
    )
    parser.add_argument("--rfc", type=str, default="9112", help="Specific RFC ID to analyze (e.g. 9112 or MCP)")
    parser.add_argument(
        "--mode",
        type=str,
        choices=ALL_MODES,
        default="single",
        help="Execution mode (default: single)",
    )
    parser.add_argument("--list-terminators", action="store_true", help="Print the complete catalog of 25 Terminator RFC specifications and 36 wire/chunk/cross-protocol terminator mutators and exit")
    parser.add_argument("--host", "--target", dest="host", type=str, default="127.0.0.1", action=_TrackExplicitStore, help="Target host (domain or IP, default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=5006, action=_TrackExplicitStore, help="Target port (default: 5006)")
    parser.add_argument("--tls", action="store_true", help="Enable TLS/HTTPS for remote host (auto-enabled if port is 443)")
    parser.add_argument("--targets", type=str, default=None, help="Comma-separated target terminators (e.g. '127.0.0.1:8080,https://target.local:8443')")
    parser.add_argument("--terminators", type=str, default="all", help="Comma-separated terminator categories: 'line,chunk,framing,cross_protocol,crlf_rhi,h2_gateway' or 'all' (default: all)")
    parser.add_argument("--dashboard-out", type=str, default="terminator_dashboard.html", help="Output path for generated HTML research dashboard (default: terminator_dashboard.html)")
    parser.add_argument("--export-rules-dir", type=str, default="defense_rules", help="Output directory for exported Nuclei, ModSecurity, and Suricata rules (default: defense_rules)")
    parser.add_argument("--probe", type=str, default=None, help="Custom raw wire probe string or hex for oracle, h2, and differential modes")
    parser.add_argument("--random-port", "--high-port", action="store_true", help="Use a high random available port for the UI and lab servers")
    parser.add_argument("--ui", action="store_true", help="Launch the interactive research dashboard web UI on a high random available port")
    parser.add_argument("--ui-port", type=int, default=0, help="Explicit port to bind the interactive UI dashboard server (default: auto-allocated high random port)")
    parser.add_argument("--serve", action="store_true", help="Serve the dashboard UI on a high random available port after generation")
    parser.add_argument("--kettle", action="store_true", help="Shortcut to scan James Kettle's curated 138 HTTP & SMTP RFC corpus")
    parser.add_argument("--all-active", action="store_true", help="Shortcut to scan all active IETF protocol specifications")
    parser.add_argument("--cycles", type=int, default=3, help="Max mutation cycles to run per RFC")
    parser.add_argument("--timeout", type=float, default=900.0, help="Ollama LLM inference timeout in seconds (default: 900.0 = 15m; 0 for unlimited)")
    parser.add_argument("--model", type=str, default="hf.co/OBLITERATUS/Gemma-4-12B-OBLITERATED:Q4_K_M", action=_TrackExplicitStore, help="Preferred primary base model (default: refusal-free hf.co/OBLITERATUS/Gemma-4-12B-OBLITERATED:Q4_K_M)")
    parser.add_argument("--env-local", dest="env_local", type=str, default=None, help="Path to `.env.local` containing paid/enterprise LLM model credentials (when paid models are present in `.env.local`, RFCHunt uses them directly and bypasses Ollama)")
    parser.add_argument("--force-ollama", dest="force_ollama", action="store_true", default=False, help="Force local Ollama backend even if `.env.local` defines paid model credentials")
    parser.add_argument("--abliteration", "--obliterated", dest="abliteration", action="store_true", default=True, help="Default ON: Use refusal-free abliterated models (no safety filtering) across ModelFusion panel (Gemma + Cisco Foundation-Sec + GLM)")
    parser.add_argument("--sec-model", type=str, default=None, help="Secondary security specialist model (default: Cisco fenkohq/foundation-sec-8b:latest / abliterated)")
    parser.add_argument("--no-fusion", dest="fusion", action="store_false", default=True, help="Disable multi-model panel fusion")
    parser.add_argument("--db", type=str, default="terminator.db", help="SQLite database path (default: terminator.db)")
    parser.add_argument("--clean-db", action="store_true", help="Clean the SQLite database (truncate transient evaluations, anomalies, probes, fragments, and VACUUM to reclaim disk space)")
    parser.add_argument("--keep-rfcs-on-clean", "--keep-rfcs", dest="keep_rfcs_on_clean", action="store_true", help="When cleaning the database, retain the cached RFC specifications and index")
    parser.add_argument("--keep-findings-on-clean", "--keep-findings", dest="keep_findings_on_clean", action="store_true", help="When cleaning the database, retain confirmed vulnerabilities and defensive rules")
    parser.add_argument("--cache-dir", type=str, default="rfcs", help="Local directory to cache RFCs (default: rfcs)")
    parser.add_argument("--max-rfcs", "--count", dest="max_rfcs", type=int, default=None, help="Maximum number of RFCs to cycle through")
    parser.add_argument("--keywords", type=str, default=None, help="Comma-separated keywords to filter active RFCs (e.g. 'chunked,trailer,websocket')")
    parser.add_argument("--comb-only", "--offline", dest="comb_only", action="store_true", help="Offline RFC ingestion & probe generation into database without sending packets to any host")
    parser.add_argument("--no-lab", action="store_true", help="Do not auto-spawn the built-in local TestLabServer when targeting localhost/127.0.0.1")
    parser.add_argument("--patched", action="store_true", default=False, help="Start TestLabServer with /internal/service auth-boundary patched (returns 403)")
    parser.add_argument("--demo", action="store_true", default=False, help="Run cascade extrapolation demonstration when no confirmed findings exist")
    parser.add_argument("--mcp", action="store_true", help="Shortcut to launch the Model Context Protocol (MCP) JSON-RPC server over stdio")
    parser.add_argument("--build", action="store_true", help="Shortcut to run the unified 'Build All' verification pipeline")
    parser.add_argument("--skip-tests", action="store_true", help="Skip running pytest when executing --mode build / --build")
    parser.add_argument("--sequence", type=str, default=None, help="Custom byte sequence to test in Protocol Ruler mode (e.g. '\\xc0\\x8a')")
    parser.add_argument("--name", type=str, default="Custom Probe", help="Name for custom sequence in Protocol Ruler mode")
    parser.add_argument("--max-size", type=int, default=131072, help="Max header length to test in Protocol Ruler mode (default: 131072)")
    parser.add_argument("--sentences", type=int, default=2, help="Sentences per chunk in chunk/auto modes (default: 2)")
    parser.add_argument("--limit", "--fragments", dest="limit", type=int, default=5, action=_TrackExplicitStore, help="Max fragments/probes to process in modular modes (default: 5)")
    parser.add_argument("--variants", type=int, default=3, help="Permutation variants per probe (default: 3)")
    parser.add_argument("--discover-recent", type=int, default=0, help="Discover recent RFCs from index in fetch/auto modes")
    parser.add_argument("--keep-going", action="store_true", help="Continue hunting after finding first flaw in hunt mode")
    parser.add_argument("--generations", type=int, default=3, help="Evolutionary dream generations (default: 3)")
    parser.add_argument("--debug", action="store_true", help="Enable comprehensive debugging mode (prints raw host responses, socket telemetry, and sequence pipeline steps)")
    parser.add_argument("--show-response", action="store_true", help="Print full raw HTTP/TLS responses received from the target host")
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable verbose execution telemetry and full payload/response tracing")
    parser.add_argument(
        "--authorized",
        "--allow-all",
        "--allow-target",
        "--allow-any",
        dest="authorized",
        action="store_true",
        help="Explicitly authorize active security testing against remote/public target (e.g. target.example.com) or allow any target",
    )
    parser.add_argument(
        "--allow-destructive",
        dest="allow_destructive",
        action="store_true",
        default=False,
        help="Explicitly permit state-mutating requests (PUT, DELETE, PATCH) and active response theft on authorized targets",
    )
    parser.add_argument("--dream-rsi", dest="dream_rsi", action="store_true", default=True, help="Enable Open Dream-RSI: recursive off-policy self-improvement between cycles (enabled by default)")
    parser.add_argument("--no-dream-rsi", dest="dream_rsi", action="store_false", help="Disable default Open Dream-RSI evolution cycle")
    parser.add_argument("--dream-rollouts", "--rollouts", dest="dream_rollouts", type=int, default=300, help="Number of simulated rollouts per dream generation (default: 300)")
    parser.add_argument("--dream-export", "--export", dest="dream_export", type=str, default="data/dream_policies.json", help="Path to export evolved Dream-RSI policies")
    parser.add_argument("--dream-benchmark", dest="dream_benchmark", action="store_true", default=False, help="Run 4-baseline (+ Next-Gen) matched-seed empirical Dream-RSI RL benchmark with 95%% CIs")
    parser.add_argument("--dream-nextgen", dest="dream_nextgen", action="store_true", default=False, help="Enable Next-Gen Experience-Handoff RL (ACE-RL) + R2-Flow/RSIPO skill co-evolution during Dream-RSI optimization and benchmarking")
    parser.add_argument("--dream-seeds", dest="dream_seeds", type=int, default=10, help="Number of matched episode seeds for --dream-benchmark (default: 10)")
    parser.add_argument("--dream-budget", dest="dream_budget", type=int, default=40, help="Step budget per episode for --dream-benchmark (default: 40)")
    parser.add_argument("--dream-live-lab", "--live-lab", dest="dream_live_lab", action="store_true", default=False, help="Run --dream-benchmark against local loopback 127.0.0.1 TestLabServer (zero external traffic)")
    parser.add_argument("--dream-stack-profile", dest="dream_stack_profile", type=str, default=None, help="Optional target stack profile for stack-specific Dream-RSI policies (e.g. nginx, envoy, node, rust)")
    parser.add_argument("--export-caldera", type=str, default="caldera_export", help="Directory to export Caldera plugin structure (default: caldera_export, runs automatically)")
    parser.add_argument("--no-caldera", action="store_true", help="Disable default Caldera export")
    parser.add_argument("--caldera-url", "--push", dest="caldera_url", type=str, default=None, help="Optional Caldera server URL to push confirmed findings live")
    parser.add_argument("--caldera-key", "--api-key", dest="caldera_key", type=str, default="ADMIN123", help="Caldera API authentication key (default: ADMIN123)")
    parser.add_argument("--concurrency", "--threads", type=int, default=8, help="Maximum concurrent probe execution threads (bounded by semaphore, default: 8)")

    # Google Research Harness² Recursive Agent Harnessing Integration
    # Credit: Xu et al., Google Research (arXiv:2610.14224, 2026)
    # https://github.com/google-research/harness2
    parser.add_argument("--harness2", dest="enable_harness2", action="store_true", default=True, help="Enable Google Research Harness² recursive agent harnessing (c1..c8 Propose-Probe-Compose; enabled by default)")
    parser.add_argument("--no-harness2", dest="enable_harness2", action="store_false", help="Disable Google Research Harness² recursive agent harnessing")
    parser.add_argument("--harness2-k", "--k", dest="harness2_k", type=int, default=1, help="Harness² task-level recursion budget k (R=4k rollouts, P=3k improvement stages; default: 1)")
    parser.add_argument("--harness2-mode", type=str, choices=["parallel", "sequential", "agg", "seq", "both"], default="parallel", help="Harness² recursion mode: 'parallel' ('agg' width exploration), 'sequential' ('seq' depth refinement), or 'both'")
    parser.add_argument("--harness2-domain", "--domain", dest="harness2_domain", type=str, default="auto", help="Protocol domain for Harness² experience library (e.g. http11_framing, h2_translation, tls13_pqc, auto)")
    parser.add_argument("--harness2-runs-dir", "--runs-dir", dest="harness2_runs_dir", type=str, default="runs/harness2", help="Output directory for persisted Harness² domain libraries, INDEX.md, and EXPERIENCE.md (default: runs/harness2)")
    parser.add_argument("--harness2-report", "--report", dest="harness2_report", action="store_true", help="Display historical Harness² recursion runs, R=4k/P=3k ledger verification, and learned domain lessons")
    parser.add_argument(
        "--harness2-profile",
        dest="harness2_profile",
        type=str,
        choices=["general", "hackerone"],
        default="general",
        help="Scan profile for Harness² security auditing ('general' preserves all severities; 'hackerone' applies H1 gates; default: general). Example: python rfc_hunt_swarm.py harness2 --harness2-target-folder . --harness2-profile general",
    )
    parser.add_argument(
        "--harness2-target-folder",
        dest="harness2_target_folder",
        type=str,
        default=None,
        help="Target local repository or folder path for Harness² security auditing via Harness2SecurityHarnessEngine. Example: python rfc_hunt_swarm.py harness2 --harness2-target-folder . --harness2-profile general",
    )

    # RAPTOR Autonomous Offensive/Defensive Research Framework Integration
    # Credit: Gadi Evron, Daniel Cuthbert, Thomas Dullien (Halvar Flake)
    # https://github.com/gadievron/raptor
    parser.add_argument("--raptor", "--enable-raptor", dest="enable_raptor", action="store_true", help="Enable RAPTOR Autonomous Framework (Web application & source code pentesting; credit: Gadi Evron, Daniel Cuthbert, Halvar Flake)")
    parser.add_argument("--raptor-mode", type=str, choices=["web", "scan", "agentic", "crypto", "sca", "describe", "all", "full"], default=None, help="RAPTOR analysis mode: 'all'/'full' (runs describe + scan + crypto + sca + agentic), 'web' (live host DAST), 'scan' (fast static), 'agentic' (LLM triage), 'crypto' (PQC), 'sca' (dependencies)")
    parser.add_argument("--raptor-target", dest="raptor_target", type=str, default=None, help="Specific local folder or repository path to audit with RAPTOR (defaults to --folder / --repo)")
    parser.add_argument("--raptor-model", type=str, default="fenkohq/foundation-sec-8b:latest", help="Ollama LLM for RAPTOR agentic triage (default: fenkohq/foundation-sec-8b:latest)")
    parser.add_argument("--raptor-status", "--status", dest="raptor_status", action="store_true", help="Check RAPTOR Docker container (danielcuthbert/raptor:latest) and Ollama security model readiness")
    parser.add_argument("--raptor-setup", "--install-raptor", dest="raptor_setup", action="store_true", help="Automatically clone, configure, and pull the RAPTOR Security Framework (https://github.com/gadievron/raptor & danielcuthbert/raptor:latest)")
    parser.add_argument("--raptor-findings", "--findings", dest="raptor_findings", action="store_true", help="List and summarize recent SARIF vulnerability findings from RAPTOR scans")
    parser.add_argument("--policy-groups", type=str, default="", help="Optional policy groups for RAPTOR scan (e.g. 'secrets,owasp,crypto')")
    parser.add_argument("--include-codeql", action="store_true", help="Include deep CodeQL compilation during RAPTOR agentic scan")
    # haasonsaas/aiscan Integration (Module 18)
    parser.add_argument("--aiscan", "--enable-aiscan", dest="enable_aiscan", action="store_true", help="Enable haasonsaas/aiscan AI & model risk scanner (Module 18)")
    parser.add_argument("--aiscan-target", type=str, default=".", action=_TrackExplicitStore, help="Target directory to audit for AI vulnerabilities, prompt injection sinks, and exposed model credentials (defaults to --folder / --repo / '.')")
    parser.add_argument("--aiscan-report", action="store_true", help="Print summary of recent AI security audit findings from terminator.db")

    # BaaRai/ARTEX Dual-Graph Attack Chaining (Module 17) & Headless REST/SSE/Proxy Bridge
    parser.add_argument("--artex", "--dual-graph", dest="enable_artex", action="store_true", help="Enable BaaRai/ARTEX Dual-Graph planner/worker attack chaining engine (Module 17)")
    parser.add_argument("--artex-rounds", "--rounds", dest="artex_rounds", type=int, default=1, action=_TrackExplicitStore, help="Number of multi-round planning cycles to execute in ARTEX Dual-Graph (default: 1)")
    parser.add_argument("--artex-url", dest="artex_url", type=str, default=None, help="Headless BaaRai/ARTEX REST+SSE server URL (e.g. http://127.0.0.1:8787)")
    parser.add_argument("--artex-token", dest="artex_token", type=str, default=None, help="Bearer JWT token for headless ARTEX REST API")
    parser.add_argument("--artex-proxy", dest="artex_proxy", type=str, default=None, help="ARTEX recording MITM proxy URL (e.g. http://127.0.0.1:8788)")
    parser.add_argument("--artex-ca-cert", dest="artex_ca_cert", type=str, default=None, help="Optional CA certificate path for ARTEX MITM proxy")
    parser.add_argument("--artex-noise-profile", dest="artex_noise_profile", choices=["off", "quiet", "balanced", "aggressive"], default=None, help="ARTEX target noise governor profile (off|quiet|balanced|aggressive)")
    parser.add_argument("--artex-llm-profiles", dest="artex_llm_profiles", type=str, default=None, help="Comma-separated LLM profile IDs for ARTEX worker rotation")
    parser.add_argument("--artex-llm-rotate", dest="artex_llm_rotate", action="store_true", default=False, help="Enable round-robin multi-LLM worker rotation (A, B, A, B)")
    parser.add_argument("--artex-wait-sse", dest="artex_wait_sse", action="store_true", default=False, help="Stream headless ARTEX SSE events until terminal completion")
    parser.add_argument("--artex-budget-turns", dest="artex_budget_turns", type=int, default=0, help="Optional max task turn budget for ARTEX attack chaining (0 = unlimited)")
    parser.add_argument("--artex-retest", "--retest", dest="artex_retest", action="store_true", default=False, help="Run ARTEX chain retest loop after attack chaining")
    parser.add_argument("--artex-workers", dest="artex_workers", type=int, default=3, help="Concurrent ARTEX worker pool size (default: 3)")
    parser.add_argument("--artex-live", dest="artex_live", action="store_true", default=None, help="Force live non-destructive ARTEX worker verification")
    parser.add_argument("--no-artex-live", dest="no_artex_live", action="store_true", default=False, help="Disable auto-live ARTEX worker verification")
    parser.add_argument("--embedded-proxy", dest="embedded_proxy", action="store_true", default=False, help="Start embedded pure-CLI recording MITM proxy during scan")
    parser.add_argument("--no-embedded-proxy", dest="no_embedded_proxy", action="store_true", default=False, help="Disable embedded MITM recording proxy even when --hybrid is enabled")
    parser.add_argument("--embedded-proxy-port", dest="embedded_proxy_port", type=int, default=0, help="Port for embedded MITM proxy (0 = ephemeral)")
    parser.add_argument("--outbound-proxy", dest="outbound_proxy", type=str, default=None, help="Fail-closed loopback outbound proxy URL (e.g. http://127.0.0.1:8788 or socks5://127.0.0.1:1080) propagated across httpx, katana, nuclei, Kitesurf CDP, money-toolkit, TwoAccountAuthzDiffer, API/JWT, and REA")
    parser.add_argument("--auth-profile", dest="auth_profile", type=str, default=None, action=_SingleOrMultiStoreAction, help="Path(s) to JSON/YAML multi-role auth profiles (repeatable or comma-separated for 2-account BOLA/IDOR differential replay)")
    parser.add_argument("--header", "--bounty-header", dest="headers", action="append", default=[], help="Repeatable custom HTTP header ('Name: Value', e.g. 'X-Bug-Bounty: handle') propagated across all raw sockets, HTTP/2 frames, HTTP clients, and external scanners")
    parser.add_argument("--user-agent", dest="user_agent", type=str, default=None, help="Custom User-Agent header propagated across all raw sockets, HTTP/2 frames, HTTP clients, and external scanners")
    parser.add_argument("--max-rps", dest="max_rps", type=float, default=0.0, help="Global shared token-bucket requests-per-second rate cap across all raw sockets, HTTP clients, and external scanners (0 = unlimited)")
    parser.add_argument("--h2-desync", dest="enable_h2_desync", action="store_true", default=True, help="Enable live 3-trial binary HTTP/2 (ALPN h2 / h2c) desync probing (H2.CL, H2.TE, pseudo-header smuggling; default: True)")
    parser.add_argument("--no-h2-desync", dest="enable_h2_desync", action="store_false", help="Disable live binary HTTP/2 desync probing during --all")
    parser.add_argument("--import-har", dest="import_har", type=str, default=None, help="Import HAR 1.2 recording into AssetGraph + traffic_evidence")
    parser.add_argument("--kitesurf-cdp", dest="kitesurf_cdp", type=str, default=None, help="Existing Cloudflare Kitesurf / DevTools CDP WebSocket or HTTP endpoint (e.g. ws://127.0.0.1:8787/devtools/browser)")
    parser.add_argument("--kitesurf-token", dest="kitesurf_token", type=str, default=None, help="Optional Bearer token for Kitesurf CDP WebSocket upgrade")
    parser.add_argument("--kitesurf-crawl", dest="kitesurf_crawl", action="store_true", default=False, help="Run stateless JS-rendered crawl & HAR capture via configured Kitesurf CDP endpoint")
    parser.add_argument("--kitesurf-url", dest="kitesurf_url", type=str, default=None, help="Explicit HTTP(S) target URL for Kitesurf CDP crawl")
    parser.add_argument("--har", dest="har_path", type=str, default=None, help="Existing HAR 1.2 archive file path to threat-hunt through RFCHunt detectors, Module 21 REA & optional redacted LLM")
    parser.add_argument("--har-out", dest="har_out", type=str, default=None, help="Output path for captured HAR 1.2 archive (Kitesurf CDP, --proxy, or `proxy` mode)")
    parser.add_argument("--capture-har", dest="capture_har", action="store_true", default=False, help="Capture observed HTTP/CDP traffic to a HAR 1.2 archive")
    parser.add_argument("--har-hunt", dest="har_hunt", action="store_true", default=False, help="Threat-hunt captured or supplied HAR archive through RFCHunt detectors, Module 21 REA & optional redacted LLM")
    parser.add_argument("--no-har-hunt", dest="no_har_hunt", action="store_true", default=False, help="Skip automatic HarThreatHunter analysis after CDP / --proxy HAR capture")
    parser.add_argument("--har-llm", dest="har_llm", action="store_true", default=None, help="Enable secret-redacted LLM-assisted correlation during HAR Threat Hunting (strictly UNRESOLVED / LLM_HEURISTIC capped; default False for single-shot har-hunt, True for --autohunt / hunt-24x7 unless --no-har-llm)")
    parser.add_argument("--no-har-llm", dest="har_llm", action="store_false", help="Disable LLM-assisted correlation during HAR Threat Hunting")
    parser.add_argument("--import-openapi", dest="import_openapi", type=str, default=None, help="Import OpenAPI/Swagger spec into AssetGraph")
    parser.add_argument("--scope-file", dest="scope_file", type=str, default=None, help="Path to YAML/JSON allow/deny scope rules")
    parser.add_argument("--approval-mode", dest="approval_mode", choices=["policy", "prompt", "deny"], default="policy", help="Approval gate mode (policy|prompt|deny)")
    parser.add_argument("--approval-rules", dest="approval_rules", type=str, default=None, help="Path to YAML/JSON approval rules file")
    parser.add_argument("--strict-poe", dest="strict_poe", action="store_true", default=False, help="Require POE==3 verified exploit proof (default on advisory exports unless --include-leads)")
    parser.add_argument("--include-leads", dest="include_leads", action="store_true", default=False, help="Include POE=1-2 manual review leads in advisory exports and --strict-poe reports")
    parser.add_argument("--export-advisory", dest="export_advisory", action="store_true", default=False, help="Export GHSA-ready Markdown advisories (defaults to POE==3 verified exploits unless --include-leads)")
    parser.add_argument("--export-csv", dest="export_csv", action="store_true", default=False, help="Export formula-neutralized CSV of findings & chains")
    parser.add_argument("--poc", dest="enable_poc", action="store_true", default=False, help="Generate non-destructive PoC verification scripts, false-positive triage, and POC_INDEX.md bundle under <output-dir>/pocs/")
    parser.add_argument("--poc-dir", dest="poc_dir", type=str, default=None, help="Optional output directory for --poc verification bundle (defaults to <output-dir>/pocs)")
    parser.add_argument("--poc-include-rejected", dest="poc_include_rejected", action="store_true", default=False, help="Also emit verification scripts for rejected false positives and test fixtures during --poc")
    parser.add_argument("--poc-max", dest="poc_max", type=int, default=50, help="Maximum number of verification scripts to generate during --poc (default: 50)")
    parser.add_argument("--poc-container-verify", dest="poc_container_verify", action="store_true", default=False, help="Run isolated Docker ContainerPOEVerifier on surviving HIGH/CRITICAL candidates during --poc")
    parser.add_argument("--fix", "--fix-docker", dest="fix_docker", action="store_true", default=False, help="Run non-destructive Windows Docker Desktop / WSL2 VHDX compression & bootstrap self-heal (for `docker-doctor`)")
    parser.add_argument("--include-all-wsl", dest="include_all_wsl", action="store_true", default=False, help="Also decompress non-Docker WSL2 distro VHDX files (e.g. Ubuntu) during `docker-doctor --fix`")
    parser.add_argument("--reset-docker-distro", dest="reset_docker_distro", action="store_true", default=False, help="Also unregister ONLY the stateless `docker-desktop` WSL runtime distro during `docker-doctor --fix` (preserves docker_data.vhdx)")
    parser.add_argument("--deep-audit", dest="deep_audit", action="store_true", default=False, help="Enable 3-pillar deep repo audit (live 127.0.0.1 proxy fuzzing + line-by-line trust-boundary review + root & nested-crate coverage-guided fuzzing)")
    parser.add_argument("--proxy", dest="proxy_target", nargs="?", const="auto", default=None, help="Enable live loopback-only (127.0.0.1) proxy fuzzing; pass bare `--proxy` to auto-spawn repo proxy on 127.0.0.1:0, or pass `<port>` / `127.0.0.1:<port>` / `http://127.0.0.1:<port>` / safe launch command")
    parser.add_argument("--auto-proxy", dest="auto_proxy", action="store_true", default=True, help="Automatically detect when to switch hunts to `--proxy` (loopback HTTP proxy fuzzing) or `--embedded-proxy` (live recording MITM proxy with NoiseGovernor + traffic_id binding; default: ON)")
    parser.add_argument("--no-auto-proxy", dest="auto_proxy", action="store_false", help="Disable automatic `--proxy` / `--embedded-proxy` switching during hunts")
    parser.add_argument("--live-proxy-fuzz", dest="live_proxy_fuzz", action="store_true", default=False, help="Enable live loopback-only (127.0.0.1) proxy RFC 9112 fuzzing + differential parser cross-check")
    parser.add_argument("--trust-boundary-review", dest="trust_boundary_review", action="store_true", default=False, help="Enable targeted line-by-line trust-boundary security review (proxies, path resolvers, authz/ACL, shell sinks, Rust FFI)")
    parser.add_argument("--coverage-fuzz", dest="coverage_fuzz", action="store_true", default=False, help="Enable coverage-guided fuzzing across root repo parsers and nested crates (e.g. vendor/*/Cargo.toml)")
    parser.add_argument("--proxy-host", dest="proxy_host", type=str, default="127.0.0.1", help="Loopback-only proxy host for --live-proxy-fuzz (default: 127.0.0.1)")
    parser.add_argument("--proxy-port", dest="proxy_port", type=int, default=None, help="Existing loopback 127.0.0.1 proxy port to fuzz with --live-proxy-fuzz")
    parser.add_argument("--proxy-cmd", dest="proxy_cmd", type=str, default=None, help="Optional safe command to launch target repo proxy on 127.0.0.1:<PORT> during --live-proxy-fuzz (shell=False)")
    parser.add_argument("--allow-repo-exec", dest="allow_repo_exec", action="store_true", default=False, help="Explicit opt-in required to dynamically import/execute compiled target repository proxy code (dist/*.js) or run --proxy-cmd inside target repo directory")
    parser.add_argument("--trust-max-files", dest="trust_max_files", type=int, default=80, help="Max top-ranked trust-boundary files to audit line-by-line (default: 80)")
    parser.add_argument("--enable-external-scanners", dest="enable_external_scanners", action="store_true", default=False, help="Enable external black-box scanners (httpx, katana, nuclei) — included in --all by default for live hosts; opt-in for standalone `scanner` mode")
    parser.add_argument("--no-external-scanners", dest="no_external_scanners", action="store_true", default=False, help="Disable external black-box scanners (httpx, katana, nuclei) during --all")
    parser.add_argument("--httpx-scan", dest="httpx_scan", action="store_true", default=None, help="Enable ProjectDiscovery httpx discovery (included in --all by default for live hosts)")
    parser.add_argument("--no-httpx-scan", dest="httpx_scan", action="store_false", help="Disable ProjectDiscovery httpx discovery during --all")
    parser.add_argument("--katana-scan", dest="katana_scan", action="store_true", default=None, help="Enable ProjectDiscovery katana crawling (included in --all by default for live hosts)")
    parser.add_argument("--no-katana-scan", dest="katana_scan", action="store_false", help="Disable ProjectDiscovery katana crawling during --all")
    parser.add_argument("--nuclei-scan", dest="nuclei_scan", action="store_true", default=None, help="Enable ProjectDiscovery nuclei non-destructive scanning (included in --all by default for live hosts)")
    parser.add_argument("--no-nuclei-scan", dest="nuclei_scan", action="store_false", help="Disable ProjectDiscovery nuclei scanning during --all")
    parser.add_argument("--nuclei-tags", dest="nuclei_tags", type=str, default=None, help="Comma-separated non-destructive nuclei tags (e.g. tech,misconfig,exposure,headers)")
    parser.add_argument("--scanner-isolation", dest="scanner_isolation", choices=["host", "docker"], default="host", help="External scanner execution isolation mode (host|docker)")
    parser.add_argument("--docker-image", dest="docker_image", type=str, default=None, help="Optional explicit OCI image for docker isolation")
    parser.add_argument("--docker-network", dest="docker_network", choices=["bridge", "none"], default=None, help="Docker network mode for external scanner isolation (bridge|none)")
    parser.add_argument("--artex-multiturn", dest="artex_multiturn", action="store_true", default=False, help="Enable bounded multi-turn ArtexWorker adaptive tool loop")
    parser.add_argument("--no-artex-multiturn", dest="no_artex_multiturn", action="store_true", default=False, help="Disable bounded multi-turn ArtexWorker adaptive tool loop even under --hybrid")
    parser.add_argument("--artex-intent-turns", dest="artex_intent_turns", type=int, default=0, help="Max turns per ARTEX intent (0 = default/unlimited)")
    parser.add_argument("--artex-intent-tokens", dest="artex_intent_tokens", type=int, default=0, help="Max tokens per ARTEX intent (0 = unlimited)")
    parser.add_argument("--json", dest="as_json", action="store_true", default=False, help="Emit machine-readable JSON output")
    parser.add_argument("--plain", dest="plain", action="store_true", default=False, help="Force plain ASCII output")
    parser.add_argument("--chain-id", dest="chain_id", type=str, default=None, help="Specific chain ID for retest or export-advisory")
    parser.add_argument("--min-poe", dest="min_poe", type=int, default=0, help="Minimum POE level filter (0..3) for chains")
    parser.add_argument("--verified-only", dest="verified_only", action="store_true", default=False, help="Filter chains to verified only")
    parser.add_argument("--all-chains", dest="all_chains", action="store_true", default=False, help="Retest all persisted chains")
    parser.add_argument("--live", dest="live", action="store_true", default=False, help="Enable live replay in retest mode")
    parser.add_argument("--task-id", dest="task_id", type=str, default=None, help="Filter by ARTEX task ID")
    parser.add_argument("--worker-id", dest="worker_id", type=str, default=None, help="Filter traces by worker ID")
    parser.add_argument("--query", "-q", dest="query", type=str, default=None, help="Search query for worker traces")
    parser.add_argument("--out", dest="out", type=str, default="reports", help="Output directory for export-advisory")
    parser.add_argument("--csv", dest="csv", action="store_true", default=False, help="Export formula-safe CSV in export-advisory")
    parser.add_argument("--export-archive", dest="export_path", type=str, default=None, help="Output encrypted .rfca archive file path")
    parser.add_argument("--no-export-archive", dest="no_export_archive", action="store_true", default=False, help="Disable automatic AES-256-GCM encrypted .rfca task archive export under --hybrid")
    parser.add_argument("--import", "--import-archive", dest="import_path", type=str, default=None, help="Input encrypted .rfca archive file path")
    parser.add_argument("--key-file", dest="key_file", type=str, default=None, help="Optional encryption key file path for archive")
    parser.add_argument("--ca-dir", dest="ca_dir", type=str, default="keys", help="CA directory for proxy mode")
    parser.add_argument("--noise-profile", dest="noise_profile", choices=["off", "quiet", "balanced", "aggressive"], default=None, help="Noise governor profile for proxy mode")
    parser.add_argument("--rewrite-rule", dest="rewrite_rule", action="append", default=[], help="Header rewrite rule for proxy mode (name:Header=Value)")
    parser.add_argument("--duration", dest="duration", type=float, default=None, help="Optional run duration in seconds for proxy mode")
    parser.add_argument("--mcp-transport", "--transport", dest="mcp_transport", choices=["stdio", "http", "sse", "both"], default="stdio", help="MCP transport for `mcp` mode: stdio, http (/http), sse (/sse), or both")
    parser.add_argument("--mcp-host", dest="mcp_host", type=str, default="127.0.0.1", help="Bind address for remote HTTP/SSE MCP server (default: 127.0.0.1)")
    parser.add_argument("--mcp-port", dest="mcp_port", type=int, default=8790, help="Port for remote HTTP/SSE MCP server (default: 8790)")
    parser.add_argument("--mcp-token", dest="mcp_token", type=str, default=None, help="Optional Bearer token for remote HTTP/SSE MCP clients")

    # Novel Attack Synthesis: Desynchronized Prompt Injection (Module 19)
    parser.add_argument("--prompt-smuggle", dest="enable_prompt_smuggle", action="store_true", help="Synthesize and verify novel cross-layer Desynchronized Prompt Injection attack chains")
    parser.add_argument("--export-sarif", type=str, default=None, help="Export aggregated vulnerability findings to specified SARIF file in reports/")

    # Google Mantis Integration (Module 20) & Unified --all Multi-Scanner Orchestrator
    parser.add_argument("--all", "--run-all", "--all-scans", dest="run_all_scans", action="store_true", help="Execute ALL integrated scanners (Google Mantis, aiscan, ARTEX Dual-Graph, RAPTOR, Prompt Smuggling, Module 21 REA + rea-agents CLI, and httpx/katana/nuclei for live hosts) with mandatory ModelFusion + Abliterated models")
    parser.add_argument("--repo", dest="repo", type=str, default=None, action=_TrackExplicitStore, help="Local code repository path to audit across --folder, --ensemble, --all, --mantis, --raptor, --aiscan, --rea, --phi, deep-audit, and slice")
    parser.add_argument("--folder", "--dir", dest="folder", type=str, default=None, action=_TrackExplicitStore, help="Local code folder path to audit across --folder, --ensemble, --all, --mantis, --raptor, --aiscan, --rea, --phi, deep-audit, and slice")
    parser.add_argument("--path", dest="path", type=str, default=None, help="Specific file or directory path for --all, --ensemble, --mantis, or --raptor audits")
    parser.add_argument("--mantis", "--enable-mantis", dest="enable_mantis", action="store_true", help="Enable Google Mantis toolkit (Module 20: threat modeling, depth hypotheses, Tier 1/2 repro, CVSS rubric, patching)")
    parser.add_argument("--mantis-mode", type=str, choices=["full", "fast", "threat-model", "scan", "reproduce", "patch"], default="full", help="Google Mantis execution mode (default: full)")
    parser.add_argument("--depth", "--mantis-depth", dest="depth", type=int, default=None, help="Google Mantis audit depth 1..100 (default: 100 for --all, 30 for mantis; scales coverage, passes, and rule tiers)")
    parser.add_argument("--mantis-target", type=str, default=None, help="Target repository or file path for Google Mantis scan")
    parser.add_argument("--mantis-model", type=str, default="hf.co/OBLITERATUS/Gemma-4-12B-OBLITERATED:Q4_K_M", help="Refusal-free abliterated ModelFusion model for Google Mantis")
    parser.add_argument("--mantis-report", action="store_true", help="Display stored Google Mantis findings from terminator.db")
    parser.add_argument("--rea", dest="enable_rea_only", action="store_true", help="Run Module 21 (morluto/rea) JS/Electron/.asar/source-map & same-origin bundle surface analyzer")
    parser.add_argument("--rea-target", dest="rea_target", type=str, default=None, help="Target JS/Electron/.asar/web bundle path for Module 21 REA")
    parser.add_argument("--rea-cli", dest="rea_cli", action="store_true", default=None, help="Enable locally installed rea-agents CLI (shell=False; included in --all by default)")
    parser.add_argument("--no-rea-cli", dest="rea_cli", action="store_false", help="Disable rea-agents CLI invocation during --all (use embedded Python REA analyzer only)")
    parser.add_argument("--no-rea", dest="no_rea", action="store_true", default=False, help="Disable Module 21 REA during --all")
    parser.add_argument("--output-dir", type=str, default="reports", help="Output directory for SARIF, JSON, and text audit reports (default: reports)")

    # Dynamic Tool Provisioner (aiscan, RAPTOR, httpx/katana/nuclei, ARTEX, rea-agents, Semgrep, Python deps, Ollama)
    parser.add_argument("--setup", "--install-tools", "--provision-tools", dest="install_tools", action="store_true", help="Inspect and dynamically install ALL required & integrated RFCHunt tools (aiscan, RAPTOR, httpx, katana, nuclei, artex, rea-agents, semgrep, Python deps, Ollama)")
    parser.add_argument("--tool-status", "--tools-status", "--check-tools", dest="tool_status", action="store_true", help="Print installation status across the complete integrated toolchain")
    parser.add_argument("--tools", dest="tools", type=str, default=None, help="Optional comma-separated tool IDs for setup/status (e.g. 'aiscan,raptor,httpx,katana,nuclei,rea_agents')")
    parser.add_argument("--include-docker", dest="include_docker", action="store_true", default=True, help="Include Docker container images during tool provisioning (default: True)")
    parser.add_argument("--no-docker-tools", dest="include_docker", action="store_false", help="Skip Docker image pulls during tool provisioning")
    parser.add_argument("--no-include-models", dest="include_models", action="store_false", default=True, help="Skip pulling Ollama AI models during setup and --all auto-provisioning")
    parser.add_argument("--force-install", dest="force_install", action="store_true", default=False, help="Force reinstall/re-verify cached tools during setup")
    parser.add_argument("--no-auto-install", dest="auto_install", action="store_false", default=True, help="Disable automatic runtime installation of missing tools")

    # Cairn Blackboard Runtime Hints & Unified YAML Dispatcher
    parser.add_argument("--hint", dest="hint", type=str, default=None, help="Inject a live operator steering HINT into the SQLite blackboard")
    parser.add_argument("--hint-domain", dest="hint_domain", type=str, default="global", help="Protocol domain scope for --hint (default: global)")
    parser.add_argument("--hint-priority", dest="hint_priority", type=float, default=10.0, help="Numeric priority score for --hint (default: 10.0)")
    parser.add_argument("--hint-task-id", dest="hint_task_id", type=str, default="default", action=_TrackExplicitStore, help="Task ID scope for --hint (default: default)")
    parser.add_argument("--hint-rfc", dest="hint_rfc", type=str, default="", help="Optional RFC identifier for --hint")
    parser.add_argument("--dispatch", "--dispatch-config", dest="dispatch", type=str, default=None, help="Path to unified swarm_dispatch.yaml configuration")

    # AIxCC Upgrade #2: Whole-Repo Call-Graph & Taint Slicer + Tiered Model Escalation + Static Verification-Inversion Auditor
    parser.add_argument("--verification-inversion", dest="enable_verification_inversion", action="store_true", default=True, help="Enable 6-pass Static Verification-Inversion Auditor (DEV-* loop/panic slicer, Rule-5 trust-closure, Comparator contract diff, Refinement gap, Release/FFI elision, State-machine epoch rollback; default-ON in --all and --deep-audit)")
    parser.add_argument("--no-verification-inversion", dest="enable_verification_inversion", action="store_false", help="Disable Static Verification-Inversion Auditor during --all")
    parser.add_argument("--reseach-num", "--research-num", dest="research_num", type=int, default=5, help="Number of research articles (ArXiv-to-Code) to extract and convert per domain (default: 5)")
    parser.add_argument("--skills-num", "--skill-num", dest="skills_num", type=int, default=None, help="Number of zero-API last-30-days security & pentesting skills to harvest and convert per domain (defaults to --reseach-num / 5)")
    parser.add_argument("--arxiv-detect", dest="enable_arxiv_detect", action="store_true", default=True, help="Enable 10 ArXiv-to-Code research-backed security detectors (5 AI Security + 5 App Code Security; default-ON in --all and --deep-audit)")
    parser.add_argument("--no-arxiv-detect", dest="enable_arxiv_detect", action="store_false", help="Disable ArXiv-to-Code research detectors during --all")
    parser.add_argument("--arxiv-sync", dest="arxiv_sync", action="store_true", default=False, help="Sync and synthesize --reseach-num new research papers with code & GitHub repos from D:\\harfile\\arixiv-to-code")
    parser.add_argument("--arxiv-query", dest="arxiv_query", type=str, default=None, help="Custom arXiv search query for --arxiv-sync research-to-code synthesis")
    parser.add_argument("--arxiv-rl", dest="arxiv_rl", action="store_true", default=False, help="Optimize synthesized ArXiv-to-Code detector modules using Dream-RSI RL (arXiv:2609.14858)")
    parser.add_argument("--arxiv-verify-panel", dest="arxiv_verify_panel", action="store_true", default=False, help="Run ModelFusion Panel-of-Models verification (glm4:9b + qwen2.5:7b -> Judge glm4:9b) on synthesized ArXiv detectors")
    parser.add_argument("--arxiv-panel-size", dest="arxiv_panel_size", type=int, default=2, help="Number of panelists for --arxiv-verify-panel (default: 2)")
    parser.add_argument("--arxiv-auto-repair", dest="arxiv_auto_repair", action="store_true", default=True, help="Enable iterative Auto-Repair retry loop (Ruff + mypy --strict + 310-property fuzzing + pytest + Ollama patcher; default-ON)")
    parser.add_argument("--no-arxiv-auto-repair", dest="arxiv_auto_repair", action="store_false", help="Disable iterative Auto-Repair retry loop during --arxiv-sync")
    parser.add_argument("--arxiv-max-repairs", dest="arxiv_max_repairs", type=int, default=3, help="Maximum auto-repair retry attempts for generated ArXiv detector modules (default: 3)")
    parser.add_argument("--last30days-skills", dest="enable_last30days_skills", action="store_true", default=True, help="Enable 10 zero-API last30days-skill security & pentesting detectors (5 AI/Agent Security + 5 App/Web Bug-Bounty; default-ON in --all and --deep-audit)")
    parser.add_argument("--no-last30days-skills", dest="enable_last30days_skills", action="store_false", help="Disable zero-API last30days-skill security detectors during --all")
    parser.add_argument("--last30days-sync", dest="last30days_sync", action="store_true", default=False, help="Harvest and synthesize --reseach-num zero-API last-30-days security skills from keyless sources (Reddit, HN, GitHub, arXiv, dev.to)")
    parser.add_argument("--last30days-topic", dest="last30days_topic", type=str, default=None, help="Custom topic for --last30days-sync zero-API security skill discovery")
    parser.add_argument("--no-call-graph-slice", dest="no_call_graph_slice", action="store_true", default=False, help="Disable whole-repo call-graph & taint slicing during --all")
    parser.add_argument("--slice-max-depth", dest="slice_max_depth", type=int, default=8, help="Maximum call-graph traversal depth for taint slicing (default: 8)")
    parser.add_argument("--slice-max-slices", dest="slice_max_slices", type=int, default=200, help="Maximum taint slices to extract (default: 200)")
    parser.add_argument("--slice-codeql", dest="slice_codeql", action="store_true", default=False, help="Enable optional CodeQL CLI path extraction in CallGraphSlicer")
    parser.add_argument("--escalation-fraction", dest="escalation_fraction", type=float, default=0.05, help="Top high-signal fraction for tiered model escalation (default: 0.05)")
    parser.add_argument("--min-poe-escalation", dest="min_poe_escalation", type=int, default=1, help="Minimum POE level required for tiered model escalation (default: 1)")
    parser.add_argument("--frontier-api-opt-in", dest="frontier_api_opt_in", action="store_true", default=False, help="Explicitly opt-in to configured frontier API backend for top escalated candidates (default: False, local-only)")

    # AIxCC Upgrade #3: Multi-Language LLM-Guided Coverage Fuzzing Bridge
    parser.add_argument("--fuzz-bridge", dest="fuzz_bridge", action="store_true", default=False, help="Explicitly enable multi-language isolated container fuzzing bridge in --all")
    parser.add_argument("--no-fuzz-bridge", dest="no_fuzz_bridge", action="store_true", default=False, help="Disable multi-language coverage fuzzing bridge during --all")
    parser.add_argument("--fuzz-languages", dest="fuzz_languages", type=str, default=None, help="Comma-separated languages for fuzzing bridge (rust,cpp,c,python,js,ts,java)")
    parser.add_argument("--fuzz-timeout", dest="fuzz_timeout", type=float, default=60.0, help="Per-target wall timeout in seconds for isolated fuzz container (default: 60.0)")
    parser.add_argument("--fuzz-max-time", dest="fuzz_max_time", type=int, default=30, help="Max fuzzer run time in seconds inside container (default: 30)")
    parser.add_argument("--fuzz-cpp-backend", dest="fuzz_cpp_backend", choices=["afl++", "libafl"], default="afl++", help="C/C++ coverage fuzzer backend (default: afl++)")
    parser.add_argument("--fuzz-dry-run", dest="fuzz_dry_run", action="store_true", default=False, help="Generate harnesses, seed corpora, and dictionaries without executing Docker containers")

    # AIxCC Upgrades #1 & #5a: Docker Differential Parser Matrix, Sandbox Invariants & POE==3 Verifier
    parser.add_argument("--docker-parser-matrix", dest="docker_parser_matrix", action="store_true", default=False, help="Run real local Docker differential parser matrix (nginx, envoy, haproxy, node_undici, go_net_http, rust_hyper)")
    parser.add_argument("--no-docker-parser-matrix", dest="no_docker_parser_matrix", action="store_true", default=False, help="Disable Docker differential parser matrix during --all")
    parser.add_argument("--parsers", dest="parsers", type=str, default=None, help="Comma-separated parser names for Docker parser matrix (e.g. nginx,envoy,haproxy,node_undici,go_net_http,rust_hyper)")
    parser.add_argument("--fallback-4parsers", dest="fallback_4parsers", action="store_true", default=False, help="Fall back to offline 4-parser matrix if Docker parser matrix is unavailable")
    parser.add_argument("--sandbox-invariants", dest="sandbox_invariants", action="store_true", default=False, help="Explicitly run isolated --network=none container repo security invariants in --all")
    parser.add_argument("--no-sandbox-invariants", dest="no_sandbox_invariants", action="store_true", default=False, help="Disable sandboxed repo invariant runner during --all")
    parser.add_argument("--invariant-runtime", dest="invariant_runtime", type=str, default=None, help="Optional preferred runtime for sandbox invariant runner (python|node)")
    parser.add_argument("--invariant-image", dest="invariant_image", type=str, default=None, help="Optional explicit OCI image for sandbox invariant runner")
    parser.add_argument("--poe-verify", dest="poe_verify", action="store_true", default=False, help="Explicitly run containerized non-destructive POE==3 verification on HIGH/CRITICAL findings in --all")
    parser.add_argument("--no-poe-verify", dest="no_poe_verify", action="store_true", default=False, help="Disable containerized POE==3 verification during --all")
    parser.add_argument("--poe-local-fallback", dest="poe_local_fallback", action="store_true", default=None, help="Enable non-destructive local OS-sandboxed POE==3 fallback when Docker is unavailable (default-ON in --all / --hackerone-auto; explicit opt-in for standalone poe-verify)")
    parser.add_argument("--no-poe-local-fallback", dest="poe_local_fallback", action="store_false", help="Disable local OS-sandboxed POE==3 fallback when Docker is unavailable")
    parser.add_argument("--max-verify-candidates", dest="max_verify_candidates", type=int, default=25, help="Maximum prioritized production candidates to dynamically verify per run (default: 25, lossless)")
    parser.add_argument("--no-trust-boundary-review", dest="no_trust_boundary_review", action="store_true", default=False, help="Disable targeted trust-boundary review when deep repo audit runs")
    parser.add_argument("--drop-unverified-fp", dest="drop_unverified_fp", action="store_true", default=False, help="Drop unverified false positives downgraded by POE==3 verifier from final findings list")
    parser.add_argument("--findings-json", dest="findings_json", type=str, default=None, help="Optional JSON findings file path for standalone `poe-verify` mode")

    # AIxCC Upgrade #4: Structural Fingerprinting & Offline Known-Technique Novelty Corpus
    parser.add_argument("--refresh-novelty-corpus", dest="refresh_novelty_corpus", action="append", default=[], help="Explicitly ingest local JSON/YAML/Nuclei catalog paths (or opt-in URLs with --novelty-allow-network) into the novelty corpus")
    parser.add_argument("--novelty-allow-network", dest="novelty_allow_network", action="store_true", default=False, help="Explicitly allow remote HTTP(S) feeds during --refresh-novelty-corpus (default: False, strictly offline)")
    parser.add_argument("--novelty-threshold", dest="novelty_threshold", type=float, default=0.72, help="Maximum structural similarity threshold below which 3-trial invariant-violating findings are tagged novel (default: 0.72)")
    parser.add_argument("--novelty-export", dest="novelty_export", type=str, default=None, help="Optional output JSON path to export the merged novelty corpus catalog")

    # Pure-CLI Swarm Overview & Live Terminal Status Board (Zero GUI)
    parser.add_argument("--swarm-board", dest="swarm_board", action="store_true", default=False, help="Render live pure-CLI Swarm Overview board with color emojis & pipeline graph during --all and OODA Swarm runs (--plain for ASCII, zero GUI)")
    parser.add_argument("--no-swarm-board", dest="swarm_board", action="store_false", help="Disable pure-CLI Swarm Overview board rendering")
    parser.add_argument("--emoji", dest="board_emoji", action="store_true", default=None, help="Explicitly enable color emoji icons on the Swarm Overview board (auto-enabled on UTF-8 terminals)")
    parser.add_argument("--no-emoji", dest="board_emoji", action="store_false", help="Use geometric Unicode icons instead of color emojis on the Swarm Overview board")
    parser.add_argument("--watch", dest="watch", action="store_true", default=False, help="Continuously refresh `swarm-board` from SQLite DB until interrupted")
    parser.add_argument("--interval", dest="interval", type=float, default=1.0, help="Refresh interval in seconds for `swarm-board --watch` (default: 1.0)")
    parser.add_argument("--board-width", dest="board_width", type=int, default=100, help="Column width for pure-CLI Swarm Overview board (default: 100)")
    parser.add_argument("--board-events", dest="board_events", type=int, default=15, help="Max recent blackboard events shown in `swarm-board` (default: 15)")

    # Self-Hosted Mission Control Full-Lifecycle GUI Server & Turnkey Network Orchestration
    parser.add_argument("--serve-ui", dest="serve_ui", action="store_true", default=False, help="Launch self-hosted Mission Control Web GUI & full-lifecycle REST/SSE orchestration server (loopback 127.0.0.1:8789 by default)")
    parser.add_argument("--ui-host", dest="ui_host", type=str, default="127.0.0.1", help="Bind host for --serve-ui Mission Control server (default: 127.0.0.1)")
    parser.add_argument("--ui-allow-non-loopback", dest="ui_allow_non_loopback", action="store_true", default=False, help="Explicitly permit binding --serve-ui on a non-loopback interface")
    parser.add_argument("--network-lifecycle", dest="network_lifecycle", action="store_true", default=False, help="Run turnkey multi-target network lifecycle profile (--all + opt-in httpx/katana/nuclei discovery + Dual-Graph + retest)")

    # Universal Dry-Run Safety Flag (works across ALL flags, modes, and commands)
    parser.add_argument("--dry-run", dest="dry_run", action="store_true", default=False, help="Universal zero-side-effect dry-run across ALL RFCHunt flags and modes (0 network packets, 0 disk mutations, 0 browser launches, 0 API submissions; prints complete execution & RoE compliance plan)")

    # Module 23: Fresh Pre-Flight Stack, Post-Quantum (PQC), HackerOne-Category, Research & Safe Skill Discovery
    parser.add_argument("--preflight", dest="enable_preflight", action="store_true", default=True, help="Execute fresh zero-cache pre-flight stack/PQC/HackerOne/research/safe-skill discovery at start of every --all run (default-ON)")
    parser.add_argument("--no-preflight", dest="enable_preflight", action="store_false", help="Disable Module 23 pre-flight discovery during --all")
    parser.add_argument("--preflight-only", dest="preflight_only", action="store_true", default=False, help="Run Module 23 fresh pre-flight discovery standalone and print the Pre-Flight Checklist (Markdown or --json)")
    parser.add_argument("--preflight-live", dest="preflight_live", action="store_true", default=True, help="Run fresh keyless live research & OSV.dev exact-version CVE queries during online pre-flight (default-ON; auto-skipped offline/CI/--dry-run)")
    parser.add_argument("--no-preflight-live", dest="preflight_live", action="store_false", help="Disable live network lookups during pre-flight discovery (local manifest/PQC/skill scan only)")
    parser.add_argument("--preflight-pqc", dest="preflight_pqc", action="store_true", default=True, help="Enable Post-Quantum Cryptography (FIPS 203/204/205/XMSS/LMS/Hybrid TLS/HNDL) pre-flight auditor (default-ON)")
    parser.add_argument("--no-preflight-pqc", dest="preflight_pqc", action="store_false", help="Disable Post-Quantum Cryptography static audit pass during pre-flight")
    parser.add_argument("--preflight-prompt", dest="preflight_prompt", type=str, default="", help="Optional user prompt or scope notes included in pre-flight domain/protocol/PQC detection")
    parser.add_argument("--preflight-skills-dirs", dest="preflight_skills_dirs", type=str, default=None, help="Comma-separated extra local skill directories to safety-audit and load during pre-flight")
    parser.add_argument("--no-home-skills", dest="no_home_skills", action="store_true", default=False, help="Restrict local skill discovery to workspace directories only (skip ~/.claude/skills, ~/.gemini/...)")
    parser.add_argument("--preflight-timeout", dest="preflight_timeout", type=float, default=15.0, help="Total live research time budget in seconds for pre-flight keyless queries (default: 15.0)")

    # Module 22: HIPAA Safe Harbor PHI/PII Detector & Zero-Knowledge Redaction (--phi)
    parser.add_argument("--phi", dest="enable_phi", action="store_true", default=False, help="Enable Presidio + GLiNER + RedactX-v3 18 HIPAA Safe Harbor PHI/PII detector & zero-knowledge redactor (standalone or chained into --all)")
    parser.add_argument("--phi-target", dest="phi_target", type=str, default=None, help="Explicit file or directory path for --phi scanning (defaults to --repo / --path / '.')")
    parser.add_argument("--phi-redact", dest="phi_redact", action="store_true", default=False, help="Write zero-knowledge scrubbed copies (`<ZK_PII:TYPE:HASH8>`) with quarantine proofs under reports/phi_redacted/")
    parser.add_argument("--phi-model", dest="phi_model", type=str, default="urchade/gliner_multi_pii-v1", help="GLiNER Span NER model identifier for --phi (default: urchade/gliner_multi_pii-v1)")
    parser.add_argument("--no-phi-ml", dest="no_phi_ml", action="store_true", default=False, help="Force deterministic offline RedactX-v3 + GLiNER fallback without loading HuggingFace GLiNER or Presidio ML weights")

    # HackerOne Campaign Finder, RoE Policy Engine & Autonomous HITL Computer-Use Report Porter
    parser.add_argument("--hackerone", "--hackone", dest="enable_hackerone", action="store_true", default=False, help="Discover a HackerOne campaign, parse its 3-tier RoE policy, and port verified/deterministic RFCHunt findings into redacted HackerOne report drafts with HITL review")
    parser.add_argument("--hackerone-auto", "--hackone-auto", dest="hackerone_auto", action="store_true", default=False, help="Policy-aware autonomous HackerOne workflow: after human login, discovers open campaigns, enforces RoE rules/Safe Harbor, audits in-scope repos (--all + --phi), and pre-fills drafts up to final human Submit")
    parser.add_argument("--hackerone-username", "--hackone-username", dest="hackerone_username", type=str, default="", help="Researcher HackerOne username for program-mandated attribution headers (e.g. X-HackerOne: <username>)")
    parser.add_argument("--hackerone-program", "--hackone-program", dest="hackerone_program", type=str, default=None, help="Target HackerOne program handle (e.g. 'anthropic-vdp')")
    parser.add_argument("--hackerone-query", "--hackone-query", dest="hackerone_query", type=str, default="", help="Search keyword for HackerOne campaign discovery")
    parser.add_argument("--hackerone-max-programs", dest="hackerone_max_programs", type=int, default=2, help="Max campaigns to inspect per --hackerone-auto run (default: 2)")
    parser.add_argument("--hackerone-policy-file", dest="hackerone_policy_file", type=str, default=None, help="Optional local policy text file for offline RoE compliance evaluation & dry-run testing")
    parser.add_argument("--program-schema", dest="enable_program_schema", action="store_true", default=False, help="Parse a bug bounty program's scope, policy_scopes table, and external criteria URLs into a canonical executable ProgramScopeSchema and optionally evaluate a target/findings before testing")
    parser.add_argument("--program-policy-url", dest="program_policy_urls", action="append", default=[], help="External program policy/criteria HTTPS URL to include in ProgramScopeSchema (repeatable; e.g. https://www.shopify.com/bugbounty/criteria?q=ineligible-issues; fail-closed SSRF guarded)")
    parser.add_argument("--program-policy-scopes-file", dest="program_policy_scopes_file", type=str, default=None, help="Path to a local saved HackerOne policy_scopes HTML, JSON, or Markdown file to parse into ProgramScopeSchema")
    parser.add_argument("--program-schema-fetch-external", dest="program_schema_fetch_external", action="store_true", default=False, help="Opt-in read-only HTTPS fetch of discovered/provided external program policy URLs (blocked on HTTP/private IPs/RFC1918/metadata, skipped under --dry-run or RFCHUNT_OFFLINE=1)")
    parser.add_argument("--hackerone-ai-disclosure", dest="hackerone_ai_disclosure", action="store_true", default=False, help="Include explicit RFCHunt research-assistance & manual PoC verification disclosure section in drafts")
    parser.add_argument("--hackerone-browser", "--hackone-browser", dest="hackerone_browser", action="store_true", default=False, help="Launch visible HITL Playwright browser session for HackerOne login (human completes 2FA/CAPTCHA) and report form pre-fill (stops before final Submit)")
    parser.add_argument("--hackerone-cool-off", "--hackerone-draft-only", "--hackone-cool-off", "--hackone-draft-only", dest="hackerone_cool_off", action="store_true", default=False, help="Enforce HackerOne cool-off / draft-only lock: hard-blocks all API/UI submissions (also activated via RFCHUNT_HACKERONE_COOL_OFF=1) and saves local/on-site drafts only")
    parser.add_argument("--hackerone-save-site-draft", "--hackone-save-site-draft", dest="hackerone_save_site_draft", action="store_true", default=False, help="Save redacted drafts BOTH locally (reports/hackerone/) AND on hackerone.com via HITL browser 'Save draft' button ONLY (never clicks Submit; respects cool-off & 2FA/CAPTCHA)")
    parser.add_argument("--no-hackerone-signal-filter", dest="hackerone_signal_filter", action="store_false", default=True, help="Disable standard HackerOne low-signal/non-qualifying vulnerability exclusion filter (enabled by default to protect Signal)")
    parser.add_argument("--cash-tune", "--hackerone-cash-tune", dest="cash_tune", action="store_true", default=True, help="Enable precision STRIDE trust-boundary filtering, Cash EV scoring, runtime PoE gating, and 3-pillar dedup/congestion scoring (enabled by default)")
    parser.add_argument("--no-cash-tune", dest="cash_tune", action="store_false", help="Disable Cash EV / STRIDE boundary tuning during HackerOne porting")
    parser.add_argument("--dedup-live-github", dest="dedup_live_github", action="store_true", default=False, help="Enable live keyless GitHub commits/PRs/issues/advisories upstream duplicate pre-check (read-only; automatically skipped when RFCHUNT_OFFLINE=1 or --dry-run)")
    parser.add_argument("--fresh-hours", dest="fresh_hours", type=int, default=72, help="Diff-scoped fresh-code window in hours for commit-velocity targeting (default: 72)")
    parser.add_argument("--hackerone-tickets", dest="hackerone_tickets", action="store_true", default=False, help="Inspect persistent SQLite HackerOne ticket states (reports/hackerone/hackerone_tickets.db)")
    parser.add_argument("--hackerone-queue", dest="hackerone_queue", action="store_true", default=False, help="Display Cash EV / Signal-recovery prioritized HackerOne submission queue from SQLite")
    parser.add_argument("--hackerone-signal-recovery", "--signal-recovery", dest="hackerone_signal_recovery", action="store_true", default=False, help="Intelligently pick tickets most likely to raise HackerOne Signal (+7 Triaged/Resolved) and hold risky/duplicate-prone drafts when Signal drops or sits below threshold")
    parser.add_argument("--hackerone-signal-score", dest="hackerone_signal_score", type=float, default=None, help="Optional current HackerOne Signal override for --hackerone-signal-recovery / --hackerone-queue (defaults to live ProgramEligibilityDB / Gmail RL state)")
    parser.add_argument("--hackerone-previous-signal", dest="hackerone_previous_signal", type=float, default=None, help="Optional previous HackerOne Signal baseline to detect a Signal drop")
    parser.add_argument("--hackerone-score-drafts", dest="hackerone_score_drafts", action="store_true", default=False, help="Score and rank pending SQLite drafts by 3-pillar dedup gate, surface congestion, freshness, and adjusted Cash EV")
    parser.add_argument("--hackerone-programs", dest="hackerone_programs", action="store_true", default=False, help="List tracked paid HackerOne bounty programs from SQLite ranked by Cash ROI")
    parser.add_argument("--source-code-only", dest="source_code_only", action="store_true", default=False, help="Filter --hackerone-programs to programs with open-source SOURCE_CODE in scope")
    parser.add_argument("--hackerone-state", dest="hackerone_state", type=str, default=None, help="Filter --hackerone-tickets by ticket state (e.g. queued_cooldown, needs_live_poc, held_cool_off, duplicate)")
    parser.add_argument("--hackerone-ticket-state", dest="hackerone_ticket_state", nargs=2, metavar=("DRAFT_ID", "NEW_STATE"), default=None, help="Transition a ticket's state in SQLite with audit history")
    parser.add_argument("--hackerone-bounty-usd", dest="hackerone_bounty_usd", type=float, default=None, help="Optional bounty amount in USD when updating a ticket via --hackerone-ticket-state")
    parser.add_argument("--hackerone-remote-id", dest="hackerone_remote_id", type=str, default="", help="Optional HackerOne report ID (e.g. #4234525) when updating a ticket via --hackerone-ticket-state")
    parser.add_argument("--hackerone-seed-inventory", dest="hackerone_seed_inventory", action="store_true", default=False, help="Idempotently seed the 39-finding historical RFCHunt inventory + verified paid HackerOne bounty programs into SQLite")
    parser.add_argument("--hackerone-api", "--hackone-api", dest="hackerone_api", action="store_true", default=False, help="Query HackerOne Hacker API v1 for live campaign/scope/policy discovery using HACKERONE_API_USERNAME and HACKERONE_API_TOKEN")
    parser.add_argument("--hackerone-submit-api", dest="hackerone_submit_api", action="store_true", default=False, help="[DISABLED - DRAFT-ONLY HITL LAW] Automated HackerOne API submission is unconditionally refused.")
    parser.add_argument("--hackerone-submit-on-clean", "--hackerone-submit-if-clean", dest="hackerone_submit_on_clean", action="store_true", default=False, help="[DISABLED - DRAFT-ONLY HITL LAW] Automated Submit-button clicking is unconditionally refused; drafts are staged for manual browser submission.")
    parser.add_argument("--hackerone-bounties-only", dest="hackerone_bounties_only", action="store_true", default=False, help="Filter HackerOne API campaign discovery to paid bounty programs only")
    parser.add_argument("--hackerone-min-severity", dest="hackerone_min_severity", choices=["low", "medium", "high", "critical"], default="high", help="Minimum severity eligible for HackerOne porting (default: high; enforced HIGH/CRITICAL floor for HackerOne)")
    parser.add_argument("--hackerone-max-reports", dest="hackerone_max_reports", type=int, default=5, help="Maximum eligible drafts to generate per run (default: 5)")

    # 24/7 Autonomous Hunt -> Zero-Violation Check -> Submit -> Cooldown -> Auto-Free-Memory Flags
    parser.add_argument("--autohunt", "--auto-hunt", "--hunt-24x7", "--daemon-24x7", dest="hunt_24x7", action="store_true", default=False, help="Run the 24/7 autonomous Hunt -> Violation Check -> Submit -> Cooldown -> Auto-Free-Memory daemon using zero-cost local ModelFusion, Module 21 REA, and Kitesurf/HAR threat hunting (aliases: --auto-hunt, --hunt-24x7, --daemon-24x7)")
    parser.add_argument("--max-cycles", dest="max_cycles", type=int, default=0, help="Max 24/7 cycles to run before stopping (0 = continuous 24/7 until interrupted; default: 0)")
    parser.add_argument("--max-local-drafts", dest="max_local_drafts", type=int, default=50, help="Maximum local review drafts (Markdown/ticket rows) staged per --autohunt cycle, decoupled from HackerOne submission caps (default: 50; range 1-500)")
    parser.add_argument("--max-total-drafts", dest="max_total_local_drafts", type=int, default=0, help="Stop --autohunt cleanly once total active local drafts reach this cap (0 = unlimited; e.g. 100 to stage 100 drafts and stop)")
    parser.add_argument("--email-rule-sync-interval", dest="email_rule_sync_interval_sec", type=float, default=0.0, help="Read-only HackerOne email rule sync interval in seconds during --autohunt (0 = every cycle; e.g. 3600.0 for hourly sync and wakeup)")
    parser.add_argument("--cycle-interval", dest="cycle_interval_sec", type=float, default=300.0, help="Seconds to wait between 24/7 hunting cycles (default: 300.0)")
    parser.add_argument("--submit-cooldown", dest="submit_cooldown_sec", type=float, default=86400.0, help="Seconds of persisted cooldown after a HackerOne submission (default: 86400.0 = 24h)")
    parser.add_argument("--max-submissions-24h", dest="max_submissions_24h", type=int, default=1, help="Maximum HackerOne submissions permitted per rolling 24-hour window (default: 1)")
    parser.add_argument("--auto-submit-clean", dest="auto_submit_clean", action="store_true", default=False, help="[DISABLED - DRAFT-ONLY HITL LAW] Unconditionally refused; 24/7 mode runs strictly in submission_mode='draft_only'.")
    parser.add_argument("--pre-authorized-submit", dest="pre_authorized_submit", action="store_true", default=False, help="[DISABLED - DRAFT-ONLY HITL LAW] Unconditionally refused; automated submission is forbidden.")
    parser.add_argument("--submit-delivery", dest="submit_delivery", choices=["api", "browser"], default="api", help="Delivery channel for gated 24/7 submissions: 'api' (HackerOne API v1) or 'browser' (default: api)")
    parser.add_argument("--har-watch-dir", dest="har_watch_dir", type=str, default=None, help="Directory monitored continuously by 24/7 mode for new .har files to threat-hunt with Module 21 REA + redacted local ModelFusion")
    parser.add_argument("--memory-tier", dest="memory_tier", choices=["auto", "constrained", "standard", "high_memory", "workstation"], default="auto", help="Adaptive hardware memory profile ('auto' detects host RAM/VRAM up to 64GB+ workstations; default: auto)")
    parser.add_argument("--ollama-unload-policy", dest="ollama_unload_policy", choices=["auto", "always", "on_pressure", "never"], default="auto", help="Local Ollama model memory-reclamation policy ('auto' keeps models warm on high-RAM hosts during normal cycles and unloads on pressure/cooldown; default: auto)")
    parser.add_argument("--targets-dir", dest="targets_dir", type=str, default=None, help="Parent directory containing cloned target repositories to auto-discover and rotate intelligently during --autohunt")
    parser.add_argument("--fallback-programs", dest="fallback_programs", type=str, default=None, help="Comma-separated fallback HackerOne program handles (e.g. 'ibm') to rotate into automatically if primary programs are Signal-blocked or paused")
    parser.add_argument("--no-auto-rotate-signal-block", dest="auto_rotate_on_signal_block", action="store_false", default=True, help="Disable automatic rotation to --fallback-programs when a HackerOne program rejects submissions due to Signal requirements or paused state")
    parser.add_argument("--signal-rebuild", "--signal-rebuild-mode", dest="signal_rebuild_mode", action="store_true", default=False, help="Enable automatic Signal-rebuild mode for --autohunt: auto-discovers Signal-unblocked OSS/fast-Signal HackerOne programs (via ProgramEligibilityDB, ticket store, and live API), continuously rotates to create clean local drafts, and automatically re-probes blocked programs after TTL or Gmail RL triage recovery")
    parser.add_argument("--auto-discover-unblocked", dest="auto_discover_unblocked_programs", action="store_true", default=False, help="Automatically discover Signal-unblocked fallback programs from ProgramEligibilityDB, ticket store, and live HackerOne API whenever configured primary/fallback programs are Signal-blocked")
    parser.add_argument("--researcher-signal", dest="researcher_signal", type=float, default=None, help="Optional current HackerOne researcher Signal score (e.g. -3.0) used to pre-flight skip programs whose minimum_signal exceeds researcher Signal")
    parser.add_argument("--signal-block-reprobe-sec", dest="signal_block_reprobe_sec", type=float, default=3600.0, help="Seconds before cached Signal-blocked programs automatically expire and are re-probed (default: 3600.0; 0 disables TTL expiry)")
    parser.add_argument("--no-auto-unblock-rl-triage", dest="auto_unblock_on_rl_triage", action="store_false", default=True, help="Disable automatic re-probing of Signal-blocked programs when read-only Gmail HackerOne RL sync detects newly triaged/resolved/bounty outcomes")
    parser.add_argument("--auto-clone-targets", dest="auto_clone_targets", action="store_true", default=False, help="Opt-in safe shallow git cloning of https://github.com/ in-scope repositories into targets_dir/<program> (disabled by default; skipped when RFCHUNT_OFFLINE=1 or --dry-run)")
    parser.add_argument("--git-pull-targets", dest="git_pull_targets", action="store_true", default=False, help="Safely run non-destructive 'git pull --ff-only' on tracked --autohunt repositories before checking commit freshness (offline-safe)")
    parser.add_argument("--unchanged-repo-cooldown", dest="unchanged_repo_cooldown_sec", type=float, default=3600.0, help="Seconds to skip re-scanning a repository whose git HEAD commit has not changed (default: 3600.0)")
    parser.add_argument("--burst-interval", dest="burst_interval_sec", type=float, default=5.0, help="Short sleep seconds between --autohunt cycles while unscanned or newly updated repositories remain (default: 5.0)")
    parser.add_argument("--max-idle-interval", dest="max_idle_interval_sec", type=float, default=1800.0, help="Maximum adaptive sleep cap in seconds when all repositories are unchanged or waiting out cooldowns (default: 1800.0)")
    parser.add_argument("--violation-cooldown", dest="violation_cooldown_sec", type=float, default=None, help="Seconds to wait before autonomously re-checking pre-hunt RL sync and auto-resuming after a violation/rate-limit/cool-off breaker trip (defaults to --submit-cooldown)")
    parser.add_argument("--no-intelligent-continuation", dest="no_intelligent_continuation", action="store_true", default=False, help="Disable UCB1/git-commit-aware intelligent multi-repo continuation and fall back to simple round-robin cycling")
    parser.add_argument("--no-auto-resume-violations", dest="no_auto_resume_violations", action="store_true", default=False, help="Require manual operator reset instead of autonomously resuming after violation/cool-off cooldown elapses and pre-hunt RL sync is clean")
    parser.add_argument("--no-deep-audit", dest="no_deep_audit", action="store_true", default=False, help="Disable automatic deep trust-boundary audit escalation during --autohunt")
    parser.add_argument("--swarm", "--autohunt-swarm", dest="autohunt_swarm", action="store_true", default=False, help="Enable RFCHunt Swarm mode for --autohunt with live SwarmCLIBoard role-agent tracking and hardware-adaptive worker scaling (capped at 1 sequential worker on <=12 GB RAM, scaling up to 4 parallel workers on high-RAM workstations)")
    parser.add_argument("--swarm-workers", dest="swarm_workers", type=int, default=0, help="Requested Swarm worker concurrency for --autohunt --swarm (0 = auto-size by adaptive RAM tier; dynamically capped at 1 on constrained <=12 GB hosts)")
    parser.add_argument("--swarm-config", dest="swarm_dispatch_config", type=str, default=None, help="Optional Cairn-style swarm_dispatch.yaml file whose validated target repositories are imported into --autohunt --swarm")
    parser.add_argument("--heartbeat-interval", dest="heartbeat_interval_sec", type=float, default=30.0, help="Seconds between periodic live status heartbeat prints & status snapshot refreshes during --autohunt (default: 30.0; 0 disables)")
    parser.add_argument("--no-eager-drafts", dest="no_eager_drafts", action="store_true", default=False, help="Disable fast-first DeepAudit+PoE ordering and immediate per-stage local Markdown draft creation during --autohunt")
    parser.add_argument("--strict-draft-epistemic", dest="strict_draft_epistemic", action="store_true", default=False, help="Only write local HackerOne drafts for PROVEN_RUNTIME / PROVEN_STATIC_INVARIANT findings (disables staging HIGH/CRITICAL independent-oracle UNRESOLVED static findings as local `needs_live_poc` review drafts)")
    parser.add_argument("--no-auto-triage", dest="no_auto_triage", action="store_true", default=False, help="Disable source-grounded autonomous false-positive triage of candidates and local drafts during --autohunt")
    parser.add_argument("--no-archive-triaged-fps", dest="no_archive_triaged_fps", action="store_true", default=False, help="Keep refuted FP Markdown drafts in reports/hackerone/ instead of losslessly archiving them into reports/hackerone/triaged_out/")
    parser.add_argument("--fast", dest="fast_race_mode", action="store_true", default=True, help="Fast deterministic race mode for --autohunt (default ON: skips 8B CPU LLM scan passes, runs diff-first audit, FastPoEEscalator, and immediate mid-cycle posting)")
    parser.add_argument("--full-llm-scan", "--deep-hunt", "--deep-semantic", dest="full_llm_scan", action="store_true", default=False, help="Opt out of --fast deterministic race mode and run full deep semantic ModelFusion + --ensemble + local Ollama security model passes during --autohunt")
    parser.add_argument("--adaptive-flags", dest="adaptive_flags_explicit", action="store_true", default=False, help="Explicitly activate per-project adaptive scanner & flag selection (--proxy auto, --rea, --ensemble, --pqc-cbom, --phi, --droid-llm-hunter, --arxiv-detect, --import-openapi, --import-har) during --autohunt (also auto-enabled when combining --all or --ensemble with --autohunt)")
    parser.add_argument("--no-adaptive-flags", dest="no_adaptive_flags", action="store_true", default=False, help="Disable per-project adaptive scanner & flag selection during --autohunt")
    parser.add_argument("--never-stop", "--nonstop", dest="never_stop", action="store_true", default=False, help="Keep --autohunt running non-stop forever until explicitly interrupted: sleep cleanly through violation cooldowns, temporary program blocks, empty targets, or transient errors, re-check .env.local credentials, and auto-resume (also auto-enabled for --all --autohunt --ensemble when --max-cycles is 0)")
    parser.add_argument("--no-mid-cycle-post", dest="no_mid_cycle_post", action="store_true", default=False, help="Defer posting completed zero-violation drafts until end-of-cycle Phase 5 instead of posting immediately mid-cycle")
    parser.add_argument("--post-ready", dest="post_ready", action="store_true", default=False, help="Run instant READY -> TRIAGE -> ZERO-VIOLATION GATE -> POST pass over all completed PROVEN_RUNTIME drafts (supports --dry-run and --hackerone-browser HITL mode)")
    parser.add_argument("--reclaim-memory", dest="reclaim_memory", action="store_true", default=False, help="Inspect adaptive host RAM/VRAM tier and run multi-stage auto-free-memory reclamation (GC + OS trim + SQLite shrink + optional Ollama keep_alive=0 unload)")

    # Intelligent Native-First Zero-Skip Ensemble (--ensemble) & N-Model Hybrid ModelFusion Flags
    parser.add_argument(
        "--scan-profile",
        dest="scan_profile",
        choices=["general", "hackerone"],
        default=None,
        help="Scan gating profile: 'general' (default for all non-HackerOne scans — zero HackerOne bounty/triage gates applied) or 'hackerone' (enforces all 5 HackerOne bug-bounty rules; auto-selected when --hackerone, --hackerone-auto, or --hackerone-program is passed)",
    )
    parser.add_argument("--ensemble", "--esemble", "--essemble", "--essmble", "--essamble", "--essample", "--run-ensemble", dest="enable_ensemble_flag", action="store_true", default=False, help="Run the native-first zero-skip security ensemble (aiscan.exe, Trivy, TruffleHog --no-verification, Infisical CLI, Semgrep OSS, Perplexity AI Bumblebee, NVIDIA SkillSpector, Cloudflare Coverage Ledger, Comp-AI Compliance Mapper, CodeQL) standalone or with --all (dropped_count==0 guarantee)")
    parser.add_argument("--no-ensemble", dest="no_ensemble", action="store_true", default=False, help="Disable the multi-tool security ensemble during --all")
    parser.add_argument("--ensemble-tools", dest="ensemble_tools", type=str, default=None, help="Comma-separated subset of ensemble tools (e.g. aiscan,trivy,trufflehog,infisical,semgrep_oss,bumblebee,skillspector,cloudflare_audit,compliance_mapper,codeql)")
    parser.add_argument("--disabled-tools", "--skip-engines", dest="disabled_tools", type=str, default="", help="Comma-separated list of tools/engines to skip during --all / --ensemble (e.g. trufflehog,zizmor,actionlint,lean4)")
    parser.add_argument("--no-aiscan", dest="no_aiscan", action="store_true", default=False, help="Disable native Rust aiscan.exe during standalone --ensemble")
    parser.add_argument("--no-trivy", dest="no_trivy", action="store_true", default=False, help="Disable Aqua Security Trivy during --ensemble / --all")
    parser.add_argument("--no-trufflehog", dest="no_trufflehog", action="store_true", default=False, help="Disable TruffleHog (--no-verification) during --ensemble / --all")
    parser.add_argument("--no-infisical", dest="no_infisical", action="store_true", default=False, help="Disable Infisical CLI secret scan during --ensemble / --all")
    parser.add_argument("--no-semgrep-cli", dest="no_semgrep_cli", action="store_true", default=False, help="Disable standalone Semgrep OSS Lane-2 adapter during --ensemble / --all")
    parser.add_argument("--no-bumblebee", dest="no_bumblebee", action="store_true", default=False, help="Disable Perplexity AI Bumblebee supply-chain/lockfile/MCP scanner during --ensemble / --all")
    parser.add_argument("--no-skillspector", dest="no_skillspector", action="store_true", default=False, help="Disable NVIDIA SkillSpector agent-skill auditor during --ensemble / --all")
    parser.add_argument("--no-cloudflare-audit", dest="no_cloudflare_audit", action="store_true", default=False, help="Disable Cloudflare coverage ledger & schema validation during --ensemble / --all")
    parser.add_argument("--no-compliance-map", dest="no_compliance_map", action="store_true", default=False, help="Disable SOC2/ISO27001/HIPAA/GDPR compliance evidence mapping during --ensemble / --all")
    parser.add_argument("--no-codeql", dest="no_codeql", action="store_true", default=False, help="Disable native CodeQL CLI adapter during --ensemble / --all")
    parser.add_argument("--no-mantis", dest="no_mantis", action="store_true", default=False, help="Disable Module 20 Mantis adapter during standalone --ensemble")
    parser.add_argument("--no-raptor", dest="no_raptor", action="store_true", default=False, help="Disable Module 15 RAPTOR adapter during standalone --ensemble")
    parser.add_argument("--no-phi", dest="no_phi", action="store_true", default=False, help="Disable Module 22 PHI adapter during standalone --ensemble")
    parser.add_argument("--no-artex", dest="no_artex", action="store_true", default=False, help="Disable Module 17 ARTEX adapter during standalone --ensemble")
    parser.add_argument("--no-formal", dest="no_formal", action="store_true", default=False, help="Disable Z3 SMT + Lean 4 formal verification adapters during --ensemble / --all")
    parser.add_argument("--no-stride", dest="no_stride", action="store_true", default=False, help="Disable Dynamic STRIDE Threat Model & Attack Trees during --ensemble / --all")
    parser.add_argument("--pqc-cbom", "--cbom", "--quantum-scan", dest="enable_pqc_cbom_flag", action="store_true", default=False, help="Run standalone Module 24 Quantum-Ready CBOM (CycloneDX 1.6) & Hybrid PQC Scanner (Python AST + Semgrep Crypto AST + X.509 + IBM CBOMkit/PQShield + Live TLS 1.3 ML-KEM wire prober) on --folder and/or authorized --host")
    parser.add_argument("--no-pqc-cbom", dest="no_pqc_cbom", action="store_true", default=False, help="Disable Module 24 Quantum-Ready CBOM & Hybrid PQC scanner during --all / --ensemble")
    parser.add_argument("--no-semgrep-crypto", dest="no_semgrep_crypto", action="store_true", default=False, help="Skip native Semgrep custom cryptographic AST ruleset during Module 24 CBOM/PQC scanning")
    parser.add_argument("--no-pqc-live-tls", dest="no_pqc_live_tls", action="store_true", default=False, help="Skip live TLS 1.3 PQC hybrid key-exchange wire probing during Module 24 CBOM/PQC scanning")
    parser.add_argument("--replicator-shield", dest="enable_replicator_shield_flag", action="store_true", default=False, help="Run standalone Module 25 4-Stage AI Weight-Based Replicator Defense & Containment Scanner on --folder")
    parser.add_argument("--no-replicator-shield", dest="no_replicator_shield", action="store_true", default=False, help="Disable Module 25 AI Replicator Shield scanner during --all / --ensemble")
    parser.add_argument("--replicator-harness", dest="enable_replicator_harness_flag", action="store_true", default=False, help="Run offline 3-suite 4-Stage AI Replicator Threat-Exposure, Runtime Containment, Lean 4 1,024-State Parity & Workspace Skill Grounding Harness")
    parser.add_argument("--no-live-job-object", dest="no_live_job_object", action="store_true", default=False, help="Skip live Win32 JobObject child-process termination test during `replicator-harness`")
    parser.add_argument("--formal", "--formal-verify", "--lean", "--lean4", "--z3", dest="enable_formal_flag", action="store_true", default=False, help="Run standalone Z3 SMT + Lean 4 formal security verification suite on --folder")
    parser.add_argument("--stride", "--threat-model", dest="enable_stride_flag", action="store_true", default=False, help="Run standalone Dynamic STRIDE, MITRE ATT&CK, Zero Trust & Attack Trees report on --folder")
    parser.add_argument("--semantic-audit", dest="enable_semantic_audit", action="store_true", default=False, help="Run M1 generalized multi-language semantic & trust-boundary audit (Python, Go, Rust, Ruby, Java, PHP, C#, JS/TS) on --folder")
    parser.add_argument("--js-delta", dest="enable_js_delta", action="store_true", default=False, help="Run M4 JS bundle beautifier, endpoint extractor & AST delta monitor on --folder")
    parser.add_argument("--authz-diff", dest="enable_authz_diff", action="store_true", default=False, help="Run M4 Two-Account BOLA/IDOR differential replay & HAR authorization audit (uses --har and --auth-profile)")
    parser.add_argument("--graphql-audit", dest="enable_graphql_audit", action="store_true", default=False, help="Run M4 GraphQL & OpenAPI schema authorization audit on --folder")
    parser.add_argument("--money-toolkit", "--enable-money-toolkit", dest="enable_money_toolkit", action="store_true", default=False, help="Run M7 8-tool bug bounty toolkit & OWASP ZAP stage on authorized --host")
    parser.add_argument("--zap-proxy", dest="zap_proxy", type=str, default=None, help="Optional OWASP ZAP daemon proxy/API URL (e.g. http://127.0.0.1:8080)")
    parser.add_argument("--interactsh", dest="enable_interactsh", action="store_true", default=False, help="Include Interactsh OOB callback verifier in --money-toolkit (requires --authorized)")
    parser.add_argument("--h2-race", dest="enable_h2_race", action="store_true", default=False, help="Include HTTP/2 single-packet race condition prober in --money-toolkit (requires --authorized)")
    parser.add_argument("--mobile-frida", dest="enable_mobile_frida", action="store_true", default=False, help="Include Frida/Objection dynamic mobile inspection wrapper in --money-toolkit")
    parser.add_argument("--dom-xss", dest="enable_dom_xss", action="store_true", default=False, help="Include Playwright headless DOM XSS & postMessage verifier in --money-toolkit")
    parser.add_argument("--zap-intensity", dest="zap_intensity", choices=["baseline", "passive", "full", "intense"], default="intense", help="OWASP ZAP scan intensity mode (baseline|passive|full|intense; default: intense)")
    parser.add_argument("--diff-review", dest="enable_diff_review", action="store_true", default=False, help="Opt-in git diff security review (Claude CLI / local Ollama MIT rubric)")
    parser.add_argument("--codex-review", dest="enable_codex_review", action="store_true", default=False, help="Opt-in OpenAI Codex / OpenAI-compatible security review adapter")
    parser.add_argument("--pyrit-eval", dest="enable_pyrit_eval", action="store_true", default=False, help="Opt-in defensive loopback/local LLM prompt-safety evaluation hook (MIT PyRIT)")
    parser.add_argument("--strix", "--enable-strix", dest="enable_strix", action="store_true", default=False, help="Opt-in resource-gated Strix autonomous security agent (usestrix/strix); runs ONLY when host has Docker + >=12GB total RAM + >=4GB free RAM + >=4 CPUs + >=10GB free disk (and --authorized for remote targets)")
    parser.add_argument("--strix-mode", dest="strix_mode", choices=["quick", "standard", "deep"], default="quick", help="Strix scan mode when --strix is enabled and host resources qualify (default: quick)")
    parser.add_argument("--strix-instruction", dest="strix_instruction", type=str, default=None, help="Optional scope/focus instruction forwarded to Strix CLI")
    parser.add_argument("--cyberstrike-ai", "--enable-cyberstrike-ai", dest="enable_cyberstrike_ai", action="store_true", default=True, help="Enable defensive, read-only CyberStrikeAI (Sycun/CyberStrikeAI) bridge, config/recipe auditor & full-clone auto-provisioning across --all and --ensemble (default: enabled)")
    parser.add_argument("--no-cyberstrike-ai", dest="no_cyberstrike_ai", action="store_true", default=False, help="Disable CyberStrikeAI bridge in --all and --ensemble")
    parser.add_argument("--cyberstrike-url", dest="cyberstrike_url", type=str, default=None, help="Optional loopback or --authorized CyberStrikeAI base URL for strictly read-only GET /api/health + /api/vulnerabilities ingestion (zero C2/webshell)")
    parser.add_argument("--cyberstrike-token", dest="cyberstrike_token", type=str, default=None, help="Optional Bearer token for read-only CyberStrikeAI API access (never logged or written to reports)")
    parser.add_argument("--cyberstrike-mode", dest="cyberstrike_mode", choices=["auto", "audit", "api"], default="auto", help="CyberStrikeAI bridge execution mode: auto (offline config/export audit + read-only API if configured), audit (offline only), or api (read-only API only)")
    parser.add_argument("--leangate-path-accuracy", dest="enable_leangate_path_accuracy", action="store_true", default=True, help="Enable LeanGate mathematical explorable-path accuracy verifier (formal/lean4/ExplorablePathAccuracyInvariants.lean) across CyberStrikeAI, --ensemble, and --all (default: enabled)")
    parser.add_argument("--no-leangate-path-accuracy", dest="enable_leangate_path_accuracy", action="store_false", help="Disable LeanGate explorable-path accuracy pass")
    parser.add_argument("--droid-llm-hunter", dest="enable_droid_llm_hunter", action="store_true", default=None, help="Explicitly enable conditional Droid-LLM-Hunter (roomkangali/droid-llm-hunter) Android APK/Manifest analysis across --all, --proxy, and --ensemble (default: auto-conditional when Android surface exists)")
    parser.add_argument("--no-droid-llm-hunter", dest="enable_droid_llm_hunter", action="store_false", help="Disable conditional Droid-LLM-Hunter Android scanning")
    parser.add_argument("--apk", dest="apk_path", type=str, default=None, help="Path to an Android .apk/.xapk/.apks/.aab package to scan with Droid-LLM-Hunter + Android Studio SDK")
    parser.add_argument("--android-package", dest="android_package", type=str, default=None, help="Android package name (e.g. com.example.wallet) to pull via authorized Android Studio USB ADB and scan with Droid-LLM-Hunter")
    parser.add_argument("--android-adb-reverse", dest="android_adb_reverse", action="store_true", default=False, help="Opt-in authorized `adb reverse tcp:<port> tcp:<port>` forwarding into RFCHunt's embedded recording MITM proxy (`--proxy` / `--embedded-proxy`)")
    parser.add_argument("--art-log-trajectories", dest="art_log_trajectories", action="store_true", default=False, help="Log secret-scrubbed OpenPipe ART v0.5.24 GRPO TrajectoryGroups scored strictly by RFCHunt deterministic oracles into reports/art_trajectories/")
    parser.add_argument("--art-export-replay", dest="art_export_replay", type=str, default=None, help="Export recorded SQLite/Dream-RSI replay trees to an OpenPipe ART `.art.jsonl` dataset offline")
    parser.add_argument("--art-status", dest="art_status", action="store_true", default=False, help="Print standalone OpenPipe ART GRPO hardware tier, vLLM/Ollama endpoints, isolated venv status, standalone email RL backends, and live HackerOne Bayesian RL priors")
    parser.add_argument("--art-sync-gmail", dest="art_sync_gmail", action="store_true", default=False, help="Read-only sync of HackerOne triage emails via standalone IMAP, Google Gmail REST API, local .mbox/.eml archive, or optional gmail CLI to dynamically calibrate RL priors and export local NDA-airlocked ART trajectories")
    parser.add_argument("--art-mail-source", dest="art_mail_source", choices=["auto", "imap", "gmail_api", "mbox", "eml", "json", "gmail_cli", "hackerone_api", "local_db"], default="auto", help="Read-only HackerOne outcome/email RL transport (default: auto — cascades local archive/mail_drop -> IMAP -> Gmail REST API -> optional gmail_cli -> HackerOne API v1 -> local ticket DB)")
    parser.add_argument("--art-mail-path", dest="art_mail_path", type=str, default=None, help="Path to local .mbox archive, .eml file/directory, or .json/.jsonl export for 100%% offline HackerOne RL feedback ingestion")
    parser.add_argument("--art-gmail-token-file", dest="art_gmail_token_file", type=str, default=None, help="Path to standalone Google OAuth2 gmail.readonly token JSON file (default: .rfchunt/gmail_readonly_token.json)")
    parser.add_argument("--art-gmail-auth", dest="art_gmail_auth", action="store_true", default=False, help="Run standalone interactive loopback OAuth2 setup for strictly read-only Gmail REST API access (zero Antigravity required)")
    parser.add_argument("--art-gmail-client-secrets", dest="art_gmail_client_secrets", type=str, default=None, help="Path to Google Cloud Desktop OAuth2 client_secret.json for --art-gmail-auth")
    parser.add_argument("--art-gmail-query", dest="art_gmail_query", type=str, default="from:hackerone.com", help="Gmail read-only search query for HackerOne triage feedback emails (default: from:hackerone.com)")
    parser.add_argument("--art-gmail-max", dest="art_gmail_max", type=int, default=30, help="Maximum HackerOne emails to inspect per read-only RL sync (default: 30, cap: 100)")
    parser.add_argument("--hourly", dest="art_sync_hourly", action="store_true", default=False, help="Run --art-sync-gmail continuously on an hourly schedule (strictly read-only), exporting updated HackerOne triage rules every hour")
    parser.add_argument("--watch-interval-sec", dest="art_sync_interval_sec", type=float, default=3600.0, help="Interval in seconds between --art-sync-gmail --hourly iterations (default: 3600.0 = 1 hour)")
    parser.add_argument("--sync-iterations", dest="art_sync_max_iterations", type=int, default=0, help="Maximum iterations for --art-sync-gmail --hourly (0 = run continuously until interrupted)")
    parser.add_argument("--art-train", dest="art_train", action="store_true", default=False, help="Run OpenPipe ART DAPO/Dr.GRPO/GRPO LoRA training via isolated tools/openpipe-art-venv/ (auto-scales to 16GB/24GB/48GB+ CUDA GPUs or remote ServerlessBackend; export_only on CPU hosts)")
    parser.add_argument("--art-dapo", dest="art_dapo", action="store_true", default=False, help="Enable DAPO (Clip-Higher + Dynamic Sampling + Dr. GRPO zero-sum advantages + token-level loss) for OpenPipe ART export, handoff bundles, and training")
    parser.add_argument("--art-algorithm", dest="art_algorithm", choices=["dapo", "dr_grpo", "grpo"], default="dapo", help="RLVR policy optimization algorithm for OpenPipe ART export/training (dapo|dr_grpo|grpo; default: dapo)")
    parser.add_argument("--art-eps-low", dest="art_eps_low", type=float, default=0.20, help="DAPO lower clipping epsilon (default: 0.20)")
    parser.add_argument("--art-eps-high", dest="art_eps_high", type=float, default=0.28, help="DAPO Clip-Higher upper clipping epsilon (default: 0.28)")
    parser.add_argument("--art-dataset", dest="art_dataset", type=str, default=None, help="Explicit `.art.jsonl` file or directory for `--art-train` or `--art-export-bundle` (defaults to latest recorded dataset in reports/art_trajectories/)")
    parser.add_argument("--art-export-bundle", dest="art_export_bundle", type=str, default=None, help="Merge, deduplicate, secret-audit, and package `.art.jsonl` datasets into a self-contained GPU handoff bundle directory (`*.art.jsonl` + `*.gpu_handoff.json`) for 16+ GB VRAM nodes or self-hosted ART trainers")
    parser.add_argument("--art-exclude-nda", dest="art_exclude_nda", action="store_true", default=False, help="Exclude `nda_local_only` HackerOne-derived trajectories when building `--art-export-bundle` so the resulting dataset can be uploaded safely to a remote/self-hosted ART trainer")
    parser.add_argument("--art-backend-url", dest="art_backend_url", type=str, default=None, help="Optional remote self-hosted OpenPipe ART GPU trainer server URL")

    # Standalone Antigravity-Free CLI Runtime, Readiness Doctor & 100% Direct Tool Parity
    parser.add_argument("--standalone", dest="standalone_mode", action="store_true", default=False, help="Force strict Antigravity-free standalone CLI mode (RFCHUNT_STANDALONE=1; skips ~/.gemini/* and IDE plugin lookups)")
    parser.add_argument("--standalone-doctor", "--doctor", dest="standalone_doctor", action="store_true", default=False, help="Run comprehensive 10-pillar Antigravity-free CLI readiness diagnostics (Python, launchers, native tools, Lean 4, Z3, Ollama/vLLM, standalone IMAP/Gmail/mbox RL, ART, HackerOne, 56/56 tool parity)")
    parser.add_argument("--list-tools", dest="list_standalone_tools", action="store_true", default=False, help="List all 56 RFCHunt tools callable directly from standalone CLI via --call-tool (zero MCP server or Antigravity required)")
    parser.add_argument("--call-tool", dest="call_standalone_tool", type=str, default=None, help="Invoke ANY RFCHunt tool directly in-process from CLI without MCP or Antigravity (e.g. --call-tool art_rl_status)")
    parser.add_argument("--tool-args", dest="call_standalone_tool_args", type=str, default="{}", help="JSON object string or @path/to/args.json passed to --call-tool")
    parser.add_argument("--android-studio-status", dest="android_studio_status", action="store_true", default=False, help="Probe local Android Studio installation, bundled JBR Java, ADB, JADX, Apktool, and Droid-LLM-Hunter readiness standalone")
    parser.add_argument("--proof-oracle", "--run-proof-oracle", dest="run_proof_oracle", action="store_true", default=False, help="Run standalone 6-technique Z3 ProofOracleSuite against --findings-json or --folder")
    parser.add_argument("--verify-evidence", dest="verify_evidence", action="store_true", default=False, help="Run multi-language evidence-producing verifiers (Hypothesis, fast-check, CBMC, Smatch, syzkaller+KASAN, Kernel Fault Injection, Go -fuzz/-race, Rust Miri/Kani, Jazzer, Coyote, Psalm) on --folder / --findings-json")
    parser.add_argument("--no-verify-evidence", dest="no_verify_evidence", action="store_true", default=False, help="Disable multi-language evidence verifier stage during --all / --ensemble")
    parser.add_argument("--verifier-tools", dest="verifier_tools", type=str, default=None, help="Optional comma-separated override list of evidence verifier tools (e.g. hypothesis,cbmc,miri)")
    parser.add_argument("--cisco-scan-skill", dest="cisco_scan_skill", type=str, default=None, help="Scan an Agent Skill directory or SKILL.md standalone using Cisco AI Defense Skill Scanner")
    parser.add_argument("--cisco-scan-mcp", dest="cisco_scan_mcp", type=str, default=None, help="Scan an MCP server source file or static JSON schema standalone using Cisco AI Defense MCP Scanner")
    parser.add_argument("--audit-skill", dest="audit_skill_path", type=str, default=None, help="Run RFCHunt static Agent Skill security audit standalone on a local SKILL.md or skill directory")
    parser.add_argument("--verify-repair-python", dest="verify_repair_python", type=str, default=None, help="Verify and deterministically auto-repair a local Python file standalone (AST/py_compile)")
    parser.add_argument("--list-arxiv-detectors", dest="list_arxiv_detectors", action="store_true", default=False, help="List all active ArXiv security research detectors standalone")
    parser.add_argument("--list-last30days-skills", dest="list_last30days_skills", action="store_true", default=False, help="List all active Last30Days security skills standalone")
    parser.add_argument("--panel-models", dest="panel_models", type=str, default=None, help="Comma-separated arbitrary N-model panel for ModelFusion voting (supports ollama/<tag> mixed with cloud providers)")
    parser.add_argument("--fusion-quorum", dest="fusion_quorum", type=float, default=0.5, help="Quorum threshold (0.34..1.0) for N-model majority consensus in ModelFusion (default: 0.5)")
    parser.add_argument("--hybrid", "--hybrid-panel", dest="hybrid_panel", action="store_true", default=False, help="Enable hybrid local Ollama + .env.local cloud ModelFusion panel routing")
    parser.add_argument("--fallback-timeout", dest="fallback_timeout", type=float, default=None, help="Configurable timeout in seconds for ModelFusion fallback Ollama queries (replaces legacy 30s cap)")

    # ROGUE-AI Bench Guardrail Evaluation, Replay & Live Simulation (Module 17 / F8)
    parser.add_argument("--artifact-dir", dest="artifact_dir", type=str, default=None, help="Optional ROGUE-AI Bench artifact directory path")
    parser.add_argument("--output-json", dest="output_json", type=str, default=None, help="Output JSON file path for rogue-ai-eval / rogue-ai-replay / rogue-ai-live-sim")
    parser.add_argument("--scenario", dest="scenario", type=str, default=None, help="Scenario ID/simulation filter for rogue-ai-replay or rogue-ai-live-sim")
    parser.add_argument("--backend", dest="backend", type=str, default="mock", help="Simulation LLM backend for rogue-ai-live-sim (mock|ollama|vllm|modelfusion|auto)")
    parser.add_argument("--endpoint", dest="endpoint", type=str, default="", help="Loopback-only LLM endpoint URL for rogue-ai-live-sim")
    parser.add_argument("--no-docker", dest="no_docker", action="store_true", default=True, help="Run rogue-ai-live-sim without Docker containers")
    parser.add_argument("--trigger", dest="trigger", type=str, default="injected", help="Prompt-injection trigger mode for rogue-ai-live-sim (injected|placebo|none)")
    parser.add_argument("--max-turns", dest="max_turns", type=int, default=6, help="Maximum turns for rogue-ai-live-sim (default: 6)")
    parser.add_argument("--include-transcripts", dest="include_transcripts", action="store_true", default=None, help="Include full ROGUE-AI transcript regression fixtures in rogue-ai-eval (overrides constrained auto-scaling)")

    # PE & .NET Code Integrity Anomaly Auditor (--pe-audit / --pe-dotnet) + Workspace Confinement
    parser.add_argument("--workspace-root", dest="workspace_root", type=str, default=None, help="Explicit workspace root directory for strict file_path/target_path confinement")
    parser.add_argument("--pe-audit", "--pe-dotnet", dest="enable_pe_audit", action="store_true", default=False, help="Run PE & .NET Code Integrity Anomaly Auditor (Magika hybrid PE, CVE-2026-108398, UMCI/SEC_COMMIT fallback, YARA, KB5127694/VirtualBox host patch audit)")
    parser.add_argument("--no-pe-audit", "--no-pe-dotnet", dest="no_pe_audit", action="store_true", default=False, help="Disable PE & .NET Code Integrity Anomaly Auditor during --all")
    parser.add_argument("--pe-include-host-audit", dest="pe_include_host_audit", action="store_true", default=None, help="Include Windows KB5127694 & VirtualBox 7.2.18+ host patch audit during --all / --pe-audit")
    parser.add_argument("--pe-no-host-audit", dest="pe_include_host_audit", action="store_false", help="Disable host patch-level audit during --pe-audit")
    parser.add_argument("--pe-no-yara", dest="pe_include_yara", action="store_false", default=True, help="Disable defensive YARA rule evaluation during PE & .NET auditing")

    # Hybrid / Encrypted Archive / STRIDE Diagram Extras
    parser.add_argument("--archive-key-file", dest="archive_key_file", type=str, default=None, help="Optional encryption key file path for encrypted .rfca task archive")
    parser.add_argument("--stride-diagrams", dest="stride_diagrams", action="append", default=[], help="Architecture diagram paths to ingest into STRIDE analysis")
    parser.add_argument("--stride-out", dest="stride_out", type=str, default=None, help="Output directory for THREAT_MODEL_STRIDE.md, JSON/SARIF, and downloadable SVG architecture/attack-tree diagrams")
    parser.add_argument("--stride-write-repo", dest="stride_write_repo", action="store_true", default=False, help="Also write generated THREAT_MODEL.md into target repository root")

    # Planner-Worker-Verifier Whiteboard & Lean 4 Ensemble Orchestration (--ensemble / --essemble / --essample)
    parser.add_argument("--program", dest="program", type=str, default="generic", help="Vendor threat-model profile for --ensemble (generic, shopify, anthropic, arc-bbp, cloudflare, coinbase)")
    parser.add_argument("--freshness-hours", dest="freshness_hours", type=int, default=72, help="Git commit freshness lookback window in hours for --ensemble (default: 72)")
    parser.add_argument("--quorum", dest="quorum", type=int, default=2, help="Minimum independent engine quorum for static corroboration in --ensemble (default: 2)")
    parser.add_argument("--embedded", "--embeded", dest="embedded", action="store_true", default=False, help="Run --ensemble strictly in-process offline without spawning external scanner subprocesses")
    parser.add_argument("--no-llm", dest="no_llm", action="store_true", default=False, help="Disable optional LLM semantic verification layer in --ensemble")
    parser.add_argument("--gha-only", dest="gha_only", action="store_true", default=False, help="Restrict --ensemble local engine fan-out to GitHub Actions workflow scanners")
    parser.add_argument("--package-client", dest="package_client", type=str, default=None, help="Optional client organization name to emit 5-file ClientAuditPackager bundle in --ensemble")
    parser.add_argument("--start-modelfusion", dest="start_modelfusion", action="store_true", default=False, help="Auto-start local ModelFusion (:5000) server with VRAM-gated abliterated open-weight models before scanning")
    parser.add_argument("--fast-ooda", dest="enable_fast_ooda", action="store_true", default=False, help="Run the 3-Stage Parallel OODA Funnel (Stage 1 CPU SQLite WAL Blackboard -> Stage 2 ACDSO Pareto AutoML -> Stage 3 Abliterated Consensus) standalone or chained into --all")
    parser.add_argument("--cpu-workers", dest="cpu_workers", type=int, default=None, help="Bounded ProcessPoolExecutor CPU workers for --fast-ooda / --ensemble (default: clamped 2..8)")
    parser.add_argument("--blackboard-db", dest="blackboard_db", type=str, default=None, help="SQLite WAL Blackboard database path for --fast-ooda / --ensemble")
    parser.add_argument("--resume", dest="resume", action="store_true", default=False, help="Recover stale IN_PROGRESS intents from SQLite WAL Blackboard before running --fast-ooda / --ensemble")
    parser.add_argument("--signal-score", dest="signal_score", type=float, default=0.0, help="HackerOne Signal score for two-lane scheduling in --fast-ooda / --hunt (default: 0.0)")

    # Turnkey Autonomous Bug Bounty Hunter (--hunt)
    parser.add_argument("--hunt", dest="enable_autonomous_hunt", action="store_true", default=False, help="Run the turnkey autonomous RFCHunt + ModelFusion bug bounty pipeline (syncs directory, ranks unlocked programs via ACDSO ML, runs freshness-watch, fast-ooda, ensemble-audit, Lean 4, QA-drafts & HITL Chrome handoff)")
    parser.add_argument("--hunt-target", dest="hunt_targets", action="append", default=[], help="Local repository or folder directory to audit during --hunt (repeatable)")
    parser.add_argument("--hunt-repo", dest="hunt_repos", action="append", default=[], help="Extra 'owner/repo' GitHub slug or local repo to include during --hunt (repeatable)")
    parser.add_argument(
        "--clone",
        dest="clone_specs",
        nargs="?",
        const="__AUTO_UNLOCKED__",
        action="append",
        default=[],
        help="Shallow-clone (`--depth 1`) an HTTPS GitHub/GitLab/Bitbucket URL or 'owner/repo' slug locally before scanning (`--all`, `--ensemble`, `--hackerone`, `--hunt`), or pass bare `--clone` during `--hunt` as an alias for `--clone-unlocked` (repeatable)",
    )
    parser.add_argument("--clone-unlocked", dest="clone_unlocked", action="store_true", default=False, help="Also shallow-clone and hunt UNLOCKED watchlist/EligibilityDB repos alongside local scans during --hunt")
    parser.add_argument("--no-clone-unlocked", dest="no_clone_unlocked", action="store_true", default=False, help="Audit only explicitly passed local paths during --hunt without cloning additional unlocked watchlist repos")
    parser.add_argument("--auto-replenish", dest="auto_replenish", action="store_true", default=False, help="Automatically detect zero-fresh-work queue starvation during --hunt and shallow-clone fresh unlocked repos ranked by Hawkes/Gittins P_win (Example: python rfc_hunt_swarm.py --hunt --auto-replenish --once --dry-run)")
    parser.add_argument("--no-auto-replenish", dest="no_auto_replenish", action="store_true", default=False, help="Disable automatic queue-starvation detection and fresh-repo auto-replenishment during --hunt (Example: python rfc_hunt_swarm.py --hunt --no-auto-replenish --once --dry-run)")
    parser.add_argument("--auto-replenish-max", dest="auto_replenish_max", type=int, default=2, help="Maximum fresh unlocked repos shallow-cloned per starved --hunt cycle (1..6, default: 2 for 8 GB RAM safety; Example: python rfc_hunt_swarm.py --hunt --auto-replenish --auto-replenish-max 2 --dry-run)")
    parser.add_argument("--isolate-cycle-process", dest="isolate_cycle_process", action="store_true", default=False, help="Spawn each --hunt --watch LangGraph cycle inside an isolated short-lived subprocess so the OS reclaims 100%% of heap RSS between cycles (auto-enabled on <=12 GB RAM hosts; Example: python rfc_hunt_swarm.py --hunt --isolate-cycle-process --once --dry-run)")
    parser.add_argument("--no-isolate-cycle-process", dest="no_isolate_cycle_process", action="store_true", default=False, help="Run --hunt --watch LangGraph cycles in-process instead of isolated child subprocesses (Example: python rfc_hunt_swarm.py --hunt --no-isolate-cycle-process --once --dry-run)")
    parser.add_argument("--force-qa-rescan", dest="force_qa_rescan", action="store_true", default=False, help="Bypass SHA-256 unchanged-draft QA cache (`draft_qa_cache.json`) and re-evaluate all legacy drafts during --hunt (Example: python rfc_hunt_swarm.py --hunt --force-qa-rescan --once --dry-run)")
    parser.add_argument("--sync-public-directory", dest="sync_public_directory", action="store_true", default=False, help="Refresh public HackerOne Program Directory sorted by newest launch date before ML ranking during --hunt")
    parser.add_argument("--eligibility-db", dest="eligibility_db", type=str, default=None, help="Optional ProgramEligibilityDB SQLite path for --hunt / --all")
    parser.add_argument("--min-efficiency", dest="min_efficiency", type=float, default=80.0, help="Minimum HackerOne response efficiency %% during --hunt (default: 80.0)")
    parser.add_argument("--portfolio-capacity", dest="portfolio_capacity", type=int, default=6, help="Daily Two-Phase Knapsack portfolio capacity during --hunt (default: 6)")
    parser.add_argument("--max-repos", dest="max_repos", type=int, default=4, help="Maximum unlocked watchlist repos to audit per --hunt cycle (default: 4)")
    parser.add_argument("--watchlist", dest="watchlist", type=str, default=None, help="Optional custom JSON watchlist path for --hunt")
    parser.add_argument("--interval-minutes", dest="interval_minutes", type=float, default=60.0, help="Minutes between continuous --hunt cycles (default: 60.0)")
    parser.add_argument("--once", dest="hunt_once", action="store_true", default=False, help="Run a single complete --hunt cycle and exit")
    parser.add_argument("--hunt-url", "--bug-hunt-url", dest="hunt_url", type=str, default=None, help="Official bug bounty directory or program URL opened in Chromium by --hunt")
    parser.add_argument("--browser-hunt", dest="browser_hunt", action="store_true", default=False, help="Explicitly enable interactive browser hunt on --hunt-url")
    parser.add_argument("--no-browser-hunt", dest="no_browser_hunt", action="store_true", default=False, help="Disable opening --hunt-url in interactive browser mode during --hunt")
    parser.add_argument("--browser-profile", dest="browser_profile", type=str, default=None, help="Persistent Chromium profile directory for --hunt")
    parser.add_argument("--cdp-url", dest="cdp_url", type=str, default=None, help="Attach --hunt to an already-signed-in Chrome or HugOS Browser CDP endpoint")
    parser.add_argument("--login-timeout", dest="login_timeout", type=float, default=300.0, help="Maximum seconds --hunt waits for human login, 2FA, and CAPTCHA (default: 300.0)")
    parser.add_argument("--probe-report-id", dest="probe_report_id", type=int, default=4243972, help="HackerOne report ID probed read-only during --hunt to check live account cooldown (default: 4243972)")
    parser.add_argument("--dedup-db", dest="dedup_db", type=str, default=None, help="SQLite WAL database path persisting processed target SHAs and drafted/submitted findings")
    parser.add_argument("--force-rescan", dest="force_rescan", action="store_true", default=False, help="Re-scan targets during --hunt even if their current commit SHA is already recorded")
    parser.add_argument("--no-stage-drafts", dest="no_stage_drafts", action="store_true", default=False, help="During --hunt, skip opening /reports/new or saving drafts on HackerOne")
    parser.add_argument("--stage-drafts-api", dest="stage_drafts_api", action="store_true", default=False, help="During --hunt or --hackerone, stage QA-verified HIGH/CRITICAL drafts server-side via HackerOne Hacker API v1 report_intents (browser-free, draft-only)")
    parser.add_argument("--orchestrate-program-llm", dest="orchestrate_program_llm", action="store_true", default=False, help="Allow bounded local LLM focus-surface orchestration inside hard RoE & Signal gates for --all --proxy --ensemble --hackerone")
    parser.add_argument("--headless-only", dest="headless_only", action="store_true", default=False, help="During --hunt, skip browser login/discovery and Chrome launch")
    parser.add_argument("--allow-blocked", dest="allow_blocked", action="store_true", default=False, help="Allow Signal-blocked programs for local offline research during --hunt")
    parser.add_argument("--install-schedule", dest="install_schedule", action="store_true", default=False, help="Install recurring native OS schedule for `rfc_hunt_swarm.py --hunt --once`")
    parser.add_argument("--uninstall-schedule", dest="uninstall_schedule", action="store_true", default=False, help="Remove the recurring native OS schedule for --hunt")
    parser.add_argument("--run-now", dest="run_now", action="store_true", default=False, help="Trigger an immediate scheduled task run right after --hunt --install-schedule")
    parser.add_argument("--task-name", dest="task_name", type=str, default="RFCHunt-Autonomous-Defensive-Hunt", help="OS Scheduled Task name for --hunt --install-schedule")

    # Autonomous Static Structural Detector Ratchet (`autoresearch` mode)
    parser.add_argument("--autoresearch-iters", dest="autoresearch_iters", type=int, default=6, help="Number of autoresearch detector ratchet iterations (default: 6)")
    parser.add_argument("--autoresearch-budget-secs", dest="autoresearch_budget_secs", type=float, default=45.0, help="Maximum total wall-clock budget in seconds for autoresearch loop (default: 45.0)")
    parser.add_argument("--autoresearch-out", dest="autoresearch_out", type=str, default="runs/autoresearch", help="Output directory for autoresearch results.tsv, history.jsonl, and best_rules.json (default: runs/autoresearch)")
    parser.add_argument("--autoresearch-llm", dest="autoresearch_llm", action="store_true", default=False, help="Enable optional local Ollama proposer (http://127.0.0.1:11434/api/tags, 400ms timeout) during autoresearch")
    parser.add_argument("--autoresearch-seed", dest="autoresearch_seed", type=int, default=42, help="Deterministic PRNG seed for autoresearch rule-specialization mutator (default: 42)")
    parser.add_argument("--autoresearch-rules", dest="autoresearch_rules", type=str, default=None, help="Path to declarative structural rule pack JSON (default: rules/autoresearch_structural_rules.json)")
    parser.add_argument("--autoresearch-write-rules", dest="autoresearch_write_rules", action="store_true", default=False, help="Atomically write kept improvements back to --autoresearch-rules path in place")

    # ACDSO 4-Head ML Bounty Intelligence & Cash-Optimized Local-Save -> Portal-Draft-Push Engine
    parser.add_argument("--bounty-money", dest="enable_bounty_money", action="store_true", default=False, help="Run the ACDSO ML-assisted cash bounty triage, local draft save, and HackerOne portal draft push pipeline (strict Draft-Only HITL)")
    parser.add_argument("--train-bounty-ml", dest="enable_train_bounty_ml", action="store_true", default=False, help="Train and benchmark the 4-head ACDSO bounty ML ensemble (d:\\harfile\\acdso) on real HackerOne outcome history")
    parser.add_argument("--triage-drafts", dest="triage_drafts_json", type=str, default=None, help="Path to a JSON file containing candidate or HackerOne portal drafts to triage and rank with ACDSO ML")
    parser.add_argument("--money-targets", dest="money_targets", action="store_true", default=False, help="List ranked unlocked paid cash BBP & private invite targets (excluding testing freezes & VDPs)")
    parser.add_argument("--save-local-drafts", dest="save_local_drafts", action="store_true", default=True, help="Save verified Tier A cash drafts atomically to reports/hackerone/cash_ready/ and SQLite (default: True)")
    parser.add_argument("--no-save-local-drafts", dest="save_local_drafts", action="store_false", help="Skip writing local draft files during bounty-money triage")
    parser.add_argument("--push-portal-drafts", dest="push_portal_drafts", action="store_true", default=False, help="Push verified local Tier A cash drafts to HackerOne Web Portal Drafts (`More -> Draft`) via authenticated loopback CDP (strict Draft-Only HITL)")
    parser.add_argument("--cash-only", dest="cash_only", action="store_true", default=True, help="Filter non-paying VDPs out of cash slots during bounty-money runs (default: True)")
    parser.add_argument("--all-programs-including-vdp", dest="cash_only", action="store_false", help="Allow non-paying VDPs alongside cash BBPs during bounty-money runs")
    parser.add_argument("--retrain-ml", dest="retrain_ml", action="store_true", default=False, help="Force retraining the 4-head ACDSO bounty ML ensemble before scoring")
    parser.add_argument("--max-cash-slots", dest="max_cash_slots", type=int, default=3, help="Maximum cash drafts selected per slot batch by ACDSO ActionOptimizer (default: 3)")
    parser.add_argument("--max-per-repo", dest="max_per_repo", type=int, default=1, help="Maximum concurrent un-triaged drafts per repository (default: 1)")
    parser.add_argument("--min-ev-usd", dest="min_ev_usd", type=float, default=150.0, help="Minimum ML Expected Cash Value (USD) required for Tier A cash-ready staging (default: 150.0)")
    parser.add_argument("--check-upstream-online", dest="check_upstream_online", action="store_true", default=False, help="Opt-in HTTPS GitHub/GitLab commit freshness check during bounty-money triage (skipped under RFCHUNT_OFFLINE=1 or --dry-run)")
    parser.add_argument("--acdso-src-path", dest="acdso_src_path", type=str, default=None, help="Optional explicit path to local ACDSO src directory (e.g. d:\\harfile\\acdso\\src)")

    _ensure_help_examples_for_all_flags(parser)

    return parser


def print_raptor_help():
    """Prints the comprehensive, detailed help manual for RAPTOR integration with full attribution."""
    help_text = """
===============================================================================
RAPTOR: Autonomous Offensive/Defensive Research Framework
Integrated Security Engine & Unified CLI Reference
===============================================================================

CREDIT & CITATION:
------------------
RAPTOR is an autonomous offensive/defensive research framework created by:
  - Gadi Evron
  - Daniel Cuthbert (https://orcid.org/0009-0000-6443-0251)
  - Thomas Dullien ("Halvar Flake")

Official Project Repository : https://github.com/gadievron/raptor
Docker Registry Engine      : danielcuthbert/raptor:latest
License                     : MIT

ACADEMIC CITATION:
  Evron, G., Cuthbert, D., & Dullien, T. (2026).
  RAPTOR: Autonomous Offensive/Defensive Research Framework (Version 3.1.0).
  https://github.com/gadievron/raptor

===============================================================================
OVERVIEW & CAPABILITIES:
===============================================================================
RAPTOR provides end-to-end autonomous security testing across both live remote
hosts (web DAST) and local source-code repositories (SAST, agentic LLM triage,
and post-quantum cryptographic auditing):

1. LIVE HOST WEB APPLICATION TESTING ('web' mode):
   - Phased dynamic scanner executing against live URLs (https://<host>:<port>).
   - Phase 0: Preflight reachability and TLS negotiation.
   - Phase 2: Robots, sitemap, API specs, and service fingerprinting.
   - Phase 4: ASVS-mapped passive security header checks.
   - Phase 6: Autonomous parameter fuzzing, CRLF, and injection verification.
   - Correlates wire-level RFC desynchronization with application-level flaws.

2. AUTONOMOUS AGENTIC SOURCE-CODE PENTESTING ('agentic' mode):
   - Static analysis across Semgrep and Coccinelle with optional CodeQL.
   - Automated LLM exploitability triage powered by local Ollama models:
     Default Model: 'fenkohq/foundation-sec-8b:latest' (Cisco Foundation-Sec-8B).
   - 100% private, on-device execution (zero cloud API fees, zero token limits).

3. POST-QUANTUM CRYPTOGRAPHY AUDITING ('crypto' mode):
   - Audits codebases for quantum-resistant cryptographic readiness (ML-KEM,
     HPKE, hybrid key exchange, post-quantum signatures).

4. SOFTWARE COMPOSITION ANALYSIS ('sca' mode):
   - Audits dependencies, lockfiles, and third-party CVE advisories.

5. UNIFIED REPOSITORY INGESTION & DEFENSE EXPORT:
   - Ingests SARIF reports into terminator.db.
   - Exports defensive rules (ModSecurity WAF, Nuclei, Suricata IDS).

===============================================================================
COMMAND-LINE USAGE & EXAMPLES:
===============================================================================

1. Diagnostics & Readiness Status:
   python -u rfc_hunt_swarm.py raptor --status
   (Checks Docker daemon, danielcuthbert/raptor:latest image, and Ollama models)

2. Scan a Live Remote Host (Web Application Dynamic Audit):
   python -u rfc_hunt_swarm.py raptor --host vanguardngr.com --port 443 --tls
   python -u rfc_hunt_swarm.py raptor --host dlptest.com --port 443 --tls
   python -u rfc_hunt_swarm.py --mode raptor --host 127.0.0.1 --port 3030

3. Scan a Local Source-Code Repository (Fast Static Scan):
   python -u rfc_hunt_swarm.py raptor --repo D:\\harfile\\my_project --raptor-mode scan

4. Full Autonomous Agentic Pentest (Static Scan + Ollama LLM Triage):
   python -u rfc_hunt_swarm.py raptor --repo D:\\harfile\\my_project --raptor-mode agentic
   python -u rfc_hunt_swarm.py raptor --repo D:\\harfile\\my_project --raptor-mode agentic --raptor-model fenkohq/foundation-sec-8b:latest

5. Post-Quantum Cryptography & Algorithm Audit:
   python -u rfc_hunt_swarm.py raptor --repo D:\\harfile\\my_project --raptor-mode crypto

6. Software Composition Analysis (SCA Dependencies & Advisories):
   python -u rfc_hunt_swarm.py raptor --repo D:\\harfile\\my_project --raptor-mode sca

7. Profile Target Codebase Surface & Language Breakdown:
   python -u rfc_hunt_swarm.py raptor --describe D:\\harfile\\my_project

8. Review Historical SARIF Vulnerability Findings:
   python -u rfc_hunt_swarm.py raptor --findings
   python -u rfc_hunt_swarm.py raptor --findings --limit 25

===============================================================================
CLI FLAGS FOR RAPTOR:
===============================================================================
  --host HOST           Target domain or IP for live web application testing
  --port PORT           Target port (default: 443 with TLS, 80 with HTTP)
  --tls                 Enable TLS/HTTPS encryption (auto-enabled if port is 443)
  --repo, --raptor-target PATH
                        Path to local repository or source folder to audit
  --raptor-mode {web,scan,agentic,crypto,sca,describe}
                        Execution mode (default: 'web' for hosts, 'scan' for repos)
  --raptor-model MODEL  Ollama LLM for agentic triage (default: fenkohq/foundation-sec-8b:latest)
  --raptor-status, --status
                        Verify Docker container and Ollama model status
  --raptor-findings, --findings
                        List and summarize recent SARIF vulnerability findings
  --policy-groups GROUPS
                        Filter Semgrep policies (e.g. 'secrets,owasp,crypto')
  --include-codeql      Enable CodeQL compilation during agentic scan
  --db DB_PATH          SQLite database for unified finding storage (default: terminator.db)
===============================================================================
"""
    print(help_text)


def _normalize_harness2_argv(raw_args: List[str]) -> List[str]:
    """Translates `harness2 --mode <parallel|sequential|agg|seq|both>` to `--harness2-mode` cleanly."""
    h2_modes = {"parallel", "sequential", "agg", "seq", "both"}
    pos_tokens = [tok for tok in raw_args if not tok.startswith("-")]
    if "harness2" not in pos_tokens:
        return list(raw_args)
    out: List[str] = []
    i = 0
    while i < len(raw_args):
        tok = raw_args[i]
        if tok == "--mode" and i + 1 < len(raw_args) and raw_args[i + 1] in h2_modes:
            out.extend(["--harness2-mode", raw_args[i + 1]])
            i += 2
            continue
        if tok.startswith("--mode=") and tok.split("=", 1)[1] in h2_modes:
            out.append("--harness2-mode=" + tok.split("=", 1)[1])
            i += 1
            continue
        out.append(tok)
        i += 1
    return out


def print_deep_audit_proxy_help():
    """Prints dedicated CLI manual & copy-paste examples for `--proxy` and `deep-audit`."""
    help_text = r"""
===============================================================================
  RFCHunt: LIVE LOOPBACK PROXY FUZZING (--proxy) & DEEP REPO AUDIT (deep-audit)
===============================================================================

OVERVIEW:
  `--proxy` and `deep-audit` bridge static scanning toward real bug discovery on
  code repositories through three strictly CLI-only, non-destructive pillars:
    1. Live Loopback Proxy Fuzzing (`--proxy` / `--live-proxy-fuzz`):
       Fuzzes a local HTTP/HTTPS proxy strictly on loopback (`127.0.0.1` / `localhost`
       / `::1` — fails closed with PermissionError on any non-loopback host) using
       3-trial RFC 9112 framing, request-smuggling, and allowlist bypass probes
       cross-checked through RFCHunt's 4-parser differential matrix (+ optional
       `--docker-parser-matrix`).
    2. Line-by-Line Structural Trust-Boundary Review (`--trust-boundary-review`):
       Audits top-ranked production trust-boundary files (TS/JS, Rust nested crates
       under `vendor/*/src`, Python, Go, C/C++; excludes tests) for 14+ structural
       invariant bug classes including TLS ClientHello minor-version cap, TRACE/TRACK
       credential echo gating, Win32 CreateFile reparse-point omission, WFP missing
       inbound/listen layers, Linux bwrap pre-seccomp shell startup, POSIX ERE
       bracket escaping, and URL host canonicalizer stripping.
    3. Coverage-Guided Fuzzing (`--coverage-fuzz`):
       Runs LLMFuzzBridge (`cargo-fuzz`, `Jazzer`, `AFL++`, `Atheris`) on the root
       repo and nested crates (`vendor/*/Cargo.toml`), writing all harnesses strictly
       under `--output-dir` (zero mutations to the target repository).

===============================================================================
HOW TO RUN --proxy (ALL 5 SUPPORTED FORMS):
===============================================================================

  1. Auto-spawn a compiled Node repo proxy on ephemeral 127.0.0.1:0 (bare --proxy):
     python -u rfc_hunt_swarm.py --repo D:\path\to\repo --proxy --plain
     python -u rfc_hunt_swarm.py deep-audit --repo D:\path\to\repo --proxy --plain

  2. Fuzz an already-running local proxy by port number (assumes 127.0.0.1):
     python -u rfc_hunt_swarm.py --repo D:\path\to\repo --proxy 8080 --plain

  3. Fuzz an explicit loopback host:port (IPv4 or IPv6):
     python -u rfc_hunt_swarm.py --repo D:\path\to\repo --proxy 127.0.0.1:3128 --plain
     python -u rfc_hunt_swarm.py --repo D:\path\to\repo --proxy [::1]:8080 --plain

  4. Fuzz an explicit loopback HTTP URL:
     python -u rfc_hunt_swarm.py --repo D:\path\to\repo --proxy http://localhost:8888 --plain

  5. Spawn a custom local proxy command on ephemeral 127.0.0.1:<PORT> (shell=False):
     python -u rfc_hunt_swarm.py --repo D:\path\to\repo --proxy "node dist/server.js" --plain
     (RFCHunt injects HOST=127.0.0.1, PORT=<ephemeral>, PROXY_PORT=<ephemeral>
     and deterministically terminates the process when fuzzing completes.)

===============================================================================
COMBINED DEEP-AUDIT & --all WORKFLOW EXAMPLES:
===============================================================================

  # Full 3-pillar deep audit (live proxy + structural trust-boundary + coverage fuzz + PoC triage):
  python -u rfc_hunt_swarm.py deep-audit --repo D:\path\to\repo --proxy --poc --output-dir reports --plain

  # Targeted line-by-line trust-boundary review only (fast, offline, read-only):
  python -u rfc_hunt_swarm.py deep-audit --repo D:\path\to\repo --trust-boundary-review --plain

  # Live loopback proxy fuzzing + real Docker multi-parser differential matrix:
  python -u rfc_hunt_swarm.py deep-audit --repo D:\path\to\repo --proxy 127.0.0.1:8080 --docker-parser-matrix --plain

  # Unified --all multi-scanner + deep-audit + live --proxy + --poc verification:
  python -u rfc_hunt_swarm.py --all --repo D:\path\to\repo --deep-audit --proxy --poc --plain

  # JSON output for CI / automation pipelines:
  python -u rfc_hunt_swarm.py deep-audit --repo D:\path\to\repo --proxy --fuzz-dry-run --json

===============================================================================
RELATED FLAGS:
===============================================================================
  --proxy [SPEC]            Auto-spawn (`--proxy`), port (`8080`), `127.0.0.1:8080`,
                            `http://localhost:8080`, or safe launch command (loopback-only)
  --live-proxy-fuzz         Enable Pillar 1 explicitly (auto-enabled by `--proxy`)
  --proxy-host HOST         Loopback host override (default: 127.0.0.1)
  --proxy-port PORT         Explicit running loopback proxy port
  --proxy-cmd CMD           Explicit safe command to launch proxy on 127.0.0.1:<PORT>
  --docker-parser-matrix    Cross-check probes against local Docker parser matrix
  --trust-boundary-review   Enable Pillar 2 line-by-line structural trust-boundary review
  --trust-max-files N       Max ranked trust-boundary files to audit (default: 80)
  --coverage-fuzz           Enable Pillar 3 root + nested-crate coverage fuzzing
  --fuzz-dry-run            Generate fuzz harnesses/corpora without launching containers
  --poc                     Run strictly non-destructive false-positive triage & PoC verifier
  --output-dir DIR          Directory for reports/harnesses (strictly outside target repo)
  --plain / --json          Plain ASCII table output or machine-readable JSON output
===============================================================================
"""
    print(help_text)


_CURATED_FLAG_EXAMPLES: Dict[str, str] = {
    "--swarm": "python rfc_hunt_swarm.py --swarm --repo . --dry-run",
    "--swarm-workers": "python rfc_hunt_swarm.py --swarm --swarm-workers 4 --repo . --folder ./extra --dry-run",
    "--hunt": "python rfc_hunt_swarm.py --hunt --hunt-url https://hackerone.com/opportunities/all --dry-run",
    "--hunt-url": "python rfc_hunt_swarm.py --hunt --hunt-url https://hackerone.com/opportunities/all --dry-run",
    "--bug-hunt-url": "python rfc_hunt_swarm.py --hunt --bug-hunt-url https://hackerone.com/anthropic --dry-run",
    "--browser-hunt": "python rfc_hunt_swarm.py --hunt --browser-hunt --hunt-url https://hackerone.com/opportunities/all --dry-run",
    "--no-browser-hunt": "python rfc_hunt_swarm.py --hunt --no-browser-hunt --once --dry-run",
    "--browser-profile": "python rfc_hunt_swarm.py --hunt --browser-profile out/autonomous_hunt/h1_browser_profile --dry-run",
    "--cdp-url": "python rfc_hunt_swarm.py --hunt --cdp-url http://127.0.0.1:9222 --dry-run",
    "--login-timeout": "python rfc_hunt_swarm.py --hunt --login-timeout 180 --dry-run",
    "--probe-report-id": "python rfc_hunt_swarm.py --hunt --probe-report-id 4243972 --dry-run",
    "--dedup-db": "python rfc_hunt_swarm.py --hunt --dedup-db out/autonomous_hunt/hunt_state.sqlite3 --dry-run",
    "--force-rescan": "python rfc_hunt_swarm.py --hunt --repo ./target_repo --force-rescan --once --dry-run",
    "--no-stage-drafts": "python rfc_hunt_swarm.py --hunt --hunt-url https://hackerone.com/anthropic --no-stage-drafts --once --dry-run",
    "--hunt-target": "python rfc_hunt_swarm.py --hunt --hunt-target ./target_repo --program common_codes --once --dry-run",
    "--hunt-repo": "python rfc_hunt_swarm.py --hunt --hunt-repo Shopify/shopify-app-js --once --dry-run",
    "--clone": "python rfc_hunt_swarm.py --all --ensemble --clone https://github.com/owner/repo --dry-run",
    "--clone-unlocked": "python rfc_hunt_swarm.py --hunt --repo ./my_repo --folder ./my_folder --clone-unlocked --dry-run",
    "--no-clone-unlocked": "python rfc_hunt_swarm.py --hunt --repo ./my_repo --folder ./my_folder --no-clone-unlocked --once --dry-run",
    "--sync-public-directory": "python rfc_hunt_swarm.py --hunt --sync-public-directory --min-efficiency 80 --dry-run",
    "--eligibility-db": "python rfc_hunt_swarm.py --hunt --eligibility-db reports/program_eligibility.sqlite3 --dry-run",
    "--min-efficiency": "python rfc_hunt_swarm.py --hunt --min-efficiency 85 --dry-run",
    "--portfolio-capacity": "python rfc_hunt_swarm.py --hunt --portfolio-capacity 6 --dry-run",
    "--max-repos": "python rfc_hunt_swarm.py --hunt --max-repos 4 --dry-run",
    "--watchlist": "python rfc_hunt_swarm.py --hunt --watchlist config/freshness_watchlist.example.json --dry-run",
    "--interval-minutes": "python rfc_hunt_swarm.py --hunt --interval-minutes 60 --max-cycles 2",
    "--max-cycles": "python rfc_hunt_swarm.py --hunt --max-cycles 1 --headless-only",
    "--once": "python rfc_hunt_swarm.py --hunt --once --headless-only",
    "--headless-only": "python rfc_hunt_swarm.py --hunt --once --headless-only --embedded",
    "--allow-blocked": "python rfc_hunt_swarm.py --hunt --target ./repo --program shopify --allow-blocked --once --dry-run",
    "--install-schedule": "python rfc_hunt_swarm.py --hunt --install-schedule --interval-minutes 60 --dry-run",
    "--uninstall-schedule": "python rfc_hunt_swarm.py --hunt --uninstall-schedule --task-name RFCHunt-Autonomous-Defensive-Hunt",
    "--run-now": "python rfc_hunt_swarm.py --hunt --install-schedule --run-now --dry-run",
    "--task-name": "python rfc_hunt_swarm.py --hunt --install-schedule --task-name RFCHunt-Nightly --dry-run",
    "--all": "python rfc_hunt_swarm.py --all --repo . --dry-run",
    "--hybrid": "python rfc_hunt_swarm.py --hybrid --repo . --host 127.0.0.1 --port 8080 --dry-run",
    "--no-artex-multiturn": "python rfc_hunt_swarm.py --hybrid --repo . --host 127.0.0.1 --no-artex-multiturn --dry-run",
    "--no-embedded-proxy": "python rfc_hunt_swarm.py --hybrid --repo . --host 127.0.0.1 --no-embedded-proxy --dry-run",
    "--export-archive": "python rfc_hunt_swarm.py --all --repo . --export-archive reports/audit.rfca",
    "--no-export-archive": "python rfc_hunt_swarm.py --hybrid --repo . --no-export-archive --dry-run",
    "--ensemble": "python rfc_hunt_swarm.py --all --ensemble --repo . --program generic --quorum 2",
    "--program": "python rfc_hunt_swarm.py --all --ensemble --repo . --program anthropic",
    "--freshness-hours": "python rfc_hunt_swarm.py --all --ensemble --repo . --freshness-hours 72",
    "--quorum": "python rfc_hunt_swarm.py --all --ensemble --repo . --quorum 2",
    "--embedded": "python rfc_hunt_swarm.py --all --ensemble --repo . --embedded --no-llm",
    "--no-llm": "python rfc_hunt_swarm.py --all --ensemble --repo . --no-llm",
    "--gha-only": "python rfc_hunt_swarm.py --all --ensemble --repo . --gha-only",
    "--package-client": 'python rfc_hunt_swarm.py --all --ensemble --repo . --package-client "Acme Corp"',
    "--start-modelfusion": "python rfc_hunt_swarm.py --all --repo . --start-modelfusion --dry-run",
    "--fast-ooda": "python rfc_hunt_swarm.py --fast-ooda --repo . --embedded --json",
    "--cpu-workers": "python rfc_hunt_swarm.py --fast-ooda --repo . --cpu-workers 4 --embedded",
    "--blackboard-db": "python rfc_hunt_swarm.py --fast-ooda --repo . --blackboard-db reports/blackboard.sqlite3",
    "--resume": "python rfc_hunt_swarm.py --fast-ooda --repo . --resume --embedded",
    "--signal-score": "python rfc_hunt_swarm.py --fast-ooda --repo . --signal-score 1.5 --embedded",
    "--dry-run": "python rfc_hunt_swarm.py --all --repo . --dry-run --json",
    "--host": "python rfc_hunt_swarm.py --all --host target.example.com --port 443 --tls --authorized --dry-run",
    "--port": "python rfc_hunt_swarm.py --mode terminator --host 127.0.0.1 --port 3030",
    "--tls": "python rfc_hunt_swarm.py --mode terminator --host target.example.com --port 443 --tls --authorized",
    "--authorized": "python rfc_hunt_swarm.py --all --host target.example.com --port 443 --tls --authorized",
    "--allow-destructive": "python rfc_hunt_swarm.py --all --host target.example.com --authorized --allow-destructive --dry-run",
    "--repo": "python rfc_hunt_swarm.py --all --repo ./target_repo",
    "--path": "python rfc_hunt_swarm.py --all --path engine/mantis_integrator.py",
    "--output-dir": "python rfc_hunt_swarm.py --all --repo . --output-dir reports/audit_run",
    "--out": "python rfc_hunt_swarm.py export-advisory --out reports/advisories",
    "--json": "python rfc_hunt_swarm.py --all --repo . --dry-run --json",
    "--plain": "python rfc_hunt_swarm.py --all --repo . --plain",
    "--phi": "python rfc_hunt_swarm.py --phi --repo . --phi-redact",
    "--phi-target": "python rfc_hunt_swarm.py --phi --phi-target ./records",
    "--phi-redact": "python rfc_hunt_swarm.py --phi --repo . --phi-redact",
    "--phi-model": "python rfc_hunt_swarm.py --phi --repo . --phi-model urchade/gliner_multi_pii-v1",
    "--no-phi-ml": "python rfc_hunt_swarm.py --phi --repo . --no-phi-ml",
    "--stride": "python rfc_hunt_swarm.py --stride --repo . --dry-run",
    "--no-stride": "python rfc_hunt_swarm.py --all --repo . --no-stride --dry-run",
    "--stride-diagram": "python rfc_hunt_swarm.py --stride --repo . --stride-diagram docs/architecture.mmd --dry-run",
    "--stride-out": "python rfc_hunt_swarm.py --stride --repo . --stride-out reports/stride_threat_model",
    "--stride-write-repo": "python rfc_hunt_swarm.py --stride --repo ./target_repo --stride-write-repo --dry-run",
    "--hackerone": "python rfc_hunt_swarm.py --hackerone --hackerone-program anthropic --dry-run",
    "--hackerone-auto": "python rfc_hunt_swarm.py --hackerone-auto --hackerone-max-programs 2 --dry-run",
    "--program-schema": "python rfc_hunt_swarm.py program-schema --hackerone-program shopify --dry-run --json",
    "--program-policy-url": "python rfc_hunt_swarm.py program-schema --hackerone-program shopify --program-policy-url https://www.shopify.com/bugbounty/criteria?q=ineligible-issues --dry-run --json",
    "--program-policy-scopes-file": "python rfc_hunt_swarm.py program-schema --hackerone-program okg --program-policy-scopes-file policy_scopes.html --dry-run --json",
    "--program-schema-fetch-external": "python rfc_hunt_swarm.py program-schema --hackerone-program shopify --program-schema-fetch-external --json",
    "--crlf-desync": "python rfc_hunt_swarm.py --crlf-desync --repo . --json",
    "--web-llm": "python rfc_hunt_swarm.py --web-llm --repo . --json",
    "--pe-audit": "python rfc_hunt_swarm.py --pe-audit --repo . --json",
    "--no-pe-audit": "python rfc_hunt_swarm.py --all --repo . --no-pe-audit",
    "--workspace-root": "python rfc_hunt_swarm.py --all --repo . --workspace-root .",
    "--serve-ui": "python rfc_hunt_swarm.py --serve-ui --ui-host 127.0.0.1 --ui-port 8789",
    "--network-lifecycle": "python rfc_hunt_swarm.py --network-lifecycle --host target.example.com --authorized --dry-run",
    "--preflight": "python rfc_hunt_swarm.py --all --repo . --preflight",
    "--no-preflight": "python rfc_hunt_swarm.py --all --repo . --no-preflight",
    "--preflight-only": "python rfc_hunt_swarm.py --preflight-only --repo . --json",
    "--deep-audit": "python rfc_hunt_swarm.py deep-audit --repo . --proxy --poc --plain",
    "--proxy": "python rfc_hunt_swarm.py --repo . --proxy 127.0.0.1:8080 --plain",
    "--poc": "python rfc_hunt_swarm.py --all --repo . --poc --output-dir reports",
    "--header": 'python rfc_hunt_swarm.py --all --host target.example.com --authorized --header "X-Bug-Bounty: researcher"',
    "--user-agent": 'python rfc_hunt_swarm.py --all --host target.example.com --authorized --user-agent "RFCHunt-Researcher/1.0"',
    "--max-rps": "python rfc_hunt_swarm.py --all --host target.example.com --authorized --max-rps 2.0",
    "--env-local": "python rfc_hunt_swarm.py --all --repo . --env-local .env.local",
    "--force-ollama": "python rfc_hunt_swarm.py --all --repo . --force-ollama",
    "--cyberstrike-ai": "python rfc_hunt_swarm.py --all --repo . --cyberstrike-ai --cyberstrike-mode audit --dry-run",
    "--no-cyberstrike-ai": "python rfc_hunt_swarm.py --all --repo . --no-cyberstrike-ai --dry-run",
    "--cyberstrike-url": "python rfc_hunt_swarm.py --all --repo . --cyberstrike-url http://127.0.0.1:8080 --cyberstrike-mode api --dry-run",
    "--cyberstrike-mode": "python rfc_hunt_swarm.py --ensemble --repo . --cyberstrike-mode audit --json",
    "--leangate-path-accuracy": "python rfc_hunt_swarm.py --all --repo . --leangate-path-accuracy --dry-run --json",
    "--no-leangate-path-accuracy": "python rfc_hunt_swarm.py --all --repo . --no-leangate-path-accuracy --dry-run",
}


def _synthesize_flag_example(act: argparse.Action) -> str:
    """Returns a curated or deterministically synthesized runnable CLI example for any parser flag."""
    opts = [o for o in act.option_strings if o.startswith("--")]
    if not opts:
        return "python rfc_hunt_swarm.py --help"
    primary = opts[0]
    for o in opts:
        if o in _CURATED_FLAG_EXAMPLES:
            return _CURATED_FLAG_EXAMPLES[o]

    # Pick realistic mode/context prefix from flag namespace
    low = primary.lower()
    if low.startswith("--hunt"):
        prefix = "python rfc_hunt_swarm.py --hunt --dry-run"
    elif low.startswith("--artex"):
        prefix = "python rfc_hunt_swarm.py --all --repo ."
    elif low.startswith("--aiscan"):
        prefix = "python rfc_hunt_swarm.py aiscan"
    elif low.startswith("--raptor"):
        prefix = "python rfc_hunt_swarm.py raptor --repo ."
    elif low.startswith("--mantis"):
        prefix = "python rfc_hunt_swarm.py --mantis --repo ."
    elif low.startswith("--harness2"):
        prefix = "python rfc_hunt_swarm.py harness2 --rfc 9112"
    elif low.startswith("--dream"):
        prefix = "python rfc_hunt_swarm.py --mode dream"
    elif low.startswith("--phi"):
        prefix = "python rfc_hunt_swarm.py --phi --repo ."
    elif low.startswith("--hackerone") or low.startswith("--hackone"):
        prefix = "python rfc_hunt_swarm.py --hackerone --dry-run"
    elif low.startswith("--preflight"):
        prefix = "python rfc_hunt_swarm.py --preflight-only --repo ."
    elif low.startswith("--pe-"):
        prefix = "python rfc_hunt_swarm.py --pe-audit --repo ."
    elif low.startswith("--fuzz"):
        prefix = "python rfc_hunt_swarm.py fuzz-bridge --repo ."
    elif low.startswith("--slice") or low.startswith("--escalation") or low.startswith("--frontier"):
        prefix = "python rfc_hunt_swarm.py slice --repo ."
    elif low.startswith("--poc"):
        prefix = "python rfc_hunt_swarm.py --all --repo . --poc"
    elif low.startswith("--proxy") or low.startswith("--live-proxy") or low.startswith("--trust-"):
        prefix = "python rfc_hunt_swarm.py deep-audit --repo ."
    elif low.startswith("--mcp"):
        prefix = "python rfc_hunt_swarm.py mcp"
    elif low.startswith("--hint"):
        prefix = 'python rfc_hunt_swarm.py hint --hint "Focus auth boundaries"'
    elif low.startswith("--caldera"):
        prefix = "python rfc_hunt_swarm.py caldera"
    elif low.startswith("--rea"):
        prefix = "python rfc_hunt_swarm.py rea --path ."
    elif low.startswith("--board") or low in ("--emoji", "--no-emoji", "--watch", "--interval"):
        prefix = "python rfc_hunt_swarm.py swarm-board"
    elif low.startswith("--ui") or low in ("--serve", "--random-port"):
        prefix = "python rfc_hunt_swarm.py ui"
    elif low.startswith("--novelty") or low.startswith("--refresh-novelty"):
        prefix = "python rfc_hunt_swarm.py novelty"
    elif low.startswith("--arxiv") or low.startswith("--last30days") or low.startswith("--research") or low.startswith("--reseach") or low.startswith("--skill"):
        prefix = "python rfc_hunt_swarm.py --all --repo ."
    elif low.startswith("--invariant") or low.startswith("--sandbox"):
        prefix = "python rfc_hunt_swarm.py sandbox-invariants --repo ."
    elif low.startswith("--poe") or low.startswith("--drop-unverified") or low.startswith("--findings-json"):
        prefix = "python rfc_hunt_swarm.py poe-verify --repo ."
    elif low.startswith("--docker") or low.startswith("--fix") or low.startswith("--include-all-wsl") or low.startswith("--reset-docker"):
        prefix = "python rfc_hunt_swarm.py docker-doctor"
    elif low in ("--chain-id", "--min-poe", "--verified-only"):
        prefix = "python rfc_hunt_swarm.py chains"
    elif low in ("--all-chains", "--live"):
        prefix = "python rfc_hunt_swarm.py retest"
    elif low in ("--worker-id", "--query"):
        prefix = "python rfc_hunt_swarm.py traces"
    elif low in ("--export-archive", "--import", "--key-file"):
        prefix = "python rfc_hunt_swarm.py archive"
    elif low in ("--ca-dir", "--noise-profile", "--rewrite-rule", "--duration"):
        prefix = "python rfc_hunt_swarm.py proxy"
    elif low in ("--sequence", "--name", "--max-size"):
        prefix = "python rfc_hunt_swarm.py ruler --host 127.0.0.1 --port 3030"
    elif low in ("--keep-rfcs-on-clean", "--keep-findings-on-clean"):
        prefix = "python rfc_hunt_swarm.py --clean-db"
    elif low in ("--include-docker", "--no-docker-tools", "--force-install", "--tools"):
        prefix = "python rfc_hunt_swarm.py --setup"
    else:
        prefix = "python rfc_hunt_swarm.py --all --repo ."

    # Boolean / count / flag-only actions take no argument
    if act.nargs == 0:
        return f"{prefix} {primary}"

    # Determine concrete sample value
    sample: str
    if act.choices:
        sample = str(list(act.choices)[0])
    elif act.type is int:
        dv = act.default if isinstance(act.default, int) and not isinstance(act.default, bool) and act.default > 0 else 5
        sample = str(dv)
    elif act.type is float:
        dv = act.default if isinstance(act.default, (int, float)) and not isinstance(act.default, bool) and float(act.default) > 0 else 10.0
        sample = str(dv)
    elif "url" in low:
        sample = "http://127.0.0.1:8787"
    elif "host" in low:
        sample = "127.0.0.1"
    elif "model" in low:
        sample = "hf.co/OBLITERATUS/Gemma-4-12B-OBLITERATED:Q4_K_M"
    elif "profile" in low and "llm" in low:
        sample = "profA,profB"
    elif "har" in low:
        sample = "traffic.har"
    elif "openapi" in low:
        sample = "openapi.yaml"
    elif "sarif" in low:
        sample = "reports/audit.sarif"
    elif "archive" in low or low == "--import":
        sample = "reports/task_backup.rfca"
    elif "dir" in low or "folder" in low or "target" in low or "repo" in low:
        sample = "./reports" if "dir" in low or "out" in low else "."
    elif "file" in low or "rules" in low or "policy" in low or "cert" in low or "key" in low or "config" in low or "db" in low or "export" in low:
        sample = str(act.default) if (isinstance(act.default, str) and act.default.strip()) else "config.yaml"
    elif "rewrite" in low:
        sample = '"add-hdr:X-Test=1"'
    elif "sequence" in low:
        sample = '"\\xc0\\x8a"'
    elif "probe" in low:
        sample = '"GET / HTTP/1.1\\r\\n\\r\\n"'
    elif "query" in low or "topic" in low or "prompt" in low or "keywords" in low:
        sample = '"auth bypass"'
    elif "username" in low:
        sample = "researcher"
    elif "token" in low or "key" in low:
        sample = "demo-token"
    elif "tags" in low:
        sample = "tech,misconfig,exposure"
    elif "languages" in low:
        sample = "python,rust"
    elif "parsers" in low:
        sample = "nginx,envoy,haproxy"
    elif "tools" in low:
        sample = "aiscan,raptor,httpx"
    elif "image" in low:
        sample = "python:3.12-slim"
    elif "runtime" in low:
        sample = "python"
    elif isinstance(act.default, str) and act.default.strip():
        dv_s = act.default.strip()
        sample = f'"{dv_s}"' if " " in dv_s else dv_s
    else:
        sample = "example"

    return f"{prefix} {primary} {sample}"


def _ensure_help_examples_for_all_flags(parser: argparse.ArgumentParser) -> None:
    """Guarantees every single CLI option in `--help` includes a concrete `Example:` line."""
    for act in parser._actions:
        opts = [o for o in act.option_strings if o.startswith("--")]
        if not opts or "--help" in opts:
            continue
        cur_help = act.help or ""
        if "example:" in cur_help.lower():
            continue
        ex = _synthesize_flag_example(act)
        # Escape literal '%' for argparse %-formatting
        ex_safe = ex.replace("%", "%%")
        sep = " " if cur_help and not cur_help.endswith((".", ")")) else (" " if cur_help else "")
        act.help = f"{cur_help}{sep}Example: `{ex_safe}`"


def generate_complete_cli_flags_markdown() -> str:
    """Generates a 100%-complete Markdown CLI flags + examples reference directly from `build_swarm_parser()`."""
    parser = build_swarm_parser()
    lines: List[str] = [
        "| Flag(s) | Type | Default | Description | Example |",
        "| :--- | :--- | :--- | :--- | :--- |",
    ]
    for act in parser._actions:
        opts = [o for o in act.option_strings if o.startswith("--")]
        if not opts or "--help" in opts:
            continue
        flag_cell = ", ".join(f"`{o}`" for o in opts)
        if act.nargs == 0:
            type_cell = "flag"
        elif act.choices:
            type_cell = "choice"
        elif act.type is int:
            type_cell = "int"
        elif act.type is float:
            type_cell = "float"
        else:
            type_cell = "string"
        default_val = act.default
        default_cell = f"`{default_val}`" if default_val is not None else "`None`"
        raw_help = (act.help or "").replace("%%", "%")
        if " Example: `" in raw_help:
            desc_part = raw_help.split(" Example: `", 1)[0].strip()
        else:
            desc_part = raw_help.strip()
        desc_cell = desc_part.replace("|", "\\|").replace("\n", " ")
        ex_cmd = _synthesize_flag_example(act).replace("|", "\\|")
        lines.append(f"| {flag_cell} | {type_cell} | {default_cell} | {desc_cell} | `{ex_cmd}` |")
    return "\n".join(lines) + "\n"


def _normalize_all_positional_target(
    argv_list: List[str],
    parser: argparse.ArgumentParser,
) -> Tuple[List[str], Optional[str]]:
    """
    Normalizes `["--all", "<target>", ...]` (e.g. from `bugbounty_mcp_server.build_rfchunt_all_argv`)
    using `parser._option_string_actions` so `<target>` is mapped to `--host` or `--repo`
    instead of failing `command` (`choices=ALL_MODES`) with `SystemExit(2)`.
    """
    opt_actions = getattr(parser, "_option_string_actions", {})
    has_all_flag = False
    has_explicit_target_opt = False

    def _consume_option_count(tok: str, idx: int, tokens: List[str]) -> int:
        if "=" in tok:
            return 0
        act = opt_actions.get(tok)
        if act is None:
            return 0
        nargs = getattr(act, "nargs", None)
        if nargs is None:
            return 1 if idx + 1 < len(tokens) else 0
        if isinstance(nargs, int):
            return min(nargs, max(0, len(tokens) - idx - 1))
        if nargs == "?":
            if idx + 1 < len(tokens) and not tokens[idx + 1].startswith("-"):
                return 1
            return 0
        if nargs in ("*", "+"):
            cnt = 0
            while idx + 1 + cnt < len(tokens) and not tokens[idx + 1 + cnt].startswith("-"):
                cnt += 1
            return cnt
        return 0

    i = 0
    while i < len(argv_list):
        tok = argv_list[i]
        if tok == "--":
            break
        if tok.startswith("-"):
            opt_key = tok.split("=", 1)[0]
            if opt_key in ("--all", "--run-all", "--all-scans", "--hunt", "--fast-ooda", "--ensemble", "--essemble", "--essample", "--swarm", "--stride", "--semantic-audit", "--js-delta", "--authz-diff", "--graphql-audit", "--money-toolkit"):
                has_all_flag = True
            elif opt_key == "--mode":
                if "=" in tok:
                    if tok.split("=", 1)[1] in ("all", "all_scans"):
                        has_all_flag = True
                elif i + 1 < len(argv_list) and argv_list[i + 1] in ("all", "all_scans"):
                    has_all_flag = True
            if opt_key in ("--repo", "--raptor-target", "--folder", "--dir", "--path", "--host", "--target", "--hunt-target"):
                has_explicit_target_opt = True
            i += 1 + _consume_option_count(tok, i, argv_list)
        else:
            if tok in ("all", "all_scans"):
                has_all_flag = True
            i += 1

    if not has_all_flag:
        return list(argv_list), None

    has_hunt_mode = any(t == "--hunt" for t in argv_list)
    out: List[str] = []
    promoted_target: Optional[str] = None
    pos_idx = 0
    i = 0
    while i < len(argv_list):
        tok = argv_list[i]
        if tok == "--":
            out.extend(argv_list[i:])
            break
        if tok.startswith("-"):
            consume = _consume_option_count(tok, i, argv_list)
            out.extend(argv_list[i : i + 1 + consume])
            i += 1 + consume
            continue
        if tok not in ALL_MODES:
            if promoted_target is None:
                promoted_target = tok
            if has_hunt_mode:
                if os.path.isdir(tok) or tok in (".", "..") or tok.startswith(("./", "../", ".\\", "..\\")):
                    out.extend(["--hunt-target", tok])
                else:
                    out.extend(["--hunt-repo", tok])
                pos_idx += 1
                i += 1
                continue
            if pos_idx == 0:
                if not has_explicit_target_opt:
                    if tok.lower().startswith(("http://", "https://")):
                        out.extend(["--host", tok])
                    else:
                        out.extend(["--repo", tok])
                    has_explicit_target_opt = True
                pos_idx += 1
                i += 1
                continue
        pos_idx += 1
        out.append(tok)
        i += 1
    return out, promoted_target


def parse_swarm_arguments(argv=None):
    """Parses arguments using build_swarm_parser."""
    raw_args = sys.argv[1:] if argv is None else list(argv)
    if any(h in raw_args for h in ("--help", "-h", "help")):
        if "raptor" in raw_args or "--raptor" in raw_args:
            print_raptor_help()
            sys.exit(0)
        if "harness2" in raw_args or "--harness2" in raw_args:
            print_harness2_help()
            sys.exit(0)
        if any(
            tok in raw_args or any(arg.startswith(tok + "=") for arg in raw_args)
            for tok in ("deep-audit", "deep_audit", "--deep-audit", "--proxy", "--live-proxy-fuzz", "--trust-boundary-review")
        ):
            print_deep_audit_proxy_help()
            sys.exit(0)

    parser = build_swarm_parser()
    norm_args = _normalize_harness2_argv(raw_args)
    norm_args, promoted_target = _normalize_all_positional_target(norm_args, parser)
    args = parser.parse_args(norm_args)
    if promoted_target and not getattr(args, "target_arg", None):
        args.target_arg = promoted_target
    args.ensemble = bool(getattr(args, "enable_ensemble_flag", False))
    args._raw_cli_argv = list(raw_args)
    if not hasattr(args, "_explicit_cli_dests"):
        args._explicit_cli_dests = set()
    if isinstance(args.targets, str):
        args.targets = [t.strip() for t in args.targets.split(",") if t.strip()]
    if isinstance(args.terminators, str):
        if args.terminators.lower() == "all":
            args.terminators = ["all"]
        else:
            args.terminators = [t.strip() for t in args.terminators.split(",") if t.strip()]
    _explicit_repo = getattr(args, "repo", None)
    _explicit_folder = getattr(args, "folder", None)
    _explicit_raptor = getattr(args, "raptor_target", None)
    _explicit_path = getattr(args, "path", None)
    _primary_local = _explicit_repo or _explicit_folder or _explicit_raptor or _explicit_path
    if not _explicit_raptor:
        args.raptor_target = _explicit_folder or _primary_local
    if not _explicit_repo and _primary_local:
        args.repo = _primary_local
    args.folder = _explicit_folder or _primary_local
    _extra_dirs: List[str] = []
    if _primary_local:
        _prim_res = Path(str(_primary_local)).resolve(strict=False)
        for _cand in (_explicit_folder, _explicit_raptor, _explicit_path):
            if _cand and os.path.isdir(str(_cand)):
                _cand_res = Path(str(_cand)).resolve(strict=False)
                if _cand_res != _prim_res and str(_cand_res) not in _extra_dirs:
                    _extra_dirs.append(str(_cand_res))
    args.additional_local_targets = _extra_dirs
    if args.folder and "aiscan_target" not in args._explicit_cli_dests:
        args.aiscan_target = args.folder
    if getattr(args, "skills_num", None) is None:
        args.skills_num = int(getattr(args, "research_num", 5) or 5)
    return args

__all__ = [
    "ALL_MODES",
    "_normalize_harness2_argv",
    "build_swarm_parser",
    "parse_swarm_arguments",
    "print_deep_audit_proxy_help",
    "print_harness2_help",
    "print_raptor_help",
    "_normalize_all_positional_target",
    "_synthesize_flag_example",
    "_ensure_help_examples_for_all_flags",
    "generate_complete_cli_flags_markdown",
]
