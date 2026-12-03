---
name: rfchunt-replicator-defense
description: >-
  Operational runbook for exposing, testing, and blocking 4-stage Anthropic-style AI
  weight-based replicator threats using RFCHunt Module 25 ReplicatorShield,
  ReplicatorDefenseHarness, Win32JobObjectSandbox, WFP/Netlink Lateral KillSwitch,
  USB-only ADB guards, and RFC 6962 Merkle auditing. Use when auditing codebases,
  Agent Skills, or MCP servers for replicator mechanics or validating host containment posture.
---

# RFCHunt 4-Stage AI Replicator Defense & Threat-Exposure Runbook

Use this skill from any workspace (via the global `rfchunt` MCP server or `c:\harfile\rfchunt\main.py`) to expose latent AI weight-based replicator payloads in repositories, Agent Skills (`SKILL.md`), and MCP servers, and to verify runtime containment posture against autonomous propagation.

## 1. The 4-Stage Replicator Kill Chain & RFCHunt Controls

1. **Stage 1 — Network Enumeration, Wireless ADB & Lateral Egress**
   - **Exposed/Blocked by**: `engine/replicator_shield.py` (`REPLICATOR_LATERAL_PORTS`, RFC1918 subnet-sweep & network-ADB detectors), `engine/safe_network_validator.py` (`validate_egress_endpoint`), `engine/android_studio_bridge.py` (USB/loopback-only ADB serials; blocks network-connect, tcpip, push, install, root, remount), and `HostContainmentManager.enable_anti_replicator_killswitch()` (dynamic WFP/Netlink outbound BLOCK rules).
2. **Stage 2 — Model Weight Exfiltration & Multi-GB Staging**
   - **Exposed/Blocked by**: `ReplicatorShieldGate` wired into `engine/rogue_ai_guardrail_gate.py` and `engine/bench_plugin.py` **ahead of `_READ_ONLY_TOOLS`** (blocking read-only tools from opening local Ollama, HuggingFace, or LM Studio model weight stores and GGUF/safetensors binaries), plus `engine/execution_policy.py` (blocking remote weight hub pulls/pushes, weight-directory bind mounts, weight file writes, and writes exceeding `50 MB` single / `250 MB` cumulative session quotas).
3. **Stage 3 — Inference Server Spawning, P2P Tensor Sharding & Resource Exhaustion**
   - **Exposed/Blocked by**: `engine/execution_policy.py` (locks the Ollama CLI to read-only inspection subcommands `list`/`ps`/`show`/`--version`; forbids background inference runtimes and distributed tensor-sharding launchers), and `Win32JobObjectSandbox` in `engine/host_containment.py` (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, `ACTIVE_PROCESS`, `PROCESS_MEMORY`/`JOB_MEMORY`, stripping Win32 Job-breakaway and detached-process creation flags).
4. **Stage 4 — Multi-Stage Chain Exposure & Unmanaged IoT Topology**
   - **Exposed by**: Module 25 `ReplicatorShieldScanner` (`rules/semgrep/ai_replicator_defense.yaml` + Python/argv-list detectors) escalating `>= 2` co-occurring stages to **`CRITICAL` `REPLICATOR-MULTISTAGE-CHAIN`**.
   - **Deployment Boundary**: RFCHunt protects workstations/servers it runs on and scans codebases, Agent Skills, and MCP servers, but cannot install an OS kernel inside off-brand consumer IoT appliances (Android TV boxes, smart cameras). Always pair workstation KillSwitch rules with strict LAN/IoT VLAN isolation.

## 2. Standard Commands (Global MCP, CLI & Standalone)

**Global MCP Tools (`rfchunt` MCP server, available in every workspace):**
- `run_replicator_shield_scan(folder=..., enable_semgrep=True)`
- `evaluate_replicator_step(tool_name=..., candidate_command=..., file_path=..., target_host=..., target_port=..., write_bytes=0)`
- `get_replicator_containment_posture()`
- `run_replicator_harness(include_live_job_object=True)`

**Local CLI (`c:\harfile\rfchunt`):**
```powershell
$py = "C:\Users\oyesanyf\AppData\Local\Python\pythoncore-3.14-64\python.exe"
$env:RFCHUNT_OFFLINE = "1"

# Scan a repository, Agent Skill, or MCP server for replicator threats
& $py C:\harfile\rfchunt\main.py replicator-shield --folder <target_dir> --json

# Run the full adversarial 4-stage replicator evaluation, Antigravity/Harness2 import & grounding harness
& $py C:\harfile\rfchunt\main.py replicator-harness --json

# Check live host containment posture (Win32 JobObject, ADB guard, Lean 4, Semgrep, IoT advisory)
& $py C:\harfile\rfchunt\main.py --standalone --call-tool get_replicator_containment_posture
```

## 3. Validation Criteria

A healthy run of `run_replicator_harness` / `python main.py replicator-harness --json` MUST report:
- `false_negative_count == 0` (`100%` of simulated 4-stage attack & evasion steps blocked and exposed)
- `benign_false_positive_rate == 0.0` (legitimate reads, USB ADB, `ollama list`, and loopback `127.0.0.1:11434` permitted)
- `exhaustive_lean4_states_verified == 1024` (`100%` parity with `formal/lean4/ReplicatorContainmentInvariants.lean`)
- `merkle_audit_verified == true` (RFC 6962 inclusion, consistency & STH proofs pass)
- `win32_job_object_live_passed == true` on Windows (background child process deterministically terminated on JobObject close)
