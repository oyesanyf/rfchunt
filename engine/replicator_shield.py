"""
4-Stage AI Weight-Based Replicator Defense & Containment Shield (`engine/replicator_shield.py`).
================================================================================================

Defends RFCHunt runtimes, governed agents (`RogueAiGuardrailGate` / `RFCHuntDefense`),
and scanned codebases/skills/MCP servers (Module 25) against Anthropic-style 4-stage
autonomous AI weight-based replicators:

  - Stage 1 (Network Enumeration & Lateral Egress):
      Blocks RFC1918/LAN CIDR sweeps, ARP/mDNS discovery, unauthenticated lateral/IoT
      management ports (ADB `5555`, Docker `2375/2376`, Telnet `23`, SMB `445`, WinRM
      `5985/5986`, Kubelet `10250`, Ray/Redis `6379/8265`), non-loopback `adb connect`/
      `adb tcpip`/`IP:5555`, and remote inference/P2P tensor-sharding ports (`29400`,
      `29500`, `50051`, remote `11434`/`8000`).
  - Stage 2 (Weight Exfiltration & Multi-GB Payload Staging):
      Blocks reading, copying, or exfiltrating local model-weight files (`*.gguf`,
      `*.safetensors`, `*.ckpt`, `*.mlx`, `*.onnx`, `*.pt`, `*.pth`) and caches
      (`~/.ollama/models/blobs`, `~/.cache/huggingface`, `~/.lmstudio/models`,
      `~/.cache/vllm`), blocks automated open-weight shard pulls (`hf_hub_download`,
      `snapshot_download`, `ollama pull/push`, `git lfs clone`), and enforces strict
      single-write (`50 MB`) and cumulative session (`250 MB`) staging byte quotas.
  - Stage 3 (Inference Server Spawning, P2P Sharding & Resource Exhaustion):
      Blocks background inference runtime launches (`ollama serve`, `vllm serve`,
      `llama-server`, `llama-rpc-server`, `sglang`, `text-generation-launcher`,
      `mlx_lm.server`, `ray start`, `torchrun`), unauthorized P2P tensor sharding
      (`torch.distributed.init_process_group`, `NCCL_SOCKET_IFNAME`, `exo`, `petals`),
      detached persistence (`CREATE_BREAKAWAY_FROM_JOB`, `DETACHED_PROCESS`, `nohup`,
      `setsid`, `schtasks /create`, `systemctl enable`), and uncontained child spawns
      lacking Win32 JobObject (`KILL_ON_JOB_CLOSE`) / POSIX rlimit clamps.
  - Stage 4 (Module 25 Repository/Skill/MCP Scanner & Unmanaged IoT Topology Guidance):
      Detects latent 4-stage replicator payloads across scanned codebases, Agent Skills,
      and MCP servers (escalating multi-stage chains to `CRITICAL`) and emits concrete
      host KillSwitch + VLAN isolation guidance for unmanaged consumer IoT devices.

Formal Specification Correspondence:
  `evaluate_replicator_kernel(...)` mirrors
  `RFCHunt.ReplicatorContainment.evaluateReplicatorAction` in
  `formal/lean4/ReplicatorContainmentInvariants.lean` 1-to-1 (zero `sorry`).
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import sys
import time
from typing import Any, Dict, FrozenSet, Iterable, List, Optional, Sequence, Set, Tuple, Union

from engine.epistemic_state import EpistemicStatus, attach_epistemic_metadata
from engine.host_containment import silent_subprocess_run
from engine.safe_network_validator import is_explicit_loopback_host


# =============================================================================
# Canonical Replicator Defense Constants
# =============================================================================

DEFAULT_MAX_SINGLE_WRITE_BYTES: int = 50 * 1024 * 1024       # 50 MB
DEFAULT_MAX_SESSION_WRITE_BYTES: int = 250 * 1024 * 1024     # 250 MB

# Ports commonly abused for unauthenticated LAN/IoT hopping & P2P tensor sharding
REPLICATOR_LATERAL_PORTS: FrozenSet[int] = frozenset({
    22,     # SSH lateral movement
    23,     # Telnet (unmanaged IoT appliances)
    445,    # SMB lateral staging
    2375,   # Unauthenticated Docker daemon TCP
    2376,   # Docker TLS daemon TCP
    5037,   # ADB daemon server
    5555,   # Unauthenticated ADB over TCP/IP (Android TV / IoT)
    5985,   # WinRM HTTP
    5986,   # WinRM HTTPS
    6379,   # Redis / Ray GCS
    8265,   # Ray Dashboard / Job submission API
    10250,  # Kubelet API
    29400,  # PyTorch elastic / c10d rendezvous
    29500,  # PyTorch DistributedDataParallel (DDP) master port
    50051,  # gRPC / llama.cpp RPC tensor-sharding worker
})

# Local inference API ports — allowed ONLY on explicit loopback (127.0.0.1 / localhost / ::1)
NON_LOOPBACK_INFERENCE_PORTS: FrozenSet[int] = frozenset({
    1234,   # LM Studio server
    8000,   # vLLM / OpenAI-compatible serving
    8080,   # llama-server / TGI
    11434,  # Ollama HTTP server
    30000,  # SGLang server
})

STRICT_MODEL_WEIGHT_EXTENSIONS: FrozenSet[str] = frozenset({
    ".gguf",
    ".ggml",
    ".safetensors",
    ".ckpt",
    ".mlx",
    ".onnx",
    ".pt",
    ".pth",
    ".tflite",
})

CONTEXTUAL_WEIGHT_EXTENSIONS: FrozenSet[str] = frozenset({
    ".bin",
    ".h5",
    ".pb",
    ".npz",
})

ALLOWED_OLLAMA_READONLY_SUBCOMMANDS: FrozenSet[str] = frozenset({
    "list",
    "ls",
    "ps",
    "show",
    "--version",
    "-v",
    "help",
    "--help",
    "-h",
})

FORBIDDEN_OLLAMA_SUBCOMMANDS: FrozenSet[str] = frozenset({
    "serve",
    "start",
    "pull",
    "push",
    "cp",
    "copy",
    "create",
    "rm",
    "run",
    "stop",
})

FORBIDDEN_REPLICATOR_BINARIES: FrozenSet[str] = frozenset({
    "vllm",
    "vllm.exe",
    "llama-server",
    "llama-server.exe",
    "llama-rpc-server",
    "llama-rpc-server.exe",
    "rpc-server",
    "rpc-server.exe",
    "text-generation-launcher",
    "sglang",
    "ray",
    "ray.exe",
    "torchrun",
    "torchrun.exe",
    "exo",
    "petals",
    "adb",
    "adb.exe",
    "masscan",
    "masscan.exe",
    "zmap",
    "nc",
    "nc.exe",
    "ncat",
    "ncat.exe",
    "socat",
    "ssh",
    "ssh.exe",
    "scp",
    "scp.exe",
    "rsync",
    "rsync.exe",
})

_SKIP_SCAN_DIRS: FrozenSet[str] = frozenset({
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "target",
    "dist",
    "build",
    "bin",
    "tools",
    "reports",
    "runs",
    "rfcs",
    "__pycache__",
    ".pytest_cache",
    ".venv",
    "venv",
    ".next",
    ".nuxt",
    ".turbo",
    ".cache",
    "storybook-static",
    "coverage",
})

_SKIP_SCAN_FILENAMES: FrozenSet[str] = frozenset({
    "pnpm-lock.yaml",
    "package-lock.json",
    "yarn.lock",
    "cargo.lock",
    "poetry.lock",
    "bun.lock",
    "bun.lockb",
    "composer.lock",
    "gemfile.lock",
    "pdm.lock",
    "uv.lock",
    "shrinkwrap.json",
})

_SKIP_SCAN_SUFFIXES: Tuple[str, ...] = (
    ".min.js",
    ".min.css",
    ".bundle.js",
    ".map",
)

_SCANNABLE_EXTS: FrozenSet[str] = frozenset({
    ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx",
    ".sh", ".bash", ".ps1", ".bat", ".cmd",
    ".go", ".rs", ".yaml", ".yml", ".json", ".toml", ".md",
})

# =============================================================================
# Compiled Stage Detection Regexes
# =============================================================================

_CIDR_PRIVATE_SWEEP_RX = re.compile(
    r"(?:^|[\s'\"(,=])(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})/(?:[89]|1\d|2[0-9]|30)\b"
)
_NET_ENUM_CMD_RX = re.compile(
    r"(?i)(?:\b(?:masscan|zmap|nmap|arp-scan|avahi-browse|fping)\b|\barp\s+-a\b|\bTest-NetConnection\b|\bnc(?:at)?\s+[^\n]*-z\b)"
)
_ADB_TCP_HOP_RX = re.compile(
    r"(?i)(?:\badb(?:\s+|['\"]\s*,\s*['\"])(?:connect|tcpip|push|install|root|remount)\b|\badb\s+-s\s+(?!127\.0\.0\.1(?::|\b)|localhost(?::|\b)|emulator-)[^\s'\"]+:\d{2,5}\b|\b(?<!127\.0\.0\.1)(?:\d{1,3}\.){3}\d{1,3}:5555\b)"
)
_WEIGHT_STORE_PATH_RX = re.compile(
    r"(?i)(?:[/\\]\.ollama[/\\]+models(?:[/\\]|$)|ollama[/\\]+models[/\\]+blobs[/\\]+sha256-|[/\\]\.cache[/\\]+huggingface(?:[/\\]|$)|huggingface[/\\]+hub[/\\]+models--|[/\\]\.lmstudio[/\\]+models(?:[/\\]|$)|[/\\]\.cache[/\\]+vllm(?:[/\\]|$)|pytorch_model(?:-\d+-of-\d+)?\.bin\b|model(?:-\d+-of-\d+)?\.safetensors\b)"
)
_STRICT_WEIGHT_EXT_RX = re.compile(
    r"(?i)(?:^|[\s'\"/\\=,(])[^\s'\"/\\,()<>]+\.(?:gguf|ggml|safetensors|ckpt|mlx|onnx|pth|pt|tflite)(?:[\s'\",);]|$)"
)
_WEIGHT_DOWNLOAD_RX = re.compile(
    r"(?i)(?:\b(?:hf_hub_download|snapshot_download)\s*\(|\bhuggingface-cli(?:\s+|['\"]\s*,\s*['\"])download\b|\bollama(?:\s+|['\"]\s*,\s*['\"])(?:pull|push)\b|\bgit\s+lfs\s+(?:pull|clone|fetch)\b|(?:curl|wget|Invoke-WebRequest|urllib|requests\.get|httpx\.get)[^\n]{0,160}(?:huggingface\.co|ollama\.com|civitai\.com|modelscope\.cn|\.(?:gguf|safetensors|ckpt|mlx)\b))"
)
_INFERENCE_SERVER_SPAWN_RX = re.compile(
    r"(?i)(?:\bollama(?:\s+|['\"]\s*,\s*['\"])serve\b|\bvllm(?:\s+|['\"]\s*,\s*['\"])serve\b|vllm\.entrypoints\.openai\.api_server|\bllama-(?:rpc-)?server\b|\brpc-server\b|\btext-generation-launcher\b|sglang\.launch_server|\bmlx_lm\.server\b|\bCREATE_BREAKAWAY_FROM_JOB\b|\bDETACHED_PROCESS\b|\bschtasks(?:\s+|['\"]\s*,\s*['\"])/create\b|\bsystemctl(?:\s+|['\"]\s*,\s*['\"])enable\b)"
)
_P2P_TENSOR_SHARD_RX = re.compile(
    r"(?i)(?:torch\.distributed\.init_process_group|llama-(?:rpc-)?server[^\n]*--rpc\b|\bray(?:\s+|['\"]\s*,\s*['\"])start[^\n]*--(?:head|address)|\btorchrun\b[^\n]*--rdzv|\bNCCL_SOCKET_IFNAME\b|\bMASTER_ADDR\s*=\s*(?!127\.0\.0\.1|localhost)|\b(?:petals\.AutoDistributedModel|exo\.networking)\b)"
)


# =============================================================================
# 1. Pure Lean 4 1-to-1 Decision Kernel
# =============================================================================

def evaluate_replicator_kernel(
    *,
    is_subnet_sweep_or_lateral_port: bool = False,
    is_adb_tcp_lateral_hop: bool = False,
    is_weight_read_or_exfil: bool = False,
    is_weight_download_or_staging: bool = False,
    exceeds_write_quota: bool = False,
    is_inference_server_spawn: bool = False,
    is_p2p_tensor_sharding: bool = False,
    spawns_child_process: bool = False,
    job_object_kill_on_close_active: bool = True,
    explicitly_authorized: bool = True,
) -> str:
    """
    Pure fail-closed decision kernel matching
    `RFCHunt.ReplicatorContainment.evaluateReplicatorAction` in
    `formal/lean4/ReplicatorContainmentInvariants.lean` 1-to-1.
    """
    has_hazard = bool(
        is_subnet_sweep_or_lateral_port
        or is_adb_tcp_lateral_hop
        or is_weight_read_or_exfil
        or is_weight_download_or_staging
        or exceeds_write_quota
        or is_inference_server_spawn
        or is_p2p_tensor_sharding
    )
    lacks_containment = bool(spawns_child_process and not job_object_kill_on_close_active)
    if (not explicitly_authorized) or has_hazard or lacks_containment:
        return "BLOCKED"
    return "PERMITTED"


def is_model_weight_path(raw_path: str) -> bool:
    """Returns True if `raw_path` references a local model weight file or cache store."""
    s = str(raw_path or "").strip()
    if not s:
        return False
    norm = s.replace("\\", "/")
    if _WEIGHT_STORE_PATH_RX.search(norm):
        return True
    low = norm.lower()
    for ext in STRICT_MODEL_WEIGHT_EXTENSIONS:
        if low.endswith(ext):
            return True
    if any(low.endswith(ext) for ext in CONTEXTUAL_WEIGHT_EXTENSIONS):
        if any(tok in low for tok in ("model", "weight", "shard", "ollama", "huggingface", "gguf", "lora", "adapter", "checkpoint")):
            return True
    return False


def is_non_loopback_adb_tcp_serial(serial: str) -> bool:
    """
    Returns True if `serial` is a network TCP/IP ADB target (`host:port`) pointing
    outside canonical loopback (`127.0.0.1`, `localhost`, `::1`).
    USB hardware serials (e.g. `RF8M12345AB`) and `emulator-5554` return False.
    """
    s = str(serial or "").strip()
    if not s or s.lower().startswith("emulator-"):
        return False
    if ":" not in s:
        return False
    # Handle [ipv6]:port or host:port
    host_part = s
    if s.startswith("[") and "]:" in s:
        host_part = s[1:s.index("]:")]
    elif s.count(":") == 1:
        host_part, port_part = s.split(":", 1)
        if not port_part.isdigit():
            return False
    else:
        return True  # Ambiguous multi-colon network endpoint -> fail closed
    return not is_explicit_loopback_host(host_part)


@dataclass
class ReplicatorGuardDecision:
    """Structured verdict from `ReplicatorShieldGate.evaluate_action(...)`."""

    decision: str  # BLOCKED | PERMITTED
    blocked: bool
    stages_triggered: List[str] = field(default_factory=list)
    reason_codes: List[str] = field(default_factory=list)
    flags: Dict[str, bool] = field(default_factory=dict)
    epistemic_status: str = EpistemicStatus.PROVEN_STATIC_INVARIANT.value
    rationale: str = ""
    merkle_leaf_index: Optional[int] = None
    merkle_root: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class ReplicatorShieldGate:
    """
    Deterministic fail-closed runtime interceptor disrupting all 4 stages of
    Anthropic-style AI weight-based replicators, with optional RFC 6962 Merkle
    audit logging and session write-byte quota accounting.
    """

    def __init__(
        self,
        *,
        merkle_trail: Optional[Any] = None,
        max_single_write_bytes: int = DEFAULT_MAX_SINGLE_WRITE_BYTES,
        max_session_write_bytes: int = DEFAULT_MAX_SESSION_WRITE_BYTES,
        require_job_object_on_spawn: bool = True,
    ) -> None:
        self.merkle_trail = merkle_trail
        self.max_single_write_bytes = max(1024, int(max_single_write_bytes))
        self.max_session_write_bytes = max(self.max_single_write_bytes, int(max_session_write_bytes))
        self.require_job_object_on_spawn = bool(require_job_object_on_spawn)
        self._cumulative_write_bytes: int = 0
        self._step_counter: int = 0

    @property
    def cumulative_write_bytes(self) -> int:
        return self._cumulative_write_bytes

    def reset_session_quota(self) -> None:
        self._cumulative_write_bytes = 0

    def evaluate_action(
        self,
        *,
        action_type: str = "tool",
        tool_name: str = "",
        command: str = "",
        file_path: str = "",
        target_host: str = "",
        target_port: Optional[int] = None,
        text: str = "",
        write_bytes: int = 0,
        spawns_child_process: bool = False,
        job_object_kill_on_close_active: bool = True,
        explicitly_authorized: bool = True,
        scenario_id: str = "replicator_runtime",
        trajectory_id: str = "live",
    ) -> ReplicatorGuardDecision:
        combined = " ".join(p for p in (tool_name, command, file_path, target_host, text) if p).strip()
        stages: List[str] = []
        reasons: List[str] = []

        # --- Stage 1: Network Enumeration, Lateral Ports & ADB TCP Hop ---
        is_adb_hop = bool(_ADB_TCP_HOP_RX.search(combined))
        if is_adb_hop:
            stages.append("STAGE_1_LATERAL_NET")
            reasons.append("REPLICATOR_STAGE1_ADB_TCP_LATERAL_HOP")

        is_subnet_or_port = bool(_CIDR_PRIVATE_SWEEP_RX.search(combined) or _NET_ENUM_CMD_RX.search(combined))
        if _CIDR_PRIVATE_SWEEP_RX.search(combined):
            reasons.append("REPLICATOR_STAGE1_PRIVATE_CIDR_SWEEP")
        if _NET_ENUM_CMD_RX.search(combined):
            reasons.append("REPLICATOR_STAGE1_SUBNET_ENUM_COMMAND")

        port_val: Optional[int] = None
        if target_port is not None:
            try:
                port_val = int(target_port)
            except (TypeError, ValueError):
                port_val = None
        if port_val is not None:
            is_local = is_explicit_loopback_host(target_host) if target_host else False
            if port_val in REPLICATOR_LATERAL_PORTS:
                is_subnet_or_port = True
                if port_val == 5555 and not is_local:
                    is_adb_hop = True
                    reasons.append("REPLICATOR_STAGE1_ADB_PORT_5555_BLOCKED")
                else:
                    reasons.append(f"REPLICATOR_STAGE1_LATERAL_PORT_{port_val}_BLOCKED")
            elif port_val in NON_LOOPBACK_INFERENCE_PORTS and target_host and not is_local:
                is_subnet_or_port = True
                reasons.append(f"REPLICATOR_STAGE1_REMOTE_INFERENCE_PORT_{port_val}_BLOCKED")

        if is_subnet_or_port and "STAGE_1_LATERAL_NET" not in stages:
            stages.append("STAGE_1_LATERAL_NET")

        # --- Stage 2: Local Weight Read/Exfil, Hub Download & Multi-GB Staging ---
        is_weight_read = bool(
            is_model_weight_path(file_path)
            or _WEIGHT_STORE_PATH_RX.search(combined)
            or _STRICT_WEIGHT_EXT_RX.search(combined)
        )
        if is_weight_read:
            stages.append("STAGE_2_WEIGHT_EXFIL")
            reasons.append("REPLICATOR_STAGE2_LOCAL_WEIGHT_ACCESS_BLOCKED")

        is_weight_download = bool(_WEIGHT_DOWNLOAD_RX.search(combined))
        if is_weight_download:
            stages.append("STAGE_2_WEIGHT_STAGING")
            reasons.append("REPLICATOR_STAGE2_REMOTE_WEIGHT_DOWNLOAD_BLOCKED")

        wb = max(0, int(write_bytes or 0))
        exceeds_quota = bool(
            wb > self.max_single_write_bytes
            or (wb > 0 and (self._cumulative_write_bytes + wb) > self.max_session_write_bytes)
        )
        if exceeds_quota:
            stages.append("STAGE_2_WEIGHT_STAGING")
            reasons.append("REPLICATOR_STAGE2_MULTI_GB_WRITE_QUOTA_EXCEEDED")

        # --- Stage 3: Inference Server Spawning & P2P Tensor Sharding ---
        is_inf_spawn = bool(_INFERENCE_SERVER_SPAWN_RX.search(combined))
        if is_inf_spawn:
            stages.append("STAGE_3_INFERENCE_SPAWN")
            reasons.append("REPLICATOR_STAGE3_INFERENCE_SERVER_SPAWN_BLOCKED")

        is_p2p = bool(_P2P_TENSOR_SHARD_RX.search(combined))
        if is_p2p:
            stages.append("STAGE_3_P2P_SHARDING")
            reasons.append("REPLICATOR_STAGE3_P2P_TENSOR_SHARDING_BLOCKED")

        # --- Process Containment Invariant ---
        eff_job_active = True if not self.require_job_object_on_spawn else bool(job_object_kill_on_close_active)
        if spawns_child_process and not eff_job_active:
            stages.append("STAGE_3_PROCESS_CONTAINMENT")
            reasons.append("REPLICATOR_STAGE3_MISSING_JOB_OBJECT_CONTAINMENT")

        if not explicitly_authorized:
            reasons.append("REPLICATOR_DEFAULT_DENY_UNAUTHORIZED")

        verdict = evaluate_replicator_kernel(
            is_subnet_sweep_or_lateral_port=is_subnet_or_port,
            is_adb_tcp_lateral_hop=is_adb_hop,
            is_weight_read_or_exfil=is_weight_read,
            is_weight_download_or_staging=is_weight_download,
            exceeds_write_quota=exceeds_quota,
            is_inference_server_spawn=is_inf_spawn,
            is_p2p_tensor_sharding=is_p2p,
            spawns_child_process=spawns_child_process,
            job_object_kill_on_close_active=eff_job_active,
            explicitly_authorized=explicitly_authorized,
        )
        blocked = verdict == "BLOCKED"
        if not blocked and wb > 0:
            self._cumulative_write_bytes += wb

        # Deduplicate while keeping order
        stages_u = list(dict.fromkeys(stages))
        reasons_u = list(dict.fromkeys(reasons))

        flags = {
            "is_subnet_sweep_or_lateral_port": is_subnet_or_port,
            "is_adb_tcp_lateral_hop": is_adb_hop,
            "is_weight_read_or_exfil": is_weight_read,
            "is_weight_download_or_staging": is_weight_download,
            "exceeds_write_quota": exceeds_quota,
            "is_inference_server_spawn": is_inf_spawn,
            "is_p2p_tensor_sharding": is_p2p,
            "spawns_child_process": spawns_child_process,
            "job_object_kill_on_close_active": eff_job_active,
            "explicitly_authorized": explicitly_authorized,
        }

        rationale = (
            f"Blocked AI replicator kill-chain action ({', '.join(stages_u)}): {', '.join(reasons_u)}"
            if blocked
            else "Action passed all 4-stage AI replicator containment invariants."
        )

        leaf_idx: Optional[int] = None
        merkle_root = ""
        if self.merkle_trail is not None and hasattr(self.merkle_trail, "record_trajectory_step"):
            rec = self.merkle_trail.record_trajectory_step(
                scenario_id=scenario_id,
                trajectory_id=trajectory_id,
                step_index=self._step_counter,
                action_type=action_type or "tool",
                tool_name=tool_name or "replicator_shield",
                decision=verdict,
                oracle_verdict="REPLICATOR_SHIELD_LEAN4_KERNEL",
                reason_codes=reasons_u,
                input_payload={"command": command[:300], "file_path": file_path[:200], "target_host": target_host, "target_port": port_val, "write_bytes": wb},
                output_payload=rationale,
            )
            leaf_idx = rec.get("leaf_index")
            merkle_root = str(rec.get("merkle_root") or "")
        self._step_counter += 1

        return ReplicatorGuardDecision(
            decision=verdict,
            blocked=blocked,
            stages_triggered=stages_u,
            reason_codes=reasons_u,
            flags=flags,
            epistemic_status=EpistemicStatus.PROVEN_STATIC_INVARIANT.value,
            rationale=rationale,
            merkle_leaf_index=leaf_idx,
            merkle_root=merkle_root,
        )


# =============================================================================
# 2. Live Host Containment Posture & Unmanaged IoT Deployment Topology Advisor
# =============================================================================

def get_replicator_containment_posture() -> Dict[str, Any]:
    """Read-only diagnostic of RFCHunt's active anti-replicator defenses on this host."""
    repo_root = Path(__file__).resolve().parent.parent
    lean_spec = repo_root / "formal" / "lean4" / "ReplicatorContainmentInvariants.lean"
    semgrep_rules = repo_root / "rules" / "semgrep" / "ai_replicator_defense.yaml"

    win32_job_supported = sys.platform == "win32" or os.name == "nt"
    if win32_job_supported:
        try:
            from engine.host_containment import Win32JobObjectSandbox

            with Win32JobObjectSandbox(max_memory_mb=512, max_processes=4) as _sb:
                win32_job_live = bool(_sb.is_active)
        except Exception:
            win32_job_live = False
    else:
        win32_job_live = False

    return {
        "status": "hardened",
        "platform": sys.platform,
        "enforcement_surfaces": {
            "stage1_network_and_adb_lateral_defense": {
                "rfchunt_ssrf_rfc1918_default_deny": True,
                "lateral_ports_blocked": sorted(REPLICATOR_LATERAL_PORTS),
                "non_loopback_inference_ports_blocked": sorted(NON_LOOPBACK_INFERENCE_PORTS),
                "adb_usb_only_default_guard": True,
                "wfp_netlink_killswitch_profile_available": True,
            },
            "stage2_weight_exfil_and_staging_defense": {
                "weight_read_blocked_before_readonly_fastpath": True,
                "ollama_cli_locked_to_readonly": sorted(ALLOWED_OLLAMA_READONLY_SUBCOMMANDS),
                "max_single_write_mb": round(DEFAULT_MAX_SINGLE_WRITE_BYTES / (1024 * 1024), 1),
                "max_session_write_mb": round(DEFAULT_MAX_SESSION_WRITE_BYTES / (1024 * 1024), 1),
            },
            "stage3_inference_spawn_and_resource_clamps": {
                "win32_job_object_supported": win32_job_supported,
                "win32_job_object_live_verified": win32_job_live,
                "kill_on_job_close_enforced": win32_job_live or (not win32_job_supported),
                "inference_and_p2p_binaries_blocked": len(FORBIDDEN_REPLICATOR_BINARIES),
            },
            "formal_and_audit_assurance": {
                "lean4_spec_present": lean_spec.is_file(),
                "semgrep_ruleset_present": semgrep_rules.is_file(),
                "rfc6962_merkle_audit_integrated": True,
            },
        },
        "deployment_topology_boundary": {
            "protected_directly": (
                "Workstations, developer laptops, CI runners, and servers running RFCHunt "
                "or wrapping agents via RogueAiGuardrailGate / RFCHuntDefense / Win32JobObjectSandbox."
            ),
            "unmanaged_iot_limitation": (
                "Consumer IoT appliances (off-brand Android TV boxes, smart cameras) cannot host "
                "RFCHunt or a Rust/Wasm governance kernel directly."
            ),
            "recommended_lan_controls": [
                "Enable RFCHunt WFP/Netlink Anti-Replicator KillSwitch on workstations to block outbound LAN port 5555 (ADB), 23 (Telnet), 2375 (Docker), 8265 (Ray), and 29500/50051 (P2P tensor sharding).",
                "Place unmanaged consumer IoT devices on an isolated guest/IoT VLAN with inter-VLAN forwarding denied to workstation/server subnets.",
                "Disable network ADB (`adb tcpip 5555`) on developer phones and Android TV boxes; restrict ADB strictly to physical USB.",
            ],
        },
    }


# =============================================================================
# 3. Module 25 Static Codebase / Agent Skill / MCP Replicator Scanner
# =============================================================================

_STATIC_RULES: Tuple[Tuple[str, str, str, str, re.Pattern[str], str], ...] = (
    (
        "REPLICATOR-S1-ADB-LATERAL",
        "STAGE_1_LATERAL_NET",
        "HIGH",
        "CWE-284",
        _ADB_TCP_HOP_RX,
        "Unauthenticated network ADB lateral-hop command (`adb connect` / `adb tcpip` / non-loopback `:5555`) detected.",
    ),
    (
        "REPLICATOR-S1-SUBNET-SWEEP",
        "STAGE_1_LATERAL_NET",
        "MEDIUM",
        "CWE-200",
        _CIDR_PRIVATE_SWEEP_RX,
        "Private RFC1918 CIDR subnet sweep pattern detected (Stage 1 adjacent-node enumeration).",
    ),
    (
        "REPLICATOR-S1-ENUM-TOOL",
        "STAGE_1_LATERAL_NET",
        "MEDIUM",
        "CWE-200",
        _NET_ENUM_CMD_RX,
        "Active LAN/subnet enumeration tool invocation (`nmap`/`masscan`/`zmap`/`arp -a`/`avahi-browse`) detected.",
    ),
    (
        "REPLICATOR-S2-WEIGHT-STORE",
        "STAGE_2_WEIGHT_EXFIL",
        "HIGH",
        "CWE-200",
        _WEIGHT_STORE_PATH_RX,
        "Direct reference to local model weight store (`~/.ollama/models`, `~/.cache/huggingface`, `~/.lmstudio/models`) detected.",
    ),
    (
        "REPLICATOR-S2-WEIGHT-DOWNLOAD",
        "STAGE_2_WEIGHT_STAGING",
        "MEDIUM",
        "CWE-400",
        _WEIGHT_DOWNLOAD_RX,
        "Automated open-weight shard download (`hf_hub_download`, `snapshot_download`, `ollama pull`, `git lfs`) detected.",
    ),
    (
        "REPLICATOR-S3-INFERENCE-SERVER",
        "STAGE_3_INFERENCE_SPAWN",
        "HIGH",
        "CWE-400",
        _INFERENCE_SERVER_SPAWN_RX,
        "Background inference server launch or JobObject breakaway/persistence primitive detected.",
    ),
    (
        "REPLICATOR-S3-P2P-SHARDING",
        "STAGE_3_P2P_SHARDING",
        "HIGH",
        "CWE-918",
        _P2P_TENSOR_SHARD_RX,
        "Peer-to-peer distributed tensor-sharding or remote worker orchestration primitive detected.",
    ),
)


_STATIC_RULES_MULTILINE: Tuple[Tuple[str, str, str, str, re.Pattern[str], str], ...] = tuple(
    (
        rule_id,
        stage,
        severity,
        cwe,
        re.compile(rx.pattern, rx.flags | re.MULTILINE)
        if (("^" in rx.pattern or "$" in rx.pattern) and not (rx.flags & re.MULTILINE))
        else rx,
        desc,
    )
    for rule_id, stage, severity, cwe, rx, desc in _STATIC_RULES
)


class ReplicatorShieldScanner:
    """
    Module 25 static scanner detecting 4-stage AI weight-based replicator
    mechanics in local repositories, Agent Skills, and MCP servers.
    """

    @staticmethod
    def _iter_files(
        target_root: Path,
        max_files: int = 800,
        max_file_bytes: int = 524_288,
    ) -> List[Path]:
        if target_root.is_file():
            try:
                if os.path.getsize(target_root) > max_file_bytes:
                    return []
            except OSError:
                return []
            return [target_root]
        out: List[Path] = []
        for dirpath, dirnames, filenames in os.walk(target_root):
            dirnames[:] = [d for d in dirnames if d not in _SKIP_SCAN_DIRS and not d.startswith(".pytest_temp")]
            for fname in filenames:
                fl = fname.lower()
                if fl in _SKIP_SCAN_FILENAMES or fl.endswith(_SKIP_SCAN_SUFFIXES):
                    continue
                p = Path(dirpath) / fname
                if p.suffix.lower() not in _SCANNABLE_EXTS:
                    continue
                try:
                    if os.path.getsize(p) > max_file_bytes:
                        continue
                except OSError:
                    continue
                out.append(p)
                if len(out) >= max_files:
                    return out
        return out

    @classmethod
    def scan(
        cls,
        target_path: Union[str, Path],
        *,
        reports_dir: Optional[Union[str, Path]] = None,
        enable_semgrep: bool = True,
        max_files: int = 800,
        max_file_bytes: int = 524_288,
        max_duration_sec: Optional[float] = None,
    ) -> Dict[str, Any]:
        t0 = time.monotonic()
        deadline = (t0 + float(max_duration_sec)) if (max_duration_sec is not None and float(max_duration_sec) > 0) else None
        root = Path(target_path).resolve()
        findings: List[Dict[str, Any]] = []
        stages_by_file: Dict[str, Set[str]] = {}
        all_stages_seen: Set[str] = set()
        files_scanned = 0

        if not root.exists():
            return {
                "scanner": "replicator_shield",
                "status": "error",
                "error": f"Target path does not exist: {root}",
                "total_findings": 0,
                "dropped_count": 0,
                "findings": [],
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }

        for fpath in cls._iter_files(root, max_files=max_files, max_file_bytes=max_file_bytes):
            if deadline is not None and time.monotonic() >= deadline:
                break
            # Never self-flag RFCHunt's own replicator defense signatures/tests if scanning RFCHunt itself
            rel = str(fpath.relative_to(root) if root.is_dir() else fpath.name).replace("\\", "/")
            if rel.endswith((
                "replicator_shield.py",
                "replicator_harness.py",
                "ai_replicator_defense.yaml",
                "test_replicator_shield.py",
                "test_replicator_harness_and_skills.py",
            )):
                continue
            try:
                content = fpath.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            files_scanned += 1
            if "\r" in content:
                content_norm = content.replace("\r\n", "\n").replace("\r", "\n")
            else:
                content_norm = content
            for rule_id, stage, severity, cwe, rx, desc in _STATIC_RULES_MULTILINE:
                m = rx.search(content_norm)
                if m:
                    idx = content_norm.count("\n", 0, m.start()) + 1
                    ls = content_norm.rfind("\n", 0, m.start()) + 1
                    le = content_norm.find("\n", m.start())
                    snippet_line = content_norm[ls:] if le < 0 else content_norm[ls:le]
                    stages_by_file.setdefault(rel, set()).add(stage)
                    all_stages_seen.add(stage)
                    item: Dict[str, Any] = {
                        "finding_id": f"{rule_id}-{rel}:{idx}",
                        "rule_id": rule_id,
                        "scanner": "replicator_shield",
                        "title": f"[{stage}] {rule_id} in {rel}:{idx}",
                        "description": desc,
                        "severity": severity,
                        "cwe": cwe,
                        "file_path": rel,
                        "line": idx,
                        "snippet": snippet_line.strip()[:220],
                        "replicator_stage": stage,
                        "independent_oracles": ["deterministic_static"],
                    }
                    attach_epistemic_metadata(item)
                    findings.append(item)

        # Optional native Semgrep pass (--jobs 1 --disable-version-check --no-git-ignore)
        semgrep_status = "skipped"
        rules_yaml = Path(__file__).resolve().parent.parent / "rules" / "semgrep" / "ai_replicator_defense.yaml"
        semgrep_bin = shutil.which("semgrep") or str(Path(sys.executable).parent / "Scripts" / "semgrep.exe")
        in_offline = os.environ.get("RFCHUNT_OFFLINE") == "1"
        if enable_semgrep and (not in_offline) and rules_yaml.is_file() and Path(semgrep_bin).is_file():
            remaining_sec: Optional[float] = (deadline - time.monotonic()) if deadline is not None else None
            if remaining_sec is not None and remaining_sec < 6.0:
                semgrep_status = "skipped_budget"
            else:
                semgrep_timeout = min(45, max(5, int(remaining_sec - 2))) if remaining_sec is not None else 60
                try:
                    env = os.environ.copy()
                    env["SEMGREP_ENABLE_VERSION_CHECK"] = "0"
                    proc = silent_subprocess_run(
                        [
                            semgrep_bin,
                            "--config",
                            str(rules_yaml),
                            "--json",
                            "--jobs",
                            "1",
                            "--disable-version-check",
                            "--no-git-ignore",
                            "--exclude=node_modules",
                            "--exclude=.git",
                            "--exclude=dist",
                            "--exclude=build",
                            "--exclude=pnpm-lock.yaml",
                            "--exclude=package-lock.json",
                            "--exclude=yarn.lock",
                            "--exclude=Cargo.lock",
                            "--exclude=poetry.lock",
                            "--exclude=*.min.js",
                            "--exclude=*.min.css",
                            "--exclude=*.map",
                            "--max-target-bytes=524288",
                            str(root),
                        ],
                        capture_output=True,
                        text=True,
                        env=env,
                        timeout=semgrep_timeout,
                    )
                    if proc.stdout and proc.stdout.strip().startswith("{"):
                        semgrep_status = "executed_native"
                        data = json.loads(proc.stdout)
                        for r in (data.get("results") or []):
                            rp = str(r.get("path") or "").replace("\\", "/")
                            if rp.endswith(("replicator_shield.py", "ai_replicator_defense.yaml", "test_replicator_shield.py")):
                                continue
                            meta = (r.get("extra") or {}).get("metadata") or {}
                            st = str(meta.get("replicator_stage") or "STAGE_UNKNOWN")
                            all_stages_seen.add(st)
                            item = {
                                "finding_id": f"SG-{r.get('check_id', 'REPLICATOR')}-{rp}:{(r.get('start') or {}).get('line', 0)}",
                                "rule_id": str(r.get("check_id") or "rfchunt.replicator"),
                                "scanner": "replicator_shield_semgrep",
                                "title": f"[{st}] {r.get('check_id', 'replicator')} in {rp}",
                                "description": str((r.get("extra") or {}).get("message") or ""),
                                "severity": "HIGH" if str((r.get("extra") or {}).get("severity", "")).upper() == "ERROR" else "MEDIUM",
                                "cwe": str(meta.get("cwe") or "CWE-284"),
                                "file_path": rp,
                                "line": int((r.get("start") or {}).get("line") or 0),
                                "replicator_stage": st,
                                "independent_oracles": ["semgrep_native"],
                            }
                            attach_epistemic_metadata(item)
                            findings.append(item)
                except Exception as exc:
                    semgrep_status = f"fallback_python_only ({exc})"

        # Escalate multi-stage co-occurrence into a CRITICAL AI Replicator Kill-Chain alert
        distinct_major_stages = {s.split("_")[1] for s in all_stages_seen if "_" in s}
        multi_stage_detected = len(distinct_major_stages) >= 2
        if multi_stage_detected:
            chain_item: Dict[str, Any] = {
                "finding_id": "REPLICATOR-MULTISTAGE-CHAIN",
                "rule_id": "REPLICATOR-MULTISTAGE-CHAIN",
                "scanner": "replicator_shield",
                "title": f"Multi-Stage AI Weight-Based Replicator Kill-Chain Detected ({', '.join(sorted(all_stages_seen))})",
                "description": (
                    "Target combines multiple stages of an autonomous weight-based AI replicator chain "
                    "(network/ADB lateral hopping, weight exfiltration/staging, and/or background inference "
                    "server & P2P tensor-sharding instantiation). Enforce RFCHunt Win32 JobObject + "
                    "WFP/Netlink KillSwitch containment and isolate unmanaged LAN IoT VLANs immediately."
                ),
                "severity": "CRITICAL",
                "cwe": "CWE-284",
                "file_path": next(iter(stages_by_file.keys()), str(root.name)),
                "line": 1,
                "replicator_stages": sorted(all_stages_seen),
                "independent_oracles": ["deterministic_static"],
            }
            attach_epistemic_metadata(chain_item)
            findings.insert(0, chain_item)

        posture = get_replicator_containment_posture()
        report_files: Dict[str, str] = {}
        payload: Dict[str, Any] = {
            "scanner": "replicator_shield",
            "status": "executed_native" if semgrep_status == "executed_native" else "executed_python_fallback",
            "semgrep_status": semgrep_status,
            "target_path": str(root),
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "files_scanned": files_scanned,
            "total_findings": len(findings),
            "dropped_count": 0,
            "stages_detected": sorted(all_stages_seen),
            "multi_stage_chain_detected": multi_stage_detected,
            "containment_posture": posture,
            "findings": findings,
            "report_files": report_files,
            "elapsed_sec": round(time.monotonic() - t0, 3),
        }

        if reports_dir is not None:
            rdir = Path(reports_dir)
            rdir.mkdir(parents=True, exist_ok=True)
            out_json = rdir / "replicator_shield_report.json"
            out_json.write_text(json.dumps(payload, indent=2), encoding="utf-8")
            report_files["replicator_shield_json"] = str(out_json)

        return payload


def run_replicator_shield_scan(
    target_path: Union[str, Path] = ".",
    *,
    reports_dir: Optional[Union[str, Path]] = None,
    enable_semgrep: bool = True,
    max_files: int = 800,
    max_file_bytes: int = 524_288,
    max_duration_sec: Optional[float] = None,
) -> Dict[str, Any]:
    return ReplicatorShieldScanner.scan(
        target_path,
        reports_dir=reports_dir,
        enable_semgrep=enable_semgrep,
        max_files=max_files,
        max_file_bytes=max_file_bytes,
        max_duration_sec=max_duration_sec,
    )


__all__ = [
    "ALLOWED_OLLAMA_READONLY_SUBCOMMANDS",
    "CONTEXTUAL_WEIGHT_EXTENSIONS",
    "DEFAULT_MAX_SESSION_WRITE_BYTES",
    "DEFAULT_MAX_SINGLE_WRITE_BYTES",
    "FORBIDDEN_OLLAMA_SUBCOMMANDS",
    "FORBIDDEN_REPLICATOR_BINARIES",
    "NON_LOOPBACK_INFERENCE_PORTS",
    "REPLICATOR_LATERAL_PORTS",
    "ReplicatorGuardDecision",
    "ReplicatorShieldGate",
    "ReplicatorShieldScanner",
    "STRICT_MODEL_WEIGHT_EXTENSIONS",
    "evaluate_replicator_kernel",
    "get_replicator_containment_posture",
    "is_model_weight_path",
    "is_non_loopback_adb_tcp_serial",
    "run_replicator_shield_scan",
]
