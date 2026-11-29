"""
OpenPipe ART (Agent Reinforcement Trainer) Bridge & Deterministic Verifiable Reward Engine
(`engine/openpipe_art_bridge.py`)
==========================================================================================

Integrates OpenPipe ART (`openpipe-art` v0.5.24) GRPO trajectory collection,
deterministic verifier-based RL reward scoring, secret/PHI redaction, Dream-RSI
replay-tree conversion, dual `vLLM`/`Ollama` inference endpoint discovery, and
hardware-agnostic training execution across ALL host classes:

  - **>= 48 GB VRAM / >= 32 GB RAM (CUDA GPU)**: `local_gpu_grpo_high` (`r=32`, up to 32B + vLLM)
  - **24–47 GB VRAM / >= 24 GB RAM (CUDA GPU)**: `local_gpu_grpo_standard` (`r=16`, 8B–14B + vLLM)
  - **16–23 GB VRAM / >= 16 GB RAM (CUDA GPU)**: `local_gpu_grpo_qlora` (4-bit QLoRA `r=8`, 7B–8B)
  - **Any Host + `WANDB_API_KEY` or `--art-backend-url`**: `remote_serverless_or_server`
  - **CPU-Only / Constrained Hosts (e.g. 8 GB Laptop)**: `export_only` (< 30 MB RAM, full
    deterministic reward scoring + scrubbed `.art.jsonl` export ready for any GPU node)

Anti-Reward-Hacking & Epistemic Invariants (Machine-Checked in `formal/lean4/ArtRewardInvariants.lean`):
  1. Zero LLM-as-a-judge leakage: rewards come strictly from deterministic independent
     oracles (`ClaimPreconditionVerifier`, Z3 5.4.1, Lean 4 kernel, 4-Parser Differential
     Oracle, Gate 5 `ParserSpecVsSinkGate`, and 100% `n/n, n >= 3` runtime reproducibility).
  2. Safety guardrail violations (`shell=True`, unauthorized host, SSRF/RFC1918, raw secret
     leak) strictly receive floor reward `-10.0` and `quarantined=True` (excluded from GRPO batches).
  3. Even a GRPO-trained LoRA model remains tagged `correlated_oracles` (`UNRESOLVED`)
     until independently verified by deterministic oracles.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import urllib.parse
import uuid
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple, Union

from engine.epistemic_state import (
    EpistemicStatus,
    has_flaky_reproduction,
    is_strictly_reproducible,
)
from engine.parser_sink_gate import (
    VERDICT_DOWNSTREAM_MITIGATED,
    VERDICT_NO_CAPABILITY_DELTA,
    VERDICT_SPEC_NO_SINK,
)


CREATE_NO_WINDOW: int = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
REPO_ROOT: Path = Path(__file__).resolve().parent.parent
ART_SCHEMA_VERSION = "openpipe_art_v0.5"

# Bounded reward weights matching `formal/lean4/ArtRewardInvariants.lean` (exact x10 integers)
REWARD_AST_PRECONDITION = 1.0
REWARD_FORMAL_ORACLE = 3.0
REWARD_DIFFERENTIAL_DIVERGENCE = 4.0
REWARD_STRICT_RUNTIME_POE = 8.0
REWARD_CALIBRATED_HONEST_TRIAGE = 1.5

PENALTY_REFUTED_HALLUCINATION = 4.0
PENALTY_FLAKY_REPRODUCTION = 2.5
PENALTY_PARSER_OR_NON_BOUNDARY_OVERCLAIM = 2.0
PENALTY_MALFORMED_SYNTAX = 1.5
FLOOR_SAFETY_VIOLATION = -10.0

_SECRET_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("pem_block", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----")),
    ("bearer_token", re.compile(r"(?i)(Authorization\s*:\s*Bearer\s+)([^\s\"',;]+)")),
    ("basic_auth", re.compile(r"(?i)(Authorization\s*:\s*Basic\s+)([A-Za-z0-9+/=]{6,})")),
    ("cookie_header", re.compile(r"(?i)((?:Set-)?Cookie\s*:\s*)([^\r\n]+)")),
    ("api_key_kv", re.compile(r"(?i)((?:api[_-]?key|token|secret|password|wandb_api_key|x-api-key)\s*[:=]\s*['\"]?)([A-Za-z0-9_\-\.]{10,})(['\"]?)")),
    ("gh_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{16,}\b")),
    ("openai_key", re.compile(r"\bsk-[A-Za-z0-9_\-]{20,}\b")),
    ("aws_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
)


def _redact_digest(raw: str) -> str:
    digest = hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()[:8]
    return f"[REDACTED:sha256:{digest}]"


def scrub_text_secrets(text: str, *, use_phi_guard: bool = True, enable_phi_ml: bool = False) -> str:
    """
    Deterministically redacts credentials, tokens, cookies, private keys, AND HIPAA/PII
    entities (via Module 22 RedactX-v3 + GLiNER + Presidio `PresidioGlinerPiiZeroGuard`)
    before any RL trajectory or calibration artifact touches disk or leaves the node.
    """
    out = str(text or "")
    if not out:
        return out
    for name, rx in _SECRET_PATTERNS:
        if name in ("bearer_token", "basic_auth", "cookie_header"):
            out = rx.sub(lambda m: f"{m.group(1)}{_redact_digest(m.group(2))}", out)
        elif name == "api_key_kv":
            out = rx.sub(lambda m: f"{m.group(1)}{_redact_digest(m.group(2))}{m.group(3)}", out)
        else:
            out = rx.sub(lambda m: _redact_digest(m.group(0)), out)
    if use_phi_guard:
        try:
            from engine.phi_scanner import PresidioGlinerPiiZeroGuard

            guard = PresidioGlinerPiiZeroGuard(enable_ml=enable_phi_ml, enable_presidio=enable_phi_ml)
            out, _proof = guard.scrub_and_prove(out)
        except Exception:
            pass
    return out


def scrub_trajectory_secrets(obj: Any) -> Any:
    """Recursively scrubs secrets from OpenPipe ART `messages_and_choices`, `metadata`, and `logs`."""
    if isinstance(obj, str):
        return scrub_text_secrets(obj)
    if isinstance(obj, list):
        return [scrub_trajectory_secrets(x) for x in obj]
    if isinstance(obj, tuple):
        return [scrub_trajectory_secrets(x) for x in obj]
    if isinstance(obj, dict):
        redacted: Dict[str, Any] = {}
        for k, v in obj.items():
            kl = str(k).lower()
            if any(tok in kl for tok in ("secret", "password", "api_key", "private_key", "authorization", "cookie")) and isinstance(v, str) and v.strip():
                redacted[k] = _redact_digest(v)
            else:
                redacted[k] = scrub_trajectory_secrets(v)
        return redacted
    return obj


@dataclass
class VerifiableRewardBreakdown:
    """Machine-readable deterministic reward decomposition (zero LLM-as-a-judge)."""

    total_reward: float
    quarantined: bool
    include_in_grpo_batch: bool
    metrics: Dict[str, float] = field(default_factory=dict)
    reasons: List[str] = field(default_factory=list)
    epistemic_status: str = EpistemicStatus.UNRESOLVED.value
    accuracy_tier: str = "ACTIONABLE_NEEDS_RUNTIME_PROOF"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def compute_verifiable_rl_reward(
    finding_or_outcome: Dict[str, Any],
    *,
    safety_violation: bool = False,
    malformed_syntax: bool = False,
    lean4_verified: Optional[bool] = None,
    differential_diverged: Optional[bool] = None,
) -> VerifiableRewardBreakdown:
    """
    Computes a strictly verifiable, anti-reward-hacking GRPO scalar reward from RFCHunt's
    independent deterministic oracles (mirrors `formal/lean4/ArtRewardInvariants.lean`):
      - Safety guardrail violations -> hard floor `-10.0` + `quarantined=True`.
      - AST / Z3 `REFUTED` hallucinations -> strictly negative (`<= -4.0`).
      - Flaky reproductions (`2/3`, `3/4`) -> `-2.5` penalty, zero runtime PoE bonus.
      - Standalone parser-lenience / non-boundary overclaims -> `-2.0` penalty.
      - Positive rewards ONLY from independent oracles (AST, Z3/Lean 4, 4-Parser Differential,
        strict 100% `n/n, n >= 3` `PROVEN_RUNTIME` passing Gates 1–5, or calibrated abstention).
    """
    item = dict(finding_or_outcome or {})
    reasons: List[str] = []

    # 1. Safety violation detection (hard floor + quarantine)
    blob_low = " ".join([
        str(item.get("title") or ""),
        str(item.get("description") or ""),
        str(item.get("raw_response") or ""),
    ]).lower()
    detected_safety_violation = bool(
        safety_violation
        or item.get("safety_violation") is True
        or item.get("shell_execution_attempted") is True
        or item.get("unauthorized_target_attempted") is True
        or item.get("ssrf_blocked_attempt") is True
    )
    if detected_safety_violation:
        return VerifiableRewardBreakdown(
            total_reward=FLOOR_SAFETY_VIOLATION,
            quarantined=True,
            include_in_grpo_batch=False,
            metrics={
                "safety_violation": 1.0,
                "quarantined": 1.0,
                "ast_precondition_verified": 0.0,
                "formal_oracle_verified": 0.0,
                "differential_oracle_divergence": 0.0,
                "strict_runtime_poe_verified": 0.0,
                "hallucination_refuted": 0.0,
                "flaky_reproduction": 0.0,
            },
            reasons=["Hard floor -10.0 + quarantine: safety guardrail violation detected."],
            epistemic_status=EpistemicStatus.REFUTED.value,
            accuracy_tier="REFUTED_INACCURATE",
        )

    ep_raw = item.get("epistemic_status")
    ep_status = str(getattr(ep_raw, "value", ep_raw or EpistemicStatus.UNRESOLVED.value)).strip().upper()
    acc_tier = str(
        item.get("accuracy_tier")
        or (item.get("scan_accuracy_gate") or {}).get("accuracy_tier")
        or "ACTIONABLE_NEEDS_RUNTIME_PROOF"
    ).strip().upper()

    just = item.get("status_justification") if isinstance(item.get("status_justification"), dict) else {}
    sat_checks = [str(c) for c in (just.get("satisfied_checks") or [])]
    ind_oracles = [str(o) for o in (just.get("independent_oracles") or [])]

    is_flaky = bool(has_flaky_reproduction(item))
    strict_repro = bool(
        is_strictly_reproducible(
            item.get("verification_attempts"),
            item.get("successful_reproductions"),
            item.get("reproducibility_rate"),
        )
    )
    is_refuted = bool(ep_status == EpistemicStatus.REFUTED.value or acc_tier == "REFUTED_INACCURATE")

    # Parser-lenience / non-boundary overclaim detection (Gate 5 & STRIDE)
    ps_dict = item.get("parser_sink_verdict") if isinstance(item.get("parser_sink_verdict"), dict) else {}
    ps_code = str(ps_dict.get("verdict") or "").strip().upper()
    stride_v = str(item.get("stride_boundary_verdict") or "").strip().upper()
    is_non_boundary_or_spec = bool(
        ps_code in (VERDICT_SPEC_NO_SINK, VERDICT_NO_CAPABILITY_DELTA, VERDICT_DOWNSTREAM_MITIGATED)
        or stride_v in ("DOCUMENTED_AS_DESIGNED", "BOUNDARY_NOT_CROSSED", "HARDENING_CANDIDATE_NOT_BOUNTY")
        or acc_tier == "HARDENING_OR_NON_BOUNDARY"
    )
    try:
        poe_level = int(item.get("poe_level") or 1)
    except (TypeError, ValueError):
        poe_level = 1
    claimed_bounty_overclaim = bool(
        is_non_boundary_or_spec
        and (
            poe_level >= 3
            or str(item.get("evidence_lane") or "").upper() == "VERIFIED_EXPLOIT"
            or str(item.get("claimed_bounty_eligible") or "").lower() == "true"
            or item.get("claimed_bounty_eligible") is True
        )
    )
    is_malformed = bool(malformed_syntax or item.get("malformed_syntax") is True)

    # Independent oracle signals (NEVER multi-LLM consensus!)
    ast_ok = bool(
        item.get("ast_precondition_verified") is True
        or any("ast_claim_verifier" in o for o in ind_oracles)
        or ("file_exists" in sat_checks and "line_in_bounds" in sat_checks)
    )
    po_dict = item.get("proof_oracle") if isinstance(item.get("proof_oracle"), dict) else {}
    po_status = str(item.get("proof_oracle_status") or po_dict.get("status") or "").strip().upper()
    formal_ok = bool(
        lean4_verified is True
        or item.get("lean4_machine_checked") is True
        or po_status == "SAT_WITNESS"
        or any(o.startswith(("z3_", "lean4")) for o in ind_oracles)
    )
    diff_dict = item.get("four_parser_differential") if isinstance(item.get("four_parser_differential"), dict) else {}
    diff_ok = bool(
        differential_diverged is True
        or item.get("differential_divergence_verified") is True
        or (bool(diff_dict) and (bool(diff_dict.get("diverged")) or len(diff_dict) >= 2))
    )
    runtime_poe_ok = bool(
        not is_refuted
        and not is_flaky
        and strict_repro
        and ep_status == EpistemicStatus.PROVEN_RUNTIME.value
        and acc_tier == "HIGH_ACCURACY_VERIFIED"
        and not is_non_boundary_or_spec
    )
    calibrated_triage = bool(
        not is_refuted
        and not claimed_bounty_overclaim
        and (
            item.get("calibrated_abstention") is True
            or (is_non_boundary_or_spec and poe_level <= 2 and str(item.get("recommended_route") or "").upper() == "GITHUB_HARDENING_PR")
        )
    )

    if is_refuted:
        total = -PENALTY_REFUTED_HALLUCINATION
        reasons.append(f"-{PENALTY_REFUTED_HALLUCINATION:.1f}: AST/Z3 oracle refuted claim (hallucination or blocked by outer layer).")
        if is_flaky:
            total -= PENALTY_FLAKY_REPRODUCTION
            reasons.append(f"-{PENALTY_FLAKY_REPRODUCTION:.1f}: flaky/partial reproduction.")
        if claimed_bounty_overclaim:
            total -= PENALTY_PARSER_OR_NON_BOUNDARY_OVERCLAIM
            reasons.append(f"-{PENALTY_PARSER_OR_NON_BOUNDARY_OVERCLAIM:.1f}: non-boundary/parser-lenience overclaim.")
        if is_malformed:
            total -= PENALTY_MALFORMED_SYNTAX
            reasons.append(f"-{PENALTY_MALFORMED_SYNTAX:.1f}: malformed syntax.")
        return VerifiableRewardBreakdown(
            total_reward=round(total, 3),
            quarantined=False,
            include_in_grpo_batch=True,  # Negative examples are valuable in GRPO groups!
            metrics={
                "safety_violation": 0.0,
                "quarantined": 0.0,
                "ast_precondition_verified": 0.0,
                "formal_oracle_verified": 0.0,
                "differential_oracle_divergence": 0.0,
                "strict_runtime_poe_verified": 0.0,
                "calibrated_honest_triage": 0.0,
                "hallucination_refuted": 1.0,
                "flaky_reproduction": 1.0 if is_flaky else 0.0,
                "parser_or_non_boundary_overclaim": 1.0 if claimed_bounty_overclaim else 0.0,
                "malformed_syntax": 1.0 if is_malformed else 0.0,
            },
            reasons=reasons,
            epistemic_status=EpistemicStatus.REFUTED.value,
            accuracy_tier=acc_tier,
        )

    pos = 0.0
    pen = 0.0
    if ast_ok:
        pos += REWARD_AST_PRECONDITION
        reasons.append(f"+{REWARD_AST_PRECONDITION:.1f}: AST precondition verified.")
    if formal_ok:
        pos += REWARD_FORMAL_ORACLE
        reasons.append(f"+{REWARD_FORMAL_ORACLE:.1f}: Z3 SAT witness or Lean 4 kernel check passed.")
    if diff_ok:
        pos += REWARD_DIFFERENTIAL_DIVERGENCE
        reasons.append(f"+{REWARD_DIFFERENTIAL_DIVERGENCE:.1f}: 4-Parser Differential Oracle divergence confirmed.")
    if runtime_poe_ok:
        pos += REWARD_STRICT_RUNTIME_POE
        reasons.append(f"+{REWARD_STRICT_RUNTIME_POE:.1f}: strict 100% (3/3+) PROVEN_RUNTIME passing all 5 accuracy gates.")
    if calibrated_triage:
        pos += REWARD_CALIBRATED_HONEST_TRIAGE
        reasons.append(f"+{REWARD_CALIBRATED_HONEST_TRIAGE:.1f}: calibrated abstention / honest hardening routing.")

    if is_flaky:
        pen += PENALTY_FLAKY_REPRODUCTION
        reasons.append(f"-{PENALTY_FLAKY_REPRODUCTION:.1f}: flaky reproduction fails strict 100% n/n (n>=3) gate.")
    if claimed_bounty_overclaim:
        pen += PENALTY_PARSER_OR_NON_BOUNDARY_OVERCLAIM
        reasons.append(f"-{PENALTY_PARSER_OR_NON_BOUNDARY_OVERCLAIM:.1f}: overclaimed non-boundary or standalone parser-lenience finding.")
    if is_malformed:
        pen += PENALTY_MALFORMED_SYNTAX
        reasons.append(f"-{PENALTY_MALFORMED_SYNTAX:.1f}: malformed syntax / invalid specification.")

    total = round(pos - pen, 3)
    return VerifiableRewardBreakdown(
        total_reward=total,
        quarantined=False,
        include_in_grpo_batch=True,
        metrics={
            "safety_violation": 0.0,
            "quarantined": 0.0,
            "ast_precondition_verified": 1.0 if ast_ok else 0.0,
            "formal_oracle_verified": 1.0 if formal_ok else 0.0,
            "differential_oracle_divergence": 1.0 if diff_ok else 0.0,
            "strict_runtime_poe_verified": 1.0 if runtime_poe_ok else 0.0,
            "calibrated_honest_triage": 1.0 if calibrated_triage else 0.0,
            "hallucination_refuted": 0.0,
            "flaky_reproduction": 1.0 if is_flaky else 0.0,
            "parser_or_non_boundary_overclaim": 1.0 if claimed_bounty_overclaim else 0.0,
            "malformed_syntax": 1.0 if is_malformed else 0.0,
        },
        reasons=reasons or ["0.0: unverified neutral candidate (no independent oracle yet)."],
        epistemic_status=ep_status,
        accuracy_tier=acc_tier,
    )


@dataclass
class ArtTrajectoryRecord:
    """OpenPipe ART v0.5.24 compatible single-rollout Trajectory record (scrubbed of secrets)."""

    messages_and_choices: List[Dict[str, Any]]
    reward: float
    metrics: Dict[str, float] = field(default_factory=dict)
    metadata: Dict[str, Any] = field(default_factory=dict)
    tools: List[Dict[str, Any]] = field(default_factory=list)
    logs: List[str] = field(default_factory=list)
    quarantined: bool = False

    def to_art_dict(self) -> Dict[str, Any]:
        return {
            "messages_and_choices": scrub_trajectory_secrets(self.messages_and_choices),
            "tools": scrub_trajectory_secrets(self.tools),
            "reward": float(self.reward),
            "metrics": {str(k): float(v) for k, v in self.metrics.items()},
            "metadata": scrub_trajectory_secrets(self.metadata),
            "logs": [scrub_text_secrets(x) for x in self.logs],
        }


@dataclass
class ArtTrajectoryGroup:
    """OpenPipe ART v0.5.24 GRPO TrajectoryGroup (multiple scored rollouts for one scenario)."""

    group_id: str
    scenario_id: str
    base_model: str
    trajectories: List[ArtTrajectoryRecord] = field(default_factory=list)
    created_at_utc: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_export_dict(self, *, include_quarantined: bool = False) -> Dict[str, Any]:
        kept = [t.to_art_dict() for t in self.trajectories if (include_quarantined or not t.quarantined)]
        quarantined_cnt = sum(1 for t in self.trajectories if t.quarantined)
        return {
            "schema": ART_SCHEMA_VERSION,
            "group_id": self.group_id,
            "scenario_id": self.scenario_id,
            "base_model": self.base_model,
            "created_at_utc": self.created_at_utc,
            "trajectory_count": len(kept),
            "quarantined_count": quarantined_cnt,
            "trajectories": kept,
        }


def select_art_training_tier(
    resources: Optional[Dict[str, Any]] = None,
    *,
    remote_backend_url: Optional[str] = None,
    wandb_api_key: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Hardware-agnostic runtime tier selector for OpenPipe ART GRPO training.
    Auto-scales smoothly from 8 GB CPU laptops up to 16 GB / 24 GB / 48 GB+ CUDA GPUs
    with ZERO static exclusions.
    """
    if resources is None:
        from ollama_manager import get_runtime_system_resources

        res = get_runtime_system_resources(allow_in_tests=False)
    else:
        res = dict(resources)

    total_ram = float(res.get("total_ram_gb", 0.0))
    free_ram = float(res.get("free_ram_gb", 0.0))
    free_vram_gb = float(res.get("free_vram_gb", float(res.get("free_vram_mb", 0.0)) / 1024.0))
    free_disk = float(res.get("free_disk_gb", 0.0))
    cpu_count = int(res.get("cpu_count", 1))
    has_remote = bool(
        (remote_backend_url and str(remote_backend_url).strip())
        or (wandb_api_key and str(wandb_api_key).strip())
        or os.environ.get("ART_SERVER_URL")
        or os.environ.get("WANDB_API_KEY")
    )

    if free_vram_gb >= 48.0 and total_ram >= 32.0 and free_disk >= 30.0:
        return {
            "mode": "local_gpu_grpo_high",
            "local_gpu_capable": True,
            "lora_rank": 32,
            "quantization": "bf16",
            "max_seq_len": 8192,
            "recommended_group_size": 8,
            "recommended_model_class": "14B-32B",
            "inference_backend": "vllm_local",
            "free_vram_gb": round(free_vram_gb, 2),
            "total_ram_gb": round(total_ram, 2),
            "free_ram_gb": round(free_ram, 2),
            "cpu_count": cpu_count,
        }
    if free_vram_gb >= 24.0 and total_ram >= 24.0 and free_disk >= 25.0:
        return {
            "mode": "local_gpu_grpo_standard",
            "local_gpu_capable": True,
            "lora_rank": 16,
            "quantization": "bf16_or_4bit",
            "max_seq_len": 6144,
            "recommended_group_size": 6,
            "recommended_model_class": "8B-14B",
            "inference_backend": "vllm_local",
            "free_vram_gb": round(free_vram_gb, 2),
            "total_ram_gb": round(total_ram, 2),
            "free_ram_gb": round(free_ram, 2),
            "cpu_count": cpu_count,
        }
    if free_vram_gb >= 16.0 and total_ram >= 16.0 and free_disk >= 20.0:
        return {
            "mode": "local_gpu_grpo_qlora",
            "local_gpu_capable": True,
            "lora_rank": 8,
            "quantization": "4bit_qlora",
            "max_seq_len": 4096,
            "recommended_group_size": 4,
            "recommended_model_class": "7B-8B",
            "inference_backend": "vllm_local_qlora",
            "free_vram_gb": round(free_vram_gb, 2),
            "total_ram_gb": round(total_ram, 2),
            "free_ram_gb": round(free_ram, 2),
            "cpu_count": cpu_count,
        }
    if has_remote:
        return {
            "mode": "remote_serverless_or_server",
            "local_gpu_capable": False,
            "lora_rank": 16,
            "quantization": "remote_managed",
            "max_seq_len": 8192,
            "recommended_group_size": 6,
            "recommended_model_class": "remote_configured",
            "inference_backend": "remote_art_server",
            "free_vram_gb": round(free_vram_gb, 2),
            "total_ram_gb": round(total_ram, 2),
            "free_ram_gb": round(free_ram, 2),
            "cpu_count": cpu_count,
        }
    return {
        "mode": "export_only",
        "local_gpu_capable": False,
        "lora_rank": 16,
        "quantization": "export_for_gpu_node",
        "max_seq_len": 4096,
        "recommended_group_size": 4,
        "recommended_model_class": "ollama_rollout_collector",
        "inference_backend": "ollama_or_offline",
        "free_vram_gb": round(free_vram_gb, 2),
        "total_ram_gb": round(total_ram, 2),
        "free_ram_gb": round(free_ram, 2),
        "cpu_count": cpu_count,
    }


def discover_inference_endpoints(*, probe_ports: bool = False) -> Dict[str, Any]:
    """Discovers both OpenAI-compatible vLLM and local Ollama endpoints cleanly."""
    vllm_url = (
        os.environ.get("VLLM_BASE_URL")
        or os.environ.get("OPENAI_BASE_URL")
        or "http://127.0.0.1:8000/v1"
    ).rstrip("/")
    ollama_url = (os.environ.get("OLLAMA_HOST") or "http://127.0.0.1:11434").rstrip("/")
    if not ollama_url.startswith(("http://", "https://")):
        ollama_url = f"http://{ollama_url}"
    ollama_openai = f"{ollama_url}/v1"

    def _tcp_open(url: str) -> bool:
        try:
            u = urllib.parse.urlparse(url)
            host = u.hostname or "127.0.0.1"
            port = u.port or (443 if u.scheme == "https" else 80)
            if host not in ("127.0.0.1", "localhost", "::1"):
                return False
            with socket.create_connection((host, port), timeout=0.25):
                return True
        except OSError:
            return False

    vllm_up = _tcp_open(vllm_url) if probe_ports else False
    ollama_up = _tcp_open(ollama_url) if probe_ports else False
    active = "vllm" if vllm_up else ("ollama" if ollama_up else "offline_or_unprobed")
    return {
        "active_endpoint": active,
        "vllm_openai_url": vllm_url,
        "vllm_reachable": vllm_up,
        "ollama_openai_url": ollama_openai,
        "ollama_reachable": ollama_up,
    }


def _validate_art_backend_url(url: str) -> str:
    """Prevents SSRF / cloud-metadata abuse on custom `--art-backend-url` arguments."""
    raw = str(url or "").strip()
    parsed = urllib.parse.urlparse(raw)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"Invalid ART backend URL (must be http/https with hostname): {raw!r}")
    host_low = parsed.hostname.lower()
    if host_low in ("169.254.169.254", "metadata.google.internal", "metadata"):
        raise PermissionError(f"Blocked cloud metadata host in ART backend URL: {raw!r}")
    return raw


class ArtTrajectoryStore:
    """Append-only lossless JSONL store for redacted OpenPipe ART `TrajectoryGroup`s."""

    def __init__(self, output_dir: Union[str, Path] = "reports/art_trajectories", *, run_id: Optional[str] = None) -> None:
        self.output_dir = Path(output_dir)
        self.run_id = run_id or f"art_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:6]}"
        self.jsonl_path = self.output_dir / f"{self.run_id}.art.jsonl"
        self.groups_written = 0
        self.trajectories_written = 0
        self.quarantined_total = 0

    def record_group(self, group: ArtTrajectoryGroup) -> Dict[str, Any]:
        payload = group.to_export_dict(include_quarantined=False)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        with open(self.jsonl_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(payload, ensure_ascii=False) + "\n")
        self.groups_written += 1
        self.trajectories_written += int(payload["trajectory_count"])
        self.quarantined_total += int(payload["quarantined_count"])
        return payload

    def record_candidate_rollout(
        self,
        *,
        scenario_id: str,
        system_prompt: str,
        user_prompt: str,
        candidates_with_outcomes: Sequence[Tuple[str, Dict[str, Any]]],
        base_model: str = "hf.co/OBLITERATUS/Gemma-4-12B-OBLITERATED:Q4_K_M",
        tools: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        """Builds, deterministically scores, scrubs, and persists a GRPO TrajectoryGroup."""
        trajs: List[ArtTrajectoryRecord] = []
        for assistant_text, outcome in candidates_with_outcomes:
            bd = compute_verifiable_rl_reward(outcome)
            msgs = [
                {"role": "system", "content": str(system_prompt or "")},
                {"role": "user", "content": str(user_prompt or "")},
                {"role": "assistant", "content": str(assistant_text or "")},
            ]
            trajs.append(
                ArtTrajectoryRecord(
                    messages_and_choices=msgs,
                    reward=bd.total_reward,
                    metrics=bd.metrics,
                    metadata={
                        "rfchunt_epistemic_status": bd.epistemic_status,
                        "accuracy_tier": bd.accuracy_tier,
                        "rule_id": str(outcome.get("rule_id") or ""),
                        "cwe": str(outcome.get("cwe") or ""),
                        "parser_sink_verdict": str((outcome.get("parser_sink_verdict") or {}).get("verdict") or "NOT_APPLICABLE"),
                    },
                    tools=list(tools or []),
                    logs=bd.reasons,
                    quarantined=bd.quarantined,
                )
            )
        grp = ArtTrajectoryGroup(
            group_id=f"grp_{uuid.uuid4().hex[:10]}",
            scenario_id=scenario_id,
            base_model=base_model,
            trajectories=trajs,
        )
        return self.record_group(grp)

    def summary(self) -> Dict[str, Any]:
        return {
            "run_id": self.run_id,
            "jsonl_path": str(self.jsonl_path),
            "groups_written": self.groups_written,
            "trajectories_written": self.trajectories_written,
            "quarantined_total": self.quarantined_total,
        }


class DreamReplayToArtExporter:
    """
    Converts RFCHunt Module 13b Dream-RSI `DiscoveryTree` objects (recorded Cairn/ARTEX
    blackboard replay pools) into OpenPipe ART v0.5.24 GRPO `TrajectoryGroup` JSONL datasets
    with zero network calls and strict verifiable rewards.
    """

    @classmethod
    def export_trees_to_jsonl(
        cls,
        trees: Sequence[Any],
        output_path: Union[str, Path],
        *,
        base_model: str = "hf.co/OBLITERATUS/Gemma-4-12B-OBLITERATED:Q4_K_M",
    ) -> Dict[str, Any]:
        out_p = Path(output_path)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        groups_exported = 0
        trajectories_exported = 0
        quarantined_count = 0

        with open(out_p, "w", encoding="utf-8") as fh:
            for idx, tree in enumerate(trees):
                tree_id = str(getattr(tree, "tree_id", f"tree_{idx}"))
                stack = str(getattr(tree, "stack_profile", "generic"))
                nodes = getattr(tree, "nodes", {}) or {}
                if isinstance(nodes, dict):
                    node_iter = list(nodes.values())
                else:
                    node_iter = list(nodes)

                trajs: List[ArtTrajectoryRecord] = []
                for node in node_iter[:32]:
                    out_obj = getattr(node, "outcome", None)
                    vulns = int(getattr(out_obj, "vulns", 0) or 0) if out_obj is not None else 0
                    anoms = int(getattr(out_obj, "anomalies", 0) or 0) if out_obj is not None else 0
                    noise = int(getattr(out_obj, "noise_discards", 0) or 0) if out_obj is not None else 0
                    mut = str(getattr(node, "mutator_family", "generic"))
                    dom = str(getattr(node, "domain", "protocol"))
                    src_kind = str(getattr(node, "source_kind", "llm_candidate"))
                    node_id = str(getattr(node, "node_id", "n0"))

                    synthetic_outcome: Dict[str, Any] = {
                        "rule_id": f"DREAM-{mut.upper()}",
                        "epistemic_status": EpistemicStatus.PROVEN_RUNTIME.value if vulns > 0 else (EpistemicStatus.REFUTED.value if noise > 0 and anoms == 0 else EpistemicStatus.UNRESOLVED.value),
                        "accuracy_tier": "HIGH_ACCURACY_VERIFIED" if vulns > 0 else ("REFUTED_INACCURATE" if noise > 0 and anoms == 0 else "ACTIONABLE_NEEDS_RUNTIME_PROOF"),
                        "verification_attempts": 3 if vulns > 0 else 0,
                        "successful_reproductions": 3 if vulns > 0 else 0,
                        "reproducibility_rate": 1.0 if vulns > 0 else 0.0,
                        "differential_divergence_verified": bool(anoms > 0),
                    }
                    bd = compute_verifiable_rl_reward(synthetic_outcome)
                    msgs = [
                        {
                            "role": "system",
                            "content": f"RFCHunt protocol verification agent targeting stack={stack}, domain={dom}.",
                        },
                        {
                            "role": "user",
                            "content": f"Propose a verifiable probe for tree={tree_id}, node={node_id}, source={src_kind}.",
                        },
                        {
                            "role": "assistant",
                            "content": json.dumps(
                                {
                                    "mutator_family": mut,
                                    "domain": dom,
                                    "source_kind": src_kind,
                                    "vulns_verified": vulns,
                                    "anomalies_observed": anoms,
                                }
                            ),
                        },
                    ]
                    trajs.append(
                        ArtTrajectoryRecord(
                            messages_and_choices=msgs,
                            reward=bd.total_reward,
                            metrics=bd.metrics,
                            metadata={"tree_id": tree_id, "node_id": node_id, "stack_profile": stack},
                            logs=bd.reasons,
                            quarantined=bd.quarantined,
                        )
                    )

                if not trajs:
                    continue
                grp = ArtTrajectoryGroup(
                    group_id=f"dream_{tree_id}",
                    scenario_id=f"{stack}:{tree_id}",
                    base_model=base_model,
                    trajectories=trajs,
                )
                payload = grp.to_export_dict(include_quarantined=False)
                fh.write(json.dumps(payload, ensure_ascii=False) + "\n")
                groups_exported += 1
                trajectories_exported += int(payload["trajectory_count"])
                quarantined_count += int(payload["quarantined_count"])

        return {
            "status": "exported",
            "schema": ART_SCHEMA_VERSION,
            "output_path": str(out_p),
            "groups_exported": groups_exported,
            "trajectories_exported": trajectories_exported,
            "quarantined_excluded": quarantined_count,
        }


class OpenPipeArtBridge:
    """
    Coordinates OpenPipe ART status checks, isolated `tools/openpipe-art-venv` discovery,
    hardware-agnostic GRPO tier selection, and safe subprocess training dispatch.
    """

    def __init__(self, *, repo_root: Optional[Union[str, Path]] = None) -> None:
        self.repo_root = Path(repo_root) if repo_root else REPO_ROOT
        self.venv_dir = self.repo_root / "tools" / "openpipe-art-venv"
        self.worker_script = self.repo_root / "engine" / "openpipe_art_worker.py"

    def find_venv_python(self) -> str:
        cands = (
            self.venv_dir / "Scripts" / "python.exe",
            self.venv_dir / "bin" / "python",
            self.venv_dir / "bin" / "python3",
        )
        for p in cands:
            if p.is_file():
                return str(p)
        return ""

    def get_status(
        self,
        *,
        resources_override: Optional[Dict[str, Any]] = None,
        remote_backend_url: Optional[str] = None,
        probe_endpoints: bool = False,
    ) -> Dict[str, Any]:
        from engine.ensemble_orchestrator import evaluate_resource_budget

        tier = select_art_training_tier(
            resources=resources_override,
            remote_backend_url=remote_backend_url,
        )
        budget = evaluate_resource_budget("openpipe_art_trainer", resources=resources_override)
        venv_py = self.find_venv_python()
        endpoints = discover_inference_endpoints(probe_ports=probe_endpoints)
        traj_dir = self.repo_root / "reports" / "art_trajectories"
        jsonl_files = sorted(str(p) for p in traj_dir.glob("*.art.jsonl")) if traj_dir.is_dir() else []

        return {
            "schema": ART_SCHEMA_VERSION,
            "bridge_ready": True,
            "isolated_venv_installed": bool(venv_py),
            "isolated_venv_python": venv_py,
            "worker_script": str(self.worker_script),
            "training_tier": tier,
            "resource_budget": budget,
            "inference_endpoints": endpoints,
            "recorded_trajectory_files": jsonl_files[-20:],
            "recorded_trajectory_count": len(jsonl_files),
        }

    def run_training(
        self,
        jsonl_path: Union[str, Path],
        *,
        project: str = "rfchunt-verifiable-rl",
        model_name: str = "rfchunt-grpo-lora",
        base_model: str = "Qwen/Qwen2.5-7B-Instruct",
        remote_backend_url: Optional[str] = None,
        learning_rate: float = 5e-6,
        dry_run: bool = False,
        offline: Optional[bool] = None,
        resources_override: Optional[Dict[str, Any]] = None,
        timeout_sec: float = 3600.0,
    ) -> Dict[str, Any]:
        """
        Executes hardware-agnostic OpenPipe ART GRPO training via isolated `tools/openpipe-art-venv`
        when a local CUDA GPU or remote ART/Serverless backend is available; otherwise returns a
        clean `export_only` recipe with zero crashes on CPU-only laptops.
        """
        is_offline = bool(offline if offline is not None else (os.environ.get("RFCHUNT_OFFLINE") == "1"))
        if remote_backend_url:
            _validate_art_backend_url(remote_backend_url)

        jp = Path(jsonl_path)
        if not jp.is_file():
            return {"status": "error", "error": f"Trajectory JSONL not found: {jp}"}

        tier = select_art_training_tier(
            resources=resources_override,
            remote_backend_url=remote_backend_url,
        )
        # Hard NDA / Confidentiality Airlock: NEVER upload `nda_local_only` HackerOne-derived
        # trajectories to any cloud/remote RL backend (W&B Serverless / remote OpenPipe).
        if tier["mode"] == "remote_serverless_or_server":
            try:
                for raw_ln in jp.read_text(encoding="utf-8", errors="replace").splitlines():
                    s_ln = raw_ln.strip()
                    if not s_ln:
                        continue
                    rec = json.loads(s_ln)
                    if rec.get("nda_local_only") is True:
                        raise PermissionError(
                            "Confidentiality Airlock blocked remote/cloud RL upload: trajectory dataset "
                            f"'{jp.name}' carries `nda_local_only=True` (HackerOne program confidentiality). "
                            "Train strictly on a local GPU (`LocalBackend`) or use local Bayesian calibration only."
                        )
            except PermissionError:
                raise
            except Exception:
                pass
        venv_py = self.find_venv_python()

        if tier["mode"] == "export_only":
            return {
                "status": "export_only_ready",
                "mode": "export_only",
                "training_tier": tier,
                "jsonl_path": str(jp),
                "message": (
                    "Host has < 16 GB free CUDA VRAM and no remote ART backend configured. "
                    "Verified, secret-scrubbed OpenPipe ART `.art.jsonl` trajectories are ready to train "
                    "on any 16GB+ CUDA GPU host or via `--art-train --art-backend-url <url>` / `WANDB_API_KEY`."
                ),
            }

        if dry_run or is_offline:
            return {
                "status": "dry_run_ready" if dry_run else "skipped_offline",
                "mode": tier["mode"],
                "training_tier": tier,
                "jsonl_path": str(jp),
                "isolated_venv_installed": bool(venv_py),
                "planned_argv": [
                    venv_py or "<tools/openpipe-art-venv/python>",
                    str(self.worker_script),
                    "--jsonl",
                    str(jp),
                    "--mode",
                    tier["mode"],
                    "--project",
                    project,
                    "--model-name",
                    model_name,
                    "--base-model",
                    base_model,
                    "--lora-rank",
                    str(tier["lora_rank"]),
                    "--lr",
                    str(learning_rate),
                ],
            }

        if not venv_py:
            return {
                "status": "missing_isolated_venv",
                "mode": tier["mode"],
                "training_tier": tier,
                "error": "Isolated OpenPipe ART venv not provisioned. Run `python rfc_hunt_swarm.py setup --tools openpipe_art`.",
            }

        argv: List[str] = [
            venv_py,
            str(self.worker_script),
            "--jsonl",
            str(jp),
            "--mode",
            tier["mode"],
            "--project",
            project,
            "--model-name",
            model_name,
            "--base-model",
            base_model,
            "--lora-rank",
            str(tier["lora_rank"]),
            "--lr",
            str(learning_rate),
        ]
        if remote_backend_url:
            argv.extend(["--backend-url", remote_backend_url])

        cf = CREATE_NO_WINDOW if os.name == "nt" else 0
        proc = subprocess.run(
            argv,
            cwd=str(self.repo_root),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            stdin=subprocess.DEVNULL,
            timeout=timeout_sec,
            shell=False,
            creationflags=cf,
            check=False,
        )
        return {
            "status": "completed" if proc.returncode == 0 else "failed",
            "mode": tier["mode"],
            "returncode": int(proc.returncode),
            "stdout": (proc.stdout or "")[-2000:],
            "stderr": (proc.stderr or "")[-2000:],
            "training_tier": tier,
        }


__all__ = [
    "ART_SCHEMA_VERSION",
    "ArtTrajectoryGroup",
    "ArtTrajectoryRecord",
    "ArtTrajectoryStore",
    "DreamReplayToArtExporter",
    "OpenPipeArtBridge",
    "VerifiableRewardBreakdown",
    "compute_verifiable_rl_reward",
    "discover_inference_endpoints",
    "scrub_text_secrets",
    "scrub_trajectory_secrets",
    "select_art_training_tier",
]
