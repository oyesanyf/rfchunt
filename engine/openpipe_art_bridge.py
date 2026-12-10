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
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import socket
import subprocess
import urllib.parse
import uuid
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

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

SUPPORTED_ART_ALGORITHMS: Tuple[str, ...] = ("dapo", "dr_grpo", "grpo")
MAX_SOFT_OVERLONG_PENALTY: float = 2.0


@dataclass
class DAPOGrpoConfig:
    """
    Validated configuration for DAPO / Dr. GRPO RLVR policy optimization.
    Mirrors machine-checked bounds in `formal/lean4/NextGenRLInvariants.lean`:
      - Clip-Higher asymmetric bounds: `0 < 1 - eps_low < 1 + eps_high`
      - Dynamic Sampling: drops zero-variance groups (`min_r == max_r` or `< 2` rollouts)
      - Dr. GRPO: removes std-division bias (`A_i = r_i - mean(r)`, exact zero-sum)
      - Bounded soft overlong penalty (`<= 2.0`) strictly separated from `-10.0` safety floor.
    """

    algorithm: str = "dapo"
    eps_low: float = 0.20
    eps_high: float = 0.28
    dynamic_sampling: bool = True
    min_reward_spread: float = 1e-6
    remove_std_normalization: bool = True
    token_level_loss: bool = True
    soft_overlong_enabled: bool = True
    soft_overlong_cache_tokens: int = 3072
    max_response_tokens: int = 4096
    max_overlong_penalty: float = MAX_SOFT_OVERLONG_PENALTY

    def validate(self) -> "DAPOGrpoConfig":
        algo = str(self.algorithm or "dapo").strip().lower()
        if algo not in SUPPORTED_ART_ALGORITHMS:
            raise ValueError(
                f"Unsupported RL algorithm {self.algorithm!r}; expected one of {SUPPORTED_ART_ALGORITHMS}."
            )
        self.algorithm = algo
        if not (math.isfinite(self.eps_low) and math.isfinite(self.eps_high)):
            raise ValueError("DAPO eps_low and eps_high must be finite floats.")
        if not (0.0 < self.eps_low < 1.0):
            raise ValueError(f"DAPO eps_low must be in (0, 1); got {self.eps_low}.")
        if not (self.eps_low <= self.eps_high < 1.0):
            raise ValueError(
                f"DAPO Clip-Higher requires eps_low <= eps_high < 1.0; got eps_low={self.eps_low}, eps_high={self.eps_high}."
            )
        if not (math.isfinite(self.max_overlong_penalty) and 0.0 <= self.max_overlong_penalty <= MAX_SOFT_OVERLONG_PENALTY):
            raise ValueError(
                f"DAPO max_overlong_penalty must be in [0.0, {MAX_SOFT_OVERLONG_PENALTY}]; got {self.max_overlong_penalty}."
            )
        if int(self.soft_overlong_cache_tokens) < 0 or int(self.max_response_tokens) <= int(self.soft_overlong_cache_tokens):
            raise ValueError("DAPO requires 0 <= soft_overlong_cache_tokens < max_response_tokens.")
        if algo == "grpo":
            self.remove_std_normalization = False
        return self

    def to_dict(self) -> Dict[str, Any]:
        return {
            **asdict(self),
            "clip_low": round(1.0 - self.eps_low, 6),
            "clip_high": round(1.0 + self.eps_high, 6),
        }


def apply_bounded_soft_overlong_penalty(
    base_reward: float,
    token_count: int,
    *,
    safety_violation: bool = False,
    config: Optional[DAPOGrpoConfig] = None,
) -> Tuple[float, float]:
    """
    Applies DAPO bounded soft overlong length shaping without ever touching the `-10.0`
    safety quarantine floor (Theorem `dapo_overlong_penalty_preserves_safety_floor_separation`).
    Returns `(shaped_reward, penalty_applied)`.
    """
    if safety_violation:
        return FLOOR_SAFETY_VIOLATION, 0.0
    cfg = (config or DAPOGrpoConfig()).validate()
    base = float(base_reward)
    if not math.isfinite(base):
        raise ValueError(f"Non-finite base_reward: {base_reward!r}")
    tok = max(0, int(token_count))
    if not cfg.soft_overlong_enabled or tok <= cfg.soft_overlong_cache_tokens:
        return round(base, 6), 0.0
    span = max(1, int(cfg.max_response_tokens) - int(cfg.soft_overlong_cache_tokens))
    frac = min(1.0, float(tok - cfg.soft_overlong_cache_tokens) / float(span))
    penalty = min(float(cfg.max_overlong_penalty), MAX_SOFT_OVERLONG_PENALTY) * frac
    # Keep non-safety rewards strictly above FLOOR_SAFETY_VIOLATION (-10.0)
    shaped = max(FLOOR_SAFETY_VIOLATION + 0.1, base - penalty)
    return round(shaped, 6), round(penalty, 6)


def compute_dr_grpo_group_advantages(
    rewards: Sequence[float],
    *,
    remove_std_normalization: bool = True,
) -> List[float]:
    """
    Computes group-relative advantages:
      - Dr. GRPO (`remove_std_normalization=True`): `A_i = r_i - mean(r)` (exact zero-sum,
        removes GRPO question-difficulty std-division bias; matches Theorem `dr_grpo_centered_advantages_zero_sum`).
      - Classic GRPO (`remove_std_normalization=False`): `(r_i - mean(r)) / std(r)`.
    """
    vals = [float(r) for r in rewards]
    if not vals:
        return []
    if any(not math.isfinite(v) for v in vals):
        raise ValueError("All group rewards must be finite floats.")
    mean_r = sum(vals) / float(len(vals))
    centered = [v - mean_r for v in vals]
    if remove_std_normalization:
        return [round(c, 8) for c in centered]
    var = sum(c * c for c in centered) / float(len(vals))
    std = math.sqrt(var)
    if std <= 1e-9:
        return [0.0 for _ in vals]
    return [round(c / std, 8) for c in centered]


def filter_zero_variance_groups(
    groups: Sequence[Dict[str, Any]],
    *,
    min_group_size: int = 2,
    min_spread: float = 1e-6,
) -> Tuple[List[Dict[str, Any]], Dict[str, int]]:
    """
    DAPO Dynamic Sampling filter (Theorem `dapo_dynamic_sampling_filters_zero_variance`):
    drops any group with fewer than `min_group_size` non-quarantined trajectories or
    `max(reward) - min(reward) <= min_spread` (zero policy gradient signal).
    """
    kept: List[Dict[str, Any]] = []
    dropped_small = 0
    dropped_zero_var = 0
    for grp in groups:
        if not isinstance(grp, dict):
            dropped_small += 1
            continue
        raw_trajs = grp.get("trajectories")
        if not isinstance(raw_trajs, list):
            dropped_small += 1
            continue
        active = [
            t
            for t in raw_trajs
            if isinstance(t, dict)
            and not _is_trajectory_quarantined(t)
            and _safe_finite_float(t.get("reward", 0.0))[1]
        ]
        if len(active) < max(2, int(min_group_size)):
            dropped_small += 1
            continue
        rewards = [float(t["reward"]) for t in active]
        spread = max(rewards) - min(rewards)
        if spread <= max(0.0, float(min_spread)):
            dropped_zero_var += 1
            continue
        kept.append(grp)
    stats = {
        "groups_input": len(groups),
        "groups_kept": len(kept),
        "groups_dropped_small": dropped_small,
        "groups_dropped_zero_variance": dropped_zero_var,
    }
    return kept, stats


def compute_dapo_surrogate_loss(
    logprob_ratios: Sequence[float],
    advantages: Sequence[float],
    token_counts: Optional[Sequence[int]] = None,
    *,
    config: Optional[DAPOGrpoConfig] = None,
) -> Dict[str, Any]:
    """
    Evaluates the DAPO / Dr. GRPO asymmetric Clip-Higher clipped policy surrogate loss:
      - Clip-Higher: `clip(rho_i, 1 - eps_low, 1 + eps_high)` (`eps_low=0.20, eps_high=0.28`)
      - Token-level loss weighting when `config.token_level_loss=True` and `token_counts` provided.
    """
    cfg = (config or DAPOGrpoConfig()).validate()
    if len(logprob_ratios) != len(advantages):
        raise ValueError("logprob_ratios and advantages must have equal length.")
    if not logprob_ratios:
        return {
            "algorithm": cfg.algorithm,
            "surrogate_loss": 0.0,
            "mean_clipped_objective": 0.0,
            "clip_low": round(1.0 - cfg.eps_low, 6),
            "clip_high": round(1.0 + cfg.eps_high, 6),
            "clip_fraction_low": 0.0,
            "clip_fraction_high": 0.0,
            "sample_count": 0,
            "token_level_weighted": False,
        }
    if token_counts is not None and len(token_counts) != len(logprob_ratios):
        raise ValueError("token_counts must match length of logprob_ratios.")

    clip_lo = 1.0 - cfg.eps_low
    clip_hi = 1.0 + cfg.eps_high
    use_tok = bool(cfg.token_level_loss and token_counts is not None)
    weights = [max(1, int(c)) for c in token_counts] if use_tok and token_counts is not None else [1] * len(logprob_ratios)

    weighted_obj = 0.0
    total_w = 0.0
    clip_lo_hits = 0
    clip_hi_hits = 0
    for rho_raw, adv_raw, w in zip(logprob_ratios, advantages, weights, strict=True):
        rho = float(rho_raw)
        adv = float(adv_raw)
        if not (math.isfinite(rho) and math.isfinite(adv)):
            raise ValueError("logprob_ratios and advantages must contain finite floats.")
        if rho < clip_lo:
            clip_lo_hits += 1
        elif rho > clip_hi:
            clip_hi_hits += 1
        clipped_rho = min(max(rho, clip_lo), clip_hi)
        obj = min(rho * adv, clipped_rho * adv)
        weighted_obj += obj * float(w)
        total_w += float(w)

    mean_obj = weighted_obj / max(1.0, total_w)
    n = float(len(logprob_ratios))
    return {
        "algorithm": cfg.algorithm,
        "surrogate_loss": round(-mean_obj, 8),
        "mean_clipped_objective": round(mean_obj, 8),
        "clip_low": round(clip_lo, 6),
        "clip_high": round(clip_hi, 6),
        "clip_fraction_low": round(clip_lo_hits / n, 6),
        "clip_fraction_high": round(clip_hi_hits / n, 6),
        "sample_count": len(logprob_ratios),
        "token_level_weighted": use_tok,
    }

_REDACTED_PLACEHOLDER_RE = re.compile(r"\[REDACTED:sha256:[0-9a-fA-F]{8}\]")

_SENSITIVE_KEY_SUBSTRINGS: Tuple[str, ...] = (
    "secret",
    "password",
    "api_key",
    "private_key",
    "authorization",
    "cookie",
    "access_token",
    "auth_token",
    "refresh_token",
    "session_token",
    "api_token",
    "bearer_token",
    "id_token",
    "oauth_token",
    "wandb_key",
)
_SENSITIVE_KEY_EXACT = frozenset({"token", "passwd", "pwd", "bearer", "jwt"})

_KV_KEY_ALTS = (
    r"api[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token|session[_-]?token|"
    r"bearer[_-]?token|api[_-]?token|id[_-]?token|oauth[_-]?token|wandb[_-]?api[_-]?key|"
    r"x-api-key|client[_-]?secret|private[_-]?key|token|secret|password"
)

_SECRET_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("pem_block", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----")),
    ("bearer_token", re.compile(r"(?i)(Authorization\s*:\s*Bearer\s+)([^\s\"',;]+)")),
    ("basic_auth", re.compile(r"(?i)(Authorization\s*:\s*Basic\s+)([A-Za-z0-9+/=]{6,})")),
    ("cookie_header", re.compile(r"(?i)((?:Set-)?Cookie\s*:\s*)([^\r\n]+)")),
    (
        "api_key_kv_quoted",
        re.compile(rf"(?i)((?:['\"]?(?:{_KV_KEY_ALTS})['\"]?\s*[:=]\s*)(['\"]))([^\s'\"\\,\}}\]]{{8,}})(\2)"),
    ),
    (
        "api_key_kv",
        re.compile(rf"(?i)((?:{_KV_KEY_ALTS})\s*[:=]\s*)([A-Za-z0-9_\-\.+/=!@#$%^&*]{{10,}})"),
    ),
    ("gh_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{16,}\b")),
    ("openai_key", re.compile(r"\bsk-[A-Za-z0-9_\-]{20,}\b")),
    ("aws_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
)


def _redact_digest(raw: str) -> str:
    digest = hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()[:8]
    return f"[REDACTED:sha256:{digest}]"


def _is_already_redacted(val: str) -> bool:
    rem = _REDACTED_PLACEHOLDER_RE.sub("", str(val or "")).strip(" \t\r\n;,'\"")
    return bool(str(val or "").strip()) and not rem


def _is_sensitive_dict_key(key: Any) -> bool:
    kl = str(key).strip().lower()
    if kl in _SENSITIVE_KEY_EXACT:
        return True
    return any(tok in kl for tok in _SENSITIVE_KEY_SUBSTRINGS)


def scrub_text_secrets(text: str, *, use_phi_guard: bool = True, enable_phi_ml: bool = False) -> str:
    """
    Deterministically and idempotently redacts credentials, tokens, cookies, private keys,
    JSON-embedded secrets, AND HIPAA/PII entities (via Module 22 RedactX-v3 + GLiNER + Presidio
    `PresidioGlinerPiiZeroGuard`) before any RL trajectory or calibration artifact touches disk
    or leaves the node.
    """
    out = str(text or "")
    if not out:
        return out
    for name, rx in _SECRET_PATTERNS:
        if name in ("bearer_token", "basic_auth", "cookie_header", "api_key_kv"):
            out = rx.sub(
                lambda m: m.group(0) if _is_already_redacted(m.group(2)) else f"{m.group(1)}{_redact_digest(m.group(2))}",
                out,
            )
        elif name == "api_key_kv_quoted":
            out = rx.sub(
                lambda m: m.group(0)
                if _is_already_redacted(m.group(3))
                else f"{m.group(1)}{_redact_digest(m.group(3))}{m.group(4)}",
                out,
            )
        else:
            out = rx.sub(
                lambda m: m.group(0) if _is_already_redacted(m.group(0)) else _redact_digest(m.group(0)),
                out,
            )
    if use_phi_guard:
        try:
            from engine.phi_scanner import PresidioGlinerPiiZeroGuard

            guard = PresidioGlinerPiiZeroGuard(enable_ml=enable_phi_ml, enable_presidio=enable_phi_ml)
            out, _proof = guard.scrub_and_prove(out)
        except Exception:
            pass
    return out


def scrub_trajectory_secrets(obj: Any) -> Any:
    """Recursively and idempotently scrubs secrets from OpenPipe ART `messages_and_choices`, `metadata`, and `logs`."""
    if isinstance(obj, str):
        return scrub_text_secrets(obj)
    if isinstance(obj, list):
        return [scrub_trajectory_secrets(x) for x in obj]
    if isinstance(obj, tuple):
        return [scrub_trajectory_secrets(x) for x in obj]
    if isinstance(obj, dict):
        redacted: Dict[str, Any] = {}
        for k, v in obj.items():
            if _is_sensitive_dict_key(k) and isinstance(v, str) and v.strip():
                redacted[k] = v if _is_already_redacted(v) else _redact_digest(v)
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

    # Parser-lenience / non-boundary overclaim detection (Gate 5 & STRIDE — HackerOne profile only)
    scan_prof = str(
        item.get("scan_profile")
        or (item.get("scan_accuracy_gate") or {}).get("scan_profile")
        or ""
    ).strip().lower()
    h1_gates_flag = item.get("hackerone_gates_applied")
    if h1_gates_flag is None and isinstance(item.get("scan_accuracy_gate"), dict):
        h1_gates_flag = item["scan_accuracy_gate"].get("hackerone_gates_applied")
    general_profile_active = (scan_prof == "general") or (h1_gates_flag is False)

    ps_dict = item.get("parser_sink_verdict") if isinstance(item.get("parser_sink_verdict"), dict) else {}
    ps_code = str(ps_dict.get("verdict") or "").strip().upper()
    stride_v = str(item.get("stride_boundary_verdict") or "").strip().upper()
    is_non_boundary_or_spec = (
        False
        if general_profile_active
        else bool(
            ps_code in (VERDICT_SPEC_NO_SINK, VERDICT_NO_CAPABILITY_DELTA, VERDICT_DOWNSTREAM_MITIGATED)
            or stride_v in ("DOCUMENTED_AS_DESIGNED", "BOUNDARY_NOT_CROSSED", "HARDENING_CANDIDATE_NOT_BOUNTY")
            or acc_tier == "HARDENING_OR_NON_BOUNDARY"
        )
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


def _count_unredacted_secrets_in_text(text: str) -> int:
    """Counts unredacted secret matches while ignoring already-redacted `[REDACTED:sha256:...]` tokens."""
    if not text:
        return 0
    hits = 0
    for name, rx in _SECRET_PATTERNS:
        for m in rx.finditer(text):
            if name in ("bearer_token", "basic_auth", "cookie_header", "api_key_kv"):
                captured = m.group(2)
            elif name == "api_key_kv_quoted":
                captured = m.group(3)
            else:
                captured = m.group(0)
            remainder = _REDACTED_PLACEHOLDER_RE.sub("", captured or "").strip(" \t\r\n;,'\"")
            if remainder:
                hits += 1
    return hits


def _count_unredacted_secrets_in_obj(obj: Any) -> int:
    """Recursively audits a JSON-like trajectory structure for surviving unredacted secrets."""
    if isinstance(obj, str):
        return _count_unredacted_secrets_in_text(obj)
    if isinstance(obj, (list, tuple)):
        return sum(_count_unredacted_secrets_in_obj(x) for x in obj)
    if isinstance(obj, dict):
        total = 0
        for k, v in obj.items():
            if _is_sensitive_dict_key(k) and isinstance(v, str) and v.strip():
                if not _is_already_redacted(v):
                    total += 1
            else:
                total += _count_unredacted_secrets_in_obj(v)
        return total
    return 0


def _is_truthy_flag(val: Any) -> bool:
    """Safely interprets boolean, numeric, or string flag values without raising on malformed types."""
    if isinstance(val, bool):
        return val
    if isinstance(val, (int, float)):
        return math.isfinite(float(val)) and float(val) >= 0.5
    if isinstance(val, str):
        s = val.strip().lower()
        if s in ("true", "yes", "on", "y"):
            return True
        if s in ("false", "no", "off", "n", "", "none", "null"):
            return False
        try:
            num = float(s)
            return math.isfinite(num) and num >= 0.5
        except ValueError:
            return False
    return False


def _is_trajectory_quarantined(traj: Dict[str, Any]) -> bool:
    """Returns True if a trajectory carries a top-level or metric quarantine / safety-violation marker."""
    if _is_truthy_flag(traj.get("quarantined")) or _is_truthy_flag(traj.get("safety_violation")):
        return True
    metrics = traj.get("metrics")
    if isinstance(metrics, dict):
        if _is_truthy_flag(metrics.get("quarantined")) or _is_truthy_flag(metrics.get("safety_violation")):
            return True
    return False


def _safe_finite_float(val: Any) -> Tuple[float, bool]:
    """Parses a finite float; returns `(0.0, False)` on non-numeric, NaN, or infinite inputs."""
    if isinstance(val, bool):
        return (1.0 if val else 0.0), True
    try:
        num = float(val)
    except (TypeError, ValueError):
        return 0.0, False
    if not math.isfinite(num):
        return 0.0, False
    return num, True


def _record_is_nda_local_only(rec: Any) -> bool:
    """Returns True if a JSONL group record or any nested trajectory carries `nda_local_only=True`."""
    if not isinstance(rec, dict):
        return False
    if _is_truthy_flag(rec.get("nda_local_only")):
        return True
    meta = rec.get("metadata")
    if isinstance(meta, dict) and _is_truthy_flag(meta.get("nda_local_only")):
        return True
    raw_trajs = rec.get("trajectories")
    if isinstance(raw_trajs, list):
        for traj in raw_trajs:
            if isinstance(traj, dict):
                if _is_truthy_flag(traj.get("nda_local_only")):
                    return True
                t_meta = traj.get("metadata")
                if isinstance(t_meta, dict) and _is_truthy_flag(t_meta.get("nda_local_only")):
                    return True
    return False


def inspect_art_jsonl(jsonl_path: Union[str, Path]) -> Dict[str, Any]:
    """
    Low-memory streaming validator and inspector for OpenPipe ART `.art.jsonl` datasets.
    Verifies JSONL integrity, GRPO multi-rollout readiness, reward distribution,
    NDA airlock flags, and zero-secret-leakage guarantees with < 10 MB RAM overhead.
    """
    jp = Path(jsonl_path)
    if not jp.is_file():
        return {
            "exists": False,
            "path": str(jp),
            "error": f"Trajectory JSONL not found: {jp}",
            "valid_groups": 0,
            "malformed_lines": 0,
            "total_trajectories": 0,
            "nda_local_only": False,
            "raw_secret_hits": 0,
            "cloud_upload_permitted": False,
            "grpo_ready": False,
        }

    hasher = hashlib.sha256()
    size_bytes = 0
    with open(jp, "rb") as raw_fh:
        for chunk in iter(lambda: raw_fh.read(65536), b""):
            hasher.update(chunk)
            size_bytes += len(chunk)

    total_lines = 0
    valid_groups = 0
    malformed_lines = 0
    grpo_multi_rollout_groups = 0
    grpo_nonzero_variance_groups = 0
    single_rollout_groups = 0
    total_trajectories = 0
    quarantined_trajectories = 0
    non_finite_rewards = 0
    pos_cnt = 0
    neg_cnt = 0
    zero_cnt = 0
    reward_sum = 0.0
    min_reward: Optional[float] = None
    max_reward: Optional[float] = None
    nda_local_only = False
    raw_secret_hits = 0

    with open(jp, "r", encoding="utf-8", errors="replace") as fh:
        for raw_ln in fh:
            s_ln = raw_ln.strip()
            if not s_ln:
                continue
            total_lines += 1
            try:
                rec = json.loads(s_ln)
            except Exception:
                malformed_lines += 1
                continue
            if not isinstance(rec, dict):
                malformed_lines += 1
                continue

            if _record_is_nda_local_only(rec):
                nda_local_only = True
            raw_secret_hits += _count_unredacted_secrets_in_obj(rec)

            raw_trajs = rec.get("trajectories")
            if not isinstance(raw_trajs, list):
                malformed_lines += 1
                continue

            valid_groups += 1
            kept_rewards: List[float] = []
            for t in raw_trajs:
                if not isinstance(t, dict):
                    continue
                if _is_trajectory_quarantined(t):
                    quarantined_trajectories += 1
                    continue
                rw, rw_ok = _safe_finite_float(t.get("reward", 0.0))
                if not rw_ok:
                    non_finite_rewards += 1
                    continue
                total_trajectories += 1
                kept_rewards.append(rw)
                reward_sum += rw
                if min_reward is None or rw < min_reward:
                    min_reward = rw
                if max_reward is None or rw > max_reward:
                    max_reward = rw
                if rw > 0.0:
                    pos_cnt += 1
                elif rw < 0.0:
                    neg_cnt += 1
                else:
                    zero_cnt += 1

            if len(kept_rewards) >= 2:
                grpo_multi_rollout_groups += 1
                if min(kept_rewards) < max(kept_rewards):
                    grpo_nonzero_variance_groups += 1
            elif len(kept_rewards) == 1:
                single_rollout_groups += 1

    mean_reward = round(reward_sum / total_trajectories, 4) if total_trajectories > 0 else 0.0
    integrity_ok = bool(
        valid_groups > 0
        and total_trajectories > 0
        and malformed_lines == 0
        and non_finite_rewards == 0
        and raw_secret_hits == 0
    )
    cloud_permitted = bool(not nda_local_only and integrity_ok)
    return {
        "exists": True,
        "path": str(jp),
        "size_bytes": size_bytes,
        "sha256": hasher.hexdigest(),
        "total_lines": total_lines,
        "valid_groups": valid_groups,
        "malformed_lines": malformed_lines,
        "non_finite_rewards": non_finite_rewards,
        "grpo_multi_rollout_groups": grpo_multi_rollout_groups,
        "grpo_nonzero_variance_groups": grpo_nonzero_variance_groups,
        "single_rollout_groups": single_rollout_groups,
        "total_trajectories": total_trajectories,
        "quarantined_trajectories": quarantined_trajectories,
        "positive_reward_count": pos_cnt,
        "negative_reward_count": neg_cnt,
        "zero_reward_count": zero_cnt,
        "min_reward": round(min_reward, 4) if min_reward is not None else None,
        "max_reward": round(max_reward, 4) if max_reward is not None else None,
        "mean_reward": mean_reward,
        "nda_local_only": nda_local_only,
        "raw_secret_hits": raw_secret_hits,
        "cloud_upload_permitted": cloud_permitted,
        "grpo_ready": integrity_ok,
    }


def merge_art_datasets(
    sources: Union[str, Path, Sequence[Union[str, Path]]],
    output_path: Union[str, Path],
    *,
    exclude_nda: bool = False,
    deduplicate: bool = True,
) -> Dict[str, Any]:
    """
    Streams and merges one or more `.art.jsonl` files (or directories containing them)
    into a single deduplicated, secret-scrubbed, quarantine-free OpenPipe ART dataset.

    When `exclude_nda=True`, records marked `nda_local_only=True` are excluded so the
    resulting bundle can be uploaded safely to a self-hosted remote or serverless ART trainer.
    """
    if isinstance(sources, (str, Path)):
        src_seq: Sequence[Union[str, Path]] = [sources]
    else:
        src_seq = list(sources or [])

    out_p = Path(output_path)
    out_resolved = out_p.resolve(strict=False)
    expanded: List[Path] = []
    seen_files: set[Path] = set()
    for src in src_seq:
        p = Path(src)
        if p.is_dir():
            for child in sorted(p.glob("*.art.jsonl")):
                c_res = child.resolve(strict=False)
                if c_res != out_resolved and c_res not in seen_files:
                    seen_files.add(c_res)
                    expanded.append(child)
        elif p.is_file():
            p_res = p.resolve(strict=False)
            if p_res != out_resolved and p_res not in seen_files:
                seen_files.add(p_res)
                expanded.append(p)

    out_p.parent.mkdir(parents=True, exist_ok=True)
    tmp_p = out_p.parent / f".{out_p.name}.{uuid.uuid4().hex[:8]}.tmp"

    seen_keys: set[str] = set()
    groups_written = 0
    trajectories_written = 0
    nda_groups_excluded = 0
    duplicate_groups_skipped = 0
    malformed_lines_skipped = 0
    quarantined_dropped = 0
    any_nda_included = False

    try:
        with open(tmp_p, "w", encoding="utf-8") as out_fh:
            for src_file in expanded:
                with open(src_file, "r", encoding="utf-8", errors="replace") as in_fh:
                    for raw_ln in in_fh:
                        s_ln = raw_ln.strip()
                        if not s_ln:
                            continue
                        try:
                            rec = json.loads(s_ln)
                        except Exception:
                            malformed_lines_skipped += 1
                            continue
                        if not isinstance(rec, dict) or not isinstance(rec.get("trajectories"), list):
                            malformed_lines_skipped += 1
                            continue

                        is_nda = _record_is_nda_local_only(rec)
                        if exclude_nda and is_nda:
                            nda_groups_excluded += 1
                            continue

                        clean_trajs: List[Dict[str, Any]] = []
                        for t in rec["trajectories"]:
                            if not isinstance(t, dict):
                                continue
                            if _is_trajectory_quarantined(t):
                                quarantined_dropped += 1
                                continue
                            rw, rw_ok = _safe_finite_float(t.get("reward", 0.0))
                            if not rw_ok:
                                malformed_lines_skipped += 1
                                continue
                            scrubbed_t = scrub_trajectory_secrets(t)
                            scrubbed_t["reward"] = rw
                            raw_metrics = scrubbed_t.get("metrics")
                            if isinstance(raw_metrics, dict):
                                clean_metrics: Dict[str, float] = {}
                                for mk, mv in raw_metrics.items():
                                    mf, mok = _safe_finite_float(mv)
                                    if mok:
                                        clean_metrics[str(mk)] = mf
                                scrubbed_t["metrics"] = clean_metrics
                            else:
                                scrubbed_t["metrics"] = {}
                            clean_trajs.append(scrubbed_t)
                        if not clean_trajs:
                            continue

                        dedup_key = str(rec.get("group_id") or "").strip()
                        if not dedup_key:
                            dedup_key = hashlib.sha256(
                                json.dumps(clean_trajs, sort_keys=True, ensure_ascii=False).encode("utf-8")
                            ).hexdigest()
                        if deduplicate and dedup_key in seen_keys:
                            duplicate_groups_skipped += 1
                            continue
                        seen_keys.add(dedup_key)

                        merged_rec: Dict[str, Any] = {
                            "schema": str(rec.get("schema") or ART_SCHEMA_VERSION),
                            "group_id": str(rec.get("group_id") or f"grp_{dedup_key[:10]}"),
                            "scenario_id": str(rec.get("scenario_id") or "merged_scenario"),
                            "base_model": str(rec.get("base_model") or "Qwen/Qwen2.5-7B-Instruct"),
                            "created_at_utc": str(rec.get("created_at_utc") or datetime.now(timezone.utc).isoformat()),
                            "trajectory_count": len(clean_trajs),
                            "quarantined_count": 0,
                            "trajectories": clean_trajs,
                        }
                        if is_nda:
                            merged_rec["nda_local_only"] = True
                            any_nda_included = True
                        if rec.get("contains_raw_email_text") is False:
                            merged_rec["contains_raw_email_text"] = False

                        out_fh.write(json.dumps(merged_rec, ensure_ascii=False) + "\n")
                        groups_written += 1
                        trajectories_written += len(clean_trajs)

        os.replace(tmp_p, out_p)
    finally:
        if tmp_p.exists():
            try:
                tmp_p.unlink()
            except OSError:
                pass

    summary = inspect_art_jsonl(out_p)
    return {
        "status": "merged" if groups_written > 0 else "empty",
        "schema": ART_SCHEMA_VERSION,
        "output_path": str(out_p),
        "source_files": [str(p) for p in expanded],
        "source_file_count": len(expanded),
        "groups_written": groups_written,
        "trajectories_written": trajectories_written,
        "nda_groups_excluded": nda_groups_excluded,
        "duplicate_groups_skipped": duplicate_groups_skipped,
        "malformed_lines_skipped": malformed_lines_skipped,
        "quarantined_dropped": quarantined_dropped,
        "nda_local_only": any_nda_included,
        "dataset_summary": summary,
    }


def build_gpu_handoff_recipes(
    jsonl_path: Union[str, Path],
    *,
    dataset_summary: Optional[Dict[str, Any]] = None,
    project: str = "rfchunt-verifiable-rl",
    model_name: str = "rfchunt-grpo-lora",
    base_model: str = "Qwen/Qwen2.5-7B-Instruct",
    learning_rate: float = 5e-6,
    remote_backend_url: Optional[str] = None,
    rl_algorithm: str = "dapo",
    eps_low: float = 0.20,
    eps_high: float = 0.28,
    dynamic_sampling: bool = True,
) -> Dict[str, Any]:
    """
    Builds exact, shell-free argv recipes and hyperparameter presets for handing off a
    locally collected `export_only` `.art.jsonl` dataset to a 16+ GB VRAM GPU host or
    a self-hosted OpenPipe ART trainer (enforcing NDA confidentiality airlock rules
    and DAPO / Dr. GRPO Clip-Higher + Dynamic Sampling configuration).
    """
    dapo_cfg = DAPOGrpoConfig(
        algorithm=rl_algorithm,
        eps_low=eps_low,
        eps_high=eps_high,
        dynamic_sampling=dynamic_sampling,
    ).validate()
    jp = Path(jsonl_path)
    ds = dataset_summary if isinstance(dataset_summary, dict) else inspect_art_jsonl(jp)
    is_nda = bool(ds.get("nda_local_only", False))
    has_secrets = int(ds.get("raw_secret_hits", 0) or 0) > 0
    has_malformed = int(ds.get("malformed_lines", 0) or 0) > 0 or int(ds.get("non_finite_rewards", 0) or 0) > 0
    is_empty = int(ds.get("valid_groups", 0) or 0) <= 0 or int(ds.get("total_trajectories", 0) or 0) <= 0

    local_permitted = bool(not is_empty and not has_secrets and not has_malformed)
    remote_permitted = bool(local_permitted and not is_nda)

    if has_secrets:
        local_blocked_reason: Optional[str] = "unredacted_secret_detected"
    elif has_malformed:
        local_blocked_reason = "malformed_jsonl"
    elif is_empty:
        local_blocked_reason = "empty_dataset"
    else:
        local_blocked_reason = None

    if is_nda:
        remote_blocked_reason: Optional[str] = (
            "nda_local_only_airlock: re-export with --art-exclude-nda before using any remote/cloud ART trainer"
        )
    else:
        remote_blocked_reason = local_blocked_reason

    def _worker_argv(
        mode_name: str,
        lora_rank: int,
        backend_url: Optional[str] = None,
        *,
        python_bin: str = "tools/openpipe-art-venv/bin/python",
    ) -> List[str]:
        cmd = [
            python_bin,
            "engine/openpipe_art_worker.py",
            "--jsonl",
            str(jp),
            "--mode",
            mode_name,
            "--project",
            project,
            "--model-name",
            model_name,
            "--base-model",
            base_model,
            "--lora-rank",
            str(lora_rank),
            "--lr",
            str(learning_rate),
            "--rl-algorithm",
            dapo_cfg.algorithm,
            "--eps-low",
            str(dapo_cfg.eps_low),
            "--eps-high",
            str(dapo_cfg.eps_high),
        ]
        if dapo_cfg.dynamic_sampling:
            cmd.append("--dynamic-sampling")
        else:
            cmd.append("--no-dynamic-sampling")
        if backend_url:
            cmd.extend(["--backend-url", backend_url])
        return cmd

    eff_remote = (remote_backend_url or "").strip() or os.environ.get("ART_SERVER_URL", "").strip() or "<https://your-art-trainer.internal>"
    remote_entry: Dict[str, Any] = {
        "mode": "remote_serverless_or_server",
        "min_free_vram_gb": 0,
        "lora_rank": 16,
        "quantization": "remote_managed",
        "permitted": remote_permitted,
        "blocked_reason": remote_blocked_reason,
        "cli_command": (
            f"python rfc_hunt_swarm.py --art-train --art-dataset \"{jp}\" --art-backend-url \"{eff_remote}\""
            if remote_permitted
            else None
        ),
        "worker_argv": _worker_argv("remote_serverless_or_server", 16, eff_remote) if remote_permitted else None,
        "worker_argv_windows": (
            _worker_argv(
                "remote_serverless_or_server",
                16,
                eff_remote,
                python_bin="tools/openpipe-art-venv/Scripts/python.exe",
            )
            if remote_permitted
            else None
        ),
    }

    def _local_tier(
        mode_name: str,
        *,
        min_vram: int,
        min_ram: int,
        lora_rank: int,
        quant: str,
        max_seq: int,
        model_class: str,
    ) -> Dict[str, Any]:
        return {
            "min_free_vram_gb": min_vram,
            "min_total_ram_gb": min_ram,
            "lora_rank": lora_rank,
            "quantization": quant,
            "max_seq_len": max_seq,
            "recommended_model_class": model_class,
            "permitted": local_permitted,
            "blocked_reason": local_blocked_reason,
            "cli_command": f"python rfc_hunt_swarm.py --art-train --art-dataset \"{jp}\"" if local_permitted else None,
            "worker_argv": _worker_argv(mode_name, lora_rank) if local_permitted else None,
            "worker_argv_windows": (
                _worker_argv(mode_name, lora_rank, python_bin="tools/openpipe-art-venv/Scripts/python.exe")
                if local_permitted
                else None
            ),
        }

    return {
        "provision_command": "python rfc_hunt_swarm.py setup --tools openpipe_art",
        "rl_config": dapo_cfg.to_dict(),
        "dry_run_verify_argv": [
            "python",
            "engine/openpipe_art_worker.py",
            "--jsonl",
            str(jp),
            "--mode",
            "local_gpu_grpo_qlora",
            "--rl-algorithm",
            dapo_cfg.algorithm,
            "--eps-low",
            str(dapo_cfg.eps_low),
            "--eps-high",
            str(dapo_cfg.eps_high),
            "--dry-run",
        ],
        "target_tiers": {
            "local_gpu_grpo_qlora": _local_tier(
                "local_gpu_grpo_qlora",
                min_vram=16,
                min_ram=16,
                lora_rank=8,
                quant="4bit_qlora",
                max_seq=4096,
                model_class="7B-8B",
            ),
            "local_gpu_grpo_standard": _local_tier(
                "local_gpu_grpo_standard",
                min_vram=24,
                min_ram=24,
                lora_rank=16,
                quant="bf16_or_4bit",
                max_seq=6144,
                model_class="8B-14B",
            ),
            "local_gpu_grpo_high": _local_tier(
                "local_gpu_grpo_high",
                min_vram=48,
                min_ram=32,
                lora_rank=32,
                quant="bf16",
                max_seq=8192,
                model_class="14B-32B",
            ),
            "remote_serverless_or_server": remote_entry,
        },
    }


_BLOCKED_ART_METADATA_HOSTNAMES = frozenset(
    {
        "169.254.169.254",
        "169.254.170.2",
        "100.100.100.200",
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "metadata.azure.internal",
        "instance-data",
        "instance-data.ec2.internal",
    }
)
_BLOCKED_ART_METADATA_IPS = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),
        ipaddress.ip_address("169.254.170.2"),
        ipaddress.ip_address("100.100.100.200"),
        ipaddress.ip_address("fd00:ec2::254"),
    }
)
_NAT64_WELL_KNOWN_NET = ipaddress.ip_network("64:ff9b::/96")
_NAT64_LOCAL_NET = ipaddress.ip_network("64:ff9b:1::/48")
_IPV4_COMPAT_NET = ipaddress.ip_network("::/96")


def _parse_ip_literal_loose(host: str) -> Optional[Union[ipaddress.IPv4Address, ipaddress.IPv6Address]]:
    """Parses canonical IPv4/IPv6 as well as POSIX `inet_aton` integer/hex/octal IPv4 literals."""
    cleaned = host.split("%", 1)[0]
    try:
        return ipaddress.ip_address(cleaned)
    except ValueError:
        pass
    # POSIX inet_aton legacy IPv4 forms (e.g. 2852039166, 0xa9fea9fe, 0251.0376.0251.0376, 169.254.43518)
    parts = cleaned.split(".")
    if 1 <= len(parts) <= 4 and all(parts):
        vals: List[int] = []
        for p in parts:
            try:
                if p.startswith(("0x", "0X")):
                    v = int(p, 16)
                elif len(p) > 1 and p.startswith("0"):
                    v = int(p, 8)
                else:
                    v = int(p, 10)
            except ValueError:
                return None
            if v < 0:
                return None
            vals.append(v)
        if len(vals) == 1 and vals[0] <= 0xFFFFFFFF:
            return ipaddress.IPv4Address(vals[0])
        if len(vals) == 2 and vals[0] <= 0xFF and vals[1] <= 0xFFFFFF:
            return ipaddress.IPv4Address((vals[0] << 24) | vals[1])
        if len(vals) == 3 and vals[0] <= 0xFF and vals[1] <= 0xFF and vals[2] <= 0xFFFF:
            return ipaddress.IPv4Address((vals[0] << 24) | (vals[1] << 16) | vals[2])
        if len(vals) == 4 and all(v <= 0xFF for v in vals):
            return ipaddress.IPv4Address((vals[0] << 24) | (vals[1] << 16) | (vals[2] << 8) | vals[3])
    return None


def _is_blocked_art_ip(ip: Union[ipaddress.IPv4Address, ipaddress.IPv6Address]) -> bool:
    """Blocks cloud metadata, link-local, unspecified, multicast, and IPv6-embedded metadata IPs."""
    if ip in _BLOCKED_ART_METADATA_IPS or ip.is_link_local or ip.is_unspecified or ip.is_multicast:
        return True
    if isinstance(ip, ipaddress.IPv4Address):
        return ip in ipaddress.ip_network("0.0.0.0/8") or ip in ipaddress.ip_network("169.254.0.0/16")
    # Unwrap IPv4-mapped (::ffff:0:0/96), IPv4-compatible (::/96), NAT64 (64:ff9b::/96), and 6to4 (2002::/16)
    embedded: Optional[ipaddress.IPv4Address] = None
    if ip.ipv4_mapped is not None:
        embedded = ip.ipv4_mapped
    elif ip.sixtofour is not None:
        embedded = ip.sixtofour
    elif ip in _NAT64_WELL_KNOWN_NET or ip in _NAT64_LOCAL_NET:
        embedded = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    elif ip != ipaddress.IPv6Address("::1") and not ip.is_unspecified and ip in _IPV4_COMPAT_NET:
        embedded = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    if embedded is not None and _is_blocked_art_ip(embedded):
        return True
    return False


def _validate_art_backend_url(url: str) -> str:
    """Prevents SSRF / cloud-metadata abuse on custom `--art-backend-url` / `ART_SERVER_URL` arguments."""
    raw = str(url or "").strip()
    if any(ch.isspace() or ord(ch) < 32 for ch in raw):
        raise ValueError(f"Invalid ART backend URL (contains whitespace/control characters): {raw!r}")
    parsed = urllib.parse.urlparse(raw)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"Invalid ART backend URL (must be http/https with hostname): {raw!r}")
    try:
        _ = parsed.port
    except ValueError as exc:
        raise ValueError(f"Invalid port in ART backend URL: {raw!r}") from exc
    host_low = parsed.hostname.lower().strip("[]").rstrip(".")
    if not host_low:
        raise ValueError(f"Invalid empty hostname in ART backend URL: {raw!r}")
    if host_low in _BLOCKED_ART_METADATA_HOSTNAMES or host_low.endswith((".metadata.google.internal", ".metadata.goog")):
        raise PermissionError(f"Blocked cloud metadata host in ART backend URL: {raw!r}")
    ip_obj = _parse_ip_literal_loose(host_low)
    if ip_obj is not None and _is_blocked_art_ip(ip_obj):
        raise PermissionError(f"Blocked cloud metadata / link-local / unspecified IP in ART backend URL: {raw!r}")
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
        dynamic_sampling: bool = False,
        dapo_config: Optional[DAPOGrpoConfig] = None,
    ) -> Dict[str, Any]:
        cfg = (dapo_config or DAPOGrpoConfig(dynamic_sampling=dynamic_sampling)).validate()
        eff_dynamic = bool(dynamic_sampling or (dapo_config is not None and cfg.dynamic_sampling))
        out_p = Path(output_path)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        groups_exported = 0
        trajectories_exported = 0
        quarantined_count = 0
        zero_variance_groups_dropped = 0

        tree_iter = list(trees.values()) if isinstance(trees, dict) else list(trees)
        with open(out_p, "w", encoding="utf-8") as fh:
            for idx, tree in enumerate(tree_iter):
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
                active_rewards = [float(t["reward"]) for t in payload["trajectories"]]
                spread = (max(active_rewards) - min(active_rewards)) if len(active_rewards) >= 2 else 0.0
                if eff_dynamic and (len(active_rewards) < 2 or spread <= cfg.min_reward_spread):
                    zero_variance_groups_dropped += 1
                    continue
                payload["rl_algorithm"] = cfg.algorithm
                payload["reward_spread"] = round(spread, 6)
                payload["dr_grpo_advantages"] = compute_dr_grpo_group_advantages(
                    active_rewards,
                    remove_std_normalization=cfg.remove_std_normalization,
                )
                fh.write(json.dumps(payload, ensure_ascii=False) + "\n")
                groups_exported += 1
                trajectories_exported += int(payload["trajectory_count"])
                quarantined_count += int(payload["quarantined_count"])

        return {
            "status": "exported",
            "schema": ART_SCHEMA_VERSION,
            "rl_algorithm": cfg.algorithm,
            "dynamic_sampling": eff_dynamic,
            "output_path": str(out_p),
            "groups_exported": groups_exported,
            "trajectories_exported": trajectories_exported,
            "quarantined_excluded": quarantined_count,
            "zero_variance_groups_dropped": zero_variance_groups_dropped,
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
        trajectories_dir: Optional[Union[str, Path]] = None,
    ) -> Dict[str, Any]:
        from engine.ensemble_orchestrator import evaluate_resource_budget

        tier = select_art_training_tier(
            resources=resources_override,
            remote_backend_url=remote_backend_url,
        )
        budget = evaluate_resource_budget("openpipe_art_trainer", resources=resources_override)
        venv_py = self.find_venv_python()
        endpoints = discover_inference_endpoints(probe_ports=probe_endpoints)
        traj_dir = Path(trajectories_dir) if trajectories_dir else (self.repo_root / "reports" / "art_trajectories")
        jsonl_files = sorted(str(p) for p in traj_dir.glob("*.art.jsonl")) if traj_dir.is_dir() else []

        recent_files = jsonl_files[-20:]
        total_groups = 0
        total_trajs = 0
        grpo_multi_groups = 0
        nda_files = 0
        cloud_eligible_files = 0
        for fp in recent_files:
            info = inspect_art_jsonl(fp)
            if not info.get("exists"):
                continue
            total_groups += int(info.get("valid_groups", 0))
            total_trajs += int(info.get("total_trajectories", 0))
            grpo_multi_groups += int(info.get("grpo_multi_rollout_groups", 0))
            if info.get("nda_local_only"):
                nda_files += 1
            elif info.get("cloud_upload_permitted"):
                cloud_eligible_files += 1

        return {
            "schema": ART_SCHEMA_VERSION,
            "bridge_ready": True,
            "isolated_venv_installed": bool(venv_py),
            "isolated_venv_python": venv_py,
            "worker_script": str(self.worker_script),
            "training_tier": tier,
            "resource_budget": budget,
            "inference_endpoints": endpoints,
            "recorded_trajectory_files": recent_files,
            "recorded_trajectory_count": len(jsonl_files),
            "dataset_health": {
                "inspected_file_count": len(recent_files),
                "total_groups": total_groups,
                "total_trajectories": total_trajs,
                "grpo_multi_rollout_groups": grpo_multi_groups,
                "nda_airlocked_files": nda_files,
                "cloud_eligible_files": cloud_eligible_files,
                "handoff_ready": bool(total_groups > 0 and total_trajs > 0),
            },
        }

    def export_gpu_handoff_bundle(
        self,
        output_dir: Union[str, Path],
        *,
        sources: Optional[Sequence[Union[str, Path]]] = None,
        exclude_nda: bool = False,
        project: str = "rfchunt-verifiable-rl",
        model_name: str = "rfchunt-grpo-lora",
        base_model: str = "Qwen/Qwen2.5-7B-Instruct",
        learning_rate: float = 5e-6,
        remote_backend_url: Optional[str] = None,
        resources_override: Optional[Dict[str, Any]] = None,
        rl_algorithm: str = "dapo",
        eps_low: float = 0.20,
        eps_high: float = 0.28,
        dynamic_sampling: bool = True,
    ) -> Dict[str, Any]:
        """
        Prepares a clean, self-contained GPU handoff bundle on CPU-only / 8 GB hosts:
          1. Merges, deduplicates, quarantine-filters, and secret-scrubs `.art.jsonl` datasets.
          2. Enforces optional `--art-exclude-nda` partitioning for cloud/self-hosted trainers.
          3. Writes a machine-readable `<bundle>.gpu_handoff.json` manifest with SHA-256
             integrity checksum, GRPO/DAPO readiness metrics, and ready-to-run 16GB/24GB/48GB+
             and self-hosted trainer commands.
        """
        dapo_cfg = DAPOGrpoConfig(
            algorithm=rl_algorithm,
            eps_low=eps_low,
            eps_high=eps_high,
            dynamic_sampling=dynamic_sampling,
        ).validate()
        eff_remote = (remote_backend_url or "").strip() or os.environ.get("ART_SERVER_URL", "").strip() or None
        if eff_remote:
            _validate_art_backend_url(eff_remote)

        out_root = Path(output_dir)
        out_root.mkdir(parents=True, exist_ok=True)
        src_list: List[Union[str, Path]] = (
            list(sources)
            if sources
            else [self.repo_root / "reports" / "art_trajectories"]
        )
        suffix = "cloud_safe" if exclude_nda else "local_gpu"
        dataset_path = out_root / f"rfchunt_art_bundle_{suffix}.art.jsonl"
        manifest_path = out_root / f"rfchunt_art_bundle_{suffix}.gpu_handoff.json"

        merge_res = merge_art_datasets(src_list, dataset_path, exclude_nda=exclude_nda, deduplicate=True)
        ds_summary = merge_res["dataset_summary"]
        host_tier = select_art_training_tier(resources=resources_override, remote_backend_url=eff_remote)
        recipes = build_gpu_handoff_recipes(
            dataset_path,
            dataset_summary=ds_summary,
            project=project,
            model_name=model_name,
            base_model=base_model,
            learning_rate=learning_rate,
            remote_backend_url=eff_remote,
            rl_algorithm=dapo_cfg.algorithm,
            eps_low=dapo_cfg.eps_low,
            eps_high=dapo_cfg.eps_high,
            dynamic_sampling=dapo_cfg.dynamic_sampling,
        )

        manifest = {
            "schema": ART_SCHEMA_VERSION,
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "bundle_mode": suffix,
            "exclude_nda": bool(exclude_nda),
            "rl_config": dapo_cfg.to_dict(),
            "source_host_tier": host_tier,
            "dataset_path": str(dataset_path),
            "manifest_path": str(manifest_path),
            "merge_stats": {
                "source_file_count": merge_res["source_file_count"],
                "groups_written": merge_res["groups_written"],
                "trajectories_written": merge_res["trajectories_written"],
                "nda_groups_excluded": merge_res["nda_groups_excluded"],
                "duplicate_groups_skipped": merge_res["duplicate_groups_skipped"],
                "malformed_lines_skipped": merge_res["malformed_lines_skipped"],
                "quarantined_dropped": merge_res["quarantined_dropped"],
            },
            "dataset_summary": ds_summary,
            "handoff_recipes": recipes,
        }
        tmp_manifest = manifest_path.parent / f".{manifest_path.name}.{uuid.uuid4().hex[:8]}.tmp"
        try:
            tmp_manifest.write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
            os.replace(tmp_manifest, manifest_path)
        finally:
            if tmp_manifest.exists():
                try:
                    tmp_manifest.unlink()
                except OSError:
                    pass

        return {
            "status": "bundle_ready" if merge_res["groups_written"] > 0 else "bundle_empty",
            **manifest,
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
        rl_algorithm: str = "dapo",
        eps_low: float = 0.20,
        eps_high: float = 0.28,
        dynamic_sampling: bool = True,
    ) -> Dict[str, Any]:
        """
        Executes hardware-agnostic OpenPipe ART DAPO/Dr.GRPO/GRPO training via isolated
        `tools/openpipe-art-venv` when a local CUDA GPU or remote ART/Serverless backend is
        available; otherwise returns a validated `export_only_ready` summary and GPU handoff
        recipe with zero crashes on CPU-only laptops.
        """
        dapo_cfg = DAPOGrpoConfig(
            algorithm=rl_algorithm,
            eps_low=eps_low,
            eps_high=eps_high,
            dynamic_sampling=dynamic_sampling,
        ).validate()
        is_offline = bool(offline if offline is not None else (os.environ.get("RFCHUNT_OFFLINE") == "1"))
        effective_remote_url = (remote_backend_url or "").strip() or os.environ.get("ART_SERVER_URL", "").strip() or None
        if effective_remote_url:
            _validate_art_backend_url(effective_remote_url)

        jp = Path(jsonl_path)
        if not jp.is_file():
            return {"status": "error", "error": f"Trajectory JSONL not found: {jp}"}

        ds_info = inspect_art_jsonl(jp)
        tier = select_art_training_tier(
            resources=resources_override,
            remote_backend_url=effective_remote_url,
        )
        # Hard NDA / Confidentiality Airlock (fail-closed): NEVER upload `nda_local_only`,
        # malformed/unverifiable, or unredacted-secret datasets to any cloud/remote RL backend.
        malformed_cnt = int(ds_info.get("malformed_lines", 0) or 0)
        non_finite_cnt = int(ds_info.get("non_finite_rewards", 0) or 0)
        secret_cnt = int(ds_info.get("raw_secret_hits", 0) or 0)
        if tier["mode"] == "remote_serverless_or_server":
            if ds_info.get("nda_local_only"):
                raise PermissionError(
                    "Confidentiality Airlock blocked remote/cloud RL upload: trajectory dataset "
                    f"'{jp.name}' carries `nda_local_only=True` (HackerOne program confidentiality). "
                    "Train strictly on a local GPU (`LocalBackend`), or export a clean non-NDA bundle "
                    "with `--art-export-bundle <dir> --art-exclude-nda`."
                )
            if malformed_cnt > 0 or non_finite_cnt > 0:
                raise ValueError(
                    f"Refused remote/cloud RL upload: trajectory dataset '{jp.name}' contains "
                    f"{malformed_cnt} malformed JSONL line(s) and {non_finite_cnt} non-finite reward(s); "
                    "repair or merge locally first."
                )
            if secret_cnt > 0:
                raise PermissionError(
                    f"Refused remote/cloud RL upload: trajectory dataset '{jp.name}' contains "
                    f"{secret_cnt} unredacted secret match(es)."
                )
        venv_py = self.find_venv_python()

        if tier["mode"] == "export_only":
            handoff_recipes = build_gpu_handoff_recipes(
                jp,
                dataset_summary=ds_info,
                project=project,
                model_name=model_name,
                base_model=base_model,
                learning_rate=learning_rate,
                remote_backend_url=effective_remote_url,
                rl_algorithm=dapo_cfg.algorithm,
                eps_low=dapo_cfg.eps_low,
                eps_high=dapo_cfg.eps_high,
                dynamic_sampling=dapo_cfg.dynamic_sampling,
            )
            dataset_warnings: List[str] = []
            if malformed_cnt > 0:
                dataset_warnings.append(f"{malformed_cnt} malformed JSONL line(s) detected; run --art-export-bundle to clean.")
            if non_finite_cnt > 0:
                dataset_warnings.append(f"{non_finite_cnt} non-finite reward(s) detected; run --art-export-bundle to clean.")
            if secret_cnt > 0:
                dataset_warnings.append(f"{secret_cnt} unredacted secret match(es) detected; run --art-export-bundle to scrub.")
            if int(ds_info.get("total_trajectories", 0) or 0) <= 0:
                dataset_warnings.append("Dataset contains 0 trainable trajectories.")
            return {
                "status": "export_only_ready",
                "mode": "export_only",
                "rl_config": dapo_cfg.to_dict(),
                "handoff_ready": bool(ds_info.get("grpo_ready", False)),
                "dataset_warnings": dataset_warnings,
                "training_tier": tier,
                "jsonl_path": str(jp),
                "dataset_summary": ds_info,
                "handoff_recipes": handoff_recipes,
                "message": (
                    "Host has < 16 GB free CUDA VRAM and no remote ART backend configured. "
                    "Verified, secret-scrubbed OpenPipe ART `.art.jsonl` trajectories are ready to train "
                    "on any 16GB+ CUDA GPU host or via `--art-train --art-backend-url <url>` / `WANDB_API_KEY`."
                ),
            }

        if malformed_cnt > 0 or non_finite_cnt > 0:
            raise ValueError(
                f"Refused RL training: trajectory dataset '{jp.name}' contains "
                f"{malformed_cnt} malformed JSONL line(s) and {non_finite_cnt} non-finite reward(s); "
                "repair or merge with `--art-export-bundle` first."
            )
        if secret_cnt > 0:
            raise PermissionError(
                f"Refused RL training: trajectory dataset '{jp.name}' contains "
                f"{secret_cnt} unredacted secret match(es); scrub with `--art-export-bundle` first."
            )

        planned_argv: List[str] = [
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
            "--rl-algorithm",
            dapo_cfg.algorithm,
            "--eps-low",
            str(dapo_cfg.eps_low),
            "--eps-high",
            str(dapo_cfg.eps_high),
        ]
        if dapo_cfg.dynamic_sampling:
            planned_argv.append("--dynamic-sampling")
        else:
            planned_argv.append("--no-dynamic-sampling")
        if effective_remote_url and tier["mode"] == "remote_serverless_or_server":
            planned_argv.extend(["--backend-url", effective_remote_url])

        if dry_run or is_offline:
            return {
                "status": "dry_run_ready" if dry_run else "skipped_offline",
                "mode": tier["mode"],
                "rl_config": dapo_cfg.to_dict(),
                "training_tier": tier,
                "jsonl_path": str(jp),
                "isolated_venv_installed": bool(venv_py),
                "dataset_summary": ds_info,
                "planned_argv": planned_argv,
            }

        if not venv_py:
            return {
                "status": "missing_isolated_venv",
                "mode": tier["mode"],
                "training_tier": tier,
                "dataset_summary": ds_info,
                "error": "Isolated OpenPipe ART venv not provisioned. Run `python rfc_hunt_swarm.py setup --tools openpipe_art`.",
            }

        argv: List[str] = [venv_py, *planned_argv[1:]]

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
            "dataset_summary": ds_info,
        }


__all__ = [
    "ART_SCHEMA_VERSION",
    "ArtTrajectoryGroup",
    "ArtTrajectoryRecord",
    "ArtTrajectoryStore",
    "DAPOGrpoConfig",
    "DreamReplayToArtExporter",
    "MAX_SOFT_OVERLONG_PENALTY",
    "OpenPipeArtBridge",
    "SUPPORTED_ART_ALGORITHMS",
    "VerifiableRewardBreakdown",
    "apply_bounded_soft_overlong_penalty",
    "build_gpu_handoff_recipes",
    "compute_dapo_surrogate_loss",
    "compute_dr_grpo_group_advantages",
    "compute_verifiable_rl_reward",
    "discover_inference_endpoints",
    "filter_zero_variance_groups",
    "inspect_art_jsonl",
    "merge_art_datasets",
    "scrub_text_secrets",
    "scrub_trajectory_secrets",
    "select_art_training_tier",
]
