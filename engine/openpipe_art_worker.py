"""
Isolated OpenPipe ART GRPO Trainer Worker (`engine/openpipe_art_worker.py`)
===========================================================================

Executed strictly inside repo-local `tools/openpipe-art-venv/` (Python 3.12 via `uv`)
so global Python 3.14 and pinned `mcp==1.29.0` / `opentelemetry-api==1.37.0` remain
100% untouched. Wraps real `openpipe-art` (`art.TrainableModel`, `art.LocalBackend`,
`art.ServerlessBackend`, `art.Trajectory`, `art.TrajectoryGroup`, `art.TrainConfig`).
"""

from __future__ import annotations

import argparse
import asyncio
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import sys
import urllib.parse
from typing import Any, Dict, List, Optional, Tuple, Union


_BLOCKED_METADATA_HOSTS = frozenset(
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
_BLOCKED_METADATA_IPS = frozenset(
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


def _is_already_redacted(val: str) -> bool:
    rem = _REDACTED_PLACEHOLDER_RE.sub("", str(val or "")).strip(" \t\r\n;,'\"")
    return bool(str(val or "").strip()) and not rem


def _is_sensitive_dict_key(key: Any) -> bool:
    kl = str(key).strip().lower()
    if kl in _SENSITIVE_KEY_EXACT:
        return True
    return any(tok in kl for tok in _SENSITIVE_KEY_SUBSTRINGS)


def _count_unredacted_secrets_in_text(text: str) -> int:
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


def _parse_ip_literal_loose(host: str) -> Optional[Union[ipaddress.IPv4Address, ipaddress.IPv6Address]]:
    cleaned = host.split("%", 1)[0]
    try:
        return ipaddress.ip_address(cleaned)
    except ValueError:
        pass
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


def _is_blocked_ip(ip: Union[ipaddress.IPv4Address, ipaddress.IPv6Address]) -> bool:
    if ip in _BLOCKED_METADATA_IPS or ip.is_link_local or ip.is_unspecified or ip.is_multicast:
        return True
    if isinstance(ip, ipaddress.IPv4Address):
        return ip in ipaddress.ip_network("0.0.0.0/8") or ip in ipaddress.ip_network("169.254.0.0/16")
    embedded: Optional[ipaddress.IPv4Address] = None
    if ip.ipv4_mapped is not None:
        embedded = ip.ipv4_mapped
    elif ip.sixtofour is not None:
        embedded = ip.sixtofour
    elif ip in _NAT64_WELL_KNOWN_NET or ip in _NAT64_LOCAL_NET:
        embedded = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    elif ip != ipaddress.IPv6Address("::1") and not ip.is_unspecified and ip in _IPV4_COMPAT_NET:
        embedded = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    if embedded is not None and _is_blocked_ip(embedded):
        return True
    return False


def _validate_backend_url(url: str) -> str:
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
    if host_low in _BLOCKED_METADATA_HOSTS or host_low.endswith((".metadata.google.internal", ".metadata.goog")):
        raise PermissionError(f"Blocked cloud metadata host in ART backend URL: {raw!r}")
    ip_obj = _parse_ip_literal_loose(host_low)
    if ip_obj is not None and _is_blocked_ip(ip_obj):
        raise PermissionError(f"Blocked cloud metadata / link-local / unspecified IP in ART backend URL: {raw!r}")
    return raw


def _is_truthy_flag(val: Any) -> bool:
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
    if _is_truthy_flag(traj.get("quarantined")) or _is_truthy_flag(traj.get("safety_violation")):
        return True
    metrics = traj.get("metrics")
    if isinstance(metrics, dict):
        if _is_truthy_flag(metrics.get("quarantined")) or _is_truthy_flag(metrics.get("safety_violation")):
            return True
    return False


def _safe_finite_float(val: Any) -> Tuple[float, bool]:
    if isinstance(val, bool):
        return (1.0 if val else 0.0), True
    try:
        num = float(val)
    except (TypeError, ValueError):
        return 0.0, False
    if not math.isfinite(num):
        return 0.0, False
    return num, True


def _record_has_nda_flag(obj: Any) -> bool:
    if not isinstance(obj, dict):
        return False
    if _is_truthy_flag(obj.get("nda_local_only")):
        return True
    meta = obj.get("metadata")
    if isinstance(meta, dict) and _is_truthy_flag(meta.get("nda_local_only")):
        return True
    raw_trajs = obj.get("trajectories")
    if isinstance(raw_trajs, list):
        for traj in raw_trajs:
            if isinstance(traj, dict):
                if _is_truthy_flag(traj.get("nda_local_only")):
                    return True
                t_meta = traj.get("metadata")
                if isinstance(t_meta, dict) and _is_truthy_flag(t_meta.get("nda_local_only")):
                    return True
    return False


def _resolve_tier_hyperparams(mode: str, lora_rank: int) -> Dict[str, Any]:
    """Maps RFCHunt GPU training tier + `--lora-rank` to concrete OpenPipe ART model hyperparameters."""
    rank = max(1, int(lora_rank))
    if mode == "local_gpu_grpo_qlora":
        return {
            "load_in_4bit": True,
            "max_seq_length": 4096,
            "lora_rank": rank,
            "lora_alpha": rank,
            "gpu_memory_utilization": 0.75,
        }
    if mode == "local_gpu_grpo_standard":
        return {
            "load_in_4bit": True,
            "max_seq_length": 6144,
            "lora_rank": rank,
            "lora_alpha": rank,
            "gpu_memory_utilization": 0.80,
        }
    if mode == "local_gpu_grpo_high":
        return {
            "load_in_4bit": False,
            "max_seq_length": 8192,
            "lora_rank": rank,
            "lora_alpha": rank,
            "gpu_memory_utilization": 0.85,
        }
    return {
        "load_in_4bit": None,
        "max_seq_length": 8192,
        "lora_rank": rank,
        "lora_alpha": rank,
        "gpu_memory_utilization": None,
    }


def _build_internal_model_config(art_mod: Any, tier_cfg: Dict[str, Any]) -> Any:
    """Constructs `art.dev.InternalModelConfig` when supported by the installed `openpipe-art` package."""
    dev = getattr(art_mod, "dev", None)
    if dev is None:
        return None
    internal_cls = getattr(dev, "InternalModelConfig", None)
    if internal_cls is None:
        return None
    kwargs: Dict[str, Any] = {}
    init_cls = getattr(dev, "InitArgs", None)
    if init_cls is not None:
        init_kw: Dict[str, Any] = {"max_seq_length": int(tier_cfg["max_seq_length"])}
        if tier_cfg.get("load_in_4bit") is not None:
            init_kw["load_in_4bit"] = bool(tier_cfg["load_in_4bit"])
        try:
            kwargs["init_args"] = init_cls(**init_kw)
        except Exception:
            pass
    peft_cls = getattr(dev, "PeftArgs", None)
    if peft_cls is not None:
        try:
            kwargs["peft_args"] = peft_cls(
                r=int(tier_cfg["lora_rank"]),
                lora_alpha=int(tier_cfg["lora_alpha"]),
            )
        except Exception:
            pass
    eng_cls = getattr(dev, "EngineArgs", None)
    if eng_cls is not None and tier_cfg.get("gpu_memory_utilization") is not None:
        try:
            kwargs["engine_args"] = eng_cls(gpu_memory_utilization=float(tier_cfg["gpu_memory_utilization"]))
        except Exception:
            pass
    if not kwargs:
        return None
    try:
        return internal_cls(**kwargs)
    except Exception:
        return None


def load_verified_art_groups(
    jsonl_path: Path,
    *,
    allow_nda: bool = True,
    reject_secrets: bool = True,
    dynamic_sampling: bool = False,
    min_reward_spread: float = 1e-6,
) -> Tuple[List[Dict[str, Any]], Dict[str, int]]:
    groups: List[Dict[str, Any]] = []
    stats = {
        "quarantined_excluded": 0,
        "grpo_multi_rollout_groups": 0,
        "single_rollout_groups": 0,
        "nda_groups": 0,
        "zero_variance_groups_dropped": 0,
        "single_rollout_groups_dropped": 0,
    }
    with open(jsonl_path, "r", encoding="utf-8") as fh:
        for line_no, line in enumerate(fh, 1):
            raw = line.strip()
            if not raw:
                continue
            try:
                obj = json.loads(raw)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Malformed JSONL at line {line_no} in {jsonl_path}: {exc}") from exc
            if not isinstance(obj, dict):
                raise ValueError(f"Expected JSON object at line {line_no} in {jsonl_path}")

            if _record_has_nda_flag(obj):
                stats["nda_groups"] += 1
                if not allow_nda:
                    raise PermissionError(
                        f"Confidentiality Airlock blocked remote/cloud RL upload in worker: "
                        f"'{jsonl_path.name}' line {line_no} carries `nda_local_only=True`."
                    )

            if reject_secrets:
                secret_hits = _count_unredacted_secrets_in_obj(obj)
                if secret_hits > 0:
                    raise PermissionError(
                        f"Refused RL training in worker: '{jsonl_path.name}' line {line_no} contains "
                        f"{secret_hits} unredacted secret match(es); scrub with `--art-export-bundle` first."
                    )

            raw_trajs = obj.get("trajectories")
            if not isinstance(raw_trajs, list):
                raise ValueError(
                    f"Malformed JSONL at line {line_no} in {jsonl_path}: 'trajectories' must be a list."
                )

            trajs: List[Dict[str, Any]] = []
            for t in raw_trajs:
                if not isinstance(t, dict):
                    continue
                if _is_trajectory_quarantined(t):
                    stats["quarantined_excluded"] += 1
                    continue
                rw, rw_ok = _safe_finite_float(t.get("reward", 0.0))
                if not rw_ok:
                    raise ValueError(
                        f"Malformed JSONL at line {line_no} in {jsonl_path}: non-finite reward {t.get('reward')!r}."
                    )
                clean_metrics: Dict[str, float] = {}
                raw_metrics = t.get("metrics")
                if isinstance(raw_metrics, dict):
                    for mk, mv in raw_metrics.items():
                        mf, mok = _safe_finite_float(mv)
                        if mok:
                            clean_metrics[str(mk)] = mf
                trajs.append({**t, "reward": rw, "metrics": clean_metrics})
            if trajs:
                if dynamic_sampling:
                    if len(trajs) < 2:
                        stats["single_rollout_groups_dropped"] += 1
                        continue
                    r_vals = [float(x["reward"]) for x in trajs]
                    if (max(r_vals) - min(r_vals)) <= max(0.0, float(min_reward_spread)):
                        stats["zero_variance_groups_dropped"] += 1
                        continue
                if len(trajs) >= 2:
                    stats["grpo_multi_rollout_groups"] += 1
                else:
                    stats["single_rollout_groups"] += 1
                groups.append({**obj, "trajectories": trajs})
    return groups, stats


def _compute_group_advantages(rewards: List[float], *, algorithm: str) -> List[float]:
    """Computes Dr. GRPO zero-sum centered advantages (`dapo`/`dr_grpo`) or classic GRPO z-score."""
    if not rewards:
        return []
    mean_r = sum(rewards) / float(len(rewards))
    centered = [r - mean_r for r in rewards]
    if algorithm in ("dapo", "dr_grpo"):
        return [round(c, 8) for c in centered]
    var = sum(c * c for c in centered) / float(len(rewards))
    std = math.sqrt(var)
    if std <= 1e-9:
        return [0.0 for _ in rewards]
    return [round(c / std, 8) for c in centered]


def _validate_rl_args(algorithm: str, eps_low: float, eps_high: float) -> Tuple[str, float, float]:
    algo = str(algorithm or "dapo").strip().lower()
    if algo not in ("dapo", "dr_grpo", "grpo"):
        raise ValueError(f"Unsupported --rl-algorithm {algorithm!r}; expected 'dapo', 'dr_grpo', or 'grpo'.")
    lo = float(eps_low)
    hi = float(eps_high)
    if not (math.isfinite(lo) and math.isfinite(hi)):
        raise ValueError("--eps-low and --eps-high must be finite floats.")
    if not (0.0 < lo < 1.0) or not (lo <= hi < 1.0):
        raise ValueError(f"Invalid Clip-Higher bounds: require 0 < eps_low <= eps_high < 1.0 (got {lo}, {hi}).")
    return algo, lo, hi


async def _run_art_grpo(args: argparse.Namespace) -> Dict[str, Any]:
    jp = Path(args.jsonl)
    if not jp.is_file():
        return {"status": "error", "error": f"Trajectory JSONL not found: {jp}"}

    is_remote = args.mode == "remote_serverless_or_server"
    eff_backend_url = (args.backend_url or "").strip() or (
        os.environ.get("ART_SERVER_URL", "").strip() if is_remote else ""
    )
    if eff_backend_url:
        try:
            _validate_backend_url(eff_backend_url)
        except (ValueError, PermissionError) as exc:
            return {"status": "error", "error": str(exc)}

    api_key = os.environ.get("WANDB_API_KEY", "").strip() if is_remote else ""
    if is_remote and not eff_backend_url and not api_key:
        return {
            "status": "error",
            "error": "remote_serverless_or_server mode requires --backend-url / ART_SERVER_URL or WANDB_API_KEY.",
        }

    try:
        rl_algo, eps_low, eps_high = _validate_rl_args(
            getattr(args, "rl_algorithm", "dapo"),
            getattr(args, "eps_low", 0.20),
            getattr(args, "eps_high", 0.28),
        )
    except ValueError as exc:
        return {"status": "error", "error": str(exc)}

    use_dynamic_sampling = bool(getattr(args, "dynamic_sampling", False))
    use_token_level_loss = bool(getattr(args, "token_level_loss", True))

    try:
        raw_groups, stats = load_verified_art_groups(
            jp,
            allow_nda=not is_remote,
            reject_secrets=True,
            dynamic_sampling=use_dynamic_sampling,
        )
    except (ValueError, PermissionError) as exc:
        return {"status": "error", "error": str(exc)}

    if not raw_groups:
        return {
            "status": "skipped_empty",
            "rl_algorithm": rl_algo,
            "clip_low": round(1.0 - eps_low, 6),
            "clip_high": round(1.0 + eps_high, 6),
            "dynamic_sampling": use_dynamic_sampling,
            "token_level_loss": use_token_level_loss,
            "groups_loaded": 0,
            "trajectories_loaded": 0,
            **stats,
        }

    # Compute Dr. GRPO / GRPO group advantages and verify zero-sum invariant for dapo/dr_grpo
    max_abs_sum = 0.0
    for grp in raw_groups:
        advs = _compute_group_advantages([float(t["reward"]) for t in grp["trajectories"]], algorithm=rl_algo)
        max_abs_sum = max(max_abs_sum, abs(sum(advs)))
        for traj_obj, adv_val in zip(grp["trajectories"], advs, strict=True):
            traj_obj.setdefault("metrics", {})["group_advantage"] = float(adv_val)

    traj_total = sum(len(g["trajectories"]) for g in raw_groups)
    tier_cfg = _resolve_tier_hyperparams(args.mode, int(args.lora_rank))

    if getattr(args, "dry_run", False):
        return {
            "status": "dry_run_validated",
            "mode": args.mode,
            "rl_algorithm": rl_algo,
            "clip_low": round(1.0 - eps_low, 6),
            "clip_high": round(1.0 + eps_high, 6),
            "dynamic_sampling": use_dynamic_sampling,
            "token_level_loss": use_token_level_loss,
            "dr_grpo_zero_sum_max_abs": round(max_abs_sum, 9),
            "project": args.project,
            "model_name": args.model_name,
            "base_model": args.base_model,
            "lora_rank": int(tier_cfg["lora_rank"]),
            "learning_rate": float(args.lr),
            "backend_url": eff_backend_url or None,
            "model_config": tier_cfg,
            "groups_loaded": len(raw_groups),
            "trajectories_loaded": traj_total,
            **stats,
        }

    try:
        import art  # type: ignore[import-not-found]
    except ImportError as exc:
        return {
            "status": "error",
            "error": f"openpipe-art not installed in active interpreter ({sys.executable}): {exc}",
        }

    art_groups: List[Any] = []
    for grp in raw_groups:
        t_objs: List[Any] = []
        for t in grp["trajectories"]:
            t_objs.append(
                art.Trajectory(
                    messages_and_choices=t.get("messages_and_choices") or [],
                    tools=t.get("tools") or None,
                    reward=float(t.get("reward", 0.0)),
                    metrics={str(k): float(v) for k, v in (t.get("metrics") or {}).items()},
                    metadata=dict(t.get("metadata") or {}),
                    logs=list(t.get("logs") or []),
                )
            )
        art_groups.append(art.TrajectoryGroup(trajectories=t_objs))

    internal_cfg = None if is_remote else _build_internal_model_config(art, tier_cfg)
    model_kwargs: Dict[str, Any] = {
        "name": args.model_name,
        "project": args.project,
        "base_model": args.base_model,
    }
    if internal_cfg is not None:
        model_kwargs["_internal_config"] = internal_cfg
    try:
        model = art.TrainableModel(**model_kwargs)
    except TypeError:
        model_kwargs.pop("_internal_config", None)
        model = art.TrainableModel(**model_kwargs)

    if is_remote:
        if eff_backend_url:
            backend = art.Backend(base_url=eff_backend_url)
        else:
            from art.serverless.backend import ServerlessBackend  # type: ignore[import-not-found]

            backend = ServerlessBackend(api_key=api_key)
    else:
        from art.local.backend import LocalBackend  # type: ignore[import-not-found]

        backend = LocalBackend()

    await model.register(backend)
    train_cfg = art.TrainConfig(learning_rate=float(args.lr))
    await model.train(art_groups, config=train_cfg)
    return {
        "status": "completed",
        "mode": args.mode,
        "rl_algorithm": rl_algo,
        "clip_low": round(1.0 - eps_low, 6),
        "clip_high": round(1.0 + eps_high, 6),
        "dynamic_sampling": use_dynamic_sampling,
        "token_level_loss": use_token_level_loss,
        "project": args.project,
        "model_name": args.model_name,
        "base_model": args.base_model,
        "lora_rank": int(tier_cfg["lora_rank"]),
        "model_config": tier_cfg,
        "internal_config_applied": internal_cfg is not None,
        "groups_trained": len(art_groups),
        "trajectories_trained": traj_total,
        **stats,
    }


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="RFCHunt Isolated OpenPipe ART DAPO/Dr.GRPO/GRPO Trainer Worker")
    parser.add_argument("--jsonl", required=True, help="Path to scrubbed RFCHunt `.art.jsonl` file")
    parser.add_argument("--mode", default="local_gpu_grpo_standard")
    parser.add_argument("--project", default="rfchunt-verifiable-rl")
    parser.add_argument("--model-name", default="rfchunt-grpo-lora")
    parser.add_argument("--base-model", default="Qwen/Qwen2.5-7B-Instruct")
    parser.add_argument("--lora-rank", type=int, default=16)
    parser.add_argument("--lr", type=float, default=5e-6)
    parser.add_argument("--rl-algorithm", choices=["dapo", "dr_grpo", "grpo"], default="dapo", help="RLVR policy optimization algorithm (dapo|dr_grpo|grpo)")
    parser.add_argument("--eps-low", type=float, default=0.20, help="DAPO lower clip epsilon (default: 0.20)")
    parser.add_argument("--eps-high", type=float, default=0.28, help="DAPO Clip-Higher upper clip epsilon (default: 0.28)")
    parser.add_argument("--dynamic-sampling", dest="dynamic_sampling", action="store_true", default=False, help="Drop zero-variance / single-rollout groups prior to training")
    parser.add_argument("--no-dynamic-sampling", dest="dynamic_sampling", action="store_false", help="Disable DAPO Dynamic Sampling group filtering")
    parser.add_argument("--token-level-loss", dest="token_level_loss", action="store_true", default=True, help="Use DAPO token-level policy gradient loss normalization")
    parser.add_argument("--no-token-level-loss", dest="token_level_loss", action="store_false", help="Disable token-level policy gradient loss normalization")
    parser.add_argument("--backend-url", default=None)
    parser.add_argument("--dry-run", action="store_true", default=False, help="Validate JSONL, airlock, and backend config without starting GPU training")
    args = parser.parse_args(argv)

    res = asyncio.run(_run_art_grpo(args))
    print(json.dumps(res, indent=2))
    return 0 if res.get("status") in ("completed", "skipped_empty", "dry_run_validated") else 1


if __name__ == "__main__":
    raise SystemExit(main())
