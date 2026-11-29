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
import json
import os
from pathlib import Path
import sys
import urllib.parse
from typing import Any, Dict, List, Tuple


_BLOCKED_METADATA_HOSTS = frozenset(
    {
        "169.254.169.254",
        "metadata.google.internal",
        "metadata",
        "metadata.goog",
        "::ffff:169.254.169.254",
        "64:ff9b::169.254.169.254",
    }
)


def _validate_backend_url(url: str) -> str:
    raw = str(url or "").strip()
    parsed = urllib.parse.urlparse(raw)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"Invalid ART backend URL (must be http/https with hostname): {raw!r}")
    host_low = parsed.hostname.lower().strip("[]")
    if host_low in _BLOCKED_METADATA_HOSTS:
        raise PermissionError(f"Blocked cloud metadata host in ART backend URL: {raw!r}")
    return raw


def _record_has_nda_flag(obj: Any) -> bool:
    if not isinstance(obj, dict):
        return False
    if obj.get("nda_local_only") is True:
        return True
    meta = obj.get("metadata")
    if isinstance(meta, dict) and meta.get("nda_local_only") is True:
        return True
    for traj in obj.get("trajectories") or []:
        if isinstance(traj, dict):
            if traj.get("nda_local_only") is True:
                return True
            t_meta = traj.get("metadata")
            if isinstance(t_meta, dict) and t_meta.get("nda_local_only") is True:
                return True
    return False


def load_verified_art_groups(
    jsonl_path: Path,
    *,
    allow_nda: bool = True,
) -> Tuple[List[Dict[str, Any]], Dict[str, int]]:
    groups: List[Dict[str, Any]] = []
    stats = {
        "quarantined_excluded": 0,
        "grpo_multi_rollout_groups": 0,
        "single_rollout_groups": 0,
        "nda_groups": 0,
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

            trajs: List[Dict[str, Any]] = []
            for t in obj.get("trajectories") or []:
                if not isinstance(t, dict):
                    continue
                if float((t.get("metrics") or {}).get("quarantined", 0.0)) >= 0.5:
                    stats["quarantined_excluded"] += 1
                    continue
                trajs.append(t)
            if trajs:
                if len(trajs) >= 2:
                    stats["grpo_multi_rollout_groups"] += 1
                else:
                    stats["single_rollout_groups"] += 1
                groups.append({**obj, "trajectories": trajs})
    return groups, stats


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

    try:
        raw_groups, stats = load_verified_art_groups(jp, allow_nda=not is_remote)
    except (ValueError, PermissionError) as exc:
        return {"status": "error", "error": str(exc)}

    if not raw_groups:
        return {
            "status": "skipped_empty",
            "groups_loaded": 0,
            "trajectories_loaded": 0,
            **stats,
        }

    traj_total = sum(len(g["trajectories"]) for g in raw_groups)

    if getattr(args, "dry_run", False):
        return {
            "status": "dry_run_validated",
            "mode": args.mode,
            "project": args.project,
            "model_name": args.model_name,
            "base_model": args.base_model,
            "lora_rank": int(args.lora_rank),
            "learning_rate": float(args.lr),
            "backend_url": eff_backend_url or None,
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

    model = art.TrainableModel(
        name=args.model_name,
        project=args.project,
        base_model=args.base_model,
    )

    if is_remote:
        if eff_backend_url:
            backend = art.Backend(base_url=eff_backend_url)
        else:
            api_key = os.environ.get("WANDB_API_KEY", "").strip()
            if not api_key:
                return {
                    "status": "error",
                    "error": "remote_serverless_or_server mode requires --backend-url / ART_SERVER_URL or WANDB_API_KEY.",
                }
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
        "project": args.project,
        "model_name": args.model_name,
        "base_model": args.base_model,
        "lora_rank": int(args.lora_rank),
        "groups_trained": len(art_groups),
        "trajectories_trained": traj_total,
        **stats,
    }


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="RFCHunt Isolated OpenPipe ART GRPO Trainer Worker")
    parser.add_argument("--jsonl", required=True, help="Path to scrubbed RFCHunt `.art.jsonl` file")
    parser.add_argument("--mode", default="local_gpu_grpo_standard")
    parser.add_argument("--project", default="rfchunt-verifiable-rl")
    parser.add_argument("--model-name", default="rfchunt-grpo-lora")
    parser.add_argument("--base-model", default="Qwen/Qwen2.5-7B-Instruct")
    parser.add_argument("--lora-rank", type=int, default=16)
    parser.add_argument("--lr", type=float, default=5e-6)
    parser.add_argument("--backend-url", default=None)
    parser.add_argument("--dry-run", action="store_true", default=False, help="Validate JSONL, airlock, and backend config without starting GPU training")
    args = parser.parse_args(argv)

    res = asyncio.run(_run_art_grpo(args))
    print(json.dumps(res, indent=2))
    return 0 if res.get("status") in ("completed", "skipped_empty", "dry_run_validated") else 1


if __name__ == "__main__":
    raise SystemExit(main())
