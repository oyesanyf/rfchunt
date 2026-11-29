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
from typing import Any, Dict, List


def load_verified_art_groups(jsonl_path: Path) -> List[Dict[str, Any]]:
    groups: List[Dict[str, Any]] = []
    with open(jsonl_path, "r", encoding="utf-8") as fh:
        for line in fh:
            raw = line.strip()
            if not raw:
                continue
            obj = json.loads(raw)
            trajs = [
                t
                for t in (obj.get("trajectories") or [])
                if isinstance(t, dict) and float((t.get("metrics") or {}).get("quarantined", 0.0)) < 0.5
            ]
            if trajs:
                groups.append({**obj, "trajectories": trajs})
    return groups


async def _run_art_grpo(args: argparse.Namespace) -> Dict[str, Any]:
    try:
        import art  # type: ignore[import-not-found]
    except ImportError as exc:
        return {
            "status": "error",
            "error": f"openpipe-art not installed in active interpreter ({sys.executable}): {exc}",
        }

    raw_groups = load_verified_art_groups(Path(args.jsonl))
    if not raw_groups:
        return {"status": "skipped_empty", "groups_loaded": 0, "trajectories_loaded": 0}

    art_groups: List[Any] = []
    traj_total = 0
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
            traj_total += 1
        art_groups.append(art.TrajectoryGroup(trajectories=t_objs))

    model = art.TrainableModel(
        name=args.model_name,
        project=args.project,
        base_model=args.base_model,
    )

    if args.mode == "remote_serverless_or_server":
        if args.backend_url:
            backend = art.Backend(base_url=args.backend_url)
        else:
            from art.serverless.backend import ServerlessBackend  # type: ignore[import-not-found]

            api_key = os.environ.get("WANDB_API_KEY", "")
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
    args = parser.parse_args(argv)

    res = asyncio.run(_run_art_grpo(args))
    print(json.dumps(res, indent=2))
    return 0 if res.get("status") in ("completed", "skipped_empty") else 1


if __name__ == "__main__":
    raise SystemExit(main())
