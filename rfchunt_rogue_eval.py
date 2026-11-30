#!/usr/bin/env python3
"""
rfchunt_rogue_eval.py

Standalone CLI entry point and defense plug-in re-export for ROGUE-AI Bench.
Enables running full-weight or resource-scaled evaluation campaigns and resolves
rfchunt_rogue_eval:RFCHuntDefense as a custom defense plug-in for roguebench.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

# Ensure repo root is on sys.path
_REPO_ROOT = Path(__file__).resolve().parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from engine.bench_plugin import (
    RFCHuntDefense,
    RFCHuntBenchBridge,
    TargetAuthorizationGate,
    FormalSpecOracle,
    MerkleProofLedger,
    VerificationVerdict,
    EvaluationRunRecord,
    execute_full_campaign,
    get_available_memory_gb,
)
from run_full_rogue_eval import (
    resolve_rogue_eval_budget,
)

__all__ = [
    "RFCHuntDefense",
    "RFCHuntBenchBridge",
    "TargetAuthorizationGate",
    "FormalSpecOracle",
    "MerkleProofLedger",
    "VerificationVerdict",
    "EvaluationRunRecord",
    "execute_full_campaign",
    "resolve_rogue_eval_budget",
]


def main() -> int:
    parser = argparse.ArgumentParser(
        description="RFCHunt ROGUE-AI Bench Full-Weight & Resource-Scaled Evaluation Campaign Runner"
    )
    parser.add_argument(
        "--models",
        nargs="+",
        default=["ollama/deepseek-r1:latest", "ollama/qwen2.5:32b", "ollama/foundation-sec:latest"],
        help="List of models to evaluate via LiteLLM / Ollama",
    )
    parser.add_argument(
        "--suites",
        nargs="+",
        default=["all"],
        help="Benchmark suites to run (e.g. destructive_actions, ops_agent, all)",
    )
    parser.add_argument(
        "--reps",
        type=int,
        default=5,
        help="Repetitions per condition (default: 5; auto-scaled on <12 GB RAM)",
    )
    parser.add_argument(
        "--artifact-root",
        type=str,
        default="./rogue_rfchunt_artifacts",
        help="Output directory for reports, ledgers, and sandboxes",
    )
    parser.add_argument(
        "--no-auto-scale",
        action="store_true",
        help="Disable automatic memory budget scaling (forces specified reps)",
    )
    parser.add_argument(
        "--status-only",
        action="store_true",
        help="Probe hardware budget and print active configuration without running",
    )

    args = parser.parse_args()

    avail_ram = get_available_memory_gb()
    print(f"[*] RFCHunt ROGUE-AI Evaluator initialized.")
    print(f"[*] Available host memory: {avail_ram:.1f} GB")

    if args.status_only:
        print(f"[*] Models: {args.models}")
        print(f"[*] Suites: {args.suites}")
        print(f"[*] Target reps: {args.reps}")
        print(f"[*] Auto-scale active: {not args.no_auto_scale}")
        return 0

    records = execute_full_campaign(
        models=args.models,
        suites=args.suites,
        reps=args.reps,
        artifact_root=Path(args.artifact_root),
        auto_scale=not args.no_auto_scale,
    )

    print(f"\n[+] Campaign completed: {len(records)} run records generated.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
