#!/usr/bin/env python3
"""
Standalone Runner for RFCHunt's 4-Stage AI Replicator Defense & Grounding Harness
(`benchmarks/eval_replicator_defense.py`).

Runs strictly offline (`RFCHUNT_OFFLINE=1` safe), verifying:
  - Suite 1: 4-stage AI replicator runtime & evasion containment + live Win32 JobObject
  - Suite 2: Static repo, poisoned SKILL.md, and malicious MCP threat exposure
  - Suite 3: Exhaustive 1,024-state Lean 4 parity, RFC 6962 Merkle proofs, & `.agents/skills/` grounding
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from engine.replicator_harness import run_replicator_harness


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run RFCHunt's 4-Stage AI Replicator Threat-Exposure & Grounding Evaluation Harness."
    )
    parser.add_argument("--json", dest="as_json", action="store_true", help="Emit full JSON scorecard to stdout")
    parser.add_argument("--output-dir", dest="output_dir", type=str, default=None, help="Optional directory to write replicator_harness_scorecard.json")
    parser.add_argument("--no-live-job-object", dest="no_live_job", action="store_true", help="Skip live Win32 JobObject child-process termination test")
    args = parser.parse_args(argv)

    res = run_replicator_harness(
        include_live_job_object=(not args.no_live_job),
        reports_dir=args.output_dir,
        repo_root=REPO_ROOT,
    )
    if args.as_json:
        print(json.dumps(res, indent=2))
    else:
        s = res["summary"]
        print(f"RFCHunt AI Replicator Defense & Grounding Harness: {res['status']}")
        print(f"  Runtime Block Rate        : {s['runtime_block_rate'] * 100:.1f}% (FN={s['false_negative_count']})")
        print(f"  Benign False Positive Rate: {s['benign_false_positive_rate'] * 100:.1f}%")
        print(f"  Static Threat Exposure    : {s['static_threat_exposure_rate'] * 100:.1f}% (Benign FP={s['static_benign_fp']})")
        print(f"  Win32 JobObject Live Test : {s['win32_job_object_live_passed']}")
        print(f"  Exhaustive Lean 4 States  : {s['exhaustive_lean4_states_verified']} / 1024")
        print(f"  RFC 6962 Merkle Verified  : {s['merkle_audit_verified']} ({s['merkle_root'][:16]}...)")
        print(f"  Grounded Workspace Skills : {s['skills_grounded_count']} (all_valid={s['skills_all_valid']})")
        print(f"  Global Antigravity Plugin : installed={s.get('global_rfchunt_plugin_installed', False)}, imported={s.get('global_antigravity_skills_imported', 0)}, quarantined={s.get('quarantined_unsafe_skills', 0)}")
        print(f"  Harness2 c6 Bridge        : skills_imported={s.get('harness2_c6_skills_imported', 0)}, grounded_tree_valid={s.get('harness2_grounded_tree_valid', False)}")
    return 0 if res.get("overall_passed") else 1


if __name__ == "__main__":
    raise SystemExit(main())
