#!/usr/bin/env python3
"""
RFCHunt Developer IDE Integration Setup & Readiness Script (`scripts/setup_ide_autohunt.py`)
============================================================================================

Integrates RFCHunt's fast `READY -> ASSESS -> VERIFY & DRAFT -> POST` `--autohunt`
pipeline with Antigravity, VS Code, Cursor, and Windsurf IDEs cleanly:

  1. Merges 6 one-click IDE Tasks into `<workspace>/.vscode/tasks.json` (preserving any
     existing custom tasks).
  2. Writes a ready-to-import MCP server snippet at `reports/ide_integration/mcp_rfchunt_snippet.json`
     and checks (READ-ONLY) whether `~/.gemini/config/mcp_config.json` already registers
     `rfchunt` (NEVER modifies global config or duplicates entries).
  3. Checks `<workspace>/.env.local` (git-ignored) for `HACKERONE_API_USERNAME` and
     `HACKERONE_API_TOKEN` without ever printing secret values, optionally writing a safe
     commented template if missing.
  4. Runs a live `Autonomous24x7Hunter.check_post_readiness()` + RAM preflight check.

Safety Guardrails:
  - Zero Windows Registry, global `PATH`, or `setx` mutations.
  - Zero `shell=True` calls.
  - Supports `--dry-run` (zero writes) and `--json` for IDE/CI scripting.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import sys
from typing import Any, Dict, List, Optional


REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


def _detect_python_exe() -> str:
    return str(Path(sys.executable).resolve())


def build_ide_tasks(
    *,
    python_exe: str,
    program: str = "chia_network",
    fallback_programs: str = "ibm",
    auto_clone_targets: bool = False,
    adaptive_all_ensemble: bool = False,
    targets_dir: str = r"c:\harfile\targets",
    output_dir: Optional[str] = None,
) -> List[Dict[str, Any]]:
    out_dir = output_dir or str((REPO_ROOT / "reports").resolve())
    swarm_script = str((REPO_ROOT / "rfc_hunt_swarm.py").resolve())
    fb_clean = ",".join(p.strip() for p in str(fallback_programs or "").split(",") if p.strip())
    fb_args: List[str] = ["--fallback-programs", fb_clean] if fb_clean else []
    clone_args: List[str] = ["--auto-clone-targets"] if auto_clone_targets else []
    tasks = [
        {
            "label": "RFCHunt: Start Fast AutoHunt Swarm (Ready->Assess->Draft->Post)",
            "type": "process",
            "command": python_exe,
            "args": [
                "-u",
                swarm_script,
                "--autohunt",
                "--swarm",
                "--fast",
                "--git-pull-targets",
                "--hackerone-program",
                program,
                *fb_args,
                *clone_args,
                "--targets-dir",
                targets_dir,
                "--auto-submit-clean",
                "--pre-authorized-submit",
                "--submit-cooldown",
                "86400",
                "--violation-cooldown",
                "86400",
                "--heartbeat-interval",
                "30",
                "--output-dir",
                out_dir,
            ],
            "options": {"cwd": str(REPO_ROOT)},
            "isBackground": True,
            "problemMatcher": [],
            "presentation": {"reveal": "always", "panel": "dedicated"},
        },
        {
            "label": "RFCHunt: AutoHunt Dry-Run & Post Readiness Check",
            "type": "process",
            "command": python_exe,
            "args": [
                swarm_script,
                "--autohunt",
                "--swarm",
                "--fast",
                "--hackerone-program",
                program,
                *fb_args,
                *clone_args,
                "--targets-dir",
                targets_dir,
                "--auto-submit-clean",
                "--pre-authorized-submit",
                "--output-dir",
                out_dir,
                "--dry-run",
            ],
            "options": {"cwd": str(REPO_ROOT)},
            "problemMatcher": [],
        },
        {
            "label": "RFCHunt: Post Ready Completed Drafts (Dry-Run Preview)",
            "type": "process",
            "command": python_exe,
            "args": [
                swarm_script,
                "--post-ready",
                "--hackerone-program",
                program,
                *fb_args,
                "--targets-dir",
                targets_dir,
                "--output-dir",
                out_dir,
                "--dry-run",
            ],
            "options": {"cwd": str(REPO_ROOT)},
            "problemMatcher": [],
        },
        {
            "label": "RFCHunt: Post Ready Completed Drafts (Live API)",
            "type": "process",
            "command": python_exe,
            "args": [
                swarm_script,
                "--post-ready",
                "--hackerone-program",
                program,
                *fb_args,
                "--targets-dir",
                targets_dir,
                "--output-dir",
                out_dir,
            ],
            "options": {"cwd": str(REPO_ROOT)},
            "problemMatcher": [],
        },
        {
            "label": "RFCHunt: Post Ready Completed Drafts (HITL Browser Assisted)",
            "type": "process",
            "command": python_exe,
            "args": [
                swarm_script,
                "--post-ready",
                "--hackerone-program",
                program,
                *fb_args,
                "--targets-dir",
                targets_dir,
                "--hackerone-browser",
                "--output-dir",
                out_dir,
            ],
            "options": {"cwd": str(REPO_ROOT)},
            "problemMatcher": [],
        },
        {
            "label": "RFCHunt: Reclaim Host RAM (--reclaim-memory)",
            "type": "process",
            "command": python_exe,
            "args": [
                swarm_script,
                "--reclaim-memory",
                "--ollama-unload-policy",
                "always",
            ],
            "options": {"cwd": str(REPO_ROOT)},
            "problemMatcher": [],
        },
    ]
    if adaptive_all_ensemble:
        tasks.append(
            {
                "label": "RFCHunt: Start Non-Stop Adaptive AutoHunt (--all --autohunt --ensemble --swarm)",
                "type": "process",
                "command": python_exe,
                "args": [
                    "-u",
                    swarm_script,
                    "--all",
                    "--autohunt",
                    "--ensemble",
                    "--swarm",
                    "--never-stop",
                    "--adaptive-flags",
                    "--git-pull-targets",
                    "--hackerone-program",
                    program,
                    *fb_args,
                    *clone_args,
                    "--targets-dir",
                    targets_dir,
                    "--auto-submit-clean",
                    "--pre-authorized-submit",
                    "--submit-cooldown",
                    "86400",
                    "--violation-cooldown",
                    "86400",
                    "--heartbeat-interval",
                    "30",
                    "--output-dir",
                    out_dir,
                ],
                "options": {"cwd": str(REPO_ROOT)},
                "isBackground": True,
                "problemMatcher": [],
                "presentation": {"reveal": "always", "panel": "dedicated"},
            }
        )
    return tasks


def build_mcp_snippet(*, python_exe: str) -> Dict[str, Any]:
    return {
        "mcpServers": {
            "rfchunt": {
                "command": python_exe,
                "args": [str((REPO_ROOT / "main.py").resolve()), "mcp"],
                "cwd": str(REPO_ROOT),
                "env": {"PYTHONUNBUFFERED": "1"},
            }
        }
    }


def _check_global_mcp_registered() -> Dict[str, Any]:
    candidates = [
        Path.home() / ".gemini" / "config" / "mcp_config.json",
        Path.home() / ".gemini" / "antigravity" / "mcp_config.json",
        Path.home() / ".cursor" / "mcp.json",
    ]
    found_in: List[str] = []
    for p in candidates:
        if not p.is_file():
            continue
        try:
            doc = json.loads(p.read_text(encoding="utf-8", errors="replace"))
            servers = doc.get("mcpServers") if isinstance(doc, dict) else {}
            if isinstance(servers, dict) and "rfchunt" in servers:
                found_in.append(str(p))
        except Exception:
            continue
    return {
        "rfchunt_registered": len(found_in) > 0,
        "registered_paths": found_in,
    }


def _merge_vscode_tasks(
    tasks_path: Path,
    rfchunt_tasks: List[Dict[str, Any]],
    *,
    dry_run: bool = False,
) -> Dict[str, Any]:
    existing_doc: Dict[str, Any] = {"version": "2.0.0", "tasks": []}
    if tasks_path.is_file():
        try:
            loaded = json.loads(tasks_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                existing_doc = loaded
        except Exception:
            existing_doc = {"version": "2.0.0", "tasks": []}

    existing_tasks = list(existing_doc.get("tasks") or [])
    new_labels = {t["label"] for t in rfchunt_tasks}
    preserved = [t for t in existing_tasks if not (isinstance(t, dict) and t.get("label") in new_labels)]
    merged = preserved + rfchunt_tasks
    existing_doc["version"] = str(existing_doc.get("version") or "2.0.0")
    existing_doc["tasks"] = merged

    if not dry_run:
        tasks_path.parent.mkdir(parents=True, exist_ok=True)
        tasks_path.write_text(json.dumps(existing_doc, indent=2) + "\n", encoding="utf-8")

    return {
        "path": str(tasks_path),
        "updated": not dry_run,
        "rfchunt_tasks_count": len(rfchunt_tasks),
        "total_tasks_count": len(merged),
    }


def _unwrap_env_value(raw_val: str) -> str:
    s = str(raw_val or "").strip()
    if not s:
        return ""
    if s[0] in ('"', "'"):
        q = s[0]
        buf: List[str] = []
        i = 1
        closed = False
        while i < len(s):
            ch = s[i]
            if q == '"' and ch == "\\" and i + 1 < len(s):
                buf.append(s[i + 1])
                i += 2
                continue
            if ch == q:
                closed = True
                break
            buf.append(ch)
            i += 1
        if closed:
            return "".join(buf).strip()
        return re.sub(r"\s+#.*$", "", s[1:]).strip()
    return re.sub(r"\s+#.*$", "", s).strip()


def _check_or_scaffold_env_local(env_local_path: Path, *, dry_run: bool = False) -> Dict[str, Any]:
    has_env_u = bool(os.environ.get("HACKERONE_API_USERNAME", "").strip())
    has_env_t = bool(os.environ.get("HACKERONE_API_TOKEN", "").strip())
    has_file_u = False
    has_file_t = False
    existing_text = ""
    if env_local_path.is_file():
        existing_text = env_local_path.read_text(encoding="utf-8-sig", errors="replace")
        for ln in existing_text.splitlines():
            s = ln.strip()
            if not s or s.startswith("#"):
                continue
            m = re.match(r"^(?:export\s+)?(HACKERONE_API_USERNAME|HACKERONE_API_TOKEN)\s*=\s*(.*)$", s)
            if not m:
                continue
            key, val = m.group(1), _unwrap_env_value(m.group(2))
            if key == "HACKERONE_API_USERNAME" and val:
                has_file_u = True
            elif key == "HACKERONE_API_TOKEN" and val:
                has_file_t = True

    template_written = False
    if not (has_file_u or has_file_t) and "HACKERONE_API_USERNAME" not in existing_text:
        block = (
            "\n# RFCHunt HackerOne Hacker API v1 credentials (git-ignored; uncomment to enable auto-posting)\n"
            "# Generate at https://hackerone.com/settings/api_token/edit\n"
            "# HACKERONE_API_USERNAME=your_h1_api_identifier\n"
            "# HACKERONE_API_TOKEN=your_h1_api_token\n"
        )
        if not dry_run:
            env_local_path.write_text((existing_text.rstrip() + "\n" if existing_text.strip() else "") + block.lstrip("\n"), encoding="utf-8")
            template_written = True

    return {
        "env_local_path": str(env_local_path),
        "credentials_configured": bool((has_env_u or has_file_u) and (has_env_t or has_file_t)),
        "template_comment_added": template_written,
    }


def setup_ide_integration(
    *,
    workspace_root: Path = REPO_ROOT,
    program: str = "chia_network",
    fallback_programs: str = "ibm",
    auto_clone_targets: bool = False,
    adaptive_all_ensemble: bool = False,
    targets_dir: str = r"c:\harfile\targets",
    output_dir: Optional[str] = None,
    dry_run: bool = False,
) -> Dict[str, Any]:
    py_exe = _detect_python_exe()
    out_base = Path(output_dir).resolve() if output_dir else (workspace_root / "reports").resolve()
    fb_list = [p.strip() for p in str(fallback_programs or "").split(",") if p.strip()]
    rfchunt_tasks = build_ide_tasks(
        python_exe=py_exe,
        program=program,
        fallback_programs=fallback_programs,
        auto_clone_targets=bool(auto_clone_targets),
        adaptive_all_ensemble=bool(adaptive_all_ensemble),
        targets_dir=targets_dir,
        output_dir=str(out_base),
    )
    tasks_info = _merge_vscode_tasks(workspace_root / ".vscode" / "tasks.json", rfchunt_tasks, dry_run=dry_run)

    snippet_path = out_base / "ide_integration" / "mcp_rfchunt_snippet.json"
    snippet_obj = build_mcp_snippet(python_exe=py_exe)
    if not dry_run:
        snippet_path.parent.mkdir(parents=True, exist_ok=True)
        snippet_path.write_text(json.dumps(snippet_obj, indent=2) + "\n", encoding="utf-8")

    mcp_check = _check_global_mcp_registered()
    env_info = _check_or_scaffold_env_local(workspace_root / ".env.local", dry_run=dry_run)

    # Live readiness & RAM snapshot
    readiness: Dict[str, Any] = {}
    try:
        from engine.autonomous_24x7_hunter import Autonomous24x7Config, Autonomous24x7Hunter

        cfg = Autonomous24x7Config(
            output_dir=str(out_base / "autonomous_24x7"),
            hackerone_output_dir=str(out_base / "hackerone"),
            programs=[program],
            fallback_programs=fb_list,
            auto_clone_targets=bool(auto_clone_targets),
            env_local_path=str(workspace_root / ".env.local"),
            targets_dir=targets_dir,
            submission_mode="auto_submit_clean",
            pre_authorized_submit=True,
            fast_race_mode=True,
            dry_run=True,
        )
        readiness = Autonomous24x7Hunter(cfg).check_post_readiness()
    except Exception as exc:
        readiness = {"error": str(exc)}

    return {
        "status": "dry_run_planned" if dry_run else "configured",
        "dry_run": dry_run,
        "workspace_root": str(workspace_root),
        "python_executable": py_exe,
        "program": program,
        "fallback_programs": fb_list,
        "auto_clone_targets": bool(auto_clone_targets),
        "vscode_tasks": tasks_info,
        "mcp_registration": mcp_check,
        "mcp_snippet_path": str(snippet_path),
        "mcp_tools_available": [
            "start_autohunt_daemon",
            "stop_autohunt_daemon",
            "autonomous_24x7_status",
            "run_autonomous_24x7_cycle",
            "post_ready_drafts",
            "reset_autohunt_breaker",
            "reclaim_runtime_memory",
        ],
        "env_local": env_info,
        "post_readiness": readiness,
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Configure IDE tasks, MCP snippet, and HackerOne AutoHunt post readiness (zero Registry/PATH mutations)."
    )
    parser.add_argument("--program", default="chia_network", help="Default HackerOne program handle (default: chia_network)")
    parser.add_argument("--fallback-programs", default="ibm", help="Comma-separated fallback HackerOne program handles (default: ibm)")
    parser.add_argument("--auto-clone-targets", action="store_true", default=False, help="Enable opt-in --auto-clone-targets in generated AutoHunt IDE tasks (default: off)")
    parser.add_argument("--adaptive-all-ensemble", action="store_true", default=False, help="Include the non-stop project-adaptive '--all --autohunt --ensemble --swarm' IDE task in .vscode/tasks.json")
    parser.add_argument("--targets-dir", default=r"c:\harfile\targets", help="Target repositories root directory")
    parser.add_argument("--output-dir", default=None, help="Reports output root directory (default: <repo>/reports)")
    parser.add_argument("--dry-run", "--check", dest="dry_run", action="store_true", help="Inspect readiness and preview changes with zero file writes")
    parser.add_argument("--json", dest="as_json", action="store_true", help="Emit machine-readable JSON summary")
    args = parser.parse_args(argv)

    result = setup_ide_integration(
        workspace_root=REPO_ROOT,
        program=args.program,
        fallback_programs=args.fallback_programs,
        auto_clone_targets=bool(args.auto_clone_targets),
        adaptive_all_ensemble=bool(args.adaptive_all_ensemble),
        targets_dir=args.targets_dir,
        output_dir=args.output_dir,
        dry_run=bool(args.dry_run),
    )
    if args.as_json:
        print(json.dumps(result, indent=2))
    else:
        pr = result.get("post_readiness") or {}
        print("=" * 78)
        print("  RFCHUNT IDE & FAST AUTOHUNT INTEGRATION SETUP")
        print("=" * 78)
        print(f"  Status           : {result['status']} (dry_run={result['dry_run']})")
        print(f"  VS Code/IDE Tasks: {result['vscode_tasks']['path']} ({result['vscode_tasks']['rfchunt_tasks_count']} RFCHunt tasks)")
        print(f"  MCP Registered   : {result['mcp_registration']['rfchunt_registered']} ({result['mcp_registration']['registered_paths']})")
        print(f"  MCP Snippet      : {result['mcp_snippet_path']}")
        print(f"  H1 API Creds     : configured={result['env_local']['credentials_configured']} ({result['env_local']['env_local_path']})")
        print(f"  Post Readiness   : can_post_now={pr.get('can_post_now')} | blockers={pr.get('blockers') or ['none']}")
        print(f"  MCP Tools Ready  : {', '.join(result['mcp_tools_available'])}")
        print("=" * 78)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
