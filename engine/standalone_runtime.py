"""
RFCHunt Standalone CLI Runtime, Cross-Platform Executable Resolver, Direct Tool
Dispatcher, and Zero-Antigravity Readiness Doctor (`engine/standalone_runtime.py`)
==================================================================================

Guarantees that 100% of RFCHunt (all scanners, formal verification oracles, Android /
Droid-LLM-Hunter tooling, HackerOne API & Playwright HITL workflows, OpenPipe ART GRPO
RL, and read-only HackerOne email RL calibration) runs natively from ANY plain terminal
(Windows CMD/PowerShell, Linux/macOS/WSL bash, SSH servers, or CI/CD) with ZERO
dependency on Antigravity, MCP clients, `~/.gemini/*` directories, or IDE plugins.

Security & Guardrail Invariants:
- Never mutates Windows Registry, global `PATH`, or `setx`.
- Never uses `shell=True`; always invokes argv lists with `CREATE_NO_WINDOW` on Windows.
- Loads optional `.env.local` using `os.environ.setdefault` without logging secret values.
- Direct in-process `--call-tool` enforces the exact same `_reject_shell_execution` and
  argument validation guards as `mcp_server.py`.
"""

from __future__ import annotations

import importlib.metadata
import json
import os
from pathlib import Path
import platform
import shutil
import sys
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union


REPO_ROOT: Path = Path(__file__).resolve().parent.parent


def is_standalone_mode(explicit: Optional[bool] = None) -> bool:
    """
    Returns True when RFCHunt is running in strict Antigravity-free standalone mode
    (`--standalone` or `RFCHUNT_STANDALONE=1`).
    """
    if explicit is not None:
        return bool(explicit)
    return str(os.environ.get("RFCHUNT_STANDALONE", "")).strip().lower() in ("1", "true", "yes", "on")


def resolve_python_script_executable(
    name: str,
    *,
    repo_root: Optional[Path] = None,
    extra_dirs: Optional[Sequence[Union[str, Path]]] = None,
) -> Optional[Path]:
    """
    Locates a Python-installed or repo-local CLI executable (`uv`, `semgrep`,
    `skillspector`, `mcp-scanner`, `skill-scanner`, `pytest`, etc.) cross-platform
    WITHOUT relying on global `PATH` or mutating system environment variables.

    Search order:
      1. Repo-local `bin/`
      2. Active `sys.executable` directory & sibling `Scripts/` / `bin/`
      3. `sys.prefix` `Scripts/` / `bin/`
      4. Repo-local `.venv/Scripts/` or `.venv/bin/`
      5. Caller-supplied `extra_dirs`
      6. System `PATH` via `shutil.which`
    """
    clean = str(name or "").strip()
    if not clean:
        return None
    root = Path(repo_root) if repo_root else REPO_ROOT

    is_win = os.name == "nt"
    base_names: List[str] = [clean]
    if is_win:
        low = clean.lower()
        if not low.endswith((".exe", ".com", ".cmd", ".bat")):
            base_names = [f"{clean}.exe", f"{clean}.com", f"{clean}.cmd", f"{clean}.bat", clean]
    else:
        if clean.lower().endswith(".exe"):
            base_names = [clean[:-4], clean]

    py_dir = Path(sys.executable).resolve().parent
    prefix_dir = Path(sys.prefix).resolve()
    candidate_dirs: List[Path] = [
        root / "bin",
        py_dir / "Scripts",
        py_dir / "bin",
        py_dir,
        prefix_dir / "Scripts",
        prefix_dir / "bin",
        root / ".venv" / "Scripts",
        root / ".venv" / "bin",
    ]
    if extra_dirs:
        for d in extra_dirs:
            candidate_dirs.append(Path(d))

    seen_dirs: set[str] = set()
    for d in candidate_dirs:
        key = str(d).lower()
        if key in seen_dirs:
            continue
        seen_dirs.add(key)
        if not d.is_dir():
            continue
        for bn in base_names:
            cand = d / bn
            if cand.is_file():
                return cand

    for bn in base_names:
        found = shutil.which(bn)
        if found:
            p = Path(found)
            if p.is_file():
                return p
    return None


def load_env_file_defaults(env_file: Optional[Union[str, Path]] = None) -> Dict[str, Any]:
    """
    Loads KEY=VALUE pairs from `.env.local` (or caller-specified env file) using
    `os.environ.setdefault` so explicit shell environment variables always take
    precedence. Never returns or logs secret values.
    """
    path = Path(env_file) if env_file else (REPO_ROOT / ".env.local")
    if not path.is_file():
        return {"loaded": False, "path": str(path), "keys_applied": 0}
    applied = 0
    try:
        for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            if line.startswith("export "):
                line = line[7:].strip()
            k, v = line.split("=", 1)
            key = k.strip()
            val = v.strip()
            if len(val) >= 2 and ((val[0] == '"' and val[-1] == '"') or (val[0] == "'" and val[-1] == "'")):
                val = val[1:-1]
            if key and key not in os.environ:
                os.environ[key] = val
                applied += 1
    except OSError:
        return {"loaded": False, "path": str(path), "keys_applied": applied}
    return {"loaded": True, "path": str(path), "keys_applied": applied}


def list_standalone_tools(*, db_path: str = "terminator.db") -> List[Dict[str, str]]:
    """
    Returns the complete catalog of RFCHunt tools (100% parity with `mcp_server.py`)
    callable directly in-process via `--call-tool <name>` with ZERO Antigravity/MCP daemon.
    """
    from mcp_server import TerminatorMCPServer

    with TerminatorMCPServer(db_path=db_path) as srv:
        defs = srv._get_tool_definitions()
    out: List[Dict[str, str]] = []
    for t in defs:
        if isinstance(t, dict) and t.get("name"):
            out.append(
                {
                    "name": str(t["name"]),
                    "description": str(t.get("description") or "").splitlines()[0].strip()[:140],
                }
            )
    return sorted(out, key=lambda x: x["name"])


def invoke_tool_standalone(
    tool_name: str,
    arguments: Optional[Dict[str, Any]] = None,
    *,
    db_path: str = "terminator.db",
) -> Dict[str, Any]:
    """
    Executes ANY RFCHunt tool handler directly in-process from the standalone CLI
    without starting an MCP server, without stdio JSON-RPC, and without Antigravity.
    Preserves all `_reject_shell_execution`, SSRF, and strict-typing guards.
    """
    from mcp_server import TerminatorMCPServer

    args = dict(arguments or {})
    with TerminatorMCPServer(db_path=db_path) as srv:
        defs = srv._get_tool_definitions()
        known_names = {str(t.get("name")) for t in defs if isinstance(t, dict)}
        if tool_name not in known_names:
            return {
                "status": "error",
                "tool": tool_name,
                "error": f"Unknown tool: {tool_name}",
                "available_count": len(known_names),
            }
        try:
            res = srv._execute_tool(tool_name, args)
            return {
                "status": "completed",
                "mode": "standalone_direct_in_process",
                "antigravity_required": False,
                "tool": tool_name,
                "result": res,
            }
        except Exception as exc:
            return {
                "status": "error",
                "mode": "standalone_direct_in_process",
                "antigravity_required": False,
                "tool": tool_name,
                "error": str(exc),
                "error_type": type(exc).__name__,
            }


def _pkg_version(pkg_name: str) -> Optional[str]:
    try:
        return importlib.metadata.version(pkg_name)
    except Exception:
        return None


class StandaloneCliDoctor:
    """
    Verifies that every RFCHunt pillar runs cleanly in a plain CLI without Antigravity.
    """

    @classmethod
    def run_diagnostics(
        cls,
        *,
        repo_root: Optional[Path] = None,
        probe_endpoints: bool = False,
        db_path: str = "terminator.db",
    ) -> Dict[str, Any]:
        root = Path(repo_root) if repo_root else REPO_ROOT
        standalone_active = is_standalone_mode()

        # 1. Python runtime & pinned packages
        packages = {
            "z3-solver": _pkg_version("z3-solver"),
            "semgrep": _pkg_version("semgrep"),
            "pytest": _pkg_version("pytest"),
            "uv": _pkg_version("uv"),
            "loguru": _pkg_version("loguru"),
            "mcp": _pkg_version("mcp"),
            "opentelemetry-api": _pkg_version("opentelemetry-api"),
            "cisco-ai-mcp-scanner": _pkg_version("cisco-ai-mcp-scanner"),
            "cisco-ai-skill-scanner": _pkg_version("cisco-ai-skill-scanner"),
            "playwright": _pkg_version("playwright"),
        }

        # 2. Standalone zero-PATH launchers & packaging
        launchers = {
            "pyproject.toml": (root / "pyproject.toml").is_file(),
            "rfchunt.cmd": (root / "rfchunt.cmd").is_file(),
            "rfchunt.ps1": (root / "rfchunt.ps1").is_file(),
            "rfchunt": (root / "rfchunt").is_file(),
            ".env.standalone.example": (root / ".env.standalone.example").is_file(),
            "docs/STANDALONE_CLI_GUIDE.md": (root / "docs" / "STANDALONE_CLI_GUIDE.md").is_file(),
        }

        # 3. Native toolchains & zero-PATH script resolution
        from engine.formal_verifier import discover_lean4_toolchain

        lean_tc = discover_lean4_toolchain(repo_root=root)
        lean_modules = sorted(p.name for p in (root / "formal" / "lean4").glob("*.lean")) if (root / "formal" / "lean4").is_dir() else []

        toolchains = {
            "uv": str(resolve_python_script_executable("uv", repo_root=root) or ""),
            "semgrep": str(resolve_python_script_executable("semgrep", repo_root=root) or ""),
            "mcp_scanner": str(resolve_python_script_executable("mcp-scanner", repo_root=root) or ""),
            "skill_scanner": str(resolve_python_script_executable("skill-scanner", repo_root=root) or ""),
            "trivy": str(resolve_python_script_executable("trivy", repo_root=root) or ""),
            "trufflehog": str(resolve_python_script_executable("trufflehog", repo_root=root) or ""),
            "lean4": lean_tc.get("lean") or "",
            "elan": lean_tc.get("elan") or "",
            "lake": lean_tc.get("lake") or "",
            "lean4_module_count": len(lean_modules),
            "droid_llm_hunter": str(root / "tools" / "droid-llm-hunter" / "dlh.py")
            if (root / "tools" / "droid-llm-hunter" / "dlh.py").is_file()
            else "",
            "jadx": str(root / "tools" / "jadx" / "bin" / ("jadx.bat" if os.name == "nt" else "jadx"))
            if (root / "tools" / "jadx" / "bin" / ("jadx.bat" if os.name == "nt" else "jadx")).is_file()
            else (shutil.which("jadx") or ""),
            "apktool": str(root / "tools" / "apktool" / ("apktool.bat" if os.name == "nt" else "apktool"))
            if (root / "tools" / "apktool" / ("apktool.bat" if os.name == "nt" else "apktool")).is_file()
            else (shutil.which("apktool") or ""),
            "adb": str(root / "tools" / "android" / "platform-tools" / ("adb.exe" if os.name == "nt" else "adb"))
            if (root / "tools" / "android" / "platform-tools" / ("adb.exe" if os.name == "nt" else "adb")).is_file()
            else (shutil.which("adb") or ""),
        }

        # 4. OpenPipe ART RL & Inference endpoints (Ollama / vLLM — zero Antigravity)
        try:
            from engine.openpipe_art_bridge import OpenPipeArtBridge

            art_status = OpenPipeArtBridge(repo_root=root).get_status(probe_endpoints=probe_endpoints)
        except Exception as exc:
            art_status = {"error": str(exc)}

        # 5. Standalone Email HackerOne RL feedback backends (IMAP / Gmail REST API / local mbox-eml / optional gmail_cli)
        try:
            from engine.gmail_h1_rl_ingester import get_available_email_rl_backends

            email_backends = get_available_email_rl_backends(standalone=standalone_active)
        except Exception as exc:
            email_backends = {"error": str(exc)}

        # 6. HackerOne standalone capabilities (API + Playwright HITL + SQLite + GitHub REST dedup)
        h1_standalone = {
            "api_credentials_configured": bool(
                os.environ.get("HACKERONE_API_USERNAME") and os.environ.get("HACKERONE_API_TOKEN")
            ),
            "playwright_installed": bool(packages.get("playwright")),
            "github_rest_dedup_stdlib": True,
            "github_token_configured": bool(os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")),
            "antigravity_browser_required": False,
        }

        # 7. Universal MCP-to-CLI parity check
        try:
            tools_list = list_standalone_tools(db_path=db_path)
            parity = {
                "total_tools_accessible_via_cli": len(tools_list),
                "direct_in_process_flag": "--call-tool <name> --tool-args '<json>'",
                "list_flag": "--list-tools",
                "mcp_daemon_required": False,
            }
        except Exception as exc:
            parity = {"total_tools_accessible_via_cli": 0, "error": str(exc)}

        core_ready = bool(
            packages.get("z3-solver")
            and toolchains.get("lean4")
            and all(launchers.values())
            and parity.get("total_tools_accessible_via_cli", 0) >= 50
        )

        return {
            "status": "ready" if core_ready else "degraded",
            "antigravity_required": False,
            "standalone_mode_active": standalone_active,
            "platform": {
                "os": platform.system(),
                "release": platform.release(),
                "python_version": platform.python_version(),
                "python_executable": sys.executable,
            },
            "python_packages": packages,
            "cli_launchers": launchers,
            "toolchains": toolchains,
            "openpipe_art_rl": art_status,
            "email_rl_backends": email_backends,
            "hackerone_standalone": h1_standalone,
            "mcp_to_cli_parity": parity,
        }


__all__ = [
    "StandaloneCliDoctor",
    "invoke_tool_standalone",
    "is_standalone_mode",
    "list_standalone_tools",
    "load_env_file_defaults",
    "resolve_python_script_executable",
]
