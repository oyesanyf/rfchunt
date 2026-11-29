"""
engine/cisco_defense_bridge.py
==============================
Bridge for Cisco AI Defense security scanners:
  1. cisco-ai-defense/mcp-scanner:
     Audits Model Context Protocol (MCP) servers, tool definitions, prompts,
     and resources for tool poisoning, behavioral mismatches, prompt injections,
     and production readiness flaws.
  2. cisco-ai-defense/skill-scanner:
     Audits Agent Skill packages (SKILL.md, plugins, manifests, code) for
     malicious behaviors, hidden instructions, data exfiltration, and backdoors
     using YARA-X patterns, AST dataflow, and Cisco AI Security Taxonomy v2.0.

Guarantees:
  - Zero Windows Registry / global PATH mutations.
  - shell=False with CREATE_NO_WINDOW.
  - Zero-API-key offline fallback: runs static, AST, YARA-X, and behavioral checks
    locally without requiring paid remote LLM keys.
  - Works seamlessly alongside MCP 1.29 / FastMCP without runtime library collisions.
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

logger = logging.getLogger(__name__)

CREATE_NO_WINDOW: int = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)


class CiscoDefenseBridge:
    """Wrapper and orchestrator for Cisco AI Defense security scanners."""

    def __init__(self) -> None:
        self.mcp_scanner_bin = self._find_scanner_binary("mcp-scanner")
        self.skill_scanner_bin = self._find_scanner_binary("skill-scanner")

    @staticmethod
    def _find_scanner_binary(name: str) -> Optional[Path]:
        """Locates the scanner CLI executable across Python scripts directory and PATH."""
        # Check current python environment Scripts directory
        scripts_dir = Path(sys.prefix) / "Scripts"
        exe_path = scripts_dir / f"{name}.exe"
        if exe_path.is_file():
            return exe_path

        # Check local repo bin
        repo_bin = Path(__file__).resolve().parent.parent / "bin" / f"{name}.exe"
        if repo_bin.is_file():
            return repo_bin

        # Check system PATH
        found = shutil.which(name) or shutil.which(f"{name}.exe")
        if found:
            return Path(found)

        return None

    def is_mcp_scanner_available(self) -> bool:
        return self.mcp_scanner_bin is not None and self.mcp_scanner_bin.is_file()

    def is_skill_scanner_available(self) -> bool:
        return self.skill_scanner_bin is not None and self.skill_scanner_bin.is_file()

    # -------------------------------------------------------------------------
    # Cisco MCP Scanner
    # -------------------------------------------------------------------------

    def scan_mcp_server(
        self,
        target: Union[str, Path, Dict[str, Any], List[Dict[str, Any]]],
        mode: str = "static",
        analyzers: Optional[List[str]] = None,
        source_path: Optional[Union[str, Path]] = None,
        timeout_seconds: int = 60,
    ) -> Dict[str, Any]:
        """
        Scans an MCP server or tool schema using cisco-ai-defense/mcp-scanner.

        Modes:
          - 'static': Scans tools/prompts/resources JSON files or schema dict.
          - 'behavioral': Scans server source code for docstring/behavior mismatches.
          - 'stdio': Connects to local stdio MCP server command.
        """
        if not self.is_mcp_scanner_available():
            return {
                "status": "error",
                "error": "cisco-ai-mcp-scanner is not installed or mcp-scanner.exe not found.",
                "installed": False,
                "findings": [],
            }

        analyzers = analyzers or ["yara", "behavioral", "readiness", "schema"]
        # Filter out remote LLM/API analyzers if API key is absent
        api_key = os.environ.get("MCP_SCANNER_API_KEY") or os.environ.get("CISCO_AI_DEFENSE_API_KEY")
        llm_key = os.environ.get("MCP_SCANNER_LLM_API_KEY") or os.environ.get("OPENAI_API_KEY")

        active_analyzers = []
        for a in analyzers:
            if a == "api" and not api_key:
                continue
            if a in ("llm", "meta") and not llm_key:
                continue
            active_analyzers.append(a)

        if not active_analyzers:
            active_analyzers = ["yara", "readiness"]

        cmd = [str(self.mcp_scanner_bin)]

        temp_file_to_clean: Optional[Path] = None
        try:
            if mode == "static":
                cmd.append("static")
                if isinstance(target, (dict, list)):
                    with tempfile.NamedTemporaryFile(
                        mode="w", suffix=".json", delete=False, encoding="utf-8"
                    ) as tf:
                        json.dump(target, tf, indent=2)
                        temp_file_to_clean = Path(tf.name)
                    cmd.extend(["--tools", str(temp_file_to_clean)])
                else:
                    target_path = Path(target).resolve()
                    if not target_path.exists():
                        return {"status": "error", "error": f"Target file not found: {target_path}"}
                    cmd.extend(["--tools", str(target_path)])

            elif mode == "behavioral":
                cmd.append("behavioral")
                src = source_path or target
                src_path = Path(src).resolve()
                if not src_path.exists():
                    return {"status": "error", "error": f"Source path not found: {src_path}"}
                cmd.extend(["--source-path", str(src_path)])

            elif mode == "stdio":
                cmd.append("stdio")
                if isinstance(target, str):
                    cmd.extend(["--stdio-command", target])
                else:
                    return {"status": "error", "error": "stdio mode requires a command string target."}

            else:
                return {"status": "error", "error": f"Unsupported scan mode: {mode}"}

            cmd.extend(["--analyzers", ",".join(active_analyzers)])
            cmd.extend(["--format", "raw"])

            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                shell=False,
                creationflags=CREATE_NO_WINDOW if sys.platform == "win32" else 0,
            )

            stdout = (proc.stdout or "").strip()
            stderr = (proc.stderr or "").strip()

            parsed_data: Any = None
            if stdout:
                try:
                    parsed_data = json.loads(stdout)
                except json.JSONDecodeError:
                    parsed_data = stdout

            return {
                "status": "completed" if proc.returncode == 0 else "warning",
                "returncode": proc.returncode,
                "tool": "cisco-ai-mcp-scanner",
                "mode": mode,
                "analyzers_used": active_analyzers,
                "results": parsed_data,
                "raw_stdout": stdout[:4000] if isinstance(parsed_data, str) else None,
                "raw_stderr": stderr[:2000] if stderr else None,
            }

        except subprocess.TimeoutExpired:
            return {"status": "error", "error": f"mcp-scanner timed out after {timeout_seconds}s."}
        except Exception as e:
            logger.exception("Error executing cisco mcp-scanner")
            return {"status": "error", "error": str(e)}
        finally:
            if temp_file_to_clean and temp_file_to_clean.exists():
                try:
                    temp_file_to_clean.unlink()
                except OSError:
                    pass

    # -------------------------------------------------------------------------
    # Cisco Skill Scanner
    # -------------------------------------------------------------------------

    def scan_agent_skill(
        self,
        skill_or_repo_path: Union[str, Path],
        policy: str = "default",
        use_behavioral: bool = False,
        use_llm: bool = False,
        timeout_seconds: int = 60,
    ) -> Dict[str, Any]:
        """
        Scans an agent skill directory, repository, or plugin manifest using cisco-ai-defense/skill-scanner.
        """
        if not self.is_skill_scanner_available():
            return {
                "status": "error",
                "error": "cisco-ai-skill-scanner is not installed or skill-scanner.exe not found.",
                "installed": False,
                "findings": [],
            }

        target_path = Path(skill_or_repo_path).resolve()
        if not target_path.exists():
            return {"status": "error", "error": f"Path not found: {target_path}"}

        cmd = [
            str(self.skill_scanner_bin),
            "scan",
            str(target_path),
            "--format",
            "json",
            "--policy",
            policy,
        ]

        if use_behavioral:
            cmd.append("--use-behavioral")

        llm_key = os.environ.get("OPENAI_API_KEY") or os.environ.get("ANTHROPIC_API_KEY")
        if use_llm and llm_key:
            cmd.append("--use-llm")

        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                shell=False,
                creationflags=CREATE_NO_WINDOW if sys.platform == "win32" else 0,
            )

            stdout = (proc.stdout or "").strip()
            stderr = (proc.stderr or "").strip()

            parsed: Dict[str, Any] = {}
            if stdout:
                try:
                    parsed = json.loads(stdout)
                except json.JSONDecodeError:
                    parsed = {"raw_output": stdout}

            is_safe = parsed.get("is_safe", proc.returncode == 0)
            findings = parsed.get("findings", [])
            max_severity = parsed.get("max_severity", "UNKNOWN")

            return {
                "status": "completed",
                "tool": "cisco-ai-skill-scanner",
                "target_path": str(target_path),
                "is_safe": is_safe,
                "max_severity": max_severity,
                "findings_count": len(findings),
                "findings": findings,
                "analyzers_used": parsed.get("analyzers_used", []),
                "taxonomy": parsed.get("scan_metadata", {}).get("taxonomy", {}),
                "scan_metadata": parsed.get("scan_metadata", {}),
                "raw_stderr": stderr if stderr and proc.returncode != 0 else None,
            }

        except subprocess.TimeoutExpired:
            return {"status": "error", "error": f"skill-scanner timed out after {timeout_seconds}s."}
        except Exception as e:
            logger.exception("Error executing cisco skill-scanner")
            return {"status": "error", "error": str(e)}
