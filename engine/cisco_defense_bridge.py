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
from typing import Any, Dict, List, Optional, Tuple, Union

logger = logging.getLogger(__name__)

CREATE_NO_WINDOW: int = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)

_SKILL_POLICY_ALIASES: Dict[str, str] = {"default": "balanced"}
_MCP_STATIC_SUPPORTED_ANALYZERS: Tuple[str, ...] = (
    "yara",
    "readiness",
    "schema",
    "api",
    "llm",
    "meta",
)
_MCP_CONFIG_FILENAMES: Tuple[str, ...] = (
    "mcp.json",
    ".mcp.json",
    "mcp_config.json",
    "mcp_servers.json",
    "claude_desktop_config.json",
)
_MCP_CONFIG_FILENAMES_LOWER = frozenset(name.lower() for name in _MCP_CONFIG_FILENAMES)
_SKIP_WALK_DIRS = frozenset({
    ".git",
    "node_modules",
    "vendor",
    "dist",
    "build",
    ".venv",
    "venv",
    "__pycache__",
    "tools",
})


def _parse_json_stdout(stdout: str) -> Any:
    """Parse JSON from scanner stdout, skipping any leading non-JSON log lines."""
    if not stdout:
        return None
    try:
        return json.loads(stdout)
    except json.JSONDecodeError:
        decoder = json.JSONDecoder()
        pos = 0
        attempts = 0
        length = len(stdout)
        while pos < length and attempts < 50:
            next_arr = stdout.find("[", pos)
            next_obj = stdout.find("{", pos)
            candidates = [idx for idx in (next_arr, next_obj) if idx != -1]
            if not candidates:
                break
            idx = min(candidates)
            attempts += 1
            try:
                obj, _ = decoder.raw_decode(stdout, idx)
                return obj
            except json.JSONDecodeError:
                pos = idx + 1
        return stdout


def _extract_mcp_findings(parsed_data: Any) -> List[Dict[str, Any]]:
    """Normalize mcp-scanner raw output into a flat list of unsafe findings."""
    findings: List[Dict[str, Any]] = []
    if parsed_data is None or isinstance(parsed_data, str):
        return findings

    if isinstance(parsed_data, list):
        for item in parsed_data:
            if not isinstance(item, dict):
                continue
            if item.get("is_safe") is True:
                continue
            tool_name = item.get("tool_name") or item.get("name")
            item_findings = item.get("findings")
            if isinstance(item_findings, list):
                for entry_raw in item_findings:
                    if isinstance(entry_raw, dict):
                        entry = dict(entry_raw)
                        if tool_name:
                            entry.setdefault("tool_name", tool_name)
                        findings.append(entry)
                    else:
                        entry = {"detail": entry_raw}
                        if tool_name:
                            entry["tool_name"] = tool_name
                        findings.append(entry)
            elif isinstance(item_findings, dict):
                extracted_any = False
                for analyzer_name, analyzer_val in item_findings.items():
                    if isinstance(analyzer_val, dict):
                        sev = str(analyzer_val.get("severity") or "").upper()
                        total_findings = analyzer_val.get("total_findings")
                        has_total_findings = isinstance(total_findings, (int, float)) and total_findings > 0
                        has_threats = bool(
                            analyzer_val.get("threat_names")
                            or analyzer_val.get("findings")
                            or analyzer_val.get("matches")
                            or has_total_findings
                        )
                        is_safe_analyzer = (sev in ("SAFE", "NONE") and not has_threats) or (
                            total_findings == 0
                            and not (
                                analyzer_val.get("threat_names")
                                or analyzer_val.get("findings")
                                or analyzer_val.get("matches")
                            )
                        )
                        if not is_safe_analyzer and (
                            has_threats
                            or (sev and sev not in ("SAFE", "NONE", "INFO", "UNKNOWN"))
                            or item.get("is_safe") is False
                        ):
                            entry = dict(analyzer_val)
                            entry.setdefault("analyzer", analyzer_name)
                            if tool_name:
                                entry.setdefault("tool_name", tool_name)
                            findings.append(entry)
                            extracted_any = True
                    elif analyzer_val:
                        entry = {"analyzer": analyzer_name, "detail": analyzer_val}
                        if tool_name:
                            entry["tool_name"] = tool_name
                        findings.append(entry)
                        extracted_any = True
                if not extracted_any and item.get("is_safe") is False:
                    findings.append(dict(item))
            elif item.get("is_safe") is False:
                findings.append(dict(item))
        return findings

    if isinstance(parsed_data, dict):
        if parsed_data.get("is_safe") is True:
            return findings
        if isinstance(parsed_data.get("findings"), list):
            return [
                dict(f) if isinstance(f, dict) else {"detail": f}
                for f in parsed_data["findings"]
            ]
        if isinstance(parsed_data.get("scan_results"), list):
            return _extract_mcp_findings(parsed_data["scan_results"])
        if isinstance(parsed_data.get("results"), list):
            return _extract_mcp_findings(parsed_data["results"])

    return findings


class CiscoDefenseBridge:
    """Wrapper and orchestrator for Cisco AI Defense security scanners."""

    def __init__(self, repo_root: Optional[Union[str, Path]] = None) -> None:
        self.repo_root = Path(repo_root) if repo_root else Path(__file__).resolve().parent.parent
        self.mcp_scanner_bin = self._find_scanner_binary("mcp-scanner", repo_root=self.repo_root)
        self.skill_scanner_bin = self._find_scanner_binary("skill-scanner", repo_root=self.repo_root)

    @staticmethod
    def _find_scanner_binary(
        name: str,
        *,
        repo_root: Optional[Union[str, Path]] = None,
    ) -> Optional[Path]:
        """Locates the scanner CLI executable, preferring isolated tools/cisco-scanner-venv/ first."""
        from engine.standalone_runtime import resolve_python_script_executable

        root = Path(repo_root) if repo_root else Path(__file__).resolve().parent.parent
        venv_bin = "Scripts" if os.name == "nt" else "bin"
        cisco_venv_bin = root / "tools" / "cisco-scanner-venv" / venv_bin
        exe_names = (f"{name}.exe", name) if os.name == "nt" else (name,)
        if cisco_venv_bin.is_dir():
            for exe_name in exe_names:
                cand = cisco_venv_bin / exe_name
                if cand.is_file():
                    return cand.resolve()

        return resolve_python_script_executable(
            name,
            repo_root=root,
            extra_dirs=[
                cisco_venv_bin,
                root / "tools" / "bin",
            ],
        )

    def is_mcp_scanner_available(self) -> bool:
        return self.mcp_scanner_bin is not None and self.mcp_scanner_bin.is_file()

    def is_skill_scanner_available(self) -> bool:
        return self.skill_scanner_bin is not None and self.skill_scanner_bin.is_file()

    # -------------------------------------------------------------------------
    # Cisco MCP Scanner
    # -------------------------------------------------------------------------

    @staticmethod
    def _discover_mcp_target_in_dir(target_dir: Path) -> Optional[Tuple[str, Path]]:
        """Boundedly search a directory for an MCP config or static tools JSON file."""
        json_checks = 0
        static_tools_match: Optional[Path] = None

        for dirpath, dirnames, filenames in os.walk(target_dir):
            dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_WALK_DIRS)
            try:
                rel_parts = Path(dirpath).relative_to(target_dir).parts
            except ValueError:
                rel_parts = ()
            if len(rel_parts) >= 6:
                dirnames[:] = []

            for fname in sorted(filenames):
                if not fname.lower().endswith(".json"):
                    continue
                json_checks += 1
                if json_checks > 200:
                    break

                fpath = Path(dirpath) / fname
                try:
                    if fpath.stat().st_size > 2 * 1024 * 1024:
                        continue
                    data = json.loads(fpath.read_text(encoding="utf-8"))
                except Exception:
                    continue

                if not isinstance(data, dict):
                    continue

                if fname.lower() in _MCP_CONFIG_FILENAMES_LOWER and (
                    "mcpServers" in data or "servers" in data
                ):
                    return ("config", fpath)

                if (
                    static_tools_match is None
                    and isinstance(data.get("tools"), list)
                    and any(isinstance(t, dict) and "name" in t for t in data["tools"])
                ):
                    static_tools_match = fpath

            if json_checks > 200:
                break

        if static_tools_match is not None:
            return ("static", static_tools_match)
        return None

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
          - 'static': Scans tools/prompts/resources JSON files, directories, or schema dict/list.
          - 'behavioral': Scans server source code for docstring/behavior mismatches.
          - 'stdio': Connects to local stdio MCP server command.
        """
        if not self.is_mcp_scanner_available():
            try:
                from engine.tool_provisioner import ToolProvisioner, is_automated_or_offline_env

                if not is_automated_or_offline_env():
                    ToolProvisioner(repo_root=self.repo_root).ensure_tool("cisco_mcp_scanner")
                    self.mcp_scanner_bin = self._find_scanner_binary("mcp-scanner", repo_root=self.repo_root)
            except Exception as exc:
                logger.debug("Self-healing cisco_mcp_scanner provision skipped: %s", exc)
        if not self.is_mcp_scanner_available():
            return {
                "status": "error",
                "error": "cisco-ai-mcp-scanner is not installed or mcp-scanner.exe not found.",
                "installed": False,
                "findings": [],
            }

        if analyzers is None:
            if mode == "static":
                analyzers = ["yara", "readiness", "schema"]
            else:
                analyzers = ["yara", "behavioral", "readiness", "schema"]

        # Filter out remote LLM/API analyzers if API key is absent
        api_key = os.environ.get("MCP_SCANNER_API_KEY") or os.environ.get("CISCO_AI_DEFENSE_API_KEY")
        llm_key = os.environ.get("MCP_SCANNER_LLM_API_KEY") or os.environ.get("OPENAI_API_KEY")

        active_analyzers: List[str] = []
        for a in analyzers:
            if a == "api" and not api_key:
                continue
            if a in ("llm", "meta") and not llm_key:
                continue
            if mode == "static" and a not in _MCP_STATIC_SUPPORTED_ANALYZERS:
                continue
            if a not in active_analyzers:
                active_analyzers.append(a)

        if not active_analyzers:
            active_analyzers = ["yara", "readiness", "schema"] if mode == "static" else ["yara", "readiness"]

        temp_file_to_clean: Optional[Path] = None
        try:
            if mode == "static":
                if isinstance(target, list):
                    payload: Any = {"tools": target}
                    with tempfile.NamedTemporaryFile(
                        mode="w", suffix=".json", delete=False, encoding="utf-8"
                    ) as tf:
                        json.dump(payload, tf, indent=2)
                        temp_file_to_clean = Path(tf.name)
                    cmd = [
                        str(self.mcp_scanner_bin),
                        "--analyzers",
                        ",".join(active_analyzers),
                        "--format",
                        "raw",
                        "static",
                        "--tools",
                        str(temp_file_to_clean),
                    ]
                elif isinstance(target, dict):
                    payload = (
                        {"tools": [target]}
                        if ("tools" not in target and "name" in target)
                        else target
                    )
                    with tempfile.NamedTemporaryFile(
                        mode="w", suffix=".json", delete=False, encoding="utf-8"
                    ) as tf:
                        json.dump(payload, tf, indent=2)
                        temp_file_to_clean = Path(tf.name)
                    cmd = [
                        str(self.mcp_scanner_bin),
                        "--analyzers",
                        ",".join(active_analyzers),
                        "--format",
                        "raw",
                        "static",
                        "--tools",
                        str(temp_file_to_clean),
                    ]
                else:
                    target_path = Path(target).resolve()
                    if not target_path.exists():
                        return {
                            "status": "error",
                            "installed": True,
                            "error": f"Target file not found: {target_path}",
                            "findings": [],
                        }
                    if target_path.is_dir():
                        discovered = self._discover_mcp_target_in_dir(target_path)
                        if discovered is None:
                            return {
                                "status": "completed",
                                "installed": True,
                                "returncode": 0,
                                "tool": "cisco-ai-mcp-scanner",
                                "mode": mode,
                                "analyzers_used": active_analyzers,
                                "results": [],
                                "findings": [],
                                "detail": "No static MCP tools JSON or MCP config files found in target directory",
                            }
                        subcmd, found_path = discovered
                        if subcmd == "config":
                            cmd = [
                                str(self.mcp_scanner_bin),
                                "--analyzers",
                                ",".join(active_analyzers),
                                "--format",
                                "raw",
                                "config",
                                "--config-path",
                                str(found_path),
                            ]
                        else:
                            cmd = [
                                str(self.mcp_scanner_bin),
                                "--analyzers",
                                ",".join(active_analyzers),
                                "--format",
                                "raw",
                                "static",
                                "--tools",
                                str(found_path),
                            ]
                    else:
                        cmd = [
                            str(self.mcp_scanner_bin),
                            "--analyzers",
                            ",".join(active_analyzers),
                            "--format",
                            "raw",
                            "static",
                            "--tools",
                            str(target_path),
                        ]

            elif mode == "behavioral":
                src = source_path or target
                if isinstance(src, (dict, list)):
                    return {
                        "status": "error",
                        "installed": True,
                        "error": "behavioral mode requires a source directory or file path.",
                        "findings": [],
                    }
                src_path = Path(src).resolve()
                if not src_path.exists():
                    return {
                        "status": "error",
                        "installed": True,
                        "error": f"Source path not found: {src_path}",
                        "findings": [],
                    }
                cmd = [
                    str(self.mcp_scanner_bin),
                    "--format",
                    "raw",
                    "behavioral",
                    str(src_path),
                ]

            elif mode == "stdio":
                if isinstance(target, str) and target.strip():
                    cmd = [
                        str(self.mcp_scanner_bin),
                        "--analyzers",
                        ",".join(active_analyzers),
                        "--format",
                        "raw",
                        "stdio",
                        "--stdio-command",
                        target,
                    ]
                else:
                    return {
                        "status": "error",
                        "installed": True,
                        "error": "stdio mode requires a command string target.",
                        "findings": [],
                    }

            else:
                return {
                    "status": "error",
                    "installed": True,
                    "error": f"Unsupported scan mode: {mode}",
                    "findings": [],
                }

            from engine.host_containment import silent_subprocess_run

            proc = silent_subprocess_run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
            )

            stdout = (proc.stdout or "").strip()
            stderr = (proc.stderr or "").strip()

            parsed_data: Any = _parse_json_stdout(stdout) if stdout else None
            findings = _extract_mcp_findings(parsed_data)

            return {
                "status": "completed" if proc.returncode == 0 else "warning",
                "installed": True,
                "returncode": proc.returncode,
                "tool": "cisco-ai-mcp-scanner",
                "mode": mode,
                "analyzers_used": active_analyzers,
                "results": parsed_data,
                "findings": findings,
                "raw_stdout": stdout[:4000] if isinstance(parsed_data, str) else None,
                "raw_stderr": stderr[:2000] if stderr else None,
            }

        except subprocess.TimeoutExpired:
            return {
                "status": "error",
                "installed": True,
                "error": f"mcp-scanner timed out after {timeout_seconds}s.",
                "findings": [],
            }
        except Exception as e:
            logger.exception("Error executing cisco mcp-scanner")
            return {"status": "error", "installed": True, "error": str(e), "findings": []}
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
            try:
                from engine.tool_provisioner import ToolProvisioner, is_automated_or_offline_env

                if not is_automated_or_offline_env():
                    ToolProvisioner(repo_root=self.repo_root).ensure_tool("cisco_skill_scanner")
                    self.skill_scanner_bin = self._find_scanner_binary("skill-scanner", repo_root=self.repo_root)
            except Exception as exc:
                logger.debug("Self-healing cisco_skill_scanner provision skipped: %s", exc)
        if not self.is_skill_scanner_available():
            return {
                "status": "error",
                "error": "cisco-ai-skill-scanner is not installed or skill-scanner.exe not found.",
                "installed": False,
                "findings": [],
            }

        target_path = Path(skill_or_repo_path).resolve()
        if not target_path.exists():
            return {
                "status": "error",
                "installed": True,
                "error": f"Path not found: {target_path}",
                "findings": [],
            }

        effective_policy = _SKILL_POLICY_ALIASES.get(
            str(policy or "default").strip().lower(),
            str(policy or "balanced").strip(),
        )

        if target_path.is_dir() and not (target_path / "SKILL.md").is_file():
            cmd = [
                str(self.skill_scanner_bin),
                "scan-all",
                str(target_path),
                "--recursive",
                "--format",
                "json",
                "--policy",
                effective_policy,
            ]
        else:
            cmd = [
                str(self.skill_scanner_bin),
                "scan",
                str(target_path),
                "--format",
                "json",
                "--policy",
                effective_policy,
            ]

        if use_behavioral:
            cmd.append("--use-behavioral")

        llm_key = os.environ.get("OPENAI_API_KEY") or os.environ.get("ANTHROPIC_API_KEY")
        if use_llm and llm_key:
            cmd.append("--use-llm")

        try:
            from engine.host_containment import silent_subprocess_run

            proc = silent_subprocess_run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
            )

            stdout = (proc.stdout or "").strip()
            stderr = (proc.stderr or "").strip()

            parsed: Dict[str, Any] = {}
            if stdout:
                maybe_parsed = _parse_json_stdout(stdout)
                if isinstance(maybe_parsed, dict):
                    parsed = maybe_parsed
                else:
                    parsed = {"raw_output": stdout}

            if proc.returncode != 0 and (not parsed or "raw_output" in parsed) and stderr:
                return {
                    "status": "error",
                    "installed": True,
                    "returncode": proc.returncode,
                    "tool": "cisco-ai-skill-scanner",
                    "target_path": str(target_path),
                    "policy_used": effective_policy,
                    "error": stderr[:1000],
                    "findings": [],
                }

            findings: List[Any] = []
            analyzers_used: List[str] = list(parsed.get("analyzers_used", []) or [])

            if "results" in parsed and isinstance(parsed.get("results"), list):
                for skill_res in parsed["results"]:
                    if not isinstance(skill_res, dict):
                        continue
                    skill_findings = skill_res.get("findings") or []
                    if isinstance(skill_findings, list):
                        findings.extend(skill_findings)
                    for analyzer_name in skill_res.get("analyzers_used") or []:
                        if analyzer_name not in analyzers_used:
                            analyzers_used.append(analyzer_name)
                cross_findings = parsed.get("cross_skill_findings") or []
                if isinstance(cross_findings, list):
                    findings.extend(cross_findings)
            else:
                single_findings = parsed.get("findings") or []
                if isinstance(single_findings, list):
                    findings.extend(single_findings)

            if "is_safe" in parsed:
                is_safe = bool(parsed["is_safe"])
            elif "safe_skills" in parsed and "total_skills" in parsed:
                try:
                    is_safe = (
                        int(parsed["safe_skills"]) >= int(parsed["total_skills"])
                        and len(findings) == 0
                    )
                except (TypeError, ValueError):
                    is_safe = len(findings) == 0 and proc.returncode == 0
            else:
                is_safe = len(findings) == 0 and proc.returncode == 0

            severity_order = {
                "CRITICAL": 5,
                "HIGH": 4,
                "MEDIUM": 3,
                "LOW": 2,
                "INFO": 1,
                "SAFE": 0,
            }
            max_severity = parsed.get("max_severity")
            if not max_severity:
                if findings:
                    best_rank = -1
                    best_sev = "UNKNOWN"
                    for f in findings:
                        if isinstance(f, dict):
                            sev = str(f.get("severity") or "").upper()
                            rank = severity_order.get(sev, 0)
                            if rank > best_rank:
                                best_rank = rank
                                best_sev = sev or "UNKNOWN"
                    max_severity = best_sev
                elif is_safe:
                    max_severity = "SAFE"
                else:
                    max_severity = "UNKNOWN"

            return {
                "status": "completed",
                "installed": True,
                "tool": "cisco-ai-skill-scanner",
                "target_path": str(target_path),
                "policy_used": effective_policy,
                "is_safe": is_safe,
                "max_severity": max_severity,
                "findings_count": len(findings),
                "findings": findings,
                "analyzers_used": analyzers_used,
                "taxonomy": parsed.get("scan_metadata", {}).get("taxonomy", {}),
                "scan_metadata": parsed.get("scan_metadata", {}),
                "raw_stderr": stderr if stderr and proc.returncode != 0 else None,
            }

        except subprocess.TimeoutExpired:
            return {
                "status": "error",
                "installed": True,
                "error": f"skill-scanner timed out after {timeout_seconds}s.",
                "findings": [],
            }
        except Exception as e:
            logger.exception("Error executing cisco skill-scanner")
            return {"status": "error", "installed": True, "error": str(e), "findings": []}
