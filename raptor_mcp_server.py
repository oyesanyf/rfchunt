"""
Dedicated RAPTOR Security MCP Server (`raptor_mcp_server.py`).
=============================================================
Pure-Python line-delimited JSON-RPC 2.0 stdio MCP server exposing the full
16-tool defensive RAPTOR suite matching ModelFusion / HugOS IDE's contract.

Safety invariants:
- `tools/list`, `initialize`, and `ping` respond immediately without opening DBs.
- Remote URL / host audits (`raptor_scan_url`, `raptor_scan_host`) default to
  `authorized=False`, require strict boolean `authorized is True`, and enforce
  fail-closed SSRF + `TargetAuthorizationGate` validation.
- Agentic / full-suite scans (`raptor_agentic`, `raptor_scan_all`) ALWAYS enforce
  `--no-exploits` and reject exploit-generation flags.
- All folder/SARIF/binary paths pass `TerminatorMCPServer._validate_mcp_scan_path`
  and `_reject_shell_execution`; all string options are regex-validated.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import sys
import threading
from typing import Any, Dict, List, Optional

from engine.raptor_integrator import (
    RAPTOR_AUTHORS,
    RAPTOR_DEFAULT_MODEL,
    RAPTOR_PROJECT_TITLE,
    RAPTOR_REPO_URL,
    _validate_host_input,
    _validate_http_url,
    _validate_raptor_option,
)

SERVER_INFO: Dict[str, str] = {
    "name": "raptor",
    "version": "1.0.0",
}

_VALID_FOLDER_MODES = frozenset({"scan", "all", "agentic", "codeql", "sca", "crypto", "openant"})

_STDOUT_REDIRECT_LOCK = threading.Lock()
_STDOUT_REDIRECT_DEPTH = 0
_STDOUT_ORIG = None


@contextlib.contextmanager
def _suppress_stdout_to_stderr():
    """Thread-safe stdout->stderr redirection so MCP JSON-RPC stdio never receives stray prints."""
    global _STDOUT_REDIRECT_DEPTH, _STDOUT_ORIG
    with _STDOUT_REDIRECT_LOCK:
        if _STDOUT_REDIRECT_DEPTH == 0:
            _STDOUT_ORIG = sys.stdout
            sys.stdout = sys.stderr
        _STDOUT_REDIRECT_DEPTH += 1
    try:
        yield
    finally:
        with _STDOUT_REDIRECT_LOCK:
            _STDOUT_REDIRECT_DEPTH -= 1
            if _STDOUT_REDIRECT_DEPTH == 0 and _STDOUT_ORIG is not None:
                sys.stdout = _STDOUT_ORIG
                _STDOUT_ORIG = None


TOOLS: List[Dict[str, Any]] = [
    {
        "name": "raptor_status",
        "description": (
            "[RAPTOR] Verifies RAPTOR Docker image readiness, local repo presence, "
            "runtime free RAM/VRAM sizing, and local LLM availability."
        ),
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "raptor_doctor",
        "description": "[RAPTOR] Runs `raptor.py doctor` environment diagnostics for scanners, CodeQL, and runtime tools.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "timeout_sec": {"type": "integer", "default": 60, "minimum": 1, "maximum": 86400},
            },
        },
    },
    {
        "name": "raptor_describe_target",
        "description": "[RAPTOR] Profiles a local codebase repository: language mix, build systems, and attack surface.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_path": {"type": "string", "description": "Local repository or folder path"},
                "folder": {"type": "string", "description": "Alias for target_path"},
            },
        },
    },
    {
        "name": "raptor_scan_folder",
        "description": (
            "[RAPTOR] Runs defensive source code security analysis on a local repository or folder "
            "(modes: scan, all, agentic, codeql, sca, crypto, openant; --no-exploits enforced)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_path": {"type": "string", "description": "Local repository or folder path"},
                "folder": {"type": "string", "description": "Alias for target_path"},
                "mode": {
                    "type": "string",
                    "enum": ["scan", "all", "agentic", "codeql", "sca", "crypto", "openant"],
                    "default": "scan",
                },
                "policy_groups": {"type": "string", "default": ""},
                "include_codeql": {"type": "boolean", "default": False},
                "model": {"type": "string", "default": ""},
                "timeout_sec": {"type": "integer", "default": 1800, "minimum": 1, "maximum": 86400},
            },
        },
    },
    {
        "name": "raptor_scan_project",
        "description": (
            "[RAPTOR] Alias for raptor_scan_folder: runs defensive RAPTOR security analysis on a local project."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_path": {"type": "string", "description": "Local repository or folder path"},
                "folder": {"type": "string", "description": "Alias for target_path"},
                "mode": {
                    "type": "string",
                    "enum": ["scan", "all", "agentic", "codeql", "sca", "crypto", "openant"],
                    "default": "scan",
                },
                "policy_groups": {"type": "string", "default": ""},
                "include_codeql": {"type": "boolean", "default": False},
                "model": {"type": "string", "default": ""},
                "timeout_sec": {"type": "integer", "default": 1800, "minimum": 1, "maximum": 86400},
            },
        },
    },
    {
        "name": "raptor_scan_all",
        "description": (
            "[RAPTOR] Runs the full defensive RAPTOR suite (doctor, describe, scan, crypto, sca, openant, "
            "agentic with --no-exploits strictly enforced)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_path": {"type": "string", "description": "Local repository or folder path"},
                "folder": {"type": "string", "description": "Alias for target_path"},
                "include_codeql": {"type": "boolean", "default": False},
                "model": {"type": "string", "default": ""},
                "timeout_sec": {"type": "integer", "default": 1800, "minimum": 1, "maximum": 86400},
            },
        },
    },
    {
        "name": "raptor_scan_url",
        "description": (
            "[RAPTOR] Audits an http:// or https:// web URL using RAPTOR `web` mode. "
            "Defaults to authorized=false and enforces SSRF + TargetAuthorizationGate checks."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "Target http:// or https:// URL"},
                "authorized": {"type": "boolean", "default": False},
                "timeout_sec": {"type": "integer", "default": 600, "minimum": 1, "maximum": 86400},
            },
            "required": ["url"],
        },
    },
    {
        "name": "raptor_scan_host",
        "description": (
            "[RAPTOR] Audits a remote host/port using RAPTOR `web` mode. "
            "Defaults to authorized=false and enforces SSRF + TargetAuthorizationGate checks."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "host": {"type": "string", "description": "Target hostname or host:port"},
                "port": {"type": "integer", "default": 443, "minimum": 1, "maximum": 65535},
                "use_tls": {"type": "boolean", "default": True},
                "authorized": {"type": "boolean", "default": False},
                "timeout_sec": {"type": "integer", "default": 600, "minimum": 1, "maximum": 86400},
            },
            "required": ["host"],
        },
    },
    {
        "name": "raptor_agentic",
        "description": (
            "[RAPTOR] Runs autonomous RAPTOR agentic SAST triage (--no-exploits strictly enforced)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_path": {"type": "string", "description": "Local repository or folder path"},
                "folder": {"type": "string", "description": "Alias for target_path"},
                "model": {"type": "string", "default": ""},
                "policy_groups": {"type": "string", "default": ""},
                "include_codeql": {"type": "boolean", "default": False},
                "timeout_sec": {"type": "integer", "default": 1800, "minimum": 1, "maximum": 86400},
            },
        },
    },
    {
        "name": "raptor_codeql",
        "description": "[RAPTOR] Runs RAPTOR CodeQL static analysis on a local repository or folder.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_path": {"type": "string", "description": "Local repository or folder path"},
                "folder": {"type": "string", "description": "Alias for target_path"},
                "languages": {"type": "string", "default": ""},
                "extended": {"type": "boolean", "default": False},
                "timeout_sec": {"type": "integer", "default": 1800, "minimum": 1, "maximum": 86400},
            },
        },
    },
    {
        "name": "raptor_sca",
        "description": "[RAPTOR] Runs RAPTOR Software Composition Analysis (SCA) dependency audit.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_path": {"type": "string", "description": "Local repository or folder path"},
                "folder": {"type": "string", "description": "Alias for target_path"},
                "timeout_sec": {"type": "integer", "default": 600, "minimum": 1, "maximum": 86400},
            },
        },
    },
    {
        "name": "raptor_crypto",
        "description": "[RAPTOR] Runs RAPTOR cryptography and post-quantum readiness audit (`scan --policy-groups crypto`).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_path": {"type": "string", "description": "Local repository or folder path"},
                "folder": {"type": "string", "description": "Alias for target_path"},
                "timeout_sec": {"type": "integer", "default": 600, "minimum": 1, "maximum": 86400},
            },
        },
    },
    {
        "name": "raptor_openant",
        "description": "[RAPTOR] Runs RAPTOR OpenAnt semantic security and vulnerability forecast audit.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_path": {"type": "string", "description": "Local repository or folder path"},
                "folder": {"type": "string", "description": "Alias for target_path"},
                "timeout_sec": {"type": "integer", "default": 900, "minimum": 1, "maximum": 86400},
            },
        },
    },
    {
        "name": "raptor_analyze_sarif",
        "description": "[RAPTOR] Runs RAPTOR LLM SARIF triage (`analyze --no-exploits`) on an existing SARIF report.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "sarif_path": {"type": "string", "description": "Path to .sarif file or SARIF directory"},
                "target_path": {"type": "string", "default": ""},
                "model": {"type": "string", "default": ""},
                "timeout_sec": {"type": "integer", "default": 900, "minimum": 1, "maximum": 86400},
            },
            "required": ["sarif_path"],
        },
    },
    {
        "name": "raptor_binary",
        "description": "[RAPTOR] Runs RAPTOR binary investigation (`raptor.py binary investigate`) on a binary artifact.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "binary_path": {"type": "string", "description": "Path to binary artifact on host"},
                "timeout_sec": {"type": "integer", "default": 600, "minimum": 1, "maximum": 86400},
            },
            "required": ["binary_path"],
        },
    },
    {
        "name": "raptor_list_findings",
        "description": "[RAPTOR] Lists and summarizes SARIF vulnerability findings stored in RAPTOR out/.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "max_items": {"type": "integer", "default": 50, "minimum": 1, "maximum": 10000},
            },
        },
    },
]


def _parse_strict_bool(args: Dict[str, Any], key: str, default: bool) -> bool:
    if key not in args or args[key] is None:
        return default
    val = args[key]
    if not isinstance(val, bool):
        raise ValueError(f"Parameter '{key}' must be a boolean.")
    return val


def _parse_strict_int(
    args: Dict[str, Any],
    key: str,
    default: int,
    *,
    min_val: int,
    max_val: int,
) -> int:
    if key not in args or args[key] is None:
        return default
    val = args[key]
    if isinstance(val, bool) or not isinstance(val, int):
        raise ValueError(f"Parameter '{key}' must be an integer.")
    if val < min_val or val > max_val:
        raise ValueError(f"Parameter '{key}' must be between {min_val} and {max_val}, got {val}.")
    return val


def _reject_exploit_flags(args: Dict[str, Any]) -> None:
    if args.get("exploits") or args.get("generate_exploits") or args.get("allow_exploits"):
        raise PermissionError("Exploit generation is strictly disabled (--no-exploits is mandatory).")
    if args.get("no_exploits") is False:
        raise PermissionError("Disabling --no-exploits is forbidden.")


class RaptorMCPServer:
    """In-process & stdio JSON-RPC 2.0 MCP server for the 16-tool RAPTOR suite."""

    TOOLS = TOOLS

    def __init__(self, db_path: str = "terminator.db"):
        self.db_path = db_path
        self._lock = threading.RLock()
        self._core: Any = None

    def _get_core(self) -> Any:
        """Lazily instantiates and caches a shared TerminatorMCPServer guarded by RLock."""
        if self._core is not None:
            return self._core
        with self._lock:
            if self._core is None:
                from mcp_server import TerminatorMCPServer

                self._core = TerminatorMCPServer(db_path=self.db_path)
            return self._core

    def handle_request(self, req: Dict[str, Any]) -> Dict[str, Any]:
        if not isinstance(req, dict):
            return {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32600, "message": "Invalid Request: expected JSON object"},
            }
        req_id = req.get("id")
        method = req.get("method", "")
        raw_params = req.get("params")
        if raw_params is None:
            params: Dict[str, Any] = {}
        elif isinstance(raw_params, dict):
            params = raw_params
        else:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Invalid params: expected JSON object"},
            }

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "serverInfo": SERVER_INFO,
                    "capabilities": {"tools": {"listChanged": False}},
                },
            }

        if method == "ping":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {},
            }

        if method == "notifications/initialized" or (
            isinstance(method, str) and method.startswith("notifications/")
        ):
            return {}

        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"tools": self.TOOLS},
            }

        if method == "tools/call":
            name = params.get("name", "")
            args = params.get("arguments")
            if args is None:
                args = {}
            try:
                if not isinstance(name, str) or not name.strip():
                    raise ValueError("Tool 'name' must be a non-empty string.")
                if not isinstance(args, dict):
                    raise ValueError("Tool 'arguments' must be a JSON object.")
                with _suppress_stdout_to_stderr():
                    result_obj = self._dispatch_tool(name, args)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(result_obj, indent=2)}],
                        "isError": False,
                    },
                }
            except PermissionError as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps({"error": str(exc), "authorization_required": True}),
                            }
                        ],
                        "isError": True,
                    },
                }
            except Exception as exc:  # noqa: BLE001
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps({"error": str(exc)})}],
                        "isError": True,
                    },
                }

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }

    def _resolve_validated_folder(self, core: Any, args: Dict[str, Any]) -> str:
        raw_t = args.get("folder") or args.get("target_path") or args.get("repo") or args.get("path") or "."
        if not isinstance(raw_t, str) or not raw_t.strip():
            raise ValueError("Target folder/path must be a non-empty string.")
        if "://" in raw_t and not raw_t.lower().startswith(("http://", "https://")):
            raise ValueError(f"Unsupported scheme in path '{raw_t}'.")
        explicit_ws_root = core._resolve_mcp_workspace_root(args)
        return core._validate_mcp_scan_path(
            raw_t,
            workspace_root=explicit_ws_root,
            allow_directory=True,
        )

    def _dispatch_url_scan(self, core: Any, args: Dict[str, Any]) -> Dict[str, Any]:
        raw_url = args.get("url")
        clean_url = _validate_http_url(raw_url)
        authorized = args.get("authorized") is True
        timeout_sec = _parse_strict_int(args, "timeout_sec", 600, min_val=1, max_val=86400)
        from mcp_server import TargetAuthorizationGate

        with TargetAuthorizationGate.mcp_request_scope(authorized_request=authorized):
            return core.raptor.run_url_scan(
                url=clean_url,
                authorized=authorized,
                timeout_sec=timeout_sec,
            )

    def _dispatch_host_scan(self, core: Any, args: Dict[str, Any]) -> Dict[str, Any]:
        raw_host = args.get("host")
        clean_host = _validate_host_input(raw_host)
        port = _parse_strict_int(args, "port", 443, min_val=1, max_val=65535)
        use_tls = _parse_strict_bool(args, "use_tls", True)
        authorized = args.get("authorized") is True
        timeout_sec = _parse_strict_int(args, "timeout_sec", 600, min_val=1, max_val=86400)
        from mcp_server import TargetAuthorizationGate

        with TargetAuthorizationGate.mcp_request_scope(authorized_request=authorized):
            return core.raptor.run_host_scan(
                host=clean_host,
                port=port,
                use_tls=use_tls,
                timeout_sec=timeout_sec,
                authorized=authorized,
            )

    def _dispatch_tool(self, name: str, args: Dict[str, Any]) -> Any:
        core = self._get_core()
        from mcp_server import TargetAuthorizationGate

        TargetAuthorizationGate.check_rate_limit("raptor_mcp")
        core._reject_shell_execution(args)
        _reject_exploit_flags(args)

        if name == "raptor_status":
            return core.raptor.check_status()

        if name == "raptor_doctor":
            timeout_sec = _parse_strict_int(args, "timeout_sec", 60, min_val=1, max_val=86400)
            return core.raptor.run_doctor(timeout_sec=timeout_sec)

        if name == "raptor_describe_target":
            t_path = self._resolve_validated_folder(core, args)
            return core._attach_formal_papers(
                core.raptor.describe_target(t_path),
                target_root=t_path,
                tool_name="raptor_describe_target",
            )

        if name in ("raptor_scan_folder", "raptor_scan_project"):
            raw_t = args.get("folder") or args.get("target_path") or args.get("repo") or args.get("path") or "."
            if not isinstance(raw_t, str) or not raw_t.strip():
                raise ValueError("Target folder/path must be a non-empty string.")
            if raw_t.lower().startswith(("http://", "https://")):
                return self._dispatch_url_scan(
                    core,
                    {
                        "url": raw_t,
                        "authorized": args.get("authorized"),
                        "timeout_sec": args.get("timeout_sec", 600),
                    },
                )
            mode_raw = args.get("mode", "scan")
            if not isinstance(mode_raw, str):
                raise ValueError("Parameter 'mode' must be a string.")
            mode = mode_raw.strip().lower() or "scan"
            if mode == "full":
                mode = "all"
            if mode not in _VALID_FOLDER_MODES:
                raise ValueError(f"Unsupported mode '{mode}'. Allowed: {sorted(_VALID_FOLDER_MODES)}.")

            t_path = self._resolve_validated_folder(core, args)
            model = _validate_raptor_option(args.get("model") or "", "model") or RAPTOR_DEFAULT_MODEL
            pg = _validate_raptor_option(args.get("policy_groups") or "", "policy_groups")
            include_codeql = _parse_strict_bool(args, "include_codeql", False)
            timeout_sec = _parse_strict_int(args, "timeout_sec", 1800, min_val=1, max_val=86400)
            return core.raptor.run_scan(
                target_path=t_path,
                mode=mode,
                model=model,
                policy_groups=pg,
                include_codeql=include_codeql,
                timeout_sec=timeout_sec,
            )

        if name == "raptor_scan_all":
            t_path = self._resolve_validated_folder(core, args)
            model = _validate_raptor_option(args.get("model") or "", "model") or RAPTOR_DEFAULT_MODEL
            include_codeql = _parse_strict_bool(args, "include_codeql", False)
            timeout_sec = _parse_strict_int(args, "timeout_sec", 1800, min_val=1, max_val=86400)
            return core.raptor.run_scan(
                target_path=t_path,
                mode="all",
                model=model,
                include_codeql=include_codeql,
                timeout_sec=timeout_sec,
            )

        if name == "raptor_scan_url":
            return self._dispatch_url_scan(core, args)

        if name == "raptor_scan_host":
            return self._dispatch_host_scan(core, args)

        if name == "raptor_agentic":
            t_path = self._resolve_validated_folder(core, args)
            model = _validate_raptor_option(args.get("model") or "", "model") or RAPTOR_DEFAULT_MODEL
            pg = _validate_raptor_option(args.get("policy_groups") or "", "policy_groups")
            include_codeql = _parse_strict_bool(args, "include_codeql", False)
            timeout_sec = _parse_strict_int(args, "timeout_sec", 1800, min_val=1, max_val=86400)
            return core.raptor.run_scan(
                target_path=t_path,
                mode="agentic",
                model=model,
                policy_groups=pg,
                include_codeql=include_codeql,
                timeout_sec=timeout_sec,
            )

        if name == "raptor_codeql":
            t_path = self._resolve_validated_folder(core, args)
            languages = _validate_raptor_option(args.get("languages") or "", "languages")
            extended = _parse_strict_bool(args, "extended", False)
            timeout_sec = _parse_strict_int(args, "timeout_sec", 1800, min_val=1, max_val=86400)
            return core.raptor.run_codeql(
                target_path=t_path,
                languages=languages,
                extended=extended,
                timeout_sec=timeout_sec,
            )

        if name == "raptor_sca":
            t_path = self._resolve_validated_folder(core, args)
            timeout_sec = _parse_strict_int(args, "timeout_sec", 600, min_val=1, max_val=86400)
            return core.raptor.run_scan(
                target_path=t_path,
                mode="sca",
                timeout_sec=timeout_sec,
            )

        if name == "raptor_crypto":
            t_path = self._resolve_validated_folder(core, args)
            timeout_sec = _parse_strict_int(args, "timeout_sec", 600, min_val=1, max_val=86400)
            return core.raptor.run_scan(
                target_path=t_path,
                mode="crypto",
                timeout_sec=timeout_sec,
            )

        if name == "raptor_openant":
            t_path = self._resolve_validated_folder(core, args)
            timeout_sec = _parse_strict_int(args, "timeout_sec", 900, min_val=1, max_val=86400)
            return core.raptor.run_scan(
                target_path=t_path,
                mode="openant",
                timeout_sec=timeout_sec,
            )

        if name == "raptor_analyze_sarif":
            raw_sarif = args.get("sarif_path")
            if not isinstance(raw_sarif, str) or not raw_sarif.strip():
                raise ValueError("Parameter 'sarif_path' is required and must be a non-empty string.")
            explicit_ws_root = core._resolve_mcp_workspace_root(args)
            sarif_path = core._validate_mcp_scan_path(
                raw_sarif,
                workspace_root=explicit_ws_root,
                allow_directory=True,
            )
            raw_target = args.get("target_path") or ""
            if not isinstance(raw_target, str):
                raise ValueError("Parameter 'target_path' must be a string.")
            target_path: Optional[str] = None
            if raw_target.strip():
                target_path = core._validate_mcp_scan_path(
                    raw_target,
                    workspace_root=explicit_ws_root,
                    allow_directory=True,
                )
            model = _validate_raptor_option(args.get("model") or "", "model") or RAPTOR_DEFAULT_MODEL
            timeout_sec = _parse_strict_int(args, "timeout_sec", 900, min_val=1, max_val=86400)
            return core.raptor.run_analyze_sarif(
                sarif_path=sarif_path,
                target_path=target_path,
                model=model,
                timeout_sec=timeout_sec,
            )

        if name == "raptor_binary":
            raw_bin = args.get("binary_path")
            if not isinstance(raw_bin, str) or not raw_bin.strip():
                raise ValueError("Parameter 'binary_path' is required and must be a non-empty string.")
            explicit_ws_root = core._resolve_mcp_workspace_root(args)
            binary_path = core._validate_mcp_scan_path(
                raw_bin,
                workspace_root=explicit_ws_root,
                allow_directory=False,
            )
            timeout_sec = _parse_strict_int(args, "timeout_sec", 600, min_val=1, max_val=86400)
            return core.raptor.run_binary_investigate(
                binary_path=binary_path,
                timeout_sec=timeout_sec,
            )

        if name == "raptor_list_findings":
            max_i = _parse_strict_int(args, "max_items", 50, min_val=1, max_val=10000)
            findings = core.raptor.list_all_findings(max_items=max_i)
            return core._attach_formal_papers(
                {
                    "total_findings": len(findings),
                    "findings": findings,
                    "credit": {
                        "framework": RAPTOR_PROJECT_TITLE,
                        "authors": RAPTOR_AUTHORS,
                        "url": RAPTOR_REPO_URL,
                    },
                },
                tool_name="raptor_list_findings",
            )

        raise ValueError(f"Unknown tool: {name}")


def serve_stdio(argv: Optional[List[str]] = None) -> None:
    """Runs the dedicated RAPTOR MCP Server over line-delimited JSON-RPC 2.0 stdio."""
    parser = argparse.ArgumentParser(description="RAPTOR Security Stdio MCP Server")
    parser.add_argument("--db", default="terminator.db", help="Path to terminator.db")
    parsed_args, _unknown = parser.parse_known_args(argv)

    real_stdout = sys.stdout
    if hasattr(real_stdout, "reconfigure"):
        real_stdout.reconfigure(encoding="utf-8")
    if hasattr(sys.stdin, "reconfigure"):
        sys.stdin.reconfigure(encoding="utf-8")

    server = RaptorMCPServer(db_path=parsed_args.db)
    with _suppress_stdout_to_stderr():
        for line in sys.stdin:
            stripped = line.strip()
            if not stripped:
                continue
            try:
                req = json.loads(stripped)
                resp = server.handle_request(req)
            except Exception as exc:  # noqa: BLE001
                resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}
            if resp:
                real_stdout.write(json.dumps(resp) + "\n")
                real_stdout.flush()


if __name__ == "__main__":
    serve_stdio()
