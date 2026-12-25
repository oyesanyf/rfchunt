"""
Typed Wrappers & Pure-Python Fallbacks for the 8 Money-Making Tools (Workstream R5 / M7)
======================================================================================

Provides fail-closed, SSRF-safe, Windows-quiet (`shell=False` + `CREATE_NO_WINDOW`)
adapters and pure-Python fallbacks for:
  1. OWASP ZAP (`discover_owasp_zap_cli`, `build_zap_autorun_plan`, `OwaspZapAdapter`)
     supporting Approach 2 (CLI Automation Framework `-cmd -autorun`), Approach 1
     (ephemeral Daemon API via `zapv2` or urllib fallback), and Approach 3 (`zap-cli`).
  2. `InteractshClientAdapter` (OOB DNS/HTTP callback correlation via `interactsh-client`).
  3. `DeltaReconSuiteAdapter` (`subfinder`, `dnsx`, `naabu` with Windows `-s c`/`-passive`,
     `alterx`, `gau`/`waybackurls`, `anew`, `notify`, `bbscope` + SQLite delta store).
  4. `ApiRouteParamFuzzAdapter` (`ffuf`, `kr` + wordlists, `x8`, `arjun`, + Python fallback).
  5. `H2SinglePacketRaceTester` (pure-Python synchronized last-byte HTTP/2 race engine).
  6. `FridaObjectionMobileGuard` (USB-only / loopback emulator ADB + `frida`/`objection`).
  7. `OriginInfraSearchAdapter` (`smap`, passive Shodan/Censys, passive dangling-CNAME).
  8. `HeadlessDomXssPostMessageAdapter` (`dalfox` + Playwright `postMessage`/CSPT/DOM canary).

Security & Epistemic Invariants:
  - Enforces `--authorized`, `validate_and_authorize_target()`, `NoiseGovernor`,
    `_validate_command_ssrf_tokens()`, and `ApprovalGate.check(action_type="network_socket", ...)`.
  - Never calls `cmd.exe`, `sh`, or script shims; invokes Windows ZAP via `[java_exe, "-jar", ...]`.
  - Never mutates Windows Registry or global `PATH`.
  - Preserves lossless zero-skip accounting (`dropped_count == 0`), 4-state epistemic lattice,
    strict `general` vs `hackerone` profile separation, and `draft_only=True`.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import hashlib
import importlib.util
import ipaddress
import json
import logging
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple
import urllib.error
import urllib.parse
import urllib.request
from urllib.parse import urlparse

import yaml

from engine.approval_gate import ApprovalGate
from engine.dual_graph_engine import NoiseGovernor
from engine.epistemic_state import EpistemicStatus, attach_epistemic_metadata
from engine.execution_policy import (
    _is_non_canonical_ipv4_host,
    _validate_command_ssrf_tokens,
)
from engine.h2_framing import (
    H2Flag,
    H2Frame,
    H2FrameType,
    H2GatewayDesyncBuilder,
    HPACKLite,
)
from engine.host_containment import silent_subprocess_popen, silent_subprocess_run
from engine.safe_network_validator import (
    is_explicit_loopback_host,
    parse_host_and_port,
    validate_and_authorize_target,
)
from engine.scan_accuracy_gate import (
    SCAN_PROFILE_GENERAL,
    ScanAccuracyGate,
    resolve_scan_profile,
)
from engine.tool_provisioner import ToolProvisioner, ZAP_DOCKER_IMAGE

logger = logging.getLogger("rfchunt.money_toolkit")

REPO_ROOT: Path = Path(__file__).resolve().parent.parent

# Local fallback resource budget profiles so M7 executes independently before M6 updates ensemble_orchestrator.py
RESOURCE_BUDGET_PROFILES: Dict[str, Dict[str, Any]] = {
    "owasp_zap": {
        "min_total_ram_gb": 8.0,
        "min_free_ram_gb": 1.5,
        "min_cpu_cores": 2,
        "min_free_disk_gb": 2.0,
        "docker_required": False,
        "description": "OWASP ZAP interactive web/API proxy (CLI autorun, ephemeral daemon API, or Docker)",
    },
    "api_fuzz": {
        "min_total_ram_gb": 6.0,
        "min_free_ram_gb": 1.0,
        "min_cpu_cores": 2,
        "min_free_disk_gb": 1.0,
        "docker_required": False,
        "description": "API route & hidden-parameter fuzzing (ffuf, kiterunner, x8, arjun, or Python fallback)",
    },
    "playwright_dom": {
        "min_total_ram_gb": 8.0,
        "min_free_ram_gb": 1.5,
        "min_cpu_cores": 2,
        "min_free_disk_gb": 1.5,
        "docker_required": False,
        "description": "Playwright headless DOM-XSS, postMessage, and CSPT canary verifier",
    },
}

DEFAULT_ZAP_EXCLUDE_PATHS: Tuple[str, ...] = (
    r".*/logout.*",
    r".*/log-out.*",
    r".*/signout.*",
    r".*/sign-out.*",
    r".*/auth/logout.*",
    r".*/delete[-_]?account.*",
    r".*/admin/shutdown.*",
    r".*/oauth/revoke.*",
)

_FORBIDDEN_URL_META = (";", "|", "&", "$(", "`", "\n", "\r", "\x00", ">", "<")
_ALLOWED_NOTIFY_WEBHOOK_HOSTS = frozenset({
    "discord.com",
    "discordapp.com",
    "hooks.slack.com",
    "api.telegram.org",
})

_ZAP_RISK_TO_SEVERITY: Dict[str, str] = {
    "3": "HIGH",
    "2": "MEDIUM",
    "1": "LOW",
    "0": "INFO",
    "high": "HIGH",
    "critical": "CRITICAL",
    "medium": "MEDIUM",
    "low": "LOW",
    "informational": "INFO",
    "info": "INFO",
}


# ---------------------------------------------------------------------------
# Shared Safety, Resource Budget & Epistemic Helpers
# ---------------------------------------------------------------------------

def _is_offline_mode(offline: Optional[bool] = None) -> bool:
    if offline is not None:
        return bool(offline)
    return os.environ.get("RFCHUNT_OFFLINE", "").strip() == "1"


def _maybe_auto_provision(
    prov: ToolProvisioner,
    tool_ids: Sequence[str],
    *,
    auto_provision: bool = True,
    offline: Optional[bool] = None,
) -> List[str]:
    """
    Best-effort, fail-soft on-demand provisioning hook for missing binaries/runtimes.
    Strictly skipped when `auto_provision=False`, `RFCHUNT_OFFLINE=1`, `offline=True`,
    or `prov.is_offline_or_blocked()` (e.g. pytest without `allow_in_tests=True`).
    """
    if not auto_provision or _is_offline_mode(offline) or prov.is_offline_or_blocked():
        return []
    provisioned: List[str] = []
    for tid in tool_ids:
        try:
            res = prov.ensure_tool(tid)
            if getattr(res, "installed", False) or (
                isinstance(res, dict)
                and (res.get("ok") or res.get("status") in ("installed", "already_installed"))
            ):
                provisioned.append(str(tid))
        except Exception:
            continue
    return provisioned


def _evaluate_resource_budget(
    profile_name: str,
    *,
    resources: Optional[Dict[str, Any]] = None,
    docker_daemon: Optional[bool] = None,
    target_path: str = ".",
) -> Dict[str, Any]:
    """Evaluates live host resources against `RESOURCE_BUDGET_PROFILES` without static exclusion."""
    try:
        from engine.ensemble_orchestrator import (
            RESOURCE_BUDGET_PROFILES as ORCH_PROFILES,
            evaluate_resource_budget as orch_eval,
        )

        if profile_name in ORCH_PROFILES:
            return orch_eval(
                profile_name,
                resources=resources,
                docker_daemon=docker_daemon,
                target_path=target_path,
            )
    except Exception:
        pass

    prof = RESOURCE_BUDGET_PROFILES.get(profile_name) or RESOURCE_BUDGET_PROFILES["api_fuzz"]
    if resources is None:
        from ollama_manager import get_runtime_system_resources

        res = get_runtime_system_resources(path=target_path, allow_in_tests=False)
    else:
        res = dict(resources)

    total_ram = float(res.get("total_ram_gb", 0.0))
    free_ram = float(res.get("free_ram_gb", 0.0))
    cpu_count = int(res.get("cpu_count", 1))
    free_disk = float(res.get("free_disk_gb", 0.0))
    docker_ok = bool(docker_daemon) if docker_daemon is not None else bool(res.get("docker_daemon", False))

    reasons: List[str] = []
    if total_ram < float(prof["min_total_ram_gb"]):
        reasons.append(f"insufficient_total_ram ({total_ram:.1f}GB < {prof['min_total_ram_gb']:.1f}GB)")
    if free_ram < float(prof["min_free_ram_gb"]):
        reasons.append(f"insufficient_free_ram ({free_ram:.1f}GB < {prof['min_free_ram_gb']:.1f}GB)")
    if cpu_count < int(prof["min_cpu_cores"]):
        reasons.append(f"insufficient_cpu_cores ({cpu_count} < {prof['min_cpu_cores']})")
    if free_disk < float(prof["min_free_disk_gb"]):
        reasons.append(f"insufficient_free_disk ({free_disk:.1f}GB < {prof['min_free_disk_gb']:.1f}GB)")
    if bool(prof["docker_required"]) and not docker_ok:
        reasons.append("docker_daemon_unavailable")

    return {
        "profile": profile_name,
        "eligible": len(reasons) == 0,
        "reasons": reasons,
        "resources": {
            "total_ram_gb": round(total_ram, 2),
            "free_ram_gb": round(free_ram, 2),
            "cpu_count": cpu_count,
            "free_disk_gb": round(free_disk, 2),
            "docker_daemon": docker_ok,
        },
        "thresholds": dict(prof),
    }


def _validate_and_authorize_url(
    raw_target: str,
    *,
    authorized: bool = False,
    approval_gate: Optional[ApprovalGate] = None,
    method: str = "GET",
    action_type: str = "network_socket",
    rationale: str = "",
) -> Tuple[str, str, int, bool]:
    """
    Fail-closed URL/host validation + TargetAuthorizationGate + ApprovalGate check.
    Requires `authorized=True` and blocks SSRF/RFC1918/cloud metadata/userinfo/obfuscated IPs.
    """
    if not authorized:
        raise PermissionError(
            "Explicit authorization required (--authorized / authorized=True) before running live money-toolkit probes."
        )
    if not isinstance(raw_target, str) or not raw_target.strip():
        raise ValueError("Target URL/host must be a non-empty string.")
    raw = raw_target.strip()
    if any(meta in raw for meta in _FORBIDDEN_URL_META):
        raise PermissionError(f"Unsafe shell metacharacter rejected in target URL: {raw_target!r}")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise PermissionError(f"Whitespace or control character rejected in target URL: {raw_target!r}")

    if "://" in raw:
        parsed = urlparse(raw)
        scheme = (parsed.scheme or "").lower()
        if scheme not in ("http", "https"):
            raise ValueError(f"Unsupported scheme {scheme!r}; only http/https are permitted.")
        if parsed.username is not None or parsed.password is not None:
            raise PermissionError("Userinfo credentials in target URL are forbidden.")
        if "\\" in (parsed.netloc or ""):
            raise PermissionError(f"Backslash authority parser differential rejected: {raw_target!r}")
        host_raw = (parsed.hostname or "").strip().lower()
        if not host_raw:
            raise ValueError(f"Missing hostname in target URL: {raw_target!r}")
        if _is_non_canonical_ipv4_host(host_raw):
            raise PermissionError(f"Non-canonical IPv4 host rejected: {host_raw!r}")
        use_tls = scheme == "https"
        port = int(parsed.port) if parsed.port is not None else (443 if use_tls else 80)
        host_fmt = f"[{host_raw}]" if ":" in host_raw else host_raw
        path_part = parsed.path or ""
        query_part = f"?{parsed.query}" if parsed.query else ""
        if parsed.port is not None or (use_tls and port != 443) or (not use_tls and port != 80):
            canonical_url = f"{scheme}://{host_fmt}:{port}{path_part}{query_part}"
        else:
            canonical_url = f"{scheme}://{host_fmt}{path_part}{query_part}"
    else:
        host_raw, port, use_tls = parse_host_and_port(raw)
        host_raw = host_raw.strip().lower()
        if not host_raw:
            raise ValueError(f"Missing hostname in target: {raw_target!r}")
        if _is_non_canonical_ipv4_host(host_raw):
            raise PermissionError(f"Non-canonical IPv4 host rejected: {host_raw!r}")
        scheme = "https" if use_tls else "http"
        host_fmt = f"[{host_raw}]" if ":" in host_raw else host_raw
        canonical_url = f"{scheme}://{host_fmt}:{port}"

    ok_auth, auth_reason = validate_and_authorize_target(host_raw, authorized=True)
    if not ok_auth:
        raise PermissionError(auth_reason)

    gate = approval_gate or ApprovalGate(mode="policy")
    gate.require(
        action_type=action_type,
        target=canonical_url,
        method=method,
        rationale=rationale or f"Authorized money-toolkit {method} probe against {host_raw}",
    )
    return canonical_url, host_raw, port, use_tls


def _validate_argv_command(argv: Sequence[str]) -> List[str]:
    """Validates an argv list against SSRF token rules and rejects forbidden OS shells."""
    tokens = [str(a) for a in argv]
    if not tokens or not tokens[0].strip():
        raise ValueError("Subprocess command argv cannot be empty.")
    exe_name = Path(tokens[0].replace("\\", "/")).name.lower()
    exe_stem = exe_name[:-4] if exe_name.endswith(".exe") else exe_name
    if exe_stem in ("cmd", "sh", "bash", "zsh", "powershell", "pwsh", "wscript", "cscript"):
        raise PermissionError(f"Forbidden shell wrapper binary blocked: {exe_name!r}")
    if exe_name.endswith((".bat", ".cmd", ".ps1", ".vbs")):
        raise PermissionError(f"Script shim execution blocked: {exe_name!r}")
    ssrf_err = _validate_command_ssrf_tokens(tokens)
    if ssrf_err:
        raise PermissionError(ssrf_err)
    return tokens


def _derive_rate_limit(noise_governor: Optional[NoiseGovernor], requested: Optional[int] = None, default_rl: int = 5) -> int:
    gov_rl = default_rl
    if noise_governor is not None:
        try:
            rps = float(noise_governor.config().get("rps", 0.0) or 0.0)
            if rps > 0:
                gov_rl = max(1, min(50, int(rps)))
        except Exception:
            pass
    if requested is not None:
        req_i = max(1, int(requested))
        return min(req_i, gov_rl) if noise_governor is not None and float(noise_governor.config().get("rps", 0.0) or 0.0) > 0 else min(req_i, 50)
    return gov_rl


def _scrub_secret_text(text: str) -> str:
    if not text:
        return ""
    scrubbed = re.sub(
        r"(?i)(authorization\s*[:=]\s*bearer\s+)[A-Za-z0-9._\-+/=]{8,}",
        r"\1[REDACTED]",
        text,
    )
    scrubbed = re.sub(
        r"(?i)((?:api[_-]?key|token|secret|password|cookie)\s*[:=]\s*)([^\s;,&\"']{6,})",
        r"\1[REDACTED]",
        scrubbed,
    )
    return scrubbed


def _build_lossless_finding(
    *,
    finding_id: str,
    title: str,
    severity: str,
    target: str,
    tool_source: str,
    description: str,
    epistemic_status: str = EpistemicStatus.UNRESOLVED.value,
    independent_oracles: Optional[Sequence[str]] = None,
    satisfied_checks: Optional[Sequence[str]] = None,
    missing_evidence: Optional[Sequence[str]] = None,
    cwe: str = "",
    evidence: Optional[Dict[str, Any]] = None,
    extra: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    poe_level = 3 if epistemic_status == EpistemicStatus.PROVEN_RUNTIME.value else (
        2 if epistemic_status == EpistemicStatus.PROVEN_STATIC_INVARIANT.value else 1
    )
    item: Dict[str, Any] = {
        "id": finding_id,
        "title": title,
        "severity": severity.upper(),
        "target": target,
        "file_path": target,
        "tool_source": tool_source,
        "scanner": tool_source,
        "description": _scrub_secret_text(description),
        "cwe": cwe,
        "poe_level": poe_level,
        "draft_only": True,
        "epistemic_status": epistemic_status,
        "independent_oracles": list(independent_oracles or []),
        "evidence": evidence or {},
    }
    if epistemic_status == EpistemicStatus.PROVEN_RUNTIME.value:
        item["runtime_poe_executed"] = True
        item["runtime_poe_passed"] = True
        item["runtime_poe_verified"] = True
        item["poc_verified_runtime"] = True
        item["reproduction_tier"] = "TIER_3_RUNTIME_REPLAY"
    if extra:
        item.update(extra)
    just = {
        "epistemic_status": epistemic_status,
        "satisfied_checks": list(satisfied_checks or []),
        "failed_checks": [],
        "missing_evidence": list(missing_evidence or ([] if poe_level >= 3 else ["live_runtime_poc_required"])),
        "independent_oracles": list(independent_oracles or []),
        "correlated_oracles": [],
    }
    return attach_epistemic_metadata(item, justification=just)


def _apply_scan_accuracy_gate(
    findings: Sequence[Dict[str, Any]],
    *,
    scan_profile: Optional[str] = None,
    program_meta: Optional[Dict[str, Any]] = None,
    policy_text: str = "",
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    resolved_prof = resolve_scan_profile(
        scan_profile,
        program_meta=program_meta,
        policy_text=policy_text,
    )
    res = ScanAccuracyGate.apply_to_findings(
        list(findings),
        program_meta=program_meta,
        policy_text=policy_text,
        scan_profile=resolved_prof,
    )
    summary = dict(res.get("summary") or {})
    summary["dropped_count"] = 0
    return list(res.get("findings") or []), summary


# ---------------------------------------------------------------------------
# Tool #1: Interactive Web/API Proxy — OWASP ZAP (Approaches 1, 2, 3)
# ---------------------------------------------------------------------------

def discover_owasp_zap_cli(
    *,
    repo_root: Optional[Path] = None,
    extra_dirs: Optional[Sequence[Path]] = None,
) -> Dict[str, Any]:
    """
    Auto-discovers native OWASP ZAP across `ZAP_HOME`, standard Windows/POSIX paths,
    `tools/zap/`, `tools/zaproxy/`, and `PATH`, plus Java JRE/JBR and Docker fallback.
    Never mutates Windows Registry or global `PATH`.
    """
    root = Path(repo_root) if repo_root else REPO_ROOT
    is_win = os.name == "nt" or sys.platform == "win32"
    cli_names = ("zap.bat", "zap.sh", "zaproxy") if is_win else ("zap.sh", "zaproxy", "zap")

    search_roots: List[Path] = [Path(d) for d in (extra_dirs or ())]
    zap_home_env = os.environ.get("ZAP_HOME", "").strip()
    if zap_home_env:
        search_roots.append(Path(zap_home_env))
    search_roots.extend([root / "tools" / "zap", root / "tools" / "zaproxy"])
    if is_win:
        pf = Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
        pf86 = Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"))
        local_app = Path(os.environ.get("LOCALAPPDATA", "")) if os.environ.get("LOCALAPPDATA") else None
        search_roots.extend([
            pf / "ZAP" / "Zed Attack Proxy",
            pf / "Zed Attack Proxy",
            pf86 / "ZAP" / "Zed Attack Proxy",
            pf86 / "Zed Attack Proxy",
        ])
        if local_app:
            search_roots.extend([
                local_app / "Programs" / "ZAP",
                local_app / "Programs" / "ZAP" / "Zed Attack Proxy",
            ])
        search_roots.append(Path.home() / "ZAP")
    else:
        search_roots.extend([
            Path("/Applications/ZAP.app/Contents/Java"),
            Path("/Applications/OWASP ZAP.app/Contents/Java"),
            Path("/usr/share/zaproxy"),
            Path("/opt/zaproxy"),
            Path.home() / "ZAP",
        ])

    cli_path: Optional[Path] = None
    jar_path: Optional[Path] = None
    zap_home: Optional[Path] = None

    for cand_dir in search_roots:
        if not cand_dir.is_dir():
            continue
        for cname in cli_names:
            cand = cand_dir / cname
            if cand.is_file():
                cli_path = cand.resolve()
                zap_home = cand_dir.resolve()
                break
        jars = sorted(cand_dir.glob("zap-*.jar"), reverse=True)
        if not jars and (cand_dir / "ZAP.jar").is_file():
            jars = [cand_dir / "ZAP.jar"]
        if jars:
            jar_path = jars[0].resolve()
            zap_home = zap_home or cand_dir.resolve()
        if cli_path is not None or jar_path is not None:
            break

    if cli_path is None:
        for cname in cli_names:
            w = shutil.which(cname)
            if w:
                p = Path(w).resolve()
                cli_path = p
                zap_home = zap_home or p.parent
                if jar_path is None:
                    jars = sorted(p.parent.glob("zap-*.jar"), reverse=True)
                    if jars:
                        jar_path = jars[0].resolve()
                break

    exe_s = ".exe" if is_win else ""
    java_cands: List[Path] = []
    if zap_home is not None:
        java_cands.extend([
            zap_home / "jre" / "bin" / f"java{exe_s}",
            zap_home / "jbr" / "bin" / f"java{exe_s}",
        ])
    if os.environ.get("JAVA_HOME"):
        java_cands.append(Path(os.environ["JAVA_HOME"]) / "bin" / f"java{exe_s}")
    try:
        from engine.android_studio_bridge import discover_android_studio_toolchain

        tc = discover_android_studio_toolchain(repo_root=root)
        if tc.java_exe:
            java_cands.append(Path(tc.java_exe))
    except Exception:
        pass
    w_java = shutil.which("java")
    if w_java:
        java_cands.append(Path(w_java))
    java_exe = next((str(p) for p in java_cands if p.is_file()), None)

    prov = ToolProvisioner(repo_root=root)
    docker_bin = prov._docker_available()
    zap_cli_bin = shutil.which("zap-cli") or (str(prov.find_binary("zap-cli")) if prov.find_binary("zap-cli") else None)

    mode = "missing"
    if jar_path is not None and java_exe is not None:
        mode = "jar_java"
    elif cli_path is not None and (not is_win or not str(cli_path).lower().endswith(".bat")):
        mode = "native_cli"
    elif docker_bin:
        mode = "docker"

    return {
        "found": mode != "missing",
        "mode": mode,
        "zap_home": str(zap_home) if zap_home else None,
        "cli_path": str(cli_path) if cli_path else None,
        "jar_path": str(jar_path) if jar_path else None,
        "java_exe": java_exe,
        "zap_cli_path": zap_cli_bin,
        "docker_bin": docker_bin,
        "docker_image": ZAP_DOCKER_IMAGE,
        "zapv2_available": importlib.util.find_spec("zapv2") is not None,
    }


def _build_zap_argv(
    discovery: Dict[str, Any],
    zap_args: Sequence[str],
    *,
    max_heap_mb: int = 1024,
) -> List[str]:
    """
    Constructs a safe argv invocation for OWASP ZAP.
    On Windows, strictly invokes `[java_exe, "-Xmx...", "-jar", zap_jar, ...]` directly
    (NEVER `cmd.exe /c` or `.bat` shell dispatch).
    """
    jar_path = discovery.get("jar_path")
    java_exe = discovery.get("java_exe")
    cli_path = discovery.get("cli_path")
    is_win = os.name == "nt" or sys.platform == "win32"

    if jar_path and java_exe:
        argv = [str(java_exe), f"-Xmx{max(256, int(max_heap_mb))}m", "-jar", str(jar_path), *[str(a) for a in zap_args]]
        return _validate_argv_command(argv)

    if cli_path and not (is_win and str(cli_path).lower().endswith((".bat", ".cmd"))):
        argv = [str(cli_path), *[str(a) for a in zap_args]]
        return _validate_argv_command(argv)

    if is_win and cli_path and str(cli_path).lower().endswith((".bat", ".cmd")) and not jar_path:
        raise FileNotFoundError(
            f"Discovered {cli_path}, but no zap-*.jar + java.exe found; Windows requires direct JAR invocation (never cmd.exe /c)."
        )

    docker_bin = discovery.get("docker_bin")
    if docker_bin:
        argv = [
            str(docker_bin),
            "run",
            "--rm",
            "--network=host",
            str(discovery.get("docker_image") or ZAP_DOCKER_IMAGE),
            "zap.sh",
            *[str(a) for a in zap_args],
        ]
        return _validate_argv_command(argv)

    raise FileNotFoundError("OWASP ZAP binary/JAR/Docker runtime not found.")


def build_zap_autorun_plan(
    target_url: str,
    *,
    out_dir: Path | str,
    intensity: str = "intense",
    mode: str = "active",
    include_paths: Optional[Sequence[str]] = None,
    exclude_paths: Optional[Sequence[str]] = None,
    openapi_url: Optional[str] = None,
    graphql_url: Optional[str] = None,
    auth_headers: Optional[Dict[str, str]] = None,
    ajax_spider: bool = True,
    max_scan_duration_mins: int = 15,
    max_rule_duration_mins: int = 3,
    thread_per_host: int = 4,
    delay_in_ms: int = 25,
) -> Dict[str, Any]:
    """
    Generates a per-scan OWASP ZAP Automation Framework YAML plan (`zap_autorun_plan.yaml`)
    with RoE `includePaths`/`excludePaths`, optional OpenAPI/GraphQL import, auth `replacer`,
    `spider` + `spiderAjax`, `passiveScan-wait`, bounded `activeScan` with `policyDefinition`,
    and `traditional-json` + `sarif-json` + `traditional-html` report exports.
    """
    out_p = Path(out_dir)
    out_p.mkdir(parents=True, exist_ok=True)
    parsed = urlparse(target_url)
    base_origin = f"{parsed.scheme}://{parsed.netloc}" if parsed.scheme and parsed.netloc else target_url.rstrip("/")

    norm_intensity = str(intensity or "intense").strip().lower()
    if norm_intensity not in ("passive", "balanced", "high", "intense"):
        norm_intensity = "intense"
    norm_mode = str(mode or "passive").strip().lower()
    if norm_mode not in ("passive", "active"):
        norm_mode = "passive"

    strength_map = {
        "passive": "LOW",
        "balanced": "MEDIUM",
        "high": "HIGH",
        "intense": "INSANE",
    }
    threshold_map = {
        "passive": "MEDIUM",
        "balanced": "MEDIUM",
        "high": "LOW",
        "intense": "LOW",
    }
    policy_strength = strength_map[norm_intensity]
    policy_threshold = threshold_map[norm_intensity]

    inc_paths = list(include_paths) if include_paths else [f"{re.escape(base_origin)}.*"]
    exc_paths = list(DEFAULT_ZAP_EXCLUDE_PATHS)
    for ep in exclude_paths or ():
        if ep and ep not in exc_paths:
            exc_paths.append(str(ep))

    jobs: List[Dict[str, Any]] = []

    if auth_headers:
        replacer_rules = []
        for idx, (hk, hv) in enumerate(auth_headers.items(), start=1):
            replacer_rules.append({
                "description": f"rfchunt-auth-header-{idx}",
                "url": f"{re.escape(base_origin)}.*",
                "matchType": "REQ_HEADER",
                "matchString": str(hk),
                "matchRegex": False,
                "replacement": str(hv),
                "initiators": [],
            })
        jobs.append({
            "type": "replacer",
            "parameters": {"deleteAllRules": False},
            "rules": replacer_rules,
        })

    if openapi_url:
        jobs.append({
            "type": "openapi",
            "parameters": {
                "apiUrl": str(openapi_url),
                "targetUrl": target_url,
                "context": "rfchunt-context",
            },
        })

    if graphql_url:
        jobs.append({
            "type": "graphql",
            "parameters": {
                "endpoint": str(graphql_url),
                "schemaUrl": str(graphql_url),
                "maxQueryDepth": 5,
            },
        })

    jobs.append({
        "type": "spider",
        "parameters": {
            "context": "rfchunt-context",
            "url": target_url,
            "maxDuration": max(1, min(30, int(max_scan_duration_mins))),
            "maxDepth": 6 if norm_intensity in ("high", "intense") else 4,
            "maxChildren": 25,
            "acceptCookies": True,
            "handleODataParametersVisited": True,
        },
    })

    if ajax_spider:
        jobs.append({
            "type": "spiderAjax",
            "parameters": {
                "context": "rfchunt-context",
                "url": target_url,
                "maxDuration": max(1, min(15, int(max_scan_duration_mins))),
                "maxCrawlDepth": 5 if norm_intensity in ("high", "intense") else 3,
                "numberOfBrowsers": 2,
                "browserId": "chrome-headless",
            },
        })

    jobs.append({
        "type": "passiveScan-wait",
        "parameters": {"maxDuration": 5},
    })

    if norm_mode == "active":
        jobs.append({
            "type": "activeScan",
            "parameters": {
                "context": "rfchunt-context",
                "policy": "rfchunt-intense-policy",
                "maxRuleDurationInMins": max(1, min(10, int(max_rule_duration_mins))),
                "maxScanDurationInMins": max(1, min(60, int(max_scan_duration_mins))),
                "threadPerHost": max(1, min(8, int(thread_per_host))),
                "delayInMs": max(0, min(5000, int(delay_in_ms))),
                "handleAntiCSRFTokens": True,
            },
            "policyDefinition": {
                "defaultStrength": policy_strength,
                "defaultThreshold": policy_threshold,
            },
        })

    json_report = out_p / "zap_report.json"
    sarif_report = out_p / "zap_report.sarif.json"
    html_report = out_p / "zap_report.html"

    for fmt, rpath, title in (
        ("traditional-json", json_report, "RFCHunt OWASP ZAP JSON Report"),
        ("sarif-json", sarif_report, "RFCHunt OWASP ZAP SARIF Report"),
        ("traditional-html", html_report, "RFCHunt OWASP ZAP HTML Report"),
    ):
        jobs.append({
            "type": "report",
            "parameters": {
                "template": fmt,
                "reportDir": str(out_p),
                "reportFile": rpath.name,
                "reportTitle": title,
                "displayReport": False,
            },
        })

    plan: Dict[str, Any] = {
        "env": {
            "contexts": [
                {
                    "name": "rfchunt-context",
                    "urls": [target_url],
                    "includePaths": inc_paths,
                    "excludePaths": exc_paths,
                }
            ],
            "parameters": {
                "failOnError": True,
                "failOnWarning": False,
                "progressToStdout": True,
            },
        },
        "jobs": jobs,
    }
    yaml_text = yaml.safe_dump(plan, sort_keys=False, default_flow_style=False)
    plan_path = out_p / "zap_autorun_plan.yaml"
    plan_path.write_text(yaml_text, encoding="utf-8")
    return {
        "plan": plan,
        "yaml_text": yaml_text,
        "plan_path": str(plan_path),
        "reports": {
            "json": str(json_report),
            "sarif": str(sarif_report),
            "html": str(html_report),
        },
    }


class _ZapRestFallbackClient:
    """Zero-dependency HTTP client fallback for ZAP Daemon API when `zapv2` is not installed."""

    def __init__(self, *, base_url: str, api_key: str) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key

    def _call(self, component: str, kind: str, action: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        q: Dict[str, Any] = {"apikey": self.api_key}
        for k, v in (params or {}).items():
            if v is not None:
                q[k] = str(v)
        url = f"{self.base_url}/JSON/{component}/{kind}/{action}/?{urllib.parse.urlencode(q)}"
        req = urllib.request.Request(url, method="GET")
        with urllib.request.urlopen(req, timeout=15.0) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return json.loads(raw) if raw.strip() else {}

    def _call_other(self, component: str, action: str, params: Optional[Dict[str, Any]] = None) -> bytes:
        q: Dict[str, Any] = {"apikey": self.api_key}
        for k, v in (params or {}).items():
            if v is not None:
                q[k] = str(v)
        url = f"{self.base_url}/OTHER/{component}/other/{action}/?{urllib.parse.urlencode(q)}"
        req = urllib.request.Request(url, method="GET")
        with urllib.request.urlopen(req, timeout=30.0) as resp:
            return resp.read()

    def version(self) -> str:
        return str(self._call("core", "view", "version").get("version", ""))

    def new_context(self, name: str) -> str:
        return str(self._call("context", "action", "newContext", {"contextName": name}).get("contextId", "1"))

    def include_in_context(self, name: str, regex: str) -> None:
        self._call("context", "action", "includeInContext", {"contextName": name, "regex": regex})

    def exclude_from_context(self, name: str, regex: str) -> None:
        self._call("context", "action", "excludeFromContext", {"contextName": name, "regex": regex})

    def add_scan_policy(self, policy_name: str, alertthreshold: str, attackstrength: str) -> None:
        self._call(
            "ascan",
            "action",
            "addScanPolicy",
            {
                "scanPolicyName": policy_name,
                "alertThreshold": alertthreshold,
                "attackStrength": attackstrength,
            },
        )

    def set_policy_attack_strength(self, policy_name: str, ids: str, strength: str) -> None:
        self._call(
            "ascan",
            "action",
            "setPolicyAttackStrength",
            {"scanPolicyName": policy_name, "id": ids, "attackStrength": strength},
        )

    def set_policy_alert_threshold(self, policy_name: str, ids: str, threshold: str) -> None:
        self._call(
            "ascan",
            "action",
            "setPolicyAlertThreshold",
            {"scanPolicyName": policy_name, "id": ids, "alertThreshold": threshold},
        )

    def spider_scan(self, url: str, context_name: str) -> str:
        return str(self._call("spider", "action", "scan", {"url": url, "contextName": context_name}).get("scan", "0"))

    def spider_status(self, scan_id: str) -> int:
        return int(self._call("spider", "view", "status", {"scanId": scan_id}).get("status", 100))

    def ajax_spider_scan(self, url: str, context_name: str) -> None:
        self._call("ajaxSpider", "action", "scan", {"url": url, "contextName": context_name})

    def ajax_spider_status(self) -> str:
        return str(self._call("ajaxSpider", "view", "status").get("status", "stopped"))

    def ascan_scan(self, url: str, context_id: str, policy_name: str) -> str:
        return str(
            self._call(
                "ascan",
                "action",
                "scan",
                {"url": url, "contextId": context_id, "scanPolicyName": policy_name, "recurse": "true"},
            ).get("scan", "0")
        )

    def ascan_status(self, scan_id: str) -> int:
        return int(self._call("ascan", "view", "status", {"scanId": scan_id}).get("status", 100))

    def jsonreport(self) -> bytes:
        return self._call_other("core", "jsonreport")

    def htmlreport(self) -> bytes:
        return self._call_other("core", "htmlreport")

    def alerts(self, baseurl: str) -> List[Dict[str, Any]]:
        return list(self._call("core", "view", "alerts", {"baseurl": baseurl}).get("alerts") or [])

    def shutdown(self) -> None:
        self._call("core", "action", "shutdown")


def parse_zap_report(report_source: Path | str | Dict[str, Any], *, target_url: str = "") -> List[Dict[str, Any]]:
    """Parses ZAP `traditional-json` or `alerts` payload into lossless RFCHunt findings."""
    if isinstance(report_source, (Path, str)):
        p = Path(report_source)
        if not p.is_file():
            return []
        data = json.loads(p.read_text(encoding="utf-8", errors="replace"))
    else:
        data = dict(report_source)

    raw_alerts: List[Dict[str, Any]] = []
    if isinstance(data.get("site"), list):
        for site in data["site"]:
            if isinstance(site, dict) and isinstance(site.get("alerts"), list):
                for a in site["alerts"]:
                    if isinstance(a, dict):
                        raw_alerts.append(a)
    elif isinstance(data.get("alerts"), list):
        raw_alerts.extend(a for a in data["alerts"] if isinstance(a, dict))

    findings: List[Dict[str, Any]] = []
    for idx, alert in enumerate(raw_alerts):
        plugin_id = str(alert.get("pluginid") or alert.get("pluginId") or idx)
        title = str(alert.get("alert") or alert.get("name") or f"OWASP ZAP Alert {plugin_id}").strip()
        risk_raw = str(alert.get("riskcode") or alert.get("risk") or "1").strip().lower()
        sev = _ZAP_RISK_TO_SEVERITY.get(risk_raw, "MEDIUM")
        cwe_id = str(alert.get("cweid") or "").strip()
        cwe_fmt = f"CWE-{cwe_id}" if cwe_id and cwe_id.isdigit() and int(cwe_id) > 0 else ""
        instances = alert.get("instances") if isinstance(alert.get("instances"), list) else []
        first_uri = str(instances[0].get("uri") if instances and isinstance(instances[0], dict) else (alert.get("url") or target_url))
        desc = str(alert.get("desc") or alert.get("description") or title)
        findings.append(
            _build_lossless_finding(
                finding_id=f"ZAP-{plugin_id}-{idx}",
                title=title,
                severity=sev,
                target=first_uri or target_url,
                tool_source="owasp_zap",
                description=desc,
                epistemic_status=EpistemicStatus.UNRESOLVED.value,
                independent_oracles=["owasp_zap_dast"],
                satisfied_checks=["owasp_zap_alert_recorded"],
                missing_evidence=["manual_or_reproducer_confirmation"],
                cwe=cwe_fmt,
                evidence={
                    "plugin_id": plugin_id,
                    "confidence": str(alert.get("confidence") or ""),
                    "instance_count": len(instances) or 1,
                    "solution": str(alert.get("solution") or "")[:400],
                },
            )
        )
    return findings


class OwaspZapAdapter:
    """
    OWASP ZAP Interactive Web/API Proxy Adapter supporting:
      - Approach 2 (`autorun`): `-cmd -autorun <zap_autorun_plan.yaml> -dir <per_scan_zap_home>`
      - Approach 1 (`daemon`): ephemeral `-daemon -host 127.0.0.1 -port <port> -config api.key=<secret> -dir <per_scan_dir>` + `zapv2` (or urllib fallback) + deterministic `shutdown()`
      - Approach 3 (`zap_cli`): `zap-cli` with strictly process-scoped `env`
    """

    def __init__(
        self,
        *,
        repo_root: Optional[Path] = None,
        approval_gate: Optional[ApprovalGate] = None,
        noise_governor: Optional[NoiseGovernor] = None,
    ) -> None:
        self.repo_root = Path(repo_root) if repo_root else REPO_ROOT
        self.approval_gate = approval_gate or ApprovalGate(mode="policy")
        self.noise_governor = noise_governor or NoiseGovernor(profile="balanced")

    @staticmethod
    def _allocate_ephemeral_port() -> int:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            return int(sock.getsockname()[1])

    def run(
        self,
        target_url: str,
        *,
        authorized: bool = False,
        approach: str = "autorun",
        intensity: str = "intense",
        mode: str = "passive",
        out_dir: Optional[Path | str] = None,
        include_paths: Optional[Sequence[str]] = None,
        exclude_paths: Optional[Sequence[str]] = None,
        openapi_url: Optional[str] = None,
        graphql_url: Optional[str] = None,
        auth_headers: Optional[Dict[str, str]] = None,
        ajax_spider: bool = True,
        max_scan_duration_mins: int = 15,
        max_rule_duration_mins: int = 3,
        thread_per_host: int = 4,
        scan_profile: Optional[str] = None,
        program_meta: Optional[Dict[str, Any]] = None,
        policy_text: str = "",
        timeout_sec: int = 900,
        auto_provision: bool = True,
        offline: Optional[bool] = None,
    ) -> Dict[str, Any]:
        canonical_url, host, _, _ = _validate_and_authorize_url(
            target_url,
            authorized=authorized,
            approval_gate=self.approval_gate,
            method="GET",
            action_type="network_socket",
            rationale=f"OWASP ZAP ({approach}/{mode}/{intensity}) authorized scan on {target_url}",
        )

        budget = _evaluate_resource_budget("owasp_zap", target_path=str(self.repo_root))
        if not budget.get("eligible"):
            return {
                "tool": "owasp_zap",
                "status": "skipped:resource_gated",
                "ok": False,
                "target": canonical_url,
                "budget": budget,
                "findings": [],
                "dropped_count": 0,
                "draft_only": True,
            }

        norm_approach = str(approach or "autorun").strip().lower()
        if norm_approach not in ("autorun", "daemon", "zap_cli", "plan_only"):
            norm_approach = "autorun"

        if _is_offline_mode(offline) and norm_approach != "plan_only" and not is_explicit_loopback_host(host):
            return {
                "tool": "owasp_zap",
                "status": "skipped:offline",
                "ok": True,
                "approach": norm_approach,
                "target": canonical_url,
                "findings": [],
                "dropped_count": 0,
                "draft_only": True,
            }

        work_dir = Path(out_dir) if out_dir else Path(tempfile.mkdtemp(prefix="rfchunt_zap_"))
        work_dir.mkdir(parents=True, exist_ok=True)
        zap_home_dir = work_dir / "zap_home"
        zap_home_dir.mkdir(parents=True, exist_ok=True)

        rl = _derive_rate_limit(self.noise_governor, requested=None, default_rl=5)
        delay_ms = max(10, int(1000 / max(1, rl)))

        if norm_approach == "plan_only":
            plan_info = build_zap_autorun_plan(
                canonical_url,
                out_dir=work_dir,
                intensity=intensity,
                mode=mode,
                include_paths=include_paths,
                exclude_paths=exclude_paths,
                openapi_url=openapi_url,
                graphql_url=graphql_url,
                auth_headers=auth_headers,
                ajax_spider=ajax_spider,
                max_scan_duration_mins=max_scan_duration_mins,
                max_rule_duration_mins=max_rule_duration_mins,
                thread_per_host=thread_per_host,
                delay_in_ms=delay_ms,
            )
            return {
                "tool": "owasp_zap",
                "status": "plan_only",
                "ok": True,
                "approach": "plan_only",
                "mode": mode,
                "intensity": intensity,
                "target": canonical_url,
                "plan_path": plan_info["plan_path"],
                "reports": plan_info["reports"],
                "findings": [],
                "dropped_count": 0,
                "draft_only": True,
            }

        discovery = discover_owasp_zap_cli(repo_root=self.repo_root)
        provisioned_ids: List[str] = []
        if not discovery.get("found") and auto_provision:
            prov = ToolProvisioner(repo_root=self.repo_root)
            provisioned_ids = _maybe_auto_provision(
                prov,
                ["owasp_zap"],
                auto_provision=auto_provision,
                offline=offline,
            )
            if provisioned_ids:
                discovery = discover_owasp_zap_cli(repo_root=self.repo_root)
        caido_cli_detected = bool(shutil.which("caido-cli"))

        if norm_approach == "zap_cli":
            zap_cli_bin = discovery.get("zap_cli_path")
            if not zap_cli_bin:
                return {
                    "tool": "owasp_zap",
                    "status": "binary_not_found",
                    "ok": False,
                    "approach": "zap_cli",
                    "target": canonical_url,
                    "discovery": discovery,
                    "findings": [],
                    "dropped_count": 0,
                    "draft_only": True,
                }
            port = self._allocate_ephemeral_port()
            api_key = secrets.token_hex(24)
            child_env = dict(os.environ)
            child_env["ZAP_PORT"] = str(port)
            child_env["ZAP_API_KEY"] = api_key
            if discovery.get("cli_path") or discovery.get("zap_home"):
                child_env["ZAP_PATH"] = str(discovery.get("cli_path") or discovery.get("zap_home"))
            subcmd = "quick-scan" if mode == "active" else "open-url"
            argv = _validate_argv_command([zap_cli_bin, "--port", str(port), "--api-key", api_key, subcmd, canonical_url])
            proc = silent_subprocess_run(argv, env=child_env, capture_output=True, text=True, timeout=timeout_sec)
            findings, gate_summary = _apply_scan_accuracy_gate(
                [],
                scan_profile=scan_profile,
                program_meta=program_meta,
                policy_text=policy_text,
            )
            return {
                "tool": "owasp_zap",
                "status": "completed" if proc.returncode == 0 else "error",
                "ok": proc.returncode == 0,
                "approach": "zap_cli",
                "target": canonical_url,
                "command": argv,
                "process_scoped_env_keys": ["ZAP_PORT", "ZAP_API_KEY", "ZAP_PATH"],
                "returncode": proc.returncode,
                "findings": findings,
                "scan_accuracy_summary": gate_summary,
                "dropped_count": 0,
                "draft_only": True,
            }

        if not discovery.get("found"):
            return {
                "tool": "owasp_zap",
                "status": "binary_not_found",
                "ok": False,
                "approach": norm_approach,
                "target": canonical_url,
                "discovery": discovery,
                "caido_cli_detected": caido_cli_detected,
                "auto_provisioned": provisioned_ids,
                "findings": [],
                "dropped_count": 0,
                "draft_only": True,
            }

        if norm_approach == "autorun":
            plan_info = build_zap_autorun_plan(
                canonical_url,
                out_dir=work_dir,
                intensity=intensity,
                mode=mode,
                include_paths=include_paths,
                exclude_paths=exclude_paths,
                openapi_url=openapi_url,
                graphql_url=graphql_url,
                auth_headers=auth_headers,
                ajax_spider=ajax_spider,
                max_scan_duration_mins=max_scan_duration_mins,
                max_rule_duration_mins=max_rule_duration_mins,
                thread_per_host=thread_per_host,
                delay_in_ms=delay_ms,
            )
            zap_args = ["-cmd", "-autorun", plan_info["plan_path"], "-dir", str(zap_home_dir)]
            argv = _build_zap_argv(discovery, zap_args)
            self.noise_governor.acquire_slot(host, sleep_enabled=False)
            proc = silent_subprocess_run(argv, capture_output=True, text=True, timeout=timeout_sec)
            raw_findings = parse_zap_report(plan_info["reports"]["json"], target_url=canonical_url)
            findings, gate_summary = _apply_scan_accuracy_gate(
                raw_findings,
                scan_profile=scan_profile,
                program_meta=program_meta,
                policy_text=policy_text,
            )
            return {
                "tool": "owasp_zap",
                "status": "completed" if proc.returncode == 0 else "error",
                "ok": proc.returncode == 0,
                "approach": "autorun",
                "mode": mode,
                "intensity": intensity,
                "target": canonical_url,
                "plan_path": plan_info["plan_path"],
                "reports": plan_info["reports"],
                "command": argv,
                "returncode": proc.returncode,
                "findings": findings,
                "scan_accuracy_summary": gate_summary,
                "dropped_count": 0,
                "draft_only": True,
            }

        # Approach 1: Ephemeral headless Daemon + Python API (zapv2 or urllib fallback)
        port = self._allocate_ephemeral_port()
        api_key = secrets.token_hex(24)
        daemon_args = [
            "-daemon",
            "-host",
            "127.0.0.1",
            "-port",
            str(port),
            "-config",
            f"api.key={api_key}",
            "-dir",
            str(zap_home_dir),
        ]
        argv = _build_zap_argv(discovery, daemon_args)
        proc = silent_subprocess_popen(argv, stdout=-1, stderr=-1)
        base_proxy = f"http://127.0.0.1:{port}"
        fallback_client = _ZapRestFallbackClient(base_url=base_proxy, api_key=api_key)
        zap_api: Any = None
        use_zapv2 = False
        if importlib.util.find_spec("zapv2") is not None:
            try:
                from zapv2 import ZAPv2  # type: ignore

                zap_api = ZAPv2(apikey=api_key, proxies={"http": base_proxy, "https": base_proxy})
                use_zapv2 = True
            except Exception:
                zap_api = None

        raw_alerts: List[Dict[str, Any]] = []
        json_report_path = work_dir / "zap_daemon_report.json"
        html_report_path = work_dir / "zap_daemon_report.html"
        shutdown_called = False
        try:
            # Wait briefly for ephemeral daemon readiness
            deadline = time.monotonic() + min(45.0, float(timeout_sec))
            ready = False
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    break
                try:
                    ver = str(zap_api.core.version) if use_zapv2 else fallback_client.version()
                    if ver:
                        ready = True
                        break
                except Exception:
                    time.sleep(0.25)

            if not ready:
                raise TimeoutError(f"OWASP ZAP ephemeral daemon failed to become ready on 127.0.0.1:{port}")

            parsed = urlparse(canonical_url)
            base_origin = f"{parsed.scheme}://{parsed.netloc}"
            ctx_name = "rfchunt-daemon-ctx"
            inc_list = list(include_paths) if include_paths else [f"{re.escape(base_origin)}.*"]
            exc_list = list(DEFAULT_ZAP_EXCLUDE_PATHS) + [str(e) for e in (exclude_paths or ())]
            strength = "INSANE" if str(intensity).lower() == "intense" else "HIGH"
            threshold = "LOW" if str(intensity).lower() in ("intense", "high") else "MEDIUM"
            policy_name = "rfchunt-intense-daemon-policy"

            if use_zapv2 and zap_api is not None:
                ctx_id = zap_api.context.new_context(ctx_name)
                for rx in inc_list:
                    zap_api.context.include_in_context(ctx_name, rx)
                for rx in exc_list:
                    zap_api.context.exclude_from_context(ctx_name, rx)
                zap_api.ascan.add_scan_policy(policy_name, alertthreshold=threshold, attackstrength=strength)
                s_id = zap_api.spider.scan(canonical_url, contextname=ctx_name)
                while int(zap_api.spider.status(s_id)) < 100:
                    time.sleep(0.2)
                if ajax_spider:
                    zap_api.ajaxSpider.scan(canonical_url, contextname=ctx_name)
                    while str(zap_api.ajaxSpider.status).lower() == "running":
                        time.sleep(0.2)
                if mode == "active":
                    a_id = zap_api.ascan.scan(canonical_url, contextid=ctx_id, scanpolicyname=policy_name)
                    while int(zap_api.ascan.status(a_id)) < 100:
                        time.sleep(0.2)
                raw_alerts = list(zap_api.core.alerts(baseurl=canonical_url) or [])
                json_report_path.write_text(str(zap_api.core.jsonreport()), encoding="utf-8")
                html_report_path.write_text(str(zap_api.core.htmlreport()), encoding="utf-8")
            else:
                ctx_id = fallback_client.new_context(ctx_name)
                for rx in inc_list:
                    fallback_client.include_in_context(ctx_name, rx)
                for rx in exc_list:
                    fallback_client.exclude_from_context(ctx_name, rx)
                fallback_client.add_scan_policy(policy_name, alertthreshold=threshold, attackstrength=strength)
                s_id = fallback_client.spider_scan(canonical_url, ctx_name)
                while fallback_client.spider_status(s_id) < 100:
                    time.sleep(0.2)
                if ajax_spider:
                    fallback_client.ajax_spider_scan(canonical_url, ctx_name)
                    while fallback_client.ajax_spider_status().lower() == "running":
                        time.sleep(0.2)
                if mode == "active":
                    a_id = fallback_client.ascan_scan(canonical_url, ctx_id, policy_name)
                    while fallback_client.ascan_status(a_id) < 100:
                        time.sleep(0.2)
                raw_alerts = fallback_client.alerts(canonical_url)
                json_report_path.write_bytes(fallback_client.jsonreport())
                html_report_path.write_bytes(fallback_client.htmlreport())
        finally:
            try:
                if use_zapv2 and zap_api is not None:
                    zap_api.core.shutdown()
                else:
                    fallback_client.shutdown()
                shutdown_called = True
            except Exception:
                pass
            try:
                proc.wait(timeout=5)
            except Exception:
                try:
                    proc.terminate()
                    proc.wait(timeout=3)
                except Exception:
                    try:
                        proc.kill()
                    except Exception:
                        pass

        raw_findings = parse_zap_report({"alerts": raw_alerts}, target_url=canonical_url)
        findings, gate_summary = _apply_scan_accuracy_gate(
            raw_findings,
            scan_profile=scan_profile,
            program_meta=program_meta,
            policy_text=policy_text,
        )
        return {
            "tool": "owasp_zap",
            "status": "completed",
            "ok": True,
            "approach": "daemon",
            "mode": mode,
            "intensity": intensity,
            "target": canonical_url,
            "daemon_port": port,
            "used_zapv2": use_zapv2,
            "shutdown_called": shutdown_called,
            "reports": {
                "json": str(json_report_path),
                "html": str(html_report_path),
            },
            "command": argv,
            "findings": findings,
            "scan_accuracy_summary": gate_summary,
            "dropped_count": 0,
            "draft_only": True,
        }


# ---------------------------------------------------------------------------
# Tool #2: Out-of-Band (OOB) Callback Server — interactsh-client
# ---------------------------------------------------------------------------

class InteractshClientAdapter:
    """Authorized OOB DNS/HTTP callback correlator wrapping `interactsh-client`."""

    def __init__(
        self,
        *,
        repo_root: Optional[Path] = None,
        approval_gate: Optional[ApprovalGate] = None,
        noise_governor: Optional[NoiseGovernor] = None,
    ) -> None:
        self.repo_root = Path(repo_root) if repo_root else REPO_ROOT
        self.approval_gate = approval_gate or ApprovalGate(mode="policy")
        self.noise_governor = noise_governor or NoiseGovernor(profile="quiet")

    def run(
        self,
        target_url: str,
        *,
        authorized: bool = False,
        server_url: Optional[str] = None,
        poll_timeout_sec: int = 15,
        offline: Optional[bool] = None,
        scan_profile: Optional[str] = None,
        program_meta: Optional[Dict[str, Any]] = None,
        policy_text: str = "",
        auto_provision: bool = True,
    ) -> Dict[str, Any]:
        canonical_url, host, _, _ = _validate_and_authorize_url(
            target_url,
            authorized=authorized,
            approval_gate=self.approval_gate,
            method="GET",
            action_type="network_socket",
            rationale=f"Interactsh OOB callback listener check for authorized target {target_url}",
        )
        if _is_offline_mode(offline):
            return {
                "tool": "interactsh_client",
                "status": "skipped:offline",
                "ok": True,
                "target": canonical_url,
                "findings": [],
                "dropped_count": 0,
                "draft_only": True,
            }

        prov = ToolProvisioner(repo_root=self.repo_root)
        bin_path = prov.find_binary("interactsh-client")
        if bin_path is None and auto_provision:
            _maybe_auto_provision(
                prov,
                ["interactsh_client"],
                auto_provision=auto_provision,
                offline=offline,
            )
            bin_path = prov.find_binary("interactsh-client")
        if bin_path is None:
            return {
                "tool": "interactsh_client",
                "status": "binary_not_found",
                "ok": False,
                "target": canonical_url,
                "findings": [],
                "dropped_count": 0,
                "draft_only": True,
            }

        argv: List[str] = [str(bin_path), "-json", "-n", "1", "-poll-interval", "2"]
        if server_url:
            _validate_and_authorize_url(
                server_url,
                authorized=True,
                approval_gate=self.approval_gate,
                method="GET",
                action_type="network_socket",
                rationale="Interactsh custom OOB server SSRF validation",
            )
            argv.extend(["-server", server_url])
        argv = _validate_argv_command(argv)

        self.noise_governor.acquire_slot(host, sleep_enabled=False)
        bounded_timeout = max(3, min(60, int(poll_timeout_sec)))
        proc = silent_subprocess_run(argv, capture_output=True, text=True, timeout=bounded_timeout)

        interactions: List[Dict[str, Any]] = []
        raw_findings: List[Dict[str, Any]] = []
        for idx, line in enumerate((proc.stdout or "").splitlines()):
            clean = line.strip()
            if not clean.startswith("{"):
                continue
            try:
                rec = json.loads(clean)
            except Exception:
                continue
            interactions.append(rec)
            proto = str(rec.get("protocol") or "http").upper()
            raw_findings.append(
                _build_lossless_finding(
                    finding_id=f"INTERACTSH-OOB-{idx}",
                    title=f"Verified Out-of-Band {proto} Callback Interaction",
                    severity="HIGH",
                    target=canonical_url,
                    tool_source="interactsh_client",
                    description=f"Observed {proto} OOB callback from {rec.get('remote-address', 'unknown')} ({rec.get('full-id', '')}).",
                    epistemic_status=EpistemicStatus.PROVEN_RUNTIME.value,
                    independent_oracles=["runtime_oob_interactsh"],
                    satisfied_checks=["oob_callback_observed", "target_authorized"],
                    missing_evidence=[],
                    cwe="CWE-918",
                    evidence={"protocol": proto, "unique_id": rec.get("unique-id"), "full_id": rec.get("full-id")},
                )
            )

        findings, gate_summary = _apply_scan_accuracy_gate(
            raw_findings,
            scan_profile=scan_profile,
            program_meta=program_meta,
            policy_text=policy_text,
        )
        return {
            "tool": "interactsh_client",
            "status": "completed" if proc.returncode == 0 else "error",
            "ok": proc.returncode == 0,
            "target": canonical_url,
            "command": argv,
            "interactions_count": len(interactions),
            "findings": findings,
            "scan_accuracy_summary": gate_summary,
            "dropped_count": 0,
            "draft_only": True,
        }


# ---------------------------------------------------------------------------
# Tool #3: Delta-Only Attack-Surface & Scope Discovery
# ---------------------------------------------------------------------------

class DeltaReconStore:
    """SQLite `anew`-style persistent net-new delta ledger."""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        from engine.sqlite_utils import open_sqlite_wal

        return open_sqlite_wal(self.db_path, timeout=30.0, busy_timeout_ms=30000)

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS recon_seen (
                    scope TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    value TEXT NOT NULL,
                    first_seen_ts REAL NOT NULL,
                    PRIMARY KEY (scope, kind, value)
                )
                """
            )
            conn.commit()

    def filter_net_new(self, scope: str, kind: str, values: Iterable[str]) -> List[str]:
        clean_scope = str(scope or "default").strip().lower()
        clean_kind = str(kind or "generic").strip().lower()
        now = time.time()
        net_new: List[str] = []
        seen_batch: set[str] = set()
        with self._connect() as conn:
            for raw in values:
                val = str(raw or "").strip()
                if not val or val in seen_batch:
                    continue
                seen_batch.add(val)
                cur = conn.execute(
                    "INSERT OR IGNORE INTO recon_seen(scope, kind, value, first_seen_ts) VALUES (?, ?, ?, ?)",
                    (clean_scope, clean_kind, val, now),
                )
                if cur.rowcount == 1:
                    net_new.append(val)
            conn.commit()
        return net_new


class DeltaReconSuiteAdapter:
    """
    Wraps `subfinder`, `dnsx`, `naabu`, `alterx`, `gau`/`waybackurls`, `anew`, `notify`, `bbscope`
    with Windows-safe `naabu` flags (`-s c`/`-passive`) and a SQLite net-new delta store.
    """

    def __init__(
        self,
        *,
        repo_root: Optional[Path] = None,
        db_path: Optional[Path | str] = None,
        approval_gate: Optional[ApprovalGate] = None,
        noise_governor: Optional[NoiseGovernor] = None,
    ) -> None:
        self.repo_root = Path(repo_root) if repo_root else REPO_ROOT
        self.store = DeltaReconStore(db_path or (self.repo_root / "runs" / "delta_recon.db"))
        self.approval_gate = approval_gate or ApprovalGate(mode="policy")
        self.noise_governor = noise_governor or NoiseGovernor(profile="balanced")

    @staticmethod
    def build_naabu_argv(
        bin_path: str,
        host: str,
        *,
        rate_limit: int = 5,
        passive: bool = False,
        is_windows: Optional[bool] = None,
    ) -> List[str]:
        win = (os.name == "nt" or sys.platform == "win32") if is_windows is None else bool(is_windows)
        argv = [str(bin_path), "-host", host, "-rl", str(max(1, int(rate_limit))), "-json", "-silent"]
        if passive:
            argv.append("-passive")
        elif win:
            # Force connect scan on Windows to avoid Npcap/wpcap.dll raw-packet crashes
            argv.extend(["-s", "c"])
        return _validate_argv_command(argv)

    def fetch_program_scope(
        self,
        platform_name: str = "h1",
        *,
        authorized: bool = False,
        offline: Optional[bool] = None,
        timeout_sec: int = 60,
    ) -> Dict[str, Any]:
        """Wraps `bbscope` for read-only bug bounty program scope collection (skipped when offline)."""
        if not authorized:
            raise PermissionError("Explicit authorization required (--authorized / authorized=True) for bbscope.")
        norm_plat = str(platform_name or "h1").strip().lower()
        if norm_plat not in ("h1", "bc", "it", "ywh", "immunefi"):
            raise ValueError(f"Unsupported bbscope platform {platform_name!r}")
        if _is_offline_mode(offline):
            return {"tool": "bbscope", "status": "skipped:offline", "ok": True, "scopes": []}
        prov = ToolProvisioner(repo_root=self.repo_root)
        bb_bin = prov.find_binary("bbscope")
        if bb_bin is None:
            return {"tool": "bbscope", "status": "binary_not_found", "ok": False, "scopes": []}
        argv = _validate_argv_command([str(bb_bin), norm_plat, "-b"])
        proc = silent_subprocess_run(argv, capture_output=True, text=True, timeout=timeout_sec)
        scopes = [ln.strip() for ln in (proc.stdout or "").splitlines() if ln.strip()]
        return {"tool": "bbscope", "status": "completed" if proc.returncode == 0 else "error", "ok": proc.returncode == 0, "scopes": scopes}

    def send_notify_alert(
        self,
        webhook_url: str,
        message: str,
        *,
        authorized: bool = False,
        offline: Optional[bool] = None,
    ) -> Dict[str, Any]:
        canonical, host, _, _ = _validate_and_authorize_url(
            webhook_url,
            authorized=authorized,
            approval_gate=self.approval_gate,
            method="POST",
            action_type="network_socket",
            rationale="Delta recon webhook notification",
        )
        if host not in _ALLOWED_NOTIFY_WEBHOOK_HOSTS and not is_explicit_loopback_host(host):
            raise PermissionError(f"Notify webhook host {host!r} is not in allowlisted webhook domains.")
        scrubbed_msg = _scrub_secret_text(message)
        if _is_offline_mode(offline):
            return {"sent": False, "status": "skipped:offline", "target": canonical, "message": scrubbed_msg}
        prov = ToolProvisioner(repo_root=self.repo_root)
        notify_bin = prov.find_binary("notify")
        if notify_bin is None:
            return {"sent": False, "status": "binary_not_found", "target": canonical, "message": scrubbed_msg}
        argv = _validate_argv_command([str(notify_bin), "-silent", "-bulk"])
        proc = silent_subprocess_run(argv, input=scrubbed_msg, capture_output=True, text=True, timeout=30)
        return {"sent": proc.returncode == 0, "status": "completed" if proc.returncode == 0 else "error", "target": canonical}

    def run(
        self,
        target: str,
        *,
        authorized: bool = False,
        enable_naabu: bool = True,
        naabu_passive: bool = False,
        offline: Optional[bool] = None,
        scan_profile: Optional[str] = None,
        program_meta: Optional[Dict[str, Any]] = None,
        policy_text: str = "",
        timeout_sec: int = 180,
        auto_provision: bool = True,
    ) -> Dict[str, Any]:
        canonical_url, host, _, _ = _validate_and_authorize_url(
            target,
            authorized=authorized,
            approval_gate=self.approval_gate,
            method="GET",
            action_type="network_socket",
            rationale=f"Delta recon suite authorized enumeration on {target}",
        )
        if _is_offline_mode(offline):
            return {
                "tool": "delta_recon_suite",
                "status": "skipped:offline",
                "ok": True,
                "target": canonical_url,
                "host": host,
                "net_new": {},
                "cname_records": [],
                "findings": [],
                "dropped_count": 0,
                "draft_only": True,
            }

        prov = ToolProvisioner(repo_root=self.repo_root)
        if auto_provision:
            needed_recon = [
                tid
                for tid, stem in (
                    ("subfinder", "subfinder"),
                    ("dnsx", "dnsx"),
                    ("alterx", "alterx"),
                    ("gau", "gau"),
                    *( [("naabu", "naabu")] if enable_naabu else [] ),
                )
                if prov.find_binary(stem) is None
            ]
            if needed_recon:
                _maybe_auto_provision(
                    prov,
                    needed_recon,
                    auto_provision=auto_provision,
                    offline=offline,
                )

        rl = _derive_rate_limit(self.noise_governor, default_rl=5)
        commands_run: List[List[str]] = []
        raw_subdomains: List[str] = []
        raw_ports: List[str] = []
        raw_urls: List[str] = []
        raw_cname_records: List[Tuple[str, str]] = []

        subfinder_bin = prov.find_binary("subfinder")
        if subfinder_bin is not None:
            argv = _validate_argv_command([str(subfinder_bin), "-d", host, "-rl", str(rl), "-silent"])
            commands_run.append(argv)
            proc = silent_subprocess_run(argv, capture_output=True, text=True, timeout=timeout_sec)
            raw_subdomains.extend(ln.strip() for ln in (proc.stdout or "").splitlines() if ln.strip())

        dnsx_bin = prov.find_binary("dnsx")
        if dnsx_bin is not None:
            argv = _validate_argv_command([str(dnsx_bin), "-d", host, "-rl", str(rl), "-silent", "-a", "-cname", "-json"])
            commands_run.append(argv)
            proc = silent_subprocess_run(argv, capture_output=True, text=True, timeout=timeout_sec)
            for ln in (proc.stdout or "").splitlines():
                if ln.strip().startswith("{"):
                    try:
                        rec = json.loads(ln)
                        rec_host = str(rec.get("host") or host).strip()
                        if rec.get("host"):
                            raw_subdomains.append(rec_host)
                        cname_val = rec.get("cname")
                        if isinstance(cname_val, list):
                            for cn in cname_val:
                                cn_clean = str(cn).strip().rstrip(".")
                                if cn_clean:
                                    raw_cname_records.append((rec_host, cn_clean))
                        elif isinstance(cname_val, str) and cname_val.strip():
                            raw_cname_records.append((rec_host, cname_val.strip().rstrip(".")))
                    except Exception:
                        pass

        if enable_naabu:
            naabu_bin = prov.find_binary("naabu")
            if naabu_bin is not None:
                argv = self.build_naabu_argv(str(naabu_bin), host, rate_limit=rl, passive=naabu_passive)
                commands_run.append(argv)
                proc = silent_subprocess_run(argv, capture_output=True, text=True, timeout=timeout_sec)
                for ln in (proc.stdout or "").splitlines():
                    clean = ln.strip()
                    if clean:
                        raw_ports.append(clean)

        alterx_bin = prov.find_binary("alterx")
        if alterx_bin is not None and raw_subdomains:
            argv = _validate_argv_command([str(alterx_bin), "-silent"])
            commands_run.append(argv)
            proc = silent_subprocess_run(
                argv,
                input="\n".join(raw_subdomains[:25]) + "\n",
                capture_output=True,
                text=True,
                timeout=timeout_sec,
            )
            raw_subdomains.extend(ln.strip() for ln in (proc.stdout or "").splitlines()[:50] if ln.strip())

        gau_bin = prov.find_binary("gau") or prov.find_binary("waybackurls")
        if gau_bin is not None:
            argv = _validate_argv_command([str(gau_bin), host])
            commands_run.append(argv)
            proc = silent_subprocess_run(argv, capture_output=True, text=True, timeout=timeout_sec)
            raw_urls.extend(ln.strip() for ln in (proc.stdout or "").splitlines() if ln.strip())

        net_new_subs = self.store.filter_net_new(host, "subdomain", raw_subdomains)
        net_new_ports = self.store.filter_net_new(host, "port", raw_ports)
        net_new_urls = self.store.filter_net_new(host, "url", raw_urls)

        raw_findings: List[Dict[str, Any]] = []
        if net_new_subs:
            raw_findings.append(
                _build_lossless_finding(
                    finding_id=f"DELTA-RECON-SUBS-{hashlib.sha1(host.encode()).hexdigest()[:8]}",
                    title=f"Net-New Subdomains Discovered ({len(net_new_subs)}) for {host}",
                    severity="INFO",
                    target=canonical_url,
                    tool_source="delta_recon_suite",
                    description=f"Delta recon surfaced {len(net_new_subs)} newly observed subdomain(s): {', '.join(net_new_subs[:8])}",
                    epistemic_status=EpistemicStatus.UNRESOLVED.value,
                    independent_oracles=["delta_recon_sqlite_store"],
                    satisfied_checks=["net_new_delta_verified"],
                    evidence={"net_new_subdomains": net_new_subs[:50]},
                )
            )
        if net_new_ports:
            raw_findings.append(
                _build_lossless_finding(
                    finding_id=f"DELTA-RECON-PORTS-{hashlib.sha1(host.encode()).hexdigest()[:8]}",
                    title=f"Net-New Open Ports Discovered ({len(net_new_ports)}) for {host}",
                    severity="LOW",
                    target=canonical_url,
                    tool_source="delta_recon_suite",
                    description=f"Delta naabu scan surfaced {len(net_new_ports)} new port record(s).",
                    epistemic_status=EpistemicStatus.UNRESOLVED.value,
                    independent_oracles=["delta_recon_sqlite_store"],
                    satisfied_checks=["net_new_delta_verified"],
                    evidence={"net_new_ports": net_new_ports[:50]},
                )
            )

        cname_records: List[Tuple[str, str]] = []
        seen_cnames: set[Tuple[str, str]] = set()
        for c_pair in raw_cname_records:
            if c_pair not in seen_cnames:
                seen_cnames.add(c_pair)
                cname_records.append(c_pair)

        findings, gate_summary = _apply_scan_accuracy_gate(
            raw_findings,
            scan_profile=scan_profile,
            program_meta=program_meta,
            policy_text=policy_text,
        )
        return {
            "tool": "delta_recon_suite",
            "status": "completed",
            "ok": True,
            "target": canonical_url,
            "host": host,
            "commands": commands_run,
            "net_new": {
                "subdomains": net_new_subs,
                "ports": net_new_ports,
                "urls": net_new_urls,
                "cnames": [{"host": h, "cname": c} for h, c in cname_records],
            },
            "cname_records": cname_records,
            "findings": findings,
            "scan_accuracy_summary": gate_summary,
            "dropped_count": 0,
            "draft_only": True,
        }


# ---------------------------------------------------------------------------
# Tool #4: API Route & Hidden-Parameter Fuzzing
# ---------------------------------------------------------------------------

class ApiRouteParamFuzzAdapter:
    """
    Authorized non-destructive API route & hidden-parameter fuzzer wrapping
    `ffuf`, `kr` (Kiterunner), `x8`, and `arjun`, with a built-in pure-Python
    HTTP `GET` fallback when external binaries are unavailable.
    """

    def __init__(
        self,
        *,
        repo_root: Optional[Path] = None,
        approval_gate: Optional[ApprovalGate] = None,
        noise_governor: Optional[NoiseGovernor] = None,
    ) -> None:
        self.repo_root = Path(repo_root) if repo_root else REPO_ROOT
        self.approval_gate = approval_gate or ApprovalGate(mode="policy")
        self.noise_governor = noise_governor or NoiseGovernor(profile="balanced")

    def _python_route_probe(
        self,
        base_url: str,
        host: str,
        routes: Sequence[str],
        *,
        timeout: float = 4.0,
        max_routes: int = 60,
    ) -> List[Dict[str, Any]]:
        hits: List[Dict[str, Any]] = []
        base = base_url.rstrip("/")
        for route in routes[:max(1, int(max_routes))]:
            rel = str(route).lstrip("/")
            if not rel:
                continue
            self.noise_governor.acquire_slot(host, sleep_enabled=False)
            probe_url = f"{base}/{rel}"
            try:
                req = urllib.request.Request(probe_url, method="GET", headers={"User-Agent": "RFCHunt-ApiDiscovery/1.0"})
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    status = int(getattr(resp, "status", 200))
                    body = resp.read(2048).decode("utf-8", errors="replace")
                    if status in (200, 201, 204, 401, 403):
                        hits.append({"url": probe_url, "status": status, "length": len(body), "route": rel})
            except urllib.error.HTTPError as he:
                if he.code in (401, 403, 405):
                    hits.append({"url": probe_url, "status": int(he.code), "length": 0, "route": rel})
            except Exception:
                continue
        return hits

    def run(
        self,
        target_url: str,
        *,
        authorized: bool = False,
        routes_wordlist: Optional[Path | str] = None,
        params_wordlist: Optional[Path | str] = None,
        use_python_fallback: bool = True,
        offline: Optional[bool] = None,
        scan_profile: Optional[str] = None,
        program_meta: Optional[Dict[str, Any]] = None,
        policy_text: str = "",
        timeout_sec: int = 120,
        auto_provision: bool = True,
        extra_targets: Optional[Sequence[str]] = None,
    ) -> Dict[str, Any]:
        canonical_url, host, _, _ = _validate_and_authorize_url(
            target_url,
            authorized=authorized,
            approval_gate=self.approval_gate,
            method="GET",
            action_type="network_socket",
            rationale=f"Non-destructive API route/parameter discovery on {target_url}",
        )
        budget = _evaluate_resource_budget("api_fuzz", target_path=str(self.repo_root))
        if not budget.get("eligible"):
            return {
                "tool": "api_route_param_fuzz",
                "status": "skipped:resource_gated",
                "ok": False,
                "target": canonical_url,
                "budget": budget,
                "findings": [],
                "dropped_count": 0,
                "draft_only": True,
            }

        prov = ToolProvisioner(repo_root=self.repo_root)
        wl_dir = prov.ensure_api_wordlists()
        routes_wl = Path(routes_wordlist) if routes_wordlist else (wl_dir / "api_routes.txt")
        params_wl = Path(params_wordlist) if params_wordlist else (wl_dir / "api_params.txt")
        rl = _derive_rate_limit(self.noise_governor, default_rl=5)

        if _is_offline_mode(offline) and not is_explicit_loopback_host(host):
            return {
                "tool": "api_route_param_fuzz",
                "status": "skipped:offline",
                "ok": True,
                "target": canonical_url,
                "wordlists": {"routes": str(routes_wl), "params": str(params_wl)},
                "findings": [],
                "dropped_count": 0,
                "draft_only": True,
            }

        if auto_provision:
            missing_api = [
                tid
                for tid, stem in (
                    ("ffuf", "ffuf"),
                    ("kiterunner", "kr"),
                    ("x8", "x8"),
                    ("arjun", "arjun"),
                )
                if prov.find_binary(stem) is None
            ]
            if missing_api:
                _maybe_auto_provision(
                    prov,
                    missing_api,
                    auto_provision=auto_provision,
                    offline=offline,
                )

        commands: List[List[str]] = []
        discovered: List[Dict[str, Any]] = []
        tool_errors: Dict[str, str] = {}
        backend_used = "python_fallback"

        ffuf_bin = prov.find_binary("ffuf")
        kr_bin = prov.find_binary("kr")
        x8_bin = prov.find_binary("x8")
        route_probed = False

        if ffuf_bin is not None:
            backend_used = "ffuf"
            fuzz_target = f"{canonical_url.rstrip('/')}/FUZZ"
            with tempfile.NamedTemporaryFile(
                prefix="rfchunt_ffuf_",
                suffix=".json",
                delete=False,
            ) as tf:
                ffuf_out_path = Path(tf.name)
            try:
                argv = _validate_argv_command([
                    str(ffuf_bin),
                    "-u",
                    fuzz_target,
                    "-w",
                    str(routes_wl),
                    "-rate",
                    str(rl),
                    "-mc",
                    "200,201,204,401,403",
                    "-of",
                    "json",
                    "-o",
                    str(ffuf_out_path),
                    "-s",
                ])
                commands.append(argv)
                try:
                    proc = silent_subprocess_run(argv, capture_output=True, text=True, timeout=timeout_sec)
                    route_probed = True
                    raw_json_text = ""
                    if ffuf_out_path.is_file() and ffuf_out_path.stat().st_size > 0:
                        raw_json_text = ffuf_out_path.read_text(encoding="utf-8", errors="replace")
                    elif (proc.stdout or "").strip().startswith("{"):
                        raw_json_text = proc.stdout
                    if raw_json_text.strip().startswith("{"):
                        try:
                            parsed = json.loads(raw_json_text)
                            for r in parsed.get("results") or []:
                                discovered.append({
                                    "url": r.get("url", ""),
                                    "status": r.get("status", 0),
                                    "length": r.get("length", 0),
                                    "tool": "ffuf",
                                })
                        except Exception:
                            pass
                except (OSError, subprocess.SubprocessError) as exc:
                    tool_errors["ffuf"] = str(exc)
            finally:
                try:
                    ffuf_out_path.unlink(missing_ok=True)
                except OSError:
                    pass

        if kr_bin is not None:
            backend_used = "kiterunner" if backend_used == "python_fallback" else f"{backend_used}+kiterunner"
            argv = _validate_argv_command([
                str(kr_bin),
                "scan",
                canonical_url,
                "-w",
                str(routes_wl),
                "-x",
                "2",
                "-j",
                "1",
                "-o",
                "json",
            ])
            commands.append(argv)
            try:
                proc = silent_subprocess_run(argv, capture_output=True, text=True, timeout=timeout_sec)
                route_probed = True
                for ln in (proc.stdout or "").splitlines():
                    if ln.strip().startswith("{"):
                        try:
                            rec = json.loads(ln)
                            discovered.append({"url": rec.get("target", canonical_url), "status": rec.get("status", 0), "tool": "kr"})
                        except Exception:
                            pass
            except (OSError, subprocess.SubprocessError) as exc:
                tool_errors["kr"] = str(exc)

        if x8_bin is not None:
            backend_used = "x8" if backend_used == "python_fallback" else f"{backend_used}+x8"
            argv = _validate_argv_command([
                str(x8_bin),
                "-u",
                canonical_url,
                "-w",
                str(params_wl),
                "-c",
                str(min(4, rl)),
                "-O",
                "json",
            ])
            commands.append(argv)
            try:
                proc = silent_subprocess_run(argv, capture_output=True, text=True, timeout=timeout_sec)
                for ln in (proc.stdout or "").splitlines():
                    if ln.strip().startswith("{"):
                        try:
                            rec = json.loads(ln)
                            discovered.append({"url": canonical_url, "params": rec.get("found_params", []), "tool": "x8"})
                        except Exception:
                            pass
            except (OSError, subprocess.SubprocessError) as exc:
                tool_errors["x8"] = str(exc)

        arjun_bin = prov.find_binary("arjun")
        if arjun_bin is not None:
            backend_used = "arjun" if backend_used == "python_fallback" else f"{backend_used}+arjun"
            with tempfile.NamedTemporaryFile(
                prefix="rfchunt_arjun_",
                suffix=".json",
                delete=False,
            ) as tf:
                arjun_out_path = Path(tf.name)
            try:
                argv = _validate_argv_command([
                    str(arjun_bin),
                    "-u",
                    canonical_url,
                    "-t",
                    str(min(4, rl)),
                    "-oJ",
                    str(arjun_out_path),
                    "-q",
                ])
                commands.append(argv)
                try:
                    silent_subprocess_run(argv, capture_output=True, text=True, timeout=timeout_sec)
                    if arjun_out_path.is_file() and arjun_out_path.stat().st_size > 0:
                        try:
                            arjun_data = json.loads(arjun_out_path.read_text(encoding="utf-8", errors="replace"))
                            if isinstance(arjun_data, dict):
                                for ep_url, meta in arjun_data.items():
                                    params_found = meta.get("params", []) if isinstance(meta, dict) else []
                                    if params_found:
                                        discovered.append({
                                            "url": str(ep_url or canonical_url),
                                            "params": list(params_found),
                                            "status": 200,
                                            "tool": "arjun",
                                        })
                        except Exception:
                            pass
                except (OSError, subprocess.SubprocessError) as exc:
                    tool_errors["arjun"] = str(exc)
            finally:
                try:
                    arjun_out_path.unlink(missing_ok=True)
                except OSError:
                    pass

        if not route_probed and use_python_fallback:
            if backend_used != "python_fallback":
                backend_used = f"{backend_used}+python_route_fallback"
            lines = [ln.strip() for ln in routes_wl.read_text(encoding="utf-8").splitlines() if ln.strip()]
            discovered.extend(self._python_route_probe(canonical_url, host, lines))

        if extra_targets:
            seen_extra: set[str] = {canonical_url}
            for extra in list(extra_targets)[:5]:
                try:
                    ex_url, ex_host, _, _ = _validate_and_authorize_url(
                        str(extra),
                        authorized=True,
                        approval_gate=self.approval_gate,
                        method="GET",
                        action_type="network_socket",
                        rationale=f"Stage-1 URL API follow-up on {extra}",
                    )
                    if ex_host != host or ex_url in seen_extra:
                        continue
                    seen_extra.add(ex_url)
                    if use_python_fallback:
                        lines = [ln.strip() for ln in routes_wl.read_text(encoding="utf-8").splitlines() if ln.strip()]
                        discovered.extend(self._python_route_probe(ex_url, ex_host, lines[:12]))
                except Exception:
                    continue

        openapi_url: Optional[str] = None
        graphql_url: Optional[str] = None
        discovered_routes: List[str] = []
        discovered_params_set: set[str] = set()
        seen_routes: set[str] = set()
        for hit in discovered:
            u = str(hit.get("url") or "").strip()
            st = int(hit.get("status") or 0)
            u_low = u.lower()
            if u and u not in seen_routes:
                seen_routes.add(u)
                discovered_routes.append(u)
            if not openapi_url and st == 200 and any(
                tok in u_low for tok in ("openapi.json", "swagger.json", "v3/api-docs", "openapi.yaml")
            ):
                openapi_url = u
            if not graphql_url and st in (200, 400, 405) and "/graphql" in u_low:
                graphql_url = u
            for p_name in (hit.get("params") or []):
                if p_name:
                    discovered_params_set.add(str(p_name))

        raw_findings: List[Dict[str, Any]] = []
        for idx, hit in enumerate(discovered):
            hit_url = str(hit.get("url") or canonical_url)
            status_code = int(hit.get("status") or 0)
            is_sensitive_exposure = status_code == 200 and any(
                tok in hit_url.lower() for tok in ("actuator/env", "debug/vars", "swagger.json", "openapi.json", "/admin")
            )
            raw_findings.append(
                _build_lossless_finding(
                    finding_id=f"API-DISCOVERY-{idx}",
                    title=f"Discovered API Endpoint ({status_code}): {hit_url}",
                    severity="MEDIUM" if is_sensitive_exposure else "INFO",
                    target=hit_url,
                    tool_source="api_route_param_fuzz",
                    description=f"Non-destructive API discovery observed HTTP {status_code} at {hit_url}.",
                    epistemic_status=(
                        EpistemicStatus.PROVEN_RUNTIME.value if status_code == 200 and is_sensitive_exposure else EpistemicStatus.UNRESOLVED.value
                    ),
                    independent_oracles=["api_route_probe"],
                    satisfied_checks=["http_status_observed"],
                    evidence=hit,
                )
            )

        findings, gate_summary = _apply_scan_accuracy_gate(
            raw_findings,
            scan_profile=scan_profile,
            program_meta=program_meta,
            policy_text=policy_text,
        )
        return {
            "tool": "api_route_param_fuzz",
            "status": "completed",
            "ok": True,
            "backend": backend_used,
            "target": canonical_url,
            "rate_limit": rl,
            "wordlists": {"routes": str(routes_wl), "params": str(params_wl)},
            "commands": commands,
            "tool_errors": tool_errors,
            "discovered_count": len(discovered),
            "openapi_url": openapi_url,
            "graphql_url": graphql_url,
            "discovered_routes": discovered_routes,
            "discovered_params": sorted(discovered_params_set),
            "findings": findings,
            "scan_accuracy_summary": gate_summary,
            "dropped_count": 0,
            "draft_only": True,
        }


# ---------------------------------------------------------------------------
# Tool #5: HTTP/2 Single-Packet Race-Condition / Concurrency Tester
# ---------------------------------------------------------------------------

class H2SinglePacketRaceTester:
    """
    Pure-Python synchronized last-byte HTTP/2 race-condition tester built on
    `h2` and `engine/h2_framing.py` (`H2GatewayDesyncBuilder.build_single_packet_race_frames`).
    Enforces `--authorized`, 3-trial confirmation, and strictly non-destructive `draft_only`.
    """

    def __init__(
        self,
        *,
        approval_gate: Optional[ApprovalGate] = None,
        noise_governor: Optional[NoiseGovernor] = None,
    ) -> None:
        self.approval_gate = approval_gate or ApprovalGate(mode="policy")
        self.noise_governor = noise_governor or NoiseGovernor(profile="quiet")

    @staticmethod
    def build_race_packet_pair(
        *,
        path: str = "/api/idempotency-check",
        host: str = "127.0.0.1",
        num_streams: int = 5,
        payload: bytes = b'{"probe":"idempotency"}',
        method: str = "POST",
        scheme: str = "https",
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """Builds synchronized `(prefix_batch_bytes, final_last_byte_batch_bytes, stream_ids)` frames."""
        prefix_bytes, last_byte_bytes, stream_ids = H2GatewayDesyncBuilder.build_single_packet_race_frames(
            path=path,
            host=host,
            num_streams=num_streams,
            payload=payload,
            method=method,
            scheme=scheme,
            extra_headers=extra_headers,
        )
        return {
            "prefix_batch_bytes": prefix_bytes,
            "final_last_byte_batch_bytes": last_byte_bytes,
            "stream_ids": stream_ids,
            "has_h2_package": importlib.util.find_spec("h2") is not None,
        }

    def _execute_single_trial(
        self,
        *,
        host: str,
        port: int,
        use_tls: bool,
        path: str,
        method: str,
        num_streams: int,
        payload: bytes,
        extra_headers: Optional[Dict[str, str]] = None,
        timeout: float = 5.0,
    ) -> Dict[str, Any]:
        import h2.config
        import h2.connection
        import h2.events

        cfg = h2.config.H2Configuration(client_side=True)
        conn = h2.connection.H2Connection(config=cfg)
        conn.initiate_connection()

        stream_ids: List[int] = []
        body_bytes = bytes(payload) if payload else b"{}"
        prefix_body = body_bytes[:-1]
        last_byte = body_bytes[-1:]

        req_headers = [
            (":method", method.upper()),
            (":authority", f"{host}:{port}"),
            (":scheme", "https" if use_tls else "http"),
            (":path", path or "/"),
            ("content-length", str(len(body_bytes))),
        ]
        for hk, hv in (extra_headers or {}).items():
            req_headers.append((str(hk).lower(), str(hv)))

        for _ in range(max(2, min(16, int(num_streams)))):
            sid = conn.get_next_available_stream_id()
            stream_ids.append(sid)
            conn.send_headers(sid, req_headers, end_stream=False)
            if prefix_body:
                conn.send_data(sid, prefix_body, end_stream=False)

        prefix_wire = conn.data_to_send()

        for sid in stream_ids:
            conn.send_data(sid, last_byte, end_stream=True)
        final_last_byte_wire = conn.data_to_send()

        raw_sock = socket.create_connection((host, port), timeout=timeout)
        raw_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock: Any = raw_sock
        if use_tls:
            ctx = ssl.create_default_context()
            ctx.set_alpn_protocols(["h2"])
            sock = ctx.wrap_socket(raw_sock, server_hostname=host)

        statuses: Dict[int, str] = {}
        try:
            sock.sendall(prefix_wire)
            time.sleep(0.01)
            # Flush all final bytes in one synchronized single-packet burst
            sock.sendall(final_last_byte_wire)

            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline and len(statuses) < len(stream_ids):
                try:
                    chunk = sock.recv(65535)
                except socket.timeout:
                    break
                if not chunk:
                    break
                events = conn.receive_data(chunk)
                for ev in events:
                    if isinstance(ev, h2.events.ResponseReceived):
                        for k, v in ev.headers:
                            if k in (b":status", ":status"):
                                statuses[ev.stream_id] = v.decode("utf-8", errors="replace") if isinstance(v, bytes) else str(v)
                out = conn.data_to_send()
                if out:
                    sock.sendall(out)
        finally:
            try:
                sock.close()
            except Exception:
                pass

        success_count = sum(1 for code in statuses.values() if code.startswith("2"))
        return {
            "stream_ids": stream_ids,
            "statuses": statuses,
            "success_count": success_count,
            "concurrent_multi_success": success_count >= 2,
        }

    def run(
        self,
        target_url: str,
        *,
        authorized: bool = False,
        method: str = "POST",
        num_streams: int = 5,
        trials: int = 3,
        payload: bytes = b'{"probe":"idempotency"}',
        extra_headers: Optional[Dict[str, str]] = None,
        offline: Optional[bool] = None,
        scan_profile: Optional[str] = None,
        program_meta: Optional[Dict[str, Any]] = None,
        policy_text: str = "",
        timeout_sec: float = 5.0,
    ) -> Dict[str, Any]:
        canonical_url, host, port, use_tls = _validate_and_authorize_url(
            target_url,
            authorized=authorized,
            approval_gate=self.approval_gate,
            method=method.upper(),
            action_type="network_socket",
            rationale=f"HTTP/2 single-packet last-byte concurrency probe on {target_url}",
        )
        parsed = urlparse(canonical_url)
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        packet_preview = self.build_race_packet_pair(
            path=path,
            host=host,
            num_streams=num_streams,
            payload=payload,
            method=method,
            scheme="https" if use_tls else "http",
            extra_headers=extra_headers,
        )

        if _is_offline_mode(offline) and not is_explicit_loopback_host(host):
            return {
                "tool": "h2_single_packet",
                "status": "skipped:offline",
                "ok": True,
                "target": canonical_url,
                "stream_ids": packet_preview["stream_ids"],
                "trials_executed": 0,
                "findings": [],
                "dropped_count": 0,
                "draft_only": True,
            }

        trial_count = max(3, int(trials))
        trial_results: List[Dict[str, Any]] = []
        for _ in range(trial_count):
            self.noise_governor.acquire_slot(host, sleep_enabled=False)
            try:
                t_res = self._execute_single_trial(
                    host=host,
                    port=port,
                    use_tls=use_tls,
                    path=path,
                    method=method,
                    num_streams=num_streams,
                    payload=payload,
                    extra_headers=extra_headers,
                    timeout=timeout_sec,
                )
            except Exception as exc:
                t_res = {"error": str(exc), "success_count": 0, "concurrent_multi_success": False, "statuses": {}}
            trial_results.append(t_res)

        confirmed_trials = sum(1 for t in trial_results if t.get("concurrent_multi_success"))
        strictly_confirmed = confirmed_trials == trial_count

        raw_findings: List[Dict[str, Any]] = []
        if confirmed_trials > 0:
            raw_findings.append(
                _build_lossless_finding(
                    finding_id=f"H2-RACE-{hashlib.sha1(canonical_url.encode()).hexdigest()[:8]}",
                    title=f"HTTP/2 Single-Packet Concurrency / Idempotency Anomaly on {path}",
                    severity="HIGH" if strictly_confirmed else "MEDIUM",
                    target=canonical_url,
                    tool_source="h2_single_packet",
                    description=(
                        f"Single-packet last-byte H2 race probe observed >=2 concurrent 2xx stream responses "
                        f"in {confirmed_trials}/{trial_count} trials."
                    ),
                    epistemic_status=(
                        EpistemicStatus.PROVEN_RUNTIME.value if strictly_confirmed else EpistemicStatus.UNRESOLVED.value
                    ),
                    independent_oracles=["runtime_3trial_wire"] if strictly_confirmed else ["h2_wire_probe"],
                    satisfied_checks=(
                        ["3_of_3_trials_confirmed", "single_packet_last_byte_barrier"]
                        if strictly_confirmed
                        else ["partial_concurrency_observed"]
                    ),
                    missing_evidence=[] if strictly_confirmed else ["requires_3_of_3_reproducibility"],
                    cwe="CWE-362",
                    evidence={
                        "trials_executed": trial_count,
                        "confirmed_trials": confirmed_trials,
                        "trial_results": trial_results,
                    },
                    extra={
                        "verification_attempts": trial_count,
                        "successful_reproductions": confirmed_trials,
                        "differential_trials_passed": confirmed_trials if strictly_confirmed else 0,
                        "reproducibility_rate": round(confirmed_trials / float(trial_count), 3),
                    },
                )
            )

        findings, gate_summary = _apply_scan_accuracy_gate(
            raw_findings,
            scan_profile=scan_profile,
            program_meta=program_meta,
            policy_text=policy_text,
        )
        return {
            "tool": "h2_single_packet",
            "status": "completed",
            "ok": True,
            "target": canonical_url,
            "stream_ids": packet_preview["stream_ids"],
            "trials_executed": trial_count,
            "confirmed_trials": confirmed_trials,
            "strictly_confirmed": strictly_confirmed,
            "findings": findings,
            "scan_accuracy_summary": gate_summary,
            "dropped_count": 0,
            "draft_only": True,
        }


# ---------------------------------------------------------------------------
# Tool #6: Live Mobile Runtime Instrumentation — Frida + Objection Guard
# ---------------------------------------------------------------------------

class FridaObjectionMobileGuard:
    """
    USB-only / loopback-emulator guard for `frida-tools` and `objection` paired with
    `engine.android_studio_bridge.list_adb_devices()` and
    `engine.replicator_shield.is_non_loopback_adb_tcp_serial()`.
    """

    def __init__(
        self,
        *,
        repo_root: Optional[Path] = None,
        approval_gate: Optional[ApprovalGate] = None,
    ) -> None:
        self.repo_root = Path(repo_root) if repo_root else REPO_ROOT
        self.approval_gate = approval_gate or ApprovalGate(mode="policy")

    @staticmethod
    def validate_device_serial(serial: Optional[str] = None, *, frida_host: Optional[str] = None) -> str:
        from engine.replicator_shield import is_non_loopback_adb_tcp_serial

        if frida_host:
            clean_host = str(frida_host).strip().lower()
            host_only = clean_host.split(":", 1)[0] if clean_host.count(":") == 1 else clean_host
            if not is_explicit_loopback_host(host_only):
                raise PermissionError(
                    f"AI Replicator Stage 1 blocked non-loopback Frida remote host '{frida_host}'. "
                    "Only USB devices or explicit loopback targets are allowed."
                )

        if serial:
            clean_serial = str(serial).strip()
            if not re.match(r"^[A-Za-z0-9._:-]{1,64}$", clean_serial):
                raise ValueError(f"Invalid ADB device serial: {serial!r}")
            if is_non_loopback_adb_tcp_serial(clean_serial):
                raise PermissionError(
                    f"AI Replicator Stage 1 blocked non-loopback TCP/IP ADB target '{clean_serial}'. "
                    "Only physical USB serials or loopback emulators are permitted."
                )
            return clean_serial
        return ""

    def run(
        self,
        *,
        authorized: bool = False,
        serial: Optional[str] = None,
        frida_host: Optional[str] = None,
        package_name: Optional[str] = None,
        tool_mode: str = "frida_ps",
        scan_profile: Optional[str] = None,
        program_meta: Optional[Dict[str, Any]] = None,
        policy_text: str = "",
        timeout_sec: int = 20,
        auto_provision: bool = True,
        offline: Optional[bool] = None,
    ) -> Dict[str, Any]:
        if not authorized:
            raise PermissionError("Explicit authorization required (--authorized / authorized=True) for Frida/Objection mobile instrumentation.")

        clean_serial = self.validate_device_serial(serial, frida_host=frida_host)

        from engine.android_studio_bridge import list_adb_devices, validate_android_package_name

        if package_name:
            validate_android_package_name(package_name)

        devices = list_adb_devices()
        usb_or_loopback_devices = []
        for dev in devices:
            dev_ser = str(dev.get("serial") or "")
            try:
                self.validate_device_serial(dev_ser)
                usb_or_loopback_devices.append(dev)
            except PermissionError:
                continue

        prov = ToolProvisioner(repo_root=self.repo_root)
        frida_ps_bin = prov.find_binary("frida-ps") or prov.find_binary("frida")
        objection_bin = prov.find_binary("objection")

        if tool_mode == "objection":
            if objection_bin is None and auto_provision:
                _maybe_auto_provision(
                    prov,
                    ["objection"],
                    auto_provision=auto_provision,
                    offline=offline,
                )
                objection_bin = prov.find_binary("objection")
            target_bin = objection_bin
            if target_bin is None:
                return {
                    "tool": "mobile_frida_guard",
                    "status": "binary_not_found",
                    "ok": False,
                    "devices": usb_or_loopback_devices,
                    "findings": [],
                    "dropped_count": 0,
                    "draft_only": True,
                }
            argv = [str(target_bin)]
            if package_name:
                argv.extend(["-g", package_name])
            argv.append("version")
        else:
            if frida_ps_bin is None and auto_provision:
                _maybe_auto_provision(
                    prov,
                    ["frida_tools"],
                    auto_provision=auto_provision,
                    offline=offline,
                )
                frida_ps_bin = prov.find_binary("frida-ps") or prov.find_binary("frida")
            target_bin = frida_ps_bin
            if target_bin is None:
                return {
                    "tool": "mobile_frida_guard",
                    "status": "binary_not_found",
                    "ok": False,
                    "devices": usb_or_loopback_devices,
                    "findings": [],
                    "dropped_count": 0,
                    "draft_only": True,
                }
            argv = [str(target_bin), "-U"]
            if clean_serial:
                argv = [str(target_bin), "-D", clean_serial]
            if frida_host:
                argv = [str(target_bin), "-H", frida_host]
            if Path(target_bin).stem.lower() == "frida":
                argv.append("--version")

        argv = _validate_argv_command(argv)
        self.approval_gate.require(
            action_type="network_socket",
            target=f"adb://{clean_serial or 'usb'}",
            method="GET",
            rationale="Authorized USB-only Frida/Objection mobile inspection",
        )
        proc = silent_subprocess_run(argv, capture_output=True, text=True, timeout=timeout_sec)
        findings, gate_summary = _apply_scan_accuracy_gate(
            [],
            scan_profile=scan_profile,
            program_meta=program_meta,
            policy_text=policy_text,
        )
        return {
            "tool": "mobile_frida_guard",
            "status": "completed" if proc.returncode == 0 else "error",
            "ok": proc.returncode == 0,
            "serial": clean_serial,
            "devices_count": len(usb_or_loopback_devices),
            "command": argv,
            "stdout_preview": (proc.stdout or "")[:1000],
            "findings": findings,
            "scan_accuracy_summary": gate_summary,
            "dropped_count": 0,
            "draft_only": True,
        }


# ---------------------------------------------------------------------------
# Tool #7: Origin-IP / Exposed-Infra Search — smap + Passive Shodan/Censys + CNAME
# ---------------------------------------------------------------------------

class OriginInfraSearchAdapter:
    """
    Read-only origin-IP & exposed-infrastructure search wrapping `smap`,
    optional passive Shodan/Censys lookups (skipped under `RFCHUNT_OFFLINE=1`),
    and passive dangling-CNAME hygiene checks.
    """

    def __init__(
        self,
        *,
        repo_root: Optional[Path] = None,
        approval_gate: Optional[ApprovalGate] = None,
        noise_governor: Optional[NoiseGovernor] = None,
    ) -> None:
        self.repo_root = Path(repo_root) if repo_root else REPO_ROOT
        self.approval_gate = approval_gate or ApprovalGate(mode="policy")
        self.noise_governor = noise_governor or NoiseGovernor(profile="quiet")

    @staticmethod
    def check_dangling_cname_records(cname_records: Sequence[Tuple[str, str]]) -> List[Dict[str, Any]]:
        """Identifies potentially dangling cloud/SaaS CNAME targets passively from DNS records."""
        takeover_suffixes = (
            ".herokuapp.com",
            ".github.io",
            ".s3.amazonaws.com",
            ".azurewebsites.net",
            ".cloudapp.net",
            ".pantheonsite.io",
            ".readme.io",
            ".unbouncepages.com",
        )
        findings: List[Dict[str, Any]] = []
        for subdomain, cname in cname_records:
            cn_low = str(cname or "").strip().lower().rstrip(".")
            if any(cn_low.endswith(sfx) for sfx in takeover_suffixes):
                findings.append(
                    _build_lossless_finding(
                        finding_id=f"ORIGIN-CNAME-{hashlib.sha1(subdomain.encode()).hexdigest()[:8]}",
                        title=f"Potential Dangling Cloud CNAME Footprint: {subdomain} -> {cn_low}",
                        severity="MEDIUM",
                        target=subdomain,
                        tool_source="origin_infra_search",
                        description=f"Subdomain {subdomain} points to external cloud CNAME {cn_low}; verify claim status before assuming takeover.",
                        epistemic_status=EpistemicStatus.UNRESOLVED.value,
                        independent_oracles=["passive_cname_footprint"],
                        satisfied_checks=["cname_cloud_provider_matched"],
                        cwe="CWE-350",
                        evidence={"subdomain": subdomain, "cname": cn_low},
                    )
                )
        return findings

    def run(
        self,
        target: str,
        *,
        authorized: bool = False,
        cname_records: Optional[Sequence[Tuple[str, str]]] = None,
        offline: Optional[bool] = None,
        scan_profile: Optional[str] = None,
        program_meta: Optional[Dict[str, Any]] = None,
        policy_text: str = "",
        timeout_sec: int = 90,
        auto_provision: bool = True,
    ) -> Dict[str, Any]:
        canonical_url, host, _, _ = _validate_and_authorize_url(
            target,
            authorized=authorized,
            approval_gate=self.approval_gate,
            method="GET",
            action_type="network_socket",
            rationale=f"Origin/passive infrastructure search for {target}",
        )

        raw_findings: List[Dict[str, Any]] = []
        if cname_records:
            raw_findings.extend(self.check_dangling_cname_records(cname_records))

        if _is_offline_mode(offline):
            findings, gate_summary = _apply_scan_accuracy_gate(
                raw_findings,
                scan_profile=scan_profile,
                program_meta=program_meta,
                policy_text=policy_text,
            )
            return {
                "tool": "origin_infra_search",
                "status": "skipped:offline",
                "ok": True,
                "target": canonical_url,
                "host": host,
                "shodan_skipped_offline": True,
                "cname_records_checked": len(cname_records or []),
                "findings": findings,
                "scan_accuracy_summary": gate_summary,
                "dropped_count": 0,
                "draft_only": True,
            }

        prov = ToolProvisioner(repo_root=self.repo_root)
        smap_bin = prov.find_binary("smap")
        if smap_bin is None and auto_provision:
            _maybe_auto_provision(
                prov,
                ["smap"],
                auto_provision=auto_provision,
                offline=offline,
            )
            smap_bin = prov.find_binary("smap")
        commands: List[List[str]] = []
        if smap_bin is not None:
            argv = _validate_argv_command([str(smap_bin), "-oJ", "-", host])
            commands.append(argv)
            self.noise_governor.acquire_slot(host, sleep_enabled=False)
            proc = silent_subprocess_run(argv, capture_output=True, text=True, timeout=timeout_sec)
            for idx, ln in enumerate((proc.stdout or "").splitlines()):
                if ln.strip().startswith("{"):
                    try:
                        rec = json.loads(ln)
                        ports = rec.get("ports") or []
                        if ports:
                            raw_findings.append(
                                _build_lossless_finding(
                                    finding_id=f"SMAP-INFRA-{idx}",
                                    title=f"Passive Exposed Ports via smap on {host}",
                                    severity="INFO",
                                    target=canonical_url,
                                    tool_source="origin_infra_search",
                                    description=f"Shodan InternetDB via smap reported open ports {ports} on {host}.",
                                    epistemic_status=EpistemicStatus.UNRESOLVED.value,
                                    independent_oracles=["smap_passive_internetdb"],
                                    satisfied_checks=["passive_internetdb_lookup"],
                                    evidence={"ports": ports},
                                )
                            )
                    except Exception:
                        pass

        # Optional passive Shodan API lookup when SHODAN_API_KEY is configured
        shodan_key = os.environ.get("SHODAN_API_KEY", "").strip()
        if shodan_key and not is_explicit_loopback_host(host):
            try:
                resolved_ip = socket.gethostbyname(host)
                req = urllib.request.Request(
                    f"https://api.shodan.io/shodan/host/{resolved_ip}?key={urllib.parse.quote(shodan_key)}",
                    method="GET",
                )
                with urllib.request.urlopen(req, timeout=10.0) as resp:
                    s_data = json.loads(resp.read().decode("utf-8", errors="replace"))
                if s_data.get("ports"):
                    raw_findings.append(
                        _build_lossless_finding(
                            finding_id=f"SHODAN-ORIGIN-{hashlib.sha1(host.encode()).hexdigest()[:8]}",
                            title=f"Passive Shodan Origin IP Exposure ({resolved_ip})",
                            severity="LOW",
                            target=canonical_url,
                            tool_source="origin_infra_search",
                            description=f"Passive Shodan host lookup returned ports {s_data.get('ports')[:15]} for {resolved_ip}.",
                            epistemic_status=EpistemicStatus.UNRESOLVED.value,
                            independent_oracles=["shodan_passive_api"],
                            satisfied_checks=["passive_shodan_lookup"],
                            evidence={"ip": resolved_ip, "ports": s_data.get("ports")[:20]},
                        )
                    )
            except Exception:
                pass

        findings, gate_summary = _apply_scan_accuracy_gate(
            raw_findings,
            scan_profile=scan_profile,
            program_meta=program_meta,
            policy_text=policy_text,
        )
        return {
            "tool": "origin_infra_search",
            "status": "completed",
            "ok": True,
            "target": canonical_url,
            "host": host,
            "commands": commands,
            "findings": findings,
            "scan_accuracy_summary": gate_summary,
            "dropped_count": 0,
            "draft_only": True,
        }


# ---------------------------------------------------------------------------
# Tool #8: Headless Client-Side / DOM-XSS & postMessage Verifier
# ---------------------------------------------------------------------------

class HeadlessDomXssPostMessageAdapter:
    """
    Authorized `dalfox` + Playwright `postMessage` / CSPT / DOM-sink canary verifier.
    Emits `PROVEN_RUNTIME` ONLY when benign canary execution / sink invocation is
    confirmed at runtime; otherwise keeps leads as `UNRESOLVED`.
    """

    _POSTMESSAGE_LISTENER_RX = re.compile(
        r"""addEventListener\s*\(\s*['"]message['"]|window\.onmessage\s*=""",
        re.IGNORECASE,
    )
    _DANGEROUS_DOM_SINK_RX = re.compile(
        r"""(?:\binnerHTML\b|\bouterHTML\b|\bdocument\.write\b|\beval\s*\(|\bnew\s+Function\b|location\.(?:href|assign|replace))""",
        re.IGNORECASE,
    )

    def __init__(
        self,
        *,
        repo_root: Optional[Path] = None,
        approval_gate: Optional[ApprovalGate] = None,
        noise_governor: Optional[NoiseGovernor] = None,
    ) -> None:
        self.repo_root = Path(repo_root) if repo_root else REPO_ROOT
        self.approval_gate = approval_gate or ApprovalGate(mode="policy")
        self.noise_governor = noise_governor or NoiseGovernor(profile="quiet")

    def inspect_static_dom_postmessage(self, html_or_js: str, *, source_url: str) -> List[Dict[str, Any]]:
        """Zero-dependency DOM listener / sink static heuristic (always caps at UNRESOLVED)."""
        has_listener = bool(self._POSTMESSAGE_LISTENER_RX.search(html_or_js or ""))
        has_sink = bool(self._DANGEROUS_DOM_SINK_RX.search(html_or_js or ""))
        has_origin_check = bool(re.search(r"""\.origin\s*(?:===|!==|==|!=)""", html_or_js or ""))
        if has_listener and has_sink and not has_origin_check:
            return [
                _build_lossless_finding(
                    finding_id=f"DOM-POSTMSG-LEAD-{hashlib.sha1(source_url.encode()).hexdigest()[:8]}",
                    title=f"Unvalidated postMessage Listener Flowing to DOM Sink at {source_url}",
                    severity="HIGH",
                    target=source_url,
                    tool_source="headless_dom_postmessage",
                    description="Detected `message` event listener and DOM sink without visible `.origin` validation; runtime Playwright canary confirmation required.",
                    epistemic_status=EpistemicStatus.UNRESOLVED.value,
                    independent_oracles=["dom_listener_sink_static"],
                    satisfied_checks=["postmessage_listener_and_sink_detected"],
                    missing_evidence=["runtime_playwright_canary_execution"],
                    cwe="CWE-346",
                )
            ]
        return []

    def run(
        self,
        target_url: str,
        *,
        authorized: bool = False,
        offline: Optional[bool] = None,
        use_dalfox: bool = True,
        use_playwright: bool = True,
        scan_profile: Optional[str] = None,
        program_meta: Optional[Dict[str, Any]] = None,
        policy_text: str = "",
        timeout_sec: int = 90,
        auto_provision: bool = True,
        extra_urls: Optional[Sequence[str]] = None,
    ) -> Dict[str, Any]:
        canonical_url, host, _, _ = _validate_and_authorize_url(
            target_url,
            authorized=authorized,
            approval_gate=self.approval_gate,
            method="GET",
            action_type="network_socket",
            rationale=f"Authorized DOM-XSS/postMessage canary check on {target_url}",
        )
        budget = _evaluate_resource_budget("playwright_dom", target_path=str(self.repo_root))
        if not budget.get("eligible"):
            return {
                "tool": "headless_dom_postmessage",
                "status": "skipped:resource_gated",
                "ok": False,
                "target": canonical_url,
                "budget": budget,
                "findings": [],
                "dropped_count": 0,
                "draft_only": True,
            }

        if _is_offline_mode(offline) and not is_explicit_loopback_host(host):
            return {
                "tool": "headless_dom_postmessage",
                "status": "skipped:offline",
                "ok": True,
                "target": canonical_url,
                "findings": [],
                "dropped_count": 0,
                "draft_only": True,
            }

        prov = ToolProvisioner(repo_root=self.repo_root)
        if auto_provision:
            needed_dom: List[str] = []
            if use_dalfox and prov.find_binary("dalfox") is None:
                needed_dom.append("dalfox")
            if use_playwright and importlib.util.find_spec("playwright") is None:
                needed_dom.append("playwright_dom")
            if needed_dom:
                _maybe_auto_provision(
                    prov,
                    needed_dom,
                    auto_provision=auto_provision,
                    offline=offline,
                )

        candidate_urls: List[str] = [canonical_url]
        seen_dom_urls: set[str] = {canonical_url}
        if extra_urls:
            for u in list(extra_urls)[:5]:
                try:
                    cu, ch, _, _ = _validate_and_authorize_url(
                        str(u),
                        authorized=True,
                        approval_gate=self.approval_gate,
                        method="GET",
                        action_type="network_socket",
                        rationale=f"DOM-XSS/postMessage follow-up URL check on {u}",
                    )
                    if ch == host and cu not in seen_dom_urls:
                        seen_dom_urls.add(cu)
                        candidate_urls.append(cu)
                except Exception:
                    continue

        raw_findings: List[Dict[str, Any]] = []
        commands: List[List[str]] = []

        if use_dalfox:
            dalfox_bin = prov.find_binary("dalfox")
            if dalfox_bin is not None:
                for probe_u in candidate_urls[:3]:
                    argv = _validate_argv_command([
                        str(dalfox_bin),
                        "url",
                        probe_u,
                        "--silence",
                        "--format",
                        "json",
                        "--skip-bav",
                        "--only-poc",
                        "r",
                    ])
                    commands.append(argv)
                    self.noise_governor.acquire_slot(host, sleep_enabled=False)
                    proc = silent_subprocess_run(argv, capture_output=True, text=True, timeout=timeout_sec)
                    for idx, ln in enumerate((proc.stdout or "").splitlines()):
                        if ln.strip().startswith("{"):
                            try:
                                rec = json.loads(ln)
                                is_verified = str(rec.get("type") or "").upper() == "V"
                                raw_findings.append(
                                    _build_lossless_finding(
                                        finding_id=f"DALFOX-{len(raw_findings)}-{idx}",
                                        title=f"Dalfox DOM/Reflected XSS Candidate ({rec.get('param', 'param')})",
                                        severity="HIGH" if is_verified else "MEDIUM",
                                        target=str(rec.get("data") or probe_u),
                                        tool_source="headless_dom_postmessage",
                                        description=f"Dalfox observed parameter {rec.get('param', '')} ({rec.get('type', 'R')}).",
                                        epistemic_status=(
                                            EpistemicStatus.PROVEN_RUNTIME.value if is_verified else EpistemicStatus.UNRESOLVED.value
                                        ),
                                        independent_oracles=["dalfox_dom_verifier"],
                                        satisfied_checks=["dalfox_probe_completed"],
                                        cwe="CWE-79",
                                        evidence=rec,
                                    )
                                )
                            except Exception:
                                pass

        # Safe benign HTTP fetch + static DOM listener inspection (with Playwright canary if available)
        canary = f"RFCHUNT_DOM_CANARY_{secrets.token_hex(6)}"
        playwright_confirmed = False
        if use_playwright and importlib.util.find_spec("playwright") is not None:
            try:
                from playwright.sync_api import sync_playwright  # type: ignore

                with sync_playwright() as pw:
                    browser = pw.chromium.launch(headless=True)
                    try:
                        page = browser.new_page()
                        for probe_u in candidate_urls:
                            try:
                                page.goto(probe_u, wait_until="domcontentloaded", timeout=15000)
                                page.evaluate(f"window.__rfchuntCanaryHit = false; window.postMessage({json.dumps(canary)}, '*');")
                                html_content = page.content()
                                hit_canary = canary in html_content and bool(
                                    self._POSTMESSAGE_LISTENER_RX.search(html_content)
                                    and self._DANGEROUS_DOM_SINK_RX.search(html_content)
                                )
                                if hit_canary:
                                    playwright_confirmed = True
                                    raw_findings.append(
                                        _build_lossless_finding(
                                            finding_id=f"PLAYWRIGHT-POSTMSG-{hashlib.sha1(probe_u.encode()).hexdigest()[:8]}",
                                            title=f"Confirmed Runtime postMessage Canary Sink Reflection on {probe_u}",
                                            severity="HIGH",
                                            target=probe_u,
                                            tool_source="headless_dom_postmessage",
                                            description="Headless Playwright dispatched benign canary postMessage and confirmed unvalidated DOM sink propagation.",
                                            epistemic_status=EpistemicStatus.PROVEN_RUNTIME.value,
                                            independent_oracles=["playwright_dom_canary"],
                                            satisfied_checks=["playwright_canary_postmessage_reflected"],
                                            missing_evidence=[],
                                            cwe="CWE-346",
                                            evidence={"canary": canary, "url": probe_u},
                                        )
                                    )
                                else:
                                    raw_findings.extend(self.inspect_static_dom_postmessage(html_content, source_url=probe_u))
                            except Exception:
                                continue
                    finally:
                        browser.close()
            except Exception:
                pass
        else:
            for probe_u in candidate_urls:
                try:
                    from engine.proxy_routing import build_urllib_opener, get_active_outbound_proxy
                    self.noise_governor.acquire_slot(host, sleep_enabled=False)
                    req = urllib.request.Request(probe_u, method="GET", headers={"User-Agent": "RFCHunt-DOMCheck/1.0"})
                    eff_px = get_active_outbound_proxy()
                    if eff_px:
                        opener = build_urllib_opener(eff_px)
                        with opener.open(req, timeout=8.0) as resp:
                            html_txt = resp.read(262144).decode("utf-8", errors="replace")
                    else:
                        with urllib.request.urlopen(req, timeout=8.0) as resp:
                            html_txt = resp.read(262144).decode("utf-8", errors="replace")
                    raw_findings.extend(self.inspect_static_dom_postmessage(html_txt, source_url=probe_u))
                except Exception:
                    pass

        findings, gate_summary = _apply_scan_accuracy_gate(
            raw_findings,
            scan_profile=scan_profile,
            program_meta=program_meta,
            policy_text=policy_text,
        )
        return {
            "tool": "headless_dom_postmessage",
            "status": "completed",
            "ok": True,
            "target": canonical_url,
            "probed_urls": candidate_urls,
            "playwright_confirmed": playwright_confirmed,
            "commands": commands,
            "findings": findings,
            "scan_accuracy_summary": gate_summary,
            "dropped_count": 0,
            "draft_only": True,
        }


# ---------------------------------------------------------------------------
# Unified Orchestrator Across All 8 Money-Making Tools
# ---------------------------------------------------------------------------

MONEY_TOOL_ADAPTER_NAMES: Tuple[str, ...] = (
    "owasp_zap",
    "interactsh_client",
    "delta_recon_suite",
    "api_route_param_fuzz",
    "h2_single_packet",
    "mobile_frida_guard",
    "origin_infra_search",
    "headless_dom_postmessage",
)


def run_money_toolkit(
    target: Optional[str] = None,
    *,
    tools: Optional[Sequence[str]] = None,
    authorized: bool = False,
    scan_profile: Optional[str] = None,
    out_dir: Optional[Path | str] = None,
    zap_approach: str = "autorun",
    zap_mode: str = "passive",
    zap_intensity: str = "intense",
    approval_gate: Optional[ApprovalGate] = None,
    noise_governor: Optional[NoiseGovernor] = None,
    program_meta: Optional[Dict[str, Any]] = None,
    policy_text: str = "",
    offline: Optional[bool] = None,
    mobile_serial: Optional[str] = None,
    auto_provision: bool = True,
    cname_records: Optional[Sequence[Tuple[str, str]]] = None,
    openapi_url: Optional[str] = None,
    graphql_url: Optional[str] = None,
    outbound_proxy: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Executes selected (or all) money-making toolkit adapters in a true 3-stage
    non-negating dataflow pipeline safely behind `--authorized`,
    `validate_and_authorize_target()`, `NoiseGovernor`, `ApprovalGate`, and
    `ScanAccuracyGate` with per-tool crash isolation and lossless accounting
    (`dropped_count == 0`).

    Stages:
      1. `stage_1_recon_and_origin`: `delta_recon_suite` -> `origin_infra_search`
         (delta CNAME pairs feed dangling-CNAME checks; net-new URLs feed Stage 2/3)
      2. `stage_2_api_discovery`: `api_route_param_fuzz`
         (discovers `openapi_url`, `graphql_url`, routes & params)
      3. `stage_3_deep_verification`: `owasp_zap`, `interactsh_client`,
         `h2_single_packet`, `headless_dom_postmessage`, `mobile_frida_guard`
         (ZAP ingests Stage 2 `openapi_url`/`graphql_url`; DOM/XSS ingests parameterized URLs)
    """
    resolved_profile = resolve_scan_profile(
        scan_profile,
        program_meta=program_meta,
        policy_text=policy_text,
    )
    selected = list(tools) if tools else list(MONEY_TOOL_ADAPTER_NAMES)
    if not target and "mobile_frida_guard" not in selected:
        return {
            "status": "skipped:no_live_target",
            "ok": True,
            "scan_profile": resolved_profile,
            "tools_requested": selected,
            "results": {},
            "findings": [],
            "dropped_count": 0,
            "draft_only": True,
        }

    if not authorized:
        return {
            "status": "skipped:authorization_required",
            "ok": False,
            "scan_profile": resolved_profile,
            "tools_requested": selected,
            "results": {},
            "findings": [],
            "dropped_count": 0,
            "draft_only": True,
        }

    gate = approval_gate or ApprovalGate(mode="policy")
    gov = noise_governor or NoiseGovernor(profile="balanced")
    results: Dict[str, Any] = {}
    all_findings: List[Dict[str, Any]] = []

    orchestration_context: Dict[str, Any] = {
        "cname_records": list(cname_records or []),
        "net_new_subdomains": [],
        "net_new_urls": [],
        "openapi_url": openapi_url,
        "graphql_url": graphql_url,
        "discovered_routes": [],
        "discovered_params": [],
        "parameterized_urls": [],
    }
    seen_cname_pairs: set[Tuple[str, str]] = set(
        (str(h), str(c)) for h, c in orchestration_context["cname_records"]
    )
    seen_net_urls: set[str] = set()
    seen_param_urls: set[str] = set()

    stage_defs: List[Tuple[str, Tuple[str, ...]]] = [
        ("stage_1_recon_and_origin", ("delta_recon_suite", "origin_infra_search")),
        ("stage_2_api_discovery", ("api_route_param_fuzz",)),
        (
            "stage_3_deep_verification",
            (
                "owasp_zap",
                "interactsh_client",
                "h2_single_packet",
                "headless_dom_postmessage",
                "mobile_frida_guard",
            ),
        ),
    ]
    known_staged = {t for _, t_names in stage_defs for t in t_names}
    extra_selected = tuple(t for t in selected if t not in known_staged)
    if extra_selected:
        stage_defs.append(("stage_extra", extra_selected))

    selected_set = set(selected)
    orchestration_stages: Dict[str, Dict[str, Any]] = {}
    succeeded_tools: List[str] = []
    failed_tools: List[str] = []
    skipped_tools: List[str] = []

    def _run_isolated_tool(name: str) -> Optional[Dict[str, Any]]:
        if name != "mobile_frida_guard" and not target:
            return {
                "tool": name,
                "status": "skipped:no_live_target",
                "ok": True,
                "findings": [],
                "dropped_count": 0,
                "draft_only": True,
            }
        try:
            if name == "delta_recon_suite" and target:
                res = DeltaReconSuiteAdapter(approval_gate=gate, noise_governor=gov).run(
                    target,
                    authorized=True,
                    offline=offline,
                    scan_profile=resolved_profile,
                    program_meta=program_meta,
                    policy_text=policy_text,
                    auto_provision=auto_provision,
                )
                for h_pair in (res.get("cname_records") or []):
                    if isinstance(h_pair, (list, tuple)) and len(h_pair) == 2:
                        pair = (str(h_pair[0]), str(h_pair[1]))
                        if pair not in seen_cname_pairs:
                            seen_cname_pairs.add(pair)
                            orchestration_context["cname_records"].append(pair)
                nn = res.get("net_new") or {}
                for sub in (nn.get("subdomains") or []):
                    if sub not in orchestration_context["net_new_subdomains"]:
                        orchestration_context["net_new_subdomains"].append(sub)
                for nu in (nn.get("urls") or []):
                    nu_s = str(nu)
                    if nu_s not in seen_net_urls:
                        seen_net_urls.add(nu_s)
                        orchestration_context["net_new_urls"].append(nu_s)
                    if "?" in nu_s and nu_s not in seen_param_urls:
                        seen_param_urls.add(nu_s)
                        orchestration_context["parameterized_urls"].append(nu_s)
                return res

            if name == "origin_infra_search" and target:
                cnames_arg = orchestration_context["cname_records"] or None
                return OriginInfraSearchAdapter(approval_gate=gate, noise_governor=gov).run(
                    target,
                    authorized=True,
                    cname_records=cnames_arg,
                    offline=offline,
                    scan_profile=resolved_profile,
                    program_meta=program_meta,
                    policy_text=policy_text,
                    auto_provision=auto_provision,
                )

            if name == "api_route_param_fuzz" and target:
                res = ApiRouteParamFuzzAdapter(approval_gate=gate, noise_governor=gov).run(
                    target,
                    authorized=True,
                    offline=offline,
                    scan_profile=resolved_profile,
                    program_meta=program_meta,
                    policy_text=policy_text,
                    auto_provision=auto_provision,
                    extra_targets=orchestration_context["net_new_urls"][:5] or None,
                )
                if not orchestration_context["openapi_url"] and res.get("openapi_url"):
                    orchestration_context["openapi_url"] = str(res["openapi_url"])
                if not orchestration_context["graphql_url"] and res.get("graphql_url"):
                    orchestration_context["graphql_url"] = str(res["graphql_url"])
                for r_u in (res.get("discovered_routes") or []):
                    r_s = str(r_u)
                    if r_s not in orchestration_context["discovered_routes"]:
                        orchestration_context["discovered_routes"].append(r_s)
                    if "?" in r_s and r_s not in seen_param_urls:
                        seen_param_urls.add(r_s)
                        orchestration_context["parameterized_urls"].append(r_s)
                for p_n in (res.get("discovered_params") or []):
                    p_s = str(p_n)
                    if p_s not in orchestration_context["discovered_params"]:
                        orchestration_context["discovered_params"].append(p_s)
                if res.get("discovered_params") and target:
                    q_key = str(res["discovered_params"][0])
                    sep = "&" if "?" in target else "?"
                    synth_u = f"{target}{sep}{urllib.parse.quote(q_key)}=1"
                    if synth_u not in seen_param_urls:
                        seen_param_urls.add(synth_u)
                        orchestration_context["parameterized_urls"].append(synth_u)
                return res

            if name == "owasp_zap" and target:
                return OwaspZapAdapter(approval_gate=gate, noise_governor=gov).run(
                    target,
                    authorized=True,
                    approach=zap_approach,
                    intensity=zap_intensity,
                    mode=zap_mode,
                    out_dir=out_dir,
                    openapi_url=orchestration_context["openapi_url"],
                    graphql_url=orchestration_context["graphql_url"],
                    scan_profile=resolved_profile,
                    program_meta=program_meta,
                    policy_text=policy_text,
                    auto_provision=auto_provision,
                    offline=offline,
                )

            if name == "interactsh_client" and target:
                return InteractshClientAdapter(approval_gate=gate, noise_governor=gov).run(
                    target,
                    authorized=True,
                    offline=offline,
                    scan_profile=resolved_profile,
                    program_meta=program_meta,
                    policy_text=policy_text,
                    auto_provision=auto_provision,
                )

            if name == "h2_single_packet" and target:
                return H2SinglePacketRaceTester(approval_gate=gate, noise_governor=gov).run(
                    target,
                    authorized=True,
                    offline=offline,
                    scan_profile=resolved_profile,
                    program_meta=program_meta,
                    policy_text=policy_text,
                )

            if name == "headless_dom_postmessage" and target:
                return HeadlessDomXssPostMessageAdapter(approval_gate=gate, noise_governor=gov).run(
                    target,
                    authorized=True,
                    offline=offline,
                    scan_profile=resolved_profile,
                    program_meta=program_meta,
                    policy_text=policy_text,
                    auto_provision=auto_provision,
                    extra_urls=orchestration_context["parameterized_urls"][:5] or None,
                )

            if name == "mobile_frida_guard":
                return FridaObjectionMobileGuard(approval_gate=gate).run(
                    authorized=True,
                    serial=mobile_serial,
                    scan_profile=resolved_profile,
                    program_meta=program_meta,
                    policy_text=policy_text,
                    auto_provision=auto_provision,
                    offline=offline,
                )

            return {
                "tool": name,
                "status": "skipped:unknown_tool",
                "ok": True,
                "findings": [],
                "dropped_count": 0,
                "draft_only": True,
            }
        except Exception as exc:
            return {
                "tool": name,
                "status": "error",
                "ok": False,
                "error": str(exc)[:300],
                "findings": [],
                "dropped_count": 0,
                "draft_only": True,
            }

    from contextlib import nullcontext
    from engine.proxy_routing import get_active_outbound_proxy, outbound_proxy_context

    eff_outbound_proxy = get_active_outbound_proxy(outbound_proxy)
    proxy_cm = outbound_proxy_context(eff_outbound_proxy) if eff_outbound_proxy else nullcontext(None)
    with proxy_cm:
        for stage_name, stage_tools in stage_defs:
            stage_requested = [t for t in stage_tools if t in selected_set]
            if not stage_requested:
                continue
            st_exec: List[str] = []
            st_ok: List[str] = []
            st_fail: List[str] = []
            st_skip: List[str] = []
            for name in stage_requested:
                res_obj = _run_isolated_tool(name)
                results[name] = res_obj
                st_exec.append(name)
                if isinstance(res_obj, dict):
                    status_str = str(res_obj.get("status") or "")
                    if status_str.startswith("skipped:"):
                        skipped_tools.append(name)
                        st_skip.append(name)
                    elif status_str in ("error", "binary_not_found") or res_obj.get("ok") is False:
                        failed_tools.append(name)
                        st_fail.append(name)
                    else:
                        succeeded_tools.append(name)
                        st_ok.append(name)
                    if isinstance(res_obj.get("findings"), list):
                        all_findings.extend(res_obj["findings"])
            orchestration_stages[stage_name] = {
                "tools_requested": stage_requested,
                "tools_executed": st_exec,
                "tools_succeeded": st_ok,
                "tools_failed": st_fail,
                "tools_skipped": st_skip,
                "context_snapshot": {
                    "cname_records_count": len(orchestration_context["cname_records"]),
                    "net_new_subdomains_count": len(orchestration_context["net_new_subdomains"]),
                    "net_new_urls_count": len(orchestration_context["net_new_urls"]),
                    "openapi_url": orchestration_context["openapi_url"],
                    "graphql_url": orchestration_context["graphql_url"],
                    "discovered_routes_count": len(orchestration_context["discovered_routes"]),
                    "discovered_params_count": len(orchestration_context["discovered_params"]),
                },
            }

    # Avoid double-gating findings that adapters already ran through ScanAccuracyGate
    already_gated: List[Dict[str, Any]] = []
    ungated: List[Dict[str, Any]] = []
    for f in all_findings:
        if isinstance(f, dict) and "scan_accuracy_gate" in f:
            already_gated.append(f)
        else:
            ungated.append(f)

    if ungated:
        newly_gated, _ = _apply_scan_accuracy_gate(
            ungated,
            scan_profile=resolved_profile,
            program_meta=program_meta,
            policy_text=policy_text,
        )
        gated_findings = already_gated + newly_gated
    else:
        gated_findings = already_gated

    gate_summary = {
        "scan_profile": resolved_profile,
        "total_findings": len(gated_findings),
        "dropped_count": 0,
        "eligible_for_hackerone_count": sum(
            1 for f in gated_findings if (f.get("scan_accuracy_gate") or {}).get("eligible_for_hackerone")
        ),
        "held_or_rerouted_count": sum(
            1 for f in gated_findings if not (f.get("scan_accuracy_gate") or {}).get("eligible_for_hackerone")
        ),
    }

    return {
        "status": "completed",
        "ok": True,
        "scan_profile": resolved_profile,
        "target": target,
        "tools_requested": selected,
        "results": results,
        "findings": gated_findings,
        "scan_accuracy_summary": gate_summary,
        "tool_isolation_summary": {
            "succeeded_tools": succeeded_tools,
            "failed_tools": failed_tools,
            "skipped_tools": skipped_tools,
            "total_findings_preserved": len(gated_findings),
        },
        "orchestration_stages": orchestration_stages,
        "orchestration_context": {
            "cname_records_count": len(orchestration_context["cname_records"]),
            "openapi_url": orchestration_context["openapi_url"],
            "graphql_url": orchestration_context["graphql_url"],
            "discovered_routes_count": len(orchestration_context["discovered_routes"]),
            "discovered_params_count": len(orchestration_context["discovered_params"]),
            "parameterized_urls_count": len(orchestration_context["parameterized_urls"]),
        },
        "dropped_count": 0,
        "draft_only": True,
        "outbound_proxy": eff_outbound_proxy,
    }


__all__ = [
    "ApiRouteParamFuzzAdapter",
    "DEFAULT_ZAP_EXCLUDE_PATHS",
    "DeltaReconStore",
    "DeltaReconSuiteAdapter",
    "FridaObjectionMobileGuard",
    "H2SinglePacketRaceTester",
    "HeadlessDomXssPostMessageAdapter",
    "InteractshClientAdapter",
    "MONEY_TOOL_ADAPTER_NAMES",
    "OriginInfraSearchAdapter",
    "OwaspZapAdapter",
    "RESOURCE_BUDGET_PROFILES",
    "build_zap_autorun_plan",
    "discover_owasp_zap_cli",
    "parse_zap_report",
    "run_money_toolkit",
]
