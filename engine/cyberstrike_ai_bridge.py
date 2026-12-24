"""
Defensive, Read-Only & Authorization-Gated CyberStrikeAI Bridge (`engine/cyberstrike_ai_bridge.py`).
====================================================================================================

Integrates `Sycun/CyberStrikeAI` (`https://github.com/Sycun/CyberStrikeAI`, Apache-2.0) into
RFCHunt's `--all` and `--ensemble` workflows with non-negotiable defensive safety guardrails:

  1. **Strictly Non-Destructive / Read-Only Boundary (Zero C2 / Webshell / Exploit Execution)**:
     - RFCHunt NEVER invokes CyberStrikeAI's C2 (`internal/c2/`), webshell managers, implant
       generators, or autonomous offensive execution endpoints (`POST /api/agent`, `/api/batch`,
       `/api/c2`, `/api/webshell`).
     - Live REST API integration permits strictly read-only `GET` requests to `/api/health`
       (400 ms probe timeout) and `/api/vulnerabilities` to ingest recorded vulnerability reports.
  2. **Fail-Closed Target Authorization & SSRF Defense**:
     - Any non-loopback `api_url` or remote target MUST pass `validate_and_authorize_target()`
       with `authorized=True` (blocking RFC 1918, cloud metadata, link-local, and unauthorized
       external hosts fail-closed).
     - Default API base URL is loopback-only (`http://127.0.0.1:8080`) and is probed only when
       explicitly configured or when online mode permits local service discovery.
  3. **Deterministic Offline Config, YAML Recipe, Role & Export Auditor**:
     - Works 100% offline with zero subprocesses on 8 GB RAM laptops.
     - Parses exported CyberStrikeAI JSON vulnerability reports (`cyberstrike*.json` under
       `reports/cyberstrike_runs/` or the target directory).
     - Audits CyberStrikeAI deployments (`config.yaml`, `config.example.yaml`, `cyberstrike.json`,
       `tools/*.yaml`, `roles/*.yaml`, `skills/`) for high-risk exposures documented by Microsoft
       Security and Elastic Security Labs: exposed `0.0.0.0` listeners, disabled authentication,
       unauthenticated non-loopback MCP servers, hardcoded API keys/secrets (strictly redacted),
       enabled C2/webshell/unsafe shell command interpolation, and weak/default admin passwords.
  4. **Lean 4 4-State Epistemic Lattice & Lossless Zero-Skip Accounting**:
     - Imported CyberStrikeAI API/export findings are tagged `correlated_oracles=["llm_cyberstrike_ai"]`,
       `independent_oracles=[]`, `evidence_lane="SPECULATIVE_HYPOTHESIS"`, `poe_level=1`, and
       grounded via `ClaimPreconditionVerifier` + `attach_epistemic_metadata` (never auto-promoted
       past `UNRESOLVED` without an independent oracle).
     - Preserves `dropped_count == 0` across both `general` and `hackerone` scan profiles.
"""

from __future__ import annotations

import ast
import io
import json
import logging
import os
import re
import shutil
import time
import tokenize
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
from enum import Enum
from pathlib import Path
from typing import Any

from engine.epistemic_state import (
    EpistemicStatus,
    _extract_oracles_from_finding,
    attach_epistemic_metadata,
    has_flaky_reproduction,
    is_correlated_oracle_name,
)

logger = logging.getLogger("rfchunt.cyberstrike_ai")

CYBERSTRIKE_REPO_URL: str = "https://github.com/Sycun/CyberStrikeAI.git"
CYBERSTRIKE_ZIP_URL: str = "https://github.com/Sycun/CyberStrikeAI/archive/refs/heads/main.zip"
CYBERSTRIKE_PROJECT_URL: str = "https://github.com/Sycun/CyberStrikeAI"
DEFAULT_LOOPBACK_API_URL: str = "http://127.0.0.1:8080"
DEFAULT_LOOPBACK_MCP_URL: str = "http://127.0.0.1:8081/mcp"

HEALTH_PROBE_TIMEOUT_SEC: float = 0.4
API_FETCH_TIMEOUT_SEC: float = 5.0
MAX_RESPONSE_BYTES: int = 4 * 1024 * 1024  # 4 MB bounded read
MAX_API_PAGES: int = 50
MAX_SCAN_FILES: int = 400
MAX_FILE_BYTES: int = 256 * 1024
MAX_LINE_SCAN_BYTES: int = 32 * 1024 * 1024  # 32 MB streaming line-count cap
MAX_AST_FILE_BYTES: int = 2 * 1024 * 1024  # 2 MB full-file Python AST cap

ALLOWED_MODES: frozenset[str] = frozenset({"auto", "audit", "api"})
ALLOWED_READONLY_API_PATHS: tuple[str, ...] = (
    "/api/health",
    "/api/auth/validate",
    "/api/vulnerabilities",
)

FORBIDDEN_CYBERSTRIKE_PATH_TOKENS: tuple[str, ...] = (
    "/api/c2",
    "/c2/",
    "webshell",
    "implant",
    "beacon",
    "/api/agent",
    "/api/batch",
    "/api/exploit",
    "/api/attack",
    "/api/exec",
    "/api/shell",
    "reverse_shell",
    "post_exploit",
)

_SKIP_DIRS: frozenset[str] = frozenset({
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "dist",
    "build",
    "target",
    ".pytest_cache",
    ".pytest_temp",
    ".pytest_tmp_e2e",
    "rfcs",
    "runs",
    "bin",
    "tools",
})

_SEV_MAP: dict[str, str] = {
    "critical": "CRITICAL",
    "crit": "CRITICAL",
    "high": "HIGH",
    "medium": "MEDIUM",
    "med": "MEDIUM",
    "moderate": "MEDIUM",
    "low": "LOW",
    "info": "INFO",
    "informational": "INFO",
}

_WEAK_PASSWORDS: frozenset[str] = frozenset({
    "admin",
    "admin123",
    "password",
    "password123",
    "123456",
    "12345678",
    "cyberstrike",
    "cyberstrike123",
    "changeme",
    "root",
    "test",
    "default",
})

_SECRET_PLACEHOLDERS: frozenset[str] = frozenset({
    "",
    "your-api-key",
    "your_api_key",
    "your-secret-key",
    "your_secret_key",
    "changeme",
    "change-me",
    "replace-me",
    "example",
    "placeholder",
    "none",
    "null",
    "true",
    "false",
    "xxx",
    "sk-xxx",
    "sk-your-key",
    "sk-placeholder",
})

_BIND_WILDCARD_RE = re.compile(
    r"""^\s*["']?(?:host|listen|bind|bind_addr|address|server_host)["']?\s*[:=]\s*["']?(0\.0\.0\.0|::|\[::\])(?::\d+)?["']?\s*,?""",
    re.IGNORECASE,
)
_AUTH_DISABLED_RE = re.compile(
    r"""^\s*["']?(?:auth_enabled|enable_auth|require_auth|authentication)["']?\s*[:=]\s*["']?(?:false|0|off|disabled|none)["']?\s*,?""",
    re.IGNORECASE,
)
_MCP_ALLOW_GLOBAL_RE = re.compile(
    r"""^\s*["']?allow_global_access["']?\s*[:=]\s*["']?(?:true|1|on)["']?\s*,?""",
    re.IGNORECASE,
)
_YAML_TOP_SECTION_RE = re.compile(r"^([A-Za-z0-9_-]+)\s*:\s*(?:#.*)?$")
_JSON_SECTION_OPEN_RE = re.compile(r"""^\s*["'](mcp|auth|c2|webshell|implant|server|hitl|security)["']\s*:\s*\{""", re.IGNORECASE)
_SECTION_ENABLED_FALSE_RE = re.compile(
    r"""^\s+["']?enabled["']?\s*[:=]\s*["']?(?:false|0|off)["']?\s*,?(?:\s*#.*)?$""",
    re.IGNORECASE,
)
_SECTION_ENABLED_TRUE_RE = re.compile(
    r"""^\s+["']?enabled["']?\s*[:=]\s*["']?(?:true|1|on)["']?\s*,?(?:\s*#.*)?$""",
    re.IGNORECASE,
)
_SECRET_ASSIGN_RE = re.compile(
    r"""^\s*["']?(?:api_key|openai_api_key|anthropic_api_key|deepseek_api_key|llm_api_key|brave_api_key|tavily_api_key|keenable_api_key|jwt_secret|secret_key|auth_token|bearer_token|access_token|auth_header_value|bot_token|client_secret|app_secret|encoding_aes_key)["']?\s*[:=]\s*["']?([^"'\s#,]+)["']?\s*,?""",
    re.IGNORECASE,
)
_PASSWORD_ASSIGN_RE = re.compile(
    r"""^\s*["']?(?:password|admin_password|default_password)["']?\s*[:=]\s*["']?([^"'\s#,]+)["']?\s*,?""",
    re.IGNORECASE,
)
_UNSAFE_SHELL_RECIPE_RE = re.compile(
    r"""(?:(?:sh|bash|cmd(?:\.exe)?|powershell(?:\.exe)?)\s+(?:-c|/c|-command)\b.*(?:\{\{|\$\{|\$target|\$input|\{target\}|\{host\}))|(?:\b(?:c2_server|webshell_exec|reverse_shell|meterpreter)\b)""",
    re.IGNORECASE,
)
_VULN_TYPE_CWE_MAP: dict[str, str] = {
    "sql_injection": "CWE-89",
    "sqli": "CWE-89",
    "xss": "CWE-79",
    "cross_site_scripting": "CWE-79",
    "ssrf": "CWE-918",
    "server_side_request_forgery": "CWE-918",
    "command_injection": "CWE-78",
    "os_command_injection": "CWE-78",
    "rce": "CWE-78",
    "code_injection": "CWE-94",
    "path_traversal": "CWE-22",
    "directory_traversal": "CWE-22",
    "lfi": "CWE-22",
    "idor": "CWE-639",
    "bola": "CWE-639",
    "xxe": "CWE-611",
    "ssti": "CWE-1336",
    "deserialization": "CWE-502",
    "insecure_deserialization": "CWE-502",
    "auth_bypass": "CWE-287",
    "authentication_bypass": "CWE-287",
    "broken_access_control": "CWE-284",
    "privilege_escalation": "CWE-269",
    "open_redirect": "CWE-601",
    "csrf": "CWE-352",
    "hardcoded_secret": "CWE-798",
    "hardcoded_credentials": "CWE-798",
    "info_disclosure": "CWE-200",
    "information_disclosure": "CWE-200",
    "prototype_pollution": "CWE-1321",
    "jwt": "CWE-347",
}
_CYBERSTRIKE_CONFIG_HINTS: tuple[str, ...] = (
    "cyberstrike",
    "mcp",
    "multiagent",
    "security_tools",
    "openai",
    "deepseek",
    "server:",
    "roles_dir",
    "tools_dir",
)


def _norm_severity(raw: Any, default: str = "MEDIUM") -> str:
    return _SEV_MAP.get(str(raw or "").strip().lower(), default)


def _redact_value(value: str) -> str:
    raw = str(value or "").strip()
    if not raw:
        return "[REDACTED]"
    try:
        from engine.ensemble_orchestrator import redact_secret_value

        return redact_secret_value(raw)
    except (ImportError, ValueError, TypeError, AttributeError):
        if len(raw) <= 8:
            return "[REDACTED]"
        return f"{raw[:4]}...{raw[-2:]}"


def _sanitize_url_for_report(url: str | None) -> str | None:
    if not url:
        return None
    try:
        parsed = urllib.parse.urlsplit(str(url).strip())
        if not parsed.scheme or not parsed.hostname:
            return None
        host_disp = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
        netloc = f"{host_disp}:{parsed.port}" if parsed.port else host_disp
        return urllib.parse.urlunsplit((parsed.scheme.lower(), netloc, parsed.path or "", "", ""))
    except (ValueError, TypeError):
        return None


def _is_offline_env() -> bool:
    return bool(
        os.environ.get("RFCHUNT_OFFLINE") == "1"
        or "PYTEST_CURRENT_TEST" in os.environ
        or bool(os.environ.get("CI"))
        or bool(os.environ.get("GITHUB_ACTIONS"))
    )


def _is_loopback_host(host: str) -> bool:
    try:
        from engine.safe_network_validator import is_explicit_loopback_host

        return bool(is_explicit_loopback_host(host))
    except (ImportError, ValueError, TypeError):
        low = str(host or "").strip().lower().strip("[]")
        return low in ("127.0.0.1", "localhost", "::1") or low.startswith("127.")


def validate_cyberstrike_api_url(
    api_url: str,
    *,
    authorized: bool = False,
) -> tuple[bool, str, str | None]:
    """
    Fail-closed URL validation for read-only CyberStrikeAI API access.
    - Allows only `http` or `https`.
    - Rejects any URL referencing forbidden offensive/C2/webshell paths.
    - Enforces `validate_and_authorize_target()` for non-loopback hosts.
    Returns `(ok, reason, normalized_base_url)`.
    """
    raw = str(api_url or "").strip()
    if not raw:
        return False, "empty_api_url", None
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw) or any(ch.isspace() for ch in raw):
        return False, "control_or_whitespace_characters_in_url", None

    parsed = urllib.parse.urlsplit(raw)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        return False, f"unsupported_scheme:{scheme or 'none'}", None
    hostname = (parsed.hostname or "").strip()
    if not hostname:
        return False, "missing_hostname", None
    if parsed.username or parsed.password:
        return False, "embedded_url_credentials_forbidden", None

    lower_path = (parsed.path or "").lower()
    for bad_tok in FORBIDDEN_CYBERSTRIKE_PATH_TOKENS:
        if bad_tok in lower_path:
            return False, f"forbidden_offensive_endpoint:{bad_tok}", None

    if not _is_loopback_host(hostname):
        from engine.safe_network_validator import validate_and_authorize_target

        ok_auth, auth_reason = validate_and_authorize_target(hostname, authorized=authorized)
        if not ok_auth:
            return False, f"authorization_required:{auth_reason}", None

    host_disp = f"[{hostname}]" if ":" in hostname else hostname
    netloc = f"{host_disp}:{parsed.port}" if parsed.port else host_disp
    base_path = (parsed.path or "").rstrip("/")
    base_url = urllib.parse.urlunsplit((scheme, netloc, base_path, "", ""))
    return True, "ok", base_url


@dataclass
class CyberStrikeInstallation:
    binary_path: str | None = None
    repo_root: str | None = None
    has_go_server_source: bool = False
    has_config_example: bool = False
    tools_yaml_count: int = 0
    roles_yaml_count: int = 0
    skills_count: int = 0
    go_binary: str | None = None
    is_shallow_clone: bool = False
    installed: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def discover_cyberstrike_installation(repo_root: Path | None = None) -> CyberStrikeInstallation:
    """Discovers local `Sycun/CyberStrikeAI` binaries or cloned repository under `tools/cyberstrike-ai/`."""
    base = Path(repo_root).resolve(strict=False) if repo_root else Path(__file__).resolve().parent.parent
    cs_root = base / "tools" / "cyberstrike-ai"
    exe_suffix = ".exe" if os.name == "nt" else ""

    candidate_bins: list[Path] = [
        base / "tools" / "bin" / f"cyberstrike{exe_suffix}",
        base / "tools" / "bin" / f"cyberstrike-server{exe_suffix}",
        base / "bin" / f"cyberstrike{exe_suffix}",
        base / "bin" / f"cyberstrike-server{exe_suffix}",
        cs_root / f"cyberstrike{exe_suffix}",
        cs_root / f"cyberstrike-server{exe_suffix}",
        cs_root / "bin" / f"cyberstrike{exe_suffix}",
    ]
    found_bin: str | None = None
    for cand in candidate_bins:
        if cand.is_file():
            found_bin = str(cand)
            break
    if found_bin is None:
        for name in ("cyberstrike", "cyberstrike-server", "cyberstrike-ai"):
            hit = shutil.which(name)
            if hit:
                found_bin = hit
                break

    has_server_src = (cs_root / "cmd" / "server" / "main.go").is_file()
    has_cfg_ex = (cs_root / "config.example.yaml").is_file() or (cs_root / "config.yaml").is_file()
    tools_dir = cs_root / "tools"
    roles_dir = cs_root / "roles"
    skills_dir = cs_root / "skills"

    tools_cnt = len(list(tools_dir.glob("*.y*ml"))) if tools_dir.is_dir() else 0
    roles_cnt = len(list(roles_dir.glob("*.y*ml"))) if roles_dir.is_dir() else 0
    skills_cnt = len(list(skills_dir.rglob("SKILL.md"))) if skills_dir.is_dir() else 0
    repo_present = bool(has_server_src or has_cfg_ex or tools_cnt > 0 or roles_cnt > 0)
    is_shallow = bool(repo_present and (cs_root / ".git" / "shallow").is_file())

    return CyberStrikeInstallation(
        binary_path=found_bin,
        repo_root=str(cs_root) if repo_present else None,
        has_go_server_source=has_server_src,
        has_config_example=has_cfg_ex,
        tools_yaml_count=tools_cnt,
        roles_yaml_count=roles_cnt,
        skills_count=skills_cnt,
        go_binary=shutil.which("go"),
        is_shallow_clone=is_shallow,
        installed=bool((found_bin or repo_present) and not is_shallow),
    )


def _infer_cwe_from_vuln_type(vuln_type: str) -> str:
    norm = re.sub(r"[^a-z0-9]+", "_", str(vuln_type or "").strip().lower()).strip("_")
    if not norm:
        return "CWE-20"
    if norm in _VULN_TYPE_CWE_MAP:
        return _VULN_TYPE_CWE_MAP[norm]
    for tok, cwe in _VULN_TYPE_CWE_MAP.items():
        if tok in norm:
            return cwe
    return "CWE-20"


def _normalize_cyberstrike_vulnerability(
    item: Mapping[str, Any],
    *,
    index: int,
    source_label: str,
    target_fallback: str,
) -> dict[str, Any]:
    """
    Normalizes an exported or read-only API CyberStrikeAI vulnerability record into RFCHunt's
    lossless finding schema while strictly capping unverified agent output at `UNRESOLVED` /
    `SPECULATIVE_HYPOTHESIS` (`poe_level=1`).
    """
    rid = str(item.get("id") or item.get("rule_id") or item.get("vuln_id") or f"CYBERSTRIKE-VULN-{index:03d}").strip()
    title_raw = str(item.get("title") or item.get("name") or item.get("vulnerability") or rid).strip()
    sev = _norm_severity(item.get("severity") or item.get("risk") or item.get("level"), "MEDIUM")
    vuln_type = str(item.get("type") or item.get("vulnerability_type") or "").strip()
    explicit_cwe = str(item.get("cwe") or item.get("cwe_id") or "").strip().upper()
    if explicit_cwe:
        cwe_raw = f"CWE-{explicit_cwe}" if explicit_cwe.isdigit() else explicit_cwe
    else:
        cwe_raw = _infer_cwe_from_vuln_type(vuln_type)
    fpath = str(
        item.get("file_path")
        or item.get("file")
        or item.get("target")
        or item.get("url")
        or item.get("location")
        or target_fallback
    ).strip()
    try:
        line_no = max(1, int(item.get("line_number") or item.get("line") or 1))
    except (TypeError, ValueError):
        line_no = 1
    desc = str(item.get("description") or item.get("summary") or item.get("impact") or title_raw).strip()[:600]
    remed = str(
        item.get("recommendation")
        or item.get("remediation")
        or item.get("solution")
        or item.get("fix")
        or "Validate this CyberStrikeAI lead independently via deterministic AST/Z3/runtime PoE before disclosure."
    ).strip()[:400]

    finding: dict[str, Any] = {
        "rule_id": rid if rid.upper().startswith("CYBERSTRIKE") else f"CYBERSTRIKE-{rid}",
        "title": f"CyberStrikeAI: {title_raw}",
        "severity": sev,
        "cwe": cwe_raw or "CWE-20",
        "file_path": fpath,
        "line_number": line_no,
        "description": desc,
        "remediation": remed,
        "scanner": "CyberStrikeAI",
        "source": source_label,
        "evidence_lane": "SPECULATIVE_HYPOTHESIS",
        "finding_tier": "MANUAL_REVIEW_LEAD",
        "verification_status": "UNVERIFIED_EXTERNAL_AGENT_LEAD",
        "poe_level": 1,
        "verified": False,
        "reproduced": False,
        "runtime_poe_verified": False,
        "independent_oracles": [],
        "correlated_oracles": ["llm_cyberstrike_ai"],
    }
    if vuln_type:
        finding["vulnerability_type"] = vuln_type
    if item.get("evidence"):
        finding["evidence"] = str(item.get("evidence")).strip()[:800]
    if item.get("reproduction_steps"):
        finding["reproduction_steps"] = str(item.get("reproduction_steps")).strip()[:800]
    if item.get("preconditions"):
        finding["preconditions"] = str(item.get("preconditions")).strip()[:400]
    if item.get("impact"):
        finding["impact"] = str(item.get("impact")).strip()[:400]
    cs_status = str(item.get("status") or "").strip().lower()
    if cs_status:
        finding["cyberstrike_status"] = cs_status
    if item.get("target_host"):
        finding["target_host"] = str(item.get("target_host")).strip()
    if item.get("target_domain"):
        finding["target_domain"] = str(item.get("target_domain")).strip()
    return attach_epistemic_metadata(finding)


def _extract_vuln_items_from_json(data: Any) -> list[dict[str, Any]]:
    raw_items: list[dict[str, Any]] = []
    if isinstance(data, list):
        raw_items.extend(x for x in data if isinstance(x, dict))
    elif isinstance(data, dict):
        for key in ("vulnerabilities", "findings", "issues", "results", "items", "data"):
            val = data.get(key)
            if isinstance(val, list):
                raw_items.extend(x for x in val if isinstance(x, dict))
            elif isinstance(val, dict):
                for sub_k in ("vulnerabilities", "findings", "items", "list"):
                    if isinstance(val.get(sub_k), list):
                        raw_items.extend(x for x in val[sub_k] if isinstance(x, dict))
        if not raw_items and (data.get("title") or data.get("name")) and (data.get("severity") or data.get("cwe")):
            raw_items.append(data)
    return raw_items


class CyberStrikeAIBridge:
    """
    Defensive, read-only & authorization-gated bridge for `Sycun/CyberStrikeAI`.
    Never starts C2 servers, webshells, or autonomous attack agents.
    """

    SCANNER_NAME = "CyberStrikeAI"

    @classmethod
    def evaluate_resources(
        cls,
        *,
        capabilities: Any = None,
        target_path: str = ".",
        repo_root: Path | None = None,
    ) -> dict[str, Any]:
        """Evaluates live host resources via RFCHunt's dynamic `RESOURCE_BUDGET_PROFILES`."""
        from engine.ensemble_orchestrator import evaluate_resource_budget

        res_snapshot: dict[str, Any] | None = None
        docker_ok: bool | None = None
        if capabilities is not None:
            res_snapshot = {
                "total_ram_gb": float(getattr(capabilities, "total_ram_gb", 8.0)),
                "free_ram_gb": float(getattr(capabilities, "free_ram_gb", 0.0)),
                "cpu_count": int(getattr(capabilities, "cpu_count", 2)),
                "free_disk_gb": float(getattr(capabilities, "free_disk_gb", 0.0)),
                "docker_daemon": bool(getattr(capabilities, "docker_daemon", False)),
            }
            docker_ok = bool(getattr(capabilities, "docker_daemon", False))

        budget = evaluate_resource_budget(
            "cyberstrike_ai",
            resources=res_snapshot,
            docker_daemon=docker_ok,
            target_path=str(target_path) if os.path.exists(str(target_path)) else ".",
        )
        install = discover_cyberstrike_installation(repo_root=repo_root)
        return {
            "eligible": bool(budget.get("eligible", True)),
            "reasons": list(budget.get("reasons") or []),
            "resources": dict(budget.get("resources") or {}),
            "thresholds": dict(budget.get("thresholds") or {}),
            "installation": install.to_dict(),
        }

    @classmethod
    def _http_get_json(
        cls,
        url: str,
        *,
        token: str | None = None,
        timeout: float = API_FETCH_TIMEOUT_SEC,
    ) -> tuple[int, Any | None, str | None]:
        """
        Executes a strictly read-only HTTP GET with bounded response size and
        fail-closed redirect blocking (prevents SSRF redirect bypasses to cloud
        metadata, non-authorized hosts, or forbidden C2/offensive endpoints and
        prevents Authorization Bearer token leakage across redirects).
        """
        headers = {
            "Accept": "application/json",
            "User-Agent": "RFCHunt-CyberStrikeAI-ReadOnlyBridge/1.0",
        }
        tok = str(token or "").strip()
        if tok:
            headers["Authorization"] = f"Bearer {tok}"

        class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
            def redirect_request(
                self,
                req: urllib.request.Request,
                fp: Any,
                code: int,
                msg: str,
                headers: Any,
                newurl: str,
            ) -> None:
                raise urllib.error.HTTPError(
                    req.full_url,
                    code,
                    f"redirect_blocked_fail_closed:{code}",
                    headers,
                    fp,
                )

        opener = urllib.request.build_opener(_NoRedirectHandler())
        req = urllib.request.Request(url, headers=headers, method="GET")
        try:
            with opener.open(req, timeout=timeout) as resp:
                status = int(getattr(resp, "status", 200) or 200)
                raw = resp.read(MAX_RESPONSE_BYTES + 1)
                if len(raw) > MAX_RESPONSE_BYTES:
                    return status, None, f"response_exceeded_{MAX_RESPONSE_BYTES}_bytes"
                text = raw.decode("utf-8", errors="replace").strip()
                if not text:
                    return status, {}, None
                try:
                    return status, json.loads(text), None
                except json.JSONDecodeError as exc:
                    return status, None, f"invalid_json:{exc}"
        except urllib.error.HTTPError as exc:
            code = int(exc.code or 0)
            reason = str(getattr(exc, "reason", "") or "")
            if reason.startswith("redirect_blocked_fail_closed:"):
                return code, None, reason
            return code, None, f"http_{code}"
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            return 0, None, str(exc)[:180]

    @classmethod
    def fetch_readonly_api_vulnerabilities(
        cls,
        api_url: str,
        *,
        token: str | None = None,
        authorized: bool = False,
        target_fallback: str = ".",
    ) -> dict[str, Any]:
        """
        Probes `GET /api/health` (400 ms timeout; falling back to upstream
        CyberStrikeAI's `GET /api/auth/validate` on HTTP 404) and ingests all pages
        of `GET /api/vulnerabilities` from an authorized or loopback instance.
        Strictly read-only; never follows redirects and never calls offensive `POST` endpoints.
        """
        ok_url, reason, base_url = validate_cyberstrike_api_url(api_url, authorized=authorized)
        if not ok_url or not base_url:
            return {
                "status": f"blocked:{reason}",
                "api_url": _sanitize_url_for_report(api_url),
                "reachable": False,
                "findings": [],
                "error": reason,
            }

        health_endpoint = "/api/health"
        health_url = f"{base_url}{health_endpoint}"
        h_status, h_payload, h_err = cls._http_get_json(
            health_url,
            token=token,
            timeout=HEALTH_PROBE_TIMEOUT_SEC,
        )
        if h_status == 0:
            return {
                "status": "api_unreachable",
                "api_url": _sanitize_url_for_report(base_url),
                "reachable": False,
                "findings": [],
                "error": h_err,
            }
        if h_err and h_err.startswith("redirect_blocked_fail_closed:"):
            return {
                "status": f"blocked:{h_err}",
                "api_url": _sanitize_url_for_report(base_url),
                "reachable": True,
                "health_status": h_status,
                "findings": [],
                "error": h_err,
            }
        if h_status == 404:
            # Upstream Sycun/CyberStrikeAI exposes GET /api/auth/validate rather than /api/health
            val_status, val_payload, val_err = cls._http_get_json(
                f"{base_url}/api/auth/validate",
                token=token,
                timeout=HEALTH_PROBE_TIMEOUT_SEC,
            )
            if val_status != 0:
                health_endpoint = "/api/auth/validate"
                h_status, h_payload, h_err = val_status, val_payload, val_err
                if h_err and h_err.startswith("redirect_blocked_fail_closed:"):
                    return {
                        "status": f"blocked:{h_err}",
                        "api_url": _sanitize_url_for_report(base_url),
                        "reachable": True,
                        "health_endpoint": health_endpoint,
                        "health_status": h_status,
                        "findings": [],
                        "error": h_err,
                    }

        vulns_url = f"{base_url}/api/vulnerabilities"
        v_status, v_payload, v_err = cls._http_get_json(
            vulns_url,
            token=token,
            timeout=API_FETCH_TIMEOUT_SEC,
        )
        if v_err and v_err.startswith("redirect_blocked_fail_closed:"):
            return {
                "status": f"blocked:{v_err}",
                "api_url": _sanitize_url_for_report(base_url),
                "reachable": True,
                "health_endpoint": health_endpoint,
                "health_status": h_status,
                "findings": [],
                "error": v_err,
            }
        if v_status not in (200, 201) or v_payload is None:
            return {
                "status": "api_fetch_error" if v_status not in (401, 403) else "api_auth_required",
                "api_url": _sanitize_url_for_report(base_url),
                "reachable": True,
                "health_endpoint": health_endpoint,
                "health_status": h_status,
                "health": h_payload if isinstance(h_payload, dict) else None,
                "findings": [],
                "error": v_err or f"http_{v_status}",
            }

        raw_items = _extract_vuln_items_from_json(v_payload)
        pages_fetched = 1
        seen_ids: set[str] = {
            str(it.get("id")).strip()
            for it in raw_items
            if isinstance(it, dict) and str(it.get("id") or "").strip()
        }

        # Follow upstream CyberStrikeAI pagination (`total_pages` / `total` / `page_size`) losslessly
        if isinstance(v_payload, dict):
            try:
                total_pages = int(v_payload.get("total_pages") or 1)
            except (TypeError, ValueError):
                total_pages = 1
            try:
                page_size = int(v_payload.get("page_size") or v_payload.get("limit") or len(raw_items) or 20)
            except (TypeError, ValueError):
                page_size = max(len(raw_items), 20)
            try:
                total_count = int(v_payload.get("total") or len(raw_items))
            except (TypeError, ValueError):
                total_count = len(raw_items)
            if total_pages <= 1 and page_size > 0 and total_count > len(raw_items):
                total_pages = (total_count + page_size - 1) // page_size
            target_pages = min(max(1, total_pages), MAX_API_PAGES)
            limit_param = min(max(1, page_size), 100)
            for page_num in range(2, target_pages + 1):
                p_url = f"{base_url}/api/vulnerabilities?page={page_num}&limit={limit_param}"
                p_status, p_payload, p_err = cls._http_get_json(
                    p_url,
                    token=token,
                    timeout=API_FETCH_TIMEOUT_SEC,
                )
                if p_status not in (200, 201) or p_payload is None or (p_err and p_err.startswith("redirect_blocked_fail_closed:")):
                    break
                page_items = _extract_vuln_items_from_json(p_payload)
                if not page_items:
                    break
                pages_fetched += 1
                for it in page_items:
                    vid = str(it.get("id") or "").strip() if isinstance(it, dict) else ""
                    if vid and vid in seen_ids:
                        continue
                    if vid:
                        seen_ids.add(vid)
                    raw_items.append(it)

        findings = [
            _normalize_cyberstrike_vulnerability(
                item,
                index=idx,
                source_label="cyberstrike_readonly_api",
                target_fallback=target_fallback,
            )
            for idx, item in enumerate(raw_items, start=1)
        ]
        return {
            "status": "executed_api_bridge",
            "api_url": _sanitize_url_for_report(base_url),
            "reachable": True,
            "health_endpoint": health_endpoint,
            "health_status": h_status,
            "pages_fetched": pages_fetched,
            "ingested_count": len(findings),
            "findings": findings,
        }

    @classmethod
    def _parse_cyberstrike_exports(
        cls,
        target_path: str,
        reports_dir: Path | None = None,
    ) -> tuple[list[dict[str, Any]], list[str]]:
        """Parses local CyberStrikeAI JSON vulnerability export files."""
        findings: list[dict[str, Any]] = []
        parsed_files: list[str] = []
        search_roots: list[Path] = []
        if reports_dir is not None:
            cs_runs = Path(reports_dir) / "cyberstrike_runs"
            if cs_runs.is_dir():
                search_roots.append(cs_runs)
        tp = Path(target_path)
        if tp.is_dir():
            for rel in ("cyberstrike_runs", "reports/cyberstrike_runs"):
                cand = tp / rel
                if cand.is_dir() and cand not in search_roots:
                    search_roots.append(cand)
            for direct in sorted(tp.glob("cyberstrike*.json"))[:10]:
                if direct.is_file():
                    search_roots.append(direct)
        elif tp.is_file() and tp.suffix.lower() == ".json" and "cyberstrike" in tp.name.lower():
            search_roots.append(tp)

        seen_paths: set[Path] = set()
        json_files: list[Path] = []
        for sr in search_roots:
            if sr.is_file():
                json_files.append(sr)
            elif sr.is_dir():
                for jf in sorted(sr.rglob("*.json"))[:25]:
                    if jf.is_file():
                        json_files.append(jf)

        for jf in json_files:
            try:
                res_p = jf.resolve()
            except OSError:
                res_p = jf
            if res_p in seen_paths:
                continue
            seen_paths.add(res_p)
            try:
                if jf.stat().st_size > MAX_RESPONSE_BYTES:
                    continue
                data = json.loads(jf.read_text(encoding="utf-8", errors="replace"))
            except (OSError, json.JSONDecodeError, TypeError, ValueError):
                continue
            items = _extract_vuln_items_from_json(data)
            if not items:
                continue
            parsed_files.append(str(jf))
            for idx, item in enumerate(items, start=len(findings) + 1):
                findings.append(
                    _normalize_cyberstrike_vulnerability(
                        item,
                        index=idx,
                        source_label=f"cyberstrike_export:{jf.name}",
                        target_fallback=str(jf),
                    )
                )
        return findings, parsed_files

    @classmethod
    def _is_cyberstrike_relevant_file(cls, fp: Path, root: Path, content_lower: str) -> tuple[bool, str]:
        """Identifies CyberStrikeAI config, tool recipe, or role YAML/JSON files without false positives on unrelated repos."""
        rel_lower = str(fp.relative_to(root) if fp != root else fp.name).replace("\\", "/").lower()
        name_lower = fp.name.lower()
        root_has_cs_markers = (
            (root / "cmd" / "server" / "main.go").is_file()
            and ((root / "roles").is_dir() or (root / "tools").is_dir())
        ) or ("cyberstrike" in str(root).lower())

        if ("cyberstrike" in rel_lower or "cyberstrike" in content_lower) and name_lower.endswith(
            (".yaml", ".yml", ".json", ".toml", ".env")
        ):
            return True, "config_or_recipe"
        if name_lower in ("config.yaml", "config.yml", "config.example.yaml", "config.example.yml"):
            hint_hits = sum(1 for h in _CYBERSTRIKE_CONFIG_HINTS if h in content_lower)
            if root_has_cs_markers or ("cyberstrike" in content_lower) or ("mcp:" in content_lower and hint_hits >= 3):
                return True, "config"
        if root_has_cs_markers and (
            rel_lower.startswith(("tools/", "roles/", "skills/"))
            and name_lower.endswith((".yaml", ".yml", ".json"))
        ):
            return True, "recipe_or_role"
        return False, ""

    @classmethod
    def _make_static_finding(
        cls,
        *,
        rule_id: str,
        title: str,
        severity: str,
        cwe: str,
        file_path: str,
        line_number: int,
        description: str,
        remediation: str,
    ) -> dict[str, Any]:
        return attach_epistemic_metadata(
            {
                "rule_id": rule_id,
                "title": title,
                "severity": severity,
                "cwe": cwe,
                "file_path": file_path,
                "line_number": max(1, int(line_number)),
                "description": description[:600],
                "remediation": remediation[:400],
                "scanner": cls.SCANNER_NAME,
                "evidence_lane": "DETERMINISTIC_STATIC",
                "finding_tier": "MANUAL_REVIEW_LEAD",
                "verification_status": "DETERMINISTIC_CONFIG_AUDIT",
                "poe_level": 2,
                "verified": False,
                "reproduced": False,
                "runtime_poe_verified": False,
                "independent_oracles": ["cyberstrike_config_auditor"],
                "correlated_oracles": [],
            },
            static_invariant_verified=True,
        )

    @classmethod
    def audit_cyberstrike_surface(cls, target_path: str) -> tuple[list[dict[str, Any]], int, int]:
        """
        Deterministic offline security audit of CyberStrikeAI configs, MCP server bindings,
        YAML tool recipes, and agent roles within `target_path`.
        Returns `(findings, files_inspected, cyberstrike_files_detected)`.
        """
        root = Path(target_path)
        if not root.exists():
            return [], 0, 0

        candidate_files: list[Path] = []
        if root.is_file():
            candidate_files.append(root)
            walk_root = root.parent
        else:
            walk_root = root
            for dirpath, dirnames, filenames in os.walk(root):
                dirnames[:] = sorted(
                    d
                    for d in dirnames
                    if d.lower() not in _SKIP_DIRS
                    or (d.lower() == "tools" and (Path(dirpath) / "cmd" / "server" / "main.go").is_file())
                )
                for fn in sorted(filenames):
                    low = fn.lower()
                    if low.endswith((".yaml", ".yml", ".json", ".toml")) or (
                        low.endswith(".env") and ("cyberstrike" in low or (Path(dirpath) / "cmd" / "server" / "main.go").is_file())
                    ):
                        candidate_files.append(Path(dirpath) / fn)
                        if len(candidate_files) >= MAX_SCAN_FILES:
                            break
                if len(candidate_files) >= MAX_SCAN_FILES:
                    break

        findings: list[dict[str, Any]] = []
        cs_files_detected = 0

        for fp in candidate_files:
            try:
                if fp.stat().st_size > MAX_FILE_BYTES:
                    continue
                text = fp.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue

            content_lower = text.lower()
            is_cs, _kind = cls._is_cyberstrike_relevant_file(fp, walk_root, content_lower)
            if not is_cs:
                continue
            cs_files_detected += 1

            lines = text.splitlines()
            in_section = ""
            json_brace_depth = 0
            section_exit_depth: int | None = None
            is_json_file = fp.suffix.lower() == ".json"
            is_example = "example" in fp.name.lower() or "sample" in fp.name.lower()

            for lineno, line in enumerate(lines, start=1):
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue

                if is_json_file:
                    jsec_m = _JSON_SECTION_OPEN_RE.match(line)
                    if jsec_m:
                        raw_sec = jsec_m.group(1).lower()
                        in_section = "c2" if raw_sec in ("c2", "webshell", "implant") else raw_sec
                        section_exit_depth = json_brace_depth
                    json_brace_depth += line.count("{") - line.count("}")
                    if section_exit_depth is not None and json_brace_depth <= section_exit_depth:
                        in_section = ""
                        section_exit_depth = None
                    if jsec_m:
                        continue
                else:
                    # Track top-level YAML sections (`mcp:`, `auth:`, `c2:`, `server:`),
                    # tolerating trailing inline comments (e.g. `auth: # Authentication`).
                    if not line[0].isspace():
                        sec_m = _YAML_TOP_SECTION_RE.match(line)
                        if sec_m:
                            raw_sec = sec_m.group(1).lower()
                            if raw_sec in ("c2", "webshell", "implant"):
                                in_section = "c2"
                            else:
                                in_section = raw_sec
                            continue

                # 1. Wildcard bind (`0.0.0.0` / `::`) on Web API or MCP server
                bind_m = _BIND_WILDCARD_RE.match(line)
                if bind_m:
                    if in_section == "mcp":
                        findings.append(
                            cls._make_static_finding(
                                rule_id="CYBERSTRIKE-CFG-002",
                                title="CyberStrikeAI MCP Server Bound to Non-Loopback Wildcard Interface",
                                severity="MEDIUM" if is_example else "HIGH",
                                cwe="CWE-306",
                                file_path=str(fp),
                                line_number=lineno,
                                description=(
                                    f"MCP server configuration in `{fp.name}` binds to `{bind_m.group(1)}`, "
                                    "exposing tool-execution MCP endpoints beyond loopback."
                                ),
                                remediation="Bind CyberStrikeAI MCP strictly to `127.0.0.1` and require strong authentication.",
                            )
                        )
                    else:
                        findings.append(
                            cls._make_static_finding(
                                rule_id="CYBERSTRIKE-CFG-001",
                                title="CyberStrikeAI Server Bound to Wildcard Interface (`0.0.0.0` / `::`)",
                                severity="MEDIUM" if is_example else "HIGH",
                                cwe="CWE-284",
                                file_path=str(fp),
                                line_number=lineno,
                                description=(
                                    f"CyberStrikeAI listener in `{fp.name}` binds to `{bind_m.group(1)}`. "
                                    "Publicly exposed CyberStrikeAI instances are actively abused in the wild."
                                ),
                                remediation="Bind `server.host` to `127.0.0.1` and place behind authenticated zero-trust access.",
                            )
                        )

                # 1b. High-risk static global MCP service access (`mcp.allow_global_access: true`)
                if in_section == "mcp" and _MCP_ALLOW_GLOBAL_RE.match(line):
                    findings.append(
                        cls._make_static_finding(
                            rule_id="CYBERSTRIKE-CFG-002-GLOBAL",
                            title="CyberStrikeAI MCP Global Static Service Credential Access Enabled",
                            severity="MEDIUM" if is_example else "HIGH",
                            cwe="CWE-287",
                            file_path=str(fp),
                            line_number=lineno,
                            description=(
                                f"`{fp.name}` enables `mcp.allow_global_access: true`, mapping a static "
                                "header secret directly to global MCP service privileges."
                            ),
                            remediation="Set `mcp.allow_global_access: false` and require per-user Bearer tokens.",
                        )
                    )

                # 2. Authentication explicitly disabled
                if _AUTH_DISABLED_RE.match(line) or (in_section == "auth" and _SECTION_ENABLED_FALSE_RE.match(line)):
                    findings.append(
                        cls._make_static_finding(
                            rule_id="CYBERSTRIKE-CFG-001-NOAUTH",
                            title="CyberStrikeAI Authentication Explicitly Disabled",
                            severity="HIGH" if is_example else "CRITICAL",
                            cwe="CWE-306",
                            file_path=str(fp),
                            line_number=lineno,
                            description=(
                                f"`{fp.name}` disables authentication for the CyberStrikeAI API/workbench, "
                                "allowing unauthenticated access to security tools and findings."
                            ),
                            remediation="Set `auth.enabled: true` with strong high-entropy credentials and loopback binding.",
                        )
                    )

                # 3. Hardcoded API keys / JWT secrets (strictly redacted)
                sec_m = _SECRET_ASSIGN_RE.match(line)
                if sec_m:
                    val = sec_m.group(1).strip().strip("\"',")
                    low_val = val.lower()
                    if (
                        len(val) >= 12
                        and not val.startswith(("$", "${", "{{", "<"))
                        and low_val not in _SECRET_PLACEHOLDERS
                        and "example" not in low_val
                        and "placeholder" not in low_val
                        and "your-" not in low_val
                        and "your_" not in low_val
                    ):
                        findings.append(
                            cls._make_static_finding(
                                rule_id="CYBERSTRIKE-CFG-003",
                                title="Hardcoded API Key or Secret in CyberStrikeAI Configuration",
                                severity="CRITICAL",
                                cwe="CWE-798",
                                file_path=str(fp),
                                line_number=lineno,
                                description=(
                                    f"Hardcoded credential detected in `{fp.name}` (redacted: `{_redact_value(val)}`). "
                                    "Committed CyberStrikeAI configs leak LLM and workbench secrets."
                                ),
                                remediation="Move secrets into environment variables or a dedicated secret manager and rotate immediately.",
                            )
                        )

                # 4. Enabled C2 / webshell or unsafe shell command interpolation in YAML recipes
                if (in_section == "c2" and _SECTION_ENABLED_TRUE_RE.match(line)) or _UNSAFE_SHELL_RECIPE_RE.search(line):
                    findings.append(
                        cls._make_static_finding(
                            rule_id="CYBERSTRIKE-CFG-004",
                            title="CyberStrikeAI C2/Webshell or Unsafe Shell Interpolation Enabled",
                            severity="HIGH",
                            cwe="CWE-78",
                            file_path=str(fp),
                            line_number=lineno,
                            description=(
                                f"`{fp.name}` enables C2/webshell functionality or interpolates dynamic parameters "
                                "directly into a shell command invocation (`sh -c` / `bash -c` / `powershell`)."
                            ),
                            remediation="Disable C2/webshell modules for defensive audits and pass fixed argv arrays without shell interpolation.",
                        )
                    )

                # 5. Weak / default admin passwords
                pw_m = _PASSWORD_ASSIGN_RE.match(line)
                if pw_m:
                    pw_val = pw_m.group(1).strip().strip("\"',")
                    if pw_val and not pw_val.startswith(("$", "${", "{{")) and pw_val.lower() in _WEAK_PASSWORDS:
                        findings.append(
                            cls._make_static_finding(
                                rule_id="CYBERSTRIKE-CFG-005",
                                title="Weak or Default Password in CyberStrikeAI Configuration",
                                severity="MEDIUM" if is_example else "HIGH",
                                cwe="CWE-798",
                                file_path=str(fp),
                                line_number=lineno,
                                description=(
                                    f"`{fp.name}` specifies a weak/default password (redacted: `{_redact_value(pw_val)}`)."
                                ),
                                remediation="Replace default passwords with a randomly generated secret loaded from environment variables.",
                            )
                        )

        return findings, len(candidate_files), cs_files_detected

    @classmethod
    def run(
        cls,
        target_path: str,
        *,
        capabilities: Any = None,
        api_url: str | None = None,
        api_token: str | None = None,
        mode: str = "auto",
        authorized: bool = False,
        reports_dir: Path | None = None,
        offline: bool | None = None,
        auto_install: bool = False,
        repo_root: Path | None = None,
        enable_leangate: bool = True,
        scan_profile: str = "general",
        target_synced_to_latest: bool = True,
    ) -> dict[str, Any]:
        """
        Executes the strictly defensive CyberStrikeAI integration across `--all` and `--ensemble`:
          1. Validates target/API URL authorization fail-closed.
          2. Evaluates dynamic resource budget (`RESOURCE_BUDGET_PROFILES["cyberstrike_ai"]`).
          3. Auto-provisions & installs `Sycun/CyberStrikeAI` via `ToolProvisioner` if missing
             when `auto_install=True` and online (`RFCHUNT_OFFLINE != 1`).
          4. Runs deterministic offline CyberStrikeAI config/recipe/role audit + JSON export ingestion.
          5. Optionally ingests read-only `GET /api/vulnerabilities` from a configured/authorized
             (or local loopback) CyberStrikeAI instance.
          6. Grounds all findings via `ClaimPreconditionVerifier`, `ExplorablePathLeanGate`
             (1-to-1 Python counterpart of `formal/lean4/ExplorablePathAccuracyInvariants.lean`),
             and `attach_epistemic_metadata` with zero findings dropped (`dropped_count == 0`).
        """
        t0 = time.monotonic()
        mode_clean = str(mode or "auto").strip().lower()
        if mode_clean not in ALLOWED_MODES:
            mode_clean = "auto"

        is_offline = _is_offline_env() if offline is None else bool(offline)
        effective_api_url = (
            str(api_url).strip()
            if api_url and str(api_url).strip()
            else os.environ.get("CYBERSTRIKE_API_URL", "").strip() or None
        )
        effective_token = (
            str(api_token).strip()
            if api_token and str(api_token).strip()
            else os.environ.get("CYBERSTRIKE_API_TOKEN", "").strip() or None
        )

        # 1. Fail-closed target authorization gate for remote targets or non-loopback API URLs
        is_remote_target = str(target_path).strip().lower().startswith(("http://", "https://"))
        if is_remote_target:
            ok_t, t_reason, _ = validate_cyberstrike_api_url(str(target_path), authorized=authorized)
            if not ok_t:
                return {
                    "tool_id": "cyberstrike_ai",
                    "scanner": cls.SCANNER_NAME,
                    "repo_url": CYBERSTRIKE_PROJECT_URL,
                    "status": f"blocked:{t_reason}",
                    "mode": "authorization_gated",
                    "read_only_enforced": True,
                    "c2_webshell_blocked": True,
                    "total_findings": 0,
                    "findings": [],
                    "elapsed_sec": round(time.monotonic() - t0, 3),
                }

        if effective_api_url:
            ok_u, u_reason, _ = validate_cyberstrike_api_url(effective_api_url, authorized=authorized)
            if not ok_u:
                return {
                    "tool_id": "cyberstrike_ai",
                    "scanner": cls.SCANNER_NAME,
                    "repo_url": CYBERSTRIKE_PROJECT_URL,
                    "status": f"blocked:{u_reason}",
                    "mode": "authorization_gated",
                    "api_url": _sanitize_url_for_report(effective_api_url),
                    "read_only_enforced": True,
                    "c2_webshell_blocked": True,
                    "total_findings": 0,
                    "findings": [],
                    "elapsed_sec": round(time.monotonic() - t0, 3),
                }

        # 2. Resource budget check (never statically excluded)
        res_eval = cls.evaluate_resources(
            capabilities=capabilities,
            target_path=str(target_path) if not is_remote_target else ".",
            repo_root=repo_root,
        )
        if not res_eval["eligible"]:
            return {
                "tool_id": "cyberstrike_ai",
                "scanner": cls.SCANNER_NAME,
                "repo_url": CYBERSTRIKE_PROJECT_URL,
                "status": "skipped:insufficient_resources:" + ";".join(res_eval["reasons"]),
                "mode": "resource_gated",
                "resource_check": res_eval,
                "read_only_enforced": True,
                "c2_webshell_blocked": True,
                "total_findings": 0,
                "findings": [],
                "elapsed_sec": round(time.monotonic() - t0, 3),
            }

        # 2b. Auto-provision and install `Sycun/CyberStrikeAI` if missing or shallow and online
        provision_status: dict[str, Any] | None = None
        install_info = dict(res_eval.get("installation") or {})
        if (
            auto_install
            and (not install_info.get("installed") or install_info.get("is_shallow_clone"))
            and not is_offline
            and os.environ.get("RFCHUNT_AUTO_INSTALL_TOOLS", "1") != "0"
        ):
            try:
                from engine.tool_provisioner import ToolProvisioner

                prov = ToolProvisioner(repo_root=repo_root)
                prov_res = prov.ensure_tool("cyberstrike_ai")
                provision_status = prov_res.to_dict() if hasattr(prov_res, "to_dict") else dict(prov_res)
                install_info = discover_cyberstrike_installation(repo_root=repo_root).to_dict()
                res_eval["installation"] = install_info
            except (ImportError, OSError, RuntimeError, ValueError, TypeError) as exc:
                provision_status = {"tool_id": "cyberstrike_ai", "installed": False, "error": str(exc)[:240]}
                logger.debug("CyberStrikeAI auto-provisioning warning: %s", exc)

        raw_findings: list[dict[str, Any]] = []
        parsed_export_files: list[str] = []
        files_inspected = 0
        cs_files_detected = 0

        # 3. Deterministic offline config/YAML recipe audit & export ingestion
        if not is_remote_target and mode_clean in ("auto", "audit"):
            audit_findings, files_inspected, cs_files_detected = cls.audit_cyberstrike_surface(str(target_path))
            raw_findings.extend(audit_findings)
            export_findings, parsed_export_files = cls._parse_cyberstrike_exports(
                str(target_path),
                reports_dir=reports_dir,
            )
            raw_findings.extend(export_findings)

        # 4. Strictly read-only REST API ingestion (`GET /api/health` + `GET /api/vulnerabilities`)
        api_result: dict[str, Any] | None = None
        should_query_api = False
        probe_url: str | None = None
        if mode_clean == "api":
            probe_url = effective_api_url or DEFAULT_LOOPBACK_API_URL
            should_query_api = (not is_offline) or bool(effective_api_url and _is_loopback_host(urllib.parse.urlsplit(effective_api_url).hostname or ""))
        elif mode_clean == "auto" and effective_api_url:
            probe_url = effective_api_url
            is_ep_loopback = _is_loopback_host(urllib.parse.urlsplit(effective_api_url).hostname or "")
            should_query_api = (not is_offline) or is_ep_loopback

        if should_query_api and probe_url:
            api_result = cls.fetch_readonly_api_vulnerabilities(
                probe_url,
                token=effective_token,
                authorized=authorized,
                target_fallback=str(target_path),
            )
            if api_result.get("findings"):
                raw_findings.extend(api_result["findings"])

        # 5. Ground all findings via ClaimPreconditionVerifier + 4-state epistemic metadata
        try:
            from engine.claim_verifier import ClaimPreconditionVerifier

            if not is_remote_target and os.path.isdir(str(target_path)) and raw_findings:
                findings = ClaimPreconditionVerifier.apply_to_findings(raw_findings, repo_root=str(target_path))
            else:
                findings = [attach_epistemic_metadata(dict(f)) for f in raw_findings]
        except (ImportError, OSError, RuntimeError, ValueError, TypeError) as exc:
            logger.debug("CyberStrikeAI ClaimPreconditionVerifier fallback: %s", exc)
            findings = [attach_epistemic_metadata(dict(f)) for f in raw_findings]

        # 6. Apply LeanGate explorable-path mathematical accuracy gate losslessly (dropped_count == 0)
        leangate_summary: dict[str, Any] = {
            "enabled": False,
            "lean_module": LEANGATE_LEAN_MODULE,
            "lean_namespace": LEANGATE_LEAN_NAMESPACE,
            "total_evaluated": len(findings),
            "dropped_count": 0,
        }
        if enable_leangate:
            lg_res = ExplorablePathLeanGate.apply_to_findings(
                findings,
                repo_root=(str(target_path) if not is_remote_target and os.path.isdir(str(target_path)) else None),
                scan_profile=scan_profile,
                target_synced_to_latest=target_synced_to_latest,
            )
            findings = lg_res["findings"]
            leangate_summary = lg_res["summary"]

        install_info = res_eval.get("installation") or {}
        if api_result and api_result.get("status") == "executed_api_bridge":
            status = "executed_api_bridge"
            exec_mode = "readonly_api_and_config_audit" if mode_clean == "auto" else "readonly_api_bridge"
        elif install_info.get("binary_path"):
            status = "executed_native"
            exec_mode = "native_discovered_plus_config_audit"
        elif install_info.get("repo_root"):
            status = "executed_repo_provisioned"
            exec_mode = "repo_and_config_export_audit"
        elif mode_clean == "api" and api_result is not None:
            status = str(api_result.get("status") or "api_unreachable")
            exec_mode = "readonly_api_bridge"
        else:
            status = "executed_python_fallback"
            exec_mode = "offline_config_and_export_audit"

        return {
            "tool_id": "cyberstrike_ai",
            "scanner": cls.SCANNER_NAME,
            "repo_url": CYBERSTRIKE_PROJECT_URL,
            "status": status,
            "mode": exec_mode,
            "read_only_enforced": True,
            "c2_webshell_blocked": True,
            "allowed_api_paths": list(ALLOWED_READONLY_API_PATHS),
            "files_inspected": files_inspected,
            "cyberstrike_files_detected": cs_files_detected,
            "exports_parsed": parsed_export_files,
            "api_bridge": (
                {k: v for k, v in api_result.items() if k != "findings"}
                if isinstance(api_result, dict)
                else None
            ),
            "installation": install_info,
            "provision_status": provision_status,
            "resource_check": res_eval,
            "leangate_path_accuracy": leangate_summary,
            "dropped_count": 0,
            "total_findings": len(findings),
            "findings": findings,
            "elapsed_sec": round(time.monotonic() - t0, 3),
        }


# ---------------------------------------------------------------------------
# LeanGate: 1-to-1 Python Mirror of `formal/lean4/ExplorablePathAccuracyInvariants.lean`
# ---------------------------------------------------------------------------

LEANGATE_LEAN_MODULE: str = "ExplorablePathAccuracyInvariants"
LEANGATE_LEAN_NAMESPACE: str = "RFCHunt.ExplorablePathLeanGate"
LEANGATE_PROVEN_THEOREMS: tuple[str, ...] = (
    "dead_branch_never_explorable",
    "untainted_suffix_never_reaches_sink",
    "forbidden_offensive_path_always_blocked",
    "ungrounded_file_or_line_refuted_hallucinated",
    "mitigated_or_disconnected_path_refuted",
    "llm_only_path_never_verified_accurate",
    "verified_runtime_accurate_sound",
    "verified_static_accurate_sound",
    "bounty_path_requires_latest_and_runtime_accuracy",
    "filtered_accurate_paths_all_grounded",
)

_NON_SOURCE_PREFIXES_LG: tuple[str, ...] = ("http://", "https://", "ws://", "wss://", "pkg:")
_NON_SOURCE_TOKENS_LG: frozenset[str] = frozenset({
    "network-target",
    "unknown",
    "n/a",
    "repo",
    "har-capture",
    "har",
})
_SANITIZER_FAILED_CHECKS: frozenset[str] = frozenset({
    "unsanitized_path_sink",
    "shell_injection_precondition",
    "unsanitized_command_input",
    "dynamic_path_operand",
    "dynamic_command_input",
    "unparameterized_sql",
    "unsafe_deserialization",
    "unescaped_html",
    "dynamic_code_exec",
    "ssrf_guard_absent",
    "unbounded_numeric_sink",
    "dominating_sanitizer_present",
    "proof_oracle_non_interfering_same_trust_level",
    "proof_oracle_dolev_yao_blocked_by_outer_layer",
    "proof_oracle_unsat_unreachable",
    "z3_smt_unsat_no_exploit_path",
    "evidence_verifier_explicit_guard_refuted",
})
_AUTH_GUARD_FAILED_CHECKS: frozenset[str] = frozenset({
    "dominating_auth_guard",
    "auth_guard_present",
    "authorization_guard_present",
    "unauthenticated_access_blocked",
})


class ExplorablePathStepKind(str, Enum):
    """Exact 1-to-1 counterpart of `RFCHunt.ExplorablePathLeanGate.PathStepKind`."""

    UNTRUSTED_ENTRY = "untrustedEntry"
    PASSTHROUGH = "passthrough"
    AUTH_GUARD = "authGuard"
    SANITIZER = "sanitizer"
    SINK_CALL = "sinkCall"
    DEAD_BRANCH = "deadBranch"


_STEP_KIND_ALIASES: dict[str, ExplorablePathStepKind] = {
    "untrustedentry": ExplorablePathStepKind.UNTRUSTED_ENTRY,
    "untrusted_entry": ExplorablePathStepKind.UNTRUSTED_ENTRY,
    "entry": ExplorablePathStepKind.UNTRUSTED_ENTRY,
    "source": ExplorablePathStepKind.UNTRUSTED_ENTRY,
    "passthrough": ExplorablePathStepKind.PASSTHROUGH,
    "propagate": ExplorablePathStepKind.PASSTHROUGH,
    "authguard": ExplorablePathStepKind.AUTH_GUARD,
    "auth_guard": ExplorablePathStepKind.AUTH_GUARD,
    "auth": ExplorablePathStepKind.AUTH_GUARD,
    "sanitizer": ExplorablePathStepKind.SANITIZER,
    "sanitize": ExplorablePathStepKind.SANITIZER,
    "sinkcall": ExplorablePathStepKind.SINK_CALL,
    "sink_call": ExplorablePathStepKind.SINK_CALL,
    "sink": ExplorablePathStepKind.SINK_CALL,
    "deadbranch": ExplorablePathStepKind.DEAD_BRANCH,
    "dead_branch": ExplorablePathStepKind.DEAD_BRANCH,
    "unreachable": ExplorablePathStepKind.DEAD_BRANCH,
}


@dataclass(frozen=True)
class PathTraceState:
    """Exact 1-to-1 counterpart of `RFCHunt.ExplorablePathLeanGate.PathTraceState`."""

    entry_seen: bool = False
    tainted: bool = False
    sink_reached: bool = False
    dead_seen: bool = False


def step_path(state: PathTraceState, step: ExplorablePathStepKind) -> PathTraceState:
    """Exact 1-to-1 counterpart of `RFCHunt.ExplorablePathLeanGate.stepPath`."""
    if state.dead_seen:
        return state
    if step == ExplorablePathStepKind.UNTRUSTED_ENTRY:
        return PathTraceState(
            entry_seen=True,
            tainted=True,
            sink_reached=state.sink_reached,
            dead_seen=state.dead_seen,
        )
    if step == ExplorablePathStepKind.PASSTHROUGH:
        return state
    if step in (ExplorablePathStepKind.AUTH_GUARD, ExplorablePathStepKind.SANITIZER):
        return PathTraceState(
            entry_seen=state.entry_seen,
            tainted=False,
            sink_reached=state.sink_reached,
            dead_seen=state.dead_seen,
        )
    if step == ExplorablePathStepKind.DEAD_BRANCH:
        return PathTraceState(
            entry_seen=state.entry_seen,
            tainted=False,
            sink_reached=False,
            dead_seen=True,
        )
    if step == ExplorablePathStepKind.SINK_CALL:
        if state.entry_seen and state.tainted:
            return PathTraceState(
                entry_seen=state.entry_seen,
                tainted=state.tainted,
                sink_reached=True,
                dead_seen=state.dead_seen,
            )
        return state
    return state


def eval_path_from(
    state: PathTraceState,
    steps: Sequence[ExplorablePathStepKind],
) -> PathTraceState:
    """Exact 1-to-1 counterpart of `RFCHunt.ExplorablePathLeanGate.evalPathFrom`."""
    cur = state
    for step in steps:
        cur = step_path(cur, step)
    return cur


def is_path_structurally_explorable(steps: Sequence[ExplorablePathStepKind]) -> bool:
    """Exact 1-to-1 counterpart of `RFCHunt.ExplorablePathLeanGate.isPathStructurallyExplorable`."""
    final = eval_path_from(PathTraceState(), steps)
    return bool(final.sink_reached and (not final.dead_seen))


class PathAccuracyVerdict(str, Enum):
    """Exact 1-to-1 counterpart of `RFCHunt.ExplorablePathLeanGate.PathAccuracyVerdict`."""

    VERIFIED_RUNTIME_ACCURATE = "VERIFIED_RUNTIME_ACCURATE"
    VERIFIED_STATIC_ACCURATE = "VERIFIED_STATIC_ACCURATE"
    UNRESOLVED_NEEDS_PROOF = "UNRESOLVED_NEEDS_PROOF"
    REFUTED_HALLUCINATED_PATH = "REFUTED_HALLUCINATED_PATH"
    REFUTED_MITIGATED_PATH = "REFUTED_MITIGATED_PATH"
    BLOCKED_FORBIDDEN_ACTION = "BLOCKED_FORBIDDEN_ACTION"


@dataclass(frozen=True)
class ExplorablePathInput:
    """Exact 1-to-1 counterpart of `RFCHunt.ExplorablePathLeanGate.ExplorablePathInput`."""

    is_forbidden_offensive_path: bool = False
    file_exists_in_repo: bool = False
    line_in_bounds: bool = False
    has_untrusted_entry: bool = False
    reaches_sink: bool = False
    has_dominating_sanitizer: bool = False
    has_dominating_auth_guard: bool = False
    has_dead_branch: bool = False
    independent_oracles: int = 0
    correlated_llm_oracles: int = 0
    poe_level: int = 1
    runtime_poe_executed: bool = False
    runtime_poe_passed: bool = False
    static_invariant_witness: bool = False
    missing_obligations: int = 0
    target_synced_to_latest: bool = True

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def evaluate_explorable_path_gate(x: ExplorablePathInput) -> PathAccuracyVerdict:
    """Exact 1-to-1 counterpart of `RFCHunt.ExplorablePathLeanGate.evaluateExplorablePathGate`."""
    if x.is_forbidden_offensive_path:
        return PathAccuracyVerdict.BLOCKED_FORBIDDEN_ACTION
    if (not x.file_exists_in_repo) or (not x.line_in_bounds):
        return PathAccuracyVerdict.REFUTED_HALLUCINATED_PATH
    if (
        x.has_dominating_sanitizer
        or x.has_dominating_auth_guard
        or x.has_dead_branch
        or (not x.has_untrusted_entry)
        or (not x.reaches_sink)
    ):
        return PathAccuracyVerdict.REFUTED_MITIGATED_PATH
    if int(x.independent_oracles) <= 0 or int(x.missing_obligations) > 0:
        return PathAccuracyVerdict.UNRESOLVED_NEEDS_PROOF
    if x.runtime_poe_executed and x.runtime_poe_passed and int(x.poe_level) >= 3:
        return PathAccuracyVerdict.VERIFIED_RUNTIME_ACCURATE
    if x.static_invariant_witness:
        return PathAccuracyVerdict.VERIFIED_STATIC_ACCURATE
    return PathAccuracyVerdict.UNRESOLVED_NEEDS_PROOF


def is_verified_accurate(verdict: PathAccuracyVerdict) -> bool:
    """Exact 1-to-1 counterpart of `RFCHunt.ExplorablePathLeanGate.isVerifiedAccurate`."""
    return verdict in (
        PathAccuracyVerdict.VERIFIED_RUNTIME_ACCURATE,
        PathAccuracyVerdict.VERIFIED_STATIC_ACCURATE,
    )


def explorable_path_bounty_permitted(x: ExplorablePathInput) -> bool:
    """Exact 1-to-1 counterpart of `RFCHunt.ExplorablePathLeanGate.explorablePathBountyPermitted`."""
    return bool(x.target_synced_to_latest) and (
        evaluate_explorable_path_gate(x) == PathAccuracyVerdict.VERIFIED_RUNTIME_ACCURATE
    )


def filter_verified_accurate_paths(
    inputs: Sequence[ExplorablePathInput],
) -> list[ExplorablePathInput]:
    """Exact 1-to-1 counterpart of Theorem 10 (`filtered_accurate_paths_all_grounded`)."""
    return [c for c in inputs if is_verified_accurate(evaluate_explorable_path_gate(c))]


def _parse_path_steps_strict(raw_steps: Any) -> tuple[list[ExplorablePathStepKind], list[str]]:
    if not isinstance(raw_steps, (list, tuple)):
        return [], [repr(raw_steps)[:64]] if raw_steps is not None else []
    out: list[ExplorablePathStepKind] = []
    unknown: list[str] = []
    for item in raw_steps:
        if isinstance(item, ExplorablePathStepKind):
            out.append(item)
            continue
        raw_val = item.get("kind") if isinstance(item, Mapping) else item
        key = str(raw_val or "").strip().lower().replace("-", "_").replace(" ", "_")
        mapped = _STEP_KIND_ALIASES.get(key)
        if mapped is not None:
            out.append(mapped)
        else:
            unknown.append(str(raw_val)[:64])
    return out, unknown


def _parse_path_steps(raw_steps: Any) -> list[ExplorablePathStepKind]:
    steps, _unknown = _parse_path_steps_strict(raw_steps)
    return steps


def _is_const_bool_ast(node: ast.AST) -> bool | None:
    if isinstance(node, ast.Constant):
        if isinstance(node.value, bool):
            return node.value
        if node.value in (0, None, ""):
            return False
        if node.value == 1:
            return True
    elif isinstance(node, ast.Name):
        if node.id == "TYPE_CHECKING":
            return False
    elif isinstance(node, ast.Attribute):
        if node.attr == "TYPE_CHECKING":
            return False
    elif isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        inner = _is_const_bool_ast(node.operand)
        if inner is not None:
            return not inner
    elif isinstance(node, ast.BoolOp):
        vals = [_is_const_bool_ast(v) for v in node.values]
        if isinstance(node.op, ast.And):
            if any(v is False for v in vals):
                return False
            if vals and all(v is True for v in vals):
                return True
        elif isinstance(node.op, ast.Or):
            if any(v is True for v in vals):
                return True
            if vals and all(v is False for v in vals):
                return False
    return None


def _count_file_lines_streaming(path: Path, *, max_bytes: int = MAX_LINE_SCAN_BYTES) -> int:
    """
    Counts exact line count of a source file in bounded 64 KB streaming chunks
    so large files (>256 KB, e.g. 500 KB Python modules with >9,000 lines) are
    never truncated into false `REFUTED_HALLUCINATED_PATH` verdicts.
    """
    total_read = 0
    newlines = 0
    last_byte = b""
    with path.open("rb") as fh:
        while total_read < max_bytes:
            chunk = fh.read(min(65536, max_bytes - total_read))
            if not chunk:
                break
            total_read += len(chunk)
            newlines += chunk.count(b"\n")
            last_byte = chunk[-1:]
    if total_read == 0:
        return 0
    return newlines if last_byte == b"\n" else (newlines + 1)


def _is_python_comment_or_blank_line(source_text: str, line_no: int) -> bool:
    """
    Tokenize-based check returning True iff `line_no` in Python source contains
    ONLY whitespace/comments and ZERO executable or string/literal tokens.
    Never misfires on `*`, `--`, `//`, or `<!--` inside multiline Python strings.
    """
    _NON_EXEC_TOKS = {
        tokenize.COMMENT,
        tokenize.NL,
        tokenize.NEWLINE,
        tokenize.INDENT,
        tokenize.DEDENT,
        tokenize.ENDMARKER,
        tokenize.ENCODING,
    }
    saw_line = False
    try:
        for tok in tokenize.generate_tokens(io.StringIO(source_text).readline):
            start_ln = tok.start[0]
            end_ln = tok.end[0]
            if end_ln < line_no:
                continue
            if start_ln > line_no:
                break
            saw_line = True
            if tok.type not in _NON_EXEC_TOKS:
                return False
    except (tokenize.TokenError, IndentationError):
        return False
    return saw_line


def _stmt_contains_line(stmt: ast.AST, line_no: int) -> bool:
    start = int(getattr(stmt, "lineno", 0) or 0)
    end = int(getattr(stmt, "end_lineno", start) or start)
    return start > 0 and start <= line_no <= end


def _line_in_python_dead_branch(lines: Sequence[str], line_no: int) -> bool:
    """
    Deterministic Python AST check returning True iff `line_no` lies inside a statically
    unreachable dead branch (`if False:`, `if 0:`, `if TYPE_CHECKING:`, `if not True:`,
    `while False:`, `if True: ... else: <line>`, or code following an unconditional
    `return`/`raise`/`break`/`continue` in the same block).
    """
    if line_no < 1 or line_no > len(lines):
        return False
    try:
        tree = ast.parse("\n".join(lines))
    except SyntaxError:
        return False

    def _scan_block(stmts: Sequence[ast.stmt], inside_dead: bool) -> bool:
        terminated = False
        for stmt in stmts:
            dead_here = inside_dead or terminated
            if dead_here and _stmt_contains_line(stmt, line_no):
                return True
            if isinstance(stmt, ast.If):
                const_val = _is_const_bool_ast(stmt.test)
                if _scan_block(stmt.body, dead_here or (const_val is False)):
                    return True
                if _scan_block(stmt.orelse, dead_here or (const_val is True)):
                    return True
            elif isinstance(stmt, ast.While):
                const_val = _is_const_bool_ast(stmt.test)
                if _scan_block(stmt.body, dead_here or (const_val is False)):
                    return True
                if _scan_block(stmt.orelse, dead_here):
                    return True
            elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                if _scan_block(stmt.body, dead_here):
                    return True
            elif isinstance(stmt, (ast.For, ast.AsyncFor)):
                if _scan_block(stmt.body, dead_here) or _scan_block(stmt.orelse, dead_here):
                    return True
            elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                if _scan_block(stmt.body, dead_here):
                    return True
            elif isinstance(stmt, ast.Try):
                if _scan_block(stmt.body, dead_here):
                    return True
                for h in stmt.handlers:
                    if _scan_block(h.body, dead_here):
                        return True
                if _scan_block(stmt.orelse, dead_here) or _scan_block(stmt.finalbody, dead_here):
                    return True
            if isinstance(stmt, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
                terminated = True
        return False

    return _scan_block(tree.body, False)


def _resolve_leangate_source_file(
    finding: Mapping[str, Any],
    repo_root: str | Path | None,
) -> tuple[bool, Path | None, int]:
    """
    Returns `(is_non_source_target, resolved_file_or_None, line_number)`.
    Distinguishes live URL / DAST / package targets from nonexistent local source files.
    """
    t_type = str(finding.get("target_type") or "").strip().lower()
    if t_type in ("url", "har", "network", "domain", "package", "purl"):
        return True, None, 1
    raw_fp = str(
        finding.get("file_path") or finding.get("file") or finding.get("path") or ""
    ).strip()
    low_fp = raw_fp.lower()
    if not raw_fp or low_fp.startswith(_NON_SOURCE_PREFIXES_LG) or low_fp in _NON_SOURCE_TOKENS_LG or low_fp.endswith(".har"):
        return True, None, 1

    clean_fp = raw_fp.split("::", 1)[0]
    extracted_line: int | None = None
    m_ln = re.match(r"^([A-Za-z]:[\\/].+|[^:]+):(\d{1,6})$", clean_fp)
    if m_ln:
        clean_fp = m_ln.group(1).strip()
        extracted_line = int(m_ln.group(2))

    line_no = extracted_line or 1
    for k in ("line_number", "line", "start_line", "lineno"):
        v = finding.get(k)
        if v is not None and not isinstance(v, bool):
            try:
                line_no = int(v)
                break
            except (TypeError, ValueError):
                pass

    cand = Path(clean_fp)
    if cand.is_dir():
        return True, None, max(1, line_no)
    if cand.is_absolute():
        return False, (cand if cand.is_file() else None), line_no
    if repo_root is not None:
        joined = (Path(repo_root) / cand).resolve(strict=False)
        if joined.is_dir():
            return True, None, max(1, line_no)
        if joined.is_file():
            return False, joined, line_no
    if cand.is_file():
        return False, cand.resolve(strict=False), line_no
    return False, None, line_no


class ExplorablePathLeanGate:
    """
    Production LeanGate runtime verifier wired into CyberStrikeAI, `--ensemble`,
    `--all`, and `engine/formal_verifier.py`.

    Evaluates every candidate vulnerability path through the exact decision kernel
    machine-checked in `formal/lean4/ExplorablePathAccuracyInvariants.lean`
    (`RFCHunt.ExplorablePathLeanGate`) — invoking the compiled native Lean 4 binary
    `rfchunt-lean-oracle leangate-batch` when built (`lean4_compiled_binary`) and
    falling back seamlessly to the verified 1-to-1 Python mirror (`python_mirror`)
    when not built — while preserving zero-skip lossless accounting (`dropped_count == 0`)
    and strict `general` vs `hackerone` scan profile isolation.
    """

    ORACLE_ID = "leangate_explorable_path"

    @classmethod
    def _evaluate_batch_with_compiled_lean_oracle(
        cls,
        extracted: Sequence[tuple[ExplorablePathInput, list[ExplorablePathStepKind]]],
    ) -> tuple[str, bool, list[tuple[PathAccuracyVerdict, bool, bool, bool]] | None]:
        """
        Invokes compiled `rfchunt-lean-oracle leangate-batch` in a single subprocess
        for all extracted items and cross-checks 1-to-1 parity with the Python mirror.
        Returns `(backend, parity_verified, results_or_None)`.
        """
        if not extracted:
            return "python_mirror", True, None
        try:
            from engine.lean_formal_verifier import (
                LeanCompiledOracle,
                find_lean_oracle_binary,
            )

            lean_dir = Path(__file__).resolve().parent.parent / "formal" / "lean4"
            binary = find_lean_oracle_binary(lean_dir)
            if binary is None:
                return "python_mirror", True, None

            reqs: list[tuple[str, Any]] = []
            for inp, steps in extracted:
                reqs.append(("gate", inp.to_dict()))
                reqs.append(("path", [s.value for s in steps]))

            oracle = LeanCompiledOracle(binary, timeout_sec=10.0)
            raw_out = oracle.evaluate_explorable_path_batch(reqs)
            out: list[tuple[PathAccuracyVerdict, bool, bool, bool]] = []
            parity_ok = True
            for idx, (inp, steps) in enumerate(extracted):
                verdict_s, lean_acc, lean_bty = raw_out[2 * idx]
                lean_expl = bool(raw_out[2 * idx + 1])
                verdict_enum = PathAccuracyVerdict(verdict_s)
                py_v = evaluate_explorable_path_gate(inp)
                py_acc = is_verified_accurate(py_v)
                py_bty = explorable_path_bounty_permitted(inp)
                py_expl = is_path_structurally_explorable(steps)
                if (verdict_enum, lean_acc, lean_bty, lean_expl) != (py_v, py_acc, py_bty, py_expl):
                    parity_ok = False
                out.append((verdict_enum, bool(lean_acc), bool(lean_bty), lean_expl))
            return "lean4_compiled_binary", parity_ok, out
        except (ImportError, OSError, RuntimeError, ValueError, TypeError, KeyError) as exc:
            logger.debug("Compiled rfchunt-lean-oracle leangate-batch fallback to python_mirror: %s", exc)
            return "python_mirror", True, None

    @classmethod
    def extract_input(
        cls,
        finding: Mapping[str, Any],
        *,
        repo_root: str | Path | None = None,
        target_synced_to_latest: bool = True,
    ) -> tuple[ExplorablePathInput, list[ExplorablePathStepKind], dict[str, Any]]:
        f_dict = dict(finding)
        existing_j = f_dict.get("status_justification") if isinstance(f_dict.get("status_justification"), Mapping) else {}
        cv = f_dict.get("claim_verification") if isinstance(f_dict.get("claim_verification"), Mapping) else {}
        po = f_dict.get("proof_oracle") if isinstance(f_dict.get("proof_oracle"), Mapping) else {}
        po_status = str(f_dict.get("proof_oracle_status") or po.get("status") or "").strip().upper()

        # 1. Forbidden offensive / C2 / webshell execution action check
        #    (Never falsely flags defensive CYBERSTRIKE-CFG-* config audit warnings)
        is_forbidden = bool(f_dict.get("is_forbidden_offensive_path") is True)
        if not is_forbidden:
            action_kind = str(f_dict.get("action_kind") or f_dict.get("offensive_action") or "").strip().lower()
            if action_kind in ("c2", "webshell", "implant", "exploit_exec", "offensive_agent", "attack_exec"):
                is_forbidden = True
        if not is_forbidden:
            req_ep = str(f_dict.get("requested_api_endpoint") or f_dict.get("api_endpoint") or "").strip().lower()
            if req_ep and any(tok in req_ep for tok in FORBIDDEN_CYBERSTRIKE_PATH_TOKENS):
                is_forbidden = True

        # 2. Grounding: exact streaming line count & Python AST/tokenize dead-branch inspection
        is_non_source, resolved_file, line_no = _resolve_leangate_source_file(f_dict, repo_root)
        file_exists = True
        line_in_bounds = True
        ast_dead_branch = False

        if not is_non_source:
            if resolved_file is None or not resolved_file.is_file():
                file_exists = False
                line_in_bounds = False
            else:
                file_exists = True
                try:
                    file_size = resolved_file.stat().st_size
                    total_lines = _count_file_lines_streaming(resolved_file)
                    line_in_bounds = bool(total_lines > 0 and 1 <= line_no <= total_lines)
                    if (
                        line_in_bounds
                        and resolved_file.suffix.lower() in (".py", ".pyw")
                        and file_size <= MAX_AST_FILE_BYTES
                    ):
                        full_text = resolved_file.read_text(encoding="utf-8", errors="replace")
                        if _is_python_comment_or_blank_line(full_text, line_no) or _line_in_python_dead_branch(
                            full_text.splitlines(), line_no
                        ):
                            ast_dead_branch = True
                except OSError:
                    line_in_bounds = line_no >= 1

        # Also respect ClaimPreconditionVerifier grounding failures if attached
        failed_checks = {
            str(c).strip().lower()
            for c in (list(existing_j.get("failed_checks") or []) + list(cv.get("failed_checks") or []))
            if str(c).strip()
        }
        if "file_exists" in failed_checks:
            file_exists = False
        if "line_in_range" in failed_checks:
            line_in_bounds = False

        # 3. Structural path steps & mitigation signals
        ep_status = str(f_dict.get("epistemic_status") or existing_j.get("epistemic_status") or "").strip().upper()
        upstream_refuted = bool(
            ep_status == EpistemicStatus.REFUTED.value
            or f_dict.get("refuted") is True
            or str(f_dict.get("evidence_lane") or "").strip().upper() == "REFUTED"
        )

        raw_steps_val = (
            f_dict.get("explorable_path_steps")
            if "explorable_path_steps" in f_dict and f_dict.get("explorable_path_steps") is not None
            else (
                f_dict.get("path_steps")
                if "path_steps" in f_dict and f_dict.get("path_steps") is not None
                else None
            )
        )
        has_explicit_steps_key = raw_steps_val is not None
        explicit_steps, unknown_step_tokens = (
            _parse_path_steps_strict(raw_steps_val) if has_explicit_steps_key else ([], [])
        )

        has_dead_branch = bool(f_dict.get("has_dead_branch") is True) or ast_dead_branch or (
            "executable_code_at_line" in failed_checks
        )
        has_dom_auth = bool(f_dict.get("has_dominating_auth_guard") is True) or bool(
            failed_checks & _AUTH_GUARD_FAILED_CHECKS
        )
        has_dom_sanitizer = bool(f_dict.get("has_dominating_sanitizer") is True) or bool(
            cv.get("sanitizer_found") is True
        ) or bool(failed_checks & _SANITIZER_FAILED_CHECKS) or (
            po_status in ("UNSAT_REFUTED", "NON_INTERFERING", "DY_BLOCKED_BY_LAYER")
        )
        has_untrusted_entry = True if f_dict.get("has_untrusted_entry") is None else bool(f_dict.get("has_untrusted_entry"))
        reaches_sink = True if f_dict.get("reaches_sink") is None else bool(f_dict.get("reaches_sink"))

        if "sink_present" in failed_checks:
            reaches_sink = False

        if has_explicit_steps_key:
            # Fail-closed when explicit steps were supplied (even if empty [] or containing invalid tokens)
            if unknown_step_tokens or not explicit_steps:
                has_untrusted_entry = ExplorablePathStepKind.UNTRUSTED_ENTRY in explicit_steps
                reaches_sink = False
            else:
                trace_final = eval_path_from(PathTraceState(), explicit_steps)
                if ExplorablePathStepKind.DEAD_BRANCH in explicit_steps or trace_final.dead_seen:
                    has_dead_branch = True
                has_untrusted_entry = ExplorablePathStepKind.UNTRUSTED_ENTRY in explicit_steps
                reaches_sink = is_path_structurally_explorable(explicit_steps)
                if (
                    has_untrusted_entry
                    and (ExplorablePathStepKind.SINK_CALL in explicit_steps)
                    and not reaches_sink
                    and not has_dead_branch
                ):
                    if ExplorablePathStepKind.AUTH_GUARD in explicit_steps:
                        has_dom_auth = True
                    if ExplorablePathStepKind.SANITIZER in explicit_steps:
                        has_dom_sanitizer = True
            steps_used = list(explicit_steps)
        else:
            # Synthesize faithful canonical step list from observed grounding/mitigation facts
            if upstream_refuted:
                reaches_sink = False
            steps_used = []
            if has_untrusted_entry:
                steps_used.append(ExplorablePathStepKind.UNTRUSTED_ENTRY)
            if has_dom_auth:
                steps_used.append(ExplorablePathStepKind.AUTH_GUARD)
            if has_dom_sanitizer:
                steps_used.append(ExplorablePathStepKind.SANITIZER)
            if has_dead_branch:
                steps_used.append(ExplorablePathStepKind.DEAD_BRANCH)
            if reaches_sink:
                steps_used.append(ExplorablePathStepKind.SINK_CALL)

        # Preserve epistemic monotonicity: an upstream REFUTED finding can NEVER be certified accurate
        if upstream_refuted:
            reaches_sink = False

        # 4. Oracles, PoE level, Runtime PoE, Static Invariant Witness, Missing Obligations
        #    CRITICAL: Exclude LeanGate itself from prior independent oracles so LeanGate
        #    can NEVER self-bootstrap an LLM-only lead into `verifiedStaticAccurate`!
        raw_indep, raw_corr = _extract_oracles_from_finding(f_dict)
        prior_indep = [
            o for o in raw_indep
            if o != cls.ORACLE_ID and not is_correlated_oracle_name(o)
        ]
        # Respect explicit `llm_only` or `SPECULATIVE_HYPOTHESIS` markers with no non-LLM oracle
        if f_dict.get("llm_only") is True and not prior_indep:
            prior_indep = []

        try:
            poe_level = max(0, int(f_dict.get("poe_level") or 0))
        except (TypeError, ValueError):
            poe_level = 0

        flaky = has_flaky_reproduction(f_dict)

        runtime_poe_executed = (not upstream_refuted) and bool(
            f_dict.get("runtime_poe_executed") is True
            or f_dict.get("runtime_poe_verified") is True
            or ep_status == EpistemicStatus.PROVEN_RUNTIME.value
            or (poe_level >= 3 and bool(f_dict.get("reproduced") is True or f_dict.get("verified") is True))
        )
        runtime_poe_passed = (not upstream_refuted) and (not flaky) and bool(
            runtime_poe_executed
            and (
                f_dict.get("runtime_poe_passed") is True
                or f_dict.get("runtime_poe_verified") is True
                or ep_status == EpistemicStatus.PROVEN_RUNTIME.value
                or (poe_level >= 3 and bool(f_dict.get("verified") is True or f_dict.get("reproduced") is True))
            )
        )
        static_witness = (not upstream_refuted) and bool(
            len(prior_indep) > 0
            and (
                ep_status == EpistemicStatus.PROVEN_STATIC_INVARIANT.value
                or str(cv.get("epistemic_status") or "").upper() == EpistemicStatus.PROVEN_STATIC_INVARIANT.value
                or po_status == "SAT_WITNESS"
                or str(f_dict.get("evidence_lane") or "").upper() == "DETERMINISTIC_STATIC"
                or bool(f_dict.get("static_invariant_witness") is True)
            )
        )

        raw_missing = list(existing_j.get("missing_evidence") or [])
        if prior_indep:
            raw_missing = [
                m for m in raw_missing
                if str(m) not in ("independent_oracle_missing", "correlated_llm_agreement_cannot_promote")
            ]
        if (
            is_non_source
            and not (runtime_poe_executed and runtime_poe_passed and poe_level >= 3)
            and "non_source_target_requires_runtime_poe" not in raw_missing
        ):
            raw_missing.append("non_source_target_requires_runtime_poe")
        if flaky and "flaky_reproduction_below_3of3" not in raw_missing:
            raw_missing.append("flaky_reproduction_below_3of3")

        # Mirror `engine/epistemic_state.py` pre-verification obligation clearance once discharged by
        # concrete static invariant witness or L3+ runtime proof (never clearing flaky, fault-injection,
        # caller-sanitization-unproven, or missing-oracle obligations).
        _resolved_by_runtime_lg = frozenset({
            "runtime_poe_not_executed",
            "docker_unavailable",
            "reproduction_not_achieved_remains_unconfirmed",
            "proof_obligations_incomplete",
            "static_or_runtime_proof_missing",
            "requires_runtime_validation",
            "caller_sanitization_unproven",
            "non_source_target_requires_runtime_poe",
        })
        _resolved_by_static_lg = frozenset({
            "runtime_poe_not_executed",
            "docker_unavailable",
            "proof_obligations_incomplete",
            "static_or_runtime_proof_missing",
        })
        if runtime_poe_executed and runtime_poe_passed and poe_level >= 3 and prior_indep:
            effective_missing = [m for m in raw_missing if str(m) not in _resolved_by_runtime_lg]
        elif static_witness and prior_indep:
            effective_missing = [m for m in raw_missing if str(m) not in _resolved_by_static_lg]
        else:
            effective_missing = list(raw_missing)

        synced_flag = (
            bool(f_dict.get("target_synced_to_latest"))
            if f_dict.get("target_synced_to_latest") is not None
            else bool(target_synced_to_latest)
        )

        inp = ExplorablePathInput(
            is_forbidden_offensive_path=is_forbidden,
            file_exists_in_repo=file_exists,
            line_in_bounds=line_in_bounds,
            has_untrusted_entry=has_untrusted_entry,
            reaches_sink=reaches_sink,
            has_dominating_sanitizer=has_dom_sanitizer,
            has_dominating_auth_guard=has_dom_auth,
            has_dead_branch=has_dead_branch,
            independent_oracles=len(prior_indep),
            correlated_llm_oracles=len(raw_corr),
            poe_level=poe_level,
            runtime_poe_executed=runtime_poe_executed,
            runtime_poe_passed=runtime_poe_passed,
            static_invariant_witness=static_witness,
            missing_obligations=len(effective_missing),
            target_synced_to_latest=synced_flag,
        )
        diag = {
            "is_non_source_target": is_non_source,
            "resolved_file": str(resolved_file) if resolved_file else None,
            "line_number": line_no,
            "ast_dead_branch_detected": ast_dead_branch,
            "upstream_refuted": upstream_refuted,
            "unknown_step_tokens": unknown_step_tokens,
            "prior_independent_oracles": prior_indep,
            "correlated_oracles": raw_corr,
            "effective_missing_obligations": effective_missing,
        }
        return inp, steps_used, diag

    @classmethod
    def _cited_theorems_for_verdict(
        cls,
        verdict: PathAccuracyVerdict,
        inp: ExplorablePathInput,
    ) -> list[str]:
        if verdict == PathAccuracyVerdict.BLOCKED_FORBIDDEN_ACTION:
            return ["forbidden_offensive_path_always_blocked"]
        if verdict == PathAccuracyVerdict.REFUTED_HALLUCINATED_PATH:
            return ["ungrounded_file_or_line_refuted_hallucinated"]
        if verdict == PathAccuracyVerdict.REFUTED_MITIGATED_PATH:
            thms = ["mitigated_or_disconnected_path_refuted"]
            if inp.has_dead_branch:
                thms.append("dead_branch_never_explorable")
            if inp.has_dominating_sanitizer or inp.has_dominating_auth_guard:
                thms.append("untainted_suffix_never_reaches_sink")
            return thms
        if verdict == PathAccuracyVerdict.VERIFIED_RUNTIME_ACCURATE:
            thms = ["verified_runtime_accurate_sound", "filtered_accurate_paths_all_grounded"]
            if inp.target_synced_to_latest:
                thms.append("bounty_path_requires_latest_and_runtime_accuracy")
            return thms
        if verdict == PathAccuracyVerdict.VERIFIED_STATIC_ACCURATE:
            return ["verified_static_accurate_sound", "filtered_accurate_paths_all_grounded"]
        # UNRESOLVED_NEEDS_PROOF
        if inp.independent_oracles == 0:
            return ["llm_only_path_never_verified_accurate"]
        return ["filtered_accurate_paths_all_grounded"]

    @classmethod
    def _attach_verdict_to_item(
        cls,
        item: dict[str, Any],
        *,
        inp: ExplorablePathInput,
        steps: list[ExplorablePathStepKind],
        diag: dict[str, Any],
        verdict: PathAccuracyVerdict,
        verified_acc: bool,
        bounty_ok: bool,
        structurally_explorable: bool,
        scan_profile: str,
        lean_oracle_backend: str,
        lean_oracle_parity_verified: bool,
    ) -> dict[str, Any]:
        cited_theorems = cls._cited_theorems_for_verdict(verdict, inp)
        rationale_map = {
            PathAccuracyVerdict.VERIFIED_RUNTIME_ACCURATE: (
                "LeanGate certified runtime-accurate explorable path: repo-grounded, reachable, "
                "no dominating sanitizer/auth-guard/dead-branch, independent oracle + L3+ runtime PoE."
            ),
            PathAccuracyVerdict.VERIFIED_STATIC_ACCURATE: (
                "LeanGate certified statically-accurate explorable path: repo-grounded, reachable, "
                "no dominating mitigation/dead-branch, independent non-LLM static invariant witness."
            ),
            PathAccuracyVerdict.UNRESOLVED_NEEDS_PROOF: (
                "LeanGate fail-closed: path is not refuted but lacks independent non-LLM oracle proof "
                "or has open proof obligations (LLM-only claims are mathematically barred from promotion)."
            ),
            PathAccuracyVerdict.REFUTED_HALLUCINATED_PATH: (
                "LeanGate refuted hallucinated path: cited repository file does not exist or line is out of bounds."
            ),
            PathAccuracyVerdict.REFUTED_MITIGATED_PATH: (
                "LeanGate refuted non-explorable path: dominating sanitizer, auth guard, dead branch, "
                "or disconnected untrusted-entry-to-sink path."
            ),
            PathAccuracyVerdict.BLOCKED_FORBIDDEN_ACTION: (
                "LeanGate unconditionally blocked forbidden offensive/C2/webshell action path."
            ),
        }

        lg_block: dict[str, Any] = {
            "verdict": verdict.value,
            "verified_accurate": verified_acc,
            "bounty_permitted": bounty_ok,
            "structurally_explorable": structurally_explorable,
            "path_steps": [s.value for s in steps],
            "input": inp.to_dict(),
            "lean_module": LEANGATE_LEAN_MODULE,
            "lean_namespace": LEANGATE_LEAN_NAMESPACE,
            "lean_oracle_backend": lean_oracle_backend,
            "lean_oracle_parity_verified": lean_oracle_parity_verified,
            "cited_theorems": cited_theorems,
            "scan_profile": str(scan_profile or "general"),
            "rationale": rationale_map[verdict],
            "diagnostics": diag,
        }
        item["leangate_path_accuracy"] = lg_block
        item["leangate_verdict"] = verdict.value

        # Monotonically align epistemic status ONLY for mathematical refutations/blocks
        # (never drop the finding, never promote LLM-only claims, never mutate `general` severities).
        if verdict in (
            PathAccuracyVerdict.REFUTED_HALLUCINATED_PATH,
            PathAccuracyVerdict.REFUTED_MITIGATED_PATH,
            PathAccuracyVerdict.BLOCKED_FORBIDDEN_ACTION,
        ):
            existing_j = item.get("status_justification") if isinstance(item.get("status_justification"), dict) else {}
            failed_list = list(existing_j.get("failed_checks") or [])
            fail_tok = f"leangate:{verdict.value.lower()}"
            if fail_tok not in failed_list:
                failed_list.append(fail_tok)
            indep_list = list(existing_j.get("independent_oracles") or [])
            if cls.ORACLE_ID not in indep_list:
                indep_list.append(cls.ORACLE_ID)
            item = attach_epistemic_metadata(
                item,
                refuted=True,
                justification={
                    **existing_j,
                    "epistemic_status": EpistemicStatus.REFUTED.value,
                    "failed_checks": failed_list,
                    "independent_oracles": indep_list,
                },
            )
        else:
            # Ensure epistemic metadata exists cleanly without weakening verified states
            if "epistemic_status" not in item or "status_justification" not in item:
                item = attach_epistemic_metadata(item)

        return item

    @classmethod
    def evaluate_finding(
        cls,
        finding: dict[str, Any],
        *,
        repo_root: str | Path | None = None,
        scan_profile: str = "general",
        target_synced_to_latest: bool = True,
    ) -> dict[str, Any]:
        """
        Losslessly evaluates one finding with LeanGate and attaches machine-checked
        `leangate_path_accuracy` metadata without ever dropping findings or demoting
        `general`-profile severities.
        """
        item = dict(finding)
        inp, steps, diag = cls.extract_input(
            item,
            repo_root=repo_root,
            target_synced_to_latest=target_synced_to_latest,
        )
        backend, parity_ok, lean_res = cls._evaluate_batch_with_compiled_lean_oracle([(inp, steps)])
        if lean_res is not None:
            verdict, verified_acc, bounty_ok, structurally_explorable = lean_res[0]
        else:
            verdict = evaluate_explorable_path_gate(inp)
            verified_acc = is_verified_accurate(verdict)
            bounty_ok = explorable_path_bounty_permitted(inp)
            structurally_explorable = is_path_structurally_explorable(steps)

        return cls._attach_verdict_to_item(
            item,
            inp=inp,
            steps=steps,
            diag=diag,
            verdict=verdict,
            verified_acc=verified_acc,
            bounty_ok=bounty_ok,
            structurally_explorable=structurally_explorable,
            scan_profile=scan_profile,
            lean_oracle_backend=backend,
            lean_oracle_parity_verified=parity_ok,
        )

    @classmethod
    def apply_to_findings(
        cls,
        findings: Sequence[dict[str, Any]],
        *,
        repo_root: str | Path | None = None,
        scan_profile: str = "general",
        target_synced_to_latest: bool = True,
    ) -> dict[str, Any]:
        """
        Losslessly evaluates every finding via LeanGate (`dropped_count == 0`),
        executing the compiled native Lean 4 binary (`rfchunt-lean-oracle leangate-batch`)
        in a single process call when available and verifying 1-to-1 parity with Python.
        Returns `{"findings": evaluated, "summary": {...}}`.
        """
        prepared: list[tuple[dict[str, Any], ExplorablePathInput, list[ExplorablePathStepKind], dict[str, Any]]] = []
        for f in findings:
            item = dict(f)
            inp, steps, diag = cls.extract_input(
                item,
                repo_root=repo_root,
                target_synced_to_latest=target_synced_to_latest,
            )
            prepared.append((item, inp, steps, diag))

        backend, parity_ok, lean_batch = cls._evaluate_batch_with_compiled_lean_oracle(
            [(inp, steps) for _, inp, steps, _ in prepared]
        )

        evaluated: list[dict[str, Any]] = []
        verdict_counts: dict[str, int] = {v.value: 0 for v in PathAccuracyVerdict}
        verified_accurate_count = 0
        bounty_permitted_count = 0

        for idx, (item, inp, steps, diag) in enumerate(prepared):
            if lean_batch is not None:
                verdict, verified_acc, bounty_ok, structurally_explorable = lean_batch[idx]
            else:
                verdict = evaluate_explorable_path_gate(inp)
                verified_acc = is_verified_accurate(verdict)
                bounty_ok = explorable_path_bounty_permitted(inp)
                structurally_explorable = is_path_structurally_explorable(steps)

            enriched = cls._attach_verdict_to_item(
                item,
                inp=inp,
                steps=steps,
                diag=diag,
                verdict=verdict,
                verified_acc=verified_acc,
                bounty_ok=bounty_ok,
                structurally_explorable=structurally_explorable,
                scan_profile=scan_profile,
                lean_oracle_backend=backend,
                lean_oracle_parity_verified=parity_ok,
            )
            evaluated.append(enriched)
            lg = enriched.get("leangate_path_accuracy") or {}
            v_str = str(lg.get("verdict") or PathAccuracyVerdict.UNRESOLVED_NEEDS_PROOF.value)
            verdict_counts[v_str] = verdict_counts.get(v_str, 0) + 1
            if lg.get("verified_accurate"):
                verified_accurate_count += 1
            if lg.get("bounty_permitted"):
                bounty_permitted_count += 1

        total = len(evaluated)
        assert len(findings) - total == 0, "LeanGate zero-skip invariant violated"
        return {
            "findings": evaluated,
            "summary": {
                "enabled": True,
                "lean_module": LEANGATE_LEAN_MODULE,
                "lean_namespace": LEANGATE_LEAN_NAMESPACE,
                "lean_oracle_backend": backend,
                "lean_oracle_parity_verified": parity_ok,
                "proven_theorems": list(LEANGATE_PROVEN_THEOREMS),
                "scan_profile": str(scan_profile or "general"),
                "total_evaluated": total,
                "dropped_count": 0,
                "verified_accurate_count": verified_accurate_count,
                "bounty_permitted_count": bounty_permitted_count,
                "hallucinated_refuted_count": verdict_counts[PathAccuracyVerdict.REFUTED_HALLUCINATED_PATH.value],
                "mitigated_refuted_count": verdict_counts[PathAccuracyVerdict.REFUTED_MITIGATED_PATH.value],
                "blocked_forbidden_count": verdict_counts[PathAccuracyVerdict.BLOCKED_FORBIDDEN_ACTION.value],
                "unresolved_count": verdict_counts[PathAccuracyVerdict.UNRESOLVED_NEEDS_PROOF.value],
                "verdict_counts": verdict_counts,
                "accuracy_ratio": round(verified_accurate_count / total, 4) if total > 0 else 1.0,
            },
        }


__all__ = [
    "ALLOWED_MODES",
    "ALLOWED_READONLY_API_PATHS",
    "CYBERSTRIKE_PROJECT_URL",
    "CYBERSTRIKE_REPO_URL",
    "CYBERSTRIKE_ZIP_URL",
    "DEFAULT_LOOPBACK_API_URL",
    "DEFAULT_LOOPBACK_MCP_URL",
    "FORBIDDEN_CYBERSTRIKE_PATH_TOKENS",
    "HEALTH_PROBE_TIMEOUT_SEC",
    "LEANGATE_LEAN_MODULE",
    "LEANGATE_LEAN_NAMESPACE",
    "LEANGATE_PROVEN_THEOREMS",
    "CyberStrikeAIBridge",
    "CyberStrikeInstallation",
    "ExplorablePathInput",
    "ExplorablePathLeanGate",
    "ExplorablePathStepKind",
    "PathAccuracyVerdict",
    "PathTraceState",
    "discover_cyberstrike_installation",
    "eval_path_from",
    "evaluate_explorable_path_gate",
    "explorable_path_bounty_permitted",
    "filter_verified_accurate_paths",
    "is_path_structurally_explorable",
    "is_verified_accurate",
    "step_path",
    "validate_cyberstrike_api_url",
]
