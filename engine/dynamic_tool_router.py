"""Fail-closed, policy-aware dynamic tool router for RFCHunt.

Provides two core routing/gating primitives:
1. ``route_heavy_local_tools``: Evaluates runtime available/free RAM (never total
   physical RAM), CPU headroom, Docker availability, CLI availability, and local
   git diff state to safely toggle heavy local scanners (CodeQL, Strix, Codex
   review, Claude diff review).
2. ``evaluate_live_active_scan_policy``: Evaluates structured program scopes,
   policy prohibition rules, VPN/gateway requirements, and a fail-closed local
   allowlist (``config/approved_live_hosts.json``) while strictly enforcing
   Draft-Only HITL (``submission_allowed=False``, ``auto_submit_forbidden=True``,
   ``draft_only_hitl_enforced=True``).
"""

from __future__ import annotations

import ctypes
from datetime import datetime, timezone
import importlib.util
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import shutil
import subprocess
from typing import Any, Dict, FrozenSet, List, Mapping, Optional, Sequence, Tuple, Union

REPO_ROOT: Path = Path(__file__).resolve().parent.parent
DEFAULT_ALLOWLIST_REL_PATH: str = "config/approved_live_hosts.json"

ALLOWED_ACTIVE_SCAN_TOOLS: FrozenSet[str] = frozenset({
    "owasp_zap",
    "httpx",
    "katana",
    "nuclei",
    "subfinder",
    "dnsx",
    "ffuf",
    "arjun",
    "dalfox",
    "interactsh_client",
    "api_fuzz",
    "delta_recon",
    "playwright_dom",
    "h2_single_packet",
})

LIVE_ASSET_TYPES: FrozenSet[str] = frozenset({
    "URL",
    "WILDCARD",
    "API",
    "IP_ADDRESS",
    "CIDR",
})

_CREATE_NO_WINDOW: int = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)

_POLICY_PROHIBITION_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    (
        "no_automated_scanning",
        re.compile(
            r"\bno\s+automated\s+(?:web\s+|security\s+|vulnerability\s+|active\s+)?scan(?:ning|s|ner|ners)?\b",
            re.IGNORECASE,
        ),
    ),
    (
        "do_not_run_automated",
        re.compile(
            r"\bdo\s+not\s+(?:run|use|perform|conduct|launch|execute)\s+automated\b",
            re.IGNORECASE,
        ),
    ),
    (
        "prohibit_automated",
        re.compile(
            r"\bprohibit\w*\b[^.\n;]{0,60}\bautomated\b|\bautomated\b[^.\n;]{0,60}\bprohibit\w*\b",
            re.IGNORECASE,
        ),
    ),
    (
        "automated_scanning_forbidden",
        re.compile(
            r"\bautomated\s+(?:scanning|scans?|scanners?|tools?|testing)\b[^.\n;]{0,80}\b"
            r"(?:prohibited|forbidden|not\s+allowed|disallowed|out[\s-]+of[\s-]+scope|strictly\s+banned|banned)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "banned_scanner_tool",
        re.compile(
            r"\bno\s+(?:use\s+of\s+)?(?:nuclei|owasp[\s-]*zap|zap|burp(?:\s+suite)?|sqlmap|acunetix|nessus|nikto|fuzzing|dir[\s-]*busting|brute[\s-]*forc(?:e|ing))\b",
            re.IGNORECASE,
        ),
    ),
    (
        "do_not_fuzz",
        re.compile(r"\bdo\s+not\s+(?:fuzz|brute[\s-]*force|dir[\s-]*bust)\b", re.IGNORECASE),
    ),
    (
        "no_active_scanning",
        re.compile(r"\bno\s+active\s+(?:scanning|scans?|probing)\b", re.IGNORECASE),
    ),
    (
        "staging_only",
        re.compile(r"\bstaging[\s-]+only\b", re.IGNORECASE),
    ),
    (
        "prior_written_permission",
        re.compile(r"\bprior\s+written\s+(?:permission|approval|authorization|consent)\b", re.IGNORECASE),
    ),
    (
        "contact_before_scanning",
        re.compile(r"\bcontact\s+(?:us|security|the\s+team)\s+(?:first|before)\b", re.IGNORECASE),
    ),
)

_RATE_LIMIT_PATTERNS: Tuple[Tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"(\d+(?:\.\d+)?)\s*(?:requests?|reqs?)\s*(?:per|/)\s*(second|sec|s|minute|min|m|hour|hr|h)\b",
            re.IGNORECASE,
        ),
        "unit_match",
    ),
    (
        re.compile(r"(\d+(?:\.\d+)?)\s*rps\b", re.IGNORECASE),
        "rps",
    ),
    (
        re.compile(r"(\d+(?:\.\d+)?)\s*rpm\b", re.IGNORECASE),
        "rpm",
    ),
)

_KNOWN_RESEARCH_HEADERS: Tuple[str, ...] = (
    "X-HackerOne-Research",
    "X-Bug-Bounty",
    "X-BugBounty",
    "X-Bug-Bounty-Hunter",
    "X-Bug-Crowd",
    "X-Intigriti-Username",
    "X-YesWeHack",
)

_HEADER_CONTEXT_RE = re.compile(
    r"(?:include|add|set|send|use|with|custom|required|header[s]?)\b[^.\n;]{0,60}\b(X-[A-Za-z0-9-]+|User-Agent)\b",
    re.IGNORECASE,
)


def _get_free_ram_gb() -> float:
    """Return runtime available/free system RAM in GB (NEVER total physical RAM).

    Fail-closed: returns ``0.0`` if availability cannot be determined.
    """
    try:
        import psutil  # type: ignore[import-untyped]

        avail = float(psutil.virtual_memory().available)
        if math.isfinite(avail) and avail >= 0.0:
            return avail / (1024 ** 3)
    except Exception:
        pass

    try:
        if os.name == "nt":
            class _MEMORYSTATUSEX(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_ulong),
                    ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]

            stat = _MEMORYSTATUSEX()
            stat.dwLength = ctypes.sizeof(_MEMORYSTATUSEX)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
                avail = float(stat.ullAvailPhys)
                if math.isfinite(avail) and avail >= 0.0:
                    return avail / (1024 ** 3)
        elif os.path.isfile("/proc/meminfo"):
            with open("/proc/meminfo", "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    if line.startswith("MemAvailable:"):
                        kb = int(line.split()[1])
                        if kb >= 0:
                            return float(kb) / (1024 ** 2)
    except Exception:
        pass

    return 0.0


def _is_private_or_loopback_host(host: str) -> bool:
    """Fail-closed check blocking loopback, local, internal, private, link-local, or reserved hosts."""
    if not isinstance(host, str):
        return True
    cleaned = host.strip().lower().rstrip(".")
    if not cleaned or any(ch.isspace() for ch in cleaned):
        return True
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    if "%" in cleaned:
        cleaned = cleaned.split("%", 1)[0]

    if (
        cleaned == "localhost"
        or cleaned.endswith(".localhost")
        or cleaned.endswith(".local")
        or cleaned.endswith(".internal")
    ):
        return True

    try:
        ip = ipaddress.ip_address(cleaned)
    except ValueError:
        return False

    if (
        ip.is_loopback
        or ip.is_private
        or ip.is_link_local
        or ip.is_unspecified
        or ip.is_multicast
        or ip.is_reserved
        or not ip.is_global
    ):
        return True

    mapped = getattr(ip, "ipv4_mapped", None)
    if mapped is not None:
        return _is_private_or_loopback_host(str(mapped))
    return False


def _is_cli_available(tool: str, cli_overrides: Optional[Mapping[str, bool]] = None) -> bool:
    if cli_overrides is not None and tool in cli_overrides:
        return bool(cli_overrides[tool])
    if shutil.which(tool):
        return True
    tools_bin = REPO_ROOT / "tools" / "bin"
    for suffix in ("", ".exe", ".cmd", ".bat"):
        if (tools_bin / f"{tool}{suffix}").is_file():
            return True
    if tool == "strix":
        try:
            if importlib.util.find_spec("strix") is not None:
                return True
        except Exception:
            pass
    if tool in ("cyberstrike_ai", "cyberstrike", "cyberstrike-server", "cyberstrike-ai"):
        try:
            from engine.cyberstrike_ai_bridge import discover_cyberstrike_installation

            if discover_cyberstrike_installation(repo_root=REPO_ROOT).installed:
                return True
        except Exception:
            pass
    return False


def _detect_local_git_diff(target_path: str) -> bool:
    if not target_path:
        return False
    try:
        tp = Path(target_path)
        if not (tp / ".git").exists():
            return False
        from engine.host_containment import silent_subprocess_run

        proc = silent_subprocess_run(
            ["git", "-C", str(tp), "status", "--porcelain"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=3,
            check=False,
        )
        return proc.returncode == 0 and bool(proc.stdout.strip())
    except Exception:
        return False


def route_heavy_local_tools(
    target_path: str = "",
    *,
    free_ram_gb: Optional[float] = None,
    cpu_busy_pct: Optional[float] = None,
    docker_running: Optional[bool] = None,
    allow_local_diff: bool = True,
    allow_codeql: bool = True,
    allow_strix: bool = True,
    allow_codex_review: bool = True,
    cli_overrides: Optional[Mapping[str, bool]] = None,
    has_git_diff_override: Optional[bool] = None,
) -> Dict[str, Any]:
    """Fail-closed resource & capability router for heavy local security tools."""
    if free_ram_gb is None:
        resolved_ram = _get_free_ram_gb()
    else:
        try:
            resolved_ram = float(free_ram_gb)
            if not math.isfinite(resolved_ram) or resolved_ram < 0.0:
                resolved_ram = 0.0
        except (TypeError, ValueError):
            resolved_ram = 0.0

    if cpu_busy_pct is None:
        resolved_cpu = 0.0
        try:
            import psutil  # type: ignore[import-untyped]

            val = float(psutil.cpu_percent(interval=0.0))
            if math.isfinite(val) and 0.0 <= val <= 100.0:
                resolved_cpu = val
        except Exception:
            resolved_cpu = 0.0
    else:
        try:
            resolved_cpu = float(cpu_busy_pct)
            if not math.isfinite(resolved_cpu) or resolved_cpu < 0.0:
                resolved_cpu = 100.0
        except (TypeError, ValueError):
            resolved_cpu = 100.0

    resolved_docker = bool(docker_running) if docker_running is not None else False
    has_git_diff = (
        bool(has_git_diff_override)
        if has_git_diff_override is not None
        else _detect_local_git_diff(target_path)
    )

    claude_ok = _is_cli_available("claude", cli_overrides)
    codeql_ok = _is_cli_available("codeql", cli_overrides)
    strix_ok = _is_cli_available("strix", cli_overrides)
    codex_ok = _is_cli_available("codex", cli_overrides)

    reasons: Dict[str, str] = {}

    # 1. Diff review (Claude)
    diff_blockers: List[str] = []
    if not allow_local_diff:
        diff_blockers.append("disabled_by_flag")
    if not has_git_diff:
        diff_blockers.append("no_git_diff")
    if not claude_ok:
        diff_blockers.append("claude_cli_missing")
    if resolved_cpu >= 85.0:
        diff_blockers.append(f"cpu_busy_too_high ({resolved_cpu:.1f}% >= 85.0%)")
    enable_diff_review = len(diff_blockers) == 0
    reasons["enable_diff_review"] = (
        "enabled: git diff present, claude CLI available, CPU headroom OK"
        if enable_diff_review
        else f"disabled: {', '.join(diff_blockers)}"
    )

    # 2. CodeQL
    codeql_blockers: List[str] = []
    if not allow_codeql:
        codeql_blockers.append("disabled_by_flag")
    if not codeql_ok:
        codeql_blockers.append("codeql_cli_missing")
    if resolved_ram < 8.0:
        codeql_blockers.append(f"insufficient_free_ram ({resolved_ram:.2f}GB < 8.0GB)")
    if resolved_cpu >= 70.0:
        codeql_blockers.append(f"cpu_busy_too_high ({resolved_cpu:.1f}% >= 70.0%)")
    enable_codeql = len(codeql_blockers) == 0
    reasons["enable_codeql"] = (
        "enabled: codeql CLI available, free RAM >= 8.0GB, CPU < 70.0%"
        if enable_codeql
        else f"disabled: {', '.join(codeql_blockers)}"
    )

    # 3. Strix (Docker-backed)
    strix_blockers: List[str] = []
    if not allow_strix:
        strix_blockers.append("disabled_by_flag")
    if not strix_ok:
        strix_blockers.append("strix_cli_missing")
    if not resolved_docker:
        strix_blockers.append("docker_not_running")
    if resolved_ram < 10.0:
        strix_blockers.append(f"insufficient_free_ram ({resolved_ram:.2f}GB < 10.0GB)")
    if resolved_cpu >= 70.0:
        strix_blockers.append(f"cpu_busy_too_high ({resolved_cpu:.1f}% >= 70.0%)")

    if not strix_blockers:
        try:
            from engine.ensemble_orchestrator import StrixAdapter  # type: ignore
        except ImportError:
            StrixAdapter = None  # type: ignore[assignment]
        if StrixAdapter is not None:
            try:
                strix_eval = StrixAdapter.evaluate_resources(docker_daemon=True)
                if not isinstance(strix_eval, Mapping) or not bool(strix_eval.get("eligible")):
                    adapter_reasons = (
                        strix_eval.get("reasons") if isinstance(strix_eval, Mapping) else None
                    )
                    detail = (
                        ",".join(str(r) for r in adapter_reasons)
                        if isinstance(adapter_reasons, (list, tuple)) and adapter_reasons
                        else "strix_adapter_ineligible"
                    )
                    strix_blockers.append(f"strix_adapter_rejected ({detail})")
            except Exception as exc:
                strix_blockers.append(f"strix_adapter_error ({exc})")

    enable_strix = len(strix_blockers) == 0
    reasons["enable_strix"] = (
        "enabled: strix available, docker running, free RAM >= 10.0GB, CPU < 70.0%, StrixAdapter eligible"
        if enable_strix
        else f"disabled: {', '.join(strix_blockers)}"
    )

    # 4. Codex review
    codex_blockers: List[str] = []
    if not allow_codex_review:
        codex_blockers.append("disabled_by_flag")
    if not codex_ok:
        codex_blockers.append("codex_cli_missing")
    if resolved_cpu >= 80.0:
        codex_blockers.append(f"cpu_busy_too_high ({resolved_cpu:.1f}% >= 80.0%)")
    enable_codex_review = len(codex_blockers) == 0
    reasons["enable_codex_review"] = (
        "enabled: codex CLI available, CPU < 80.0%"
        if enable_codex_review
        else f"disabled: {', '.join(codex_blockers)}"
    )

    return {
        "enable_diff_review": enable_diff_review,
        "enable_codeql": enable_codeql,
        "enable_strix": enable_strix,
        "enable_codex_review": enable_codex_review,
        "free_ram_gb": round(resolved_ram, 2),
        "cpu_busy_pct": round(resolved_cpu, 1),
        "docker_running": resolved_docker,
        "reasons": reasons,
    }


def _match_prohibition_rules(text: str) -> List[str]:
    if not text:
        return []
    matched: List[str] = []
    for rule_name, pattern in _POLICY_PROHIBITION_PATTERNS:
        if pattern.search(text):
            matched.append(rule_name)
    return matched


def _extract_rate_limit_hint(texts: Sequence[str]) -> Optional[Dict[str, Any]]:
    best: Optional[Tuple[float, str]] = None
    for text in texts:
        if not text:
            continue
        for pat, mode in _RATE_LIMIT_PATTERNS:
            for m in pat.finditer(text):
                try:
                    num = float(m.group(1))
                except (ValueError, IndexError):
                    continue
                if not math.isfinite(num) or num <= 0.0:
                    continue
                if mode == "rps":
                    rps = num
                elif mode == "rpm":
                    rps = num / 60.0
                else:
                    unit = m.group(2).lower()
                    if unit in {"second", "sec", "s"}:
                        rps = num
                    elif unit in {"minute", "min", "m"}:
                        rps = num / 60.0
                    elif unit in {"hour", "hr", "h"}:
                        rps = num / 3600.0
                    else:
                        continue
                if rps > 0.0 and (best is None or rps < best[0]):
                    best = (rps, m.group(0).strip())
    if best is None:
        return None
    return {"raw": best[1], "max_rps": round(best[0], 4)}


def _extract_required_headers_hint(texts: Sequence[str]) -> List[str]:
    found: List[str] = []
    seen_lower: set[str] = set()
    combined = "\n".join(t for t in texts if t)
    if not combined:
        return found

    for hdr in _KNOWN_RESEARCH_HEADERS:
        if re.search(rf"\b{re.escape(hdr)}\b", combined, re.IGNORECASE):
            low = hdr.lower()
            if low not in seen_lower:
                seen_lower.add(low)
                found.append(hdr)

    for m in _HEADER_CONTEXT_RE.finditer(combined):
        hdr = m.group(1).strip()
        low = hdr.lower()
        if hdr and low not in seen_lower:
            seen_lower.add(low)
            found.append(hdr)

    return found


def _extract_exclusion_tokens(scope_exclusions: Optional[Sequence[Any]]) -> List[str]:
    tokens: List[str] = []
    if not scope_exclusions:
        return tokens
    for item in scope_exclusions:
        if isinstance(item, str):
            val = item.strip()
            if val:
                tokens.append(val)
        elif isinstance(item, Mapping):
            attrs = item.get("attributes") if isinstance(item.get("attributes"), Mapping) else {}
            for key in ("asset_identifier", "identifier", "host", "domain", "url", "pattern", "target"):
                raw = item.get(key) if item.get(key) is not None else attrs.get(key)
                if isinstance(raw, str) and raw.strip():
                    tokens.append(raw.strip())
    return tokens


def _normalize_scope_host_pattern(identifier: str) -> str:
    raw = (identifier or "").strip().lower()
    raw = re.sub(r"^https?://", "", raw, flags=re.IGNORECASE)
    raw = raw.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    # Strip trailing :port on hostnames (preserve IPv6 brackets/colons)
    if ":" in raw and not raw.startswith("[") and raw.count(":") == 1:
        host_part, port_part = raw.rsplit(":", 1)
        if port_part.isdigit() or port_part == "*":
            raw = host_part
    if raw.startswith("[") and raw.endswith("]"):
        raw = raw[1:-1]
    return raw.rstrip(".")


def _is_excluded_scope(identifier: str, exclusion_tokens: Sequence[str]) -> bool:
    if not exclusion_tokens:
        return False
    id_low = identifier.strip().lower()
    id_norm = _normalize_scope_host_pattern(identifier)
    for tok in exclusion_tokens:
        tok_low = tok.strip().lower()
        if not tok_low:
            continue
        tok_norm = _normalize_scope_host_pattern(tok)
        if tok_low in id_low or (tok_norm and id_norm and tok_norm in id_norm):
            return True
    return False


def _parse_iso_utc(raw: Any) -> Optional[datetime]:
    if not isinstance(raw, str):
        return None
    val = raw.strip()
    if not val:
        return None
    if val.endswith("Z") or val.endswith("z"):
        val = val[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(val)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return None
    return dt.astimezone(timezone.utc)


def _is_valid_exact_allowlist_host(host: Any) -> bool:
    if not isinstance(host, str) or not host:
        return False
    if host != host.strip() or host != host.lower():
        return False
    if any(ch.isspace() for ch in host):
        return False
    if "*" in host or "://" in host or "/" in host or "?" in host or "#" in host or "@" in host:
        return False
    if ":" in host:
        # Allow bare IPv6 literal only if valid IPv6; reject host:port
        try:
            ip = ipaddress.ip_address(host)
            return ip.version == 6
        except ValueError:
            return False
    return True


def _host_matches_scope(host: str, asset_type: str, asset_identifier: str) -> bool:
    atype = asset_type.upper()
    if atype == "IP_ADDRESS":
        try:
            return ipaddress.ip_address(host) == ipaddress.ip_address(asset_identifier.strip())
        except ValueError:
            return False
    if atype == "CIDR":
        try:
            return ipaddress.ip_address(host) in ipaddress.ip_network(asset_identifier.strip(), strict=False)
        except ValueError:
            return False

    scope_pattern = _normalize_scope_host_pattern(asset_identifier)
    if not scope_pattern:
        return False
    if "*" not in scope_pattern:
        return host == scope_pattern
    if scope_pattern.startswith("*.") and "*" not in scope_pattern[2:]:
        base = scope_pattern[2:]
        if not base:
            return False
        # Must be a strict subdomain (`sub.example.com` or `a.b.example.com`), never bare `example.com` or `evil-example.com`
        return host.endswith("." + base) and len(host) > len(base) + 1
    return False


def evaluate_live_active_scan_policy(
    program_handle: str,
    structured_scopes: Optional[Sequence[Mapping[str, Any]]] = None,
    *,
    policy_text: str = "",
    scope_exclusions: Optional[Sequence[Any]] = None,
    gateway_required: bool = False,
    latest_policy_version_at: str = "",
    allowlist_path: Optional[Union[str, Path]] = None,
    now_utc: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Fail-closed policy and allowlist gate for live active scanning."""
    handle = str(program_handle or "").strip()
    if now_utc is None:
        eff_now = datetime.now(timezone.utc)
    elif now_utc.tzinfo is None:
        eff_now = now_utc.replace(tzinfo=timezone.utc)
    else:
        eff_now = now_utc.astimezone(timezone.utc)

    exclusion_tokens = _extract_exclusion_tokens(scope_exclusions)

    live_scopes_after_excl: List[Dict[str, str]] = []
    eligible_live_scopes: List[Dict[str, str]] = []
    instruction_banned_scopes: List[Dict[str, Any]] = []
    scope_instructions: List[str] = []

    for raw_scope in structured_scopes or ():
        if not isinstance(raw_scope, Mapping):
            continue
        attrs = raw_scope.get("attributes") if isinstance(raw_scope.get("attributes"), Mapping) else {}
        asset_type = raw_scope.get("asset_type") if raw_scope.get("asset_type") is not None else attrs.get("asset_type")
        asset_id = (
            raw_scope.get("asset_identifier")
            if raw_scope.get("asset_identifier") is not None
            else attrs.get("asset_identifier")
        )
        elig_sub = (
            raw_scope.get("eligible_for_submission")
            if "eligible_for_submission" in raw_scope
            else attrs.get("eligible_for_submission")
        )
        elig_bounty = (
            raw_scope.get("eligible_for_bounty")
            if "eligible_for_bounty" in raw_scope
            else attrs.get("eligible_for_bounty")
        )
        instruction = (
            raw_scope.get("instruction")
            if raw_scope.get("instruction") is not None
            else attrs.get("instruction")
        )

        atype_str = str(asset_type or "").strip().upper()
        aid_str = str(asset_id or "").strip()
        instr_str = str(instruction or "").strip()

        if atype_str not in LIVE_ASSET_TYPES:
            continue
        if elig_sub is not True or elig_bounty is not True:
            continue
        if not aid_str:
            continue
        if _is_excluded_scope(aid_str, exclusion_tokens):
            continue

        scope_rec = {"asset_type": atype_str, "asset_identifier": aid_str, "instruction": instr_str}
        live_scopes_after_excl.append(scope_rec)
        if instr_str:
            scope_instructions.append(instr_str)

        instr_rules = _match_prohibition_rules(instr_str)
        if instr_rules:
            instruction_banned_scopes.append({
                "asset_identifier": aid_str,
                "asset_type": atype_str,
                "matched_rules": instr_rules,
            })
        else:
            eligible_live_scopes.append(scope_rec)

    all_hint_texts = [policy_text or "", *scope_instructions]
    rate_limit_hint = _extract_rate_limit_hint(all_hint_texts)
    required_headers_hint = _extract_required_headers_hint(all_hint_texts)

    base_payload: Dict[str, Any] = {
        "program_handle": handle,
        "decision": "passive_only",
        "authorized": False,
        "submission_allowed": False,
        "auto_submit_forbidden": True,
        "draft_only_hitl_enforced": True,
        "matched_policy_rules": [],
        "instruction_banned_scopes": instruction_banned_scopes,
        "rate_limit_hint": rate_limit_hint,
        "required_headers_hint": required_headers_hint,
        "approved_entries": [],
        "invalidated_allowlist_entries": [],
        "candidate_hosts": [],
        "recommended_command": None,
        "allowlist_error": None,
    }

    # Precedence 1: VPN / gateway required
    if gateway_required is True:
        base_payload["decision"] = "blocked_gateway_vpn_required"
        return base_payload

    # Precedence 2: Global policy_text prohibition always overrides allowlist
    global_policy_rules = _match_prohibition_rules(policy_text or "")
    if global_policy_rules:
        base_payload["decision"] = "blocked_policy_automated_scanning_forbidden"
        base_payload["matched_policy_rules"] = global_policy_rules
        return base_payload

    # Precedence 3: No eligible live scopes remaining
    if not eligible_live_scopes:
        if live_scopes_after_excl and len(instruction_banned_scopes) == len(live_scopes_after_excl):
            combined_rules: List[str] = []
            for b in instruction_banned_scopes:
                for r in b["matched_rules"]:
                    if r not in combined_rules:
                        combined_rules.append(r)
            base_payload["decision"] = "blocked_policy_automated_scanning_forbidden"
            base_payload["matched_policy_rules"] = combined_rules
        else:
            base_payload["decision"] = "passive_only"
        return base_payload

    # Build candidate_hosts from remaining eligible live scopes
    candidate_hosts: List[str] = []
    seen_candidates: set[str] = set()
    for sc in eligible_live_scopes:
        norm_id = (
            sc["asset_identifier"].strip()
            if sc["asset_type"] in {"IP_ADDRESS", "CIDR"}
            else _normalize_scope_host_pattern(sc["asset_identifier"])
        )
        if norm_id and norm_id not in seen_candidates:
            seen_candidates.add(norm_id)
            candidate_hosts.append(norm_id)
    base_payload["candidate_hosts"] = candidate_hosts

    # Precedence 4: Load and validate allowlist (fail-closed)
    eff_allowlist_path = Path(allowlist_path) if allowlist_path is not None else (REPO_ROOT / DEFAULT_ALLOWLIST_REL_PATH)
    entries: List[Any] = []
    if eff_allowlist_path.exists():
        try:
            loaded = json.loads(eff_allowlist_path.read_text(encoding="utf-8"))
            if not isinstance(loaded, Mapping) or not isinstance(loaded.get("entries"), list):
                base_payload["allowlist_error"] = "invalid_allowlist_schema: expected JSON object with list 'entries'"
                entries = []
            else:
                entries = list(loaded.get("entries") or [])
        except Exception as exc:
            base_payload["allowlist_error"] = f"malformed_allowlist_json: {exc}"
            entries = []

    latest_policy_str = str(latest_policy_version_at or "").strip()
    latest_policy_dt: Optional[datetime] = None
    latest_policy_parse_failed = False
    if latest_policy_str:
        latest_policy_dt = _parse_iso_utc(latest_policy_str)
        if latest_policy_dt is None:
            latest_policy_parse_failed = True

    approved_entries: List[Dict[str, Any]] = []
    invalidated: List[Dict[str, Any]] = []

    for raw_entry in entries:
        if not isinstance(raw_entry, Mapping):
            invalidated.append({"host": None, "program_handle": None, "reason": "invalid_entry_type"})
            continue

        entry_prog = str(raw_entry.get("program_handle") or "").strip()
        if not handle or entry_prog.lower() != handle.lower():
            continue

        host_val = raw_entry.get("host")

        def _reject(reason: str) -> None:
            invalidated.append({
                "host": host_val,
                "program_handle": entry_prog,
                "reason": reason,
            })

        if not _is_valid_exact_allowlist_host(host_val):
            _reject("invalid_or_wildcard_host")
            continue
        assert isinstance(host_val, str)

        if _is_private_or_loopback_host(host_val):
            _reject("private_or_loopback_host_rejected")
            continue

        if not any(
            _host_matches_scope(host_val, sc["asset_type"], sc["asset_identifier"])
            for sc in eligible_live_scopes
        ):
            _reject("host_not_in_eligible_live_scope")
            continue

        approved_by = raw_entry.get("approved_by")
        if not isinstance(approved_by, str) or not approved_by.strip():
            _reject("missing_approved_by")
            continue

        approved_at_dt = _parse_iso_utc(raw_entry.get("approved_at_utc"))
        expires_at_dt = _parse_iso_utc(raw_entry.get("expires_at_utc"))
        if approved_at_dt is None or expires_at_dt is None:
            _reject("invalid_approval_timestamp")
            continue

        if not (eff_now < expires_at_dt):
            _reject("approval_expired")
            continue

        if latest_policy_str:
            if latest_policy_parse_failed or latest_policy_dt is None or latest_policy_dt > approved_at_dt:
                _reject("policy_updated_after_approval")
                continue

        raw_tools = raw_entry.get("allowed_tools")
        if not isinstance(raw_tools, list) or len(raw_tools) == 0:
            _reject("empty_or_invalid_allowed_tools")
            continue
        filtered_tools = sorted({
            str(t).strip().lower()
            for t in raw_tools
            if isinstance(t, str) and str(t).strip().lower() in ALLOWED_ACTIVE_SCAN_TOOLS
        })
        if not filtered_tools:
            _reject("no_allowed_active_scan_tools")
            continue

        raw_rps = raw_entry.get("max_rps", 2.0)
        if isinstance(raw_rps, bool):
            _reject("invalid_max_rps")
            continue
        try:
            parsed_rps = float(raw_rps)
        except (TypeError, ValueError):
            _reject("invalid_max_rps")
            continue
        if not math.isfinite(parsed_rps):
            _reject("invalid_max_rps")
            continue
        eff_rps = min(20.0, max(0.5, parsed_rps))
        if rate_limit_hint is not None and isinstance(rate_limit_hint.get("max_rps"), (int, float)):
            eff_rps = min(eff_rps, float(rate_limit_hint["max_rps"]))

        raw_headers = raw_entry.get("required_headers", {})
        if raw_headers is None:
            raw_headers = {}
        if not isinstance(raw_headers, Mapping):
            _reject("invalid_required_headers")
            continue
        eff_headers = {str(k): str(v) for k, v in raw_headers.items()}

        approved_entries.append({
            "program_handle": entry_prog,
            "host": host_val,
            "approved_by": approved_by.strip(),
            "approved_at_utc": approved_at_dt.isoformat(),
            "expires_at_utc": expires_at_dt.isoformat(),
            "max_rps": eff_rps,
            "required_headers": eff_headers,
            "allowed_tools": filtered_tools,
            "notes": str(raw_entry.get("notes") or ""),
        })

    base_payload["invalidated_allowlist_entries"] = invalidated
    if approved_entries:
        base_payload["decision"] = "approved_allowlist"
        base_payload["authorized"] = True
        base_payload["approved_entries"] = approved_entries
    else:
        base_payload["decision"] = "ready_for_hitl_approval"
        base_payload["authorized"] = False
        if candidate_hosts:
            first_host = candidate_hosts[0]
            base_payload["recommended_command"] = (
                f"python rfc_hunt_swarm.py --all --authorized --host {first_host} "
                "--enable-money-toolkit --enable-external-scanners"
            )

    return base_payload


def plan_dynamic_tool_routing(
    target_path: str = "",
    program_handle: str = "",
    structured_scopes: Optional[Sequence[Mapping[str, Any]]] = None,
    *,
    policy_text: str = "",
    scope_exclusions: Optional[Sequence[Any]] = None,
    gateway_required: bool = False,
    latest_policy_version_at: str = "",
    free_ram_gb: Optional[float] = None,
    cpu_busy_pct: Optional[float] = None,
    docker_running: Optional[bool] = None,
    allowlist_path: Optional[Union[str, Path]] = None,
    now_utc: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Combined read-only plan over heavy local tools and live active scan policy."""
    heavy_local = route_heavy_local_tools(
        target_path,
        free_ram_gb=free_ram_gb,
        cpu_busy_pct=cpu_busy_pct,
        docker_running=docker_running,
    )
    live_active = evaluate_live_active_scan_policy(
        program_handle,
        structured_scopes,
        policy_text=policy_text,
        scope_exclusions=scope_exclusions,
        gateway_required=gateway_required,
        latest_policy_version_at=latest_policy_version_at,
        allowlist_path=allowlist_path,
        now_utc=now_utc,
    )
    return {
        "status": "ok",
        "program_handle": str(program_handle or "").strip(),
        "heavy_local": heavy_local,
        "live_active": live_active,
        "submission_allowed": False,
        "auto_submit_forbidden": True,
        "draft_only_hitl_enforced": True,
    }
