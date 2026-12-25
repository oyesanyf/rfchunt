"""
RFCHunt CLI Shared Helpers & Monkeypatch-Aware Dispatch (`engine/cli_common.py`)
================================================================================

Shared CLI argument parsing helpers, target/terminator normalizers, request hygiene
configuration, blackboard hint validation/persistence, and monkeypatch-safe DB/command
resolution extracted from `rfc_hunt_swarm.py` to keep the monolith maintainable.
"""

from __future__ import annotations

import argparse
import math
from pathlib import Path
import re
import sys
from typing import Any, Dict, List, Optional, Tuple


_CLI_COMMAND_REGISTRY: Dict[str, Any] = {}


def register_cli_commands(mapping: Dict[str, Any]) -> None:
    """Registers extracted CLI command handlers for fallback lookup by `_dispatch_cmd`."""
    _CLI_COMMAND_REGISTRY.update(mapping)


def _iter_swarm_modules():
    """Yields loaded `rfc_hunt_swarm` module (and `__main__` when executed directly as a script)."""
    swarm_mod = sys.modules.get("rfc_hunt_swarm")
    if swarm_mod is not None:
        yield swarm_mod
    main_entry = sys.modules.get("__main__")
    if main_entry is not None and main_entry is not swarm_mod and "_ORIGINAL_SWARM_DATABASE" in main_entry.__dict__:
        yield main_entry


def _iter_main_shim_modules():
    """Yields loaded `main.py` shim module (whether imported as `main` or run as `__main__`)."""
    main_mod = sys.modules.get("main")
    if main_mod is not None and main_mod.__dict__.get("_IS_SWARM_SHIM", False):
        yield main_mod
    main_entry = sys.modules.get("__main__")
    if (
        main_entry is not None
        and main_entry is not main_mod
        and main_entry.__dict__.get("_IS_SWARM_SHIM", False)
    ):
        yield main_entry


def _resolve_swarm_attr(name: str, default: Any = None) -> Any:
    """Resolves `name` from `rfc_hunt_swarm` (or `__main__` when run directly) so test monkeypatches apply cleanly."""
    for swarm_mod in _iter_swarm_modules():
        if hasattr(swarm_mod, name):
            return getattr(swarm_mod, name)
    if name in _CLI_COMMAND_REGISTRY:
        return _CLI_COMMAND_REGISTRY[name]
    return default


def _resolve_db_cls():
    """Resolves Database class, honoring monkeypatches on main shim, rfc_hunt_swarm, or database."""
    for main_mod in _iter_main_shim_modules():
        orig_main_db = main_mod.__dict__.get("_ORIGINAL_DATABASE")
        cur_main_db = getattr(main_mod, "Database", None)
        if cur_main_db is not None and orig_main_db is not None and cur_main_db is not orig_main_db:
            return cur_main_db
    for swarm_mod in _iter_swarm_modules():
        cur_swarm_db = getattr(swarm_mod, "Database", None)
        orig_swarm_db = swarm_mod.__dict__.get("_ORIGINAL_SWARM_DATABASE")
        if cur_swarm_db is not None and orig_swarm_db is not None and cur_swarm_db is not orig_swarm_db:
            return cur_swarm_db
    from database import Database as _DB
    return _DB


def _dispatch_cmd(name: str, args: Any, check_main_shim: bool = True) -> Any:
    """Invokes CLI command handler `name`, honoring monkeypatches on `main` shim and `rfc_hunt_swarm`."""
    if check_main_shim:
        for main_mod in _iter_main_shim_modules():
            orig_bind = main_mod.__dict__.get("_ORIGINAL_SWARM_BINDS", {}).get(name)
            cur_bind = getattr(main_mod, name, None)
            if cur_bind is not None and orig_bind is not None and cur_bind is not orig_bind:
                return cur_bind(args)
    for swarm_mod in _iter_swarm_modules():
        cur_swarm = getattr(swarm_mod, name, None)
        if callable(cur_swarm):
            return cur_swarm(args)
    fn = _CLI_COMMAND_REGISTRY.get(name)
    if callable(fn):
        return fn(args)
    raise KeyError(f"Unknown RFCHunt CLI command handler: {name!r}")


def _parse_csv_list(raw: Optional[str]) -> Optional[List[str]]:
    if not raw:
        return None
    items = [p.strip() for p in str(raw).split(",") if p.strip()]
    return items or None


def _sync_modular_args(args: Any, active_mode: str, raw_argv: List[str]) -> None:
    """Maps unified swarm CLI options to modular pipeline attributes."""
    if getattr(args, "target", None) is None:
        args.target = getattr(args, "host", "127.0.0.1")
    if getattr(args, "count", None) is None:
        args.count = getattr(args, "max_rfcs", None) or 3
    if getattr(args, "fragments", None) is None:
        args.fragments = getattr(args, "limit", 5)
    if getattr(args, "rollouts", None) is None:
        args.rollouts = getattr(args, "dream_rollouts", 300)
    args.demo = bool(getattr(args, "demo", False))
    if active_mode == "caldera":
        has_explicit_export = any(
            a in ("--export-caldera", "--export") or a.startswith(("--export-caldera=", "--export="))
            for a in raw_argv
        )
        args.export = (
            getattr(args, "export_caldera", "caldera_export")
            if (has_explicit_export or not getattr(args, "caldera_url", None))
            else None
        )
    elif getattr(args, "export", None) is None:
        args.export = getattr(args, "dream_export", "data/dream_policies.json")
    if getattr(args, "push", None) is None:
        args.push = getattr(args, "caldera_url", None)
    if getattr(args, "api_key", None) is None:
        args.api_key = getattr(args, "caldera_key", "ADMIN123")


class _TrackExplicitStore(argparse.Action):
    """Argparse action that records explicitly supplied CLI option destinations."""

    def __call__(self, parser_obj, namespace, values, option_string=None):
        setattr(namespace, self.dest, values)
        explicit_set = getattr(namespace, "_explicit_cli_dests", None)
        if explicit_set is None:
            explicit_set = set()
            setattr(namespace, "_explicit_cli_dests", explicit_set)
        explicit_set.add(self.dest)


class _SingleOrMultiStoreAction(argparse.Action):
    """Stores a single string when specified once, or a list of strings when repeated."""

    def __call__(self, parser_obj, namespace, values, option_string=None):
        explicit_set = getattr(namespace, "_explicit_cli_dests", None)
        if explicit_set is None:
            explicit_set = set()
            setattr(namespace, "_explicit_cli_dests", explicit_set)
        explicit_set.add(self.dest)
        current = getattr(namespace, self.dest, None)
        if current is None:
            setattr(namespace, self.dest, values)
        elif isinstance(current, list):
            current.append(values)
        else:
            setattr(namespace, self.dest, [current, values])


def _configure_cli_hygiene(args: Any) -> Tuple[Any, Any]:
    """Configures process-wide active RequestHygieneConfig and TokenBucketRateLimiter from CLI args."""
    from engine.request_hygiene import (
        RequestHygieneConfig,
        TokenBucketRateLimiter,
        set_active_hygiene,
    )

    raw_headers = (
        getattr(args, "headers", None)
        or getattr(args, "header", None)
        or getattr(args, "bounty_header", None)
        or []
    )
    if isinstance(raw_headers, str):
        raw_headers = [raw_headers]
    raw_ua = getattr(args, "user_agent", None)
    raw_rps = getattr(args, "max_rps", 0.0)
    try:
        rps_val = float(raw_rps or 0.0)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"--max-rps must be a finite non-negative number, got {raw_rps!r}") from exc

    cfg = RequestHygieneConfig.from_cli(headers=raw_headers, user_agent=raw_ua, max_rps=rps_val)
    limiter = TokenBucketRateLimiter(rps_val) if rps_val > 0.0 else None
    set_active_hygiene(cfg if cfg.is_active else None, limiter)
    raw_out_proxy = getattr(args, "outbound_proxy", None)
    if raw_out_proxy:
        from engine.proxy_routing import set_active_outbound_proxy
        set_active_outbound_proxy(str(raw_out_proxy))
    return cfg, limiter


def _extract_cli_host_port(raw_val: str) -> Tuple[Optional[str], str, Optional[int]]:
    """Extracts optional URL scheme, host (preserving unbracketed IPv6), and inline numeric port."""
    raw_s = str(raw_val or "").strip()
    scheme: Optional[str] = None
    low = raw_s.lower()
    if low.startswith("https://"):
        scheme = "https"
    elif low.startswith("http://"):
        scheme = "http"
    elif low.startswith("wss://"):
        scheme = "https"
    elif low.startswith("ws://"):
        scheme = "http"
    clean_h = re.sub(r"^(?:https?|wss?)://", "", raw_s, flags=re.IGNORECASE).split("/")[0]
    if "@" in clean_h or "\\" in clean_h:
        return scheme, clean_h, None
    inline_port: Optional[int] = None
    if clean_h.startswith("[") and "]" in clean_h:
        end_idx = clean_h.index("]")
        host_part = clean_h[1:end_idx]
        rest = clean_h[end_idx + 1:]
        if rest.startswith(":") and rest[1:].isdigit():
            inline_port = int(rest[1:])
        clean_h = host_part
    elif clean_h.count(":") == 1:
        host_part, port_part = clean_h.split(":", 1)
        if port_part.isdigit():
            clean_h = host_part
            inline_port = int(port_part)
    return scheme, clean_h, inline_port


def parse_targets(raw_targets: Any, default_host: str, default_port: int, default_tls: bool) -> List[tuple]:
    """Parses comma-separated target terminators into a list of (host, port, tls) tuples."""
    if not raw_targets:
        return [(default_host, default_port, default_tls)]
    if isinstance(raw_targets, list):
        target_strs = raw_targets
    else:
        target_strs = str(raw_targets).split(",")
    target_list: List[tuple] = []
    for t_str in target_strs:
        t_str = t_str.strip()
        if not t_str:
            continue
        scheme, h_val, p_val = _extract_cli_host_port(t_str)
        if scheme is not None:
            t_tls = scheme == "https"
        else:
            t_tls = default_tls or (p_val == 443)
        p_int = p_val if p_val is not None else (443 if t_tls else 80)
        target_list.append((h_val.strip(), p_int, t_tls))
    return target_list or [(default_host, default_port, default_tls)]


def parse_terminators(raw_terminators: Any) -> Optional[List[str]]:
    """Parses comma-separated terminator categories into a normalized list or None if 'all'."""
    if not raw_terminators:
        return None
    if isinstance(raw_terminators, list):
        if len(raw_terminators) == 1 and raw_terminators[0].lower() == "all":
            return None
        return [t.strip().lower() for t in raw_terminators if t.strip()]
    raw_str = str(raw_terminators).strip()
    if raw_str.lower() == "all":
        return None
    return [t.strip().lower() for t in raw_str.split(",") if t.strip()]


def _validate_cli_hint_args(
    args: Any,
    *,
    default_task_id: str = "default",
) -> Tuple[str, float, str, str, str]:
    """Validates CLI --hint* arguments without creating directories or SQLite DBs."""
    raw_hint = getattr(args, "hint", None)
    if raw_hint is None or not isinstance(raw_hint, str) or not raw_hint.strip() or "\x00" in raw_hint:
        print(
            "[!] Error: --hint must be a non-empty string without NUL bytes.",
            file=sys.stderr,
        )
        sys.exit(1)

    try:
        prio = float(getattr(args, "hint_priority", 10.0))
    except (TypeError, ValueError):
        print("[!] Error: --hint-priority must be a finite numeric value.", file=sys.stderr)
        sys.exit(1)
    if not math.isfinite(prio):
        print("[!] Error: --hint-priority must be finite.", file=sys.stderr)
        sys.exit(1)

    raw_domain = getattr(args, "hint_domain", "global")
    raw_domain_str = "global" if raw_domain is None else str(raw_domain)
    if "\x00" in raw_domain_str:
        print("[!] Error: --hint-domain must not contain NUL bytes.", file=sys.stderr)
        sys.exit(1)
    hint_domain = raw_domain_str.strip() or "global"

    explicit_dests = getattr(args, "_explicit_cli_dests", set())
    if "hint_task_id" in explicit_dests:
        raw_tid = getattr(args, "hint_task_id", default_task_id)
    elif "task_id" in explicit_dests:
        raw_tid = getattr(args, "task_id", default_task_id)
    elif default_task_id and default_task_id != "default":
        raw_tid = default_task_id
    else:
        raw_tid = getattr(args, "task_id", None) or getattr(args, "hint_task_id", None) or default_task_id or "default"
    raw_tid_str = str(default_task_id if raw_tid is None else raw_tid)
    if "\x00" in raw_tid_str:
        print("[!] Error: --hint-task-id must not contain NUL bytes.", file=sys.stderr)
        sys.exit(1)
    hint_task_id = raw_tid_str.strip() or default_task_id or "default"

    raw_rfc = getattr(args, "hint_rfc", "")
    raw_rfc_str = "" if raw_rfc is None else str(raw_rfc)
    if "\x00" in raw_rfc_str:
        print("[!] Error: --hint-rfc must not contain NUL bytes.", file=sys.stderr)
        sys.exit(1)
    hint_rfc = raw_rfc_str.strip()

    return raw_hint, prio, hint_domain, hint_task_id, hint_rfc


def _persist_cli_hint(
    args: Any,
    db: Optional[Any] = None,
    *,
    default_task_id: str = "default",
) -> Dict[str, Any]:
    """Validates CLI --hint flags and persists a HINT node into terminator.db."""
    as_json = bool(getattr(args, "as_json", False))
    raw_hint, prio, hint_domain, hint_task_id, hint_rfc = _validate_cli_hint_args(
        args,
        default_task_id=default_task_id,
    )

    if db is not None:
        node_id = db.add_hint(
            raw_hint,
            priority=prio,
            task_id=hint_task_id,
            domain=hint_domain,
            rfc_id=hint_rfc,
            source_agent="cli",
            active=True,
        )
    else:
        db_path = str(getattr(args, "db", "terminator.db") or "terminator.db")
        if db_path != ":memory:":
            parent_dir = Path(db_path).parent
            if str(parent_dir):
                parent_dir.mkdir(parents=True, exist_ok=True)
        local_db = _resolve_db_cls()(db_path)
        try:
            node_id = local_db.add_hint(
                raw_hint,
                priority=prio,
                task_id=hint_task_id,
                domain=hint_domain,
                rfc_id=hint_rfc,
                source_agent="cli",
                active=True,
            )
        finally:
            local_db.close()

    return {
        "status": "injected",
        "node_id": node_id,
        "node_type": "HINT",
        "domain": hint_domain,
        "priority": prio,
        "task_id": hint_task_id,
        "rfc_id": hint_rfc,
        "active": True,
        "as_json": as_json,
    }


def _collect_ensemble_disabled_tools(args: Any) -> List[str]:
    disabled: List[str] = []
    flag_map = (
        ("no_aiscan", "aiscan"),
        ("no_trivy", "trivy"),
        ("no_trufflehog", "trufflehog"),
        ("no_infisical", "infisical"),
        ("no_semgrep_cli", "semgrep_oss"),
        ("no_bumblebee", "bumblebee"),
        ("no_skillspector", "skillspector"),
        ("no_mantis", "mantis"),
        ("no_raptor", "raptor"),
        ("no_rea", "rea"),
        ("no_phi", "phi"),
        ("no_artex", "artex"),
        ("no_formal", "formal_z3"),
        ("no_formal", "formal_lean4"),
        ("no_stride", "stride_threat_model"),
        ("no_pqc_cbom", "pqc_cbom"),
        ("no_replicator_shield", "replicator_shield"),
        ("no_cloudflare_audit", "cloudflare_audit"),
        ("no_compliance_map", "compliance_mapper"),
        ("no_codeql", "codeql"),
        ("no_cyberstrike_ai", "cyberstrike_ai"),
    )
    for attr, tid in flag_map:
        if getattr(args, attr, False) and tid not in disabled:
            disabled.append(tid)
    if getattr(args, "enable_droid_llm_hunter", None) is False and "droid_llm_hunter" not in disabled:
        disabled.append("droid_llm_hunter")
    for raw_attr in ("disabled_tools", "skip_engines"):
        raw_val = getattr(args, raw_attr, None)
        if isinstance(raw_val, str) and raw_val.strip():
            for tok in raw_val.split(","):
                t_clean = tok.strip().lower()
                if t_clean and t_clean not in disabled:
                    disabled.append(t_clean)
        elif isinstance(raw_val, (list, tuple, set)):
            for tok in raw_val:
                t_clean = str(tok or "").strip().lower()
                if t_clean and t_clean not in disabled:
                    disabled.append(t_clean)
    return disabled

__all__ = [
    "_SingleOrMultiStoreAction",
    "_TrackExplicitStore",
    "_collect_ensemble_disabled_tools",
    "_configure_cli_hygiene",
    "_dispatch_cmd",
    "_extract_cli_host_port",
    "_parse_csv_list",
    "_persist_cli_hint",
    "_resolve_db_cls",
    "_resolve_swarm_attr",
    "_sync_modular_args",
    "_validate_cli_hint_args",
    "parse_targets",
    "parse_terminators",
    "register_cli_commands",
]
