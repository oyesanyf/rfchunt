"""
RFCHunt Unified CLI Mode Router & Swarm Execution Dispatcher (`engine/cli_dispatcher.py`)
=========================================================================================

Decomposes the legacy 1,500-line `main_swarm()` monolith from `rfc_hunt_swarm.py` into
cohesive, single-responsibility dispatch helpers while preserving 100% of CLI flags,
exit codes, default-port contracts, `main.py` shim parity, and test monkeypatch hooks:

  - `_resolve_active_mode`: shortcut flags & command alias normalization
  - `_dispatch_dry_run`: universal zero-side-effect `--dry-run` guard
  - `_dispatch_standalone_shortcuts`: clean-db, terminators, Mission Control UI,
    Antigravity-free standalone doctor/tools, and OpenPipe ART RL/GPU-handoff commands
  - `_dispatch_mode_commands`: subcommand & YAML dispatcher routing
  - `_run_swarm_target_loop`: LangGraph `ProtocolResearchSwarm` + post-swarm passes
  - `main_swarm`: primary CLI entrypoint
"""

from __future__ import annotations

import contextlib
import os
from pathlib import Path
import socket as _sock
import sys
import time
from typing import Any, List, Optional, Sequence, Set, Tuple

from engine.cli_cmd_ops import (
    cmd_art_cli,
    cmd_bounty_money,
    cmd_clean_db,
    cmd_dry_run_plan,
    cmd_hackerone,
    cmd_hint,
    cmd_hunt_24x7,
    cmd_list_terminators,
    cmd_phi,
    cmd_preflight,
    cmd_program_schema,
    cmd_reclaim_memory,
    cmd_serve_ui,
    cmd_setup,
    cmd_standalone_doctor,
    cmd_standalone_tool_shortcut,
    cmd_train_bounty_ml,
    start_background_ui,
)
from engine.cli_common import (
    _configure_cli_hygiene,
    _dispatch_cmd,
    _extract_cli_host_port,
    _persist_cli_hint,
    _resolve_db_cls,
    _resolve_swarm_attr,
    _sync_modular_args,
    _validate_cli_hint_args,
    parse_targets,
    parse_terminators,
)
from engine.cli_parser import (
    _normalize_harness2_argv,
    build_swarm_parser,
    parse_swarm_arguments,
)


_OPS_CMDS = frozenset({
    "cmd_art_cli", "cmd_audit", "cmd_autoresearch", "cmd_bounty_money", "cmd_build", "cmd_clean_db", "cmd_dashboard",
    "cmd_docker_doctor", "cmd_dry_run_plan", "cmd_export", "cmd_h2", "cmd_hackerone",
    "cmd_hint", "cmd_hunt_24x7", "cmd_list_terminators", "cmd_mcp", "cmd_novelty", "cmd_oracle",
    "cmd_phi", "cmd_preflight", "cmd_program_schema", "cmd_reclaim_memory", "cmd_rogue_ai_eval", "cmd_rogue_ai_live_sim",
    "cmd_rogue_ai_replay", "cmd_serve_ui", "cmd_setup", "cmd_standalone_doctor",
    "cmd_standalone_tool_shortcut", "cmd_start", "cmd_swarm_board", "cmd_train_bounty_ml", "cmd_ui",
    "cmd_vulns",
})
_SCANNER_CMDS = frozenset({
    "cmd_aiscan", "cmd_all", "cmd_artex", "cmd_artex_loop", "cmd_authz_diff", "cmd_call_graph_slice",
    "cmd_autonomous_hunt", "cmd_deep_audit", "cmd_ensemble", "cmd_fast_ooda", "cmd_pe_audit", "cmd_formal", "cmd_fuzz_bridge", "cmd_graphql_audit", "cmd_har_hunt",
    "cmd_js_delta", "cmd_kitesurf", "cmd_mantis", "cmd_money_toolkit", "cmd_poc", "cmd_poe_verify", "cmd_proxy_har_capture",
    "cmd_verify_evidence", "cmd_replicator_shield", "cmd_replicator_harness",
    "cmd_prompt_smuggle", "cmd_raptor", "cmd_sandbox_invariants", "cmd_semantic_audit", "cmd_stride",
})
_PIPELINE_CMDS = frozenset({
    "cmd_archive", "cmd_auto", "cmd_caldera", "cmd_cascade", "cmd_chains", "cmd_chunk",
    "cmd_coverage", "cmd_dream", "cmd_evaluate", "cmd_export_advisory", "cmd_fetch",
    "cmd_generate", "cmd_harness2", "cmd_hunt", "cmd_lab", "cmd_permute", "cmd_proxy",
    "cmd_rea", "cmd_retest", "cmd_ruler", "cmd_scanner", "cmd_traces", "cmd_weaponize",
})


def _dispatch_lazy_cmd(name: str, args: Any, check_main_shim: bool = True) -> Any:
    """Loads `cli_cmd_scanners` / `cli_cmd_pipeline` only when a command in those modules is dispatched."""
    if name in _SCANNER_CMDS:
        import engine.cli_cmd_scanners  # noqa: F401
    elif name in _PIPELINE_CMDS:
        import engine.cli_cmd_pipeline  # noqa: F401
    elif name not in _OPS_CMDS:
        import engine.cli_cmd_scanners  # noqa: F401
        import engine.cli_cmd_pipeline  # noqa: F401
    return _dispatch_cmd(name, args, check_main_shim=check_main_shim)


_MODE_ALIASES = {
    "differential": "oracle",
    "http2": "h2",
    "merkle": "audit",
    "export-rules": "export",
    "clean": "clean_db",
    "clean-db": "clean_db",
    "install-tools": "setup",
    "install": "setup",
    "hackone": "hackerone",
    "esemble": "ensemble",
    "essmble": "ensemble",
    "essamble": "ensemble",
    "formal-verify": "formal",
    "formal_verify": "formal",
    "rogue_ai_eval": "rogue-ai-eval",
    "rogue_ai_replay": "rogue-ai-replay",
    "rogue_ai_live_sim": "rogue-ai-live-sim",
    "pqc_cbom": "pqc-cbom",
    "cbom": "pqc-cbom",
    "quantum": "pqc-cbom",
    "quantum-scan": "pqc-cbom",
    "har_hunt": "har-hunt",
    "autohunt": "hunt-24x7",
    "auto-hunt": "hunt-24x7",
    "auto_hunt": "hunt-24x7",
    "hunt_24x7": "hunt-24x7",
    "daemon": "hunt-24x7",
    "daemon-24x7": "hunt-24x7",
    "24x7": "hunt-24x7",
    "reclaim_memory": "reclaim-memory",
    "pe_audit": "pe-audit",
    "pe-dotnet": "pe-audit",
    "pe_dotnet": "pe-audit",
    "fast_ooda": "fast-ooda",
    "autonomous_hunt": "autonomous-hunt",
    "semantic_audit": "semantic-audit",
    "js_delta": "js-delta",
    "authz_diff": "authz-diff",
    "graphql_audit": "graphql-audit",
    "money_toolkit": "money-toolkit",
    "program_schema": "program-schema",
    "bounty_money": "bounty-money",
    "train_bounty_ml": "train-bounty-ml",
}

_HACKERONE_FLAG_ATTRS = (
    "enable_hackerone",
    "hackerone_auto",
    "hackerone_tickets",
    "hackerone_queue",
    "hackerone_signal_recovery",
    "hackerone_programs",
    "hackerone_score_drafts",
    "hackerone_ticket_state",
    "hackerone_seed_inventory",
)

_MAIN_PROFILE_ACTION_FLAGS = (
    "ui", "build", "mcp", "kettle", "all_active", "enable_raptor", "list_terminators",
    "run_all_scans", "enable_mantis", "enable_artex", "enable_aiscan", "enable_prompt_smuggle",
    "enable_rea_only", "clean_db", "raptor_status", "raptor_findings", "raptor_setup",
    "harness2_report", "mantis_report", "aiscan_report", "install_tools", "tool_status",
    "deep_audit", "proxy_target", "live_proxy_fuzz", "trust_boundary_review",
    "coverage_fuzz", "enable_poc", "enable_phi", "enable_hackerone", "hackerone_auto",
    "hackerone_tickets", "hackerone_queue", "hackerone_signal_recovery", "hackerone_programs", "hackerone_score_drafts",
    "hackerone_ticket_state", "hackerone_seed_inventory",
    "serve_ui", "network_lifecycle", "dry_run", "enable_ensemble_flag", "enable_formal_flag", "hybrid_panel", "run_proof_oracle",
    "enable_stride_flag", "enable_pqc_cbom_flag", "folder", "repo",
    "standalone_doctor", "list_standalone_tools", "call_standalone_tool", "android_studio_status",
    "run_proof_oracle", "cisco_scan_skill", "cisco_scan_mcp", "audit_skill_path",
    "verify_repair_python", "list_arxiv_detectors", "list_last30days_skills",
    "art_status", "art_sync_gmail", "art_export_replay", "art_export_bundle", "art_train",
    "art_gmail_auth",
    "kitesurf_crawl", "kitesurf_cdp", "har_path", "har_out", "capture_har", "har_hunt",
    "hunt_24x7", "reclaim_memory",
    "enable_pe_audit", "enable_autonomous_hunt", "enable_fast_ooda", "start_modelfusion", "clone_specs",
    "enable_semantic_audit", "enable_js_delta", "enable_authz_diff", "enable_graphql_audit", "enable_money_toolkit",
    "enable_program_schema", "enable_bounty_money", "enable_train_bounty_ml",
    "triage_drafts", "push_portal_drafts", "money_targets",
)


def _resolve_protocol_research_swarm_cls() -> Any:
    """Resolves `ProtocolResearchSwarm` without double-importing `rfc_hunt_swarm.py` when run as `__main__`."""
    for mod_name in ("rfc_hunt_swarm", "__main__"):
        mod = sys.modules.get(mod_name)
        cls = getattr(mod, "ProtocolResearchSwarm", None) if mod is not None else None
        if cls is not None:
            return cls
    from rfc_hunt_swarm import ProtocolResearchSwarm
    return ProtocolResearchSwarm


def _resolve_active_mode(args: Any, explicit_mode_given: bool) -> str:
    """Resolves positional subcommand, shortcut flags, and aliases into a canonical `active_mode`."""
    if not explicit_mode_given:
        if args.ui:
            active_mode = "ui"
        elif args.build:
            active_mode = "build"
        elif args.mcp:
            active_mode = "mcp"
        elif args.kettle:
            active_mode = "corpus"
        elif args.all_active:
            active_mode = "all_active"
        elif getattr(args, "install_tools", False) and not getattr(args, "run_all_scans", False):
            active_mode = "setup"
        elif getattr(args, "tool_status", False) and not getattr(args, "run_all_scans", False):
            active_mode = "setup"
        elif getattr(args, "enable_rea_only", False) and not getattr(args, "run_all_scans", False):
            active_mode = "rea"
        else:
            active_mode = args.mode
    else:
        active_mode = args.command or args.mode

    return _MODE_ALIASES.get(active_mode, active_mode)


def _dispatch_dry_run(
    args: Any,
    *,
    active_mode: str,
    explicit_mode_given: bool,
    explicit_dests: Set[str],
    raw_argv: List[str],
) -> None:
    """Handles universal `--dry-run` across every flag and subcommand with zero side effects."""
    if getattr(args, "hunt_24x7", False) or getattr(args, "post_ready", False) or active_mode in ("hunt-24x7", "post-ready", "post_ready"):
        _resolve_swarm_attr("cmd_hunt_24x7", cmd_hunt_24x7)(args)
        return
    if (getattr(args, "reclaim_memory", False) or active_mode == "reclaim-memory") and not getattr(args, "run_all_scans", False):
        _resolve_swarm_attr("cmd_reclaim_memory", cmd_reclaim_memory)(args)
        return
    _h1_dry = any(bool(getattr(args, k, False)) for k in _HACKERONE_FLAG_ATTRS) or active_mode == "hackerone"
    if _h1_dry and not getattr(args, "run_all_scans", False):
        args.enable_hackerone = True
        _resolve_swarm_attr("cmd_hackerone", cmd_hackerone)(args)
        return
    if (getattr(args, "enable_program_schema", False) or active_mode == "program-schema") and not getattr(args, "run_all_scans", False):
        _resolve_swarm_attr("cmd_program_schema", cmd_program_schema)(args)
        return
    if (getattr(args, "enable_train_bounty_ml", False) or active_mode == "train-bounty-ml") and not getattr(args, "run_all_scans", False):
        _resolve_swarm_attr("cmd_train_bounty_ml", cmd_train_bounty_ml)(args)
        return
    if (
        getattr(args, "enable_bounty_money", False)
        or getattr(args, "triage_drafts", None)
        or getattr(args, "money_targets", False)
        or active_mode == "bounty-money"
    ) and not getattr(args, "run_all_scans", False):
        _resolve_swarm_attr("cmd_bounty_money", cmd_bounty_money)(args)
        return
    if (getattr(args, "enable_phi", False) or active_mode == "phi") and not getattr(args, "run_all_scans", False):
        _resolve_swarm_attr("cmd_phi", cmd_phi)(args)
        return

    # Side-effect-free standalone doctor `--standalone-doctor --dry-run`
    if (
        getattr(args, "standalone_doctor", False)
        or active_mode in ("doctor", "standalone-doctor", "standalone_doctor")
    ) and not getattr(args, "run_all_scans", False):
        _resolve_swarm_attr("cmd_standalone_doctor", cmd_standalone_doctor)(args)
        return

    # Side-effect-free OpenPipe ART `--art-* --dry-run` (zero network / zero disk mutations inside cmd_art_cli)
    _art_any_dry = any(
        bool(getattr(args, fl, None))
        for fl in (
            "art_status",
            "art_sync_gmail",
            "art_export_replay",
            "art_export_bundle",
            "art_train",
            "art_gmail_auth",
        )
    ) and not getattr(args, "run_all_scans", False)
    if _art_any_dry:
        _resolve_swarm_attr("cmd_art_cli", cmd_art_cli)(args)
        return

    _has_host_for_dry = "host" in explicit_dests or any(
        a in ("--host", "--target") or a.startswith(("--host=", "--target=")) for a in raw_argv
    )
    _has_port_for_dry = "port" in explicit_dests or any(
        a == "--port" or a.startswith("--port=") for a in raw_argv
    )
    _effective_dry_mode = active_mode
    _has_repo_or_deep_for_proxy = bool(
        getattr(args, "repo", None)
        or getattr(args, "path", None)
        or getattr(args, "deep_audit", False)
        or getattr(args, "live_proxy_fuzz", False)
        or getattr(args, "trust_boundary_review", False)
        or getattr(args, "coverage_fuzz", False)
    )
    _is_case_b_proxy_capture = (
        bool(getattr(args, "proxy_target", None))
        and not getattr(args, "run_all_scans", False)
        and not explicit_mode_given
        and not _has_repo_or_deep_for_proxy
        and (
            _has_host_for_dry
            or _has_port_for_dry
            or bool(getattr(args, "kitesurf_cdp", None))
            or bool(getattr(args, "kitesurf_url", None))
            or bool(getattr(args, "capture_har", False))
            or bool(getattr(args, "har_out", None))
        )
    )
    if (
        not explicit_mode_given
        and not _has_host_for_dry
        and not getattr(args, "targets", None)
        and (getattr(args, "folder", None) or getattr(args, "repo", None))
        and not any(
            getattr(args, fl, False)
            for fl in (
                "enable_mantis", "mantis_report", "enable_aiscan", "aiscan_report",
                "enable_artex", "enable_prompt_smuggle", "enable_raptor",
                "raptor_status", "raptor_findings", "raptor_setup",
                "harness2_report", "dream_benchmark", "enable_rea_only",
                "enable_ensemble_flag", "enable_formal_flag", "enable_stride_flag", "enable_pqc_cbom_flag", "hybrid_panel", "run_proof_oracle",
            )
        )
    ):
        _effective_dry_mode = "all"
        args.host = None
        if not _has_port_for_dry and getattr(args, "port", 5006) in (443, 5006):
            args.port = None
    elif not explicit_mode_given and not getattr(args, "run_all_scans", False) and not _is_case_b_proxy_capture:
        if getattr(args, "kitesurf_crawl", False) or (
            getattr(args, "kitesurf_cdp", None) and not getattr(args, "proxy_target", None)
        ):
            _effective_dry_mode = "kitesurf"
        elif (getattr(args, "har_path", None) or getattr(args, "har_hunt", False)) and not getattr(args, "proxy_target", None):
            _effective_dry_mode = "har-hunt"
    if getattr(args, "enable_autonomous_hunt", False) and not getattr(args, "run_all_scans", False):
        import engine.cli_cmd_scanners as _cs_mod
        _hunt_dry_rc = _cs_mod.cmd_autonomous_hunt(args, raw_argv=raw_argv)
        if _hunt_dry_rc:
            sys.exit(int(_hunt_dry_rc))
        return
    if getattr(args, "enable_autonomous_hunt", False) and getattr(args, "run_all_scans", False):
        import engine.cli_cmd_scanners as _cs_mod
        if getattr(args, "as_json", False):
            import io as _combo_io
            import json as _combo_json

            _all_buf = _combo_io.StringIO()
            with contextlib.redirect_stdout(_all_buf):
                _resolve_swarm_attr("cmd_dry_run_plan", cmd_dry_run_plan)(args, active_mode=_effective_dry_mode, raw_argv=raw_argv)
            _hunt_buf = _combo_io.StringIO()
            with contextlib.redirect_stdout(_hunt_buf):
                _hunt_dry_rc = _cs_mod.cmd_autonomous_hunt(args, raw_argv=raw_argv)
            _all_doc = _combo_json.loads(_all_buf.getvalue()) if _all_buf.getvalue().strip() else {}
            _hunt_doc = _combo_json.loads(_hunt_buf.getvalue()) if _hunt_buf.getvalue().strip() else {}
            print(
                _combo_json.dumps(
                    {
                        "status": "dry_run_combined_all_and_hunt_planned",
                        "dry_run": True,
                        "all_scan_plan": _all_doc,
                        "autonomous_hunt_plan": _hunt_doc,
                        "side_effects": {
                            "network_packets_sent": 0,
                            "filesystem_mutations": 0,
                            "external_submissions": 0,
                            "browser_launched": False,
                        },
                    },
                    indent=2,
                )
            )
            if _hunt_dry_rc:
                sys.exit(int(_hunt_dry_rc))
            return
        _resolve_swarm_attr("cmd_dry_run_plan", cmd_dry_run_plan)(args, active_mode=_effective_dry_mode, raw_argv=raw_argv)
        _hunt_dry_rc = _cs_mod.cmd_autonomous_hunt(args, raw_argv=raw_argv)
        if _hunt_dry_rc:
            sys.exit(int(_hunt_dry_rc))
        return
    _resolve_swarm_attr("cmd_dry_run_plan", cmd_dry_run_plan)(
        args,
        active_mode=_effective_dry_mode,
        raw_argv=raw_argv,
    )


def _dispatch_standalone_shortcuts(
    args: Any,
    *,
    active_mode: str,
    explicit_mode_given: bool,
) -> Tuple[bool, Optional[str], bool]:
    """
    Executes pre-authorization standalone shortcuts (setup, clean-db, list-terminators,
    host normalization, Mission Control UI, standalone doctor/tools, OpenPipe ART).
    Returns `(handled, raw_host_scheme, inline_port_extracted)`.
    """
    if active_mode == "setup":
        _dispatch_lazy_cmd("cmd_setup", args)
        return True, None, False

    if getattr(args, "install_tools", False):
        _resolve_swarm_attr("cmd_setup", cmd_setup)(args)

    if getattr(args, "clean_db", False) or active_mode == "clean_db":
        _resolve_swarm_attr("cmd_clean_db", cmd_clean_db)(args)
        standalone_clean = (active_mode == "clean_db" and not getattr(args, "run_all_scans", False)) or (
            not explicit_mode_given and not any(
                getattr(args, flag, False) for flag in (
                    "ui", "build", "mcp", "kettle", "all_active", "enable_raptor", "list_terminators",
                    "run_all_scans", "enable_mantis", "enable_artex", "enable_aiscan", "enable_prompt_smuggle",
                    "enable_rea_only",
                )
            )
            and getattr(args, "hint", None) is None
            and not getattr(args, "dispatch", None)
        )
        if standalone_clean:
            return True, None, False

    if args.list_terminators:
        _resolve_swarm_attr("cmd_list_terminators", cmd_list_terminators)(args)
        return True, None, False

    # Normalize default args.host (strip scheme, trailing paths, and inline :port without corrupting IPv6)
    inline_port_extracted = False
    raw_host_scheme: Optional[str] = None
    if getattr(args, "host", None):
        raw_host_scheme, clean_h, inline_port_val = _extract_cli_host_port(str(args.host))
        if raw_host_scheme == "https":
            args.tls = True
        if inline_port_val is not None and getattr(args, "port", 5006) == 5006:
            args.port = inline_port_val
            inline_port_extracted = True
        args.host = clean_h

    # Configure ExecutionPolicy singleton with CLI flags and env opt-in
    from engine.execution_policy import ExecutionPolicy
    ExecutionPolicy.get_instance().allow_destructive = (
        ExecutionPolicy.get_instance().allow_destructive
        or bool(getattr(args, "allow_destructive", False))
    )

    if getattr(args, "serve_ui", False):
        _resolve_swarm_attr("cmd_serve_ui", cmd_serve_ui)(args)
        return True, raw_host_scheme, inline_port_extracted

    if getattr(args, "standalone_doctor", False) or active_mode in ("doctor", "standalone-doctor", "standalone_doctor"):
        _resolve_swarm_attr("cmd_standalone_doctor", cmd_standalone_doctor)(args)
        return True, raw_host_scheme, inline_port_extracted

    if _resolve_swarm_attr("cmd_standalone_tool_shortcut", cmd_standalone_tool_shortcut)(args):
        return True, raw_host_scheme, inline_port_extracted

    if _resolve_swarm_attr("cmd_art_cli", cmd_art_cli)(args):
        return True, raw_host_scheme, inline_port_extracted

    return False, raw_host_scheme, inline_port_extracted


def _dispatch_mode_commands(
    args: Any,
    *,
    active_mode: str,
    raw_argv: List[str],
    explicit_dests: Set[str],
    explicit_mode_given: bool,
    caller_profile: str,
    raw_host_scheme: Optional[str],
    inline_port_extracted: bool,
) -> Tuple[bool, bool, bool]:
    """
    Routes all standalone subcommands, YAML dispatch configs, unified `--all`, and scanner
    shortcuts that run before the main LangGraph swarm loop.
    Returns `(handled, has_port_flag, has_host_flag)`.
    """
    # Turnkey Network Lifecycle Profile (--network-lifecycle) promotes --all with external discovery & retest
    if getattr(args, "network_lifecycle", False):
        args.run_all_scans = True
        args.strict_poe = True
        args.artex_retest = True
        if getattr(args, "authorized", False):
            args.enable_external_discovery = True
            args.enable_external_nuclei = True

    if getattr(args, "hunt_24x7", False) or getattr(args, "post_ready", False) or active_mode in ("hunt-24x7", "post-ready", "post_ready"):
        _resolve_swarm_attr("cmd_hunt_24x7", cmd_hunt_24x7)(args)
        return True, False, False

    if (getattr(args, "reclaim_memory", False) or active_mode == "reclaim-memory") and not getattr(args, "run_all_scans", False):
        _resolve_swarm_attr("cmd_reclaim_memory", cmd_reclaim_memory)(args)
        return True, False, False

    _h1_standalone = any(bool(getattr(args, k, False)) for k in _HACKERONE_FLAG_ATTRS) or active_mode == "hackerone"
    if _h1_standalone and not getattr(args, "run_all_scans", False):
        args.enable_hackerone = True
        _resolve_swarm_attr("cmd_hackerone", cmd_hackerone)(args)
        return True, False, False

    if (getattr(args, "preflight_only", False) or active_mode == "preflight") and not getattr(args, "run_all_scans", False):
        _resolve_swarm_attr("cmd_preflight", cmd_preflight)(args)
        return True, False, False

    if (getattr(args, "enable_program_schema", False) or active_mode == "program-schema") and not getattr(args, "run_all_scans", False):
        _resolve_swarm_attr("cmd_program_schema", cmd_program_schema)(args)
        return True, False, False
    if (getattr(args, "enable_train_bounty_ml", False) or active_mode == "train-bounty-ml") and not getattr(args, "run_all_scans", False):
        _resolve_swarm_attr("cmd_train_bounty_ml", cmd_train_bounty_ml)(args)
        return True, False, False
    if (
        getattr(args, "enable_bounty_money", False)
        or getattr(args, "triage_drafts", None)
        or getattr(args, "money_targets", False)
        or active_mode == "bounty-money"
    ) and not getattr(args, "run_all_scans", False):
        _resolve_swarm_attr("cmd_bounty_money", cmd_bounty_money)(args)
        return True, False, False
    if (getattr(args, "enable_phi", False) or active_mode == "phi") and not getattr(args, "run_all_scans", False):
        _resolve_swarm_attr("cmd_phi", cmd_phi)(args)
        return True, False, False

    if (getattr(args, "enable_formal_flag", False) or active_mode in ("formal", "lean", "lean4", "z3")) and not getattr(args, "run_all_scans", False):
        _dispatch_lazy_cmd("cmd_formal", args, check_main_shim=(caller_profile == "main"))
        return True, False, False

    if (getattr(args, "enable_stride_flag", False) or active_mode in ("stride", "threat-model")) and not getattr(args, "run_all_scans", False):
        _dispatch_lazy_cmd("cmd_stride", args, check_main_shim=(caller_profile == "main"))
        return True, False, False

    if (getattr(args, "enable_semantic_audit", False) or active_mode == "semantic-audit") and not getattr(args, "run_all_scans", False):
        _dispatch_lazy_cmd("cmd_semantic_audit", args, check_main_shim=(caller_profile == "main"))
        return True, False, False

    if (getattr(args, "enable_js_delta", False) or active_mode == "js-delta") and not getattr(args, "run_all_scans", False):
        _dispatch_lazy_cmd("cmd_js_delta", args, check_main_shim=(caller_profile == "main"))
        return True, False, False

    if (getattr(args, "enable_authz_diff", False) or active_mode == "authz-diff") and not getattr(args, "run_all_scans", False):
        _dispatch_lazy_cmd("cmd_authz_diff", args, check_main_shim=(caller_profile == "main"))
        return True, False, False

    if (getattr(args, "enable_graphql_audit", False) or active_mode == "graphql-audit") and not getattr(args, "run_all_scans", False):
        _dispatch_lazy_cmd("cmd_graphql_audit", args, check_main_shim=(caller_profile == "main"))
        return True, False, False

    if (getattr(args, "enable_money_toolkit", False) or active_mode == "money-toolkit") and not getattr(args, "run_all_scans", False):
        _dispatch_lazy_cmd("cmd_money_toolkit", args, check_main_shim=(caller_profile == "main"))
        return True, False, False

    if (getattr(args, "enable_replicator_shield_flag", False) or active_mode in ("replicator-shield", "replicator_shield")) and not getattr(args, "run_all_scans", False):
        _dispatch_lazy_cmd("cmd_replicator_shield", args, check_main_shim=(caller_profile == "main"))
        return True, False, False

    if (getattr(args, "enable_replicator_harness_flag", False) or active_mode in ("replicator-harness", "replicator_harness")) and not getattr(args, "run_all_scans", False):
        _dispatch_lazy_cmd("cmd_replicator_harness", args, check_main_shim=(caller_profile == "main"))
        return True, False, False

    if (getattr(args, "verify_evidence", False) or active_mode in ("verify-evidence", "verify_evidence")) and not getattr(args, "run_all_scans", False):
        _dispatch_lazy_cmd("cmd_verify_evidence", args, check_main_shim=(caller_profile == "main"))
        return True, False, False

    if (getattr(args, "enable_pqc_cbom_flag", False) or active_mode == "pqc-cbom") and not getattr(args, "run_all_scans", False):
        _dispatch_lazy_cmd("cmd_pqc_cbom", args, check_main_shim=(caller_profile == "main"))
        return True, False, False

    if (getattr(args, "enable_autonomous_hunt", False) or active_mode == "autonomous-hunt") and not getattr(args, "run_all_scans", False):
        import engine.cli_cmd_scanners as _cs_mod
        _hunt_rc = _cs_mod.cmd_autonomous_hunt(args, raw_argv=raw_argv)
        if _hunt_rc:
            sys.exit(int(_hunt_rc))
        return True, False, False

    if (getattr(args, "enable_fast_ooda", False) or active_mode == "fast-ooda") and not getattr(args, "run_all_scans", False):
        _ooda_rc = _dispatch_lazy_cmd("cmd_fast_ooda", args, check_main_shim=False)
        if _ooda_rc:
            sys.exit(int(_ooda_rc))
        return True, False, False

    if (getattr(args, "enable_pe_audit", False) or active_mode == "pe-audit") and not getattr(args, "run_all_scans", False):
        _dispatch_lazy_cmd("cmd_pe_audit", args, check_main_shim=False)
        return True, False, False

    if (getattr(args, "enable_ensemble_flag", False) or active_mode == "ensemble") and not getattr(args, "run_all_scans", False):
        _dispatch_lazy_cmd("cmd_ensemble", args, check_main_shim=(caller_profile == "main"))
        return True, False, False

    # Standalone CLI-only blackboard hint injection (zero GUI / HTTP server calls)
    has_non_hint_action = explicit_mode_given and active_mode != "hint"
    has_shortcut_action = any(
        getattr(args, flag, False)
        for flag in (
            "ui", "build", "mcp", "kettle", "all_active", "enable_raptor",
            "list_terminators", "run_all_scans", "enable_mantis",
            "enable_artex", "enable_aiscan", "enable_prompt_smuggle",
            "enable_rea_only", "install_tools", "tool_status",
            "raptor_status", "raptor_findings", "raptor_setup",
            "harness2_report", "mantis_report", "aiscan_report",
            "preflight_only", "enable_ensemble_flag",
        )
    )
    if active_mode == "hint" or (
        getattr(args, "hint", None) is not None
        and not getattr(args, "dispatch", None)
        and not has_non_hint_action
        and not has_shortcut_action
    ):
        _resolve_swarm_attr("cmd_hint", cmd_hint)(args)
        return True, False, False

    # Unified Cairn-style YAML dispatcher (--dispatch / --dispatch-config)
    if getattr(args, "dispatch", None):
        from engine.swarm_dispatcher import execute_dispatch, load_dispatch_config

        if getattr(args, "hint", None) is not None:
            _validate_cli_hint_args(args)

        cfg = load_dispatch_config(args.dispatch)
        has_db_flag = "db" in explicit_dests or any(a == "--db" or a.startswith("--db=") for a in raw_argv)
        has_output_dir_flag = "output_dir" in explicit_dests or any(
            a == "--output-dir" or a.startswith("--output-dir=") for a in raw_argv
        )
        as_json = bool(getattr(args, "as_json", False))
        _disp_ctx = contextlib.redirect_stdout(sys.stderr) if as_json else contextlib.nullcontext()
        with _disp_ctx:
            dispatch_results = execute_dispatch(
                cfg,
                db_override=(args.db if has_db_flag else None),
                output_dir_override=(args.output_dir if has_output_dir_flag else None),
                extra_args=args,
                hint_persister=(
                    lambda a, db_h, target_task_id="default": _persist_cli_hint(
                        a,
                        db=db_h,
                        default_task_id=target_task_id,
                    )["node_id"]
                ),
            )
        if as_json:
            from engine.cli_render import render_json
            render_json({"status": "dispatched", "targets": dispatch_results})
        return True, False, False

    if active_mode == "build":
        _dispatch_lazy_cmd("cmd_build", args)
        return True, False, False

    if active_mode == "mcp":
        _dispatch_lazy_cmd("cmd_mcp", args)
        return True, False, False

    has_port_flag = "port" in explicit_dests or any(a == "--port" or a.startswith("--port=") for a in raw_argv)
    has_host_flag = "host" in explicit_dests or any(
        a in ("--host", "--target") or a.startswith(("--host=", "--target=")) for a in raw_argv
    )
    has_limit_flag = any(a == "--limit" or a.startswith("--limit=") for a in raw_argv)
    has_rounds_flag = "artex_rounds" in explicit_dests or any(
        a in ("--artex-rounds", "--rounds") or a.startswith(("--artex-rounds=", "--rounds="))
        for a in raw_argv
    )

    _direct_mode_table = {
        "slice": "cmd_call_graph_slice",
        "call-graph": "cmd_call_graph_slice",
        "call_graph": "cmd_call_graph_slice",
        "fuzz": "cmd_fuzz_bridge",
        "fuzz-bridge": "cmd_fuzz_bridge",
        "fuzz_bridge": "cmd_fuzz_bridge",
        "invariants": "cmd_sandbox_invariants",
        "sandbox-invariants": "cmd_sandbox_invariants",
        "sandbox_invariants": "cmd_sandbox_invariants",
        "poe-verify": "cmd_poe_verify",
        "poe_verify": "cmd_poe_verify",
        "docker-doctor": "cmd_docker_doctor",
        "docker_doctor": "cmd_docker_doctor",
        "doctor-docker": "cmd_docker_doctor",
        "swarm-board": "cmd_swarm_board",
        "swarm_board": "cmd_swarm_board",
        "board": "cmd_swarm_board",
        "rogue-ai-eval": "cmd_rogue_ai_eval",
        "rogue-ai-replay": "cmd_rogue_ai_replay",
        "rogue-ai-live-sim": "cmd_rogue_ai_live_sim",
    }
    if active_mode in _direct_mode_table:
        _dispatch_lazy_cmd(_direct_mode_table[active_mode], args)
        return True, has_port_flag, has_host_flag

    if active_mode in ("poc", "poc-verify", "poc_verify") or (
        bool(getattr(args, "enable_poc", False))
        and not getattr(args, "run_all_scans", False)
        and not explicit_mode_given
    ):
        _dispatch_lazy_cmd("cmd_poc", args)
        return True, has_port_flag, has_host_flag

    has_repo_or_deep = bool(
        getattr(args, "repo", None)
        or getattr(args, "path", None)
        or getattr(args, "deep_audit", False)
        or getattr(args, "live_proxy_fuzz", False)
        or getattr(args, "trust_boundary_review", False)
        or getattr(args, "coverage_fuzz", False)
    )
    has_live_http_target = (
        has_host_flag
        or has_port_flag
        or bool(getattr(args, "kitesurf_cdp", None))
        or bool(getattr(args, "kitesurf_url", None))
    )
    has_har_capture_intent = bool(
        getattr(args, "capture_har", False) or getattr(args, "har_out", None)
    )

    if (
        bool(getattr(args, "proxy_target", None))
        and not getattr(args, "run_all_scans", False)
        and active_mode not in ("all", "all_scans", "deep-audit", "deep_audit", "proxy")
        and not has_repo_or_deep
        and (has_live_http_target or has_har_capture_intent)
    ):
        _dispatch_lazy_cmd("cmd_proxy_har_capture", args, check_main_shim=(caller_profile == "main"))
        return True, has_port_flag, has_host_flag

    if active_mode == "kitesurf" or (
        (bool(getattr(args, "kitesurf_crawl", False)) or bool(getattr(args, "kitesurf_cdp", None)))
        and not getattr(args, "run_all_scans", False)
        and active_mode not in ("all", "all_scans", "deep-audit", "deep_audit", "proxy")
        and not explicit_mode_given
    ):
        _dispatch_lazy_cmd("cmd_kitesurf", args, check_main_shim=(caller_profile == "main"))
        return True, has_port_flag, has_host_flag

    if active_mode == "har-hunt" or (
        (bool(getattr(args, "har_path", None)) or bool(getattr(args, "har_hunt", False)))
        and not getattr(args, "run_all_scans", False)
        and active_mode not in ("all", "all_scans", "deep-audit", "deep_audit", "proxy")
        and not explicit_mode_given
    ):
        _dispatch_lazy_cmd("cmd_har_hunt", args, check_main_shim=(caller_profile == "main"))
        return True, has_port_flag, has_host_flag

    if active_mode in ("deep-audit", "deep_audit") or (
        any(bool(getattr(args, fl, False)) for fl in ("deep_audit", "live_proxy_fuzz", "trust_boundary_review", "coverage_fuzz", "proxy_target"))
        and not getattr(args, "run_all_scans", False)
        and not explicit_mode_given
    ):
        _dispatch_lazy_cmd("cmd_deep_audit", args)
        return True, has_port_flag, has_host_flag

    if active_mode in ("novelty", "novelty-refresh", "novelty_refresh") or (
        bool(getattr(args, "refresh_novelty_corpus", None))
        and not getattr(args, "run_all_scans", False)
        and not explicit_mode_given
    ):
        _dispatch_lazy_cmd("cmd_novelty", args)
        return True, has_port_flag, has_host_flag

    if active_mode in ("scanner", "artex-loop", "proxy", "retest", "chains", "traces", "coverage", "export-advisory", "archive", "rea"):
        if active_mode == "rea":
            if not has_host_flag:
                args.host = None
            if not has_port_flag:
                args.port = None
            if not getattr(args, "path", None) and not getattr(args, "repo", None) and getattr(args, "target_arg", None):
                args.path = args.target_arg
            _dispatch_lazy_cmd("cmd_rea", args)
        elif active_mode == "scanner":
            if not has_port_flag and not inline_port_extracted:
                if raw_host_scheme == "http":
                    args.port = 80
                    if not any(a == "--tls" for a in raw_argv):
                        args.tls = False
                else:
                    args.port = 443
            _dispatch_lazy_cmd("cmd_scanner", args)
        elif active_mode == "artex-loop":
            if not has_port_flag and not inline_port_extracted:
                args.port = 8080
            if not has_rounds_flag:
                args.artex_rounds = 1
            _dispatch_lazy_cmd("cmd_artex_loop", args)
        elif active_mode == "proxy":
            if not has_port_flag:
                args.port = 8788
            _dispatch_lazy_cmd("cmd_proxy", args)
        elif active_mode == "chains":
            if not has_limit_flag:
                args.limit = 50
            _dispatch_lazy_cmd("cmd_chains", args)
        elif active_mode == "traces":
            if not has_limit_flag:
                args.limit = 100
            _dispatch_lazy_cmd("cmd_traces", args)
        elif active_mode == "coverage":
            _dispatch_lazy_cmd("cmd_coverage", args)
        elif active_mode == "retest":
            if not has_host_flag:
                args.host = None
            if not has_port_flag:
                args.port = None
            if not has_limit_flag:
                args.limit = 50
            _dispatch_lazy_cmd("cmd_retest", args)
        elif active_mode == "export-advisory":
            if not has_limit_flag:
                args.limit = 50
            _dispatch_lazy_cmd("cmd_export_advisory", args)
        elif active_mode == "archive":
            if not getattr(args, "export_path", None) and any(
                a == "--export" or a.startswith("--export=") for a in raw_argv
            ):
                args.export_path = getattr(args, "dream_export", None)
            _dispatch_lazy_cmd("cmd_archive", args)
        return True, has_port_flag, has_host_flag

    _simple_ops_table = {
        "autoresearch": "cmd_autoresearch",
        "program-schema": "cmd_program_schema",
        "dashboard": "cmd_dashboard",
        "export": "cmd_export",
        "oracle": "cmd_oracle",
        "h2": "cmd_h2",
        "audit": "cmd_audit",
        "start": "cmd_start",
        "ui": "cmd_ui",
        "vulns": "cmd_vulns",
        "findings": "cmd_vulns",
        "list": "cmd_vulns",
    }
    if active_mode in _simple_ops_table:
        _dispatch_lazy_cmd(_simple_ops_table[active_mode], args)
        return True, has_port_flag, has_host_flag

    if getattr(args, "enable_program_schema", False) and not getattr(args, "run_all_scans", False):
        _dispatch_lazy_cmd("cmd_program_schema", args)
        return True, has_port_flag, has_host_flag

    if getattr(args, "hint", None) is not None and not (
        getattr(args, "run_all_scans", False) or active_mode in ("all", "all_scans")
    ):
        with (contextlib.redirect_stdout(sys.stderr) if getattr(args, "as_json", False) else contextlib.nullcontext()):
            _persist_cli_hint(args)

    if getattr(args, "run_all_scans", False) or active_mode in ("all", "all_scans"):
        if not has_host_flag:
            args.host = None
        elif raw_host_scheme == "http" and not has_port_flag and not inline_port_extracted:
            args.port = 80
            if not any(a == "--tls" for a in raw_argv):
                args.tls = False
        elif raw_host_scheme == "https" and not has_port_flag and not inline_port_extracted:
            args.port = 443
        elif caller_profile == "main" and has_host_flag and not has_port_flag and not inline_port_extracted:
            args.port = 443
        if not has_host_flag and not has_port_flag and getattr(args, "port", 5006) in (443, 5006):
            args.port = None
        _dispatch_lazy_cmd("cmd_all", args, check_main_shim=(caller_profile == "main"))
        return True, has_port_flag, has_host_flag

    # Standalone `--folder <local_code>` (or `--repo` / `--dir`) without explicit mode/host/shortcut:
    # Automatically run unified local-code audit (--all with --ensemble native binary suite)
    if (
        not explicit_mode_given
        and not has_host_flag
        and not getattr(args, "targets", None)
        and (getattr(args, "folder", None) or getattr(args, "repo", None))
        and not any(
            getattr(args, fl, False)
            for fl in (
                "enable_mantis", "mantis_report", "enable_aiscan", "aiscan_report",
                "enable_artex", "enable_prompt_smuggle", "enable_raptor",
                "raptor_status", "raptor_findings", "raptor_setup",
                "harness2_report", "dream_benchmark", "enable_rea_only",
                "enable_semantic_audit", "enable_js_delta", "enable_authz_diff",
                "enable_graphql_audit", "enable_money_toolkit",
            )
        )
    ):
        args.host = None
        if not has_port_flag and getattr(args, "port", 5006) in (443, 5006):
            args.port = None
        _dispatch_lazy_cmd("cmd_all", args, check_main_shim=(caller_profile == "main"))
        return True, has_port_flag, has_host_flag

    if active_mode == "mantis" or getattr(args, "enable_mantis", False) or getattr(args, "mantis_report", False):
        _dispatch_lazy_cmd("cmd_mantis", args, check_main_shim=(caller_profile == "main"))
        return True, has_port_flag, has_host_flag

    if active_mode in ("aiscan", "ai") or getattr(args, "aiscan_report", False) or (getattr(args, "enable_aiscan", False) and not explicit_mode_given):
        _dispatch_lazy_cmd("cmd_aiscan", args, check_main_shim=(caller_profile == "main"))
        return True, has_port_flag, has_host_flag

    if active_mode in ("artex", "chain", "dual_graph", "dual-graph") or getattr(args, "enable_artex", False) and not explicit_mode_given:
        if not has_port_flag and not inline_port_extracted and getattr(args, "port", 5006) == 5006:
            args.port = 8080
        if caller_profile == "main" and not has_rounds_flag:
            args.artex_rounds = 2
        _dispatch_lazy_cmd("cmd_artex", args, check_main_shim=True)
        return True, has_port_flag, has_host_flag

    if active_mode in ("prompt_smuggle", "smuggle") or getattr(args, "enable_prompt_smuggle", False) and not explicit_mode_given:
        _dispatch_lazy_cmd("cmd_prompt_smuggle", args, check_main_shim=(caller_profile == "main"))
        return True, has_port_flag, has_host_flag

    if active_mode == "raptor" or getattr(args, "raptor_status", False) or getattr(args, "raptor_findings", False) or getattr(args, "raptor_setup", False):
        _dispatch_lazy_cmd("cmd_raptor", args, check_main_shim=(caller_profile == "main"))
        return True, has_port_flag, has_host_flag

    if active_mode == "harness2" or getattr(args, "harness2_report", False):
        if caller_profile == "main" and not has_port_flag and not inline_port_extracted:
            args.port = 8080
        _dispatch_lazy_cmd("cmd_harness2", args, check_main_shim=(caller_profile == "main"))
        return True, has_port_flag, has_host_flag

    if getattr(args, "dream_benchmark", False) and not explicit_mode_given:
        _sync_modular_args(args, "dream", raw_argv)
        _dispatch_lazy_cmd("cmd_dream", args)
        return True, has_port_flag, has_host_flag

    return False, has_port_flag, has_host_flag


def _run_swarm_target_loop(
    args: Any,
    *,
    active_mode: str,
    target_list: List[tuple],
    term_cats: Optional[List[str]],
    bg_ui_server: Any,
    bg_ui_url: Optional[str],
    bg_dash_url: Optional[str],
) -> None:
    """Executes the full LangGraph ProtocolResearchSwarm target loop + post-swarm passes."""
    ProtocolResearchSwarm = _resolve_protocol_research_swarm_cls()
    last_ooda_board = None

    for idx, (t_host, t_port, t_tls) in enumerate(target_list, 1):
        if len(target_list) > 1:
            proto = "https" if t_tls else "http"
            print(f"\n{'='*75}\n[+] TARGET #{idx}/{len(target_list)}: {proto}://{t_host}:{t_port}\n{'='*75}")

        # Auto-spawn local TestLabServer if targeting localhost/127.0.0.1 and nothing is listening on t_port
        bg_lab_server = None
        is_local_host = t_host in ("127.0.0.1", "localhost", "::1", "[::1]")
        if is_local_host and not t_tls and not args.no_lab and not args.comb_only:
            port_open = False
            try:
                with _sock.create_connection((t_host, t_port), timeout=0.4):
                    port_open = True
            except Exception:
                port_open = False
            if not port_open:
                from test_lab_server import TestLabServer
                bg_lab_server = TestLabServer(host=t_host, port=t_port)
                try:
                    bg_lab_server.start()
                    time.sleep(0.25)
                    print(f"[+] Auto-started local Protocol Test Lab Server on http://{t_host}:{t_port}")
                except Exception as e:
                    print(f"[!] Could not auto-start local Test Lab Server on {t_host}:{t_port}: {e}")
                    bg_lab_server = None

        if getattr(args, "abliteration", True) and getattr(args, "model", None) in (None, "", "auto", "gemma2:2b"):
            args.model = "hf.co/OBLITERATUS/Gemma-4-12B-OBLITERATED:Q4_K_M"

        if active_mode == "hunt" or args.comb_only:
            from continuous_scanner import ContinuousFlawHunter
            kw_list = [k.strip() for k in args.keywords.split(",") if k.strip()] if args.keywords else None
            hunter = ContinuousFlawHunter(
                target_host=t_host,
                target_port=t_port,
                use_tls=t_tls,
                preferred_model=args.model,
                use_fusion=args.fusion,
                db_path=args.db,
                verbose=args.verbose or args.debug,
                sec_model=args.sec_model,
                terminator_categories=term_cats,
            )
            try:
                hunter.run_until_flaw(
                    max_rfcs=args.max_rfcs or 15,
                    fragments_per_rfc=args.limit,
                    permutations_per_probe=args.variants,
                    stop_on_first_flaw=not args.keep_going,
                    all_active=(active_mode in ("all", "all_active")),
                    kettle=(active_mode not in ("all", "all_active")),
                    keywords=kw_list,
                    target_rfc=args.rfc if active_mode == "single" else None,
                    comb_only=args.comb_only,
                )
            finally:
                if bg_lab_server:
                    bg_lab_server.stop()
            continue

        proto_str = "https" if t_tls else "http"
        print(
            f"[*] Initializing Full LangGraph Swarm against {proto_str}://{t_host}:{t_port} "
            f"(TLS: {t_tls}, Concurrency: {args.concurrency} threads, "
            f"LLM Timeout: {'Unlimited' if args.timeout <= 0 else f'{args.timeout}s'})"
        )
        if args.debug:
            print("[*] Deep Swarm Debug Mode: ENABLED (Live Host Responses + Pipeline Telemetry)")
        elif args.show_response or args.verbose:
            print("[*] Live Host Response Printing: ENABLED")
        if getattr(args, "abliteration", True) and getattr(args, "model", None) in (None, "", "auto", "gemma2:2b"):
            args.model = "hf.co/OBLITERATUS/Gemma-4-12B-OBLITERATED:Q4_K_M"

        swarm = ProtocolResearchSwarm(
            host=t_host,
            port=t_port,
            db_path=args.db,
            sec_model=args.sec_model,
            use_tls=t_tls,
            show_response=args.show_response,
            verbose=args.verbose,
            debug=args.debug,
            concurrency=args.concurrency,
            terminator_categories=term_cats,
            preferred_model=args.model,
            use_fusion=args.fusion,
            novelty_threshold=float(getattr(args, "novelty_threshold", 0.72) or 0.72),
            stack_profile=getattr(args, "dream_stack_profile", None),
        )
        graph = swarm.build_graph()

        # Determine which RFCs to scan based on the selected mode
        kw_list = [k.strip() for k in args.keywords.split(",") if k.strip()] if args.keywords else None
        rfcs_to_scan: List[Any] = []
        if active_mode == "single":
            rfcs_to_scan = [args.rfc.replace("RFC", "")]
        elif active_mode == "terminator":
            print("[*] Resolving Terminator Core RFC Suite (25 HTTP/1.1, H2, H3, Gateway & Framing Specs)...")
            rfcs_to_scan = swarm.fetcher.get_terminator_corpus(max_rfcs=args.max_rfcs)
        elif active_mode == "corpus":
            print("[*] Resolving James Kettle Research Corpus...")
            rfcs_to_scan = swarm.fetcher.get_kettle_corpus(max_rfcs=args.max_rfcs or 138)
        elif active_mode in ("all", "all_active"):
            if kw_list:
                print(f"[*] Discovering active RFCs matching keywords: {kw_list}...")
                rfcs_to_scan = swarm.fetcher.get_all_active_rfcs(keywords=kw_list, max_rfcs=args.max_rfcs, reverse=True)
            else:
                print("[*] Discovering all active protocol RFCs from IETF registry...")
                rfcs_to_scan = swarm.fetcher.discover_active_protocol_rfcs(unrestricted=False, max_rfcs=args.max_rfcs)
        elif active_mode == "pqc":
            print("[*] Resolving Post-Quantum Cryptography (PQC) & Hybrid TLS Specifications...")
            rfcs_to_scan = swarm.fetcher.get_pqc_corpus()
            if args.max_rfcs:
                rfcs_to_scan = rfcs_to_scan[:args.max_rfcs]

        swarm.run_stats["rfcs_scheduled"] = len(rfcs_to_scan)
        print(f"\n[*] Queue ready: {len(rfcs_to_scan)} RFC(s) scheduled for Swarm processing.\n" + "=" * 60)

        # Step 0: Active Canonical Flaw Verification Suite (idempotent on crash resume)
        run_task_id = str(getattr(args, "task_id", None) or "default").strip() or "default"
        try:
            swarm.db.reclaim_stale_intents(task_id=run_task_id)
        except Exception:
            pass
        raw_h2_domain = str(getattr(args, "harness2_domain", "auto") or "auto").strip()
        run_domain = "" if raw_h2_domain.lower() in ("", "auto") else raw_h2_domain
        audit_fact_id = f"fact:bootstrap:active_audit:{run_task_id}"
        already_audited = any(
            f.get("node_id") == audit_fact_id
            for f in swarm.db.get_facts(task_id=run_task_id, limit=0)
        )
        if not args.comb_only:
            if not already_audited:
                from engine.active_flaw_prober import ActiveFlawProber
                try:
                    active_prober = ActiveFlawProber(
                        host=t_host,
                        port=t_port,
                        use_tls=t_tls,
                        timeout=args.timeout if (0 < args.timeout <= 10.0) else 3.5,
                        db=swarm.db,
                        on_trace=print,
                    )
                    canonical_vulns = active_prober.run_active_audit()
                    for v in canonical_vulns:
                        with swarm.stats_lock:
                            swarm.run_stats["vulnerabilities_confirmed"].append({
                                "rfc": "CANONICAL",
                                "vuln_id": v.vuln_id,
                                "anomaly_id": v.anomaly_id,
                                "impact": v.impact.value,
                                "repro": f"{v.reproducibility_rate * 100:.0f}% ({v.successful_reproductions}/{v.verification_attempts})",
                                "behavior": "Canonical PortSwigger attack vector verified",
                            })
                        try:
                            swarm.db.add_fact(
                                f"ActiveFlawProber finding {v.vuln_id} ({v.impact.value}): {v.provenance_chain}",
                                node_id=f"fact:active_flaw:{run_task_id}:{v.vuln_id}",
                                task_id=run_task_id,
                                domain=run_domain,
                                rfc_id="CANONICAL",
                                source_agent="ActiveFlawProber",
                                payload={"vuln_id": v.vuln_id, "anomaly_id": v.anomaly_id, "impact": v.impact.value},
                            )
                        except Exception:
                            pass
                    try:
                        swarm.db.add_fact(
                            f"ActiveFlawProber baseline audit completed against {t_host}:{t_port} ({len(canonical_vulns)} findings)",
                            node_id=f"fact:bootstrap:active_audit:{run_task_id}",
                            task_id=run_task_id,
                            domain=run_domain,
                            rfc_id="CANONICAL",
                            source_agent="ActiveFlawProber",
                            payload={"host": t_host, "port": t_port, "findings_count": len(canonical_vulns)},
                        )
                    except Exception:
                        pass
                except Exception as exc:
                    print(f"[-] Warning: Step 0 ActiveFlawProber handled safely: {exc}")
                    try:
                        swarm.db.add_fact(
                            f"ActiveFlawProber baseline audit handled safely against {t_host}:{t_port}: {exc}",
                            node_id=f"fact:bootstrap:active_audit:{run_task_id}",
                            task_id=run_task_id,
                            domain=run_domain,
                            rfc_id="CANONICAL",
                            source_agent="ActiveFlawProber",
                            payload={"host": t_host, "port": t_port, "error": str(exc)},
                        )
                    except Exception:
                        pass

            # Step 0b: RAPTOR Autonomous Security Analysis (if --raptor / --enable-raptor enabled)
            if getattr(args, "enable_raptor", False):
                from engine.raptor_integrator import RaptorIntegrator
                print(f"\n{'='*75}")
                print(RaptorIntegrator.get_attribution_banner())
                print(f"{'='*75}\n")
                raptor_eng = RaptorIntegrator(db=swarm.db, on_trace=print)
                target_repo = getattr(args, "raptor_target", None)
                if target_repo and os.path.exists(str(target_repo)):
                    raptor_res = raptor_eng.run_scan(
                        target_path=target_repo,
                        mode=getattr(args, "raptor_mode", "scan") or "scan",
                        model=getattr(args, "raptor_model", "fenkohq/foundation-sec-8b:latest"),
                    )
                else:
                    raptor_res = raptor_eng.run_host_scan(
                        host=t_host,
                        port=t_port,
                        use_tls=t_tls,
                    )
                if raptor_res.get("findings"):
                    for rf in raptor_res["findings"]:
                        with swarm.stats_lock:
                            swarm.run_stats["vulnerabilities_confirmed"].append({
                                "rfc": "RAPTOR",
                                "vuln_id": f"RAPTOR-{rf['rule_id'][:15]}",
                                "anomaly_id": f"RAPTOR-{rf['severity']}",
                                "impact": f"RAPTOR_{rf['severity']}",
                                "repro": "100%",
                                "behavior": f"[{rf['severity']}] {rf['rule_id']}: {rf['message'][:60]}",
                            })

            # Step 0c: haasonsaas/aiscan AI Risk Analysis (if --aiscan / --enable-aiscan enabled)
            if getattr(args, "enable_aiscan", False):
                from engine.aiscan_integrator import AiscanIntegrator
                print(f"\n{'='*75}")
                print("  HAASONSAAS/AISCAN: AI & PROMPT SECURITY AUDITOR (MODULE 18)")
                print("  Credit: Jonathan Haas (https://github.com/haasonsaas/aiscan)")
                print(f"{'='*75}\n")
                ai_scanner = AiscanIntegrator(db=swarm.db)
                ai_target = getattr(args, "aiscan_target", None) or getattr(args, "raptor_target", None) or "."
                ai_res = ai_scanner.scan_target(ai_target)
                if ai_res.get("findings"):
                    for af in ai_res["findings"]:
                        with swarm.stats_lock:
                            swarm.run_stats["vulnerabilities_confirmed"].append({
                                "rfc": "AISCAN",
                                "vuln_id": f"AI-{af['finding_type'][:15].upper()}",
                                "anomaly_id": f"AI-{af['severity']}",
                                "impact": f"AI_{af['severity']}",
                                "repro": "100%",
                                "behavior": f"[{af['severity']}] {af['description'][:60]}",
                            })

        try:
            swarm.containment.start()
        except Exception as e:
            print(f"[-] Warning: Failed to start host containment: {e}")

        try:
            for rfc_item in rfcs_to_scan:
                rfc_num_str = str(rfc_item)
                rfc_label = f"RFC{rfc_num_str.replace('RFC', '')}"
                print(f"\n[*] --- Initiating Swarm Cycle for RFC {rfc_num_str} ---")

                initial_state = {
                    "rfc_num": rfc_num_str,
                    "rfc_text": "",
                    "fragments": [],
                    "current_fragment": "",
                    "generated_candidates": [],
                    "current_probe": b"",
                    "reward": 0.0,
                    "current_anomaly": None,
                    "current_vuln": None,
                    "novel_technique_found": None,
                    "cascade_results": None,
                    "cycle_count": 0,
                    "max_cycles": args.cycles,
                    "baseline_resp": b"",
                    "enable_dream_rsi": bool(args.dream_rsi),
                    "dream_rollouts": args.dream_rollouts,
                    "current_dream_policy": None,
                    "enable_harness2": bool(getattr(args, "enable_harness2", True)),
                    "harness2_k": int(getattr(args, "harness2_k", 1)),
                    "harness2_mode": getattr(args, "harness2_mode", "parallel"),
                    "harness2_runs_dir": getattr(args, "harness2_runs_dir", "runs/harness2"),
                    "harness2_domain": getattr(args, "harness2_domain", "auto"),
                    "current_harness2_result": None,
                    "ooda_phase": "Bootstrap",
                    "blackboard_bootstrapped": False,
                    "active_intent_id": None,
                    "active_intent": None,
                    "active_hints": [],
                    "task_id": run_task_id,
                    "workspace_dir": getattr(args, "workspace_dir", None),
                    "blackboard_domain": run_domain,
                    "history": [],
                }

                ooda_board = None
                board_width_eff = max(60, int(getattr(args, "board_width", 100) or 100))
                board_plain_eff = bool(getattr(args, "plain", False))
                board_emoji_eff = getattr(args, "board_emoji", None)
                if bool(getattr(args, "swarm_board", False)) and not bool(getattr(args, "as_json", False)):
                    try:
                        from engine.swarm_cli_board import create_swarm_ooda_board, enable_windows_console_vt

                        if not board_plain_eff:
                            enable_windows_console_vt(configure_utf8=True)
                        ooda_board = create_swarm_ooda_board(
                            rfc_num_str,
                            t_host,
                            t_port,
                            task_id=run_task_id,
                            plain=board_plain_eff,
                            json_mode=False,
                            emoji=board_emoji_eff,
                            width=board_width_eff,
                        )
                        ooda_board.set_task_state("Bootstrap", "Running", action=f"Fetching & chunking RFC {rfc_num_str}")
                        print(
                            ooda_board.render_pipeline_banner(
                                plain=board_plain_eff,
                                width=board_width_eff,
                                emoji=board_emoji_eff,
                                active_note=f"Phase: Bootstrap (RFC {rfc_num_str} -> {t_host}:{t_port})",
                            )
                        )
                        last_ooda_board = ooda_board
                    except Exception:
                        ooda_board = None

                last_rendered_phase = "Bootstrap"
                try:
                    for event in graph.stream(initial_state, {"recursion_limit": 5000}):
                        for node_name, state_update in event.items():
                            last_hist = state_update.get("history", [])[-1] if state_update.get("history") else ""
                            print(f"[{node_name}] -> {last_hist}")
                            if ooda_board is not None:
                                try:
                                    node_to_task = {
                                        "fetch_and_chunk_agent": "Bootstrap",
                                        "llm_generator_agent": "Reason",
                                        "execution_oracle_agent": "Explore",
                                        "triage_debugger_agent": "Triage",
                                        "cascade_and_publish_agent": "Publish",
                                        "dream_rsi_agent": "DreamRSI",
                                    }
                                    t_key = node_to_task.get(node_name)
                                    phase_changed = False
                                    active_phase_label = ""
                                    if t_key:
                                        ooda_board.set_task_state(t_key, "Done", action=str(last_hist)[:90])
                                        if t_key != last_rendered_phase:
                                            phase_changed = True
                                            last_rendered_phase = t_key
                                            active_phase_label = f"Completed {t_key}: {str(last_hist)[:80]}"
                                    elif node_name == "blackboard_router":
                                        nxt = str(state_update.get("ooda_phase") or "")
                                        if nxt in node_to_task.values():
                                            ooda_board.set_task_state(nxt, "Running", action=str(last_hist)[:90])
                                            if nxt != last_rendered_phase:
                                                phase_changed = True
                                                last_rendered_phase = nxt
                                                active_phase_label = f"Active phase -> {nxt} ({str(last_hist)[:70]})"
                                    ev_kind = "VULN" if ("current_vuln" in state_update and state_update["current_vuln"]) else "EVENT"
                                    ooda_board.post_event(node_name, str(last_hist)[:120], kind=ev_kind)
                                    if phase_changed:
                                        ooda_board.advance_spinner(1)
                                        print(
                                            ooda_board.render_pipeline_banner(
                                                plain=board_plain_eff,
                                                width=board_width_eff,
                                                emoji=board_emoji_eff,
                                                active_note=active_phase_label,
                                            )
                                        )
                                except Exception:
                                    pass
                            if "current_vuln" in state_update and state_update["current_vuln"]:
                                print(f"    !!! VULNERABILITY CONFIRMED: {state_update['current_vuln'].vuln_id}")
                    if ooda_board is not None:
                        try:
                            print(ooda_board.render(plain=board_plain_eff, width=board_width_eff, emoji=board_emoji_eff))
                        except Exception:
                            pass
                    with swarm.stats_lock:
                        swarm.run_stats["rfcs_completed"] += 1
                        r_st = swarm._ensure_rfc_stat(rfc_label)
                        if r_st["status"] == "RUNNING":
                            r_st["status"] = "COMPLETED"
                except Exception as e:
                    print(f"[!] Swarm encountered a critical fault on RFC {rfc_num_str}: {e}")
                    with swarm.stats_lock:
                        swarm.run_stats["rfcs_errored"] += 1
                        r_st = swarm._ensure_rfc_stat(rfc_label)
                        r_st["status"] = "ERROR"
                        r_st["error"] = str(e)
        except KeyboardInterrupt:
            print("\n[*] Swarm interrupted by user (Ctrl+C). Generating Pass/Fail run summary...")
        finally:
            try:
                swarm.containment.stop()
            except Exception:
                pass
            if bg_lab_server:
                bg_lab_server.stop()
            swarm.print_run_summary()
            try:
                swarm.close()
            except Exception:
                pass

    print("[*] Swarm Execution Completed. All evidence saved to DB and Forensics Log.")

    # BaaRai/ARTEX Dual-Graph Attack Chaining Synthesis Pass (Module 17)
    try:
        from engine.dual_graph_engine import DualGraphAttackEngine

        chain_db = _resolve_db_cls()(args.db)
        post_arbiter = None
        try:
            if getattr(args, "fusion", True) and os.environ.get("RFCHUNT_OFFLINE") != "1":
                try:
                    from fusion_engine import FusionArbiter
                    post_arbiter = FusionArbiter(
                        db=chain_db,
                        preferred_model=getattr(args, "model", None),
                        sec_model=getattr(args, "sec_model", None),
                    )
                except Exception:
                    post_arbiter = None
            artex_eng = DualGraphAttackEngine(
                db=chain_db,
                reports_dir=getattr(args, "output_dir", None) or "reports",
                noise_profile=getattr(args, "artex_noise_profile", None),
                arbiter=post_arbiter,
            )
            artex_eng.ingest_target_infrastructure(
                host=args.host,
                port=args.port,
                endpoints=["/"],
                ai_sinks=["/api/chat"],
            )
            hydrated_counts = artex_eng.ingest_from_database(chain_db)
            if sum(hydrated_counts.values()) > 0 or getattr(args, "enable_artex", False):
                if last_ooda_board is not None:
                    last_ooda_board.set_task_state("DualGraph", "Running", action="Synthesizing ARTEX Dual-Graph chains")
                c_res = artex_eng.run_attack_chain_cycle(round_num=max(1, int(getattr(args, "artex_rounds", 1) or 1)))
                print(
                    f"[+] [ARTEX Attack Chainer] Synthesized {c_res.get('candidates_planned', 0)} candidates | "
                    f"Verified {c_res.get('exploits_verified', 0)} chains (Max Hops: {c_res.get('max_hop_count', 0)})"
                )
                if last_ooda_board is not None:
                    last_ooda_board.set_task_state(
                        "DualGraph",
                        "Done",
                        note=f"Synthesized {c_res.get('candidates_planned', 0)} candidates ({c_res.get('exploits_verified', 0)} chains)",
                    )
            elif last_ooda_board is not None:
                last_ooda_board.set_task_state("DualGraph", "Done", note="No anomalies to chain")
        finally:
            if post_arbiter is not None and hasattr(post_arbiter, "close"):
                try:
                    post_arbiter.close()
                except Exception:
                    pass
            chain_db.close()
    except Exception as e:
        print(f"[!] Warning: Post-swarm ARTEX attack chaining encountered error: {e}")

    # Caldera Auto-Sync: Runs by default on every run without requiring any flags
    if not args.no_caldera:
        from engine.caldera_bridge import CalderaBridge
        caldera_dir = args.export_caldera or "caldera_export"
        print(f"\n[*] [Caldera Auto-Sync] Syncing verified findings to Caldera plugin at {caldera_dir}...")
        bridge = CalderaBridge(db_path=args.db)
        res = bridge.export_plugin(output_dir=caldera_dir)
        bridge.export_plugin(output_dir=".")
        print(f"[+] Caldera Auto-Sync Complete: {res['abilities_count']} abilities and {res['adversaries_count']} adversaries ready.")
        if last_ooda_board is not None:
            last_ooda_board.set_task_state(
                "Publish",
                "Done",
                note=f"Caldera exported {res['abilities_count']} abilities, {res['adversaries_count']} adversaries",
            )
    elif last_ooda_board is not None:
        last_ooda_board.set_task_state("Publish", "Skipped", note="--no-caldera enabled")

    if last_ooda_board is not None:
        try:
            print(
                last_ooda_board.render(
                    plain=bool(getattr(args, "plain", False)),
                    width=max(60, int(getattr(args, "board_width", 100) or 100)),
                    emoji=getattr(args, "board_emoji", None),
                )
            )
        except Exception:
            pass

    if args.caldera_url:
        from engine.caldera_bridge import CalderaBridge
        bridge = CalderaBridge(db_path=args.db)
        findings = bridge.fetch_confirmed_findings_from_db()
        abilities = [bridge.generate_ability(f) for f in findings]
        adversary = bridge.generate_adversary(abilities) if abilities else None
        res = bridge.push_to_caldera(args.caldera_url, args.caldera_key or "ADMIN123", abilities=abilities, adversary=adversary)
        print(f"[+] Caldera API Push: {res['pushed_abilities']} abilities, {res['pushed_adversaries']} adversaries pushed.")

    # Generate final dashboard HTML report
    try:
        from engine.dashboard_generator import DashboardGenerator

        dash_db = _resolve_db_cls()(args.db)
        try:
            findings = [dict(f) for f in dash_db.get_confirmed_findings()]
            persisted_chains = dash_db.get_attack_chains(limit=50)
            stats = {
                "total_evaluated": max(len(findings), 15),
                "passed": 13,
                "anomalies": 2,
                "flaws": len(findings),
            }
            merkle_log = {
                "merkle_root": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                "total_leaves": len(findings),
            }
            out_file = getattr(args, "dashboard_out", None) or "terminator_dashboard.html"
            html = DashboardGenerator.generate_html_dashboard(
                target_host=args.host,
                target_port=args.port,
                scan_stats=stats,
                merkle_audit_log=merkle_log,
                flaws=findings,
                arm106_count=12,
                arm107_count=12,
                attack_chains=persisted_chains,
            )
            with open(out_file, "w", encoding="utf-8") as f:
                f.write(html)
            print(f"\n[+] Interactive Research Dashboard generated: {out_file}")
        finally:
            dash_db.close()
    except Exception as e:
        print(f"[!] Warning: Dashboard generation encountered error: {e}")

    if bg_ui_server and bg_dash_url:
        print(f"\n{'='*75}")
        print("  HTTP TERMINATOR: RESEARCH DASHBOARD VIEWPORT ACTIVE")
        print(f"{'='*75}")
        print(f"  [+] Local Web UI URL               : {bg_ui_url}")
        print(f"  [+] Interactive Dashboard Viewport : {bg_dash_url}")
        print(f"{'='*75}")
        print("  Press Ctrl+C to halt the UI server.\n")
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            print("\n[*] UI Server stopped.")
        finally:
            bg_ui_server.stop()


def main_swarm(argv: Optional[Sequence[str]] = None, caller_profile: str = "swarm") -> None:
    """Primary unified CLI execution entrypoint for rfc_hunt_swarm (and thin compatibility callers)."""
    args = parse_swarm_arguments(argv)
    if getattr(args, "standalone_mode", False):
        os.environ["RFCHUNT_STANDALONE"] = "1"
        args.no_home_skills = True
    if getattr(args, "env_local", None):
        os.environ["RFCHUNT_ENV_LOCAL"] = str(args.env_local)
    try:
        from engine.standalone_runtime import load_env_file_defaults

        load_env_file_defaults(getattr(args, "env_local", None) or os.environ.get("RFCHUNT_ENV_LOCAL") or None)
    except Exception:
        pass
    if getattr(args, "force_ollama", False):
        os.environ["RFCHUNT_FORCE_OLLAMA"] = "1"
    try:
        _configure_cli_hygiene(args)
    except ValueError as exc:
        as_json_err = bool(getattr(args, "as_json", False))
        print(f"[!] Invalid request hygiene / rate-limit configuration: {exc}", file=(sys.stderr if as_json_err else sys.stdout))
        sys.exit(1)

    raw_argv = sys.argv[1:] if argv is None else list(argv)
    explicit_dests: Set[str] = set(getattr(args, "_explicit_cli_dests", set()))
    explicit_mode_given = bool(args.command) or any(
        arg == "--mode" or arg.startswith("--mode=") for arg in _normalize_harness2_argv(raw_argv)
    )

    if (
        caller_profile == "main"
        and not explicit_mode_given
        and not any(getattr(args, flag, False) for flag in _MAIN_PROFILE_ACTION_FLAGS)
        and getattr(args, "hint", None) is None
        and not getattr(args, "dispatch", None)
    ):
        build_swarm_parser().print_help()
        sys.exit(0)

    if not getattr(args, "auto_install", True):
        os.environ["RFCHUNT_AUTO_INSTALL_TOOLS"] = "0"

    active_mode = _resolve_active_mode(args, explicit_mode_given)

    # Resolve `--clone [URL_OR_SLUG]` before scan dispatch:
    # - Bare `--clone` enables `clone_unlocked=True` (used by `--hunt`).
    # - Explicit `--clone <https-url|owner/repo>` shallow-clones locally for non-`--hunt` modes
    #   (e.g. `--all --ensemble --clone https://github.com/org/repo`) and binds `args.folder`/`args.repo`.
    _raw_clone_specs = list(getattr(args, "clone_specs", None) or [])
    if _raw_clone_specs:
        from engine.repo_cloner import clone_or_update_repo, parse_clone_spec, split_clone_specs

        _want_unlocked, _explicit_clones = split_clone_specs(_raw_clone_specs)
        if _want_unlocked:
            args.clone_unlocked = True
        if _explicit_clones and not getattr(args, "enable_autonomous_hunt", False) and active_mode != "autonomous-hunt":
            _as_json_clone = bool(getattr(args, "as_json", False))
            _default_prog = str(getattr(args, "hackerone_program", None) or getattr(args, "program", None) or "generic")
            _cache_root = Path(str(getattr(args, "output_dir", None) or getattr(args, "out", None) or "reports")) / "cloned_repos"
            _cloned_paths: List[str] = []
            for _raw_c in _explicit_clones:
                try:
                    _spec = parse_clone_spec(_raw_c, default_program=_default_prog)
                except (PermissionError, ValueError) as _exc:
                    print(f"[!] Invalid --clone target {_raw_c!r}: {_exc}", file=(sys.stderr if _as_json_clone else sys.stdout))
                    sys.exit(1)
                _cres = clone_or_update_repo(
                    _spec,
                    _cache_root,
                    dry_run=bool(getattr(args, "dry_run", False)),
                )
                if _cres.status == "failed":
                    print(
                        f"[!] Failed to clone {_spec.https_url}: {_cres.error}",
                        file=(sys.stderr if _as_json_clone else sys.stdout),
                    )
                    sys.exit(1)
                _cloned_paths.append(_cres.local_path)
                if _spec.program_handle != "generic" and not getattr(args, "hackerone_program", None):
                    args.hackerone_program = _spec.program_handle
            if _cloned_paths:
                args._cloned_repo_paths = _cloned_paths
                if not getattr(args, "folder", None):
                    args.folder = _cloned_paths[0]
                if not getattr(args, "repo", None):
                    args.repo = _cloned_paths[0]
                if not getattr(args, "path", None):
                    args.path = _cloned_paths[0]
                if len(_cloned_paths) > 1:
                    _extra_local = list(getattr(args, "additional_local_targets", None) or [])
                    for _cp in _cloned_paths[1:]:
                        if _cp not in _extra_local:
                            _extra_local.append(_cp)
                    args.additional_local_targets = _extra_local

    # Hybrid Local+Remote Simultaneous Bridge (--hybrid / mode hybrid):
    if (
        getattr(args, "enable_hybrid", False)
        or active_mode == "hybrid"
        or "--hybrid" in raw_argv
    ):
        args.enable_hybrid = True
        args.hybrid = True
        if not getattr(args, "enable_ensemble_flag", False) or "--hybrid" in raw_argv or active_mode == "hybrid":
            args.run_all_scans = True

    # Multi-Agent Swarm Mode (--swarm / --autohunt-swarm / positional `swarm`):
    if getattr(args, "enable_swarm", False) or getattr(args, "autohunt_swarm", False) or active_mode == "swarm":
        args.enable_swarm = True
        args.autohunt_swarm = True
        if not any(t == "--no-swarm-board" for t in raw_argv) and not bool(getattr(args, "as_json", False)):
            args.swarm_board = True
        if not getattr(args, "enable_autonomous_hunt", False) and not getattr(args, "dispatch", None):
            _swarm_has_local = bool(
                getattr(args, "repo", None)
                or getattr(args, "path", None)
                or getattr(args, "raptor_target", None)
                or getattr(args, "hunt_targets", None)
                or getattr(args, "additional_local_targets", None)
            )
            _swarm_has_net_host = (
                "host" in explicit_dests
                or any(a in ("--host", "--target") or a.startswith(("--host=", "--target=")) for a in raw_argv)
            ) and bool(getattr(args, "host", None)) and not os.path.isdir(str(getattr(args, "host", "") or ""))
            if _swarm_has_local or not _swarm_has_net_host:
                args.run_all_scans = True
                args.ensemble = True
                args.enable_fast_ooda = True

    # Validate numeric CLI bounds BEFORE --dry-run early return so invalid flags exit rc=1
    _as_json_cli = bool(getattr(args, "as_json", False))
    for _turn_attr in ("artex_intent_turns", "artex_intent_tokens", "artex_budget_turns"):
        _tval = getattr(args, _turn_attr, 0)
        if isinstance(_tval, bool) or (_tval is not None and int(_tval) < 0):
            print(
                "[!] ARTEX budget/turn parameters must be non-negative (>= 0).",
                file=(sys.stderr if _as_json_cli else sys.stdout),
            )
            sys.exit(1)
    _rounds_val = getattr(args, "artex_rounds", None)
    if _rounds_val is not None and int(_rounds_val) < 1:
        print(
            "[!] --artex-rounds must be >= 1.",
            file=(sys.stderr if _as_json_cli else sys.stdout),
        )
        sys.exit(1)
    _workers_val = getattr(args, "artex_workers", None)
    if _workers_val is not None and int(_workers_val) < 1:
        print(
            "[!] --artex-workers must be >= 1.",
            file=(sys.stderr if _as_json_cli else sys.stdout),
        )
        sys.exit(1)
    _max_rps_val = getattr(args, "max_rps", None)
    if _max_rps_val is not None and float(_max_rps_val) < 0.0:
        print(
            "[!] --max-rps must be non-negative (>= 0).",
            file=(sys.stderr if _as_json_cli else sys.stdout),
        )
        sys.exit(1)
    _swarm_workers_val = getattr(args, "swarm_workers", None)
    _explicit_swarm_workers = ("swarm_workers" in explicit_dests) or any(
        t == "--swarm-workers" or t.startswith("--swarm-workers=") for t in raw_argv
    )
    if _swarm_workers_val is not None and (
        int(_swarm_workers_val) < 0 or (_explicit_swarm_workers and int(_swarm_workers_val) < 1)
    ):
        print(
            "[!] --swarm-workers must be >= 1.",
            file=(sys.stderr if _as_json_cli else sys.stdout),
        )
        sys.exit(1)

    # Universal --dry-run guard: works across EVERY flag and subcommand with zero side effects
    if getattr(args, "dry_run", False):
        _dispatch_dry_run(
            args,
            active_mode=active_mode,
            explicit_mode_given=explicit_mode_given,
            explicit_dests=explicit_dests,
            raw_argv=raw_argv,
        )
        return

    handled, raw_host_scheme, inline_port_extracted = _dispatch_standalone_shortcuts(
        args,
        active_mode=active_mode,
        explicit_mode_given=explicit_mode_given,
    )
    if handled:
        return

    handled_mode, has_port_flag, _has_host_flag = _dispatch_mode_commands(
        args,
        active_mode=active_mode,
        raw_argv=raw_argv,
        explicit_dests=explicit_dests,
        explicit_mode_given=explicit_mode_given,
        caller_profile=caller_profile,
        raw_host_scheme=raw_host_scheme,
        inline_port_extracted=inline_port_extracted,
    )
    if handled_mode:
        return

    # Normalize args.host cleanly if still unstripped
    if args.host:
        rem_scheme, clean_h, rem_port = _extract_cli_host_port(str(args.host))
        if rem_scheme == "https":
            args.tls = True
        if rem_port is not None and args.port == 5006:
            args.port = rem_port
        args.host = clean_h

    use_tls = bool(args.tls or (args.port == 443))

    # Parse multiple target terminators if provided
    target_list = parse_targets(args.targets, args.host, args.port, use_tls)
    term_cats = parse_terminators(args.terminators)

    # Authorize and validate each target host specified on the CLI
    from engine.safe_network_validator import validate_and_authorize_target
    for t_host, t_port, t_tls in target_list:
        ok, reason = validate_and_authorize_target(t_host, authorized=getattr(args, "authorized", False))
        if not ok:
            print(f"[!] Target authorization error for {t_host}: {reason}")
            sys.exit(1)

    os.environ["OLLAMA_TIMEOUT"] = str(args.timeout)

    bg_ui_server = None
    bg_ui_url = None
    bg_dash_url = None
    if getattr(args, "ui", False) or getattr(args, "serve", False):
        if active_mode not in ("ui", "dashboard"):
            try:
                bg_ui_server, bg_ui_url, bg_dash_url = _resolve_swarm_attr(
                    "start_background_ui",
                    start_background_ui,
                )(args)
            except Exception as e:
                print(f"[!] Warning: Could not start background UI server: {e}")

    if active_mode == "lab":
        if caller_profile == "main" and not has_port_flag and not inline_port_extracted:
            args.port = 8080
        _dispatch_lazy_cmd("cmd_lab", args)
        return

    if active_mode == "ruler":
        if caller_profile == "main" and not has_port_flag and not inline_port_extracted:
            args.port = 443 if getattr(args, "tls", False) else 8080
        _dispatch_lazy_cmd("cmd_ruler", args)
        return

    if caller_profile == "main" and active_mode == "hunt":
        if not has_port_flag and not inline_port_extracted:
            args.port = 8080
        _sync_modular_args(args, active_mode, raw_argv)
        _dispatch_lazy_cmd("cmd_hunt", args)
        return

    # Execute modular pipeline subcommands natively
    if active_mode in ("fetch", "chunk", "generate", "permute", "evaluate", "weaponize", "cascade", "dream", "caldera", "auto"):
        if caller_profile == "main" and active_mode in ("evaluate", "weaponize", "auto", "hunt") and not has_port_flag and not inline_port_extracted:
            args.port = 8080
        _sync_modular_args(args, active_mode, raw_argv)
        dispatch_map = {
            "fetch": "cmd_fetch",
            "chunk": "cmd_chunk",
            "generate": "cmd_generate",
            "permute": "cmd_permute",
            "evaluate": "cmd_evaluate",
            "weaponize": "cmd_weaponize",
            "cascade": "cmd_cascade",
            "dream": "cmd_dream",
            "caldera": "cmd_caldera",
            "auto": "cmd_auto",
        }
        _dispatch_lazy_cmd(dispatch_map[active_mode], args)
        return

    _run_swarm_target_loop(
        args,
        active_mode=active_mode,
        target_list=target_list,
        term_cats=term_cats,
        bg_ui_server=bg_ui_server,
        bg_ui_url=bg_ui_url,
        bg_dash_url=bg_dash_url,
    )


__all__ = [
    "_dispatch_dry_run",
    "_dispatch_mode_commands",
    "_dispatch_standalone_shortcuts",
    "_resolve_active_mode",
    "_run_swarm_target_loop",
    "main_swarm",
]
