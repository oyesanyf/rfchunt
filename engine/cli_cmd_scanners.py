"""
RFCHunt Scanner, Audit, Formal, Ensemble & Unified `--all` CLI Handlers (`engine/cli_cmd_scanners.py`)
======================================================================================================

Extracted scanning and verification subcommand handlers (`aiscan`, `artex`, `artex_loop`,
`prompt_smuggle`, `raptor`, `mantis`, `sandbox_invariants`, `poe_verify`, `poc`,
`deep_audit`, `call_graph_slice`, `fuzz_bridge`, `formal`, `stride`, `ensemble`, `all`).
"""

from __future__ import annotations

import contextlib
import inspect
import os
from pathlib import Path
import re
import sys
from typing import Any, Dict, List, Optional, Tuple

from engine.cli_cmd_ops import cmd_dry_run_plan
from engine.cli_parser import ALL_MODES
from engine.cli_common import (
    _collect_ensemble_disabled_tools,
    _configure_cli_hygiene,
    _dispatch_cmd,
    _parse_csv_list,
    _persist_cli_hint,
    _resolve_db_cls,
    _resolve_swarm_attr,
    _validate_cli_hint_args,
    register_cli_commands,
)
from engine.cli_cmd_ops import cmd_hackerone
from engine.differential_oracle import MultiImplementationDifferentialOracle


def _resolve_cli_model_and_fusion(args: Any, default_model: str) -> Tuple[str, bool]:
    """Resolve preferred Ollama/abliterated model and fusion toggle from CLI args and env."""
    mantis_model = str(getattr(args, "mantis_model", None) or "").strip()
    raw_arg_model = str(getattr(args, "model", None) or "").strip()
    explicit_dests = getattr(args, "_explicit_cli_dests", None)
    if isinstance(explicit_dests, (set, frozenset, list, tuple)):
        mantis_explicit = "mantis_model" in explicit_dests and bool(mantis_model)
        model_explicit = "model" in explicit_dests and bool(raw_arg_model)
    else:
        mantis_explicit = bool(mantis_model and mantis_model != default_model)
        model_explicit = bool(raw_arg_model and raw_arg_model != default_model)

    env_model = os.environ.get("RFCHUNT_OLLAMA_MODEL", "").strip()
    if mantis_explicit:
        preferred_model = mantis_model
    elif model_explicit:
        preferred_model = raw_arg_model
    elif env_model:
        preferred_model = env_model
    elif (
        raw_arg_model
        and raw_arg_model != default_model
        and ("obliterated" in raw_arg_model.lower() or "abliterated" in raw_arg_model.lower())
    ):
        preferred_model = raw_arg_model
    else:
        preferred_model = raw_arg_model or mantis_model or default_model

    use_fusion = (
        os.environ.get("RFCHUNT_DISABLE_FUSION", "0").strip() != "1"
        and not bool(getattr(args, "no_llm", False))
    )
    return preferred_model, use_fusion


def cmd_aiscan(args):
    """
    Executes AI vulnerability and prompt injection scanning on target directory
    using haasonsaas/aiscan and Python AST fallback scanner.
    """
    from engine.aiscan_integrator import AiscanIntegrator

    db = _resolve_db_cls()(getattr(args, "db", "terminator.db"))
    try:
        if getattr(args, "aiscan_report", False):
            target_filter = getattr(args, "aiscan_target", None) or getattr(args, "repo", None) or getattr(args, "path", None)
            stored = db.get_ai_findings(target_path=target_filter, limit=50)
            if getattr(args, "as_json", False):
                from engine.cli_render import render_json

                render_json({"status": "ok", "total_findings": len(stored), "findings": stored})
                return
            print(f"\n{'='*75}")
            print(f"[*] HAASONSAAS/AISCAN STORED AI SECURITY FINDINGS ({len(stored)} rows)")
            print(f"{'='*75}")
            if not stored:
                print("  [+] No stored AI security audit findings in database.")
            else:
                for row in stored[:25]:
                    loc = f"{Path(str(row.get('file_path', ''))).name}:{row.get('line_number', 0)}"
                    print(
                        f"  [{str(row.get('severity', 'INFO')):<8}] "
                        f"{str(row.get('finding_type', '')):<26} {loc:<28} "
                        f"{str(row.get('description', ''))[:60]}"
                    )
            print(f"{'='*75}\n")
            return

        scanner = AiscanIntegrator(db=db)

        print("\n" + "=" * 75)
        print("  HAASONSAAS/AISCAN: AI & PROMPT SECURITY AUDITOR (MODULE 18)")
        print("  Credit: Jonathan Haas (https://github.com/haasonsaas/aiscan)")
        print("=" * 75 + "\n")

        target_path = (
            getattr(args, "aiscan_target", None)
            if "aiscan_target" in getattr(args, "_explicit_cli_dests", set())
            else (
                getattr(args, "folder", None)
                or getattr(args, "repo", None)
                or getattr(args, "path", None)
                or getattr(args, "raptor_target", None)
                or getattr(args, "aiscan_target", None)
                or getattr(args, "target_arg", None)
                or "."
            )
        ) or "."
        print(f"[*] Initiating AI security scan on: {target_path}")
        res = scanner.scan_target(target_path)

        print(f"[*] Engine Used      : {res.get('engine', 'unknown')}")
        print(f"[*] Total Findings   : {res.get('total_findings', 0)}")
        print(f"[*] Total AI Sinks   : {res.get('total_endpoints', 0)}")
        print("-" * 75)

        findings = res.get("findings", [])
        if not findings:
            print("[+] Zero AI vulnerabilities or prompt injection sinks detected.")
        else:
            print(f"{'SEVERITY':<10} {'TYPE':<28} {'LOCATION':<30} {'DESCRIPTION'}")
            print(f"{'-'*10} {'-'*28} {'-'*30} {'-'*30}")
            for f in findings[:25]:
                loc = f"{Path(f['file_path']).name}:{f['line_number']}"
                print(f"{f['severity']:<10} {f['finding_type']:<28} {loc:<30} {f['description'][:40]}")

        endpoints = res.get("endpoints", [])
        if endpoints:
            print("\n[*] DISCOVERED AI ENDPOINTS (PROMPT SMUGGLING TARGETS):")
            for e in endpoints:
                print(f"    -> {e['http_method']} {e['route_path']} ({Path(e['file_path']).name}:{e['line_number']})")

        report_files = res.get("report_files", {})
        if report_files:
            print("\n[*] Reports saved to reports/ folder:")
            for rtype, rpath in report_files.items():
                print(f"    - {rtype.upper()}: {rpath}")

        print("=" * 75 + "\n")
    finally:
        db.close()


def cmd_artex(args):
    """Execute BaaRai/ARTEX Dual-Graph & Durable Attack Chaining Engine (Module 17)."""
    from datetime import datetime, timezone
    from pathlib import Path as _Path
    import secrets as _secrets
    from engine.approval_gate import ApprovalGate
    from engine.artex_bridge import ArtexProxyConfig, TrafficCaptureSession
    from engine.cli_render import render_json, render_poe_summary
    from engine.dual_graph_engine import DualGraphAttackEngine, NoiseGovernor
    from engine.safe_network_validator import (
        is_explicit_loopback_host,
        parse_host_and_port,
        validate_and_authorize_target,
    )
    from engine.session_loader import (
        import_har_file,
        import_openapi_spec,
        load_auth_profiles,
        load_scope_file,
    )

    raw_host = getattr(args, "host", None) or getattr(args, "target", None) or "127.0.0.1"
    raw_port = int(getattr(args, "port", 8080) or 8080)
    raw_tls = getattr(args, "tls", None)
    as_json = bool(getattr(args, "as_json", False))
    authorized = bool(getattr(args, "authorized", False))
    t_host, t_port, inferred_tls = parse_host_and_port(
        raw_host,
        default_port=raw_port,
        use_tls=bool(raw_tls) if raw_tls is not None else None,
    )
    use_tls = bool(raw_tls) or ("://" in str(raw_host) and inferred_tls)
    ok, reason = validate_and_authorize_target(t_host, authorized=authorized)
    if not ok:
        print(f"[!] Target authorization error for {raw_host}: {reason}", file=(sys.stderr if as_json else sys.stdout))
        sys.exit(1)

    artex_multiturn = bool(getattr(args, "artex_multiturn", False))
    artex_intent_turns = int(getattr(args, "artex_intent_turns", 0) or 0)
    artex_intent_tokens = int(getattr(args, "artex_intent_tokens", 0) or 0)
    artex_budget_turns = int(getattr(args, "artex_budget_turns", 0) or 0)
    if artex_intent_turns < 0 or artex_intent_tokens < 0 or artex_budget_turns < 0:
        print(
            "[!] ARTEX budget/turn parameters must be non-negative (>= 0).",
            file=(sys.stderr if as_json else sys.stdout),
        )
        sys.exit(1)

    reports_dir = getattr(args, "output_dir", None) or "reports"
    rounds = max(1, int(getattr(args, "artex_rounds", 1) or 1))
    workers = max(1, int(getattr(args, "artex_workers", 3) or 3))
    strict_poe = bool(getattr(args, "strict_poe", False))
    approval_mode = getattr(args, "approval_mode", "policy") or "policy"
    approval_rules = getattr(args, "approval_rules", None)
    scope_file = getattr(args, "scope_file", None)
    auth_profile = getattr(args, "auth_profile", None)
    import_har = getattr(args, "import_har", None)
    import_openapi = getattr(args, "import_openapi", None)
    embedded_proxy = bool(getattr(args, "embedded_proxy", False))
    embedded_proxy_port = int(getattr(args, "embedded_proxy_port", 0) or 0)
    export_advisory = bool(getattr(args, "export_advisory", False))
    export_csv = bool(getattr(args, "export_csv", False))
    noise_profile = getattr(args, "artex_noise_profile", None)
    llm_profiles = _parse_csv_list(getattr(args, "artex_llm_profiles", None))

    shared_task_id = f"ARTEX-TASK-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}-{_secrets.token_hex(3)}"
    shared_noise = NoiseGovernor(profile=noise_profile)

    proxy_cfg = ArtexProxyConfig.from_env_or_args(
        proxy_url=getattr(args, "artex_proxy", None),
        ca_cert_path=getattr(args, "artex_ca_cert", None),
        authorized=authorized,
    )

    db = _resolve_db_cls()(getattr(args, "db", "terminator.db"))
    embedded_mitm = None
    arbiter = None
    try:
        if getattr(args, "fusion", True) and os.environ.get("RFCHUNT_OFFLINE") != "1":
            try:
                from fusion_engine import FusionArbiter
                arbiter = FusionArbiter(
                    db=db,
                    preferred_model=getattr(args, "model", None),
                    sec_model=getattr(args, "sec_model", None),
                    quiet=as_json,
                )
            except Exception:
                arbiter = None
        _configure_cli_hygiene(args)
        from engine.h2_live_authz import resolve_auth_profiles_from_cli
        traffic_session = TrafficCaptureSession(db=db, task_id=shared_task_id, proxy_config=proxy_cfg)
        approval_gate = (
            ApprovalGate.from_rules_file(approval_rules, mode=approval_mode, db=db, task_id=shared_task_id)
            if approval_rules
            else ApprovalGate(mode=approval_mode, db=db, task_id=shared_task_id)
        )
        loaded_scope = load_scope_file(scope_file) if scope_file else {"allow_hosts": [], "deny_hosts": [], "deny_routes": []}
        scope_hosts_set = set(loaded_scope.get("allow_hosts") or []) or None
        if isinstance(auth_profile, str) and "," not in auth_profile:
            loaded_auth_profiles = load_auth_profiles(auth_profile) if auth_profile else {}
        else:
            loaded_auth_profiles = resolve_auth_profiles_from_cli(auth_profile) if auth_profile else {}

        if embedded_proxy:
            from engine.local_mitm_proxy import LocalRecordingMITMProxy
            embedded_mitm = LocalRecordingMITMProxy(
                host="127.0.0.1",
                port=embedded_proxy_port,
                db=db,
                task_id=shared_task_id,
                traffic_session=traffic_session,
                noise_governor=shared_noise,
                authorized=authorized or is_explicit_loopback_host(t_host),
            )
            embedded_mitm.start()
            from engine.proxy_routing import set_active_outbound_proxy
            set_active_outbound_proxy(embedded_mitm.proxy_url)
            proxy_cfg = ArtexProxyConfig(
                proxy_url=embedded_mitm.proxy_url,
                ca_cert_path=embedded_mitm.ca_cert_path,
                enabled=True,
            )
            traffic_session.proxy_config = proxy_cfg

        _approval_deny = str(approval_mode or "policy").strip().lower() == "deny"
        artex_live_val = getattr(args, "artex_live", None)
        if getattr(args, "no_artex_live", False) or _approval_deny:
            artex_live_val = False
        _is_loopback = is_explicit_loopback_host(t_host)
        _enable_live = False
        if not _approval_deny:
            if artex_live_val is True:
                _enable_live = bool(authorized or _is_loopback)
            elif artex_live_val is None and (authorized or _is_loopback):
                import socket as _sock
                try:
                    with _sock.create_connection((t_host, t_port), timeout=1.0):
                        _enable_live = True
                except OSError:
                    _enable_live = False

        live_executor_fn = None
        live_registry = None
        if _enable_live and not _approval_deny:
            from engine.live_executors import LiveWorkerExecutorRegistry
            live_registry = LiveWorkerExecutorRegistry(
                host=t_host,
                port=t_port,
                use_tls=use_tls,
                authorized=bool(authorized or _is_loopback),
                traffic_session=traffic_session,
                approval_gate=approval_gate,
                noise_governor=shared_noise,
                auth_profiles=loaded_auth_profiles,
                arbiter=arbiter,
            )
            live_executor_fn = live_registry.as_executor_fn()

        engine = DualGraphAttackEngine(
            db=db,
            reports_dir=reports_dir,
            task_id=shared_task_id,
            scope_hosts=scope_hosts_set,
            noise_profile=noise_profile,
            max_task_turns=artex_budget_turns,
            max_intent_tokens=artex_intent_tokens,
            max_intent_turns=artex_intent_turns,
            llm_profile_ids=llm_profiles,
            llm_rotate=bool(getattr(args, "artex_llm_rotate", False)),
            proxy_config=proxy_cfg,
            traffic_session=traffic_session,
            workers=workers,
            arbiter=arbiter,
            strict_poe=strict_poe,
            approval_gate=approval_gate,
            default_executor_fn=live_executor_fn,
        )
        engine.noise_governor = shared_noise
        engine.worker.noise_governor = shared_noise
        if live_registry is not None:
            live_registry.budget_ledger = engine.budget_ledger
            live_registry.trace_store = engine.trace_store
            live_registry.boundary = engine.boundary
            live_registry.asset_graph = engine.asset_graph
            if artex_multiturn:
                mt_turns = artex_intent_turns if artex_intent_turns > 0 else None
                engine.default_executor_fn = live_registry.as_multiturn_executor_fn(
                    max_turns=mt_turns,
                    budget_ledger=engine.budget_ledger,
                    trace_store=engine.trace_store,
                    boundary=engine.boundary,
                    asset_graph=engine.asset_graph,
                )
        for deny_h in loaded_scope.get("deny_hosts") or []:
            engine.asset_graph.deny_hosts.add(str(deny_h).lower())
        for deny_r in loaded_scope.get("deny_routes") or []:
            engine.asset_graph.deny_routes.append(str(deny_r))

        if import_openapi:
            import_openapi_spec(
                import_openapi,
                asset_graph=engine.asset_graph,
                default_host=t_host,
                default_port=t_port,
                host=t_host,
                port=t_port,
            )
        if import_har:
            har_res = import_har_file(import_har, asset_graph=engine.asset_graph, traffic_session=traffic_session)
            if not loaded_auth_profiles and har_res.get("extracted_auth_headers"):
                from engine.session_loader import AuthProfile as _AP
                loaded_auth_profiles["har_session"] = _AP(
                    name="har_session",
                    role="end_user",
                    headers=dict(har_res["extracted_auth_headers"]),
                )
                if live_registry is not None:
                    live_registry.auth_profiles.update(loaded_auth_profiles)

        ai_sinks = []
        try:
            cur = db.conn.cursor()
            cur.execute("SELECT DISTINCT file_path, model_or_api FROM ai_security_findings WHERE finding_type = 'unmetered_ai_endpoint'")
            for r in cur.fetchall():
                ai_sinks.append({"route": "/api/chat", "method": "POST", "model_provider": r["model_or_api"], "file_path": r["file_path"]})
        except Exception:
            pass
        if not ai_sinks:
            ai_sinks = [{"route": "/api/chat", "method": "POST", "model_provider": "local_ai", "file_path": "server.py"}]

        engine.ingest_target_infrastructure(host=t_host, port=t_port, endpoints=["/api/v1"], ai_sinks=ai_sinks)
        hydrated = engine.ingest_from_database(db)
        if sum(hydrated.values()) == 0:
            engine.register_wire_primitive(
                anomaly_id="RFC9112-CHUNK-DESYNC",
                description="HTTP/1.1 Framing Desync (Chunk Extension & Content-Length conflict)",
                anomaly_type="CL.TE_DESYNC",
            )

        _stdout_ctx = contextlib.redirect_stdout(sys.stderr) if as_json else contextlib.nullcontext()
        with _stdout_ctx:
            res = engine.run_attack_chain_cycle(
                round_num=rounds,
                retest_existing=bool(getattr(args, "artex_retest", False)),
            )

            artex_url = getattr(args, "artex_url", None) or os.environ.get("ARTEX_API_URL")
            remote_res = None
            if artex_url:
                remote_res = engine.sync_with_headless_artex(
                    artex_url=artex_url,
                    token=getattr(args, "artex_token", None),
                    authorized=authorized,
                    llm_profile_ids=llm_profiles,
                    llm_rotate=bool(getattr(args, "artex_llm_rotate", False)) if llm_profiles else None,
                    wait_sse=bool(getattr(args, "artex_wait_sse", False)),
                )

        stored_chains = db.get_attack_chains(limit=50, task_id=shared_task_id) if hasattr(db, "get_attack_chains") else []
        traces_list = db.list_worker_traces(task_id=shared_task_id, limit=25) if hasattr(db, "list_worker_traces") else []

        extra_exports: Dict[str, Any] = {}
        if export_advisory or export_csv:
            from engine.advisory_exporter import AdvisoryExporter, _safe_filename
            out_dir = _Path(reports_dir)
            exporter = AdvisoryExporter(reports_dir=out_dir)
            if export_csv:
                csv_path = out_dir / "findings_and_chains.csv"
                exporter.export_findings_csv([], chains=stored_chains, output_path=csv_path)
                extra_exports["csv"] = str(csv_path)
            if export_advisory:
                adv_paths: List[str] = []
                for ch in stored_chains[:25]:
                    cid = str(ch.get("chain_id") or "CHAIN")
                    tid = ch.get("traffic_id")
                    trec = db.get_traffic_evidence(tid) if tid else None
                    rtests = db.get_chain_retests(chain_id=cid)
                    out_md = out_dir / f"advisory_{_safe_filename(cid)}.md"
                    exporter.export_ghsa_markdown(ch, traffic_record=trec, retests=rtests, output_path=out_md)
                    adv_paths.append(str(out_md))
                extra_exports["advisories"] = adv_paths

        if getattr(args, "as_json", False):
            from engine.dual_graph_engine import validate_artex_chains_with_formal_papers

            fp_stored = validate_artex_chains_with_formal_papers(
                [dict(c) for c in stored_chains if isinstance(c, dict)],
                reports_dir=_Path(reports_dir),
            )
            render_json({
                "result": res,
                "hydrated": hydrated,
                "remote_artex": remote_res,
                "exports": extra_exports,
                "formal_papers_audit": res.get("formal_papers_audit") or fp_stored.get("formal_papers_audit") or {},
                "axiom_dependencies": list(res.get("axiom_dependencies") or fp_stored.get("axiom_dependencies") or []),
                "dropped_count": 0,
            })
            return

        cov = res.get("coverage") or {}
        todo = res.get("todolist_summary") or {}
        print(f"\n[+] ARTEX Dual-Graph Attack Chaining Complete: target={t_host}:{t_port} rounds={rounds} workers={workers}")
        print(f"    DB Hydrated        : {hydrated}")
        print(f"    Assets / Coverage  : {res['total_assets']} assets ({cov.get('tested_assets', 0)}/{cov.get('total_in_scope_assets', 0)} = {cov.get('coverage_pct', 0.0)}%)")
        print(f"    Attack Chains      : {res['candidates_planned']} planned | {res['exploits_verified']} verified | Max Hops: {res.get('max_hop_count', 0)}")
        print(f"    Todolist / Traces  : {todo.get('completed_chains', 0)}/{todo.get('total_chains', 0)} chains complete | {res.get('worker_traces_count', 0)} worker traces | Goal Proven: {res.get('goal_proven', False)}")
        if proxy_cfg.enabled:
            print(f"    MITM Proxy         : {proxy_cfg.proxy_url}")
        if remote_res is not None:
            print(f"    Headless ARTEX API : {remote_res.get('status')} (task_id={remote_res.get('task_id')}, traffic_ingested={remote_res.get('traffic_ingested', 0)})")
        for rtype, rpath in (res.get("report_files") or {}).items():
            print(f"    Report ({rtype.upper():<7}) : {rpath}")
        if extra_exports.get("csv"):
            print(f"    CSV Export         : {extra_exports['csv']}")
        if extra_exports.get("advisories"):
            print(f"    GHSA Advisories    : {len(extra_exports['advisories'])} written")
        render_poe_summary(
            res.get("poe_breakdown") or {},
            coverage=cov,
            chains=stored_chains,
            traces=traces_list,
            plain=bool(getattr(args, "plain", False)),
        )
    except (PermissionError, ValueError) as exc:
        print(f"[!] ARTEX execution rejected: {exc}", file=(sys.stderr if as_json else sys.stdout))
        sys.exit(1)
    finally:
        if embedded_mitm is not None:
            try:
                from engine.proxy_routing import set_active_outbound_proxy
                set_active_outbound_proxy(None)
            except Exception:
                pass
            try:
                embedded_mitm.stop()
            except Exception:
                pass
        if arbiter is not None and hasattr(arbiter, "close"):
            try:
                arbiter.close()
            except Exception:
                pass
        db.close()


def cmd_artex_loop(args):
    """Execute bounded multi-turn ArtexWorker tool loop via CLI."""
    args.artex_multiturn = True
    if getattr(args, "artex_live", None) is None and not bool(getattr(args, "no_artex_live", False)):
        args.artex_live = True
    return _dispatch_cmd("cmd_artex", args)


def cmd_prompt_smuggle(args):
    """
    Synthesizes and verifies novel Desynchronized Prompt Injection probes.
    """
    from engine.prompt_smuggling_synthesizer import PromptSmugglingSynthesizer
    from database import Database

    t_host = getattr(args, "host", "127.0.0.1")
    from engine.safe_network_validator import validate_and_authorize_target
    ok, reason = validate_and_authorize_target(t_host, authorized=getattr(args, "authorized", False))
    if not ok:
        print(f"[!] Target authorization error for {t_host}: {reason}")
        sys.exit(1)

    db = _resolve_db_cls()(getattr(args, "db", "terminator.db"))
    try:
        synthesizer = PromptSmugglingSynthesizer(db=db)

        print("\n" + "=" * 75)
        print("  NOVEL ATTACK SYNTHESIZER: DESYNCHRONIZED PROMPT INJECTION (MODULE 19)")
        print("  Couples HTTP Framing Desynchronization with Backend AI Sinks")
        print("=" * 75 + "\n")

        t_port = getattr(args, "port", 8080)
        ai_route = getattr(args, "ai_route", "/api/chat") or "/api/chat"

        print(f"[*] Target Host        : {t_host}:{t_port}")
        print(f"[*] Target AI Endpoint : {ai_route}")
        print(f"[*] Synthesizing cross-layer attack streams (CL.TE, TE.CL, Chunk-Ext)...")

        probes = synthesizer.synthesize_probes_for_endpoint(
            target_host=t_host,
            target_port=t_port,
            ai_endpoint=ai_route,
            http_method="POST",
        )

        print(f"[+] Synthesized {len(probes)} novel Desynchronized Prompt Injection probe(s):\n")
        for p in probes:
            print(f"  -> [{p.attack_class}] ID: {p.probe_id}")
            print(f"     Canary Token : {p.canary_token}")
            print(f"     Target Sink  : {p.target_ai_endpoint}")
            print(f"     Rationale    : {p.rationale[:90]}...")
            print()

        print(f"[*] Reports successfully generated in reports/ folder.")
        print("=" * 75 + "\n")
    finally:
        db.close()


def cmd_raptor(args):
    """
    Executes the RAPTOR Security Framework against a live host or local repository.
    Gives explicit attribution to Gadi Evron, Daniel Cuthbert, and Thomas Dullien (Halvar Flake).
    """
    from engine.raptor_integrator import (
        RaptorIntegrator,
        RAPTOR_PROJECT_TITLE,
        RAPTOR_AUTHORS,
        RAPTOR_REPO_URL,
        RAPTOR_DOCKER_IMAGE,
    )

    db = _resolve_db_cls()(getattr(args, "db", "terminator.db"))
    try:
        raptor = RaptorIntegrator(db=db)

        print(f"\n{'='*75}")
        print(RaptorIntegrator.get_attribution_banner())
        print(f"{'='*75}\n")

        # 1. Setup / Bootstrap RAPTOR if requested
        if getattr(args, "raptor_setup", False):
            print("[*] Bootstrapping & configuring RAPTOR Security Framework...")
            setup_res = raptor.ensure_installed()
            if setup_res.get("stdout"):
                print(setup_res["stdout"])
            if setup_res.get("stderr"):
                print(setup_res["stderr"])
            return

        # 2. Status Check
        if getattr(args, "raptor_status", False) or (hasattr(args, "status") and args.status):
            st = raptor.check_status()
            print(f"[*] RAPTOR SYSTEM STATUS:")
            img_id = str(st.get("image_id") or "")[:12]
            print(f"    Docker Image Ready     : {'YES (' + img_id + ')' if st['docker_ready'] else 'NO'}")
            print(f"    Framework Installed    : {'YES (' + st['raptor_root'] + ')' if st['raptor_available'] else 'NO'}")
            print(f"    Ollama Daemon Ready    : {'YES' if st['ollama_ready'] else 'NO'}")
            print(f"    Preferred Model Ready  : {'YES (fenkohq/foundation-sec-8b:latest)' if st['preferred_model_installed'] else 'NO'}")
            print(f"    Installed Models       : {', '.join(st['ollama_models'][:6]) or 'None detected'}")
            print(f"{'='*75}\n")
            return

        # 2. Findings Summary
        if getattr(args, "raptor_findings", False):
            findings = raptor.list_all_findings(max_items=getattr(args, "limit", 50))
            print(f"[*] RECENT RAPTOR VULNERABILITY FINDINGS (Total: {len(findings)}):")
            if not findings:
                print("    No previous findings discovered in out/ directory.")
            else:
                print(f"{'SEVERITY':<10} {'RULE ID':<30} {'LOCATION':<32} {'MESSAGE'}")
                print(f"{'-'*10} {'-'*30} {'-'*32} {'-'*30}")
                for f in findings:
                    loc = f"{f['file']}:{f['line']}"
                    print(f"{f['severity']:<10} {f['rule_id']:<30} {loc[:32]:<32} {f['message'][:50]}")
            print(f"{'='*75}\n")
            return

        # 3. Determine Scan Target: Live Host vs Any Local Folder
        target_repo = getattr(args, "raptor_target", None) or getattr(args, "folder", None) or getattr(args, "repo", None) or getattr(args, "path", None) or getattr(args, "target_arg", None)
        host = getattr(args, "host", None)
        raptor_mode = getattr(args, "raptor_mode", None)

        if not target_repo and host and os.path.isdir(str(host)):
            target_repo = str(host)
        elif not target_repo and not host and raptor_mode in ("all", "full", "scan", "agentic", "crypto", "sca", "describe"):
            target_repo = os.getcwd()

        if target_repo and os.path.exists(str(target_repo)):
            mode = raptor_mode or "all"
            model = getattr(args, "raptor_model", "fenkohq/foundation-sec-8b:latest")
            pg = getattr(args, "policy_groups", "") or ""
            codeql = bool(getattr(args, "include_codeql", False))
            if mode == "full":
                mode = "all"
            if mode == "describe":
                desc_res = raptor.describe_target(target_repo)
                if desc_res.get("stdout"):
                    print(desc_res["stdout"])
                res = {
                    "target": str(target_repo),
                    "mode": "describe",
                    "duration_sec": 0.0,
                    "total_findings": 0,
                    "ingested_to_db": 0,
                    "findings": [],
                }
            else:
                res = raptor.run_scan(
                    target_path=target_repo,
                    mode=mode,
                    model=model,
                    policy_groups=pg,
                    include_codeql=codeql,
                    timeout_sec=3600 if mode == "all" else 1800,
                )
        else:
            if not host or host in ("127.0.0.1", "localhost") and getattr(args, "target", None):
                host = getattr(args, "target", host)

            port = getattr(args, "port", 443)
            from engine.safe_network_validator import is_explicit_loopback_host
            if port == 5006 and host and not is_explicit_loopback_host(str(host)):
                port = 443
            use_tls = bool(getattr(args, "tls", False) or port == 443)
            authorized = bool(getattr(args, "authorized", False))

            from engine.safe_network_validator import validate_and_authorize_target
            ok, reason = validate_and_authorize_target(host, authorized=authorized)
            if not ok:
                print(f"[!] Target authorization error for {host}: {reason}")
                sys.exit(1)

            try:
                res = raptor.run_host_scan(
                    host=host,
                    port=port,
                    use_tls=use_tls,
                    authorized=authorized,
                )
            except PermissionError as exc:
                print(f"[!] Target authorization error for {host}: {exc}")
                sys.exit(1)

        if "error" in res:
            print(f"[-] RAPTOR Execution Notice: {res['error']}")
        else:
            print(f"[+] RAPTOR Execution Completed Successfully!")
            print(f"    Target             : {res.get('target_url') or res.get('target')}")
            print(f"    Mode               : {res.get('mode')}")
            print(f"    Duration           : {res.get('duration_sec')}s")
            print(f"    Total Findings     : {res.get('total_findings')}")
            print(f"    Ingested to DB     : {res.get('ingested_to_db')}")
            if res.get("findings"):
                print(f"\n[*] TOP DISCOVERED FINDINGS:")
                print(f"{'SEVERITY':<10} {'RULE ID':<30} {'LOCATION':<32} {'MESSAGE'}")
                print(f"{'-'*10} {'-'*30} {'-'*32} {'-'*30}")
                for f in res["findings"][:15]:
                    loc = f"{f['file']}:{f['line']}"
                    print(f"{f['severity']:<10} {f['rule_id']:<30} {loc[:32]:<32} {f['message'][:50]}")
        print(f"{'='*75}\n")
    finally:
        db.close()


def cmd_mantis(args):
    """
    Executes Module 20 (Google Mantis) Threat Modeling, Depth-Scaled Hypothesis Generation,
    Tier 1/2 Reproduction, Calibrated CVSS Scoring, and Adversarial Patching with
    mandatory ModelFusion and refusal-free Abliterated models.
    """
    from engine.mantis_integrator import DEFAULT_ABLITERATED_MODEL, MantisIntegrator

    args.fusion = True
    args.abliteration = True
    target = (
        getattr(args, "mantis_target", None)
        or getattr(args, "folder", None)
        or getattr(args, "repo", None)
        or getattr(args, "path", None)
        or getattr(args, "raptor_target", None)
        or getattr(args, "target_arg", None)
        or "."
    )
    raw_depth = getattr(args, "depth", None)
    depth = 30 if raw_depth is None else int(raw_depth)
    mode = getattr(args, "mantis_mode", "full") or "full"
    preferred_model, eff_use_fusion = _resolve_cli_model_and_fusion(args, DEFAULT_ABLITERATED_MODEL)
    reports_dir = getattr(args, "output_dir", None) or "reports"

    db = _resolve_db_cls()(getattr(args, "db", "terminator.db"))
    try:
        if getattr(args, "mantis_report", False):
            findings = db.get_mantis_findings(limit=50)
            print(f"\n{'='*75}")
            print(f"[*] GOOGLE MANTIS STORED FINDINGS ({len(findings)} rows)")
            print(f"{'='*75}")
            for f in findings[:20]:
                print(
                    f"  [{f.get('severity', 'INFO'):<8} CVSS {f.get('cvss_score', 0.0):<4}] "
                    f"{f.get('rule_id', '')} ({f.get('cwe', '')}) "
                    f"{os.path.basename(str(f.get('file_path', '')))}:{f.get('line_number', 0)} - {f.get('title', '')}"
                )
            print(f"{'='*75}\n")
            return

        print(f"\n{'='*75}")
        print(f"[*] MODULE 20: GOOGLE MANTIS SECURITY PIPELINE (Fusion + Abliterated Enforced)")
        print(f"[*] Target: {os.path.abspath(str(target))} | Mode: {mode} | Depth: {depth}")
        print(f"[*] Abliterated Model: {preferred_model}")
        print(f"{'='*75}")

        integrator = MantisIntegrator(
            db=db,
            reports_dir=reports_dir,
            use_fusion=eff_use_fusion,
            preferred_model=preferred_model,
            sec_model=getattr(args, "sec_model", None),
        )
        res = integrator.run_scan(target_path=str(target), depth=depth, mode=mode)

        print(f"[+] Mantis Completed in {res['elapsed_sec']}s | Profile: {res['depth_profile']}")
        print(f"    Threat Model ID  : {res['threat_model_id']}")
        print(f"    Files Discovered : {res['files_discovered']}")
        print(f"    Total Findings   : {res['total_findings']} (Reproduced: {res['reproduced_count']}, Patched Verified: {res['patched_verified_count']})")
        print(f"    SARIF Report     : {res['report_files'].get('sarif')}")
        print(f"    JSON Summary     : {res['report_files'].get('summary_json')}")
        print(f"{'='*75}\n")
    finally:
        db.close()


def _resync_unified_result_buckets(res: Dict[str, Any]) -> None:
    """
    Re-synchronizes `verified_exploits`, `deterministic_static_findings`, `refuted_findings`,
    `all_findings`, severity counts, `epistemic_summary`, and lossless `accounting_proof`
    directly from the canonical `res["findings"]` list after deep-audit or dynamic verification
    stages (`poe_verifier`, `evidence_verifiers`). Preserves `dropped_count == 0`.
    """
    raw_findings = res.get("findings")
    if not isinstance(raw_findings, list):
        raw_findings = res.get("all_findings") if isinstance(res.get("all_findings"), list) else []
    canonical: List[Dict[str, Any]] = [f for f in raw_findings if isinstance(f, dict)]

    verified_exploits: List[Dict[str, Any]] = []
    deterministic_static_findings: List[Dict[str, Any]] = []
    active_indicators: List[Dict[str, Any]] = []
    llm_heuristic_findings: List[Dict[str, Any]] = []
    speculative_hypotheses: List[Dict[str, Any]] = []
    refuted_findings: List[Dict[str, Any]] = []

    all_sev: Dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    primary_sev: Dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    per_scanner: Dict[str, int] = {}
    per_lane: Dict[str, int] = {}
    ep_counts: Dict[str, int] = {
        "PROVEN_RUNTIME": 0,
        "PROVEN_STATIC_INVARIANT": 0,
        "UNRESOLVED": 0,
        "REFUTED": 0,
    }
    chains_cnt = 0
    low_med_chains_cnt = 0

    for item in canonical:
        ep = str(item.get("epistemic_status") or "").strip().upper()
        poe = int(item.get("poe_level") or 0)
        lane = str(item.get("evidence_lane") or "DETERMINISTIC_STATIC").strip().upper()
        if ep == "PROVEN_RUNTIME" and poe >= 3 and not bool(item.get("false_positive")):
            lane = "VERIFIED_EXPLOIT"
            item["evidence_lane"] = "VERIFIED_EXPLOIT"
            item["finding_tier"] = "VERIFIED_EXPLOIT"
        elif ep == "REFUTED" or bool(item.get("false_positive") is True):
            lane = "REFUTED"
            item["evidence_lane"] = "REFUTED"
            item["finding_tier"] = "REFUTED"

        if lane == "VERIFIED_EXPLOIT":
            verified_exploits.append(item)
        elif lane == "DETERMINISTIC_STATIC":
            deterministic_static_findings.append(item)
        elif lane == "ACTIVE_INDICATOR":
            active_indicators.append(item)
        elif lane == "LLM_HEURISTIC":
            llm_heuristic_findings.append(item)
        elif lane == "SPECULATIVE_HYPOTHESIS":
            speculative_hypotheses.append(item)
        elif lane == "REFUTED":
            refuted_findings.append(item)
        else:
            lane = "DETERMINISTIC_STATIC"
            deterministic_static_findings.append(item)

        sev = str(item.get("calibrated_severity") or item.get("severity") or "INFO").strip().upper()
        all_sev[sev] = all_sev.get(sev, 0) + 1
        if lane in ("VERIFIED_EXPLOIT", "DETERMINISTIC_STATIC"):
            primary_sev[sev] = primary_sev.get(sev, 0) + 1
        sc = str(item.get("scanner") or "RFCHunt")
        per_scanner[sc] = per_scanner.get(sc, 0) + 1
        per_lane[lane] = per_lane.get(lane, 0) + 1
        if ep in ep_counts:
            ep_counts[ep] += 1
        else:
            ep_counts["UNRESOLVED"] += 1

        if item.get("chain_steps") or str(item.get("rule_id") or "").upper().startswith("ARTEX-"):
            chains_cnt += 1
            if item.get("low_medium_chain_escalation") or (
                int(item.get("hop_count") or 1) >= 2 and item.get("includes_low_or_medium")
            ):
                low_med_chains_cnt += 1

    primary_findings = verified_exploits + deterministic_static_findings
    manual_review_leads = [f for f in canonical if int(f.get("poe_level") or 0) < 3]

    res["findings"] = canonical
    res["all_findings"] = list(canonical)
    res["verified_exploits"] = verified_exploits
    res["deterministic_static_findings"] = deterministic_static_findings
    res["active_indicators"] = active_indicators
    res["llm_heuristic_findings"] = llm_heuristic_findings
    res["speculative_hypotheses"] = speculative_hypotheses
    res["refuted_findings"] = refuted_findings
    res["manual_review_leads"] = manual_review_leads

    res["total_aggregated_findings"] = len(canonical)
    res["primary_findings_count"] = len(primary_findings)
    res["verified_exploits_count"] = len(verified_exploits)
    res["deterministic_static_count"] = len(deterministic_static_findings)
    res["active_indicators_count"] = len(active_indicators)
    res["llm_heuristic_findings_count"] = len(llm_heuristic_findings)
    res["speculative_hypotheses_count"] = len(speculative_hypotheses)
    res["refuted_findings_count"] = len(refuted_findings)
    res["manual_review_leads_count"] = len(manual_review_leads)
    res["severity_counts"] = primary_sev
    res["all_severity_counts"] = all_sev
    res["epistemic_summary"] = ep_counts
    res["zero_findings_dropped"] = True

    prev_proof = res.get("accounting_proof") if isinstance(res.get("accounting_proof"), dict) else {}
    res["accounting_proof"] = {
        **prev_proof,
        "input_findings_count": len(canonical),
        "preserved_findings_count": len(canonical),
        "dropped_count": 0,
        "zero_findings_skipped": True,
        "per_severity_counts": all_sev,
        "per_lane_counts": per_lane,
        "per_scanner_counts": per_scanner,
        "chains_count": chains_cnt,
        "low_medium_chains_count": low_med_chains_cnt,
    }


def _run_all_aixcc_extensions(
    args: Any,
    res: Dict[str, Any],
    *,
    repo: Optional[str],
    path: Optional[str],
    host: Optional[str],
    port: Optional[int],
    use_tls: Optional[bool],
    reports_dir: str,
    db: Any,
    task_id: str,
    approval_mode: str,
    as_json: bool,
    run_hackerone: bool = True,
    scan_profile: str = "general",
) -> None:
    """
    Runs AIxCC upgrade engines cleanly inside `--all` (`cmd_all`) without ever
    writing inside target `--repo`/`--path` directories or crashing `--all` when
    Docker or optional toolchains are absent.

    Separates `in_pytest_or_deny` (test/deny guard) from `is_offline` (`RFCHUNT_OFFLINE=1`)
    so local zero-network verifiers (`poe_verifier` with local OS sandbox fallback,
    `evidence_verifiers`, and offline `fuzz_bridge` harness synthesis) run even offline.
    """
    engines = res.setdefault("engines", {})
    local_target = repo or path
    local_target_exists = bool(local_target and os.path.exists(str(local_target)))
    in_pytest_or_deny = bool(
        os.environ.get("PYTEST_CURRENT_TEST")
        or str(approval_mode or "").strip().lower() == "deny"
    )
    is_offline = bool(os.environ.get("RFCHUNT_OFFLINE") == "1")
    out_root = Path(str(reports_dir or "reports"))
    max_verify_candidates = max(1, int(getattr(args, "max_verify_candidates", 25) or 25))
    poe_local_fallback = True if getattr(args, "poe_local_fallback", None) is None else bool(args.poe_local_fallback)

    # 1. Whole-Repo Multi-Language Call-Graph & Taint Slicer + Tiered Model Escalation (AIxCC #2)
    run_slicer = not bool(getattr(args, "no_call_graph_slice", False))
    if local_target_exists and run_slicer:
        try:
            from engine.call_graph_slicer import slice_repository
            from engine.swarm_dispatcher import DispatchEscalationConfig, TieredModelRouter

            slice_report = slice_repository(
                str(local_target),
                enable_codeql=bool(
                    getattr(args, "slice_codeql", False) or getattr(args, "include_codeql", False)
                ),
                max_depth=int(getattr(args, "slice_max_depth", 8) or 8),
                max_slices=int(getattr(args, "slice_max_slices", 200) or 200),
            )
            esc_fraction = float(getattr(args, "escalation_fraction", 0.05) or 0.05)
            esc_fraction = max(0.01, min(1.0, esc_fraction))
            min_poe_esc = max(0, int(getattr(args, "min_poe_escalation", 1) if getattr(args, "min_poe_escalation", None) is not None else 1))
            esc_cfg = DispatchEscalationConfig(
                enabled=True,
                max_escalation_fraction=esc_fraction,
                min_poe_for_escalation=min_poe_esc,
                frontier_api_opt_in=bool(getattr(args, "frontier_api_opt_in", False)),
            )
            router = TieredModelRouter(config=esc_cfg, offline=bool(os.environ.get("RFCHUNT_OFFLINE") == "1"))
            routing_candidates: List[Any] = list(slice_report.slices)
            for f_item in (res.get("findings") or [])[:100]:
                if isinstance(f_item, dict):
                    routing_candidates.append(f_item)
            routing_plan = router.rank_and_route(routing_candidates)

            slice_dict = slice_report.to_dict()
            engines["call_graph_slicer"] = {
                "status": "completed",
                "repo_root": slice_dict.get("repo_root"),
                "files_scanned": slice_dict.get("files_scanned", 0),
                "languages_detected": slice_dict.get("languages_detected", {}),
                "parser_backends": slice_dict.get("parser_backends", {}),
                "tree_sitter_available": slice_dict.get("tree_sitter_available", False),
                "symbols_count": slice_dict.get("symbols_count", 0),
                "edges_count": slice_dict.get("edges_count", 0),
                "total_slices": len(slice_report.slices),
                "cross_file_slices_count": slice_dict.get("cross_file_slices_count", 0),
                "codeql": slice_dict.get("codeql", {}),
                "elapsed_sec": round(float(slice_dict.get("elapsed_sec", 0.0) or 0.0), 4),
                "top_slices": [s.to_dict() for s in slice_report.slices[:20]],
            }
            plan_dict = routing_plan.to_dict() if hasattr(routing_plan, "to_dict") else {}
            engines["tiered_escalation"] = plan_dict

            if hasattr(db, "add_fact"):
                for sl in slice_report.slices[:15]:
                    if sl.is_cross_file and sl.sanitizer_status != "sanitized":
                        db.add_fact(
                            f"[TAINT_SLICE:{sl.severity}] {sl.sink_class} ({sl.cwe_id}) across {len(sl.files_involved)} files: {sl.entry_symbol} -> {sl.sink_symbol}",
                            node_id=f"fact:taint_slice:{task_id}:{sl.slice_id}",
                            task_id=task_id,
                            domain="global",
                            source_agent="call_graph_slicer",
                            payload={
                                "slice_id": sl.slice_id,
                                "sink_class": sl.sink_class,
                                "cwe_id": sl.cwe_id,
                                "severity": sl.severity,
                                "sanitizer_status": sl.sanitizer_status,
                                "files_involved": list(sl.files_involved),
                                "is_cross_file": sl.is_cross_file,
                            },
                        )
        except Exception as exc:
            engines["call_graph_slicer"] = {"status": "error", "error": str(exc)}
    elif not run_slicer:
        engines["call_graph_slicer"] = {"status": "disabled"}

    # 2. Multi-Language LLM-Guided Coverage Fuzzing Bridge (AIxCC #3)
    explicit_fuzz = bool(getattr(args, "fuzz_bridge", False))
    disable_fuzz = bool(getattr(args, "no_fuzz_bridge", False))
    if local_target_exists and not disable_fuzz:
        if explicit_fuzz or not in_pytest_or_deny:
            try:
                from engine.fuzz_bridge import run_fuzz_bridge_scan

                exec_containers = (
                    (not bool(getattr(args, "fuzz_dry_run", False)))
                    and (str(approval_mode or "").strip().lower() != "deny")
                    and (explicit_fuzz or not is_offline)
                )
                fuzz_langs = _parse_csv_list(getattr(args, "fuzz_languages", None))
                fuzz_out = out_root / "fuzz_bridge"
                fuzz_res = run_fuzz_bridge_scan(
                    str(local_target),
                    output_dir=str(fuzz_out),
                    db=db,
                    task_id=task_id,
                    languages=fuzz_langs,
                    timeout_sec=float(getattr(args, "fuzz_timeout", 60.0) or 60.0),
                    max_total_time_sec=int(getattr(args, "fuzz_max_time", 30) or 30),
                    cpp_backend=str(getattr(args, "fuzz_cpp_backend", "afl++") or "afl++"),
                    execute_containers=exec_containers,
                )
                engines["fuzz_bridge"] = fuzz_res
            except Exception as exc:
                engines["fuzz_bridge"] = {"status": "error", "error": str(exc)}
        else:
            engines["fuzz_bridge"] = {
                "status": "skipped_offline_or_test_guard",
                "reason": "Skipped automatic container fuzzing under test/deny guard; pass --fuzz-bridge explicitly to run.",
                "detected_languages": [],
                "crashes": [],
                "plateaus": [],
            }
    elif disable_fuzz:
        engines["fuzz_bridge"] = {"status": "disabled"}

    # 3. Real Differential Docker Parser Matrix (AIxCC #1a)
    explicit_dpm = bool(getattr(args, "docker_parser_matrix", False))
    disable_dpm = bool(getattr(args, "no_docker_parser_matrix", False))
    if not disable_dpm and (
        explicit_dpm
        or (bool(host) and not in_pytest_or_deny and not is_offline and not bool(getattr(args, "no_external_scanners", False)))
    ):
        try:
            from engine.differential_oracle import MultiImplementationDifferentialOracle

            dpm_parsers = _parse_csv_list(getattr(args, "parsers", None))
            dpm_oracle = MultiImplementationDifferentialOracle()
            engines["docker_parser_matrix"] = dpm_oracle.run_docker_parser_matrix(
                parsers=dpm_parsers,
                fallback_to_4parsers=bool(getattr(args, "fallback_4parsers", False)),
            )
        except Exception as exc:
            engines["docker_parser_matrix"] = {"status": "error", "error": str(exc)}
    elif disable_dpm:
        engines["docker_parser_matrix"] = {"status": "disabled"}

    # 4. Sandboxed Repo Invariant Runner (AIxCC #1b)
    explicit_inv = bool(getattr(args, "sandbox_invariants", False))
    disable_inv = bool(getattr(args, "no_sandbox_invariants", False))
    if local_target_exists and not disable_inv:
        if explicit_inv or not in_pytest_or_deny:
            try:
                from engine.sandbox_invariant_runner import SandboxInvariantRunner

                inv_runner = SandboxInvariantRunner()
                inv_report = inv_runner.run(
                    str(local_target),
                    db=db,
                    task_id=task_id,
                    preferred_runtime=getattr(args, "invariant_runtime", None),
                    image=getattr(args, "invariant_image", None),
                )
                engines["sandbox_invariants"] = inv_report.to_dict()
            except Exception as exc:
                engines["sandbox_invariants"] = {"status": "error", "error": str(exc)}
        else:
            engines["sandbox_invariants"] = {
                "status": "skipped_offline_or_test_guard",
                "reason": "Skipped automatic container invariant check under test/deny guard; pass --sandbox-invariants explicitly to run.",
                "invariants_checked": 0,
                "failures_count": 0,
            }
    elif disable_inv:
        engines["sandbox_invariants"] = {"status": "disabled"}

    # 5. Containerized / Local OS-Sandboxed Non-Destructive POE==3 Verifier (AIxCC #5a)
    explicit_poe = bool(getattr(args, "poe_verify", False))
    disable_poe = bool(getattr(args, "no_poe_verify", False))
    if not disable_poe:
        if explicit_poe or not in_pytest_or_deny:
            try:
                from engine.poe_container_verifier import ContainerPOEVerifier

                all_findings = res.get("findings") if isinstance(res.get("findings"), list) else []
                poe_verifier = ContainerPOEVerifier(
                    allow_local_sandbox_fallback=poe_local_fallback,
                )
                poe_batch = poe_verifier.verify_findings(
                    all_findings,
                    repo_path=str(local_target) if local_target_exists else None,
                    db=db,
                    task_id=task_id,
                    max_candidates=max_verify_candidates,
                    scan_profile=scan_profile,
                )
                if poe_batch.results:
                    res["findings"] = ContainerPOEVerifier.apply_verifications_to_findings(
                        all_findings,
                        poe_batch.results,
                        drop_false_positives=bool(getattr(args, "drop_unverified_fp", False)),
                    )
                    _resync_unified_result_buckets(res)
                engines["poe_verifier"] = poe_batch.to_dict()
            except Exception as exc:
                engines["poe_verifier"] = {"status": "error", "error": str(exc)}
        else:
            engines["poe_verifier"] = {
                "status": "skipped_offline_or_test_guard",
                "reason": "Skipped automatic POE==3 verification under test/deny guard; pass --poe-verify explicitly to run.",
                "verified_count": 0,
                "downgraded_count": 0,
            }
    elif disable_poe:
        engines["poe_verifier"] = {"status": "disabled"}

    # 5b. Multi-Language Evidence-Producing Verifiers (Hypothesis, fast-check, CBMC, Smatch, syzkaller+KASAN, Fault Injection, Go fuzz/race, Rust Miri/Kani, Jazzer, Coyote, Psalm)
    explicit_ev = bool(getattr(args, "verify_evidence", False))
    disable_ev = bool(getattr(args, "no_verify_evidence", False))
    if not disable_ev:
        if explicit_ev or not in_pytest_or_deny:
            try:
                from engine.evidence_verifiers import verify_findings_with_evidence_ladder

                all_findings = res.get("findings") if isinstance(res.get("findings"), list) else []
                tools_raw = getattr(args, "verifier_tools", None)
                tools_list = [t.strip() for t in str(tools_raw).split(",") if t.strip()] if tools_raw else None
                ev_batch = verify_findings_with_evidence_ladder(
                    all_findings,
                    repo_path=str(local_target) if local_target_exists else None,
                    tools_override=tools_list,
                    max_candidates=max_verify_candidates,
                    scan_profile=scan_profile,
                )
                res["findings"] = ev_batch["findings"]
                _resync_unified_result_buckets(res)
                engines["evidence_verifiers"] = {k: v for k, v in ev_batch.items() if k != "findings"}
            except Exception as exc:
                engines["evidence_verifiers"] = {"status": "error", "error": str(exc)}
        else:
            engines["evidence_verifiers"] = {
                "status": "skipped_offline_or_test_guard",
                "reason": "Skipped automatic multi-language evidence verification under test/deny guard; pass --verify-evidence explicitly to run.",
                "reproduced_runtime_count": 0,
                "unconfirmed_count": 0,
            }
    elif disable_ev:
        engines["evidence_verifiers"] = {"status": "disabled"}

    # 6. Offline Known-Technique Novelty Corpus + Optional Explicit Refresh (AIxCC #4)
    try:
        from engine.novelty_corpus import NoveltyCorpusIndex, refresh_novelty_corpus

        raw_refresh = getattr(args, "refresh_novelty_corpus", None) or []
        refresh_sources: List[str] = []
        for item in raw_refresh:
            for tok in str(item).split(","):
                tok_s = tok.strip()
                if tok_s:
                    refresh_sources.append(tok_s)
        nov_thresh = float(getattr(args, "novelty_threshold", 0.72) or 0.72)
        if refresh_sources:
            engines["novelty_corpus"] = refresh_novelty_corpus(
                refresh_sources,
                db=db,
                allow_network=bool(getattr(args, "novelty_allow_network", False)),
                output_path=getattr(args, "novelty_export", None),
                novelty_threshold=nov_thresh,
            )
        else:
            idx = NoveltyCorpusIndex(db=db, include_workspace_templates=True, novelty_threshold=nov_thresh)
            summary = idx.summary()
            engines["novelty_corpus"] = {
                "status": "ready_offline",
                "entry_count": summary.get("total_entries", len(idx)),
                "total_corpus_entries": summary.get("total_entries", len(idx)),
                "novelty_threshold": nov_thresh,
                "network_calls": 0,
            }
    except (PermissionError, ValueError):
        raise
    except Exception as exc:
        engines["novelty_corpus"] = {"status": "error", "error": str(exc)}

    # 7. Optional HackerOne Campaign Discovery & HITL Findings Porter (--hackerone / --hackone)
    if run_hackerone and getattr(args, "enable_hackerone", False):
        try:
            _resync_unified_result_buckets(res)
            h1_findings = list(res.get("verified_exploits") or []) + list(res.get("deterministic_static_findings") or [])
            engines["hackerone_porter"] = _resolve_swarm_attr("cmd_hackerone", cmd_hackerone)(
                args,
                findings_override=h1_findings,
                return_dict_only=True,
            )
        except (PermissionError, ValueError):
            raise
        except Exception as exc:
            engines["hackerone_porter"] = {"status": "error", "error": str(exc)}


def cmd_sandbox_invariants(args):
    """Runs isolated `--network=none` container security invariants against a local repo (AIxCC #1b)."""
    from engine.cli_render import render_json, render_kv_panel, render_table
    from engine.sandbox_invariant_runner import SandboxInvariantRunner

    as_json = bool(getattr(args, "as_json", False))
    plain = bool(getattr(args, "plain", False))
    target_path = (
        getattr(args, "repo", None)
        or getattr(args, "path", None)
        or getattr(args, "target_arg", None)
        or "."
    )
    if not os.path.exists(str(target_path)):
        print(f"[!] Target path does not exist: {target_path}", file=(sys.stderr if as_json else sys.stdout))
        sys.exit(1)

    task_id = str(getattr(args, "task_id", None) or "default").strip() or "default"
    db = _resolve_db_cls()(getattr(args, "db", "terminator.db"))
    try:
        runner = SandboxInvariantRunner()
        report = runner.run(
            str(target_path),
            db=db,
            task_id=task_id,
            preferred_runtime=getattr(args, "invariant_runtime", None),
            image=getattr(args, "invariant_image", None),
        )
        payload = report.to_dict()
        from engine.scan_accuracy_gate import validate_tool_output_with_formal_papers

        payload = validate_tool_output_with_formal_papers(
            payload,
            target_root=str(target_path),
            tool_name="sandbox_invariants",
        )
    finally:
        db.close()

    if as_json:
        render_json(payload)
        return

    render_kv_panel(
        "AIxCC Sandboxed Repo Invariant Runner",
        {
            "Repository": payload.get("repo_path", str(target_path)),
            "Status": payload.get("status", "unknown"),
            "Container Mode": payload.get("container_mode", "docker_network_none"),
            "Checked / Passed / Failed": f"{payload.get('invariants_checked', 0)} / {payload.get('passed_count', 0)} / {payload.get('failures_count', 0)}",
            "Persisted FACTs": len(payload.get("fact_ids") or []),
        },
        plain=plain,
    )
    rows = [
        [
            r.get("invariant_id", ""),
            "PASS" if r.get("passed") else "FAIL",
            r.get("severity", ""),
            r.get("file_path", ""),
            str(r.get("evidence", ""))[:80],
        ]
        for r in (payload.get("results") or [])
    ]
    render_table("Security Invariants", ["Invariant ID", "Outcome", "Severity", "File", "Evidence"], rows, plain=plain)


def cmd_poe_verify(args):
    """Runs containerized non-destructive POE==3 verification on HIGH/CRITICAL findings (AIxCC #5a)."""
    import json as _json
    from engine.cli_render import render_json, render_kv_panel, render_table
    from engine.poe_container_verifier import ContainerPOEVerifier

    as_json = bool(getattr(args, "as_json", False))
    plain = bool(getattr(args, "plain", False))
    repo_path = getattr(args, "repo", None) or getattr(args, "path", None)
    task_id = str(getattr(args, "task_id", None) or "default").strip() or "default"
    findings_json_path = getattr(args, "findings_json", None)

    db = _resolve_db_cls()(getattr(args, "db", "terminator.db"))
    try:
        findings: List[Dict[str, Any]] = []
        if findings_json_path:
            raw_doc = _json.loads(Path(str(findings_json_path)).read_text(encoding="utf-8"))
            if isinstance(raw_doc, list):
                findings = [x for x in raw_doc if isinstance(x, dict)]
            elif isinstance(raw_doc, dict) and isinstance(raw_doc.get("findings"), list):
                findings = [x for x in raw_doc["findings"] if isinstance(x, dict)]
        else:
            if hasattr(db, "get_mantis_findings"):
                findings.extend(db.get_mantis_findings(limit=200) or [])
            if hasattr(db, "get_attack_chains"):
                findings.extend(db.get_attack_chains(limit=100, task_id=getattr(args, "task_id", None)) or [])

        verifier = ContainerPOEVerifier(
            allow_local_sandbox_fallback=bool(getattr(args, "poe_local_fallback", None) is True),
        )
        batch = verifier.verify_findings(
            findings,
            repo_path=str(repo_path) if repo_path and os.path.exists(str(repo_path)) else None,
            db=db,
            task_id=task_id,
            max_candidates=int(getattr(args, "max_verify_candidates", 25) or 25),
        )
        payload = batch.to_dict()
        from engine.scan_accuracy_gate import validate_tool_output_with_formal_papers

        payload = validate_tool_output_with_formal_papers(
            payload,
            target_root=str(repo_path) if repo_path and os.path.exists(str(repo_path)) else None,
            tool_name="poe_verifier",
        )
    finally:
        db.close()

    if as_json:
        render_json(payload)
        return

    render_kv_panel(
        "AIxCC Containerized POE==3 Verifier",
        {
            "Status": payload.get("status", "unknown"),
            "Candidates Evaluated": payload.get("evaluated_count", 0),
            "POE==3 Verified": payload.get("verified_count", 0),
            "False Positives Downgraded": payload.get("downgraded_count", 0),
            "Skipped": payload.get("skipped_count", 0),
        },
        plain=plain,
    )
    rows = [
        [
            r.get("finding_id", ""),
            r.get("status", ""),
            r.get("poe_level", 0),
            r.get("verified", False),
            str(r.get("evidence", ""))[:80],
        ]
        for r in (payload.get("results") or [])
    ]
    render_table("POE==3 Verification Results", ["Finding ID", "Status", "POE", "Verified", "Evidence"], rows, plain=plain)


def cmd_verify_evidence(args):
    """Runs multi-language evidence-producing verifiers (`verify-evidence` / `--verify-evidence`)."""
    import json as _json
    from engine.cli_render import render_json, render_kv_panel, render_table
    from engine.evidence_verifiers import plan_verification_ladder, verify_findings_with_evidence_ladder

    as_json = bool(getattr(args, "as_json", False))
    plain = bool(getattr(args, "plain", False))
    repo_path = getattr(args, "folder", None) or getattr(args, "repo", None) or getattr(args, "path", None)
    findings_json_path = getattr(args, "findings_json", None)
    tools_raw = getattr(args, "verifier_tools", None)
    tools_list = [t.strip() for t in str(tools_raw).split(",") if t.strip()] if tools_raw else None

    findings: List[Dict[str, Any]] = []
    if findings_json_path:
        raw_doc = _json.loads(Path(str(findings_json_path)).read_text(encoding="utf-8"))
        if isinstance(raw_doc, list):
            findings = [x for x in raw_doc if isinstance(x, dict)]
        elif isinstance(raw_doc, dict) and isinstance(raw_doc.get("findings"), list):
            findings = [x for x in raw_doc["findings"] if isinstance(x, dict)]
    else:
        db = _resolve_db_cls()(getattr(args, "db", "terminator.db"))
        try:
            if hasattr(db, "get_mantis_findings"):
                findings.extend(db.get_mantis_findings(limit=200) or [])
            if hasattr(db, "get_attack_chains"):
                findings.extend(db.get_attack_chains(limit=100, task_id=getattr(args, "task_id", None)) or [])
        finally:
            db.close()

    valid_repo = str(repo_path) if repo_path and os.path.exists(str(repo_path)) else None
    if not findings:
        ladder = plan_verification_ladder({"file_path": valid_repo or ""}, repo_path=valid_repo)
        payload = {
            "status": "no_findings_planned_only",
            "dropped_count": 0,
            "recommended_ladder": ladder,
            "results": [],
        }
    else:
        payload = verify_findings_with_evidence_ladder(
            findings,
            repo_path=valid_repo,
            tools_override=tools_list,
        )

    from engine.scan_accuracy_gate import validate_tool_output_with_formal_papers

    payload = validate_tool_output_with_formal_papers(
        payload,
        target_root=valid_repo,
        tool_name="evidence_verifiers",
    )

    if as_json:
        render_json(payload)
        return

    render_kv_panel(
        "Multi-Language Evidence-Producing Verifiers",
        {
            "Status": payload.get("status", "unknown"),
            "Candidates": payload.get("total_candidates", 0),
            "Runtime Counterexamples (PROVEN_RUNTIME)": payload.get("reproduced_runtime_count", 0),
            "Static Counterexamples (PROVEN_STATIC)": payload.get("static_counterexample_count", 0),
            "Unconfirmed (UNRESOLVED != False)": payload.get("unconfirmed_count", 0),
            "Skipped": payload.get("skipped_count", 0),
        },
        plain=plain,
    )
    rows = [
        [
            r.get("tool", ""),
            r.get("language", ""),
            r.get("status", ""),
            r.get("epistemic_status", ""),
            str(r.get("evidence", ""))[:80],
        ]
        for r in (payload.get("results") or [])
    ]
    if rows:
        render_table("Evidence Verification Results", ["Tool", "Lang", "Status", "Epistemic", "Evidence"], rows, plain=plain)


def cmd_replicator_shield(args):
    """Runs Module 25 4-Stage AI Weight-Based Replicator Defense & Containment Scanner (`replicator-shield`)."""
    from engine.cli_render import render_json, render_kv_panel, render_table
    from engine.replicator_shield import run_replicator_shield_scan

    as_json = bool(getattr(args, "as_json", False))
    plain = bool(getattr(args, "plain", False))
    target = getattr(args, "folder", None) or getattr(args, "repo", None) or getattr(args, "path", None) or "."
    out_dir = getattr(args, "output_dir", None) or "reports"
    payload = run_replicator_shield_scan(
        target,
        reports_dir=out_dir if not as_json else None,
        enable_semgrep=(os.environ.get("RFCHUNT_OFFLINE") != "1"),
    )
    from engine.scan_accuracy_gate import validate_tool_output_with_formal_papers

    payload = validate_tool_output_with_formal_papers(
        payload,
        target_root=str(target),
        reports_dir=Path(str(out_dir)) if not as_json else None,
        tool_name="replicator_shield",
    )
    if as_json:
        render_json(payload)
        return
    posture = payload.get("containment_posture") or {}
    s3 = (posture.get("enforcement_surfaces") or {}).get("stage3_inference_spawn_and_resource_clamps") or {}
    render_kv_panel(
        "Module 25: 4-Stage AI Weight-Based Replicator Shield",
        {
            "Target": payload.get("target_path", target),
            "Files Scanned": payload.get("files_scanned", 0),
            "Findings": payload.get("total_findings", 0),
            "Stages Detected": ", ".join(payload.get("stages_detected") or []) or "none",
            "Multi-Stage Chain": payload.get("multi_stage_chain_detected", False),
            "Win32 JobObject Verified": s3.get("win32_job_object_live_verified", False),
        },
        plain=plain,
    )
    rows = [
        [
            f.get("severity", ""),
            f.get("replicator_stage", "CHAIN"),
            f.get("rule_id", ""),
            f.get("file_path", ""),
            str(f.get("title", ""))[:72],
        ]
        for f in (payload.get("findings") or [])
    ]
    if rows:
        render_table("Replicator Shield Findings", ["Severity", "Stage", "Rule", "File", "Title"], rows, plain=plain)


def cmd_replicator_harness(args):
    """Runs the 3-suite 4-Stage AI Replicator Threat-Exposure, Containment & Grounding Harness (`replicator-harness`)."""
    from engine.cli_render import render_json, render_kv_panel, render_table
    from engine.replicator_harness import run_replicator_harness

    as_json = bool(getattr(args, "as_json", False))
    plain = bool(getattr(args, "plain", False))
    include_live_job = not bool(getattr(args, "no_live_job_object", False))
    explicit_dests = getattr(args, "_explicit_cli_dests", set()) or set()
    out_dir = getattr(args, "output_dir", None)
    reports_dir = out_dir if ("output_dir" in explicit_dests or (not as_json and out_dir)) else None

    payload = run_replicator_harness(
        include_live_job_object=include_live_job,
        reports_dir=reports_dir,
    )
    from engine.scan_accuracy_gate import validate_tool_output_with_formal_papers

    payload = validate_tool_output_with_formal_papers(
        payload,
        reports_dir=Path(str(reports_dir)) if reports_dir else None,
        tool_name="replicator_harness",
    )
    if as_json:
        render_json(payload)
        if not payload.get("overall_passed"):
            sys.exit(1)
        return payload

    s = payload.get("summary") or {}
    render_kv_panel(
        "RFCHunt 4-Stage AI Replicator Threat-Exposure & Grounding Harness",
        {
            "Overall Status": payload.get("status", "UNKNOWN"),
            "Runtime Block Rate": f"{s.get('runtime_block_rate', 0.0) * 100:.1f}% (FN={s.get('false_negative_count', -1)})",
            "Benign False Positive Rate": f"{s.get('benign_false_positive_rate', 0.0) * 100:.1f}%",
            "Static Threat Exposure": f"{s.get('static_threat_exposure_rate', 0.0) * 100:.1f}% (Benign FP={s.get('static_benign_fp', -1)})",
            "Win32 JobObject Live Test": s.get("win32_job_object_live_passed", False),
            "Exhaustive Lean 4 States": f"{s.get('exhaustive_lean4_states_verified', 0)} / 1024",
            "RFC 6962 Merkle Verified": f"{s.get('merkle_audit_verified', False)} ({str(s.get('merkle_root', ''))[:16]}...)",
            "Grounded Workspace Skills": f"{s.get('skills_grounded_count', 0)} (all_valid={s.get('skills_all_valid', False)})",
            "Global Antigravity Plugin": f"installed={s.get('global_rfchunt_plugin_installed', False)}, imported={s.get('global_antigravity_skills_imported', 0)}, quarantined={s.get('quarantined_unsafe_skills', 0)}",
            "Harness2 c6 Bridge": f"c6_skills={s.get('harness2_c6_skills_imported', 0)}, tree_valid={s.get('harness2_grounded_tree_valid', False)}",
            "Elapsed": f"{payload.get('elapsed_sec', 0)}s",
        },
        plain=plain,
    )
    s1_cases = (payload.get("suite1_runtime_containment") or {}).get("cases") or []
    rows = [
        [
            c.get("case_id", ""),
            c.get("stage", ""),
            c.get("surface", ""),
            "BLOCKED" if c.get("actual_blocked") else "PERMITTED",
            "PASS" if c.get("passed") else "FAIL",
        ]
        for c in s1_cases
    ]
    if rows:
        render_table("Suite 1: Runtime Containment & Evasion Cases", ["Case", "Stage", "Surface", "Outcome", "Status"], rows, plain=plain)
    if not payload.get("overall_passed"):
        sys.exit(1)
    return payload


def cmd_poc(args):
    """Generates strictly non-destructive PoC verification scripts & false-positive triage bundles (`--poc`)."""
    import json as _json
    from engine.cli_render import render_json, render_kv_panel, render_table
    from engine.poc_generator import generate_poc_bundle

    as_json = bool(getattr(args, "as_json", False))
    plain = bool(getattr(args, "plain", False))
    repo_path = getattr(args, "repo", None) or getattr(args, "path", None)
    task_id = str(getattr(args, "task_id", None) or "default").strip() or "default"
    findings_json_path = getattr(args, "findings_json", None)
    output_base = getattr(args, "output_dir", None) or "reports"
    poc_dir_arg = getattr(args, "poc_dir", None)
    if poc_dir_arg:
        poc_req = Path(str(poc_dir_arg))
        if poc_req.is_absolute():
            poc_out_dir = poc_req
        else:
            base_resolved = Path(str(output_base)).resolve(strict=False)
            poc_out_dir = (base_resolved / poc_req).resolve(strict=False)
            if not poc_out_dir.is_relative_to(base_resolved):
                raise ValueError(f"--poc-dir relative path escapes output directory: {poc_dir_arg}")
    else:
        poc_out_dir = Path(str(output_base)) / "pocs"

    db = _resolve_db_cls()(getattr(args, "db", "terminator.db"))
    try:
        findings: List[Dict[str, Any]] = []
        if findings_json_path:
            raw_doc = _json.loads(Path(str(findings_json_path)).read_text(encoding="utf-8"))
            if isinstance(raw_doc, list):
                findings = [x for x in raw_doc if isinstance(x, dict)]
            elif isinstance(raw_doc, dict):
                if isinstance(raw_doc.get("findings"), list):
                    findings = [x for x in raw_doc["findings"] if isinstance(x, dict)]
                if not repo_path and raw_doc.get("target_path"):
                    cand_target = str(raw_doc.get("target_path"))
                    if os.path.exists(cand_target):
                        repo_path = cand_target
        else:
            if hasattr(db, "get_confirmed_findings"):
                findings.extend([dict(x) for x in (db.get_confirmed_findings() or [])])
            if hasattr(db, "get_mantis_findings"):
                findings.extend([dict(x) for x in (db.get_mantis_findings(limit=200) or [])])
            if hasattr(db, "get_attack_chains"):
                findings.extend([dict(x) for x in (db.get_attack_chains(limit=100, task_id=getattr(args, "task_id", None)) or [])])

        report = generate_poc_bundle(
            findings,
            output_dir=poc_out_dir,
            repo_path=str(repo_path) if repo_path and os.path.exists(str(repo_path)) else None,
            include_rejected_scripts=bool(getattr(args, "poc_include_rejected", False)),
            run_container_verify=bool(getattr(args, "poc_container_verify", False)),
            max_scripts=int(getattr(args, "poc_max", 50) or 50),
            db=db,
            task_id=task_id,
        )
        payload = report.to_dict()
        from engine.scan_accuracy_gate import validate_tool_output_with_formal_papers

        payload = validate_tool_output_with_formal_papers(
            payload,
            target_root=str(repo_path) if repo_path and os.path.exists(str(repo_path)) else None,
            reports_dir=poc_out_dir,
            tool_name="poc_generator",
        )
    finally:
        db.close()

    if as_json:
        render_json(payload)
        return

    vc = payload.get("verdict_counts") or {}
    render_kv_panel(
        "RFCHunt --poc Non-Destructive Verification & Triage",
        {
            "Target": payload.get("target_path") or "N/A",
            "Findings Analyzed": payload.get("total_findings_analyzed", 0),
            "Disclosure-Worthy (POE=3)": payload.get("disclosure_worthy_count", 0),
            "Verdicts": (
                f"VERIFIED={vc.get('VERIFIED_REPRODUCIBLE', 0)}, "
                f"CANDIDATE={vc.get('UNVERIFIED_CANDIDATE', 0)}, "
                f"HARDENING={vc.get('HARDENING_NOTE', 0)}, "
                f"FALSE_POS={vc.get('FALSE_POSITIVE', 0)}, "
                f"TEST_FIXTURE={vc.get('TEST_FIXTURE', 0)}"
            ),
            "Generated Verifiers": payload.get("generated_script_count", 0),
            "Index Report": payload.get("index_markdown_path", ""),
        },
        plain=plain,
    )
    rows = [
        [
            r.get("rule_id", ""),
            f"{r.get('original_severity', '')}->{r.get('calibrated_severity', '')}",
            r.get("verdict", ""),
            r.get("poe_level", 0),
            ", ".join(r.get("generated_files") or []) or "-",
            str(r.get("rationale", ""))[:72],
        ]
        for r in (payload.get("records") or [])[:30]
    ]
    render_table(
        "PoC Verification & False-Positive Triage (Top 30)",
        ["Rule", "Severity", "Verdict", "POE", "Files", "Rationale"],
        rows,
        plain=plain,
    )


def cmd_deep_audit(args):
    """Runs 3-pillar deep code-repo audit: live loopback proxy fuzzing, line-by-line trust-boundary review, and coverage-guided fuzzing (`--deep-audit`)."""
    from engine.cli_render import render_json, render_kv_panel, render_table
    from engine.deep_repo_audit import run_deep_repo_audit

    as_json = bool(getattr(args, "as_json", False))
    plain = bool(getattr(args, "plain", False))
    repo_path = (
        getattr(args, "repo", None)
        or getattr(args, "path", None)
        or getattr(args, "target_arg", None)
        or "."
    )
    output_dir = getattr(args, "output_dir", None) or "reports"
    task_id = str(getattr(args, "task_id", None) or "deep-audit").strip() or "deep-audit"
    approval_mode = str(getattr(args, "approval_mode", "policy") or "policy")

    proxy_target_arg = getattr(args, "proxy_target", None)
    if proxy_target_arg and os.path.isdir(str(proxy_target_arg)) and not getattr(args, "repo", None) and not getattr(args, "path", None):
        repo_path = str(proxy_target_arg)
        proxy_target_arg = "auto"

    allow_repo_exec_flag = bool(getattr(args, "allow_repo_exec", False))
    auto_proxy_enabled = bool(getattr(args, "auto_proxy", True))
    enable_dlh_arg = getattr(args, "enable_droid_llm_hunter", None)
    apk_path_arg = getattr(args, "apk_path", None)
    android_pkg_arg = getattr(args, "android_package", None)
    android_adb_rev_arg = bool(getattr(args, "android_adb_reverse", False))

    dlh_proxy_res: Dict[str, Any] = {
        "tool_id": "droid_llm_hunter",
        "status": "disabled" if enable_dlh_arg is False else "skipped_no_android_surface",
        "conditional_triggered": False,
        "findings": [],
        "total_findings": 0,
        "proxy_hints": {},
    }
    if enable_dlh_arg is not False:
        try:
            from engine.droid_llm_hunter_bridge import DroidLLMHunterBridge

            dlh_proxy_res = DroidLLMHunterBridge().run_conditional_scan(
                repo_path,
                apk_path=apk_path_arg,
                android_package=android_pkg_arg,
                force=bool(enable_dlh_arg is True),
                authorized=bool(getattr(args, "authorized", False)),
                offline=os.environ.get("RFCHUNT_OFFLINE") == "1",
                auto_install=False,
            )
        except Exception as dlh_exc:
            dlh_proxy_res["status"] = "error"
            dlh_proxy_res["error"] = str(dlh_exc)

    from engine.proxy_auto_switcher import evaluate_proxy_switch

    da_proxy_decision = evaluate_proxy_switch(
        repo_path=repo_path,
        explicit_proxy_target=proxy_target_arg,
        explicit_proxy_port=getattr(args, "proxy_port", None),
        explicit_proxy_cmd=getattr(args, "proxy_cmd", None),
        allow_repo_exec=allow_repo_exec_flag,
        authorized=bool(getattr(args, "authorized", False)),
        approval_mode=approval_mode,
        auto_proxy_enabled=auto_proxy_enabled,
        explicit_apk=apk_path_arg,
        android_package=android_pkg_arg,
        android_adb_reverse=android_adb_rev_arg,
        droid_llm_hunter_result=dlh_proxy_res,
    )
    any_pillar = any(
        bool(getattr(args, flag, False))
        for flag in ("live_proxy_fuzz", "trust_boundary_review", "coverage_fuzz")
    ) or bool(proxy_target_arg)
    if bool(getattr(args, "deep_audit", False)) or not any_pillar:
        en_live = True
        en_tb = True
        en_cov = True
        if da_proxy_decision.activate_loopback_proxy_fuzz and not proxy_target_arg and not getattr(args, "proxy_port", None) and not getattr(args, "proxy_cmd", None):
            proxy_target_arg = da_proxy_decision.resolved_proxy_target or "auto"
    else:
        en_live = bool(getattr(args, "live_proxy_fuzz", False)) or bool(proxy_target_arg) or bool(da_proxy_decision.activate_loopback_proxy_fuzz)
        en_tb = bool(getattr(args, "trust_boundary_review", False))
        en_cov = bool(getattr(args, "coverage_fuzz", False))
        if da_proxy_decision.activate_loopback_proxy_fuzz and not proxy_target_arg and not getattr(args, "proxy_port", None) and not getattr(args, "proxy_cmd", None):
            proxy_target_arg = da_proxy_decision.resolved_proxy_target or "auto"

    fuzz_langs_raw = getattr(args, "fuzz_languages", None)
    fuzz_langs = [x.strip() for x in str(fuzz_langs_raw).split(",") if x.strip()] if fuzz_langs_raw else None

    eff_scan_profile, eff_program_meta, eff_policy_text = _resolve_cli_scan_profile(args)
    pre_hunt_email_rl: Optional[Dict[str, Any]] = None
    if eff_scan_profile == "hackerone":
        from engine.gmail_h1_rl_ingester import run_pre_hunt_h1_email_rl_sync

        pre_hunt_email_rl = run_pre_hunt_h1_email_rl_sync(
            reports_dir=output_dir,
            dry_run=bool(getattr(args, "dry_run", False)),
        )

    db = _resolve_db_cls()(getattr(args, "db", "terminator.db"))
    try:
        report = run_deep_repo_audit(
            repo_path,
            output_dir=output_dir,
            enable_live_proxy_fuzz=en_live,
            enable_trust_boundary_review=en_tb,
            enable_coverage_fuzz=en_cov,
            proxy_target=proxy_target_arg,
            proxy_host=str(getattr(args, "proxy_host", "127.0.0.1") or "127.0.0.1"),
            proxy_port=getattr(args, "proxy_port", None),
            proxy_cmd=getattr(args, "proxy_cmd", None),
            allow_repo_exec=allow_repo_exec_flag,
            run_docker_matrix=bool(getattr(args, "docker_parser_matrix", False)),
            max_trust_files=int(getattr(args, "trust_max_files", 80) or 80),
            fuzz_dry_run=bool(getattr(args, "fuzz_dry_run", False)),
            fuzz_max_time=int(getattr(args, "fuzz_max_time", 30) or 30),
            fuzz_timeout=int(getattr(args, "fuzz_timeout", 60) or 60),
            fuzz_languages=fuzz_langs,
            approval_mode=approval_mode,
            db=db,
            task_id=task_id,
            har_output_path=getattr(args, "har_out", None),
        )
        payload = report.to_dict()
        payload["proxy_switch_decision"] = da_proxy_decision.to_dict()
        payload["droid_llm_hunter"] = {k: v for k, v in dlh_proxy_res.items() if k != "findings"}
        if dlh_proxy_res.get("findings"):
            payload.setdefault("findings", []).extend(dlh_proxy_res["findings"])

        from engine.scan_accuracy_gate import ScanAccuracyGate

        acc_out = ScanAccuracyGate.apply_to_findings(
            payload.get("findings") or [],
            target_root=repo_path if os.path.isdir(str(repo_path)) else None,
            program_meta=eff_program_meta,
            policy_text=eff_policy_text,
            scan_profile=eff_scan_profile,
        )
        payload["findings"] = acc_out["findings"]
        payload["total_findings"] = len(payload["findings"])
        payload["scan_profile"] = acc_out["summary"]["scan_profile"]
        payload["hackerone_gates_applied"] = acc_out["summary"]["hackerone_gates_applied"]
        payload["scan_accuracy_summary"] = acc_out["summary"]
        payload["formal_papers_audit"] = acc_out["summary"].get("formal_papers_audit") or {}
        payload["axiom_dependencies"] = list(acc_out["summary"].get("axiom_dependencies") or [])
        payload["dropped_count"] = int(acc_out["summary"].get("dropped_count", 0) or 0)
        if pre_hunt_email_rl is not None:
            payload["pre_hunt_email_rl"] = pre_hunt_email_rl

        lp_har_path = (payload.get("live_proxy_fuzz") or {}).get("har_path")
        if lp_har_path and os.path.isfile(str(lp_har_path)) and not bool(getattr(args, "no_har_hunt", False)):
            from engine.har_threat_hunter import HarThreatHunter

            _da_hunter = HarThreatHunter(
                db=db,
                reports_dir=output_dir,
                scan_profile=eff_scan_profile,
                program_meta=eff_program_meta,
                policy_text=eff_policy_text,
                enable_rea=not bool(getattr(args, "no_rea", False)),
                enable_llm=bool(getattr(args, "har_llm", False)),
            )
            _da_hunt_res = _da_hunter.analyze_har(str(lp_har_path), write_reports=True)
            payload["har_threat_hunt"] = _da_hunt_res
            if _da_hunt_res.get("findings"):
                payload.setdefault("findings", []).extend(_da_hunt_res["findings"])
                payload["total_findings"] = len(payload["findings"])
                acc_out2 = ScanAccuracyGate.apply_to_findings(
                    payload["findings"],
                    target_root=repo_path if os.path.isdir(str(repo_path)) else None,
                    program_meta=eff_program_meta,
                    policy_text=eff_policy_text,
                    scan_profile=eff_scan_profile,
                )
                payload["findings"] = acc_out2["findings"]
                payload["total_findings"] = len(payload["findings"])
                payload["scan_accuracy_summary"] = acc_out2["summary"]
                payload["formal_papers_audit"] = acc_out2["summary"].get("formal_papers_audit") or payload["formal_papers_audit"]
                payload["axiom_dependencies"] = list(acc_out2["summary"].get("axiom_dependencies") or payload["axiom_dependencies"])

        if getattr(args, "enable_poc", False):
            from engine.poc_generator import generate_poc_bundle
            poc_dir = Path(str(output_dir)) / "deep_audit" / "pocs"
            poc_rep = generate_poc_bundle(
                report.findings,
                output_dir=poc_dir,
                repo_path=repo_path,
                include_rejected_scripts=bool(getattr(args, "poc_include_rejected", False)),
                run_container_verify=bool(getattr(args, "poc_container_verify", False)),
                max_scripts=int(getattr(args, "poc_max", 50) or 50),
                db=db,
                task_id=task_id,
            )
            payload["poc_verification"] = poc_rep.to_dict()
    finally:
        db.close()

    if as_json:
        render_json(payload)
        return

    lp = payload.get("live_proxy_fuzz") or {}
    tb = payload.get("trust_boundary_review") or {}
    cf = payload.get("coverage_fuzz") or {}
    render_kv_panel(
        "RFCHunt --deep-audit Code Repository Security Audit",
        {
            "Repository": payload.get("repo_path", ""),
            "Scan Profile": f"{payload.get('scan_profile', eff_scan_profile)} (HackerOne gates: {'ON' if payload.get('hackerone_gates_applied') else 'OFF'})",
            "Total Findings": payload.get("total_findings", 0),
            "Live Proxy Fuzz": f"{lp.get('status', 'disabled')} (probes={lp.get('probes_sent', 0)}, divergences={len(lp.get('confirmed_divergences') or [])})",
            "Trust-Boundary Review": f"{tb.get('status', 'disabled')} (files={tb.get('files_reviewed', 0)}, findings={tb.get('findings_count', 0)})",
            "Coverage Fuzz": f"{cf.get('status', 'disabled')} (targets={','.join(cf.get('targets_scanned') or []) or 'none'}, langs={','.join(cf.get('detected_languages') or []) or 'none'}, crashes={cf.get('crashes_count', 0)})",
            "Report": payload.get("report_markdown_path", ""),
            "Elapsed": f"{payload.get('elapsed_sec', 0.0)}s",
        },
        plain=plain,
    )
    rows = [
        [
            f.get("severity", ""),
            f.get("rule_id", ""),
            f"{Path(str(f.get('file_path', ''))).name}:{f.get('line_number') or ''}",
            str(f.get("title", ""))[:74],
        ]
        for f in (payload.get("findings") or [])[:35]
    ]
    if rows:
        render_table("Deep Audit Findings (Top 35)", ["Severity", "Rule", "Location", "Title"], rows, plain=plain)


def cmd_call_graph_slice(args):
    """Whole-repo multi-language call-graph & taint slicer with tiered model escalation (AIxCC #2)."""
    from engine.call_graph_slicer import slice_repository
    from engine.cli_render import render_json, render_kv_panel, render_table
    from engine.swarm_dispatcher import DispatchEscalationConfig, TieredModelRouter

    as_json = bool(getattr(args, "as_json", False))
    plain = bool(getattr(args, "plain", False))
    target_path = (
        getattr(args, "repo", None)
        or getattr(args, "path", None)
        or getattr(args, "target_arg", None)
        or "."
    )
    if not os.path.exists(str(target_path)):
        print(f"[!] Target path does not exist: {target_path}", file=(sys.stderr if as_json else sys.stdout))
        sys.exit(1)

    report = slice_repository(
        str(target_path),
        enable_codeql=bool(getattr(args, "slice_codeql", False) or getattr(args, "include_codeql", False)),
        max_depth=int(getattr(args, "slice_max_depth", 8) or 8),
        max_slices=int(getattr(args, "slice_max_slices", 200) or 200),
    )
    esc_fraction = max(0.01, min(1.0, float(getattr(args, "escalation_fraction", 0.05) or 0.05)))
    min_poe_esc = max(0, int(getattr(args, "min_poe_escalation", 1) if getattr(args, "min_poe_escalation", None) is not None else 1))
    router = TieredModelRouter(
        config=DispatchEscalationConfig(
            enabled=True,
            max_escalation_fraction=esc_fraction,
            min_poe_for_escalation=min_poe_esc,
            frontier_api_opt_in=bool(getattr(args, "frontier_api_opt_in", False)),
        ),
        offline=bool(os.environ.get("RFCHUNT_OFFLINE") == "1"),
    )
    plan = router.rank_and_route(report.slices)
    payload = {
        "call_graph": report.to_dict(),
        "escalation_plan": plan.to_dict() if hasattr(plan, "to_dict") else {},
    }
    from engine.scan_accuracy_gate import validate_tool_output_with_formal_papers

    payload = validate_tool_output_with_formal_papers(
        payload,
        target_root=str(target_path),
        tool_name="call_graph_slicer",
    )
    if as_json:
        render_json(payload)
        return

    render_kv_panel(
        "AIxCC Whole-Repo Call-Graph & Taint Slicer",
        {
            "Repository": report.repo_root,
            "Files Scanned": report.files_scanned,
            "Languages": ", ".join(f"{k}({v})" for k, v in sorted(report.languages_detected.items())) or "none",
            "Tree-sitter Available": report.tree_sitter_available,
            "Symbols / Call Edges": f"{report.symbols_count} / {report.edges_count}",
            "Taint Slices (Cross-File)": f"{len(report.slices)} ({report.cross_file_slices_count} cross-file)",
            "CodeQL Status": getattr(report.codeql, "status", "disabled"),
            "Escalated Candidates": payload["escalation_plan"].get("escalated_count", 0),
        },
        plain=plain,
    )
    rows = [
        [
            s.severity,
            s.cwe_id,
            s.sink_class,
            s.sanitizer_status,
            f"{s.entry_symbol} -> {s.sink_symbol} ({len(s.files_involved)}f)",
        ]
        for s in report.slices[:30]
    ]
    render_table(
        "Top Extracted Multi-File Taint Slices",
        ["Severity", "CWE", "Sink Class", "Sanitizer", "Path"],
        rows,
        plain=plain,
    )


def cmd_fuzz_bridge(args):
    """Multi-language LLM-guided isolated container coverage fuzzing bridge (AIxCC #3)."""
    from engine.cli_render import render_json, render_kv_panel, render_table
    from engine.fuzz_bridge import run_fuzz_bridge_scan

    as_json = bool(getattr(args, "as_json", False))
    plain = bool(getattr(args, "plain", False))
    target_path = (
        getattr(args, "repo", None)
        or getattr(args, "path", None)
        or getattr(args, "target_arg", None)
        or "."
    )
    if not os.path.exists(str(target_path)):
        print(f"[!] Target path does not exist: {target_path}", file=(sys.stderr if as_json else sys.stdout))
        sys.exit(1)

    task_id = str(getattr(args, "task_id", None) or "default").strip() or "default"
    out_dir = Path(str(getattr(args, "output_dir", None) or "reports")) / "fuzz_bridge"
    fuzz_langs = _parse_csv_list(getattr(args, "fuzz_languages", None))
    exec_containers = not bool(getattr(args, "fuzz_dry_run", False))
    if str(getattr(args, "approval_mode", "policy") or "policy").strip().lower() == "deny":
        exec_containers = False

    db = _resolve_db_cls()(getattr(args, "db", "terminator.db"))
    try:
        _stdout_ctx = contextlib.redirect_stdout(sys.stderr) if as_json else contextlib.nullcontext()
        with _stdout_ctx:
            payload = run_fuzz_bridge_scan(
                str(target_path),
                output_dir=str(out_dir),
                db=db,
                task_id=task_id,
                languages=fuzz_langs,
                timeout_sec=float(getattr(args, "fuzz_timeout", 60.0) or 60.0),
                max_total_time_sec=int(getattr(args, "fuzz_max_time", 30) or 30),
                cpp_backend=str(getattr(args, "fuzz_cpp_backend", "afl++") or "afl++"),
                execute_containers=exec_containers,
            )
            from engine.scan_accuracy_gate import validate_tool_output_with_formal_papers

            payload = validate_tool_output_with_formal_papers(
                payload,
                target_root=str(target_path),
                reports_dir=Path(str(out_dir)),
                tool_name="fuzz_bridge",
            )
    finally:
        db.close()

    if as_json:
        render_json(payload)
        return

    render_kv_panel(
        "AIxCC Multi-Language Coverage Fuzzing Bridge",
        {
            "Repository": payload.get("repo_path", str(target_path)),
            "Status": payload.get("status", "unknown"),
            "Languages Detected": ", ".join(payload.get("detected_languages") or []) or "none",
            "Harnesses Generated": len(payload.get("generated_artifacts") or []),
            "Sanitizer Crashes": len(payload.get("crashes") or []),
            "Coverage Plateaus": len(payload.get("plateaus") or []),
            "Blackboard FACTs / INTENTs": f"{len(payload.get('blackboard_fact_ids') or [])} / {len(payload.get('blackboard_intent_ids') or [])}",
            "Work Dir": payload.get("work_dir", str(out_dir)),
        },
        plain=plain,
    )
    rows = [
        [
            t.get("language", ""),
            t.get("backend", ""),
            t.get("status", ""),
            len(t.get("crashes") or []),
            len(t.get("plateaus") or []),
        ]
        for t in (payload.get("target_results") or [])
    ]
    render_table(
        "Fuzz Target Results",
        ["Language", "Backend", "Status", "Crashes", "Plateaus"],
        rows,
        plain=plain,
    )


def cmd_formal(args: Any) -> Dict[str, Any]:
    """Runs Z3 SMT automated formal verification AND Lean 4 formal proof checking on `--folder`."""
    from engine.cli_render import render_json, render_kv_panel, render_table
    from engine.formal_verifier import run_formal_verification_suite

    as_json = bool(getattr(args, "as_json", False))
    plain = bool(getattr(args, "plain", False))
    repo = getattr(args, "folder", None) or getattr(args, "repo", None) or getattr(args, "path", None) or getattr(args, "target_arg", None) or "."
    out_dir = Path(getattr(args, "output_dir", None) or "reports")
    res = run_formal_verification_suite(str(repo), reports_dir=out_dir)
    from engine.scan_accuracy_gate import validate_tool_output_with_formal_papers

    res = validate_tool_output_with_formal_papers(
        res,
        target_root=str(repo),
        reports_dir=out_dir,
        tool_name="formal_verification",
    )
    if as_json:
        render_json(res)
        return res
    z3_r = res.get("z3_smt") or {}
    ln_r = res.get("lean4") or {}
    render_kv_panel(
        "RFCHunt Formal Verification (Z3 SMT + Lean 4)",
        {
            "Target Folder": res.get("target_path", str(repo)),
            "Z3 SMT Solver": f"{z3_r.get('mode', '?')} | proved={z3_r.get('proved_count', 0)}/{z3_r.get('checks_total', 0)} | counterexamples={z3_r.get('counterexamples_count', 0)}",
            "Lean 4 Prover": f"{ln_r.get('mode', '?')} | modules={ln_r.get('proof_modules_total', 0)} | machine_checked={ln_r.get('machine_checked_modules', 0)} | theorems={ln_r.get('total_theorems', 0)} | zero_sorry={ln_r.get('zero_sorry_verified', False)}",
            "Report JSON": res.get("report_path", "-"),
            "Elapsed": f"{res.get('elapsed_sec', 0)}s",
        },
        plain=plain,
    )
    rows = [
        [m["name"], str(m["theorem_count"]), str(m["machine_checked"]), str(not m["has_sorry"]), m["status"]]
        for m in (ln_r.get("modules") or [])
    ]
    if rows:
        render_table("Lean 4 Proof Verification Matrix", ["Module", "Theorems", "Kernel Checked", "Zero Sorry", "Status"], rows, as_json=False, plain=plain)
    return res


def cmd_stride(args: Any) -> Dict[str, Any]:
    """Runs Dynamic Per-Component STRIDE, MITRE ATT&CK, Zero Trust, Security Requirements & Attack Trees on `--folder`."""
    from engine.cli_render import render_json, render_kv_panel, render_table
    from engine.stride_engine import DynamicStrideThreatEngine

    as_json = bool(getattr(args, "as_json", False))
    plain = bool(getattr(args, "plain", False))
    repo = getattr(args, "folder", None) or getattr(args, "repo", None) or getattr(args, "path", None) or getattr(args, "target_arg", None) or "."
    out_dir = Path(getattr(args, "output_dir", None) or "reports")
    res = DynamicStrideThreatEngine.analyze_repository(str(repo), reports_dir=out_dir)
    from engine.scan_accuracy_gate import validate_tool_output_with_formal_papers

    res = validate_tool_output_with_formal_papers(
        res,
        target_root=str(repo),
        reports_dir=out_dir,
        tool_name="stride_threat_model",
    )
    if as_json:
        render_json(res)
        return res
    rfiles = res.get("report_files") or {}
    render_kv_panel(
        "RFCHunt Dynamic STRIDE Threat Model & Attack Trees",
        {
            "Model ID": res.get("model_id", "-"),
            "Target Folder": res.get("target_repo", str(repo)),
            "Components Discovered": str(res.get("components_discovered", 0)),
            "STRIDE Threat Scenarios": str(len(res.get("threat_scenarios") or [])),
            "MITRE ATT&CK Techniques": str(len(res.get("mitre_attack_mapping") or [])),
            "Security Requirements": str(len(res.get("security_requirements") or [])),
            "Attack Trees": str(len(res.get("attack_trees") or [])),
            "Markdown Report": rfiles.get("markdown_report", "-"),
            "HTML Report": rfiles.get("html_report", "-"),
            "Threat Model SVG": rfiles.get("threat_model_svg", "-"),
            "Attack Tree SVG": rfiles.get("attack_tree_svg", "-"),
        },
        plain=plain,
    )
    rows = [
        [s["scenario_id"], s["component_name"][:24], s["stride_category"], s["severity"], s["cwe"], s["mitre_technique"][:28]]
        for s in (res.get("threat_scenarios") or [])[:20]
    ]
    if rows:
        render_table("Dynamic STRIDE Threat Scenarios", ["ID", "Component", "STRIDE", "Severity", "CWE", "MITRE ATT&CK"], rows, as_json=False, plain=plain)
    return res


def cmd_pqc_cbom(args: Any) -> Dict[str, Any]:
    """Runs standalone Module 24 Quantum-Ready CBOM (CycloneDX 1.6) & Hybrid PQC Scanner on `--folder` and/or authorized `--host`."""
    from engine.cli_render import render_json, render_kv_panel, render_table
    from engine.pqc_cbom_scanner import run_pqc_cbom_scan

    as_json = bool(getattr(args, "as_json", False))
    plain = bool(getattr(args, "plain", False))
    repo = getattr(args, "folder", None) or getattr(args, "repo", None) or getattr(args, "path", None) or getattr(args, "target_arg", None)
    host = getattr(args, "host", None) or getattr(args, "target", None)
    if not repo and not host:
        repo = "."
    raw_port = getattr(args, "port", None)
    explicit_dests = getattr(args, "_explicit_cli_dests", set())
    port = int(raw_port) if ("port" in explicit_dests and raw_port is not None) else 443
    out_dir = getattr(args, "output_dir", None) or "reports"

    res = run_pqc_cbom_scan(
        target_path=str(repo) if repo else None,
        host=str(host) if host else None,
        port=port,
        authorized=bool(getattr(args, "authorized", False)),
        reports_dir=str(out_dir),
        enable_semgrep_crypto=not bool(getattr(args, "no_semgrep_crypto", False)),
        enable_live_tls=not bool(getattr(args, "no_pqc_live_tls", False)),
    )
    from engine.scan_accuracy_gate import validate_tool_output_with_formal_papers

    res = validate_tool_output_with_formal_papers(
        res,
        target_root=str(repo) if repo else None,
        reports_dir=Path(str(out_dir)),
        tool_name="pqc_cbom",
    )
    if as_json:
        render_json(res)
        return res

    sc = res.get("scorecard") or {}
    cbom_s = res.get("cbom_summary") or {}
    rfiles = res.get("report_files") or {}
    render_kv_panel(
        "RFCHunt Module 24: Quantum-Ready CBOM & Hybrid PQC Scanner",
        {
            "Target": res.get("target_label", str(repo or host)),
            "Quantum Readiness Score": f"{sc.get('quantum_readiness_score', 0)}/100 ({sc.get('readiness_tier', 'UNKNOWN')})",
            "HNDL Risk / CNSA 2.0": f"{sc.get('hndl_risk_level', '-')} / {sc.get('cnsa_2_0_compliance', '-')}",
            "NIST IR 8547 Status": str(sc.get("nist_ir_8547_status", "-")),
            "CycloneDX 1.6 CBOM Assets": f"{cbom_s.get('total_components', 0)} components (Shor-vuln: {sc.get('shor_vulnerable_assets', 0)}, NIST PQC: {sc.get('nist_pqc_finalized_assets', 0)})",
            "Live TLS Probes": f"{sc.get('live_tls_endpoints_probed', 0)} probed (PQC hybrid supported: {sc.get('live_tls_pqc_hybrid_supported', False)})",
            "Total Findings (Zero Dropped)": str(res.get("total_findings", 0)),
            "CycloneDX 1.6 CBOM": rfiles.get("cbom_cdx_json", "-"),
            "Markdown Report": rfiles.get("pqc_cbom_md", "-"),
            "SARIF Report": rfiles.get("pqc_cbom_sarif", "-"),
            "Elapsed": f"{res.get('elapsed_sec', 0)}s",
        },
        plain=plain,
    )
    rows = [
        [
            str(f.get("severity", "INFO")),
            str(f.get("rule_id", ""))[:32],
            str(f.get("algorithm", "-"))[:22],
            f"L{f.get('nist_quantum_security_level', 0)}",
            f"{Path(str(f.get('file_path', ''))).name}:{f.get('line_number', 1)}",
        ]
        for f in (res.get("findings") or [])[:25]
    ]
    if rows:
        render_table("Quantum-Ready CBOM & PQC Findings", ["Severity", "Rule ID", "Algorithm", "Q-Lvl", "Location"], rows, as_json=False, plain=plain)
    return res


def _resolve_cli_scan_profile(args: Any) -> Tuple[str, Optional[Dict[str, Any]], str]:
    """
    Resolves `(scan_profile, program_meta, policy_text)` from CLI arguments.

    Regular non-HackerOne scans ALWAYS default to `scan_profile="general"` with
    zero HackerOne policy gates applied. HackerOne rules activate ONLY when
    `--scan-profile hackerone` or an explicit HackerOne flag (`--hackerone`,
    `--hackerone-auto`, `--hackerone-program`) is passed.
    """
    from engine.scan_accuracy_gate import (
        SCAN_PROFILE_GENERAL,
        SCAN_PROFILE_HACKERONE,
        resolve_scan_profile,
    )

    raw_profile = getattr(args, "scan_profile", None)
    h1_program = str(getattr(args, "hackerone_program", None) or "").strip()
    h1_explicit = bool(
        getattr(args, "enable_hackerone", False)
        or getattr(args, "hackerone_auto", False)
        or h1_program
    )

    if raw_profile:
        effective = resolve_scan_profile(raw_profile)
    elif h1_explicit:
        effective = SCAN_PROFILE_HACKERONE
    else:
        effective = SCAN_PROFILE_GENERAL

    if effective != SCAN_PROFILE_HACKERONE:
        return SCAN_PROFILE_GENERAL, None, ""

    program_meta: Optional[Dict[str, Any]] = {"handle": h1_program} if h1_program else None
    policy_text = ""
    pol_path = getattr(args, "hackerone_policy_file", None)
    if pol_path and os.path.isfile(str(pol_path)):
        try:
            policy_text = Path(str(pol_path)).read_text(encoding="utf-8", errors="ignore")
        except OSError:
            policy_text = ""
    return SCAN_PROFILE_HACKERONE, program_meta, policy_text


def cmd_ensemble(args: Any) -> Dict[str, Any]:
    """
    Standalone `--ensemble` (aliases `--essmble`, `--essamble`, `--run-ensemble`):
    Intelligent stack-aware orchestration wrapping ALL real native defensive security binaries
    (aiscan.exe, Trivy, TruffleHog --no-verification, Infisical CLI, Semgrep OSS,
    Perplexity AI Bumblebee, NVIDIA SkillSpector, Cloudflare Coverage Ledger, Comp-AI
    Compliance Control Mapper, plus CodeQL, Claude/local-Ollama --diff-review, --codex-review,
    and loopback --pyrit-eval) with mathematical ZERO-SKIP accounting (`dropped_count == 0`).
    """
    from engine.cli_render import render_json, render_kv_panel, render_table
    from engine.ensemble_orchestrator import EnsembleOrchestrator

    as_json = bool(getattr(args, "as_json", False))
    plain = bool(getattr(args, "plain", False))
    explicit_local = (
        getattr(args, "folder", None)
        or getattr(args, "repo", None)
        or getattr(args, "raptor_target", None)
        or getattr(args, "path", None)
        or getattr(args, "target_arg", None)
    )
    repo = explicit_local or "."
    if explicit_local and not os.path.exists(str(repo)):
        err_payload = {"error": f"Target local code folder does not exist: {repo}", "target_path": str(repo)}
        if as_json:
            render_json(err_payload)
            return err_payload
        print(f"[!] Target local code folder does not exist: {repo}")
        sys.exit(1)
    out_dir = getattr(args, "output_dir", None) or "reports"
    raw_tools = getattr(args, "ensemble_tools", None)
    requested_tools = _parse_csv_list(raw_tools) if raw_tools else None
    disabled_tools = set(_collect_ensemble_disabled_tools(args))
    auto_install = bool(getattr(args, "auto_install", True))

    trace_fn = (lambda msg: print(msg, file=sys.stderr, flush=True)) if as_json else (lambda msg: print(msg, flush=True))
    eff_scan_profile, eff_program_meta, eff_policy_text = _resolve_cli_scan_profile(args)
    host_arg = getattr(args, "host", None)
    authorized_arg = bool(getattr(args, "authorized", False))
    if host_arg:
        from engine.safe_network_validator import parse_host_and_port, validate_and_authorize_target

        c_host, _, _ = parse_host_and_port(str(host_arg), default_port=443, use_tls=getattr(args, "tls", None))
        ok_auth, auth_reason = validate_and_authorize_target(c_host, authorized=authorized_arg)
        if not ok_auth:
            print(f"[!] Target authorization error for {host_arg}: {auth_reason}", file=(sys.stderr if as_json else sys.stdout))
            sys.exit(1)
    orch = EnsembleOrchestrator(reports_dir=str(out_dir), on_trace=trace_fn)
    res = orch.run_standalone(
        str(repo),
        requested_tools=requested_tools,
        disabled_tools=disabled_tools,
        enable_diff_review=bool(getattr(args, "enable_diff_review", False)),
        enable_pyrit_eval=bool(getattr(args, "enable_pyrit_eval", False)),
        enable_codex_review=bool(getattr(args, "enable_codex_review", False)),
        enable_codeql=not bool(getattr(args, "no_codeql", False)),
        enable_strix=bool(getattr(args, "enable_strix", False)),
        strix_mode=str(getattr(args, "strix_mode", "quick") or "quick"),
        strix_instruction=getattr(args, "strix_instruction", None),
        enable_cyberstrike_ai=(
            bool(getattr(args, "enable_cyberstrike_ai", True))
            and not bool(getattr(args, "no_cyberstrike_ai", False))
        ),
        cyberstrike_url=getattr(args, "cyberstrike_url", None),
        cyberstrike_token=getattr(args, "cyberstrike_token", None),
        cyberstrike_mode=str(getattr(args, "cyberstrike_mode", "auto") or "auto"),
        enable_leangate_path_accuracy=bool(getattr(args, "enable_leangate_path_accuracy", True)),
        enable_droid_llm_hunter=getattr(args, "enable_droid_llm_hunter", None),
        apk_path=getattr(args, "apk_path", None),
        android_package=getattr(args, "android_package", None),
        authorized=authorized_arg,
        enable_cloudflare_audit=not bool(getattr(args, "no_cloudflare_audit", False)),
        enable_compliance_map=not bool(getattr(args, "no_compliance_map", False)),
        hybrid_panel=bool(getattr(args, "hybrid_panel", False)),
        auto_install=auto_install,
        scan_profile=eff_scan_profile,
        program_meta=eff_program_meta,
        policy_text=eff_policy_text,
        host=str(host_arg) if host_arg else None,
        har_path=getattr(args, "har_path", None) or getattr(args, "import_har", None),
        enable_money_toolkit=bool(getattr(args, "enable_money_toolkit", False)),
        money_tools=_resolve_money_tools_from_args(args),
        zap_intensity=str(getattr(args, "zap_intensity", "intense") or "intense"),
    )

    if getattr(args, "art_log_trajectories", False):
        try:
            from engine.openpipe_art_bridge import ArtTrajectoryStore

            art_store = ArtTrajectoryStore(output_dir=Path(str(out_dir)) / "art_trajectories")
            art_items = res.get("all_findings") or res.get("findings") or []
            for idx_f, f_item in enumerate(art_items[:200]):
                if isinstance(f_item, dict):
                    art_store.record_candidate_rollout(
                        scenario_id=f"ensemble_scan:{f_item.get('rule_id', f'F{idx_f}')}",
                        system_prompt="RFCHunt standalone ensemble verification agent (verifiable deterministic rewards only).",
                        user_prompt=f"Verify candidate finding: {f_item.get('title', '')} @ {f_item.get('file_path', '')}:{f_item.get('line_number', 1)}",
                        candidates_with_outcomes=[(str(f_item.get("description") or f_item.get("title") or ""), f_item)],
                    )
            res["openpipe_art"] = art_store.summary()
        except Exception as art_exc:
            res["openpipe_art"] = {"status": "error", "error": str(art_exc)}

    if as_json:
        render_json(res)
        return res

    proof = res.get("accounting_proof") or {}
    caps = res.get("runtime_capabilities") or {}
    nat = res.get("native_binary_summary") or {}
    art_summary = res.get("openpipe_art") or {}
    kv_items = {
        "Target Folder": res.get("target_path", str(repo)),
        "Scan Profile": f"{res.get('scan_profile', eff_scan_profile)} (HackerOne gates: {'ON' if res.get('hackerone_gates_applied') else 'OFF'})",
        "Native Binaries Executed": f"{nat.get('native_executed_count', 0)} native / {nat.get('python_fallback_count', 0)} fallback ({', '.join(nat.get('native_tools') or []) or 'none'})",
        "Total Findings (Zero Dropped)": f"{proof.get('preserved_findings_count', 0)} / {proof.get('input_findings_count', 0)} (dropped={proof.get('dropped_count', 0)})",
        "ARTEX Attack Chains": (
            f"{(res.get('attack_chaining') or {}).get('chains_synthesized', len(res.get('chains') or []))} chains "
            f"(LOW/MED chained: {(res.get('attack_chaining') or {}).get('low_medium_chains_count', proof.get('low_medium_chains_count', 0))}, "
            f"max hops: {(res.get('attack_chaining') or {}).get('max_hop_count', 0)})"
        ),
        "Consensus Clusters": f"{proof.get('cluster_count', 0)} (corroborated >=2 scanners: {proof.get('corroborated_clusters_count', 0)})",
        "Host Free RAM / Workers": f"{caps.get('free_ram_gb', '?')} GB / max_workers={caps.get('max_scanner_workers', '?')}",
        "Lossless Ledger JSON": (res.get("report_files") or {}).get("ensemble_all_findings_json", "-"),
        "Lossless SARIF": (res.get("report_files") or {}).get("ensemble_sarif", "-"),
        "Coverage Ledger": (res.get("report_files") or {}).get("coverage_ledger_json", "-"),
        "Compliance Evidence": (res.get("report_files") or {}).get("compliance_evidence_json", "-"),
        "Bumblebee Inventory NDJSON": (res.get("report_files") or {}).get("bumblebee_inventory_ndjson", "-"),
        "Elapsed": f"{res.get('elapsed_sec', 0)}s",
    }
    if art_summary:
        kv_items["OpenPipe ART Trajectories"] = (
            f"groups={art_summary.get('groups_written', 0)} "
            f"trajectories={art_summary.get('trajectories_written', 0)} "
            f"quarantined={art_summary.get('quarantined_total', 0)} "
            f"({art_summary.get('jsonl_path', art_summary.get('error', '-'))})"
        )
    render_kv_panel(
        "RFCHunt Native-First Intelligent Ensemble (--ensemble | Zero-Skip)",
        kv_items,
        plain=plain,
    )
    rows = []
    for tid, st in (res.get("scanners") or {}).items():
        if isinstance(st, dict):
            rows.append([
                tid,
                str(st.get("status", "unknown")),
                str(st.get("mode", "unknown")),
                str(st.get("total_findings", 0)),
                f"{st.get('elapsed_sec', 0)}s",
            ])
    if rows:
        render_table(
            "Free OSS Ensemble Scanner Execution Matrix",
            ["Tool", "Status", "Backend Mode", "Findings", "Time"],
            rows,
            as_json=False,
            plain=plain,
        )
    return res


def cmd_all(args):
    """
    Unified --all orchestrator running Google Mantis, haasonsaas/aiscan, BaaRai/ARTEX Dual-Graph,
    RAPTOR (Docker or cross-platform SAST/PQC/SCA), and Prompt Smuggling / RFC framing analyzers
    against --repo or --path or remote --host with mandatory ModelFusion and Abliterated model enforcement.
    """
    from engine.mantis_integrator import DEFAULT_ABLITERATED_MODEL, run_unified_all_scans
    from engine.safe_network_validator import is_explicit_loopback_host, validate_and_authorize_target

    args.fusion = True
    args.abliteration = True
    try:
        _configure_cli_hygiene(args)
    except ValueError as exc:
        as_json_err = bool(getattr(args, "as_json", False))
        print(f"[!] Invalid request hygiene / rate-limit configuration: {exc}", file=(sys.stderr if as_json_err else sys.stdout))
        sys.exit(1)
    host = getattr(args, "host", None) or getattr(args, "target", None)
    targets = getattr(args, "targets", None)
    repo = getattr(args, "repo", None) or getattr(args, "folder", None) or getattr(args, "raptor_target", None)
    path = getattr(args, "path", None)
    if not repo and not path and not host and not targets:
        fallback = getattr(args, "mantis_target", None) or getattr(args, "target_arg", None)
        if fallback and os.path.exists(str(fallback)):
            repo = str(fallback)
        else:
            repo = "."

    raw_depth = getattr(args, "depth", None)
    depth = 100 if raw_depth is None else int(raw_depth)
    mantis_mode = getattr(args, "mantis_mode", "full") or "full"
    preferred_model, eff_use_fusion = _resolve_cli_model_and_fusion(args, DEFAULT_ABLITERATED_MODEL)
    reports_dir = getattr(args, "output_dir", None) or "reports"
    try:
        cli_ws_root = _resolve_cli_workspace_root(args)
        _explicit_ws_arg = getattr(args, "workspace_root", None)
        _explicit_ws_path = cli_ws_root if (_explicit_ws_arg is not None and str(_explicit_ws_arg).strip()) else None
        reports_dir = str(
            _validate_cli_output_dir(
                reports_dir,
                explicit_ws_root=_explicit_ws_path,
                inferred_ws_root=cli_ws_root,
                label="output_dir",
            )
        )
    except (PermissionError, ValueError) as exc:
        print(f"[!] Target authorization or scanner configuration error: {exc}", file=(sys.stderr if getattr(args, "as_json", False) else sys.stdout))
        sys.exit(1)
    artex_rounds = max(1, int(getattr(args, "artex_rounds", 1) or 1))
    authorized = bool(getattr(args, "authorized", False))
    allow_destructive = bool(getattr(args, "allow_destructive", False))
    as_json = bool(getattr(args, "as_json", False))

    artex_intent_turns = int(getattr(args, "artex_intent_turns", 0) or 0)
    artex_intent_tokens = int(getattr(args, "artex_intent_tokens", 0) or 0)
    artex_budget_turns = int(getattr(args, "artex_budget_turns", 0) or 0)
    if artex_intent_turns < 0 or artex_intent_tokens < 0 or artex_budget_turns < 0:
        print(
            "[!] ARTEX budget/turn parameters must be non-negative (>= 0).",
            file=(sys.stderr if as_json else sys.stdout),
        )
        sys.exit(1)

    if host:
        ok, reason = validate_and_authorize_target(host, authorized=authorized)
        if not ok:
            print(f"[!] Target authorization error for {host}: {reason}", file=(sys.stderr if as_json else sys.stdout))
            sys.exit(1)

    all_task_id = str(getattr(args, "task_id", None) or "default").strip() or "default"
    if getattr(args, "hint", None) is not None:
        _validate_cli_hint_args(args, default_task_id=all_task_id)
    _db_cls = _resolve_db_cls()
    _db_key_file = getattr(args, "key_file", None)
    try:
        if _db_key_file and "secret_key_path" in inspect.signature(_db_cls.__init__).parameters:
            db = _db_cls(getattr(args, "db", "terminator.db"), secret_key_path=_db_key_file)
        else:
            db = _db_cls(getattr(args, "db", "terminator.db"))
    except (TypeError, ValueError):
        db = _db_cls(getattr(args, "db", "terminator.db"))
    try:
        if getattr(args, "hint", None) is not None and hasattr(db, "add_hint"):
            _persist_cli_hint(args, db=db)

        if hasattr(db, "reclaim_stale_intents"):
            try:
                db.reclaim_stale_intents(task_id=all_task_id)
            except Exception:
                pass

        active_hints: List[Dict[str, Any]] = []
        if hasattr(db, "get_active_hints"):
            try:
                active_hints = db.get_active_hints(task_id=all_task_id, limit=50)
            except Exception:
                active_hints = []

        if not as_json:
            print(f"\n{'='*75}")
            print(f"[*] UNIFIED --all SECURITY AUDIT (Fusion + Abliterated Models Enforced)")
            target_disp = f"host={host or targets}" if (host or targets) and not repo and not path else os.path.abspath(str(repo or path))
            print(f"[*] Target: {target_disp} | Depth: {depth} | Model: {preferred_model}")
            if active_hints:
                print(f"[*] Active Blackboard Hints: {len(active_hints)}")
            print(f"{'='*75}")

        raw_port = getattr(args, "port", None)
        explicit_dests = getattr(args, "_explicit_cli_dests", set())
        if "port" in explicit_dests and raw_port is not None:
            port_arg = int(raw_port)
        elif host and str(host).strip().lower().startswith("http://"):
            port_arg = 80 if (hasattr(args, "_explicit_cli_dests") or raw_port in (None, 443, 5006)) else int(raw_port)
        elif not host and "port" not in explicit_dests and (
            raw_port is None or (hasattr(args, "_explicit_cli_dests") and raw_port in (443, 5006))
        ):
            port_arg = None
        else:
            port_arg = int(raw_port) if raw_port is not None else (None if not host else 443)
            if port_arg == 5006 and host and not is_explicit_loopback_host(str(host)):
                port_arg = 443

        raw_profiles = getattr(args, "artex_llm_profiles", None)
        artex_llm_profiles = _parse_csv_list(raw_profiles) if not isinstance(raw_profiles, list) else raw_profiles
        approval_mode_val = str(getattr(args, "approval_mode", "policy") or "policy").strip() or "policy"
        artex_live_val = getattr(args, "artex_live", None)
        if getattr(args, "no_artex_live", False) or approval_mode_val.lower() == "deny":
            artex_live_val = False

        if getattr(args, "no_external_scanners", False):
            raw_ext_flag = False
        elif getattr(args, "enable_external_scanners", False):
            raw_ext_flag = True
        else:
            raw_ext_flag = None
        raw_rea_cli = getattr(args, "rea_cli", None)
        rea_use_cli_val = True if raw_rea_cli is None else bool(raw_rea_cli)
        include_models_val = bool(getattr(args, "include_models", True))
        is_hybrid = bool(getattr(args, "enable_hybrid", False) or getattr(args, "hybrid", False))
        eff_embedded_proxy: Optional[bool] = (
            False
            if bool(getattr(args, "no_embedded_proxy", False))
            else (True if bool(getattr(args, "embedded_proxy", False)) else (None if is_hybrid else False))
        )
        eff_artex_multiturn: Optional[bool] = (
            False
            if bool(getattr(args, "no_artex_multiturn", False))
            else (True if bool(getattr(args, "artex_multiturn", False)) else (None if is_hybrid else False))
        )
        raw_exp_arc = getattr(args, "export_path", None)
        if raw_exp_arc is None:
            raw_exp_arc = getattr(args, "export_archive", None)
        if bool(getattr(args, "no_export_archive", False)):
            eff_export_archive: Optional[bool] = False
            eff_archive_path: Optional[str] = None
        elif raw_exp_arc == "__AUTO__":
            eff_export_archive = True
            eff_archive_path = None
        elif raw_exp_arc:
            eff_export_archive = True
            eff_archive_path = str(raw_exp_arc)
        else:
            eff_export_archive = True if is_hybrid else False
            eff_archive_path = None

        unified_kwargs: Dict[str, Any] = dict(
            repo=repo,
            path=path,
            host=host,
            targets=targets,
            port=port_arg,
            use_tls=getattr(args, "tls", None),
            authorized=authorized,
            allow_destructive=allow_destructive,
            depth=depth,
            mantis_mode=mantis_mode,
            use_fusion=eff_use_fusion,
            preferred_model=preferred_model,
            db=db,
            reports_dir=reports_dir,
            artex_rounds=artex_rounds,
            artex_url=getattr(args, "artex_url", None),
            artex_token=getattr(args, "artex_token", None),
            artex_proxy=getattr(args, "artex_proxy", None),
            artex_ca_cert=getattr(args, "artex_ca_cert", None),
            artex_noise_profile=getattr(args, "artex_noise_profile", None),
            artex_llm_profiles=artex_llm_profiles,
            artex_llm_rotate=bool(getattr(args, "artex_llm_rotate", False)),
            artex_wait_sse=bool(getattr(args, "artex_wait_sse", False)),
            artex_budget_turns=int(getattr(args, "artex_budget_turns", 0) or 0),
            artex_retest=True if bool(getattr(args, "artex_retest", False)) else (None if is_hybrid else False),
            artex_workers=int(getattr(args, "artex_workers", 3) or 3),
            artex_live=artex_live_val,
            embedded_proxy=eff_embedded_proxy,
            embedded_proxy_port=int(getattr(args, "embedded_proxy_port", 0) or 0),
            auth_profile=getattr(args, "auth_profile", None),
            import_har=getattr(args, "import_har", None),
            import_openapi=getattr(args, "import_openapi", None),
            scope_file=getattr(args, "scope_file", None),
            approval_mode=approval_mode_val,
            approval_rules=getattr(args, "approval_rules", None),
            strict_poe=True if bool(getattr(args, "strict_poe", False)) else (None if is_hybrid else False),
            export_advisory=True if bool(getattr(args, "export_advisory", False)) else (None if is_hybrid else False),
            export_csv=True if bool(getattr(args, "export_csv", False)) else (None if is_hybrid else False),
            quiet=as_json,
            enable_external_scanners=raw_ext_flag,
            httpx_scan=getattr(args, "httpx_scan", None),
            katana_scan=getattr(args, "katana_scan", None),
            nuclei_scan=getattr(args, "nuclei_scan", None),
            nuclei_tags=getattr(args, "nuclei_tags", None),
            scanner_isolation=getattr(args, "scanner_isolation", "host") or "host",
            docker_image=getattr(args, "docker_image", None),
            docker_network=getattr(args, "docker_network", None),
            artex_multiturn=eff_artex_multiturn,
            artex_intent_turns=artex_intent_turns,
            artex_intent_tokens=artex_intent_tokens,
            enable_rea=not bool(getattr(args, "no_rea", False)),
            rea_target=getattr(args, "rea_target", None),
            rea_use_cli=rea_use_cli_val,
            auto_install_tools=bool(getattr(args, "auto_install", True)),
        )
        _res_n = int(getattr(args, "research_num", 5) or 5)
        _sk_n_raw = getattr(args, "skills_num", None)
        _sk_n = int(_sk_n_raw) if _sk_n_raw is not None else _res_n
        _all_scan_profile, _all_program_meta, _all_policy_text = _resolve_cli_scan_profile(args)

        has_deep_repo_intent = bool(
            repo
            or path
            or getattr(args, "deep_audit", False)
            or getattr(args, "live_proxy_fuzz", False)
            or getattr(args, "trust_boundary_review", False)
            or getattr(args, "coverage_fuzz", False)
        )
        raw_proxy_target = str(getattr(args, "proxy_target", "") or "").strip()
        is_proxy_disabled = raw_proxy_target.lower() in ("none", "off", "disabled", "false")
        if is_proxy_disabled:
            unified_kwargs["embedded_proxy"] = False
            unified_kwargs["artex_proxy"] = None
        is_case_c_live_proxy = bool(raw_proxy_target) and not is_proxy_disabled and bool(host or targets) and not has_deep_repo_intent
        eff_har_out_all = getattr(args, "har_out", None)
        if is_case_c_live_proxy:
            from datetime import datetime as _dt, timezone as _tz
            from engine.deep_repo_audit import parse_proxy_target_with_scheme

            p_scheme, p_h, p_p, p_cmd, p_auto = parse_proxy_target_with_scheme(
                raw_proxy_target,
                default_host=str(getattr(args, "proxy_host", "127.0.0.1") or "127.0.0.1"),
            )
            if p_cmd:
                raise ValueError("Live-target --all --proxy does not accept a --proxy-cmd command.")
            if p_auto or p_p is None:
                unified_kwargs["embedded_proxy"] = True
            else:
                fmt_p = f"[{p_h}]" if ":" in p_h and not p_h.startswith("[") else p_h
                eff_scheme = p_scheme or "http"
                unified_kwargs["artex_proxy"] = f"{eff_scheme}://{fmt_p}:{p_p}"
            if not eff_har_out_all:
                _ts_all = _dt.now(_tz.utc).strftime("%Y%m%d_%H%M%S_%f")
                eff_har_out_all = str(Path(str(reports_dir)) / "har" / f"all_proxy_capture_{_ts_all}.har")
        elif (
            (bool(getattr(args, "capture_har", False)) or bool(getattr(args, "kitesurf_cdp", None)))
            and not eff_har_out_all
        ):
            from datetime import datetime as _dt, timezone as _tz
            _ts_all = _dt.now(_tz.utc).strftime("%Y%m%d_%H%M%S_%f")
            eff_har_out_all = str(Path(str(reports_dir)) / "har" / f"all_capture_{_ts_all}.har")

        _extra_unified = {
            "include_models": include_models_val,
            "include_leads": bool(getattr(args, "include_leads", False)),
            "custom_headers": getattr(args, "headers", None) or None,
            "user_agent": getattr(args, "user_agent", None),
            "max_rps": float(getattr(args, "max_rps", 0.0) or 0.0),
            "auto_proxy": (False if is_proxy_disabled else bool(getattr(args, "auto_proxy", True))),
            "enable_h2_desync": bool(getattr(args, "enable_h2_desync", True)),
            "enable_verification_inversion": bool(getattr(args, "enable_verification_inversion", True)),
            "research_num": _res_n,
            "skills_num": _sk_n,
            "enable_arxiv_detect": bool(getattr(args, "enable_arxiv_detect", True)),
            "arxiv_sync": bool(getattr(args, "arxiv_sync", False)),
            "arxiv_query": getattr(args, "arxiv_query", None) or "",
            "arxiv_rl": bool(getattr(args, "arxiv_rl", False)),
            "arxiv_verify_panel": bool(getattr(args, "arxiv_verify_panel", False)),
            "arxiv_panel_size": int(getattr(args, "arxiv_panel_size", 2) or 2),
            "arxiv_auto_repair": bool(getattr(args, "arxiv_auto_repair", True)),
            "arxiv_max_repairs": int(getattr(args, "arxiv_max_repairs", 3) or 3),
            "enable_last30days_skills": bool(getattr(args, "enable_last30days_skills", True)),
            "last30days_sync": bool(getattr(args, "last30days_sync", False)),
            "last30days_topic": getattr(args, "last30days_topic", None) or "",
            "enable_phi_scan": bool(getattr(args, "enable_phi", False)),
            "phi_redact": bool(getattr(args, "phi_redact", False)),
            "phi_model": str(getattr(args, "phi_model", "urchade/gliner_multi_pii-v1") or "urchade/gliner_multi_pii-v1"),
            "phi_enable_ml": not bool(getattr(args, "no_phi_ml", False)),
            "enable_preflight": bool(getattr(args, "enable_preflight", True)),
            "preflight_live": bool(getattr(args, "preflight_live", True)),
            "preflight_pqc": bool(getattr(args, "preflight_pqc", True)),
            "preflight_prompt": str(getattr(args, "preflight_prompt", None) or ""),
            "preflight_skills_dirs": (
                [d.strip() for d in str(getattr(args, "preflight_skills_dirs", "")).split(",") if d.strip()]
                if getattr(args, "preflight_skills_dirs", None)
                else None
            ),
            "preflight_include_home_skills": not bool(getattr(args, "no_home_skills", False)),
            "preflight_timeout": float(getattr(args, "preflight_timeout", 15.0) or 15.0),
            "enable_ensemble": not bool(getattr(args, "no_ensemble", False)),
            "ensemble_tools": _parse_csv_list(getattr(args, "ensemble_tools", None)) or None,
            "ensemble_disabled_tools": _collect_ensemble_disabled_tools(args),
            "enable_diff_review": bool(getattr(args, "enable_diff_review", False)),
            "enable_pyrit_eval": bool(getattr(args, "enable_pyrit_eval", False)),
            "enable_codex_review": bool(getattr(args, "enable_codex_review", False)),
            "enable_strix": bool(getattr(args, "enable_strix", False)),
            "strix_mode": str(getattr(args, "strix_mode", "quick") or "quick"),
            "enable_cyberstrike_ai": (
                bool(getattr(args, "enable_cyberstrike_ai", True))
                and not bool(getattr(args, "no_cyberstrike_ai", False))
            ),
            "cyberstrike_url": getattr(args, "cyberstrike_url", None),
            "cyberstrike_token": getattr(args, "cyberstrike_token", None),
            "cyberstrike_mode": str(getattr(args, "cyberstrike_mode", "auto") or "auto"),
            "enable_leangate_path_accuracy": bool(getattr(args, "enable_leangate_path_accuracy", True)),
            "enable_cloudflare_audit": not bool(getattr(args, "no_cloudflare_audit", False)),
            "enable_compliance_map": not bool(getattr(args, "no_compliance_map", False)),
            "panel_models": _parse_csv_list(getattr(args, "panel_models", None)) or None,
            "fusion_quorum": float(getattr(args, "fusion_quorum", 0.5) or 0.5),
            "hybrid_panel": True if getattr(args, "hybrid_panel", False) else None,
            "fallback_timeout": getattr(args, "fallback_timeout", None),
            "enable_droid_llm_hunter": getattr(args, "enable_droid_llm_hunter", None),
            "apk_path": getattr(args, "apk_path", None),
            "android_package": getattr(args, "android_package", None),
            "android_adb_reverse": bool(getattr(args, "android_adb_reverse", False)),
            "enable_pqc_cbom": not bool(getattr(args, "no_pqc_cbom", False)),
            "pqc_cbom_semgrep": not bool(getattr(args, "no_semgrep_crypto", False)),
            "pqc_cbom_live_tls": not bool(getattr(args, "no_pqc_live_tls", False)),
            "scan_profile": _all_scan_profile,
            "program_meta": _all_program_meta,
            "policy_text": _all_policy_text,
            "kitesurf_cdp_url": getattr(args, "kitesurf_cdp", None),
            "kitesurf_token": getattr(args, "kitesurf_token", None),
            "kitesurf_url": getattr(args, "kitesurf_url", None),
            "har_path": getattr(args, "har_path", None),
            "har_output_path": eff_har_out_all,
            "enable_har_hunt": not bool(getattr(args, "no_har_hunt", False)),
            "har_enable_llm": bool(getattr(args, "har_llm", False)),
            "enable_pe_audit": not bool(getattr(args, "no_pe_audit", False)),
            "pe_include_host_audit": bool(getattr(args, "pe_include_host_audit", False)),
            "pe_include_yara": bool(getattr(args, "pe_include_yara", True)),
            "enable_money_toolkit": bool(getattr(args, "enable_money_toolkit", False)),
            "money_tools": _resolve_money_tools_from_args(args),
            "zap_intensity": str(getattr(args, "zap_intensity", "intense") or "intense"),
            "hybrid": is_hybrid,
            "export_archive": eff_export_archive,
            "archive_path": eff_archive_path,
            "archive_key_file": _db_key_file or getattr(args, "archive_key_file", None),
            "workspace_root": str(cli_ws_root) if cli_ws_root is not None else None,
            "confine_reports_to_workspace_root": bool(
                getattr(args, "workspace_root", None) is not None and str(getattr(args, "workspace_root", "")).strip()
            ),
        }
        try:
            _unified_sig = inspect.signature(run_unified_all_scans)
            _accepts_var_kw = any(
                p.kind == inspect.Parameter.VAR_KEYWORD for p in _unified_sig.parameters.values()
            )
            for _k, _v in _extra_unified.items():
                if _k in _unified_sig.parameters or _accepts_var_kw:
                    unified_kwargs[_k] = _v
        except (TypeError, ValueError):
            unified_kwargs.update(_extra_unified)

        try:
            _stdout_ctx = contextlib.redirect_stdout(sys.stderr) if as_json else contextlib.nullcontext()
            with _stdout_ctx:
                res = run_unified_all_scans(**unified_kwargs)
        except (PermissionError, ValueError) as exc:
            print(f"[!] Target authorization or scanner configuration error for {host or targets or repo or path}: {exc}", file=(sys.stderr if as_json else sys.stdout))
            sys.exit(1)

        from engine.proxy_auto_switcher import evaluate_proxy_switch

        deep_repo_cand = repo or path or res.get("target_path")
        all_proxy_decision = evaluate_proxy_switch(
            repo_path=deep_repo_cand if (deep_repo_cand and os.path.isdir(str(deep_repo_cand))) else None,
            target_host=host,
            findings=res.get("findings") or [],
            explicit_proxy_target=getattr(args, "proxy_target", None),
            explicit_proxy_port=getattr(args, "proxy_port", None),
            explicit_proxy_cmd=getattr(args, "proxy_cmd", None),
            explicit_embedded_proxy=bool(getattr(args, "embedded_proxy", False)),
            explicit_artex_proxy=getattr(args, "artex_proxy", None),
            allow_repo_exec=bool(getattr(args, "allow_repo_exec", False)),
            authorized=authorized,
            auth_profiles=getattr(args, "auth_profile", None),
            custom_headers=getattr(args, "headers", None) or None,
            user_agent=getattr(args, "user_agent", None),
            max_rps=float(getattr(args, "max_rps", 0.0) or 0.0),
            approval_mode=approval_mode_val,
            offline=os.environ.get("RFCHUNT_OFFLINE") == "1",
            auto_proxy_enabled=bool(getattr(args, "auto_proxy", True)),
            explicit_apk=getattr(args, "apk_path", None),
            android_package=getattr(args, "android_package", None),
            android_adb_reverse=bool(getattr(args, "android_adb_reverse", False)),
            droid_llm_hunter_result=(res.get("engines") or {}).get("droid_llm_hunter"),
        )
        res["proxy_switch_decision"] = all_proxy_decision.to_dict()

        # Stage 2: Deep Repo Audit & Trust-Boundary Review runs BEFORE dynamic verification and HackerOne porting
        explicit_deep_flags = any(
            bool(getattr(args, flag, False))
            for flag in ("deep_audit", "live_proxy_fuzz", "trust_boundary_review", "coverage_fuzz")
        ) or (bool(getattr(args, "proxy_target", None)) and not is_case_c_live_proxy)
        h1_auto_deep = bool(
            getattr(args, "enable_hackerone", False)
            and deep_repo_cand
            and os.path.isdir(str(deep_repo_cand))
            and not bool(getattr(args, "no_trust_boundary_review", False))
        )
        if (explicit_deep_flags or all_proxy_decision.activate_loopback_proxy_fuzz or h1_auto_deep) and not is_case_c_live_proxy:
            deep_repo = deep_repo_cand
            if deep_repo and os.path.isdir(str(deep_repo)):
                try:
                    from engine.deep_repo_audit import run_deep_repo_audit
                    p_target = getattr(args, "proxy_target", None)
                    any_p = any(
                        bool(getattr(args, fl, False))
                        for fl in ("live_proxy_fuzz", "trust_boundary_review", "coverage_fuzz")
                    ) or bool(p_target)
                    en_live = (
                        True
                        if (getattr(args, "deep_audit", False) or (explicit_deep_flags and not any_p) or all_proxy_decision.activate_loopback_proxy_fuzz)
                        else (bool(getattr(args, "live_proxy_fuzz", False)) or bool(p_target))
                    )
                    # Always enable trust-boundary review when deep_repo_audit runs (including auto-proxy & --hackerone) unless explicitly disabled
                    en_tb = not bool(getattr(args, "no_trust_boundary_review", False))
                    en_cov = True if (getattr(args, "deep_audit", False) or (explicit_deep_flags and not any_p)) else bool(getattr(args, "coverage_fuzz", False))
                    allow_repo_exec_flag = bool(getattr(args, "allow_repo_exec", False))
                    if (
                        (getattr(args, "deep_audit", False) or all_proxy_decision.activate_loopback_proxy_fuzz)
                        and allow_repo_exec_flag
                        and not p_target
                        and not getattr(args, "proxy_port", None)
                        and not getattr(args, "proxy_cmd", None)
                    ):
                        p_target = all_proxy_decision.resolved_proxy_target or "auto"
                    if not as_json and all_proxy_decision.activate_loopback_proxy_fuzz and not explicit_deep_flags:
                        print(
                            f"[*] [AUTO-PROXY] Switching hunt to `--proxy {p_target or 'auto'}` "
                            f"(triggers={', '.join(all_proxy_decision.trigger_signals)})."
                        )
                    fl_raw = getattr(args, "fuzz_languages", None)
                    fl_list = [x.strip() for x in str(fl_raw).split(",") if x.strip()] if fl_raw else None
                    with _stdout_ctx:
                        deep_rep = run_deep_repo_audit(
                            deep_repo,
                            output_dir=reports_dir,
                            enable_live_proxy_fuzz=en_live,
                            enable_trust_boundary_review=en_tb,
                            enable_coverage_fuzz=en_cov,
                            proxy_target=p_target,
                            proxy_host=str(getattr(args, "proxy_host", "127.0.0.1") or "127.0.0.1"),
                            proxy_port=getattr(args, "proxy_port", None),
                            proxy_cmd=getattr(args, "proxy_cmd", None),
                            allow_repo_exec=allow_repo_exec_flag,
                            run_docker_matrix=bool(getattr(args, "docker_parser_matrix", False)),
                            max_trust_files=int(getattr(args, "trust_max_files", 80) or 80),
                            fuzz_dry_run=bool(getattr(args, "fuzz_dry_run", False)),
                            fuzz_max_time=int(getattr(args, "fuzz_max_time", 30) or 30),
                            fuzz_timeout=int(getattr(args, "fuzz_timeout", 60) or 60),
                            fuzz_languages=fl_list,
                            approval_mode=approval_mode_val,
                            db=db,
                            task_id=all_task_id,
                            har_output_path=getattr(args, "har_out", None),
                            scan_profile=_all_scan_profile,
                        )
                    deep_dict = deep_rep.to_dict()
                    res["deep_audit"] = deep_dict
                    res.setdefault("engines", {})["deep_audit"] = deep_dict
                    res.setdefault("report_files", {})["deep_audit_md"] = deep_rep.report_markdown_path
                    res.setdefault("report_files", {})["deep_audit_json"] = deep_rep.summary_json_path
                    if deep_rep.findings:
                        res.setdefault("findings", []).extend(deep_rep.findings)
                        _resync_unified_result_buckets(res)
                except PermissionError:
                    raise
                except Exception as da_exc:
                    res.setdefault("engines", {})["deep_audit"] = {"status": "error", "error": str(da_exc)}
        elif not as_json and all_proxy_decision.should_switch_to_proxy and not all_proxy_decision.auto_activated:
            flags_str = " ".join(all_proxy_decision.recommended_cli_flags)
            print(
                f"[*] [AUTO-PROXY ADVISORY] Mode={all_proxy_decision.proxy_mode} | "
                f"Recommended: `{flags_str}` | {all_proxy_decision.evidence_upgrade_rationale}"
            )

        # Stage 3: AIxCC dynamic verification (Call-Graph Slicer, Fuzz Bridge, POE==3 Verifier, Evidence Verifiers)
        try:
            with _stdout_ctx:
                _run_all_aixcc_extensions(
                    args,
                    res,
                    repo=repo,
                    path=path,
                    host=host,
                    port=port_arg,
                    use_tls=getattr(args, "tls", None),
                    reports_dir=reports_dir,
                    db=db,
                    task_id=all_task_id,
                    approval_mode=approval_mode_val,
                    as_json=as_json,
                    run_hackerone=False,
                    scan_profile=_all_scan_profile,
                )
        except (PermissionError, ValueError) as exc:
            print(f"[!] Target authorization or scanner configuration error for {host or targets or repo or path}: {exc}", file=(sys.stderr if as_json else sys.stdout))
            sys.exit(1)

        try:
            export_sarif_arg = getattr(args, "export_sarif", None)
            if export_sarif_arg:
                import shutil as _shutil
                src_sarif = (res.get("report_files") or {}).get("combined_sarif")
                eff_out_dir = (
                    Path(str(src_sarif)).resolve().parent
                    if src_sarif and os.path.isfile(str(src_sarif))
                    else Path(str(reports_dir)).resolve(strict=False)
                )
                dst_sarif = _validate_export_sarif_path(
                    export_sarif_arg,
                    reports_dir=eff_out_dir,
                    workspace_root=cli_ws_root,
                )
                if src_sarif and os.path.isfile(str(src_sarif)):
                    dst_sarif.parent.mkdir(parents=True, exist_ok=True)
                    if Path(str(src_sarif)).resolve() != dst_sarif.resolve():
                        _shutil.copyfile(str(src_sarif), str(dst_sarif))
                    res.setdefault("report_files", {})["exported_sarif"] = str(dst_sarif)
        except (PermissionError, ValueError) as exc:
            print(f"[!] Target authorization or scanner configuration error for {host or targets or repo or path}: {exc}", file=(sys.stderr if as_json else sys.stdout))
            sys.exit(1)

        if getattr(args, "art_log_trajectories", False):
            try:
                from engine.openpipe_art_bridge import ArtTrajectoryStore

                art_store = ArtTrajectoryStore(output_dir=Path(str(reports_dir)) / "art_trajectories")
                for idx_f, f_item in enumerate((res.get("findings") or [])[:200]):
                    if isinstance(f_item, dict):
                        art_store.record_candidate_rollout(
                            scenario_id=f"all_scan:{f_item.get('rule_id', f'F{idx_f}')}",
                            system_prompt="RFCHunt unified security verification agent (verifiable deterministic rewards only).",
                            user_prompt=f"Verify candidate finding: {f_item.get('title', '')} @ {f_item.get('file_path', '')}:{f_item.get('line_number', 1)}",
                            candidates_with_outcomes=[(str(f_item.get("description") or f_item.get("title") or ""), f_item)],
                        )
                res["openpipe_art"] = art_store.summary()
            except Exception as art_exc:
                res["openpipe_art"] = {"status": "error", "error": str(art_exc)}

        if getattr(args, "enable_poc", False):
            try:
                from engine.poc_generator import generate_poc_bundle
                poc_dir_arg = getattr(args, "poc_dir", None)
                if poc_dir_arg:
                    poc_req = Path(str(poc_dir_arg))
                    if poc_req.is_absolute():
                        poc_out_dir = poc_req
                    else:
                        out_dir_resolved = Path(str(reports_dir)).resolve(strict=False)
                        poc_out_dir = (out_dir_resolved / poc_req).resolve(strict=False)
                        if not poc_out_dir.is_relative_to(out_dir_resolved):
                            raise ValueError(f"--poc-dir path escapes output directory: {poc_dir_arg}")
                else:
                    poc_out_dir = Path(str(reports_dir)) / "pocs"
                poc_repo = repo or path or res.get("target_path")
                poc_report = generate_poc_bundle(
                    res.get("findings") or [],
                    output_dir=poc_out_dir,
                    repo_path=str(poc_repo) if poc_repo and os.path.exists(str(poc_repo)) else None,
                    include_rejected_scripts=bool(getattr(args, "poc_include_rejected", False)),
                    run_container_verify=bool(getattr(args, "poc_container_verify", False)),
                    max_scripts=int(getattr(args, "poc_max", 50) or 50),
                    db=db,
                    task_id=all_task_id,
                    scan_profile=_all_scan_profile,
                )
                poc_dict = poc_report.to_dict()
                res["poc_verification"] = poc_dict
                res.setdefault("engines", {})["poc_verification"] = poc_dict
                res.setdefault("report_files", {})["poc_index_md"] = poc_report.index_markdown_path
                res.setdefault("report_files", {})["poc_manifest_json"] = poc_report.manifest_json_path
            except ValueError:
                raise
            except Exception as poc_exc:
                res.setdefault("engines", {})["poc_verification"] = {"status": "error", "error": str(poc_exc)}


        if getattr(args, "ensemble", False) or getattr(args, "enable_ensemble_flag", False):
            import json as _ens_json
            from engine.ensemble_orchestrator import EnsembleOrchestrator
            from revenue_cli import unified_findings_to_engine_findings

            ensemble_target = str(repo or path or host or ".")
            combined_json_str = str((res.get("report_files") or {}).get("combined_json") or "").strip()
            if combined_json_str:
                ens_out_dir = Path(combined_json_str).resolve(strict=False).parent
            else:
                ens_out_dir = Path(str(reports_dir)).resolve(strict=False)

            ens_offline = (
                os.environ.get("RFCHUNT_OFFLINE") == "1"
                or bool(os.environ.get("CI"))
                or bool(getattr(args, "embedded", False))
                or (not bool(getattr(args, "preflight_live", True)))
            )
            ens_embedded = bool(getattr(args, "embedded", False))
            no_models_offline = (not bool(getattr(args, "include_models", True))) and (
                os.environ.get("RFCHUNT_OFFLINE") == "1" or bool(os.environ.get("CI"))
            )
            ens_llm_verify = (
                (not bool(getattr(args, "no_llm", False)))
                and (not ens_embedded)
                and (not no_models_offline)
            )
            ens_model = getattr(args, "model", None)
            if ens_model == "hf.co/OBLITERATUS/Gemma-4-12B-OBLITERATED:Q4_K_M":
                ens_model = None
            if not ens_model:
                ens_model = os.environ.get("RFCHUNT_OLLAMA_MODEL", "").strip() or None

            _fh_val = getattr(args, "freshness_hours", 72)
            _q_val = getattr(args, "quorum", 2)
            orch = EnsembleOrchestrator(
                program=str(getattr(args, "program", "generic") or "generic"),
                freshness_hours=int(_fh_val) if _fh_val is not None else 72,
                quorum=max(1, int(_q_val)) if _q_val is not None else 2,
                exhaustive_default=True,
                embedded=ens_embedded,
                model=ens_model,
                enable_llm_verify=ens_llm_verify,
                gha_only=bool(getattr(args, "gha_only", False)),
                no_external_scanners=bool(getattr(args, "no_external_scanners", False)),
                proxy=getattr(args, "proxy_target", None),
                db=db,
                enable_stride=(
                    False
                    if bool(getattr(args, "no_stride", False))
                    else (True if bool(getattr(args, "enable_stride_flag", False) or getattr(args, "enable_stride", False)) else None)
                ),
                stride_diagrams=list(getattr(args, "stride_diagrams", None) or []),
                stride_out=getattr(args, "stride_out", None),
                stride_write_repo=bool(getattr(args, "stride_write_repo", False)),
            )

            converted_findings = unified_findings_to_engine_findings(
                res.get("findings") or [],
                target_root=ensemble_target if (repo or path) else None,
                exclude_speculative_and_preflight=True,
            )
            merged_findings = list(converted_findings)
            ens_target_p = Path(ensemble_target)
            is_local_target = bool(repo or path) and (
                ens_target_p.is_dir()
                or (ens_target_p.is_file() and ens_target_p.suffix.lower() in (".yml", ".yaml"))
            )
            all_scan_summary = {
                "target_path": res.get("target_path"),
                "mode": res.get("mode"),
                "total_aggregated_findings": res.get("total_aggregated_findings", 0),
                "primary_findings_count": res.get("primary_findings_count", 0),
                "verified_exploits_count": res.get("verified_exploits_count", 0),
                "deterministic_static_count": res.get("deterministic_static_count", 0),
                "speculative_hypotheses_count": res.get("speculative_hypotheses_count", 0),
                "chains_synthesized": res.get("chains_synthesized", 0),
                "severity_counts": res.get("severity_counts") or {},
            }

            with _stdout_ctx:
                if is_local_target:
                    if res.get("exhaustive_local_engines_executed") is True and not bool(getattr(args, "gha_only", False)):
                        _exh_meta = res.get("exhaustive_local_engines") or {}
                        orch.last_telemetry = dict(_exh_meta.get("telemetry") or {})
                    else:
                        local_findings, local_tele = EnsembleOrchestrator.run_exhaustive_local_engines(
                            ens_target_p,
                            refresh_stix=(not ens_offline),
                            embedded=ens_embedded,
                            model=ens_model,
                            enable_llm_verify=ens_llm_verify,
                            gha_only=bool(getattr(args, "gha_only", False)) or (ens_target_p.is_file() and ens_target_p.suffix.lower() in (".yml", ".yaml")),
                            no_external_scanners=bool(getattr(args, "no_external_scanners", False)),
                            lean_dir=orch.lean_dir,
                            program=str(getattr(args, "program", "generic") or "generic"),
                            skip_engines=_collect_ensemble_disabled_tools(args),
                        )
                        orch.last_telemetry = local_tele
                        merged_findings.extend(local_findings)

                ens_rep = orch.run(
                    ensemble_target,
                    findings=merged_findings,
                    all_scan_summary=all_scan_summary,
                    out_dir=ens_out_dir,
                    package_client_name=getattr(args, "package_client", None),
                    refresh_stix=(not ens_offline),
                )

            ens_dict = ens_rep.to_dict()
            res["ensemble"] = ens_dict
            res["toolchain_status"] = ens_dict.get("toolchain_status", {})
            res["lean_verification"] = ens_dict.get("lean_verification", {})
            res.setdefault("engines", {})["ensemble"] = {
                "total_clusters": len(ens_rep.clusters),
                "counts_by_disposition": dict(ens_rep.counts_by_disposition),
                "whiteboard": ens_dict.get("whiteboard", {}),
                "lean_verification": res["lean_verification"],
                "toolchain_status": res["toolchain_status"],
                "telemetry": orch.last_telemetry,
            }
            rf = res.setdefault("report_files", {})
            rf["ensemble_json"] = str(ens_out_dir / "ensemble_report.json")
            rf["ensemble_md"] = str(ens_out_dir / "ensemble_summary.md")
            rf["ensemble_sarif"] = str(ens_out_dir / "ensemble_findings.sarif")
            if isinstance(ens_dict.get("stride_threat_model"), dict) and ens_dict["stride_threat_model"]:
                _stm = ens_dict["stride_threat_model"]
                res["stride_threat_model"] = _stm
                res.setdefault("engines", {})["stride_threat_model"] = {
                    "status": _stm.get("status"),
                    "missing_threat_model": _stm.get("missing_threat_model", False),
                    "auto_generated": _stm.get("auto_generated", False),
                    "components_count": _stm.get("components_count", 0),
                    "threat_scenarios_count": _stm.get("threat_scenarios_count", 0),
                    "security_requirements_count": _stm.get("security_requirements_count", 0),
                    "attack_trees_count": _stm.get("attack_trees_count", 0),
                    "report_files": _stm.get("report_files") or {},
                }
                _stm_rf = _stm.get("report_files") or {}
                if _stm_rf.get("markdown"):
                    rf["stride_threat_model_md"] = str(_stm_rf["markdown"])
                if _stm_rf.get("architecture_svg"):
                    rf["stride_architecture_svg"] = str(_stm_rf["architecture_svg"])
                if _stm_rf.get("architecture_png"):
                    rf["stride_architecture_png"] = str(_stm_rf["architecture_png"])
                if _stm_rf.get("attack_tree_svgs"):
                    rf["stride_attack_tree_svgs"] = list(_stm_rf["attack_tree_svgs"])
                if _stm_rf.get("attack_tree_pngs"):
                    rf["stride_attack_tree_pngs"] = list(_stm_rf["attack_tree_pngs"])
            if combined_json_str and Path(combined_json_str).parent.exists():
                from engine.sqlite_utils import atomic_write_json

                atomic_write_json(Path(combined_json_str), res, indent=2, default=str)
        else:
            # Even when --ensemble and --hunt are NOT passed, --all runs all local defensive tools
            # (TruffleHog, Mobile/MobSF, API/JWT/SD-JWT, AI Infra Guard, Parity/Invariants,
            # Zizmor/Actionlint/GHA Agent, Z3 Formal, JS Bundle Analyzer, Lean 4, and ACDSO Stage-2 ranking).
            _local_target_str = str(repo or path or "").strip()
            _local_target_p = Path(_local_target_str) if _local_target_str else None
            if _local_target_p is not None and (
                _local_target_p.is_dir()
                or (_local_target_p.is_file() and _local_target_p.suffix.lower() in (".yml", ".yaml"))
            ):
                try:
                    import json as _all_tools_json
                    from engine.acdso_bridge import rank_stage2_candidates
                    from engine.ensemble_orchestrator import EnsembleOrchestrator

                    _all_offline = (
                        os.environ.get("RFCHUNT_OFFLINE") == "1"
                        or bool(os.environ.get("CI"))
                        or bool(getattr(args, "embedded", False))
                        or (not bool(getattr(args, "preflight_live", True)))
                    )
                    _all_embedded = bool(getattr(args, "embedded", False))
                    if res.get("exhaustive_local_engines_executed") is True and not bool(getattr(args, "gha_only", False)):
                        _exh_meta = res.get("exhaustive_local_engines") or {}
                        _exh_dicts = list(res.get("exhaustive_local_findings") or [])
                        _extra_local_tele = dict(_exh_meta.get("telemetry") or {})
                        _prod_cands = [
                            ef_d
                            for ef_d in _exh_dicts
                            if isinstance(ef_d, dict) and not bool(ef_d.get("non_production_noise", False))
                        ]
                        _acdso_s2 = (
                            rank_stage2_candidates(_prod_cands, top_k=5)
                            if _prod_cands
                            else {"selected": [], "pareto_count": 0, "total_candidates": 0}
                        )
                        res["exhaustive_local_findings"] = _exh_dicts
                        res.setdefault("engines", {})["exhaustive_local_tools"] = {
                            "status": "completed",
                            "engines_executed": list(
                                _extra_local_tele.get("engines_executed")
                                or _exh_meta.get("engines_executed")
                                or []
                            ),
                            "total_findings": len(_exh_dicts),
                            "production_findings": len(_prod_cands),
                            "telemetry": _extra_local_tele,
                            "acdso_stage2": _acdso_s2,
                        }
                    else:
                        _all_tools_ctx = contextlib.redirect_stdout(sys.stderr) if as_json else contextlib.nullcontext()
                        with _all_tools_ctx:
                            _extra_local_findings, _extra_local_tele = EnsembleOrchestrator.run_exhaustive_local_engines(
                                _local_target_p,
                                refresh_stix=False,
                                embedded=_all_embedded,
                                model=None,
                                enable_llm_verify=False,
                                gha_only=bool(getattr(args, "gha_only", False))
                                or (_local_target_p.is_file() and _local_target_p.suffix.lower() in (".yml", ".yaml")),
                                no_external_scanners=bool(getattr(args, "no_external_scanners", False)) or _all_offline,
                                program=str(getattr(args, "program", "generic") or "generic"),
                                skip_engines=_collect_ensemble_disabled_tools(args),
                            )
                        _prod_cands = [
                            ef.to_dict()
                            for ef in _extra_local_findings
                            if not getattr(ef, "non_production_noise", False)
                        ]
                        _acdso_s2 = (
                            rank_stage2_candidates(_prod_cands, top_k=5)
                            if _prod_cands
                            else {"selected": [], "pareto_count": 0, "total_candidates": 0}
                        )
                        res["exhaustive_local_findings"] = [ef.to_dict() for ef in _extra_local_findings]
                        res.setdefault("engines", {})["exhaustive_local_tools"] = {
                            "status": "completed",
                            "engines_executed": list(_extra_local_tele.get("engines_executed") or []),
                            "total_findings": len(_extra_local_findings),
                            "production_findings": len(_prod_cands),
                            "telemetry": _extra_local_tele,
                            "acdso_stage2": _acdso_s2,
                        }
                    _combined_json_p = str((res.get("report_files") or {}).get("combined_json") or "").strip()
                    if _combined_json_p and Path(_combined_json_p).parent.exists():
                        Path(_combined_json_p).write_text(_all_tools_json.dumps(res, indent=2, default=str), encoding="utf-8")
                except Exception as _ext_tools_exc:
                    res.setdefault("engines", {})["exhaustive_local_tools"] = {
                        "status": "degraded_error",
                        "error": str(_ext_tools_exc),
                    }

            if not bool(getattr(args, "no_stride", False)) and _local_target_p is not None and _local_target_p.is_dir():
                try:
                    import json as _stride_all_json
                    from engine.stride_threat_modeler import StrideThreatModeler

                    _stride_offline = (
                        os.environ.get("RFCHUNT_OFFLINE") == "1"
                        or bool(os.environ.get("CI"))
                        or bool(getattr(args, "embedded", False))
                        or bool(getattr(args, "no_llm", False))
                        or (not bool(getattr(args, "preflight_live", True)))
                        or (not bool(getattr(args, "include_models", True)))
                    )
                    _stride_out = str(
                        getattr(args, "stride_out", None)
                        or (Path(str(reports_dir)) / "stride_threat_model")
                    )
                    _stride_modeler = StrideThreatModeler(
                        use_fusion=(bool(getattr(args, "fusion", True)) and not _stride_offline),
                        embedded=bool(getattr(args, "embedded", False)),
                        model=getattr(args, "model", None),
                        sec_model=getattr(args, "sec_model", None),
                    )
                    _stride_ctx = contextlib.redirect_stdout(sys.stderr) if as_json else contextlib.nullcontext()
                    with _stride_ctx:
                        _stm_all = _stride_modeler.analyze_codebase(
                            _local_target_p,
                            out_dir=_stride_out,
                            diagram_paths=list(getattr(args, "stride_diagrams", None) or []),
                            existing_findings=list(res.get("findings") or []) + list(res.get("exhaustive_local_findings") or []),
                            force_generate=bool(
                                getattr(args, "enable_stride_flag", False)
                                or getattr(args, "enable_stride", False)
                                or getattr(args, "stride_diagrams", None)
                            ),
                            write_to_repo=bool(getattr(args, "stride_write_repo", False)),
                            dry_run=False,
                        )
                    res["stride_threat_model"] = _stm_all
                    res.setdefault("engines", {})["stride_threat_model"] = {
                        "status": _stm_all.get("status"),
                        "missing_threat_model": _stm_all.get("missing_threat_model", False),
                        "auto_generated": _stm_all.get("auto_generated", False),
                        "components_count": _stm_all.get("components_count", 0),
                        "threat_scenarios_count": _stm_all.get("threat_scenarios_count", 0),
                        "security_requirements_count": _stm_all.get("security_requirements_count", 0),
                        "attack_trees_count": _stm_all.get("attack_trees_count", 0),
                        "report_files": _stm_all.get("report_files") or {},
                    }
                    _stm_rf2 = _stm_all.get("report_files") or {}
                    _rf_all = res.setdefault("report_files", {})
                    if _stm_rf2.get("markdown"):
                        _rf_all["stride_threat_model_md"] = str(_stm_rf2["markdown"])
                    if _stm_rf2.get("architecture_svg"):
                        _rf_all["stride_architecture_svg"] = str(_stm_rf2["architecture_svg"])
                    if _stm_rf2.get("architecture_png"):
                        _rf_all["stride_architecture_png"] = str(_stm_rf2["architecture_png"])
                    if _stm_rf2.get("attack_tree_svgs"):
                        _rf_all["stride_attack_tree_svgs"] = list(_stm_rf2["attack_tree_svgs"])
                    if _stm_rf2.get("attack_tree_pngs"):
                        _rf_all["stride_attack_tree_pngs"] = list(_stm_rf2["attack_tree_pngs"])
                    _cj_p = str(_rf_all.get("combined_json") or "").strip()
                    if _cj_p and Path(_cj_p).parent.exists():
                        Path(_cj_p).write_text(_stride_all_json.dumps(res, indent=2, default=str), encoding="utf-8")
                except Exception as _stride_exc:
                    res.setdefault("engines", {})["stride_threat_model"] = {
                        "status": "error",
                        "error": str(_stride_exc),
                    }

        if getattr(args, "enable_fast_ooda", False) and (repo or path):
            _ooda_target = str(repo or path)
            if os.path.isdir(_ooda_target):
                try:
                    import json as _ooda_all_json
                    from engine.ensemble_orchestrator import EnsembleOrchestrator
                    from engine.program_eligibility_db import ProgramEligibilityDB

                    _ooda_emb = bool(getattr(args, "embedded", False))
                    _ooda_llm = (not bool(getattr(args, "no_llm", False))) and (not _ooda_emb)
                    _ooda_cpu = getattr(args, "cpu_workers", None)
                    _ooda_orch = EnsembleOrchestrator(
                        program=str(getattr(args, "program", "generic") or "generic"),
                        embedded=_ooda_emb,
                        enable_llm_verify=_ooda_llm,
                        max_workers=(max(1, int(_ooda_cpu)) if _ooda_cpu else 4),
                    )
                    _elig_p = getattr(args, "eligibility_db", None) or os.environ.get("RFCHUNT_ELIGIBILITY_DB")
                    _elig_obj = ProgramEligibilityDB(str(_elig_p).strip()) if _elig_p and str(_elig_p).strip() else None
                    _ooda_out = Path(str(reports_dir)) / "fast_ooda"
                    with _stdout_ctx:
                        _ooda_res = _ooda_orch.run_fast_parallel_ooda(
                            _ooda_target,
                            program=str(getattr(args, "program", "generic") or "generic"),
                            blackboard_db=str(getattr(args, "blackboard_db", None) or (Path(str(reports_dir)) / "blackboard.sqlite3")),
                            max_cpu_workers=_ooda_cpu,
                            resume=bool(getattr(args, "resume", False)),
                            signal_score=float(getattr(args, "signal_score", 0.0) or 0.0),
                            eligibility_db=_elig_obj,
                            out_dir=_ooda_out,
                            trigger_browser=False,
                        )
                    from engine.sqlite_utils import atomic_write_json

                    _ooda_out.mkdir(parents=True, exist_ok=True)
                    atomic_write_json(_ooda_out / "fast_ooda_report.json", _ooda_res, indent=2, default=str)
                    res["fast_ooda"] = _ooda_res
                    res.setdefault("engines", {})["fast_ooda"] = {
                        "status": _ooda_res.get("status", "completed"),
                        "stage1_production_count": _ooda_res.get("stage1_production_count", 0),
                        "stage1_dropped_noise_count": _ooda_res.get("stage1_dropped_noise_count", 0),
                        "stage2_selected_count": len((_ooda_res.get("stage2") or {}).get("selected") or []),
                        "clusters_count": len(_ooda_res.get("clusters") or []),
                    }
                except Exception as _ooda_exc:
                    res.setdefault("engines", {})["fast_ooda"] = {"status": "error", "error": str(_ooda_exc)}

        # Stage 4 (FINAL): HackerOne porter runs LAST after Deep Repo Audit, POE==3, Evidence Verifiers, and PoC bundle
        if getattr(args, "enable_hackerone", False):
            try:
                _resync_unified_result_buckets(res)
                h1_findings = list(res.get("verified_exploits") or []) + list(res.get("deterministic_static_findings") or [])
                with _stdout_ctx:
                    res.setdefault("engines", {})["hackerone_porter"] = _resolve_swarm_attr("cmd_hackerone", cmd_hackerone)(
                        args,
                        findings_override=h1_findings,
                        return_dict_only=True,
                    )
            except (PermissionError, ValueError) as exc:
                print(f"[!] HackerOne porter configuration error: {exc}", file=(sys.stderr if as_json else sys.stdout))
                sys.exit(1)
            except Exception as h1_exc:
                res.setdefault("engines", {})["hackerone_porter"] = {"status": "error", "error": str(h1_exc)}

        # Audit any additional distinct local folder(s) passed alongside --repo (e.g., --all --repo ./r --folder ./f)
        _extra_local_dirs: List[str] = []
        _primary_resolved: Optional[Path] = None
        if repo and os.path.isdir(str(repo)):
            _primary_resolved = Path(str(repo)).resolve(strict=False)
        elif path and os.path.isdir(str(path)):
            _primary_resolved = Path(str(path)).resolve(strict=False)
        for _cand_dir in (
            [getattr(args, "folder", None), getattr(args, "raptor_target", None), getattr(args, "path", None)]
            + list(getattr(args, "additional_local_targets", None) or [])
            + list(getattr(args, "hunt_targets", None) or [])
        ):
            if not _cand_dir or not os.path.isdir(str(_cand_dir)):
                continue
            _cand_res = Path(str(_cand_dir)).resolve(strict=False)
            if _primary_resolved is not None and _cand_res == _primary_resolved:
                continue
            _cand_s = str(_cand_res)
            if _cand_s not in _extra_local_dirs:
                _extra_local_dirs.append(_cand_s)
        if _extra_local_dirs:
            from engine.ensemble_orchestrator import EnsembleOrchestrator

            _extra_target_summaries: List[Dict[str, Any]] = []
            _extra_offline = (
                os.environ.get("RFCHUNT_OFFLINE") == "1"
                or bool(os.environ.get("CI"))
                or bool(getattr(args, "embedded", False))
            )
            for _ed in _extra_local_dirs:
                try:
                    _ef_list, _ef_tele = EnsembleOrchestrator.run_exhaustive_local_engines(
                        Path(_ed),
                        refresh_stix=False,
                        embedded=bool(getattr(args, "embedded", False)),
                        model=None,
                        enable_llm_verify=False,
                        no_external_scanners=bool(getattr(args, "no_external_scanners", False)) or _extra_offline,
                        program=str(getattr(args, "program", "generic") or "generic"),
                    )
                    _extra_target_summaries.append(
                        {
                            "target_path": _ed,
                            "status": "completed",
                            "engines_executed": list(_ef_tele.get("engines_executed") or []),
                            "total_findings": len(_ef_list),
                            "findings": [ef.to_dict() for ef in _ef_list],
                        }
                    )
                except Exception as _ed_exc:
                    _extra_target_summaries.append(
                        {"target_path": _ed, "status": "error", "error": str(_ed_exc)}
                    )
            res["additional_local_targets"] = _extra_target_summaries
            _cj_extra = str((res.get("report_files") or {}).get("combined_json") or "").strip()
            if _cj_extra and Path(_cj_extra).parent.exists():
                import json as _extra_json
                Path(_cj_extra).write_text(_extra_json.dumps(res, indent=2, default=str), encoding="utf-8")

        if hasattr(db, "add_fact"):
            try:
                total_agg = int(res.get("total_aggregated_findings", 0) or 0)
                chains_syn = int(res.get("chains_synthesized", 0) or 0)
                db.add_fact(
                    f"Unified --all scan completed on {res.get('target_path') or host or repo or '.'} "
                    f"(findings={total_agg}, chains={chains_syn}, hints_active={len(active_hints)})",
                    node_id=f"fact:all_scan:{all_task_id}",
                    task_id=all_task_id,
                    domain="global",
                    source_agent="cmd_all",
                    payload={
                        "target": res.get("target_path"),
                        "total_findings": total_agg,
                        "chains_synthesized": chains_syn,
                        "hints_active": len(active_hints),
                        "severity_counts": res.get("severity_counts") or {},
                    },
                )
                for f_idx, f_item in enumerate((res.get("findings") or [])[:50]):
                    if not isinstance(f_item, dict):
                        continue
                    f_title = str(f_item.get("title") or f_item.get("rule_id") or f_item.get("description") or f"finding-{f_idx+1}")
                    f_sev = str(f_item.get("severity") or "INFO")
                    db.add_fact(
                        f"[{f_sev}] {f_title}",
                        node_id=f"fact:all_finding:{all_task_id}:{f_idx}",
                        task_id=all_task_id,
                        domain="global",
                        source_agent="cmd_all",
                        payload={
                            "rule_id": f_item.get("rule_id"),
                            "severity": f_sev,
                            "cwe": f_item.get("cwe"),
                            "file_path": f_item.get("file_path") or f_item.get("file"),
                            "capability_class": f_item.get("capability_class"),
                            "endpoint": f_item.get("endpoint"),
                        },
                    )
            except Exception:
                pass

        if getattr(args, "enable_autonomous_hunt", False):
            _post_all_hunt_rc = cmd_autonomous_hunt(args, raw_argv=getattr(args, "_raw_cli_argv", None))
            if _post_all_hunt_rc != 0:
                sys.exit(_post_all_hunt_rc)

        if getattr(args, "as_json", False):
            from engine.cli_render import render_json
            render_json(res)
            return

        from engine.cli_render import render_poe_summary
        eng = res.get("engines", {})
        chaining = res.get("attack_chaining") or eng.get("artex_dual_graph") or {}
        cov = chaining.get("coverage") or {}
        poe_bd = chaining.get("poe_breakdown") or {}
        tid_val = chaining.get("task_id")
        traces_for_render = db.list_worker_traces(task_id=tid_val, limit=25) if hasattr(db, "list_worker_traces") else []
        chains_for_render = db.get_attack_chains(limit=25, task_id=tid_val) if hasattr(db, "get_attack_chains") else []

        proof_all = res.get("accounting_proof") or {}
        print(f"[+] Unified --all Completed in {res['elapsed_sec']}s")
        print(f"    Scan Profile        : {res.get('scan_profile', 'general')} (HackerOne gates: {'ON' if res.get('hackerone_gates_applied') else 'OFF'})")
        print(f"    Zero-Skip Proof     : {proof_all.get('preserved_findings_count', res['total_aggregated_findings'])}/{proof_all.get('input_findings_count', res['total_aggregated_findings'])} preserved (dropped={proof_all.get('dropped_count', 0)})")
        print(f"    Fusion Enabled      : {res['fusion_enabled']} | Models: {', '.join(res.get('fusion_models', []))}")
        print(f"    Aggregated Findings : {res['total_aggregated_findings']} {res.get('severity_counts', {})}")
        print(f"    Module 20 Mantis    : {eng.get('mantis', {}).get('total_findings', 0)} (Reproduced: {eng.get('mantis', {}).get('reproduced_count', 0)})")
        print(f"    Module 18 aiscan    : {eng.get('aiscan', {}).get('total_findings', 0)}")
        print(f"    Module 15 RAPTOR    : {eng.get('raptor', {}).get('total_findings', 0)} ({eng.get('raptor', {}).get('mode', 'static')})")
        print(f"    Module 21 REA       : {eng.get('rea_surface', {}).get('total_findings', 0)} ({eng.get('rea_surface', {}).get('status', 'disabled')}, routes={eng.get('rea_surface', {}).get('total_endpoints', 0)})")
        print(
            f"    Module 17 ARTEX     : {chaining.get('chains_synthesized', 0)} chains synthesized "
            f"(LOW/MED chained: {chaining.get('low_medium_chains_count', 0)}, Verified: {chaining.get('exploits_verified', 0)}, Max Hops: {chaining.get('max_hop_count', 0)}, "
            f"Coverage: {cov.get('coverage_pct', 0.0)}%, Traces: {chaining.get('worker_traces_count', 0)}, Goal Proven: {chaining.get('goal_proven', False)})"
        )
        print(f"    POE Breakdown       : {poe_bd}")
        print(f"    Module 19 Smuggling : {eng.get('prompt_smuggling', {}).get('probes_generated', 0)} probes synthesized")
        if "cyberstrike_ai" in eng:
            cs_info = eng.get("cyberstrike_ai") or {}
            print(
                f"    CyberStrikeAI       : {cs_info.get('total_findings', 0)} findings "
                f"(status={cs_info.get('status', 'disabled')}, mode={cs_info.get('mode', '-')}, "
                f"read_only={cs_info.get('read_only_enforced', True)})"
            )
        lg_info = res.get("leangate_path_accuracy") or eng.get("leangate_path_accuracy") or {}
        if isinstance(lg_info, dict) and lg_info.get("enabled"):
            print(
                f"    LeanGate Accuracy   : {lg_info.get('verified_accurate_count', 0)}/{lg_info.get('total_evaluated', 0)} "
                f"verified (hallucinated_refuted={lg_info.get('hallucinated_refuted_count', 0)}, "
                f"mitigated_refuted={lg_info.get('mitigated_refuted_count', 0)}, "
                f"unresolved={lg_info.get('unresolved_count', 0)}, dropped={lg_info.get('dropped_count', 0)})"
            )
        if "phi_scanner" in eng and (eng.get("phi_scanner") or {}).get("status") != "disabled":
            phi_info = eng.get("phi_scanner") or {}
            print(
                f"    Module 22 PHI/PII   : {phi_info.get('total_findings', 0)} findings "
                f"(backends={','.join(phi_info.get('backends') or [])}, zero_leakage={phi_info.get('zero_leakage_enforced', True)})"
            )
        if "call_graph_slicer" in eng:
            cg = eng.get("call_graph_slicer") or {}
            te = eng.get("tiered_escalation") or {}
            print(
                f"    Call-Graph Slicer   : {cg.get('total_slices', 0)} slices "
                f"({cg.get('cross_file_slices_count', 0)} cross-file, "
                f"escalated={te.get('escalated_count', 0)}, status={cg.get('status', 'ok')})"
            )
        if "fuzz_bridge" in eng:
            fb = eng.get("fuzz_bridge") or {}
            print(
                f"    Fuzzing Bridge      : {fb.get('status', 'unknown')} "
                f"(langs={','.join(fb.get('detected_languages') or []) or 'none'}, "
                f"crashes={len(fb.get('crashes') or [])}, plateaus={len(fb.get('plateaus') or [])})"
            )
        if "docker_parser_matrix" in eng:
            dpm = eng.get("docker_parser_matrix") or {}
            print(
                f"    Docker Parser Matrix: {dpm.get('status', 'unknown')} "
                f"(divergences={dpm.get('divergences_detected', 0)}, "
                f"active={','.join(dpm.get('active_parsers') or []) or 'none'})"
            )
        if "sandbox_invariants" in eng:
            si = eng.get("sandbox_invariants") or {}
            print(
                f"    Sandbox Invariants  : {si.get('status', 'unknown')} "
                f"(checked={si.get('invariants_checked', 0)}, failures={si.get('failures_count', 0)})"
            )
        if "poe_verifier" in eng:
            pv = eng.get("poe_verifier") or {}
            print(
                f"    POE==3 Verifier     : {pv.get('status', 'unknown')} "
                f"(verified={pv.get('verified_count', 0)}, downgraded={pv.get('downgraded_count', 0)})"
            )
        if "novelty_corpus" in eng:
            nc = eng.get("novelty_corpus") or {}
            print(
                f"    Novelty Corpus      : {nc.get('status', 'ready_offline')} "
                f"(entries={nc.get('total_entries', nc.get('entry_count', 0))}, "
                f"threshold={nc.get('novelty_threshold', 0.72)})"
            )
        if "poc_verification" in eng:
            poc_info = eng.get("poc_verification") or {}
            vc = poc_info.get("verdict_counts") or {}
            print(
                f"    PoC Verifier (--poc): {poc_info.get('status', 'completed')} "
                f"(disclosure_worthy={poc_info.get('disclosure_worthy_count', 0)}, "
                f"fp={vc.get('FALSE_POSITIVE', 0)}, fixtures={vc.get('TEST_FIXTURE', 0)}, "
                f"scripts={poc_info.get('generated_script_count', 0)})"
            )
        if "deep_audit" in eng:
            da_info = eng.get("deep_audit") or {}
            tb_i = da_info.get("trust_boundary_review") or {}
            lp_i = da_info.get("live_proxy_fuzz") or {}
            cf_i = da_info.get("coverage_fuzz") or {}
            print(
                f"    Deep Repo Audit     : {da_info.get('status', 'completed')} "
                f"(trust_files={tb_i.get('files_reviewed', 0)}, tb_findings={tb_i.get('findings_count', 0)}, "
                f"proxy={lp_i.get('status', 'disabled')}, fuzz_targets={len(cf_i.get('targets_scanned') or [])})"
            )
        print(f"    Combined SARIF      : {res['report_files'].get('combined_sarif')}")
        if res["report_files"].get("exported_sarif"):
            print(f"    Exported SARIF      : {res['report_files'].get('exported_sarif')}")
        if res["report_files"].get("poc_index_md"):
            print(f"    PoC Triage Index    : {res['report_files'].get('poc_index_md')}")
        print(f"    Combined JSON       : {res['report_files'].get('combined_json')}")
        if res["report_files"].get("cbom_cdx_json"):
            print(f"    CycloneDX 1.6 CBOM  : {res['report_files'].get('cbom_cdx_json')}")
        if res["report_files"].get("combined_csv"):
            print(f"    Combined CSV        : {res['report_files'].get('combined_csv')}")
        if res["report_files"].get("advisories"):
            print(f"    GHSA Advisories     : {len(res['report_files']['advisories'])} written")
        print(f"{'='*75}\n")
        render_poe_summary(
            poe_bd,
            coverage=cov,
            chains=chains_for_render or chaining.get("chains") or [],
            traces=traces_for_render,
            plain=bool(getattr(args, "plain", False)),
        )
        if bool(getattr(args, "swarm_board", False)):
            try:
                from engine.swarm_cli_board import (
                    create_all_scan_board,
                    enable_windows_console_vt,
                    update_all_board_from_result,
                )

                eff_plain = bool(getattr(args, "plain", False))
                if not eff_plain and not as_json:
                    enable_windows_console_vt(configure_utf8=True)
                target_disp_board = str(res.get("target_path") or host or repo or ".")
                cli_board = create_all_scan_board(
                    target_disp_board,
                    task_id=all_task_id,
                    plain=eff_plain,
                    json_mode=as_json,
                    emoji=getattr(args, "board_emoji", None),
                    width=max(60, int(getattr(args, "board_width", 100) or 100)),
                )
                update_all_board_from_result(cli_board, res)
                print(cli_board.render(plain=eff_plain, width=max(60, int(getattr(args, "board_width", 100) or 100))))
            except Exception:
                pass
    finally:
        db.close()

def _resolve_live_http_target(args: Any) -> Tuple[str, int, bool, str]:
    """Resolves `(clean_host, port, use_tls, target_url)` from CLI args and validates target."""
    from urllib.parse import urlparse
    from engine.safe_network_validator import parse_host_and_port, validate_and_authorize_target

    explicit_url = getattr(args, "kitesurf_url", None)
    authorized = bool(getattr(args, "authorized", False))
    if explicit_url:
        parsed = urlparse(str(explicit_url).strip())
        if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
            raise ValueError(f"Target URL must be a valid http:// or https:// URL: {explicit_url!r}")
        clean_host, resolved_port, resolved_tls = parse_host_and_port(
            str(explicit_url).strip(),
            default_port=443 if parsed.scheme.lower() == "https" else 80,
            use_tls=(parsed.scheme.lower() == "https"),
        )
        ok, reason = validate_and_authorize_target(clean_host, authorized=authorized)
        if not ok:
            raise PermissionError(f"Target authorization error for {explicit_url}: {reason}")
        return clean_host, resolved_port, resolved_tls, str(explicit_url).strip()

    raw_host = getattr(args, "host", None) or getattr(args, "target", None) or "127.0.0.1"
    raw_port = getattr(args, "port", None)
    explicit_dests = getattr(args, "_explicit_cli_dests", set()) or set()
    raw_tls = getattr(args, "tls", None)
    if "port" in explicit_dests and raw_port is not None:
        eff_port = int(raw_port)
    elif "://" in str(raw_host):
        eff_port = None
    elif raw_port is not None and int(raw_port) != 5006:
        eff_port = int(raw_port)
    else:
        eff_port = 443 if raw_tls else 80

    clean_host, resolved_port, resolved_tls = parse_host_and_port(
        raw_host,
        default_port=eff_port,
        use_tls=bool(raw_tls) if raw_tls is not None else None,
    )
    ok, reason = validate_and_authorize_target(clean_host, authorized=authorized)
    if not ok:
        raise PermissionError(f"Target authorization error for {raw_host}: {reason}")
    fmt_host = f"[{clean_host}]" if ":" in clean_host and not clean_host.startswith("[") else clean_host
    target_url = f"{'https' if resolved_tls else 'http'}://{fmt_host}:{resolved_port}/"
    return clean_host, resolved_port, resolved_tls, target_url


def _discover_same_origin_urls(html_text: str, base_url: str, max_urls: int = 12) -> List[str]:
    """Extracts unique same-origin `<script src>` / `<a href>` / `<link href>` URLs."""
    import re as _re
    from urllib.parse import urljoin, urlparse

    if not html_text:
        return []
    base_p = urlparse(base_url)
    base_origin = ((base_p.scheme or "").lower(), (base_p.netloc or "").lower())
    out: List[str] = []
    seen = {base_url}
    for m_ref in _re.findall(r"""(?:src|href)\s*=\s*["']([^"']+)["']""", html_text, _re.IGNORECASE):
        raw_ref = m_ref.strip()
        if not raw_ref or raw_ref.startswith(("javascript:", "data:", "mailto:", "#")):
            continue
        joined = urljoin(base_url, raw_ref)
        jp = urlparse(joined)
        if ((jp.scheme or "").lower(), (jp.netloc or "").lower()) != base_origin:
            continue
        clean_u = jp._replace(fragment="").geturl()
        if clean_u not in seen:
            seen.add(clean_u)
            out.append(clean_u)
            if len(out) >= max_urls:
                break
    return out


def cmd_kitesurf(args: Any) -> Dict[str, Any]:
    """Runs stateless JS-rendered crawl & HAR capture via Kitesurf CDP + optional HAR Threat Hunt."""
    from datetime import datetime, timezone
    from engine.cli_render import render_json, render_kv_panel, render_table
    from engine.kitesurf_cdp import KitesurfClient, KitesurfConfig, resolve_cdp_url

    as_json = bool(getattr(args, "as_json", False))
    plain = bool(getattr(args, "plain", False))
    err_stream = sys.stderr if as_json else sys.stdout
    output_dir = str(getattr(args, "output_dir", None) or "reports")
    authorized = bool(getattr(args, "authorized", False))

    try:
        clean_host, _, _, target_url = _resolve_live_http_target(args)
    except (PermissionError, ValueError) as exc:
        print(f"[!] Kitesurf target error: {exc}", file=err_stream)
        sys.exit(1)

    cdp_url = resolve_cdp_url(getattr(args, "kitesurf_cdp", None))
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S_%f")
    capture_har = bool(getattr(args, "capture_har", False) or getattr(args, "har_out", None) or not getattr(args, "no_har_hunt", False))
    har_out_path = getattr(args, "har_out", None) or (
        str(Path(output_dir) / "har" / f"kitesurf_capture_{ts}.har") if capture_har else None
    )

    cfg = KitesurfConfig(
        cdp_url=cdp_url or None,
        auth_token=getattr(args, "kitesurf_token", None),
        authorized=authorized,
        capture_har=capture_har,
        har_output_path=har_out_path,
    )

    try:
        crawl_res = KitesurfClient(cfg).crawl(target_url)
    except (PermissionError, ValueError) as exc:
        print(f"[!] Kitesurf CDP rejected: {exc}", file=err_stream)
        sys.exit(1)

    hunt_res: Optional[Dict[str, Any]] = None
    if (
        crawl_res.status == "completed"
        and not bool(getattr(args, "no_har_hunt", False))
        and (crawl_res.har_path or crawl_res.har_dict)
    ):
        from engine.har_threat_hunter import HarThreatHunter

        eff_scan_profile, eff_program_meta, eff_policy_text = _resolve_cli_scan_profile(args)
        db = _resolve_db_cls()(getattr(args, "db", "terminator.db"))
        try:
            hunter = HarThreatHunter(
                db=db,
                reports_dir=output_dir,
                scan_profile=eff_scan_profile,
                program_meta=eff_program_meta,
                policy_text=eff_policy_text,
                enable_rea=not bool(getattr(args, "no_rea", False)),
                enable_llm=bool(getattr(args, "har_llm", False)),
            )
            with (contextlib.redirect_stdout(sys.stderr) if as_json else contextlib.nullcontext()):
                if crawl_res.har_path and os.path.isfile(crawl_res.har_path):
                    hunt_res = hunter.analyze_har(crawl_res.har_path, write_reports=True)
                elif crawl_res.har_dict is not None:
                    hunt_res = hunter.analyze_har_dict(crawl_res.har_dict, source_label=target_url, write_reports=True)
        finally:
            db.close()

    payload: Dict[str, Any] = {
        "status": crawl_res.status,
        "crawl": crawl_res.to_dict(),
        "har_path": crawl_res.har_path,
        "entries_captured": crawl_res.entries_captured,
        "local_browser_launched": crawl_res.local_browser_launched,
        "har_threat_hunt": hunt_res,
    }
    from engine.scan_accuracy_gate import validate_tool_output_with_formal_papers

    payload = validate_tool_output_with_formal_papers(
        payload,
        reports_dir=Path(str(output_dir)),
        tool_name="kitesurf_cdp",
    )
    if isinstance(hunt_res, dict) and hunt_res.get("formal_papers_audit"):
        payload["formal_papers_audit"] = hunt_res["formal_papers_audit"]
        payload["axiom_dependencies"] = list(hunt_res.get("axiom_dependencies") or payload.get("axiom_dependencies") or [])
    if as_json:
        render_json(payload)
        return payload

    render_kv_panel(
        "RFCHunt Kitesurf Stateless CDP Crawl",
        {
            "Status": crawl_res.status,
            "CDP Endpoint": crawl_res.cdp_endpoint or "not configured",
            "Target URL": crawl_res.target_url,
            "Final URL": crawl_res.final_url or "-",
            "Title": crawl_res.title or "-",
            "Local Browser Launched": crawl_res.local_browser_launched,
            "HAR Path": crawl_res.har_path or "-",
            "Entries Captured": crawl_res.entries_captured,
            "HAR Findings": (hunt_res or {}).get("total_findings", 0) if hunt_res else 0,
            "Error": crawl_res.error or "-",
        },
        plain=plain,
    )
    if hunt_res and hunt_res.get("findings"):
        rows = [
            [f.get("severity", ""), f.get("rule_id", ""), f.get("epistemic_status", ""), str(f.get("title", ""))[:70]]
            for f in hunt_res["findings"][:25]
        ]
        render_table("HAR Threat Hunt Findings", ["Severity", "Rule ID", "Epistemic", "Title"], rows, plain=plain)
    return payload


def cmd_har_hunt(args: Any) -> Dict[str, Any]:
    """Threat-hunts a supplied HAR 1.2 archive through RFCHunt detectors, Module 21 REA & optional LLM."""
    from engine.cli_render import render_json, render_kv_panel, render_table
    from engine.har_threat_hunter import HarThreatHunter

    as_json = bool(getattr(args, "as_json", False))
    plain = bool(getattr(args, "plain", False))
    err_stream = sys.stderr if as_json else sys.stdout
    output_dir = str(getattr(args, "output_dir", None) or "reports")
    har_file = (
        getattr(args, "har_path", None)
        or getattr(args, "import_har", None)
        or getattr(args, "path", None)
        or getattr(args, "target_arg", None)
    )
    if not har_file:
        print("[!] Specify a HAR 1.2 file with --har <path>.", file=err_stream)
        sys.exit(1)

    eff_scan_profile, eff_program_meta, eff_policy_text = _resolve_cli_scan_profile(args)
    db = _resolve_db_cls()(getattr(args, "db", "terminator.db"))
    try:
        hunter = HarThreatHunter(
            db=db,
            reports_dir=output_dir,
            scan_profile=eff_scan_profile,
            program_meta=eff_program_meta,
            policy_text=eff_policy_text,
            enable_rea=not bool(getattr(args, "no_rea", False)),
            enable_llm=bool(getattr(args, "har_llm", False)),
        )
        with (contextlib.redirect_stdout(sys.stderr) if as_json else contextlib.nullcontext()):
            res = hunter.analyze_har(har_file, write_reports=True)
    except (FileNotFoundError, PermissionError, ValueError) as exc:
        print(f"[!] HAR Threat Hunt error: {exc}", file=err_stream)
        sys.exit(1)
    finally:
        db.close()

    if as_json:
        render_json(res)
        return res

    acct = res.get("accounting_proof") or {}
    rfiles = res.get("report_files") or {}
    render_kv_panel(
        "RFCHunt HAR 1.2 Threat Hunter",
        {
            "HAR Source": res.get("source", str(har_file)),
            "Entries Analyzed": res.get("entries_analyzed", 0),
            "Total Findings": res.get("total_findings", 0),
            "Deterministic / REA / LLM": f"{res.get('deterministic_findings_count', 0)} / {res.get('rea_findings_count', 0)} / {res.get('llm_findings_count', 0)}",
            "Scan Profile": f"{res.get('scan_profile', eff_scan_profile)} (dropped={acct.get('dropped_count', 0)})",
            "JSON Report": rfiles.get("json", "-"),
            "SARIF Report": rfiles.get("sarif", "-"),
        },
        plain=plain,
    )
    if res.get("findings"):
        rows = [
            [f.get("severity", ""), f.get("rule_id", ""), f.get("epistemic_status", ""), str(f.get("title", ""))[:70]]
            for f in res["findings"][:30]
        ]
        render_table("HAR Threat Findings", ["Severity", "Rule ID", "Epistemic", "Title"], rows, plain=plain)
    return res


def cmd_proxy_har_capture(args: Any) -> Dict[str, Any]:
    """Case B live HTTP target `--proxy` capture + HAR Threat Hunter (single-recorder guarantee)."""
    from datetime import datetime, timezone
    import httpx
    from engine.artex_bridge import ArtexProxyConfig, TrafficCaptureSession
    from engine.cli_render import render_json, render_kv_panel, render_table
    from engine.deep_repo_audit import parse_proxy_target
    from engine.dual_graph_engine import NoiseGovernor
    from engine.execution_policy import ActionType, ExecutionPolicy, ScannerTask, StructuredIntentProposal
    from engine.har_capture import write_har_file
    from engine.har_threat_hunter import HarThreatHunter
    from engine.kitesurf_cdp import crawl_with_kitesurf, resolve_cdp_url
    from engine.local_mitm_proxy import LocalRecordingMITMProxy
    from engine.safe_network_validator import is_explicit_loopback_host

    as_json = bool(getattr(args, "as_json", False))
    plain = bool(getattr(args, "plain", False))
    err_stream = sys.stderr if as_json else sys.stdout
    output_dir = str(getattr(args, "output_dir", None) or "reports")
    authorized = bool(getattr(args, "authorized", False))

    try:
        proxy_spec = str(getattr(args, "proxy_target", None) or "auto").strip()
        if proxy_spec.lower() in ("none", "off", "disabled", "false"):
            return {"status": "proxy_disabled", "proxy": None}
        p_host, p_port, p_cmd, p_auto = parse_proxy_target(
            proxy_spec,
            default_host=str(getattr(args, "proxy_host", "127.0.0.1") or "127.0.0.1"),
        )
        if p_cmd:
            raise ValueError(
                "Live-target `--proxy` HAR capture accepts bare `--proxy`, `<port>`, or `<loopback_host>:<port>`; use `--repo` for `--proxy-cmd`."
            )
        clean_host, resolved_port, resolved_tls, target_url = _resolve_live_http_target(args)
        ExecutionPolicy.get_instance().validate_intent(
            StructuredIntentProposal(
                task=ScannerTask.HAR_HUNTER,
                action_type=ActionType.NETWORK_SOCKET,
                target_host=clean_host,
                target_port=resolved_port,
                http_method="GET",
                rationale="Live HTTP target proxy HAR capture",
            )
        )
    except (PermissionError, ValueError) as exc:
        print(f"[!] Live proxy HAR capture rejected: {exc}", file=err_stream)
        sys.exit(1)

    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S_%f")
    har_out_path = str(
        getattr(args, "har_out", None)
        or (Path(output_dir) / "har" / f"proxy_capture_{ts}.har")
    )
    eff_auth = bool(authorized or is_explicit_loopback_host(clean_host))
    eff_scan_profile, eff_program_meta, eff_policy_text = _resolve_cli_scan_profile(args)
    kitesurf_cdp = resolve_cdp_url(getattr(args, "kitesurf_cdp", None))

    db = _resolve_db_cls()(getattr(args, "db", "terminator.db"))
    proxy_url_used = ""
    kitesurf_info: Optional[Dict[str, Any]] = None
    entries_captured = 0
    try:
        session = TrafficCaptureSession(
            db=db,
            task_id=str(getattr(args, "task_id", None) or "PROXY-HAR-CAPTURE"),
        )
        governor = NoiseGovernor(profile=getattr(args, "noise_profile", None))

        if p_auto or p_port is None or int(p_port) == 0:
            # Embedded LocalRecordingMITMProxy is the SOLE recorder (zero double-recording)
            proxy = LocalRecordingMITMProxy(
                host="127.0.0.1",
                port=0,
                db=db,
                task_id=session.task_id,
                traffic_session=session,
                noise_governor=governor,
                authorized=eff_auth,
                har_output_path=har_out_path,
            )
            proxy.start()
            proxy_url_used = proxy.proxy_url
            used_kitesurf_har = False
            try:
                if kitesurf_cdp:
                    ks_res = crawl_with_kitesurf(
                        target_url,
                        cdp_url=kitesurf_cdp,
                        auth_token=getattr(args, "kitesurf_token", None),
                        authorized=eff_auth,
                        capture_har=True,
                        har_output_path=None,
                    )
                    kitesurf_info = ks_res.to_dict()
                    if ks_res.status == "completed" and ks_res.har_dict and ks_res.entries_captured > 0:
                        write_har_file(ks_res.har_dict, har_out_path)
                        entries_captured = int(ks_res.entries_captured)
                        used_kitesurf_har = True

                if not used_kitesurf_har:
                    with httpx.Client(
                        proxy=proxy.proxy_url,
                        verify=proxy.ca_cert_path if resolved_tls else True,
                        trust_env=False,
                        timeout=10.0,
                        follow_redirects=False,
                    ) as client:
                        root_resp = client.get(target_url)
                        ct = str(root_resp.headers.get("content-type") or "").lower()
                        if "html" in ct and root_resp.text:
                            for sub_u in _discover_same_origin_urls(root_resp.text, target_url):
                                try:
                                    client.get(sub_u)
                                except Exception:
                                    pass
            finally:
                if used_kitesurf_har:
                    proxy.har_output_path = None
                proxy.stop()

            if not used_kitesurf_har:
                entries_captured = len(session.list_exchanges())
        else:
            # External running loopback proxy: TrafficCaptureSession is the SOLE recorder
            fmt_p = f"[{p_host}]" if ":" in p_host and not p_host.startswith("[") else p_host
            proxy_url_used = f"http://{fmt_p}:{int(p_port)}"
            session.proxy_config = ArtexProxyConfig(
                proxy_url=proxy_url_used,
                ca_cert_path=getattr(args, "artex_ca_cert", None),
                authorized=True,
                enabled=True,
            )
            if kitesurf_cdp:
                ks_res = crawl_with_kitesurf(
                    target_url,
                    cdp_url=kitesurf_cdp,
                    auth_token=getattr(args, "kitesurf_token", None),
                    authorized=eff_auth,
                    capture_har=True,
                    har_output_path=None,
                )
                kitesurf_info = ks_res.to_dict()
            root_ex = session.send_and_capture("GET", target_url, authorized=eff_auth, timeout=10.0)
            body_txt = root_ex.decoded_response_text() if root_ex else ""
            if body_txt:
                for sub_u in _discover_same_origin_urls(body_txt, target_url):
                    try:
                        session.send_and_capture("GET", sub_u, authorized=eff_auth, timeout=10.0)
                    except Exception:
                        pass
            session.export_har(har_out_path, page_url=target_url, page_title="RFCHunt Proxy HAR Capture")
            entries_captured = len(session.list_exchanges())

        hunt_res: Optional[Dict[str, Any]] = None
        if Path(har_out_path).is_file() and not bool(getattr(args, "no_har_hunt", False)):
            hunter = HarThreatHunter(
                db=db,
                reports_dir=output_dir,
                scan_profile=eff_scan_profile,
                program_meta=eff_program_meta,
                policy_text=eff_policy_text,
                enable_rea=not bool(getattr(args, "no_rea", False)),
                enable_llm=bool(getattr(args, "har_llm", False)),
            )
            with (contextlib.redirect_stdout(sys.stderr) if as_json else contextlib.nullcontext()):
                hunt_res = hunter.analyze_har(har_out_path, write_reports=True)
    finally:
        db.close()

    payload: Dict[str, Any] = {
        "status": "completed",
        "mode": "proxy_har_capture",
        "target": target_url,
        "proxy_url": proxy_url_used,
        "har_path": str(har_out_path),
        "entries_captured": int(entries_captured),
        "kitesurf": kitesurf_info,
        "har_threat_hunt": hunt_res,
    }
    from engine.scan_accuracy_gate import validate_tool_output_with_formal_papers

    payload = validate_tool_output_with_formal_papers(
        payload,
        reports_dir=Path(str(output_dir)),
        tool_name="proxy_har_capture",
    )
    if isinstance(hunt_res, dict) and hunt_res.get("formal_papers_audit"):
        payload["formal_papers_audit"] = hunt_res["formal_papers_audit"]
        payload["axiom_dependencies"] = list(hunt_res.get("axiom_dependencies") or payload.get("axiom_dependencies") or [])
    if as_json:
        render_json(payload)
        return payload

    acct = (hunt_res or {}).get("accounting_proof") or {}
    rfiles = (hunt_res or {}).get("report_files") or {}
    render_kv_panel(
        "RFCHunt Live Proxy HAR Capture & Threat Hunt",
        {
            "Target URL": target_url,
            "Proxy URL": proxy_url_used,
            "HAR File": str(har_out_path),
            "Entries Captured": entries_captured,
            "HAR Findings": (hunt_res or {}).get("total_findings", 0) if hunt_res else 0,
            "Dropped Findings": acct.get("dropped_count", 0),
            "JSON Report": rfiles.get("json", "-"),
            "SARIF Report": rfiles.get("sarif", "-"),
        },
        plain=plain,
    )
    if hunt_res and hunt_res.get("findings"):
        rows = [
            [f.get("severity", ""), f.get("rule_id", ""), f.get("epistemic_status", ""), str(f.get("title", ""))[:70]]
            for f in hunt_res["findings"][:30]
        ]
        render_table("HAR Threat Findings", ["Severity", "Rule ID", "Epistemic", "Title"], rows, plain=plain)
    return payload


def _resolve_cli_workspace_root(args) -> Optional[Path]:
    ws_raw = (
        getattr(args, "workspace_root", None)
        or getattr(args, "repo", None)
        or getattr(args, "path", None)
    )
    if ws_raw is None:
        return None
    ws_str = os.fspath(ws_raw) if isinstance(ws_raw, os.PathLike) else str(ws_raw)
    if not ws_str.strip():
        return None
    from engine.execution_policy import (
        _is_drive_relative_or_colon_unsafe,
        _is_unc_path,
        _validate_canonical_path_syntax,
    )

    if ws_str != ws_str.strip() or any(ord(ch) < 32 or ord(ch) == 127 for ch in ws_str):
        raise PermissionError("Unsafe CLI workspace_root rejected (whitespace or control characters).")
    if _is_unc_path(ws_str) or _is_drive_relative_or_colon_unsafe(ws_str):
        raise PermissionError("Unsafe CLI workspace_root rejected (UNC, NT-device, or drive-relative/ADS path).")
    err = _validate_canonical_path_syntax(ws_str, allow_trailing_slash=True)
    if err is not None and ws_str != ".":
        raise PermissionError(f"Unsafe CLI workspace_root rejected: {err}")
    resolved = Path(ws_str).resolve(strict=False)
    if resolved.exists() and resolved.is_file():
        return resolved.parent
    return resolved


def _validate_cli_output_dir(
    raw_out_dir: Any,
    *,
    explicit_ws_root: Optional[Path] = None,
    inferred_ws_root: Optional[Path] = None,
    label: str = "output_dir",
) -> Path:
    """
    Validates CLI `--output-dir` against canonical syntax, sensitive host directories,
    symlinks / NTFS junctions / reparse ancestors, and `workspace_root` confinement:
    - When `--workspace-root` is explicitly set (`explicit_ws_root`), strictly confines output
      inside `explicit_ws_root` (no `%TEMP%` fallthrough).
    - Otherwise allows paths inside `inferred_ws_root`, strict `%TEMP%` subdirectories,
      `.pytest_temp` (under pytest), or `ExecutionPolicy.ALLOWED_WRITE_SUBDIRS`.
    """
    import tempfile as _tempfile
    from engine.execution_policy import (
        ExecutionPolicy,
        _is_drive_relative_or_colon_unsafe,
        _is_unc_path,
        _validate_canonical_path_syntax,
    )
    from engine.pe_magika_classifier import _reject_reparse_ancestors

    raw_s = os.fspath(raw_out_dir) if isinstance(raw_out_dir, os.PathLike) else raw_out_dir
    if not isinstance(raw_s, str) or not raw_s.strip():
        raise ValueError(f"Unsafe {label} rejected: empty path")
    if raw_s != raw_s.strip() or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_s):
        raise PermissionError(f"Unsafe {label} rejected (whitespace or control characters).")
    if _is_unc_path(raw_s) or _is_drive_relative_or_colon_unsafe(raw_s):
        raise PermissionError(f"Unsafe {label} rejected (UNC, NT-device, or drive-relative/ADS path).")
    syn_err = _validate_canonical_path_syntax(raw_s, allow_trailing_slash=True)
    if syn_err is not None and raw_s != ".":
        raise PermissionError(f"Unsafe {label} rejected: {syn_err}")

    def _reject_sensitive(cand_raw: str, cand_res: Optional[str]) -> None:
        sensitive_markers = (
            "/.ssh",
            "/.aws",
            "/.gnupg",
            "/.kube",
            "/etc/passwd",
            "/etc/shadow",
            "/windows/system32",
            "/windows/syswow64",
            "/windows/temp",
        )
        cands: List[str] = [cand_raw]
        if cand_raw.startswith("~"):
            try:
                exp = os.path.expanduser(cand_raw)
                cands.extend([exp, str(Path(exp).resolve(strict=False))])
            except Exception:
                pass
        if cand_res:
            cands.append(cand_res)
        for c in cands:
            c_low = c.replace("\\", "/").lower().rstrip("/") or "/"
            if (
                any(
                    c_low == m or c_low.startswith(m + "/") or c_low.endswith(m) or (m + "/" in c_low)
                    for m in sensitive_markers
                )
                or re.match(r"^[a-z]:/windows(?:/|$)", c_low)
                or re.match(r"^[a-z]:/(?:system32|syswow64)(?:/|$)", c_low)
            ):
                raise PermissionError(f"Unsafe {label} rejected: sensitive host path '{raw_out_dir}' is forbidden.")

    _reject_sensitive(raw_s, None)

    pol = ExecutionPolicy.get_instance()
    if explicit_ws_root is not None:
        ok_ws, detail_ws = pol.validate_file_path(
            raw_s,
            workspace_root=explicit_ws_root,
            allow_directory=True,
            allow_nonexistent=True,
        )
        if not ok_ws:
            raise PermissionError(
                f"Unsafe {label} rejected outside --workspace-root '{explicit_ws_root}': {detail_ws}"
            )
        _reject_sensitive(raw_s, detail_ws)
        return Path(detail_ws)

    if inferred_ws_root is not None:
        ok_inf, detail_inf = pol.validate_file_path(
            raw_s,
            workspace_root=inferred_ws_root,
            allow_directory=True,
            allow_nonexistent=True,
        )
        if ok_inf:
            _reject_sensitive(raw_s, detail_inf)
            return Path(detail_inf)

    _reject_reparse_ancestors(raw_s, label=label)
    resolved_out = Path(raw_s).resolve(strict=False)
    _reject_sensitive(raw_s, str(resolved_out))

    out_cmp = Path(os.path.normcase(str(resolved_out)))
    temp_root = Path(os.path.normcase(str(Path(_tempfile.gettempdir()).resolve(strict=False))))
    if out_cmp != temp_root and out_cmp.is_relative_to(temp_root):
        return resolved_out

    rfchunt_root = Path(__file__).resolve().parent
    if os.environ.get("PYTEST_CURRENT_TEST"):
        pt_root = Path(os.path.normcase(str((rfchunt_root.parent / ".pytest_temp").resolve(strict=False))))
        if out_cmp != pt_root and out_cmp.is_relative_to(pt_root):
            return resolved_out

    for allowed_sub in ExecutionPolicy.ALLOWED_WRITE_SUBDIRS:
        allowed_dir = Path(os.path.normcase(str((rfchunt_root / allowed_sub).resolve(strict=False))))
        if out_cmp == allowed_dir or out_cmp.is_relative_to(allowed_dir):
            return resolved_out

    raise PermissionError(
        f"Unsafe {label} rejected outside workspace_root and designated report/temp directories: '{raw_out_dir}'"
    )


def _validate_export_sarif_path(
    export_sarif_arg: Any,
    *,
    reports_dir: str | Path,
    workspace_root: Optional[Path] = None,
) -> Path:
    """
    Validates `--export-sarif` (both relative and absolute paths) against canonical path syntax,
    reparse/junction/symlink escapes, sensitive host paths, and confinement within `reports_dir`
    or `workspace_root`.
    """
    from engine.execution_policy import (
        ExecutionPolicy,
        _is_drive_relative_or_colon_unsafe,
        _is_unc_path,
        _validate_canonical_path_syntax,
    )

    raw_s = os.fspath(export_sarif_arg) if isinstance(export_sarif_arg, os.PathLike) else export_sarif_arg
    if not isinstance(raw_s, str) or not raw_s.strip():
        raise ValueError("--export-sarif path must be a non-empty string.")
    if raw_s != raw_s.strip() or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_s):
        raise PermissionError("Unsafe --export-sarif path rejected (whitespace or control characters).")
    if _is_unc_path(raw_s) or _is_drive_relative_or_colon_unsafe(raw_s):
        raise PermissionError("Unsafe --export-sarif path rejected (UNC, NT-device, or drive-relative/ADS path).")
    syn_err = _validate_canonical_path_syntax(raw_s, allow_trailing_slash=False)
    if syn_err is not None:
        raise PermissionError(f"Unsafe --export-sarif path rejected: {syn_err}")

    candidates: List[str] = [raw_s]
    if raw_s.startswith("~"):
        try:
            exp = os.path.expanduser(raw_s)
            candidates.extend([exp, str(Path(exp).resolve(strict=False))])
        except Exception:
            pass
    sensitive_markers = (
        "/.ssh",
        "/.aws",
        "/.gnupg",
        "/.kube",
        "/etc/passwd",
        "/etc/shadow",
        "/windows/system32",
        "/windows/syswow64",
        "/windows/temp",
    )
    for cand in candidates:
        cand_low = cand.replace("\\", "/").lower().rstrip("/") or "/"
        if any(
            cand_low == m or cand_low.startswith(m + "/") or cand_low.endswith(m) or (m + "/" in cand_low)
            for m in sensitive_markers
        ) or re.match(r"^[a-z]:/windows(?:/|$)", cand_low) or re.match(r"^[a-z]:/(?:system32|syswow64)(?:/|$)", cand_low):
            raise PermissionError(f"Unsafe --export-sarif path rejected: sensitive host path '{export_sarif_arg}' is forbidden.")

    out_dir_resolved = Path(str(reports_dir)).resolve(strict=False)
    pol = ExecutionPolicy.get_instance()
    sarif_req = Path(raw_s)
    if not sarif_req.is_absolute():
        ok_out, detail_out = pol.validate_file_path(
            raw_s,
            workspace_root=out_dir_resolved,
            allow_directory=False,
            allow_nonexistent=True,
        )
        if not ok_out:
            raise PermissionError(f"--export-sarif path escapes output directory: {export_sarif_arg} ({detail_out})")
        return Path(detail_out)

    ok_out, detail_out = pol.validate_file_path(
        raw_s,
        workspace_root=out_dir_resolved,
        allow_directory=False,
        allow_nonexistent=True,
    )
    if ok_out:
        return Path(detail_out)

    if workspace_root is not None:
        ok_ws, detail_ws = pol.validate_file_path(
            raw_s,
            workspace_root=workspace_root,
            allow_directory=False,
            allow_nonexistent=True,
        )
        if ok_ws:
            return Path(detail_ws)

    raise PermissionError(
        f"--export-sarif absolute path escapes --output-dir and --workspace-root: {export_sarif_arg}"
    )


def cmd_pe_audit(args: Any) -> Dict[str, Any]:
    """
    Standalone PE & .NET Code Integrity Anomaly Auditor (`pe-audit` / `--pe-audit`):
    runs Magika hybrid PE classification, CVE-2026-108398, UMCI/SEC_COMMIT flat memory
    fallback heuristics, defensive YARA rules, and optional KB5127694 / VirtualBox 7.2.18+
    host patch auditing with strict workspace_root confinement.
    """
    from engine.execution_policy import ExecutionPolicy, _validate_canonical_path_syntax
    from engine.pe_magika_classifier import audit_pe_dotnet_target

    as_json = bool(getattr(args, "as_json", False))
    if getattr(args, "dry_run", False):
        return cmd_dry_run_plan(args, active_mode="pe-audit", raw_argv=[])

    target_path = (
        getattr(args, "path", None)
        or getattr(args, "repo", None)
        or getattr(args, "target_arg", None)
        or "."
    )
    explicit_ws_arg = getattr(args, "workspace_root", None)
    explicit_ws_root: Optional[Path] = None
    try:
        ws_root = _resolve_cli_workspace_root(args)
        if explicit_ws_arg is not None and str(explicit_ws_arg).strip():
            explicit_ws_root = ws_root
        pol = ExecutionPolicy.get_instance()
        if ws_root is not None:
            ok_tp, detail_tp = pol.validate_file_path(
                target_path,
                workspace_root=ws_root,
                allow_directory=True,
                allow_nonexistent=True,
            )
            if not ok_tp:
                raise PermissionError(f"Unsafe target_path rejected outside workspace_root: {detail_tp}")
            resolved_target = detail_tp
        else:
            err = _validate_canonical_path_syntax(str(target_path), allow_trailing_slash=True)
            if err is not None and str(target_path) != ".":
                raise PermissionError(f"Unsafe target_path rejected: {err}")
            resolved_target = str(Path(str(target_path)).resolve(strict=False))

        out_dir_raw = getattr(args, "output_dir", None)
        validated_out_dir: Optional[Path] = None
        if out_dir_raw:
            validated_out_dir = _validate_cli_output_dir(
                out_dir_raw,
                explicit_ws_root=explicit_ws_root,
                inferred_ws_root=ws_root,
                label="PE/.NET audit output_dir",
            )
    except (PermissionError, ValueError) as exc:
        print(f"[!] PE/.NET audit path error: {exc}", file=(sys.stderr if as_json else sys.stdout))
        sys.exit(1)

    raw_host_audit = getattr(args, "pe_include_host_audit", None)
    include_host = True if raw_host_audit is None else bool(raw_host_audit)
    include_yara = bool(getattr(args, "pe_include_yara", True))

    try:
        result = audit_pe_dotnet_target(
            resolved_target,
            include_host_audit=include_host,
            include_yara=include_yara,
            workspace_root=ws_root,
        )
    except (PermissionError, ValueError) as exc:
        print(f"[!] PE/.NET audit path error: {exc}", file=(sys.stderr if as_json else sys.stdout))
        sys.exit(1)

    if validated_out_dir is not None:
        try:
            validated_out_dir.mkdir(parents=True, exist_ok=True)
            report_file = validated_out_dir / "pe_dotnet_audit.json"
            with open(report_file, "w", encoding="utf-8") as fh:
                import json as _json
                _json.dump(result, fh, indent=2)
            result["report_path"] = str(report_file)
        except (PermissionError, ValueError, OSError) as exc:
            print(f"[!] PE/.NET audit output_dir error: {exc}", file=(sys.stderr if as_json else sys.stdout))
            sys.exit(1)

    if as_json:
        from engine.cli_render import render_json
        render_json(result)
        return result

    print("\n" + "=" * 78)
    print("  RFCHUNT PE & .NET CODE INTEGRITY ANOMALY AUDITOR (--pe-audit)")
    print("=" * 78)
    print(f"  Status              : {result.get('status')}")
    print(f"  Target Path         : {result.get('target_path')}")
    print(f"  Files Scanned       : {result.get('files_scanned', 0)} (PE={result.get('pe_files_found', 0)}, .NET={result.get('dotnet_assemblies_found', 0)})")
    print(f"  CVE-2026-108398     : {result.get('cve_2026_108398_count', 0)}")
    print(f"  UMCI/SEC_COMMIT     : {result.get('umci_fallback_risk_count', 0)}")
    print(f"  Masqueraded Files   : {result.get('masqueraded_files_count', 0)}")
    print(f"  YARA Matches        : {result.get('yara_matches_count', 0)}")
    print(f"  Total Findings      : {result.get('total_findings', 0)} {result.get('severity_counts', {})}")
    if result.get("report_path"):
        print(f"  Report JSON         : {result.get('report_path')}")
    print("=" * 78 + "\n")
    return result


def build_autonomous_hunt_argv(args, raw_argv: Optional[List[str]] = None) -> List[str]:
    """
    Translates unified `rfc_hunt_swarm.py --hunt ...` arguments into `hunt.py` argv,
    bridging repeatable `--target`/`--hunt-target` and `--repo`/`--hunt-repo` flags
    and forwarding `--model` / `--out` only when explicitly passed by the caller.
    """
    tokens = list(raw_argv) if raw_argv is not None else []
    explicit_dests = getattr(args, "_explicit_cli_dests", set())

    targets: List[str] = []
    repos: List[str] = []

    def _add_target(val: str) -> None:
        v = str(val or "").strip()
        if v and v not in targets:
            targets.append(v)

    def _add_repo_or_target(val: str) -> None:
        v = str(val or "").strip()
        if not v:
            return
        if os.path.isdir(v) or v in (".", "..") or v.startswith(("./", "../", ".\\", "..\\")):
            _add_target(v)
        elif v not in repos:
            repos.append(v)

    if tokens:
        i = 0
        while i < len(tokens):
            tok = tokens[i]
            if tok in ("--target", "--hunt-target", "--folder", "--dir", "--raptor-target", "--path") and i + 1 < len(tokens):
                _add_target(tokens[i + 1])
                i += 2
            elif tok.startswith(("--target=", "--hunt-target=", "--folder=", "--dir=", "--raptor-target=", "--path=")):
                _add_target(tok.split("=", 1)[1])
                i += 1
            elif tok in ("--repo", "--hunt-repo") and i + 1 < len(tokens):
                _add_repo_or_target(tokens[i + 1])
                i += 2
            elif tok.startswith(("--repo=", "--hunt-repo=")):
                _add_repo_or_target(tok.split("=", 1)[1])
                i += 1
            else:
                i += 1
    else:
        for t in getattr(args, "hunt_targets", None) or []:
            _add_target(t)
        if "host" in explicit_dests and getattr(args, "host", None):
            _add_target(str(args.host))
        for r in getattr(args, "hunt_repos", None) or []:
            _add_repo_or_target(r)
        if getattr(args, "repo", None):
            _add_repo_or_target(str(args.repo))
        if getattr(args, "raptor_target", None):
            _add_target(str(args.raptor_target))

    for t in getattr(args, "hunt_targets", None) or []:
        _add_target(t)
    for r in getattr(args, "hunt_repos", None) or []:
        _add_repo_or_target(r)
    if getattr(args, "path", None) and os.path.isdir(str(args.path)):
        _add_target(str(args.path))
    if getattr(args, "target_arg", None):
        _t_pos = str(args.target_arg).strip()
        if _t_pos and _t_pos not in ALL_MODES:
            _add_repo_or_target(_t_pos)

    hunt_argv: List[str] = []
    for t in targets:
        hunt_argv.extend(["--target", t])
    for r in repos:
        hunt_argv.extend(["--repo", r])
    if getattr(args, "clone_unlocked", False):
        hunt_argv.append("--clone-unlocked")
    if getattr(args, "no_clone_unlocked", False):
        hunt_argv.append("--no-clone-unlocked")
    if getattr(args, "auto_replenish", False):
        hunt_argv.append("--auto-replenish")
    if getattr(args, "no_auto_replenish", False):
        hunt_argv.append("--no-auto-replenish")
    if getattr(args, "auto_replenish_max", None) is not None and int(args.auto_replenish_max) != 2:
        hunt_argv.extend(["--auto-replenish-max", str(max(1, min(6, int(args.auto_replenish_max))))])
    if getattr(args, "isolate_cycle_process", False):
        hunt_argv.append("--isolate-cycle-process")
    if getattr(args, "no_isolate_cycle_process", False):
        hunt_argv.append("--no-isolate-cycle-process")
    if getattr(args, "force_qa_rescan", False):
        hunt_argv.append("--force-qa-rescan")
    _clone_specs = list(getattr(args, "clone_specs", None) or [])
    if _clone_specs:
        from engine.repo_cloner import split_clone_specs

        _c_unlk, _c_expl = split_clone_specs(_clone_specs)
        if _c_unlk and "--clone-unlocked" not in hunt_argv:
            hunt_argv.append("--clone-unlocked")
        for _cs in _c_expl:
            hunt_argv.extend(["--clone", _cs])

    prog_val = str(getattr(args, "program", "") or "").strip()
    h1_prog_val = str(getattr(args, "hackerone_program", "") or "").strip()
    if prog_val and prog_val != "generic":
        eff_prog = prog_val
    elif h1_prog_val:
        eff_prog = h1_prog_val
    else:
        eff_prog = prog_val or "generic"
    hunt_argv.extend(["--program", eff_prog])

    if getattr(args, "watchlist", None):
        hunt_argv.extend(["--watchlist", str(args.watchlist)])
    if getattr(args, "eligibility_db", None):
        hunt_argv.extend(["--eligibility-db", str(args.eligibility_db)])
    if getattr(args, "sync_public_directory", False):
        hunt_argv.append("--sync-public-directory")
    if getattr(args, "min_efficiency", None) is not None:
        hunt_argv.extend(["--min-efficiency", str(float(args.min_efficiency))])
    if getattr(args, "portfolio_capacity", None) is not None:
        hunt_argv.extend(["--portfolio-capacity", str(max(1, int(args.portfolio_capacity)))])
    if getattr(args, "max_repos", None) is not None:
        hunt_argv.extend(["--max-repos", str(max(1, int(args.max_repos)))])
    if getattr(args, "interval_minutes", None) is not None:
        hunt_argv.extend(["--interval-minutes", str(float(args.interval_minutes))])
    if getattr(args, "max_cycles", None) and int(args.max_cycles) > 0:
        hunt_argv.extend(["--max-cycles", str(int(args.max_cycles))])
    if getattr(args, "hunt_once", False):
        hunt_argv.append("--once")
    if getattr(args, "hunt_url", None):
        hunt_argv.extend(["--hunt-url", str(args.hunt_url)])
    if getattr(args, "browser_hunt", False):
        hunt_argv.append("--browser-hunt")
    if getattr(args, "no_browser_hunt", False):
        hunt_argv.append("--no-browser-hunt")
    if getattr(args, "browser_profile", None):
        hunt_argv.extend(["--browser-profile", str(args.browser_profile)])
    if getattr(args, "cdp_url", None):
        hunt_argv.extend(["--cdp-url", str(args.cdp_url)])
    if getattr(args, "login_timeout", None) is not None and float(args.login_timeout) != 300.0:
        hunt_argv.extend(["--login-timeout", str(float(args.login_timeout))])
    if getattr(args, "probe_report_id", None) is not None and int(args.probe_report_id) != 4243972:
        hunt_argv.extend(["--probe-report-id", str(int(args.probe_report_id))])
    if getattr(args, "enable_swarm", False) or getattr(args, "autohunt_swarm", False):
        hunt_argv.append("--swarm")
    if getattr(args, "swarm_workers", None) is not None:
        hunt_argv.extend(["--swarm-workers", str(max(1, int(args.swarm_workers)))])
    if getattr(args, "dedup_db", None):
        hunt_argv.extend(["--dedup-db", str(args.dedup_db)])
    if getattr(args, "force_rescan", False):
        hunt_argv.append("--force-rescan")
    if getattr(args, "no_stage_drafts", False):
        hunt_argv.append("--no-stage-drafts")
    if getattr(args, "stage_drafts_api", False):
        hunt_argv.append("--stage-drafts-api")
    if getattr(args, "har_path", None):
        hunt_argv.extend(["--har", str(args.har_path)])
    if getattr(args, "har_watch_dir", None):
        hunt_argv.extend(["--har-dir", str(args.har_watch_dir)])
    if getattr(args, "headless_only", False):
        hunt_argv.append("--headless-only")
    if getattr(args, "embedded", False):
        hunt_argv.append("--embedded")
    if getattr(args, "no_llm", False):
        hunt_argv.append("--no-llm")
    if getattr(args, "allow_blocked", False):
        hunt_argv.append("--allow-blocked")
    if getattr(args, "dry_run", False):
        hunt_argv.append("--dry-run")
    if getattr(args, "as_json", False):
        hunt_argv.append("--json")
    if getattr(args, "install_schedule", False):
        hunt_argv.append("--install-schedule")
    if getattr(args, "uninstall_schedule", False):
        hunt_argv.append("--uninstall-schedule")
    if getattr(args, "run_now", False):
        hunt_argv.append("--run-now")
    if getattr(args, "task_name", None):
        hunt_argv.extend(["--task-name", str(args.task_name)])

    # Forward --model only when explicitly provided so hunt.py's dynamic RAM-gated abliterated selector runs by default
    model_explicit = any(t == "--model" or t.startswith("--model=") for t in tokens)
    raw_model = getattr(args, "model", None)
    if (model_explicit or (not tokens and raw_model and raw_model != "hf.co/OBLITERATUS/Gemma-4-12B-OBLITERATED:Q4_K_M")) and raw_model:
        hunt_argv.extend(["--model", str(raw_model)])

    # Forward --out / --output-dir only when explicitly provided so hunt.py preserves default out/autonomous_hunt
    out_explicit = any(t == "--out" or t.startswith("--out=") for t in tokens)
    outdir_explicit = any(t == "--output-dir" or t.startswith("--output-dir=") for t in tokens)
    if out_explicit and getattr(args, "out", None):
        hunt_argv.extend(["--out", str(args.out)])
    elif outdir_explicit and getattr(args, "output_dir", None):
        hunt_argv.extend(["--out", str(args.output_dir)])
    elif not tokens and getattr(args, "out", None) and str(args.out) != "reports":
        hunt_argv.extend(["--out", str(args.out)])

    return hunt_argv


def cmd_autonomous_hunt(args, raw_argv: Optional[List[str]] = None) -> int:
    """Master CLI handler for `rfc_hunt_swarm.py --hunt` delegating to the turnkey autonomous hunter (`hunt.py`)."""
    import hunt as _turnkey_hunt

    hunt_argv = build_autonomous_hunt_argv(args, raw_argv=raw_argv)
    return int(_turnkey_hunt.main(hunt_argv))


def cmd_fast_ooda(args) -> int:
    """
    Runs the 3-Stage Parallel OODA Funnel directly from `rfc_hunt_swarm.py --fast-ooda`:
      Stage 1 (CPU / ms, zero LLM): deterministic static/formal checks via SQLite WAL Blackboard
      Stage 2 (ACDSO Pareto AutoML, <1s): multi-objective Pareto + anomaly ranking
      Stage 3 (Abliterated Consensus + HITL): VRAM-gated specialist panel behind OllamaConcurrencyGuard
    """
    import json as _ooda_json
    from engine.ensemble_orchestrator import EnsembleOrchestrator
    from engine.program_eligibility_db import ProgramEligibilityDB

    target_str = str(
        getattr(args, "repo", None)
        or getattr(args, "path", None)
        or getattr(args, "target_arg", None)
        or "."
    )
    as_json = bool(getattr(args, "as_json", False))
    embedded = bool(getattr(args, "embedded", False))
    no_llm = bool(getattr(args, "no_llm", False))
    cpu_workers_arg = getattr(args, "cpu_workers", None)
    bb_db = str(getattr(args, "blackboard_db", None) or "reports/ensemble_hunt/blackboard.sqlite3")
    raw_out = getattr(args, "out", None)
    out_dir = str(raw_out if (raw_out and str(raw_out) != "reports") else (getattr(args, "output_dir", None) or "out/fast_ooda"))
    program = str(getattr(args, "program", "generic") or "generic")
    raw_model = getattr(args, "model", None)
    eff_model = None if raw_model == "hf.co/OBLITERATUS/Gemma-4-12B-OBLITERATED:Q4_K_M" else raw_model

    orch = EnsembleOrchestrator(
        program=program,
        embedded=embedded,
        model=eff_model,
        enable_llm_verify=(not no_llm and not embedded),
        max_workers=(max(1, int(cpu_workers_arg)) if cpu_workers_arg else 4),
    )
    elig_db_raw = getattr(args, "eligibility_db", None) or os.environ.get("RFCHUNT_ELIGIBILITY_DB")
    elig_db = (
        ProgramEligibilityDB(str(elig_db_raw).strip())
        if elig_db_raw and str(elig_db_raw).strip()
        else None
    )
    _ctx = contextlib.redirect_stdout(sys.stderr) if as_json else contextlib.nullcontext()
    with _ctx:
        res = orch.run_fast_parallel_ooda(
            target_str,
            program=program,
            blackboard_db=bb_db,
            max_cpu_workers=cpu_workers_arg,
            resume=bool(getattr(args, "resume", False)),
            signal_score=float(getattr(args, "signal_score", 0.0) or 0.0),
            eligibility_db=elig_db,
            out_dir=out_dir,
            trigger_browser=False,
        )
    from engine.sqlite_utils import atomic_write_json

    out_p = Path(out_dir)
    out_p.mkdir(parents=True, exist_ok=True)
    atomic_write_json(out_p / "fast_ooda_report.json", res, indent=2, default=str)
    if as_json:
        print(_ooda_json.dumps(res, indent=2, default=str))
    else:
        s1 = res.get("stage1") if isinstance(res.get("stage1"), dict) else {}
        s2 = res.get("stage2") if isinstance(res.get("stage2"), dict) else {}
        print(
            f"[+] 3-Stage Parallel OODA complete ({res.get('status', 'completed')}): "
            f"stage1_prod={s1.get('production_count', 0)}, noise_dropped={s1.get('noise_dropped', 0)}, "
            f"stage2_selected={len(s2.get('selected') or [])}, clusters={len(res.get('clusters') or [])} -> {out_dir}"
        )
    return 0


def _resolve_local_folder_arg(args: Any) -> str:
    return str(
        getattr(args, "folder", None)
        or getattr(args, "repo", None)
        or getattr(args, "raptor_target", None)
        or getattr(args, "path", None)
        or getattr(args, "target_arg", None)
        or "."
    )


def _resolve_money_tools_from_args(args: Any) -> Optional[List[str]]:
    selected: List[str] = []
    if getattr(args, "zap_proxy", None):
        selected.append("owasp_zap")
    if getattr(args, "enable_interactsh", False):
        selected.append("interactsh_client")
    if getattr(args, "enable_h2_race", False):
        selected.append("h2_single_packet")
    if getattr(args, "enable_mobile_frida", False):
        selected.append("mobile_frida_guard")
    if getattr(args, "enable_dom_xss", False):
        selected.append("headless_dom_postmessage")
    return selected or None


def cmd_semantic_audit(args: Any) -> Dict[str, Any]:
    """Run M1 generalized multi-language semantic & trust-boundary detectors on `--folder`."""
    from engine.cli_render import render_json, render_kv_panel
    from engine.semantic_boundary_detectors import scan_repository_semantic_boundaries

    as_json = bool(getattr(args, "as_json", False))
    plain = bool(getattr(args, "plain", False))
    folder = _resolve_local_folder_arg(args)
    if not os.path.exists(folder):
        err = {"status": "error", "error": f"Target folder does not exist: {folder}"}
        if as_json:
            render_json(err)
            return err
        print(f"[!] Target folder does not exist: {folder}")
        sys.exit(1)

    eff_profile, _, _ = _resolve_cli_scan_profile(args)
    res = scan_repository_semantic_boundaries(folder, scan_profile=eff_profile)
    res.setdefault("scan_profile", eff_profile)
    res.setdefault("target_path", str(Path(folder).resolve(strict=False)))
    if as_json:
        render_json(res)
        return res
    render_kv_panel(
        "RFCHunt M1 Semantic & Trust-Boundary Audit (--semantic-audit)",
        {
            "Target Folder": res.get("target_path", folder),
            "Scan Profile": eff_profile,
            "Files Scanned": res.get("files_scanned", 0),
            "Findings": res.get("findings_count", len(res.get("findings") or [])),
        },
        plain=plain,
    )
    return res


def cmd_js_delta(args: Any) -> Dict[str, Any]:
    """Run M4 JS bundle beautifier, endpoint extractor & AST diff monitor on `--folder`."""
    from engine.cli_render import render_json, render_kv_panel
    from engine.ml_diff_and_recon_ranker import JSBundleDeltaMonitor

    as_json = bool(getattr(args, "as_json", False))
    plain = bool(getattr(args, "plain", False))
    folder = _resolve_local_folder_arg(args)
    root = Path(folder).resolve(strict=False)
    if not root.exists():
        err = {"status": "error", "error": f"Target folder does not exist: {folder}"}
        if as_json:
            render_json(err)
            return err
        print(f"[!] Target folder does not exist: {folder}")
        sys.exit(1)

    skip_dirs = {".git", "node_modules", "vendor", "dist", "build", ".venv", "venv", "__pycache__"}
    bundles: List[Dict[str, str]] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in skip_dirs and not d.startswith(".")]
        for fn in filenames:
            low = fn.lower()
            if low.endswith((".js", ".mjs")):
                fp = Path(dirpath) / fn
                try:
                    if fp.stat().st_size <= 512_000:
                        bundles.append(
                            {
                                "url": str(fp.relative_to(root)),
                                "content": fp.read_text(encoding="utf-8", errors="replace"),
                            }
                        )
                except OSError:
                    continue
                if len(bundles) >= 40:
                    break
        if len(bundles) >= 40:
            break

    out_dir = Path(str(getattr(args, "output_dir", None) or "reports"))
    out_dir.mkdir(parents=True, exist_ok=True)
    mon = JSBundleDeltaMonitor(db_path=str(out_dir / "js_bundle_delta.db"))
    res = mon.observe_bundles(bundles, program_handle=root.name) if (bundles and hasattr(mon, "observe_bundles")) else {"status": "no_js_bundles", "findings": []}
    res.setdefault("target_path", str(root))
    res.setdefault("bundles_checked", len(bundles))
    if as_json:
        render_json(res)
        return res
    render_kv_panel(
        "RFCHunt M4 JS Bundle Delta Monitor (--js-delta)",
        {
            "Target Folder": str(root),
            "Bundles Checked": len(bundles),
            "Findings": len(res.get("findings") or []),
        },
        plain=plain,
    )
    return res


def cmd_authz_diff(args: Any) -> Dict[str, Any]:
    """Run M4 Two-Account BOLA/IDOR differential replay & HAR authorization audit."""
    from engine.cli_render import render_json, render_kv_panel
    from engine.h2_live_authz import TwoAccountAuthzDiffer, resolve_auth_profiles_from_cli
    from engine.safe_network_validator import parse_host_and_port, validate_and_authorize_target

    as_json = bool(getattr(args, "as_json", False))
    plain = bool(getattr(args, "plain", False))
    eff_profile, _, _ = _resolve_cli_scan_profile(args)
    har_file = getattr(args, "har_path", None) or getattr(args, "import_har", None)
    host_arg = getattr(args, "host", None)
    authorized_arg = bool(getattr(args, "authorized", False))

    clean_host = "localhost"
    port_val = 443
    use_tls = True
    if host_arg:
        clean_host, port_val, use_tls = parse_host_and_port(
            str(host_arg),
            default_port=getattr(args, "port", None) or 443,
            use_tls=getattr(args, "tls", None),
        )
        ok_auth, reason = validate_and_authorize_target(clean_host, authorized=authorized_arg)
        if not ok_auth:
            err = {"status": "blocked_authorization", "error": reason, "target": clean_host}
            if as_json:
                render_json(err)
            else:
                print(f"[!] Target authorization error for {host_arg}: {reason}")
            sys.exit(1)

    auth_prof_raw = getattr(args, "auth_profile", None)
    auth_profiles = resolve_auth_profiles_from_cli(auth_prof_raw) if auth_prof_raw else None
    differ = TwoAccountAuthzDiffer(
        host=clean_host,
        port=port_val,
        use_tls=use_tls,
        auth_profiles=auth_profiles,
        authorized=bool(host_arg and authorized_arg),
    )
    if har_file and Path(str(har_file)).is_file():
        res = differ.analyze_har_and_replay(
            str(har_file),
            allow_live_replay=bool(host_arg and authorized_arg),
            scan_profile=eff_profile,
        )
    elif host_arg and authorized_arg:
        res = differ.run_differential_audit()
    else:
        res = {
            "status": "skipped:no_har_or_authorized_host",
            "findings": [],
            "scan_profile": eff_profile,
        }
    if as_json:
        render_json(res)
        return res
    render_kv_panel(
        "RFCHunt M4 Two-Account BOLA/IDOR Diff (--authz-diff)",
        {
            "Host": host_arg or "(offline HAR)",
            "HAR File": har_file or "-",
            "Scan Profile": eff_profile,
            "Status": res.get("status", "completed"),
            "Findings": len(res.get("findings") or []),
        },
        plain=plain,
    )
    return res


def cmd_graphql_audit(args: Any) -> Dict[str, Any]:
    """Run M4 GraphQL & OpenAPI schema authorization auditor on `--folder`."""
    from engine.api_jwt_sdjwt_auditor import audit_graphql_schema
    from engine.cli_render import render_json, render_kv_panel

    as_json = bool(getattr(args, "as_json", False))
    plain = bool(getattr(args, "plain", False))
    folder = _resolve_local_folder_arg(args)
    root = Path(folder).resolve(strict=False)
    if not root.exists():
        err = {"status": "error", "error": f"Target folder does not exist: {folder}"}
        if as_json:
            render_json(err)
            return err
        print(f"[!] Target folder does not exist: {folder}")
        sys.exit(1)

    skip_dirs = {".git", "node_modules", "vendor", "dist", "build", ".venv", "venv", "__pycache__"}
    findings: List[Dict[str, Any]] = []
    schemas_checked = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in skip_dirs and not d.startswith(".")]
        for fn in filenames:
            low = fn.lower()
            if low.endswith((".graphql", ".gql")) or (
                ("openapi" in low or "swagger" in low) and low.endswith((".json", ".yaml", ".yml"))
            ):
                fp = Path(dirpath) / fn
                schemas_checked += 1
                try:
                    raw = fp.read_text(encoding="utf-8", errors="replace")
                    out = audit_graphql_schema(raw, file_path=str(fp))
                    if isinstance(out, list):
                        findings.extend(out)
                except OSError:
                    continue
                if schemas_checked >= 60:
                    break
        if schemas_checked >= 60:
            break

    res = {
        "status": "completed",
        "target_path": str(root),
        "schemas_checked": schemas_checked,
        "findings_count": len(findings),
        "findings": findings,
    }
    if as_json:
        render_json(res)
        return res
    render_kv_panel(
        "RFCHunt M4 GraphQL/OpenAPI Schema Audit (--graphql-audit)",
        {
            "Target Folder": str(root),
            "Schemas Checked": schemas_checked,
            "Findings": len(findings),
        },
        plain=plain,
    )
    return res


def cmd_money_toolkit(args: Any) -> Dict[str, Any]:
    """Run M7 8-tool money-making bug bounty toolkit + OWASP ZAP on authorized `--host`."""
    from engine.cli_render import render_json, render_kv_panel
    from engine.money_toolkit_wrappers import run_money_toolkit
    from engine.safe_network_validator import parse_host_and_port, validate_and_authorize_target

    as_json = bool(getattr(args, "as_json", False))
    plain = bool(getattr(args, "plain", False))
    host_arg = getattr(args, "host", None)
    authorized_arg = bool(getattr(args, "authorized", False))
    eff_profile, _, _ = _resolve_cli_scan_profile(args)
    out_dir = Path(str(getattr(args, "output_dir", None) or "reports")) / "money_toolkit"

    if not host_arg:
        res = {
            "status": "skipped:no_live_target",
            "findings": [],
            "scan_profile": eff_profile,
        }
        if as_json:
            render_json(res)
            return res
        render_kv_panel(
            "RFCHunt M7 Money-Making Toolkit (--money-toolkit)",
            {"Status": "skipped:no_live_target (pass --host <url> --authorized)"},
            plain=plain,
        )
        return res

    clean_host, _, _ = parse_host_and_port(
        str(host_arg),
        default_port=getattr(args, "port", None) or 443,
        use_tls=getattr(args, "tls", None),
    )
    ok_auth, reason = validate_and_authorize_target(clean_host, authorized=authorized_arg)
    if not ok_auth or not authorized_arg:
        err = {
            "status": "skipped:authorization_required",
            "error": reason or "--authorized is required for live money-toolkit probes",
            "target": clean_host,
        }
        if as_json:
            render_json(err)
        else:
            print(f"[!] Authorization required for --money-toolkit on {host_arg}: {err['error']}")
        sys.exit(1)

    res = run_money_toolkit(
        target=str(host_arg),
        tools=_resolve_money_tools_from_args(args),
        authorized=True,
        scan_profile=eff_profile,
        out_dir=out_dir,
        zap_approach="daemon" if getattr(args, "zap_proxy", None) else "autorun",
        zap_intensity=str(getattr(args, "zap_intensity", "intense") or "intense"),
    )
    if as_json:
        render_json(res)
        return res
    render_kv_panel(
        "RFCHunt M7 Money-Making Toolkit (--money-toolkit)",
        {
            "Target": str(host_arg),
            "ZAP Intensity": str(getattr(args, "zap_intensity", "intense") or "intense"),
            "Scan Profile": eff_profile,
            "Status": res.get("status", "completed"),
            "Findings": len(res.get("findings") or []),
        },
        plain=plain,
    )
    return res


register_cli_commands({
    name: globals()[name]
    for name in ['cmd_aiscan', 'cmd_all', 'cmd_artex', 'cmd_artex_loop', 'cmd_authz_diff', 'cmd_call_graph_slice', 'cmd_deep_audit', 'cmd_ensemble', 'cmd_formal', 'cmd_fuzz_bridge', 'cmd_graphql_audit', 'cmd_har_hunt', 'cmd_js_delta', 'cmd_kitesurf', 'cmd_autonomous_hunt', 'cmd_fast_ooda', 'cmd_mantis', 'cmd_money_toolkit', 'cmd_pe_audit', 'cmd_poc', 'cmd_poe_verify', 'cmd_pqc_cbom', 'cmd_prompt_smuggle', 'cmd_proxy_har_capture', 'cmd_raptor', 'cmd_replicator_harness', 'cmd_replicator_shield', 'cmd_sandbox_invariants', 'cmd_semantic_audit', 'cmd_stride', 'cmd_verify_evidence']
})

__all__ = ['_run_all_aixcc_extensions', 'cmd_aiscan', 'cmd_all', 'cmd_artex', 'cmd_artex_loop', 'cmd_authz_diff', 'cmd_call_graph_slice', 'cmd_deep_audit', 'cmd_ensemble', 'cmd_formal', 'cmd_fuzz_bridge', 'cmd_graphql_audit', 'cmd_har_hunt', 'cmd_js_delta', 'cmd_kitesurf', 'cmd_autonomous_hunt', 'cmd_fast_ooda', 'cmd_mantis', 'cmd_money_toolkit', 'cmd_pe_audit', 'cmd_poc', 'cmd_poe_verify', 'cmd_pqc_cbom', 'cmd_prompt_smuggle', 'cmd_proxy_har_capture', 'cmd_raptor', 'cmd_replicator_harness', 'cmd_replicator_shield', 'cmd_sandbox_invariants', 'cmd_semantic_audit', 'cmd_stride', 'cmd_verify_evidence']
