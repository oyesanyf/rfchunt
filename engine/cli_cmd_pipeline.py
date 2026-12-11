"""
RFCHunt Protocol Pipeline, Ledger, Harness², Dream-RSI & Caldera CLI Handlers (`engine/cli_cmd_pipeline.py`)
============================================================================================================

Extracted protocol pipeline and ARTEX ledger handlers (`harness2`, `scanner`, `proxy`,
`chains`, `traces`, `coverage`, `retest`, `export_advisory`, `archive`, `rea`, `fetch`,
`chunk`, `generate`, `permute`, `evaluate`, `weaponize`, `cascade`, `lab`, `auto`,
`hunt`, `ruler`, `dream`, `caldera`).
"""

from __future__ import annotations

import contextlib
import os
from pathlib import Path
import sys
import time
from typing import Any, Dict, List

from cascade import DiscoveryCascade
from engine.cli_common import (
    _configure_cli_hygiene,
    _dispatch_cmd,
    _resolve_db_cls,
    parse_targets,
    register_cli_commands,
)
from engine.dream_policy_store import DreamPolicyStore
from engine.dream_rsi_optimizer import DreamRSIOptimizer
from engine.dream_world_model import ProtocolWorldModel
from engine.harness2_engine import Harness2ProtocolEngine, RFCHUNT_SURFACE
from engine.host_containment import HostContainmentManager
from permutator import VectorPermutator
from probe_generator import ProbeGenerator
from rfc_chunker import RFCChunker
from rfc_fetcher import RFCFetcher


def cmd_harness2(args):
    """
    Executes Google Research Harness² Recursive Agent Harnessing (arXiv:2610.14224)
    in standalone protocol, local-folder security harness, or report mode.
    """
    from pathlib import Path

    from engine.cli_render import render_json
    from engine.harness2_engine import (
        RFCHUNT_AGENT_SURFACE,
        Harness2SecurityHarnessEngine,
        LeakFirewall,
    )
    from engine.safe_network_validator import validate_and_authorize_target
    from engine.scan_accuracy_gate import resolve_scan_profile

    json_mode = bool(getattr(args, "as_json", False) or getattr(args, "json", False))
    target_folder = (
        getattr(args, "harness2_target_folder", None)
        or getattr(args, "folder", None)
        or getattr(args, "repo", None)
    )

    t_host = getattr(args, "host", None) or getattr(args, "target", None) or "127.0.0.1"
    ok, reason = validate_and_authorize_target(t_host, authorized=getattr(args, "authorized", False))
    if not ok:
        if json_mode:
            render_json({"ok": False, "error": f"Target authorization error for {t_host}: {reason}"})
        else:
            print(f"[!] Target authorization error for {t_host}: {reason}")
        sys.exit(1)

    runs_root = getattr(args, "harness2_runs_dir", None) or getattr(args, "runs_dir", None) or "runs/harness2"
    t_port = getattr(args, "port", 8080) or 8080
    show_report = bool(getattr(args, "harness2_report", False) or getattr(args, "report", False))

    if target_folder is not None and not show_report:
        resolved_folder = Path(str(target_folder)).resolve()
        if not resolved_folder.is_dir():
            err_msg = f"Target folder does not exist or is not a directory: {target_folder}"
            if json_mode:
                render_json({"ok": False, "error": err_msg})
            else:
                print(f"[!] {err_msg}")
            sys.exit(1)

        raw_profile = getattr(args, "harness2_profile", None) or getattr(args, "scan_profile", None) or "general"
        eff_profile = resolve_scan_profile(raw_profile)
        k = max(1, int(getattr(args, "harness2_k", None) or getattr(args, "k", None) or 1))
        raw_h2_mode = getattr(args, "harness2_mode", None) or getattr(args, "mode", None) or "parallel"
        req_mode = raw_h2_mode if raw_h2_mode in ("parallel", "sequential", "agg", "seq", "both") else "parallel"
        modes_to_run = ["parallel", "sequential"] if req_mode == "both" else [req_mode]
        raw_domain = getattr(args, "harness2_domain", None) or getattr(args, "domain", None) or "auto"
        sec_domain = (
            f"repo_security_{eff_profile}"
            if raw_domain == "auto"
            else LeakFirewall.scrub_text(raw_domain, replacement="redacted")
        )
        folder_label = LeakFirewall.scrub_text(resolved_folder.name or "repository", replacement="redacted")
        task_id = f"SEC-{folder_label}-{eff_profile}"

        db = _resolve_db_cls()(getattr(args, "db", "terminator.db"))
        try:
            sec_engine = Harness2SecurityHarnessEngine(
                runs_root=runs_root,
                surface=RFCHUNT_AGENT_SURFACE,
                scan_profile=eff_profile,
                target_host=t_host,
                target_port=t_port,
                target_folder=str(resolved_folder),
            )
            mode_results: list[dict] = []
            for mode in modes_to_run:
                res = sec_engine.run_mode(mode=mode, task_id=task_id, k=k, domain=sec_domain)
                res_dict = res.to_dict()
                db.save_harness2_run(res_dict)
                mode_results.append(res_dict)

            if json_mode:
                primary = mode_results[0] if mode_results else {}
                render_json(
                    {
                        "ok": True,
                        "engine": "Harness2SecurityHarnessEngine",
                        "target_folder": str(resolved_folder),
                        "scan_profile": eff_profile,
                        "runs_root": str(sec_engine.runs_root),
                        "dropped_count": 0,
                        "task_id": primary.get("task_id", task_id),
                        "domain": primary.get("domain", sec_domain),
                        "mode": primary.get("mode", modes_to_run[0]),
                        "k": k,
                        "adopted_label": primary.get("adopted_label"),
                        "leak_firewall_clean": primary.get("leak_firewall_clean"),
                        "library_dir": primary.get("library_dir"),
                        "ledger": primary.get("ledger"),
                        "experience": primary.get("experience"),
                        "modes": mode_results,
                    }
                )
            else:
                print(f"\n{'='*78}")
                print("  HARNESS² SECURITY HARNESS AUDIT (GENERALIZED LOCAL REPOSITORY)")
                print(f"  Target Folder : {resolved_folder}")
                print(f"  Scan Profile  : {eff_profile}")
                print(f"{'='*78}")
                for res_dict in mode_results:
                    l_dict = res_dict.get("ledger") or {}
                    exp_dict = res_dict.get("experience") or {}
                    print(f"  [+] Task ID            : {res_dict.get('task_id')}")
                    print(f"  [+] Recursion Mode     : {res_dict.get('mode')} (k={res_dict.get('k')})")
                    print(f"  [+] Adopted Candidate  : {res_dict.get('adopted_label')} (LeakFirewall Clean: {res_dict.get('leak_firewall_clean')})")
                    print(f"  [+] Budget Verified    : {l_dict.get('budget_verified')} (R={l_dict.get('actual_rollouts')}/{l_dict.get('expected_rollouts')}, P={l_dict.get('actual_sessions')}/{l_dict.get('expected_sessions')})")
                    print(f"  [+] Cue / Lesson       : {exp_dict.get('cue')} | {exp_dict.get('lesson')}")
                    print(f"  [+] Library Dir        : {res_dict.get('library_dir')}")
                    print(f"{'='*78}\n")
        finally:
            db.close()
        return

    db = _resolve_db_cls()(getattr(args, "db", "terminator.db"))
    try:
        h2_engine = Harness2ProtocolEngine(
            runs_root=runs_root,
            target_host=t_host,
            target_port=t_port,
            db_path=getattr(args, "db", "terminator.db"),
        )

        print(f"\n{'='*78}")
        print("  GOOGLE RESEARCH HARNESS²: RECURSIVE AGENT HARNESSING FOR AN OPEN WORLD")
        print("  Citation : Xu et al., Google Research (arXiv:2610.14224, 2026)")
        print("  Repo     : https://github.com/google-research/harness2")
        print(f"{'='*78}")

        if show_report:
            runs = db.get_harness2_runs(limit=getattr(args, "limit", None) or 25)
            print(f"\n[*] HISTORICAL HARNESS² RECURSION RUNS ({len(runs)} recorded in {args.db}):")
            if not runs:
                print("    [~] No Harness² runs recorded yet. Executing a live k=1 run first...")
            else:
                print(f"  {'ID':<4} {'TASK':<10} {'DOMAIN':<28} {'MODE':<6} {'K':<3} {'R/P':<7} {'ADOPTED':<8} {'SCORE':<7}")
                print(f"  {'-'*4} {'-'*10} {'-'*28} {'-'*6} {'-'*3} {'-'*7} {'-'*8} {'-'*7}")
                for r in runs:
                    rp = f"{r['rollouts_count']}/{r['sessions_count']}"
                    print(
                        f"  {r['run_id']:<4} {r['task_id']:<10} {r['domain'][:28]:<28} "
                        f"{r['mode']:<6} {r['k_budget']:<3} {rp:<7} {r['adopted_label']:<8} {r['contrast_score']:<7.1f}"
                    )
                    print(f"       Lesson: {r['lesson']}")
                print(f"{'='*78}\n")
                return

        rfc_items = [
            r.strip().replace("RFC-", "").replace("RFC", "")
            for r in str(getattr(args, "rfc", None) or "9112").split(",")
            if r.strip()
        ]
        k = max(1, int(getattr(args, "harness2_k", None) or getattr(args, "k", None) or 1))
        raw_h2_mode = getattr(args, "harness2_mode", None) or getattr(args, "mode", None) or "parallel"
        req_mode = raw_h2_mode if raw_h2_mode in ("parallel", "sequential", "agg", "seq", "both") else "parallel"
        modes_to_run = ["parallel", "sequential"] if req_mode == "both" else [req_mode]
        domain = getattr(args, "harness2_domain", None) or getattr(args, "domain", None) or "auto"

        for rfc_clean in rfc_items:
            task_id = f"RFC{rfc_clean}"
            for mode in modes_to_run:
                print(f"  [+] Task ID                  : {task_id}")
                print(f"  [+] Recursion Mode           : {mode} ({'WIDTH: 2k INV+DOM -> k AGG' if mode in ('parallel', 'agg') else 'DEPTH: k sequential Propose-Probe-Compose rounds'})")
                print(f"  [+] Task Recursion Budget (k): {k} (Expected Rollouts R={4*k}, Improvement Stages P={3*k})")
                print(f"  [+] Editable Surface (c1..c8): {', '.join(RFCHUNT_SURFACE.always_on)} + skills/ + sub_agents/ + scripts/ + plugin/")
                print(f"  [+] Runs & Experience Dir    : {h2_engine.runs_root}")
                print(f"{'-'*78}")

                res = h2_engine.run_mode(mode=mode, task_id=task_id, k=k, domain=domain)
                res_dict = res.to_dict()
                db.save_harness2_run(res_dict)

                print("\n  [*] TASK-LEVEL PROPOSE-PROBE-COMPOSE STAGES:")
                for st in res.stages:
                    view = res.rollouts.get(st.label)
                    score_str = f"{view.behavioral_score:.1f}" if view else "N/A"
                    div_str = f"{view.parser_divergences}" if view else "0"
                    print(f"      - [{st.dim:<7}] Stage `{st.label:<10}` | Score: {score_str:<6} | Divergences: {div_str} | {st.notes}")

                print("\n  [*] BUDGET IDENTITY VERIFICATION (Ledger):")
                if res.ledger:
                    l_dict = res.ledger.to_dict()
                    print(
                        f"      - Rollouts (R = 4k) : {l_dict['actual_rollouts']}/{l_dict['expected_rollouts']} "
                        f"| Stages (P = 3k) : {l_dict['actual_sessions']}/{l_dict['expected_sessions']} "
                        f"| Verified: {l_dict['budget_verified']}"
                    )

                print("\n  [*] HARNESSING-LEVEL RECURSION (Adopted Harness & Experience Library):")
                print(f"      - Adopted Candidate : `{res.adopted_label}` (Domain: `{res.domain}`)")
                if res.similarity:
                    print(f"      - Candidate Diversity: Mean Jaccard={res.similarity['mean_jaccard_similarity']} (Diversity Index={res.similarity.get('diversity_index', 0.0)})")
                print(f"      - Cue               : {res.experience.get('cue')}")
                print(f"      - Lesson            : {res.experience.get('lesson')}")
                print(f"      - Evidence          : {res.experience.get('evidence')}")
                print(f"{'='*78}\n")
    finally:
        db.close()


def cmd_scanner(args):
    """Execute opt-in external scanners (`httpx`, `katana`, `nuclei`) into AssetGraph & DualGraph."""
    from datetime import datetime, timezone
    import secrets as _secrets
    from engine.approval_gate import ApprovalGate
    from engine.cli_render import render_json, render_kv_panel, render_table
    from engine.dual_graph_engine import DualGraphAttackEngine, NoiseGovernor
    from engine.external_scanners import (
        DEFAULT_NUCLEI_TAGS,
        ExternalScannerConfig,
        _normalize_nuclei_tags,
        run_opt_in_external_discovery,
        run_opt_in_nuclei_scan,
    )
    from engine.safe_network_validator import (
        is_explicit_loopback_host,
        parse_host_and_port,
        validate_and_authorize_target,
    )
    from engine.session_loader import load_scope_file

    raw_host = getattr(args, "host", None) or getattr(args, "target", None) or "127.0.0.1"
    raw_port = getattr(args, "port", None)
    explicit_dests = getattr(args, "_explicit_cli_dests", set())
    if "port" in explicit_dests and raw_port is not None:
        eff_default_port = int(raw_port)
    elif str(raw_host).strip().lower().startswith("http://"):
        eff_default_port = 80
    elif raw_port is not None:
        eff_default_port = int(raw_port)
    else:
        eff_default_port = 443
    raw_tls = getattr(args, "tls", None)
    authorized = bool(getattr(args, "authorized", False))
    as_json = bool(getattr(args, "as_json", False))
    plain = bool(getattr(args, "plain", False))
    err_stream = sys.stderr if as_json else sys.stdout

    try:
        clean_host, resolved_port, resolved_tls = parse_host_and_port(
            raw_host,
            default_port=eff_default_port,
            use_tls=bool(raw_tls) if raw_tls is not None else None,
        )
        ok, reason = validate_and_authorize_target(clean_host, authorized=authorized)
        if not ok:
            raise PermissionError(reason)
    except (PermissionError, ValueError) as exc:
        print(f"[!] Target authorization error for {raw_host}: {exc}", file=err_stream)
        sys.exit(1)

    scanner_isolation = getattr(args, "scanner_isolation", "host") or "host"
    if scanner_isolation not in ("host", "docker"):
        print(
            f"[!] Unsupported --scanner-isolation value: {scanner_isolation!r}. Expected 'host' or 'docker'.",
            file=err_stream,
        )
        sys.exit(1)

    raw_tags = getattr(args, "nuclei_tags", None)
    try:
        norm_tags = _normalize_nuclei_tags(raw_tags) if raw_tags is not None else DEFAULT_NUCLEI_TAGS
    except (ValueError, PermissionError) as exc:
        print(f"[!] Invalid --nuclei-tags: {exc}", file=err_stream)
        sys.exit(1)

    enable_all = bool(getattr(args, "enable_external_scanners", False)) and not bool(getattr(args, "no_external_scanners", False))
    hx = getattr(args, "httpx_scan", None)
    kt = getattr(args, "katana_scan", None)
    nc = getattr(args, "nuclei_scan", None)
    any_enabled = enable_all or bool(hx) or bool(kt) or bool(nc)

    fmt_host = f"[{clean_host}]" if ":" in clean_host and not clean_host.startswith("[") else clean_host
    target_url = f"{'https' if resolved_tls else 'http'}://{fmt_host}:{resolved_port}"

    if not any_enabled:
        disabled_payload = {
            "status": "disabled",
            "ok": False,
            "scans_run": 0,
            "target": target_url,
            "execution_mode": scanner_isolation,
            "discovery": {"status": "disabled", "ok": False, "endpoints": [], "ai_sinks": []},
            "nuclei": {"status": "disabled", "ok": False, "findings": [], "total_findings": 0},
        }
        if as_json:
            render_json(disabled_payload)
        else:
            render_kv_panel(
                "External Scanners (Opt-In Disabled)",
                {
                    "Status": "disabled (pass --enable-external-scanners or --httpx-scan/--katana-scan/--nuclei-scan)",
                    "Target": target_url,
                    "Isolation": scanner_isolation,
                    "Scans Run": 0,
                },
                plain=plain,
            )
        return

    if hx is None and kt is None and nc is None:
        run_httpx = run_katana = run_nuclei = True
    else:
        run_httpx = bool(hx) if hx is not None else enable_all
        run_katana = bool(kt) if kt is not None else enable_all
        run_nuclei = bool(nc) if nc is not None else enable_all

    try:
        hygiene_cfg, _ = _configure_cli_hygiene(args)
        cfg = ExternalScannerConfig(
            enabled=True,
            execution_mode=scanner_isolation,
            docker_image=getattr(args, "docker_image", None),
            docker_network=getattr(args, "docker_network", None),
            nuclei_tags=norm_tags,
            custom_headers=list(hygiene_cfg.headers),
            user_agent=hygiene_cfg.user_agent,
            max_rps=float(getattr(args, "max_rps", 0.0) or 0.0),
        )
    except (ValueError, PermissionError) as exc:
        print(f"[!] Invalid external scanner configuration: {exc}", file=err_stream)
        sys.exit(1)

    reports_dir = getattr(args, "output_dir", None) or "reports"
    noise_profile = getattr(args, "artex_noise_profile", None)
    approval_mode = getattr(args, "approval_mode", "policy") or "policy"
    approval_rules = getattr(args, "approval_rules", None)
    scope_file = getattr(args, "scope_file", None)
    shared_task_id = f"SCAN-TASK-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}-{_secrets.token_hex(3)}"
    eff_auth = bool(authorized or is_explicit_loopback_host(clean_host))

    db = _resolve_db_cls()(getattr(args, "db", "terminator.db"))
    try:
        gate = (
            ApprovalGate.from_rules_file(approval_rules, mode=approval_mode, db=db, task_id=shared_task_id)
            if approval_rules
            else ApprovalGate(mode=approval_mode, db=db, task_id=shared_task_id)
        )
        noise_gov = NoiseGovernor(profile=noise_profile)
        loaded_scope = load_scope_file(scope_file) if scope_file else {"allow_hosts": [], "deny_hosts": [], "deny_routes": []}
        scope_hosts_set = set(loaded_scope.get("allow_hosts") or []) or None

        engine = DualGraphAttackEngine(
            db=db,
            reports_dir=reports_dir,
            task_id=shared_task_id,
            scope_hosts=scope_hosts_set,
            noise_profile=noise_profile,
            approval_gate=gate,
        )
        for deny_h in loaded_scope.get("deny_hosts") or []:
            engine.asset_graph.deny_hosts.add(str(deny_h).lower())
        for deny_r in loaded_scope.get("deny_routes") or []:
            engine.asset_graph.deny_routes.append(str(deny_r))

        discovery_res: Dict[str, Any] = {
            "status": "disabled",
            "ok": False,
            "endpoints": [],
            "ai_sinks": [],
            "js_endpoints": [],
            "technologies": [],
            "assets_added": 0,
        }
        nuclei_res: Dict[str, Any] = {
            "status": "disabled",
            "ok": False,
            "tags": list(norm_tags),
            "findings": [],
            "total_findings": 0,
            "findings_ingested": 0,
        }

        _stdout_ctx = contextlib.redirect_stdout(sys.stderr) if as_json else contextlib.nullcontext()
        with _stdout_ctx:
            from engine.external_scanners import resolve_external_scanner_tool_configs
            discovery_cfg, nuclei_cfg = resolve_external_scanner_tool_configs(
                cfg,
                run_httpx=run_httpx,
                run_katana=run_katana,
                run_nuclei=run_nuclei,
            )
            if run_httpx or run_katana:
                discovery_res = run_opt_in_external_discovery(
                    target_url,
                    config=discovery_cfg,
                    asset_graph=engine.asset_graph,
                    authorized=eff_auth,
                    approval_gate=gate,
                    noise_governor=noise_gov,
                    run_httpx=run_httpx,
                    run_katana=run_katana,
                )
            if run_nuclei:
                nuclei_res = run_opt_in_nuclei_scan(
                    target_url,
                    config=nuclei_cfg,
                    dual_graph_engine=engine,
                    authorized=eff_auth,
                    approval_gate=gate,
                    noise_governor=noise_gov,
                )

        scans_run = int(bool(run_httpx)) + int(bool(run_katana)) + int(bool(run_nuclei))
        payload = {
            "status": "completed",
            "ok": bool(discovery_res.get("ok") or nuclei_res.get("ok")),
            "scans_run": scans_run,
            "task_id": shared_task_id,
            "target": target_url,
            "execution_mode": scanner_isolation,
            "discovery": discovery_res,
            "nuclei": nuclei_res,
            "endpoints": list(discovery_res.get("endpoints") or []),
            "ai_sinks": list(discovery_res.get("ai_sinks") or []),
            "findings": list(nuclei_res.get("findings") or []),
        }
        from engine.scan_accuracy_gate import validate_tool_output_with_formal_papers

        payload = validate_tool_output_with_formal_papers(
            payload,
            tool_name="external_scanners",
        )
    except (PermissionError, ValueError) as exc:
        print(f"[!] External scanner execution rejected: {exc}", file=err_stream)
        sys.exit(1)
    finally:
        db.close()

    if as_json:
        render_json(payload)
        return

    render_kv_panel(
        "External Scanners Summary",
        {
            "Task ID": shared_task_id,
            "Target": target_url,
            "Isolation": scanner_isolation,
            "Scans Run": scans_run,
            "Endpoints": len(payload["endpoints"]),
            "AI Sinks": len(payload["ai_sinks"]),
            "Nuclei Findings": len(payload["findings"]),
        },
        plain=plain,
    )
    rows: List[List[Any]] = []
    for ep in payload["endpoints"]:
        rows.append(["endpoint", ep, "AssetGraph"])
    for nf in payload["findings"]:
        if isinstance(nf, dict):
            rows.append([nf.get("severity", "INFO"), nf.get("rule_id", ""), nf.get("file_path", "")])
    render_table("Discovered Surface & Findings", ["Kind/Severity", "Item", "Target"], rows, plain=plain)


def cmd_proxy(args):
    """Start the embedded pure-CLI recording HTTP/HTTPS MITM proxy (Pillar 2)."""
    from datetime import datetime, timezone
    from pathlib import Path as _Path
    import time as _time
    from engine.artex_bridge import TrafficCaptureSession
    from engine.cli_render import render_json, render_kv_panel
    from engine.dual_graph_engine import NoiseGovernor
    from engine.local_mitm_proxy import LocalRecordingMITMProxy, RewriteRule

    rewrite_rules = []
    for raw_rule in (getattr(args, "rewrite_rule", None) or []):
        if ":" in raw_rule and "=" in raw_rule:
            rname, rest = raw_rule.split(":", 1)
            hname, hval = rest.split("=", 1)
            rewrite_rules.append(
                RewriteRule(rule_id=rname.strip(), phase="request", header_name=hname.strip(), header_value=hval.strip())
            )
        elif "=" in raw_rule:
            hname, hval = raw_rule.split("=", 1)
            rewrite_rules.append(
                RewriteRule(rule_id=f"set_{hname.strip()}", phase="request", header_name=hname.strip(), header_value=hval.strip())
            )

    as_json = bool(getattr(args, "as_json", False))
    plain = bool(getattr(args, "plain", False))
    duration = getattr(args, "duration", None)
    finite_duration = duration is not None and float(duration) >= 0
    output_dir = str(getattr(args, "output_dir", None) or "reports")
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S_%f")
    har_out_path = str(
        getattr(args, "har_out", None)
        or (_Path(output_dir) / "har" / f"proxy_capture_{ts}.har")
    )

    db = _resolve_db_cls()(getattr(args, "db", "terminator.db"))
    try:
        session = TrafficCaptureSession(db=db, task_id=getattr(args, "task_id", None) or "PROXY-SESSION")
        governor = NoiseGovernor(profile=getattr(args, "noise_profile", None))
        raw_port = getattr(args, "port", None)
        bind_port = 8788 if raw_port is None else int(raw_port)
        proxy = LocalRecordingMITMProxy(
            host=getattr(args, "host", "127.0.0.1") or "127.0.0.1",
            port=bind_port,
            keys_dir=getattr(args, "ca_dir", "keys") or "keys",
            traffic_session=session,
            noise_governor=governor,
            rewrite_rules=rewrite_rules,
            authorized=bool(getattr(args, "authorized", False)),
            har_output_path=har_out_path,
        )
        proxy.start()
        proxy_url_str = proxy.proxy_url
        ca_cert_str = proxy.ca_cert_path
        try:
            info = {
                "Proxy URL": proxy_url_str,
                "CA Cert": ca_cert_str,
                "DB": args.db,
                "Noise Profile": governor.profile,
                "Authorized Remote": bool(getattr(args, "authorized", False)),
                "Rewrite Rules": len(rewrite_rules),
                "HAR Output": har_out_path,
            }
            if not (as_json and finite_duration):
                render_kv_panel(
                    "RFCHunt Embedded Recording MITM Proxy",
                    info,
                    as_json=as_json,
                    plain=plain,
                )
            if finite_duration:
                _time.sleep(float(duration))
            else:
                try:
                    while True:
                        _time.sleep(0.5)
                except KeyboardInterrupt:
                    pass
        finally:
            proxy.stop()

        entries_captured = len(session.list_exchanges())
        har_written = _Path(har_out_path).is_file()
        hunt_res = None
        if har_written and entries_captured > 0 and not bool(getattr(args, "no_har_hunt", False)):
            from engine.cli_cmd_scanners import _resolve_cli_scan_profile
            from engine.har_threat_hunter import HarThreatHunter

            eff_scan_profile, eff_program_meta, eff_policy_text = _resolve_cli_scan_profile(args)
            if eff_scan_profile == "hackerone":
                from engine.gmail_h1_rl_ingester import run_pre_hunt_h1_email_rl_sync

                with (contextlib.redirect_stdout(sys.stderr) if as_json else contextlib.nullcontext()):
                    run_pre_hunt_h1_email_rl_sync(
                        reports_dir=output_dir,
                        dry_run=bool(getattr(args, "dry_run", False)),
                    )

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

        if as_json and finite_duration:
            from engine.scan_accuracy_gate import validate_tool_output_with_formal_papers

            proxy_payload = validate_tool_output_with_formal_papers(
                {
                    "status": "completed",
                    "proxy_url": proxy_url_str,
                    "ca_cert": ca_cert_str,
                    "db": getattr(args, "db", "terminator.db"),
                    "noise_profile": governor.profile,
                    "authorized_remote": bool(getattr(args, "authorized", False)),
                    "rewrite_rules": len(rewrite_rules),
                    "har_path": har_out_path if har_written else None,
                    "entries_captured": entries_captured,
                    "har_threat_hunt": hunt_res,
                },
                reports_dir=_Path(str(output_dir)),
                tool_name="proxy_har_capture",
            )
            if isinstance(hunt_res, dict) and hunt_res.get("formal_papers_audit"):
                proxy_payload["formal_papers_audit"] = hunt_res["formal_papers_audit"]
                proxy_payload["axiom_dependencies"] = list(hunt_res.get("axiom_dependencies") or proxy_payload.get("axiom_dependencies") or [])
            render_json(proxy_payload)
        elif not as_json:
            print(
                f"[+] Proxy stopped. Captured {entries_captured} exchange(s) -> HAR: {har_out_path if har_written else 'none'}"
            )
            if isinstance(hunt_res, dict):
                print(
                    f"[+] HAR Threat Hunt: {hunt_res.get('total_findings', 0)} finding(s) | "
                    f"Reports: {hunt_res.get('report_files', {})}"
                )
    finally:
        db.close()


def cmd_chains(args):
    """Query and display persisted ARTEX attack chains from the SQLite database."""
    from engine.cli_render import render_chains

    db = _resolve_db_cls()(getattr(args, "db", "terminator.db"))
    try:
        min_poe = int(getattr(args, "min_poe", 0) or 0)
        verified_only = bool(getattr(args, "verified_only", False))
        chains = db.get_attack_chains(
            limit=int(getattr(args, "limit", 50) or 50),
            task_id=getattr(args, "task_id", None),
            min_poe=min_poe if min_poe > 0 else None,
            verified_only=verified_only,
        )
        try:
            from engine.dual_graph_engine import validate_artex_chains_with_formal_papers

            chains = list(validate_artex_chains_with_formal_papers(chains).get("findings") or chains)
        except Exception:
            pass
        render_chains(
            chains,
            as_json=bool(getattr(args, "as_json", False)),
            plain=bool(getattr(args, "plain", False)),
        )
    finally:
        db.close()


def cmd_traces(args):
    """Search and inspect persisted ARTEX shared worker traces."""
    from engine.cli_render import render_traces

    db = _resolve_db_cls()(getattr(args, "db", "terminator.db"))
    try:
        traces = db.list_worker_traces(
            task_id=getattr(args, "task_id", None),
            worker_id=getattr(args, "worker_id", None),
            query=getattr(args, "query", None),
            limit=int(getattr(args, "limit", 100) or 100),
        )
        render_traces(
            traces,
            as_json=bool(getattr(args, "as_json", False)),
            plain=bool(getattr(args, "plain", False)),
        )
    finally:
        db.close()


def cmd_coverage(args):
    """Compute and print the ARTEX Asset Coverage Ledger from persisted graphs."""
    from engine.cli_render import render_coverage
    from engine.dual_graph_engine import DualGraphAttackEngine

    db = _resolve_db_cls()(getattr(args, "db", "terminator.db"))
    try:
        target_task_id = getattr(args, "task_id", None)
        engine = DualGraphAttackEngine(db=None, task_id=target_task_id)
        for n in db.get_dual_graph_nodes():
            gtype = n.get("graph_type")
            nid = n.get("node_id")
            attrs = n.get("attributes") or {}
            if gtype == "ASSET":
                engine.asset_graph.add_asset(nid, n.get("node_type", "ENDPOINT"), n.get("label", nid), attrs)
            elif gtype == "EXPLORATION":
                node_task_id = attrs.get("task_id")
                if target_task_id and node_task_id is not None and node_task_id != target_task_id:
                    continue
                engine.exploration_graph.add_intent(
                    nid,
                    n.get("node_type", "FACT"),
                    n.get("label", nid),
                    anchored_asset_id=attrs.get("anchored_asset"),
                    attributes=attrs,
                    status=attrs.get("status", "PENDING"),
                )
        for anc in db.get_exploration_anchors(task_id=target_task_id):
            engine.exploration_graph.anchor_asset(anc["node_id"], anc["asset_id"])
        cov = engine.compute_coverage_ledger()
        render_coverage(
            cov,
            as_json=bool(getattr(args, "as_json", False)),
            plain=bool(getattr(args, "plain", False)),
        )
    finally:
        db.close()


def cmd_retest(args):
    """Replay persisted attack chains and record FIXED / STILL_REPRODUCIBLE / CANNOT_CONFIRM verdicts."""
    from engine.artex_bridge import TrafficCaptureSession
    from engine.cli_render import render_retest_results
    from engine.dual_graph_engine import ArtexRetester
    from engine.safe_network_validator import is_explicit_loopback_host, validate_and_authorize_target

    target_host = getattr(args, "host", None)
    target_port = getattr(args, "port", None)
    use_tls = getattr(args, "tls", None)
    authorized = bool(getattr(args, "authorized", False))
    live = bool(getattr(args, "live", False))

    if target_host:
        ok, reason = validate_and_authorize_target(target_host, authorized=authorized)
        if not ok:
            print(f"[!] Target authorization error for {target_host}: {reason}")
            sys.exit(1)
        live = True
        if is_explicit_loopback_host(target_host):
            authorized = True

    db = _resolve_db_cls()(getattr(args, "db", "terminator.db"))
    try:
        session = TrafficCaptureSession(db=db, task_id=getattr(args, "task_id", None) or "RETEST")
        retester = ArtexRetester(db=db, traffic_session=session)
        chain_id = getattr(args, "chain_id", None)
        task_id_filter = getattr(args, "task_id", None)
        if chain_id:
            found = db.get_attack_chain(str(chain_id), task_id=task_id_filter)
            if found is None:
                print(f"[!] Attack chain '{chain_id}' not found.", file=sys.stderr)
                sys.exit(1)
            chains = [found]
        else:
            chains = db.get_attack_chains(
                limit=int(getattr(args, "limit", 50) or 50),
                task_id=task_id_filter,
            )
            if not getattr(args, "all_chains", False):
                chains = chains[:10]

        results = []
        for ch in chains:
            verifier_fn = None
            if live and not ch.get("traffic_id") and target_host:
                from engine.live_executors import LiveWorkerExecutorRegistry
                reg = LiveWorkerExecutorRegistry(
                    host=target_host,
                    port=int(target_port or 80),
                    use_tls=bool(use_tls),
                    authorized=authorized,
                    traffic_session=session,
                )

                def _live_fallback_verifier(chain_obj, _reg=reg):
                    ok_v, ev, _, meta = _reg.execute_candidate_live({
                        "attack_type": chain_obj.get("attack_type", ""),
                        "target_route": chain_obj.get("target_endpoint") or "/",
                        "raw_probe": chain_obj.get("raw_payload") or "",
                    })
                    if ok_v:
                        return True, ev
                    tid = meta.get("traffic_id")
                    ex = session.get_exchange(tid) if tid else None
                    if ex is not None and ex.status_code >= 500:
                        return None, ev
                    if ex is not None and ex.status_code in (400, 401, 403, 404, 405, 422):
                        return False, ev
                    return None, ev

                verifier_fn = _live_fallback_verifier

            results.append(
                retester.retest_chain(
                    ch,
                    verifier_fn=verifier_fn,
                    live=live,
                    authorized=authorized,
                    target_host=target_host,
                    target_port=int(target_port) if target_port is not None else None,
                    use_tls=use_tls,
                )
            )
        render_retest_results(
            results,
            as_json=bool(getattr(args, "as_json", False)),
            plain=bool(getattr(args, "plain", False)),
        )
    finally:
        db.close()


def cmd_export_advisory(args):
    """Export GHSA-ready Markdown advisories and/or formula-safe CSV from persisted findings."""
    from pathlib import Path as _Path
    from engine.advisory_exporter import AdvisoryExporter, _safe_filename
    from engine.cli_render import render_kv_panel

    out_dir = _Path(getattr(args, "out", None) or "reports")
    db = _resolve_db_cls()(getattr(args, "db", "terminator.db"))
    try:
        exporter = AdvisoryExporter(reports_dir=out_dir)
        chain_id = getattr(args, "chain_id", None)
        task_id_filter = getattr(args, "task_id", None)
        include_leads = bool(getattr(args, "include_leads", False))
        if chain_id:
            found = db.get_attack_chain(str(chain_id), task_id=task_id_filter)
            if found is None:
                print(f"[!] Attack chain '{chain_id}' not found.", file=sys.stderr)
                sys.exit(1)
            chains = [found]
        else:
            req_min_poe = int(getattr(args, "min_poe", 0) or 0)
            eff_min_poe = req_min_poe if include_leads else max(3, req_min_poe)
            chains = db.get_attack_chains(
                limit=int(getattr(args, "limit", 50) or 50),
                task_id=task_id_filter,
                min_poe=eff_min_poe if eff_min_poe > 0 else None,
            )

        written_md: List[str] = []
        for ch in chains:
            cid = str(ch.get("chain_id") or "CHAIN")
            tid = ch.get("traffic_id")
            trec = db.get_traffic_evidence(tid) if tid else None
            rtests = db.get_chain_retests(chain_id=cid)
            out_md = out_dir / f"advisory_{_safe_filename(cid)}.md"
            exporter.export_ghsa_markdown(ch, traffic_record=trec, retests=rtests, output_path=out_md)
            written_md.append(str(out_md))

        csv_out = None
        if getattr(args, "csv", False):
            findings = db.get_mantis_findings(limit=500) if hasattr(db, "get_mantis_findings") else []
            csv_path = out_dir / "findings_and_chains.csv"
            exporter.export_findings_csv(findings, chains=chains, output_path=csv_path)
            csv_out = str(csv_path)

        summary = {
            "Output Directory": str(out_dir),
            "Advisories Exported": len(written_md),
            "Files": written_md,
            "CSV Exported": csv_out or "disabled",
            "Formal Papers Provenance": "PaperLib + Lean 4 (31 domains)",
        }
        render_kv_panel(
            "RFCHunt Advisory Export",
            summary,
            as_json=bool(getattr(args, "as_json", False)),
            plain=bool(getattr(args, "plain", False)),
        )
    finally:
        db.close()


def cmd_archive(args):
    """Export or import AES-256-GCM encrypted task archives (*.rfca) with SHA-256 verification."""
    from engine.advisory_exporter import AdvisoryExporter
    from engine.cli_render import render_kv_panel
    from engine.secret_store import SecretBox

    key_file = getattr(args, "key_file", None)
    export_path = getattr(args, "export_path", None)
    import_path = getattr(args, "import_path", None)
    if not export_path and not import_path:
        print("[!] Specify either --export <file.rfca> or --import <file.rfca>.")
        sys.exit(1)

    if export_path:
        db = _resolve_db_cls()(getattr(args, "db", "terminator.db"), secret_key_path=key_file)
        try:
            box = db.secret_box or SecretBox.from_env_or_keyfile(key_path=key_file, create_if_missing=True)
            res = AdvisoryExporter().export_task_archive(
                db,
                export_path,
                task_id=getattr(args, "task_id", None),
                secret_box=box,
            )
            render_kv_panel(
                "RFCHunt Encrypted Archive Export",
                res,
                as_json=bool(getattr(args, "as_json", False)),
                plain=bool(getattr(args, "plain", False)),
            )
        finally:
            db.close()
    else:
        box = SecretBox.from_env_or_keyfile(key_path=key_file, create_if_missing=False)
        res = AdvisoryExporter.import_task_archive(import_path, secret_box=box)
        summary = {
            "Archive": import_path,
            "Schema": res["schema"],
            "Task ID": res["task_id"],
            "Exported At": res["exported_at"],
            "SHA-256": res["sha256"],
            "Verified": res["verified"],
            "Chains": len((res.get("payload") or {}).get("attack_chains") or []),
            "Traffic Records": len((res.get("payload") or {}).get("traffic_evidence") or []),
        }
        render_kv_panel(
            "RFCHunt Encrypted Archive Verification",
            summary,
            as_json=bool(getattr(args, "as_json", False)),
            plain=bool(getattr(args, "plain", False)),
        )


def cmd_rea(args):
    """Execute Module 21 (`morluto/rea`) client bundle, Electron `.asar`, source-map & live JS surface analyzer."""
    from engine.approval_gate import ApprovalGate
    from engine.cli_render import render_json, render_kv_panel, render_table
    from engine.dual_graph_engine import NoiseGovernor
    from engine.rea_integrator import ReaIntegrator
    from engine.safe_network_validator import (
        is_explicit_loopback_host,
        parse_host_and_port,
        validate_and_authorize_target,
    )

    as_json = bool(getattr(args, "as_json", False))
    plain = bool(getattr(args, "plain", False))
    err_stream = sys.stderr if as_json else sys.stdout
    target_path = getattr(args, "rea_target", None) or getattr(args, "folder", None) or getattr(args, "path", None) or getattr(args, "repo", None)
    raw_host = getattr(args, "host", None)
    if not target_path and not raw_host:
        target_path = "."

    clean_host = None
    resolved_port = None
    resolved_tls = bool(getattr(args, "tls", False))
    authorized = bool(getattr(args, "authorized", False))

    if raw_host:
        raw_port = getattr(args, "port", None)
        explicit_dests = getattr(args, "_explicit_cli_dests", set())
        if "port" in explicit_dests and raw_port is not None:
            eff_port = int(raw_port)
        elif str(raw_host).strip().lower().startswith("http://"):
            eff_port = 80
        elif str(raw_host).strip().lower().startswith("https://"):
            eff_port = 443
        else:
            eff_port = int(raw_port) if raw_port is not None else 443
        try:
            clean_host, resolved_port, resolved_tls = parse_host_and_port(
                raw_host,
                default_port=eff_port,
                use_tls=True if getattr(args, "tls", False) else None,
            )
            ok, reason = validate_and_authorize_target(clean_host, authorized=authorized)
            if not ok:
                raise PermissionError(reason)
        except (PermissionError, ValueError) as exc:
            print(f"[!] REA target authorization error for {raw_host}: {exc}", file=err_stream)
            sys.exit(1)

    reports_dir = getattr(args, "output_dir", None) or "reports"
    approval_mode = getattr(args, "approval_mode", "policy") or "policy"
    approval_rules = getattr(args, "approval_rules", None)
    noise_profile = getattr(args, "artex_noise_profile", None)

    db = _resolve_db_cls()(getattr(args, "db", "terminator.db"))
    try:
        gate = (
            ApprovalGate.from_rules_file(approval_rules, mode=approval_mode, db=db, task_id="REA-CLI")
            if approval_rules
            else ApprovalGate(mode=approval_mode, db=db, task_id="REA-CLI")
        )
        noise_gov = NoiseGovernor(profile=noise_profile)
        integrator = ReaIntegrator(
            db=db,
            reports_dir=reports_dir,
            approval_gate=gate,
            noise_governor=noise_gov,
        )
        _stdout_ctx = contextlib.redirect_stdout(sys.stderr) if as_json else contextlib.nullcontext()
        with _stdout_ctx:
            result = integrator.analyze(
                target_path=target_path,
                host=clean_host,
                port=resolved_port,
                use_tls=resolved_tls,
                authorized=bool(authorized or (clean_host and is_explicit_loopback_host(clean_host))),
                use_rea_cli=bool(getattr(args, "rea_cli", False)),
                write_reports=True,
            )
            payload = result.to_dict()
            from engine.scan_accuracy_gate import validate_tool_output_with_formal_papers

            payload = validate_tool_output_with_formal_papers(
                payload,
                target_root=str(target_path) if target_path else None,
                reports_dir=Path(str(reports_dir)),
                tool_name="rea_surface",
            )
    except (PermissionError, ValueError) as exc:
        print(f"[!] REA execution rejected: {exc}", file=err_stream)
        sys.exit(1)
    finally:
        db.close()

    if as_json:
        render_json(payload)
        return

    render_kv_panel(
        "Module 21: REA Client Surface & Artifact Audit",
        {
            "Target": payload.get("target", ""),
            "Status": payload.get("status", ""),
            "Mode": payload.get("mode", ""),
            "Findings": len(payload.get("findings") or []),
            "Endpoints Mined": len(payload.get("discovered_endpoints") or []),
            "AI Sinks Mined": len(payload.get("ai_sinks") or []),
            "Electron IPC Channels": len(payload.get("ipc_channels") or []),
            "SARIF Report": (payload.get("report_files") or {}).get("sarif", "-"),
        },
        plain=plain,
    )
    rows = [
        [
            f.get("severity", "MEDIUM"),
            f.get("rule_id", ""),
            f.get("title", ""),
            f"{f.get('file_path', '')}:{f.get('line_number', 1)}",
        ]
        for f in (payload.get("findings") or [])
    ]
    render_table("REA Surface & Bundle Findings", ["Severity", "Rule ID", "Title", "Location"], rows, plain=plain)


def cmd_fetch(args):
    """Downloads core and recent normative RFC documents into local cache and DB."""
    db = _resolve_db_cls()(getattr(args, "db", "terminator.db"))
    cache_dir = getattr(args, "cache_dir", "rfcs") or "rfcs"
    count = int(getattr(args, "count", None) or getattr(args, "max_rfcs", None) or 3)
    discover_recent = int(getattr(args, "discover_recent", 0) or 0)
    fetcher = RFCFetcher(cache_dir=cache_dir, db=db)
    try:
        print(f"[+] Fetching core RFC documents (limit={count})...")
        core_docs = fetcher.fetch_core_rfcs(limit=count)
        print(f"[*] Fetched {len(core_docs)} core RFCs.")

        if discover_recent:
            print("[+] Scanning RFC index for newly published protocol specifications...")
            recent_nums = fetcher.discover_recent_rfcs(max_discover=discover_recent)
            for num in recent_nums:
                fetcher.fetch_rfc_by_number(num)
    finally:
        if hasattr(fetcher, "client") and hasattr(fetcher.client, "close"):
            fetcher.client.close()
        db.close()


def cmd_chunk(args):
    """Chunks cached RFCs into terminator-weighted micro-inspiration fragments."""
    db = _resolve_db_cls()(getattr(args, "db", "terminator.db"))
    sentences = int(getattr(args, "sentences", 2) or 2)
    try:
        cursor = db.conn.cursor()
        cursor.execute("SELECT rfc_id, doc_path FROM rfcs")
        rows = cursor.fetchall()

        if not rows:
            print("[-] No RFCs found in database. Run 'fetch' first.")
            return

        total_chunks = 0
        for row in rows:
            rfc_id = row["rfc_id"]
            doc_path = row["doc_path"]
            try:
                with open(doc_path, "r", encoding="utf-8", errors="ignore") as f:
                    text = f.read()
                num_str = "".join(ch for ch in str(rfc_id) if ch.isdigit())
                rfc_num = int(num_str) if num_str else None
                fragments = RFCChunker.chunk_document_for_terminator(
                    text, sentences_per_chunk=sentences, rfc_num=rfc_num
                )
                saved = db.save_fragments(rfc_id, fragments)
                total_chunks += saved
                print(f"[+] {rfc_id}: Generated and saved {saved} micro-inspiration fragments.")
            except Exception as e:
                print(f"[!] Error chunking {rfc_id}: {e}")

        print(f"[*] Successfully saved {total_chunks} total micro-inspiration fragments.")
    finally:
        db.close()


def cmd_generate(args):
    """Synthesizes candidate HTTP probes from unprocessed RFC fragments."""
    db = _resolve_db_cls()(getattr(args, "db", "terminator.db"))
    limit = int(getattr(args, "limit", None) or getattr(args, "fragments", None) or 5)
    try:
        unprocessed = db.get_unprocessed_fragments(limit=limit)

        if not unprocessed:
            print("[-] No unprocessed fragments. Run 'chunk' first.")
            return

        print(f"[+] Generating novel candidate probes from {len(unprocessed)} fragments using {args.model} (fusion={args.fusion})...")
        generator = ProbeGenerator(preferred_model=args.model, use_fusion=args.fusion, db=db)

        total_probes = 0
        for frag in unprocessed:
            frag_id = frag["fragment_id"]
            rfc_id = frag["rfc_id"]
            content = frag["content"]

            print(f"\n[*] Fragment [{rfc_id} #{frag_id}]: {content[:80]}...")
            probes = generator.generate_candidate_probes(content, fragment_id=frag_id)
            for p in probes:
                print(f"    -> [Probe #{p.get('probe_id')}] (Clean: {p['is_clean']}) {p['rationale']}")
                total_probes += 1

        print(f"\n[+] Generated and saved {total_probes} candidate probes.")
    finally:
        db.close()


def cmd_permute(args):
    """Applies protocol vector permutations to stored LLM/fusion base probes."""
    db = _resolve_db_cls()(getattr(args, "db", "terminator.db"))
    limit = int(getattr(args, "limit", None) or 10)
    variants_cnt = int(getattr(args, "variants", 3) or 3)
    try:
        cursor = db.conn.cursor()
        cursor.execute(
            "SELECT probe_id, fragment_id, rationale, raw_request, is_clean FROM probes WHERE source_type IN ('llm', 'fusion') LIMIT ?",
            (limit,),
        )
        rows = [dict(r) for r in cursor.fetchall()]

        if not rows:
            print("[-] No base probes to permute. Run 'generate' first.")
            return

        permutator = VectorPermutator(db=db)
        total_permuted = 0
        for row in rows:
            variants = permutator.permute_probe(row, max_variants=variants_cnt)
            for v in variants:
                print(f"[+] Permutation #{v.get('probe_id')}: {v['rationale']}")
                total_permuted += 1

        print(f"[*] Generated {total_permuted} permuted probe variants.")
    finally:
        db.close()


def cmd_evaluate(args):
    """Evaluates pending probes with active host network containment."""
    with HostContainmentManager():
        return _cmd_evaluate_impl(args)


def _cmd_evaluate_impl(args):
    from deterministic_harness import DeterministicHarness
    db = _resolve_db_cls()(getattr(args, "db", "terminator.db"))
    target_host = getattr(args, "target", None) or getattr(args, "host", "127.0.0.1")
    target_port = int(getattr(args, "port", 8080) or 8080)
    use_tls = bool(getattr(args, "tls", False))
    timeout = float(getattr(args, "timeout", 3.0) or 3.0)
    limit = int(getattr(args, "limit", 20) or 20)
    try:
        pending = db.get_pending_probes(target_host=target_host, limit=limit)

        if not pending:
            print(f"[-] No pending probes for target {target_host}. Generate probes first or check test history.")
            return

        harness = DeterministicHarness(
            host=target_host,
            port=target_port,
            use_tls=use_tls,
            timeout=timeout,
            db=db,
        )

        print(f"[+] Starting deterministic evaluation of {len(pending)} probes against {target_host}:{target_port} (TLS={use_tls})...")

        vulnerable_count = 0
        concurrency = getattr(args, "concurrency", 4)
        if concurrency > 1 and len(pending) > 1:
            print(f"[*] Multithreaded evaluation active: {concurrency} threads (bounded by semaphore)")
            probes_list = [dict(r) for r in pending]
            results = harness.evaluate_batch_concurrent(probes_list, max_concurrency=concurrency)
            for (is_vuln, desync_class, details, meta) in results:
                if is_vuln:
                    vulnerable_count += 1
                    print(f"    [!] BREAKTHROUGH FINDING: {details} ({desync_class})")
                else:
                    if meta.get("anomalies"):
                        for anom in meta["anomalies"]:
                            print(f"    [~] ANOMALY DETECTED: {anom['type']} - {anom['description']}")
        else:
            for row in pending:
                probe_dict = dict(row)
                p_id = probe_dict["probe_id"]
                print(f"\n[*] Evaluating Probe #{p_id}: {probe_dict['rationale'][:70]}...")

                is_vuln, desync_class, details, meta = harness.run_evaluation(probe_dict)
                if is_vuln:
                    print(f"    [!] BREAKTHROUGH FINDING: {details}")
                    print(f"    [!] Attack Class: {desync_class}")
                    vulnerable_count += 1
                else:
                    print(f"    [-] Result: {details}")

                if meta.get("anomalies"):
                    for anom in meta["anomalies"]:
                        print(f"    [~] ANOMALY DETECTED: {anom['type']} - {anom['description']}")

        print(f"\n[*] Evaluation complete: {vulnerable_count} breakthroughs out of {len(pending)} evaluated.")
    finally:
        db.close()


def cmd_weaponize(args):
    """Tests Dangling-Byte Request Queue Poisoning against the target host."""
    from weaponizer import RQPWeaponizer
    db = _resolve_db_cls()(getattr(args, "db", "terminator.db"))
    target_host = getattr(args, "target", None) or getattr(args, "host", "127.0.0.1")
    target_port = int(getattr(args, "port", 8080) or 8080)
    use_tls = bool(getattr(args, "tls", False))
    try:
        weaponizer = RQPWeaponizer(
            host=target_host,
            port=target_port,
            use_tls=use_tls,
            db=db,
        )

        sample_trigger = (
            "POST / HTTP/1.1\r\n"
            "Host: target.local\r\n"
            "Content-Type: multipart/byteranges; boundary=BOUND\r\n"
            "Content-Length: 120\r\n\r\n"
            "$PAYLOAD"
        )

        print(f"[+] Launching Autonomous RQP with Dangling-Byte Technique on {target_host}:{target_port}...")
        is_stolen, reason, evidence = weaponizer.test_dangling_byte_rqp(sample_trigger)
        if is_stolen:
            print(f"\n[!] WEAPONIZATION SUCCESS: {reason}")
        else:
            print(f"\n[-] Weaponization outcome: {reason}")
    finally:
        db.close()


def cmd_cascade(args):
    """Formulates second-order shared-parser confusion hypotheses from confirmed findings."""
    db = _resolve_db_cls()(getattr(args, "db", "terminator.db"))
    try:
        confirmed = db.get_confirmed_findings()

        if not confirmed:
            print("[-] No confirmed vulnerable findings yet. Run 'evaluate' to surface discoveries first.")
            if getattr(args, "demo", False):
                print("[*] Running Cascade Extrapolation demo on Kettle's RFC 2616 multipart/byteranges finding...")
                confirmed = [{
                    "eval_id": 1,
                    "rationale": "RFC 2616 §19.2 response rule applied in request",
                    "rfc_fragment": "The one exception is the 'multipart/byteranges' type when it appears in a 206 response.",
                    "details": "Status shift 200 -> 405. Marker reflected in victim stream.",
                    "raw_evidence": "HTTP/1.1 200 OK\r\n\r\nTrigger Accepted\n--- POLLUTED ---\nHTTP/1.1 405 Method Not Allowed",
                }]
            else:
                return

        cascade_engine = DiscoveryCascade(preferred_model=args.model, use_fusion=args.fusion, db=db)
        for finding in confirmed:
            f_dict = dict(finding)
            print(f"\n[+] Extrapolating finding #{f_dict.get('eval_id')}: {f_dict.get('details')}")
            result = cascade_engine.cascade_from_finding(f_dict, eval_id=f_dict.get("eval_id"))
            if result:
                print(f"    [Cascade Category]: {result['category']}")
                print(f"    [Hypothesis]: {result['hypothesis']}")
                print(f"    [New Probes Synthesized]: {len(result['suggested_probes'])}")
    finally:
        db.close()


def cmd_lab(args):
    """Starts standalone Test Lab Server with optional random high port and `--patched` toggle."""
    from test_lab_server import TestLabServer
    lab_host = getattr(args, "host", "127.0.0.1") or "127.0.0.1"
    lab_port = int(getattr(args, "port", 8080) or 0)
    if getattr(args, "random_port", False) or lab_port == 0:
        lab_port = TestLabServer.get_high_random_port(min_port=10000, max_port=65000, host=lab_host)
    server = TestLabServer(
        host=lab_host,
        port=lab_port,
        auth_boundary_patched=bool(getattr(args, "patched", False)),
    )
    server.start()
    try:
        print(f"[*] Test Lab Server is active on http://{lab_host}:{lab_port}. Press Ctrl+C to stop.")
        while True:
            time.sleep(1.0)
    except KeyboardInterrupt:
        server.stop()


def cmd_auto(args):
    """Continuous research loop: Ingest -> Chunk -> Generate -> Permute -> Evaluate -> Cascade."""
    from test_lab_server import TestLabServer
    print("=" * 70)
    print("  HTTP TERMINATOR: AUTONOMOUS PROTOCOL RESEARCH CASCADE ENGINE")
    print("  Model: Google Gemma 2 / Local ModelFusion (Zero-Cost 24/7 Mode)")
    print("=" * 70)

    _dispatch_cmd("cmd_fetch", args)
    _dispatch_cmd("cmd_chunk", args)
    _dispatch_cmd("cmd_generate", args)
    _dispatch_cmd("cmd_permute", args)

    lab_server = None
    target_host = getattr(args, "target", None) or getattr(args, "host", "127.0.0.1")
    target_port = int(getattr(args, "port", 8080) or 8080)
    if target_host == "127.0.0.1" and target_port == 8080:
        lab_server = TestLabServer(host="127.0.0.1", port=8080)
        lab_server.start()
        time.sleep(0.5)

    with HostContainmentManager():
        try:
            _dispatch_cmd("cmd_evaluate", args)
            _dispatch_cmd("cmd_weaponize", args)
            _dispatch_cmd("cmd_cascade", args)

            try:
                from engine.caldera_bridge import CalderaBridge
                bridge = CalderaBridge(db_path=args.db)
                c_res = bridge.export_plugin(output_dir="caldera_export")
                bridge.export_plugin(output_dir=".")
                print(f"\n[+] Caldera Auto-Sync [Default]: {c_res['abilities_count']} abilities and {c_res['adversaries_count']} adversaries updated.")
            except Exception as e:
                print(f"[-] Caldera Auto-Sync notice: {e}")

            if not getattr(args, "no_dream_rsi", False):
                try:
                    print(f"\n[*] Dream-RSI Auto-Optimization [Default]: Evolving off-policy exploration trajectories...")
                    _dispatch_cmd("cmd_dream", args)
                except Exception as e:
                    print(f"[-] Dream-RSI Auto-Optimization notice: {e}")
        finally:
            if lab_server:
                lab_server.stop()


def cmd_hunt(args):
    """Continuously fetches RFCs and evaluates until flaws are discovered."""
    from continuous_scanner import ContinuousFlawHunter

    target_host = getattr(args, "target", None) or getattr(args, "host", "127.0.0.1")
    target_port = int(getattr(args, "port", 8080) or 8080)
    max_rfcs = int(getattr(args, "max_rfcs", None) or 15)
    fragments = int(getattr(args, "fragments", None) or getattr(args, "limit", None) or 3)
    variants = int(getattr(args, "variants", None) or 2)

    hunter = ContinuousFlawHunter(
        target_host=target_host,
        target_port=target_port,
        use_tls=bool(getattr(args, "tls", False)),
        preferred_model=args.model,
        use_fusion=args.fusion,
        db_path=args.db,
    )
    flaws = hunter.run_until_flaw(
        max_rfcs=max_rfcs,
        fragments_per_rfc=fragments,
        permutations_per_probe=variants,
        stop_on_first_flaw=not bool(getattr(args, "keep_going", False)),
    )
    print(f"\n[*] Hunt complete. Total flaws/anomalies found: {len(flaws)}")

    try:
        from engine.caldera_bridge import CalderaBridge
        bridge = CalderaBridge(db_path=args.db)
        c_res = bridge.export_plugin(output_dir="caldera_export")
        bridge.export_plugin(output_dir=".")
        print(f"[+] Caldera Auto-Sync [Default]: {c_res['abilities_count']} abilities and {c_res['adversaries_count']} adversaries updated.")
    except Exception:
        pass

    if not getattr(args, "no_dream_rsi", False):
        try:
            print(f"\n[*] Dream-RSI Auto-Optimization [Default]: Evolving off-policy exploration trajectories...")
            _dispatch_cmd("cmd_dream", args)
        except Exception:
            pass


def cmd_ruler(args):
    """Measures front-end transformations using backend header length limits (James Kettle technique)."""
    from protocol_ruler import ProtocolRuler
    raw_host = getattr(args, "target", None) or getattr(args, "host", "127.0.0.1")
    port = int(getattr(args, "port", 8080) or 8080)
    use_tls = bool(getattr(args, "tls", False) or (port == 443))
    targets_arg = getattr(args, "targets", None)
    if targets_arg:
        target_tuples = parse_targets(targets_arg, raw_host, port, use_tls)
    else:
        target_tuples = [(raw_host, port, use_tls)]

    custom = None
    if getattr(args, "sequence", None):
        seq_str = args.sequence
        if seq_str.startswith("\\x"):
            seq_bytes = bytes.fromhex(seq_str.replace("\\x", ""))
        else:
            try:
                seq_bytes = bytes.fromhex(seq_str)
            except ValueError:
                seq_bytes = seq_str.encode("latin-1")
        custom = [(getattr(args, "name", "Custom Probe"), seq_bytes, f"Custom sequence: {seq_str}")]

    raw_timeout = float(getattr(args, "timeout", 3.5) or 3.5)
    ruler_timeout = raw_timeout if (0 < raw_timeout <= 30.0) else 3.5
    max_size = int(getattr(args, "max_size", 131072) or 131072)

    for t_host, t_port, t_tls in target_tuples:
        proto_str = "https" if t_tls else "http"
        print(f"\n{'='*75}")
        print("[*] LAUNCHING PROTOCOL RULER ENGINE (James Kettle Benchmark Technique)")
        print(f"[*] Target: {proto_str}://{t_host}:{t_port}")
        print(f"{'='*75}")
        ruler = ProtocolRuler(
            host=t_host,
            port=t_port,
            use_tls=t_tls,
            timeout=ruler_timeout,
            verbose=bool(getattr(args, "verbose", False)),
            debug=bool(getattr(args, "debug", False)),
        )
        ruler.run_comprehensive_audit(custom_sequences=custom, max_size=max_size)
        print("\n[*] Protocol Ruler Audit Completed.")


def cmd_dream(args):
    """Executes offline Replay-Tree Dream-RSI policy evolution or 4-baseline empirical RL benchmark."""
    db_path = getattr(args, "db", "terminator.db")
    target_host = getattr(args, "target", None) or getattr(args, "host", "127.0.0.1")
    target_port = int(getattr(args, "port", 5006) or 5006)
    export_path = getattr(args, "export", None) or getattr(args, "dream_export", "data/dream_policies.json")
    generations = int(getattr(args, "generations", 2) or 2)
    rollouts = int(getattr(args, "rollouts", None) or getattr(args, "dream_rollouts", 200) or 200)
    stack_profile = getattr(args, "dream_stack_profile", None)
    as_json = bool(getattr(args, "as_json", False))

    if bool(getattr(args, "dream_benchmark", False)):
        from engine.cli_render import render_json
        from engine.dream_rl_benchmark import run_dream_benchmark_cli

        num_seeds = max(2, int(getattr(args, "dream_seeds", 10) or 10))
        budget_steps = max(1, int(getattr(args, "dream_budget", 40) or 40))
        live_lab = bool(getattr(args, "dream_live_lab", False))
        include_nextgen = bool(getattr(args, "dream_nextgen", False))
        _bench_ctx = contextlib.redirect_stdout(sys.stderr) if as_json else contextlib.nullcontext()
        with _bench_ctx:
            report = run_dream_benchmark_cli(
                db_path=db_path,
                live_lab=live_lab,
                num_seeds=num_seeds,
                budget_steps=budget_steps,
                generations=generations,
                stack_profile=stack_profile,
                strict_offline=bool(os.environ.get("RFCHUNT_OFFLINE") == "1" and not live_lab),
                save_policy_path=export_path if export_path else None,
                include_nextgen=include_nextgen,
            )
        if as_json:
            render_json(report.to_dict())
            return
        print(report.format_markdown_table())
        return

    use_nextgen = bool(getattr(args, "dream_nextgen", False))
    _dream_ctx = contextlib.redirect_stdout(sys.stderr) if as_json else contextlib.nullcontext()
    with _dream_ctx:
        print(f"[*] Initializing Dream-RSI World Model from {db_path}...")
        model = ProtocolWorldModel(target_host=target_host, target_port=target_port)
        loaded = model.ingest_history_from_db(db_path)
        print(f"[+] Loaded {loaded} execution trajectories into offline World Model (backend={getattr(model, 'backend_label', 'unknown')}).")

        optimizer = DreamRSIOptimizer(model)
        store = DreamPolicyStore(storage_path=export_path)

        nextgen_artifacts: Dict[str, Any] = {}
        if use_nextgen:
            from engine.dream_replay_pool import ReplayTreePool

            pool = ReplayTreePool.from_sqlite(db_path)
            if len(pool) >= 1:
                print(
                    f"[*] Executing Next-Gen Experience-Handoff RL + R2-Flow/RSIPO evolution "
                    f"across {len(pool)} replay trees ({generations} generations)..."
                )
                evolved = optimizer.evolve_nextgen_policy_from_replay(
                    pool,
                    generations=generations,
                    stack_profile=stack_profile,
                )
                store.save_policy(evolved)
                evolved_history = [evolved.to_dict()]
                nextgen_artifacts = dict(optimizer.last_evolution_report.get("nextgen_rl") or {})
                pb_dict = evolved.playbook if isinstance(evolved.playbook, dict) else {}
                pb_ver = int(pb_dict.get("version", 0) or 0)
                pb_rules = len(pb_dict.get("rules") or [])
                gain_str = f"+{evolved.rsi_gain * 100:.1f}%" if evolved.rsi_gain > 0 else "0.0%"
                print(
                    f"  [NextGen Gen {evolved.generation}] Playbook v{pb_ver} "
                    f"({pb_rules} rules) | Skills: {len(evolved.skill_weights)} "
                    f"| Fitness: {evolved.fitness_score:.2f} | Val: {evolved.val_fitness_score:.2f} "
                    f"| RSI Gain: {gain_str}"
                )
            else:
                print("[*] No persisted replay trees found; running standard off-policy dreaming with Next-Gen metadata...")
                evolved_history = []
                for _ in range(generations):
                    evolved = optimizer.evolve_policy_generation(rollouts_per_candidate=rollouts)
                    evolved.enable_nextgen_rl = True
                    if stack_profile:
                        evolved.stack_profile = str(stack_profile)
                    store.save_policy(evolved)
                    evolved_history.append(evolved.to_dict())
        else:
            print(f"[*] Executing {generations} generations of off-policy dreaming ({rollouts} rollouts each)...")
            evolved_history = []
            for _ in range(generations):
                evolved = optimizer.evolve_policy_generation(rollouts_per_candidate=rollouts)
                if stack_profile:
                    evolved.stack_profile = str(stack_profile)
                store.save_policy(evolved)
                evolved_history.append(evolved.to_dict())
                gain_str = f"+{evolved.rsi_gain * 100:.1f}%" if evolved.rsi_gain > 0 else "0.0%"
                backend = getattr(evolved, "simulator_backend", "synthetic_heuristic_fallback")
                val_fit = float(getattr(evolved, "val_fitness_score", 0.0) or 0.0)
                print(
                    f"  [Gen {evolved.generation}] Backend: {backend} | Fitness: {evolved.fitness_score:.2f} "
                    f"| Val: {val_fit:.2f} | RSI Gain: {gain_str} | Yield: {evolved.simulated_yield:.1%}"
                )

        summary = store.export_summary(stack_profile=stack_profile)
        print(f"\n[+] Dream-RSI Optimization Complete. Policies saved to {export_path}.")
        print(f"    Total Cumulative Gain: {summary.get('cumulative_rsi_gain_pct', 0.0)}%")
        print(f"    Dominant Mutators: {summary.get('dominant_mutators', [])}")

    if as_json:
        from engine.cli_render import render_json
        out_obj: Dict[str, Any] = {"summary": summary, "generations": evolved_history}
        if nextgen_artifacts:
            out_obj["nextgen"] = nextgen_artifacts
        render_json(out_obj)


def cmd_caldera(args):
    """Exports or pushes findings to Caldera adversary emulation platform."""
    from engine.caldera_bridge import CalderaBridge

    export_dir = getattr(args, "export", None) or getattr(args, "export_caldera", None)
    push_url = getattr(args, "push", None) or getattr(args, "caldera_url", None)
    api_key = getattr(args, "api_key", None) or getattr(args, "caldera_key", None)

    bridge = CalderaBridge(db_path=args.db)
    if export_dir and not push_url:
        print(f"[*] Exporting Caldera plugin to {export_dir}...")
        res = bridge.export_plugin(output_dir=export_dir)
        print(f"[+] Caldera plugin successfully exported to {res['plugin_path']}:")
        print(f"    Abilities generated: {res['abilities_count']}")
        print(f"    Adversaries generated: {res['adversaries_count']}")
        print(f"    Custom non-MITRE tactics: {', '.join(res['tactics'])}")
    elif push_url:
        if not api_key:
            print("[!] Error: --api-key is required when using --push")
            sys.exit(1)
        print(f"[*] Pushing abilities to Caldera at {push_url}...")
        findings = bridge.fetch_confirmed_findings_from_db()
        abilities = [bridge.generate_ability(f) for f in findings]
        adversary = bridge.generate_adversary(abilities) if abilities else None
        res = bridge.push_to_caldera(push_url, api_key, abilities=abilities, adversary=adversary)
        print(f"[+] Caldera API Push Result: {res['pushed_abilities']} abilities, {res['pushed_adversaries']} adversaries pushed.")
        if res["errors"]:
            print(f"[!] Warnings/Errors encountered during API push: {res['errors']}")
    else:
        print("[*] No action specified. Exporting to default directory: ./caldera_export...")
        res = bridge.export_plugin(output_dir="caldera_export")
        print(f"[+] Caldera plugin successfully exported to {res['plugin_path']} ({res['abilities_count']} abilities).")

register_cli_commands({
    name: globals()[name]
    for name in ['_cmd_evaluate_impl', 'cmd_archive', 'cmd_auto', 'cmd_caldera', 'cmd_cascade', 'cmd_chains', 'cmd_chunk', 'cmd_coverage', 'cmd_dream', 'cmd_evaluate', 'cmd_export_advisory', 'cmd_fetch', 'cmd_generate', 'cmd_harness2', 'cmd_hunt', 'cmd_lab', 'cmd_permute', 'cmd_proxy', 'cmd_rea', 'cmd_retest', 'cmd_ruler', 'cmd_scanner', 'cmd_traces', 'cmd_weaponize']
})

__all__ = ['_cmd_evaluate_impl', 'cmd_archive', 'cmd_auto', 'cmd_caldera', 'cmd_cascade', 'cmd_chains', 'cmd_chunk', 'cmd_coverage', 'cmd_dream', 'cmd_evaluate', 'cmd_export_advisory', 'cmd_fetch', 'cmd_generate', 'cmd_harness2', 'cmd_hunt', 'cmd_lab', 'cmd_permute', 'cmd_proxy', 'cmd_rea', 'cmd_retest', 'cmd_ruler', 'cmd_scanner', 'cmd_traces', 'cmd_weaponize']
