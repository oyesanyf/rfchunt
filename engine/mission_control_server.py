"""
Self-Hosted Interactive Mission Control & Full-Lifecycle Orchestration Server (`--serve-ui`)
=============================================================================================

Provides a zero-external-dependency, loopback-bound self-hosted Web GUI + authenticated
REST API + real-time Server-Sent Events (SSE) orchestration server for RFCHunt:
  - Interactive 3-Lane Evidence Triage Console:
      Lane 1: Verified Exploits (`poe_level == 3`)
      Lane 2: Deterministic Static Invariant Violations (AST / Verification Inversion / SAST / PQC / SCA / AI)
      Lane 3: Speculative Multi-Hop Hypotheses (`poe_level <= 1`, capped <= LOW, strictly isolated)
  - Turnkey Full-Lifecycle Task Launcher (Repo Audits, Authorized Multi-Target Network Lifecycle
    with opt-in `httpx`/`katana`/`nuclei`, Live Proxy/H2 Audits, and `ArtexRetester` re-verification)
  - Live Asset & Exploration Graph Coverage Inspector
  - Live RFC 6962 Signed Tree Head (STH) & Merkle Consistency Verifier
  - Interactive Approval Gate Queue (`approve` / `deny`)
  - Real-time SSE Event Stream (`/api/events`)

Security invariants:
  - Loopback-only binding (`127.0.0.1`) by default.
  - Per-session cryptographic `X-RFCHunt-Token` verified via constant-time `hmac.compare_digest`
    on all mutating API endpoints (`POST /api/tasks`, `/cancel`, `/retest`, `/api/approvals/*`).
  - Strict `Host` / `Origin` loopback check against DNS-rebinding & CSRF.
  - Strict `validate_and_authorize_target()` SSRF guard before scheduling any network scan.
  - Safe DOM construction (`textContent`, zero `innerHTML` with untrusted finding data) and CSP headers.
"""

from __future__ import annotations

from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import hmac
import inspect
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import queue
import secrets
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse

from engine.memory_reclaimer import MemoryReclaimer
from engine.merkle_audit import MerkleAuditTrail
from engine.safe_network_validator import is_explicit_loopback_host, validate_and_authorize_target


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_bool_flag(val: Any, default: bool = False, *, field_name: str = "flag") -> bool:
    """Strictly parses JSON/API boolean fields so string 'false'/'0' never evaluates truthy."""
    if val is None:
        return bool(default)
    if isinstance(val, bool):
        return val
    if isinstance(val, int) and val in (0, 1):
        return bool(val)
    if isinstance(val, str):
        norm = val.strip().lower()
        if norm in ("1", "true", "yes", "on"):
            return True
        if norm in ("0", "false", "no", "off", ""):
            return False
    raise ValueError(f"Invalid boolean value for {field_name!r}: {val!r}")


def _parse_str_list_field(val: Any, *, field_name: str) -> List[str]:
    """Parses a JSON list of strings (or comma-separated string) without iterating characters."""
    if val is None:
        return []
    if isinstance(val, str):
        return [part.strip() for part in val.split(",") if part.strip()]
    if isinstance(val, (list, tuple)):
        out: List[str] = []
        for item in val:
            if not isinstance(item, str):
                raise ValueError(f"Invalid list element for {field_name!r}: expected string, got {type(item).__name__}")
            clean = item.strip()
            if clean:
                out.append(clean)
        return out
    raise ValueError(f"Invalid list value for {field_name!r}: expected list of strings or comma-separated string.")


def _parse_int_field(val: Any, default: int, *, field_name: str) -> int:
    if val is None:
        return int(default)
    if isinstance(val, bool):
        raise ValueError(f"Invalid integer value for {field_name!r}: {val!r}")
    try:
        return int(val)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Invalid integer value for {field_name!r}: {val!r}") from exc


def _parse_float_field(val: Any, default: float, *, field_name: str) -> float:
    if val is None:
        return float(default)
    if isinstance(val, bool):
        raise ValueError(f"Invalid numeric value for {field_name!r}: {val!r}")
    try:
        return float(val)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Invalid numeric value for {field_name!r}: {val!r}") from exc


@dataclass
class LifecycleTask:
    task_id: str
    mode: str  # "repo_all" | "network_lifecycle" | "deep_audit"
    target: str
    authorized: bool = False
    strict_poe: bool = True
    enable_external_scanners: bool = False
    scan_profile: str = "general"
    status: str = "queued"  # queued | running | completed | failed | cancelled
    created_at: str = field(default_factory=_utc_now_iso)
    started_at: Optional[str] = None
    completed_at: Optional[str] = None
    reports_dir: str = ""
    error: Optional[str] = None
    summary: Dict[str, Any] = field(default_factory=dict)
    retest_history: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class PendingApproval:
    approval_id: str
    task_id: str
    action_type: str
    target: str
    reason: str
    status: str = "pending"  # pending | approved | denied
    created_at: str = field(default_factory=_utc_now_iso)
    decided_at: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class MissionControlOrchestrator:
    """
    Thread-safe full-lifecycle orchestrator backing the self-hosted Mission Control GUI.
    Runs real RFCHunt `--all` / network-lifecycle scans in a bounded worker pool,
    maintains separated 3-lane finding stores, tracks Asset Graph nodes, verifies
    RFC 6962 Signed Tree Heads, and fans out real-time SSE events to UI subscribers.
    """

    def __init__(
        self,
        *,
        reports_root: str = "reports/mission_control",
        db_path: str = "terminator.db",
        max_workers: int = 4,
        scan_runner: Optional[Callable[..., Dict[str, Any]]] = None,
    ) -> None:
        self.reports_root = Path(reports_root).resolve(strict=False)
        self.reports_root.mkdir(parents=True, exist_ok=True)
        self.db_path = db_path
        self._scan_runner = scan_runner
        self._pool = ThreadPoolExecutor(max_workers=max(1, min(int(max_workers), 8)), thread_name_prefix="rfchunt-mc")
        self._lock = threading.RLock()
        self._tasks: Dict[str, LifecycleTask] = {}
        self._futures: Dict[str, Future] = {}
        self._approvals: Dict[str, PendingApproval] = {}
        self._verified_exploits: List[Dict[str, Any]] = []
        self._deterministic_static: List[Dict[str, Any]] = []
        self._speculative_hypotheses: List[Dict[str, Any]] = []
        self._assets: Dict[str, Dict[str, Any]] = {}
        self._merkle_snapshots: List[Dict[str, Any]] = []
        self._hackerone_drafts: Dict[str, Dict[str, Any]] = {}
        self._subscribers: List[queue.Queue] = []
        self.memory_reclaimer = MemoryReclaimer(
            sqlite_paths=(db_path,),
            har_dir=(self.reports_root / "autonomous_24x7" / "captured_hars"),
            cycle_output_dir=(self.reports_root / "autonomous_24x7"),
        )
        self.memory_reclaimer.register_cache_clearer("mission_control_bounded_buffers", self._trim_in_memory_buffers)
        self._daemon_24x7: Optional[Any] = None

    def _trim_in_memory_buffers(self) -> None:
        cap = max(100, int(self.memory_reclaimer.policy.max_mc_findings_per_lane))
        with self._lock:
            if len(self._verified_exploits) > cap:
                self._verified_exploits = self._verified_exploits[-cap:]
            if len(self._deterministic_static) > cap:
                self._deterministic_static = self._deterministic_static[-cap:]
            if len(self._speculative_hypotheses) > cap:
                self._speculative_hypotheses = self._speculative_hypotheses[-cap:]
            if len(self._merkle_snapshots) > 200:
                self._merkle_snapshots = self._merkle_snapshots[-200:]

    def reclaim_memory(
        self,
        *,
        reason: str = "mission_control_manual",
        entering_cooldown: bool = False,
        force_unload_ollama: bool = False,
        dry_run: bool = False,
    ) -> Dict[str, Any]:
        rep = self.memory_reclaimer.reclaim(
            reason=reason,
            entering_cooldown=entering_cooldown,
            force_unload_ollama=force_unload_ollama,
            dry_run=dry_run,
        ).to_dict()
        self._broadcast("memory_reclaimed", {"tier": rep.get("memory_tier"), "reclaimed_rss_mb": rep.get("reclaimed_rss_mb")})
        return rep

    def get_daemon_24x7_status(self) -> Dict[str, Any]:
        with self._lock:
            daemon = self._daemon_24x7
        if daemon is not None:
            return daemon.get_status()
        from engine.autonomous_24x7_hunter import Autonomous24x7Config, Autonomous24x7Hunter

        # Use an isolated read-only throwaway probe so GET /api/daemon/status NEVER mutates
        # or races with cache clearers / SQLite paths registered on `self.memory_reclaimer`.
        probe_reclaimer = MemoryReclaimer(policy=self.memory_reclaimer.policy)
        probe = Autonomous24x7Hunter(
            Autonomous24x7Config(
                output_dir=str(self.reports_root / "autonomous_24x7"),
                hackerone_output_dir=str(self.reports_root / "hackerone"),
                dry_run=True,
            ),
            memory_reclaimer=probe_reclaimer,
        )
        status = probe.get_status()
        status["memory"] = self.memory_reclaimer.get_status()
        return status

    def start_daemon_24x7(
        self,
        payload: Optional[Dict[str, Any]] = None,
        *,
        daemon_factory: Optional[Callable[[Any], Any]] = None,
    ) -> Dict[str, Any]:
        from engine.autonomous_24x7_hunter import Autonomous24x7Config, Autonomous24x7Hunter
        from engine.hackerone_porter import is_cool_off_env_enabled

        body = dict(payload or {})
        sub_mode = str(body.get("submission_mode") or "draft_only").strip().lower()
        pre_auth = _parse_bool_flag(body.get("pre_authorized_submit"), False, field_name="pre_authorized_submit")
        dry_run = _parse_bool_flag(body.get("dry_run"), False, field_name="dry_run")
        cool_off = bool(
            _parse_bool_flag(body.get("cool_off_mode"), False, field_name="cool_off_mode")
            or is_cool_off_env_enabled()
        )
        save_draft_on_site = _parse_bool_flag(body.get("save_draft_on_site"), False, field_name="save_draft_on_site")
        use_browser = _parse_bool_flag(body.get("use_browser"), False, field_name="use_browser")
        delivery_mode = str(body.get("delivery_mode") or "api").strip().lower()
        if sub_mode == "auto_submit_clean" and not pre_auth:
            raise PermissionError(
                "Refusing to arm 24/7 auto_submit_clean without explicit pre_authorized_submit=True."
            )
        if sub_mode == "auto_submit_clean" and cool_off:
            raise PermissionError(
                "Refusing to arm 24/7 auto_submit_clean while cool-off lock "
                "(cool_off_mode=True or RFCHUNT_HACKERONE_COOL_OFF=1) is active."
            )
        if sub_mode == "auto_submit_clean" and delivery_mode == "browser" and not dry_run:
            raise ValueError(
                "Unattended 24/7 auto_submit_clean in Mission Control cannot use delivery_mode='browser' "
                "(browser sessions block on input() and would deadlock the background thread); "
                "use delivery_mode='api' instead."
            )
        if save_draft_on_site and not dry_run:
            raise ValueError(
                "Unattended 24/7 mode in Mission Control cannot use save_draft_on_site=True "
                "(Playwright site-draft sessions block on input() and would deadlock the background thread)."
            )

        cycle_interval_sec = _parse_float_field(body.get("cycle_interval_sec"), 300.0, field_name="cycle_interval_sec")
        submit_cooldown_sec = _parse_float_field(body.get("submit_cooldown_sec"), 86400.0, field_name="submit_cooldown_sec")
        raw_v_cd = body.get("violation_cooldown_sec")
        violation_cooldown_sec = (
            None
            if raw_v_cd is None
            else _parse_float_field(raw_v_cd, submit_cooldown_sec, field_name="violation_cooldown_sec")
        )
        unchanged_repo_cooldown_sec = _parse_float_field(
            body.get("unchanged_repo_cooldown_sec"), 3600.0, field_name="unchanged_repo_cooldown_sec"
        )
        burst_interval_sec = _parse_float_field(body.get("burst_interval_sec"), 5.0, field_name="burst_interval_sec")
        max_idle_interval_sec = _parse_float_field(body.get("max_idle_interval_sec"), 1800.0, field_name="max_idle_interval_sec")
        heartbeat_interval_sec = _parse_float_field(body.get("heartbeat_interval_sec"), 30.0, field_name="heartbeat_interval_sec")
        swarm_mode = _parse_bool_flag(body.get("swarm_mode"), False, field_name="swarm_mode")
        swarm_workers = max(0, _parse_int_field(body.get("swarm_workers"), 0, field_name="swarm_workers"))
        swarm_dispatch_config = str(body.get("swarm_dispatch_config") or "").strip() or None
        if swarm_workers > 0 or swarm_dispatch_config:
            swarm_mode = True
        swarm_board_enabled = _parse_bool_flag(body.get("swarm_board_enabled"), True, field_name="swarm_board_enabled")
        req_tier = str(body.get("memory_tier") or "auto").strip().lower() or "auto"
        req_unload = str(body.get("ollama_unload_policy") or "auto").strip().lower() or "auto"
        raw_max_har = body.get("max_retained_har_files")
        max_retained_har = (
            None
            if raw_max_har is None
            else max(0, _parse_int_field(raw_max_har, 0, field_name="max_retained_har_files"))
        )
        raw_max_cdirs = body.get("max_retained_cycle_dirs")
        max_retained_cdirs = (
            None
            if raw_max_cdirs is None
            else max(0, _parse_int_field(raw_max_cdirs, 0, field_name="max_retained_cycle_dirs"))
        )

        cfg = Autonomous24x7Config(
            output_dir=str(self.reports_root / "autonomous_24x7"),
            hackerone_output_dir=str(self.reports_root / "hackerone"),
            programs=_parse_str_list_field(body.get("programs"), field_name="programs"),
            local_repos=_parse_str_list_field(body.get("local_repos"), field_name="local_repos"),
            targets_dir=(str(body.get("targets_dir") or "").strip() or None),
            har_watch_dir=(str(body.get("har_watch_dir") or "").strip() or None),
            kitesurf_cdp=(str(body.get("kitesurf_cdp") or "").strip() or None),
            proxy_target=(str(body.get("proxy_target") or "").strip() or None),
            target_urls=_parse_str_list_field(body.get("target_urls"), field_name="target_urls"),
            authorized=_parse_bool_flag(body.get("authorized"), False, field_name="authorized"),
            enable_rea=_parse_bool_flag(body.get("enable_rea"), True, field_name="enable_rea"),
            enable_har_llm=_parse_bool_flag(body.get("enable_har_llm"), True, field_name="enable_har_llm"),
            enable_deep_audit=_parse_bool_flag(body.get("enable_deep_audit"), True, field_name="enable_deep_audit"),
            enable_poe_local_fallback=_parse_bool_flag(
                body.get("enable_poe_local_fallback"), True, field_name="enable_poe_local_fallback"
            ),
            intelligent_continuation=_parse_bool_flag(
                body.get("intelligent_continuation"), True, field_name="intelligent_continuation"
            ),
            git_pull_targets=_parse_bool_flag(body.get("git_pull_targets"), False, field_name="git_pull_targets"),
            unchanged_repo_cooldown_sec=unchanged_repo_cooldown_sec,
            burst_interval_sec=burst_interval_sec,
            max_idle_interval_sec=max_idle_interval_sec,
            force_ollama=_parse_bool_flag(body.get("force_ollama"), True, field_name="force_ollama"),
            use_browser=use_browser,
            save_draft_on_site=save_draft_on_site,
            cool_off_mode=cool_off,
            submission_mode=sub_mode,
            pre_authorized_submit=pre_auth,
            delivery_mode=delivery_mode,
            eager_drafts=_parse_bool_flag(body.get("eager_drafts"), True, field_name="eager_drafts"),
            stage_unresolved_local_drafts=_parse_bool_flag(
                body.get("stage_unresolved_local_drafts"),
                True,
                field_name="stage_unresolved_local_drafts",
            ),
            enable_auto_triage=_parse_bool_flag(body.get("enable_auto_triage"), True, field_name="enable_auto_triage"),
            archive_triaged_fp_drafts=_parse_bool_flag(
                body.get("archive_triaged_fp_drafts"),
                True,
                field_name="archive_triaged_fp_drafts",
            ),
            fast_race_mode=_parse_bool_flag(body.get("fast_race_mode"), True, field_name="fast_race_mode"),
            post_immediately_mid_cycle=_parse_bool_flag(
                body.get("post_immediately_mid_cycle"),
                True,
                field_name="post_immediately_mid_cycle",
            ),
            max_cycles=_parse_int_field(body.get("max_cycles"), 0, field_name="max_cycles"),
            cycle_interval_sec=cycle_interval_sec,
            submit_cooldown_sec=submit_cooldown_sec,
            violation_cooldown_sec=violation_cooldown_sec,
            auto_resume_after_violation_cooldown=_parse_bool_flag(
                body.get("auto_resume_after_violation_cooldown"),
                True,
                field_name="auto_resume_after_violation_cooldown",
            ),
            max_submissions_per_24h=_parse_int_field(
                body.get("max_submissions_per_24h"), 1, field_name="max_submissions_per_24h"
            ),
            memory_tier=req_tier,
            ollama_unload_policy=req_unload,
            max_retained_har_files=max_retained_har,
            max_retained_cycle_dirs=max_retained_cdirs,
            heartbeat_interval_sec=heartbeat_interval_sec,
            swarm_mode=swarm_mode,
            swarm_workers=swarm_workers,
            swarm_dispatch_config=swarm_dispatch_config,
            swarm_board_enabled=swarm_board_enabled,
            dry_run=dry_run,
        )

        # Pure read-only dry-run plan: NEVER mutate `self._daemon_24x7`, NEVER touch
        # `self.memory_reclaimer`, and NEVER broadcast a fake RUNNING state over SSE.
        if cfg.dry_run:
            dry_reclaimer = MemoryReclaimer(
                tier_override=cfg.memory_tier,
                ollama_unload_policy=cfg.ollama_unload_policy,
                ollama_endpoint=cfg.ollama_endpoint,
                sqlite_paths=(self.db_path,),
                har_dir=Path(cfg.output_dir) / "captured_hars",
                cycle_output_dir=Path(cfg.output_dir),
            )
            dry_daemon = daemon_factory(cfg) if daemon_factory is not None else Autonomous24x7Hunter(
                cfg,
                memory_reclaimer=dry_reclaimer,
            )
            return dry_daemon.build_dry_run_plan()

        if (
            req_tier != "auto"
            or req_unload != "auto"
            or max_retained_har is not None
            or max_retained_cdirs is not None
        ):
            daemon_reclaimer = MemoryReclaimer(
                tier_override=cfg.memory_tier,
                ollama_unload_policy=cfg.ollama_unload_policy,
                ollama_endpoint=cfg.ollama_endpoint,
                sqlite_paths=(self.db_path,),
                har_dir=Path(cfg.output_dir) / "captured_hars",
                cycle_output_dir=Path(cfg.output_dir),
            )
            daemon_reclaimer.register_cache_clearer(
                "mission_control_bounded_buffers",
                self._trim_in_memory_buffers,
            )
        else:
            daemon_reclaimer = self.memory_reclaimer

        with self._lock:
            if self._daemon_24x7 is not None and self._daemon_24x7.is_running():
                return {"status": "already_running", **self._daemon_24x7.get_status()}
            daemon = daemon_factory(cfg) if daemon_factory is not None else Autonomous24x7Hunter(
                cfg,
                memory_reclaimer=daemon_reclaimer,
            )
            self._daemon_24x7 = daemon
            res = daemon.start_background()
        self._broadcast("daemon_24x7_started", {"state": res.get("state", "RUNNING"), "dry_run": False})
        return res

    def stop_daemon_24x7(self) -> Dict[str, Any]:
        with self._lock:
            daemon = self._daemon_24x7
        if daemon is None:
            return {"status": "not_running", "running": False}
        daemon.stop(timeout=5.0)
        st = daemon.get_status()
        self._broadcast("daemon_24x7_stopped", {"state": st.get("state", "STOPPED")})
        return {"status": "stopped", **st}

    def store_hackerone_drafts(self, port_result: Dict[str, Any]) -> None:
        campaign = dict(port_result.get("campaign") or {})
        policy_rules = dict(port_result.get("policy_rules") or {})
        rl_priors = port_result.get("gmail_h1_rl_priors")
        with self._lock:
            for d in port_result.get("drafts") or []:
                did = str(d.get("draft_id") or "").strip()
                if not did:
                    continue
                self._hackerone_drafts[did] = {
                    "draft": dict(d),
                    "campaign": campaign,
                    "policy_rules": policy_rules,
                    "rl_priors": rl_priors if isinstance(rl_priors, dict) else None,
                    "submitted": False,
                    "submission_receipt": None,
                }

    def get_hackerone_draft(self, draft_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            rec = self._hackerone_drafts.get(str(draft_id or "").strip())
            return dict(rec) if rec is not None else None

    def list_hackerone_drafts(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [dict(v["draft"], submitted=bool(v.get("submitted"))) for v in self._hackerone_drafts.values()]

    def mark_hackerone_draft_submitted(self, draft_id: str, receipt: Dict[str, Any]) -> None:
        did = str(draft_id or "").strip()
        with self._lock:
            rec = self._hackerone_drafts.get(did)
            if rec is not None:
                rec["submitted"] = True
                rec["submission_receipt"] = dict(receipt)
        self._broadcast("hackerone_report_submitted", {"draft_id": did, "receipt": dict(receipt)})

    def close(self) -> None:
        with self._lock:
            daemon = self._daemon_24x7
        if daemon is not None:
            try:
                daemon.stop(timeout=3.0)
            except Exception:
                pass
        self._pool.shutdown(wait=False, cancel_futures=True)

    def subscribe_events(self) -> queue.Queue:
        q: queue.Queue = queue.Queue(maxsize=128)
        with self._lock:
            self._subscribers.append(q)
        return q

    def unsubscribe_events(self, q: queue.Queue) -> None:
        with self._lock:
            if q in self._subscribers:
                self._subscribers.remove(q)

    def _broadcast(self, event_type: str, payload: Dict[str, Any]) -> None:
        evt = {
            "event": event_type,
            "timestamp": _utc_now_iso(),
            "data": payload,
        }
        with self._lock:
            dead: List[queue.Queue] = []
            for q in self._subscribers:
                try:
                    q.put_nowait(evt)
                except queue.Full:
                    dead.append(q)
            for q in dead:
                self._subscribers.remove(q)

    def create_approval_request(
        self,
        *,
        task_id: str,
        action_type: str,
        target: str,
        reason: str,
    ) -> PendingApproval:
        aid = f"APR-{secrets.token_hex(4).upper()}"
        rec = PendingApproval(
            approval_id=aid,
            task_id=task_id,
            action_type=action_type,
            target=target,
            reason=reason,
        )
        with self._lock:
            self._approvals[aid] = rec
        self._broadcast("approval_requested", rec.to_dict())
        return rec

    def decide_approval(self, approval_id: str, decision: str) -> Optional[PendingApproval]:
        norm = str(decision or "").strip().lower()
        if norm not in ("approved", "denied"):
            raise ValueError("Decision must be 'approved' or 'denied'")
        with self._lock:
            rec = self._approvals.get(approval_id)
            if rec is None:
                return None
            rec.status = norm
            rec.decided_at = _utc_now_iso()
        self._broadcast("approval_decided", rec.to_dict())
        return rec

    def list_approvals(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [a.to_dict() for a in self._approvals.values()]

    def submit_task(
        self,
        *,
        target: str,
        mode: str = "repo_all",
        authorized: bool = False,
        strict_poe: bool = True,
        enable_external_scanners: bool = False,
        scan_profile: str = "general",
    ) -> LifecycleTask:
        clean_target = str(target or "").strip()
        if not clean_target:
            raise ValueError("Target path or host is required.")
        norm_mode = str(mode or "repo_all").strip().lower()
        if norm_mode not in ("repo_all", "network_lifecycle", "deep_audit"):
            raise ValueError(f"Unsupported task mode: {norm_mode}")

        from engine.scan_accuracy_gate import resolve_scan_profile

        eff_scan_profile = resolve_scan_profile(scan_profile)

        is_local_path = os.path.exists(clean_target)
        if not is_local_path:
            parsed = urlparse(clean_target if "://" in clean_target else f"http://{clean_target}")
            host_only = parsed.hostname or clean_target
            ok, reason = validate_and_authorize_target(host_only, authorized=bool(authorized))
            if not ok:
                raise PermissionError(f"Target '{clean_target}' blocked by SSRF/authorization guard: {reason}")

        tid = f"MC-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}-{secrets.token_hex(3).upper()}"
        task_reports = str((self.reports_root / tid).resolve(strict=False))
        task = LifecycleTask(
            task_id=tid,
            mode=norm_mode,
            target=clean_target,
            authorized=bool(authorized),
            strict_poe=bool(strict_poe),
            enable_external_scanners=bool(enable_external_scanners),
            scan_profile=eff_scan_profile,
            reports_dir=task_reports,
        )
        with self._lock:
            self._tasks[tid] = task
            self._assets[clean_target] = {
                "asset_id": f"ASSET-{len(self._assets) + 1:04d}",
                "target": clean_target,
                "kind": "LOCAL_REPOSITORY" if is_local_path else "NETWORK_ENDPOINT",
                "last_task_id": tid,
                "status": "scheduled",
                "updated_at": _utc_now_iso(),
            }
        self._broadcast("task_created", task.to_dict())
        fut = self._pool.submit(self._execute_task, tid)
        with self._lock:
            self._futures[tid] = fut
        return task

    def _execute_task(self, task_id: str) -> None:
        with self._lock:
            task = self._tasks.get(task_id)
            if task is None or task.status == "cancelled":
                return
            task.status = "running"
            task.started_at = _utc_now_iso()
        self._broadcast("task_started", {"task_id": task_id, "target": task.target, "mode": task.mode})

        try:
            is_local_path = os.path.exists(task.target)
            if self._scan_runner is not None:
                runner_kwargs: Dict[str, Any] = {
                    "target": task.target,
                    "mode": task.mode,
                    "reports_dir": task.reports_dir,
                    "authorized": task.authorized,
                    "strict_poe": task.strict_poe,
                    "enable_external_scanners": task.enable_external_scanners,
                }
                try:
                    sig = inspect.signature(self._scan_runner)
                    if "scan_profile" in sig.parameters or any(
                        p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
                    ):
                        runner_kwargs["scan_profile"] = task.scan_profile
                except Exception:
                    pass
                res = self._scan_runner(**runner_kwargs)
            else:
                from database import Database
                from engine.mantis_integrator import run_unified_all_scans

                task_db = Database(self.db_path)
                try:
                    kwargs: Dict[str, Any] = {
                        "reports_dir": task.reports_dir,
                        "db": task_db,
                        "strict_poe": task.strict_poe,
                        "include_leads": False,
                        "authorized": task.authorized,
                        "quiet": True,
                        "scan_profile": task.scan_profile,
                    }
                    if is_local_path:
                        kwargs["repo"] = task.target
                    else:
                        kwargs["remote_target"] = task.target
                        if task.mode == "network_lifecycle" and task.enable_external_scanners:
                            kwargs["enable_external_discovery"] = True
                            kwargs["enable_external_nuclei"] = True
                    res = run_unified_all_scans(**kwargs)
                finally:
                    task_db.close()

            with self._lock:
                if task.status == "cancelled":
                    return
                verified = list(res.get("verified_exploits") or [])
                deterministic = list(res.get("deterministic_static_findings") or [])
                speculative = list(res.get("speculative_hypotheses") or [])
                for item in verified:
                    self._verified_exploits.append({**item, "task_id": task_id})
                for item in deterministic:
                    self._deterministic_static.append({**item, "task_id": task_id})
                for item in speculative:
                    self._speculative_hypotheses.append({**item, "task_id": task_id})

                merkle_snap = dict(res.get("merkle_audit") or {})
                if merkle_snap:
                    merkle_snap["task_id"] = task_id
                    sth = merkle_snap.get("signed_tree_head")
                    merkle_snap["sth_verified"] = (
                        MerkleAuditTrail.verify_signed_tree_head(sth)
                        if isinstance(sth, dict)
                        else False
                    )
                    self._merkle_snapshots.append(merkle_snap)

                task.summary = {
                    "verified_exploits_count": len(verified),
                    "deterministic_static_count": len(deterministic),
                    "speculative_hypotheses_count": len(speculative),
                    "severity_counts": dict(res.get("severity_counts") or {}),
                    "speculative_severity_counts": dict(res.get("speculative_severity_counts") or {}),
                    "merkle_status": merkle_snap.get("status", "unknown"),
                    "defensive_status": (res.get("defensive_intelligence") or {}).get("status", "unknown"),
                    "report_files": dict(res.get("report_files") or {}),
                }
                task.status = "completed"
                task.completed_at = _utc_now_iso()
                if task.target in self._assets:
                    self._assets[task.target]["status"] = "audited"
                    self._assets[task.target]["updated_at"] = _utc_now_iso()
                    self._assets[task.target]["verified_count"] = len(verified)
                    self._assets[task.target]["deterministic_count"] = len(deterministic)
            self._broadcast("task_completed", task.to_dict())
            self._trim_in_memory_buffers()
        except Exception as exc:
            with self._lock:
                task.status = "failed"
                task.error = str(exc)
                task.completed_at = _utc_now_iso()
                if task.target in self._assets:
                    self._assets[task.target]["status"] = "failed"
                    self._assets[task.target]["updated_at"] = _utc_now_iso()
            self._broadcast("task_failed", {"task_id": task_id, "error": str(exc)})

    def cancel_task(self, task_id: str) -> Optional[LifecycleTask]:
        with self._lock:
            task = self._tasks.get(task_id)
            if task is None:
                return None
            if task.status in ("queued", "running"):
                task.status = "cancelled"
                task.completed_at = _utc_now_iso()
                fut = self._futures.get(task_id)
                if fut is not None:
                    fut.cancel()
        self._broadcast("task_cancelled", {"task_id": task_id})
        return task

    def retest_task(self, task_id: str) -> Optional[LifecycleTask]:
        with self._lock:
            orig = self._tasks.get(task_id)
            if orig is None:
                return None
            retest_entry = {
                "retest_at": _utc_now_iso(),
                "source_task_id": task_id,
                "target": orig.target,
                "mode": orig.mode,
            }
            orig.retest_history.append(retest_entry)
        return self.submit_task(
            target=orig.target,
            mode=orig.mode,
            authorized=orig.authorized,
            strict_poe=orig.strict_poe,
            enable_external_scanners=orig.enable_external_scanners,
            scan_profile=orig.scan_profile,
        )

    def get_task(self, task_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            t = self._tasks.get(task_id)
            return t.to_dict() if t is not None else None

    def list_tasks(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [t.to_dict() for t in self._tasks.values()]

    def list_assets(self) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self._assets.values())

    def get_findings(self, lane: str = "primary") -> Dict[str, Any]:
        norm = str(lane or "primary").strip().lower()
        with self._lock:
            v = list(self._verified_exploits)
            d = list(self._deterministic_static)
            s = list(self._speculative_hypotheses)
        if norm == "verified":
            items = v
        elif norm == "deterministic":
            items = d
        elif norm == "speculative":
            items = s
        elif norm == "all":
            items = v + d + s
        else:  # primary = verified + deterministic (narrow zero-noise signal by default)
            items = v + d
        return {
            "lane": norm,
            "strict_evidence_separation": True,
            "counts": {
                "verified_exploits": len(v),
                "deterministic_static": len(d),
                "speculative_hypotheses": len(s),
            },
            "items": items,
        }

    def get_merkle_status(self) -> Dict[str, Any]:
        with self._lock:
            snaps = list(self._merkle_snapshots)
        return {
            "total_snapshots": len(snaps),
            "latest": snaps[-1] if snaps else {
                "status": "no_live_differential_wire_findings",
                "total_leaves": 0,
                "confirmed_leaves": 0,
                "sth_verified": True,
            },
            "snapshots": snaps[-20:],
        }


def _render_mission_control_html(session_token: str) -> str:
    """Renders the self-hosted Mission Control SPA with strict DOM escaping and token header auth."""
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>RFCHunt Mission Control — Full-Lifecycle Security Orchestrator</title>
<style>
  :root {{
    --bg: #0b0f19;
    --panel: #131a29;
    --border: #253047;
    --text: #e2e8f0;
    --muted: #94a3b8;
    --accent: #38bdf8;
    --verified: #ef4444;
    --deterministic: #f59e0b;
    --speculative: #64748b;
    --ok: #22c55e;
  }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: var(--bg); color: var(--text); }}
  header {{ padding: 18px 24px; border-bottom: 1px solid var(--border); display: flex; justify-content: space-between; align-items: center; background: #0f1625; }}
  header h1 {{ margin: 0; font-size: 20px; letter-spacing: 0.3px; }}
  .pill {{ font-size: 12px; padding: 4px 10px; border-radius: 999px; background: rgba(34,197,94,0.15); color: var(--ok); border: 1px solid rgba(34,197,94,0.4); }}
  main {{ max-width: 1320px; margin: 0 auto; padding: 20px 24px; display: grid; gap: 18px; }}
  .cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 14px; }}
  .card {{ background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 16px; }}
  .card .label {{ font-size: 12px; text-transform: uppercase; color: var(--muted); letter-spacing: 0.6px; }}
  .card .val {{ font-size: 28px; font-weight: 700; margin-top: 6px; }}
  .val.verified {{ color: var(--verified); }}
  .val.deterministic {{ color: var(--deterministic); }}
  .val.speculative {{ color: var(--speculative); }}
  .val.ok {{ color: var(--ok); }}
  .panel {{ background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 18px; }}
  .panel h2 {{ margin: 0 0 12px 0; font-size: 15px; color: var(--accent); }}
  .row {{ display: flex; gap: 10px; flex-wrap: wrap; align-items: center; }}
  input, select, button {{ background: #0b1120; color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 8px 12px; font-size: 13px; }}
  input {{ min-width: 280px; flex: 1; }}
  button {{ cursor: pointer; background: #1d4ed8; border-color: #2563eb; font-weight: 600; }}
  button.submit-clean {{ background: #15803d; border-color: #16a34a; color: #f8fafc; }}
  button.submit-clean:disabled, button.submit-blocked {{ background: #1e293b; border-color: #334155; color: #94a3b8; cursor: not-allowed; }}
  .badge-clean {{ color: #22c55e; font-weight: 600; }}
  .badge-blocked {{ color: #f59e0b; font-weight: 600; }}
  button.tab {{ background: #111827; border-color: var(--border); font-weight: 500; }}
  button.tab.active {{ background: #1e293b; border-color: var(--accent); color: var(--accent); }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 12px; font-size: 13px; }}
  th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); }}
  th {{ color: var(--muted); font-weight: 600; }}
  .muted {{ color: var(--muted); font-size: 12px; }}
</style>
</head>
<body>
<header>
  <div>
    <h1>RFCHunt Mission Control</h1>
    <div class="muted">Self-Hosted Full-Lifecycle Orchestrator &bull; Strict 3-Lane Evidence Separation Active</div>
  </div>
  <span class="pill" id="sse-status">LIVE SSE CONNECTED</span>
</header>
<main>
  <section class="cards">
    <div class="card"><div class="label">Lane 1: Verified Exploits (POE=3)</div><div class="val verified" id="cnt-verified">0</div></div>
    <div class="card"><div class="label">Lane 2: Deterministic Static Invariants</div><div class="val deterministic" id="cnt-deterministic">0</div></div>
    <div class="card"><div class="label">Lane 3: Speculative Hypotheses (Isolated)</div><div class="val speculative" id="cnt-speculative">0</div></div>
    <div class="card"><div class="label">RFC 6962 Merkle STH</div><div class="val ok" id="merkle-state">VERIFIED</div></div>
  </section>

  <section class="panel">
    <h2>Turnkey Scan &amp; Lifecycle Launcher</h2>
    <div class="row">
      <input id="target-input" placeholder="Local repo path (e.g. D:\\repo) or authorized host (e.g. 127.0.0.1:8080)" />
      <select id="mode-select">
        <option value="repo_all">Unified --all (Strict 3-Lane Precision)</option>
        <option value="network_lifecycle">Turnkey Network Lifecycle (Discovery + Dual-Graph + Retest)</option>
        <option value="deep_audit">Deep White-Box Repo Audit</option>
      </select>
      <label class="muted"><input type="checkbox" id="auth-check" style="min-width:auto;" /> Authorized Target</label>
      <button id="launch-btn">Launch Audit</button>
    </div>
    <div class="muted" id="launch-msg" style="margin-top:8px;"></div>
  </section>

  <section class="panel">
    <h2>3-Lane Evidence Explorer</h2>
    <div class="row">
      <button class="tab active" data-lane="primary">Primary Signal (Lane 1 + Lane 2)</button>
      <button class="tab" data-lane="verified">Lane 1: Verified Exploits (POE=3)</button>
      <button class="tab" data-lane="deterministic">Lane 2: Deterministic Static</button>
      <button class="tab" data-lane="speculative">Lane 3: Speculative Hypotheses (Capped &le; LOW)</button>
    </div>
    <table>
      <thead><tr><th>Lane</th><th>Severity</th><th>Rule</th><th>Scanner</th><th>Location</th><th>Title</th></tr></thead>
      <tbody id="findings-body"></tbody>
    </table>
  </section>

  <section class="panel">
    <h2>Lifecycle Tasks &amp; Asset Coverage</h2>
    <table>
      <thead><tr><th>Task ID</th><th>Mode</th><th>Target</th><th>Status</th><th>Primary / Speculative</th><th>Actions</th></tr></thead>
      <tbody id="tasks-body"></tbody>
    </table>
  </section>

  <section class="panel">
    <h2>HackerOne Campaign &amp; HITL Report Porter (--hackerone)</h2>
    <div class="row">
      <input id="h1-program-input" placeholder="HackerOne program handle (e.g. anthropic-vdp)" />
      <select id="h1-sev-select">
        <option value="high" selected>Min Severity: High</option>
        <option value="critical">Min Severity: Critical</option>
      </select>
      <select id="h1-delivery-select">
        <option value="api" selected>Submit via: HackerOne API v1</option>
        <option value="browser">Submit via: Browser Submit Button</option>
      </select>
      <label class="muted"><input type="checkbox" id="h1-cooloff-check" style="min-width:auto;" /> Cool-Off Lock</label>
      <button id="h1-port-btn">Build HITL Drafts</button>
    </div>
    <div class="muted" id="h1-msg" style="margin-top:8px;">Strict Anti-Slop &amp; Zero-Violation Gate: Only HIGH/CRITICAL drafts with 0 policy/accuracy violations unlock the Submit Report button after draft creation.</div>
    <table>
      <thead><tr><th>Draft ID</th><th>Severity</th><th>Weakness</th><th>Scope</th><th>Violation Gate</th><th>Title</th><th>Submit / Form</th></tr></thead>
      <tbody id="h1-drafts-body"></tbody>
    </table>
  </section>

  <section class="panel">
    <h2>24/7 Autonomous Hunter &amp; Auto-Memory Guard</h2>
    <div class="row">
      <input id="d24-programs" placeholder="Programs CSV (e.g. shopify,gitlab)" />
      <select id="d24-sub-mode">
        <option value="draft_only" selected>Mode: Draft-Only (Safe Default)</option>
        <option value="auto_submit_clean">Mode: Auto-Submit Clean (0 Violations + Cooldown)</option>
      </select>
      <label class="muted"><input type="checkbox" id="d24-preauth" style="min-width:auto;" /> Pre-Authorized Submit</label>
      <button id="d24-start-btn">Start 24/7</button>
      <button id="d24-stop-btn" class="tab">Stop 24/7</button>
      <button id="mem-reclaim-btn" class="tab">Free Memory Now</button>
    </div>
    <div class="muted" id="d24-status-msg" style="margin-top:8px;">Loading 24/7 daemon &amp; adaptive hardware memory status...</div>
  </section>
</main>
<script>
const TOKEN = {json.dumps(session_token)};
let activeLane = 'primary';

function tdText(tr, txt) {{
  const td = document.createElement('td');
  td.textContent = String(txt ?? '');
  tr.appendChild(td);
}}

async function refreshAll() {{
  const [fRes, tRes, mRes] = await Promise.all([
    fetch('/api/findings?lane=' + encodeURIComponent(activeLane)),
    fetch('/api/tasks'),
    fetch('/api/merkle'),
  ]);
  const fData = await fRes.json();
  const tData = await tRes.json();
  const mData = await mRes.json();

  document.getElementById('cnt-verified').textContent = fData.counts.verified_exploits;
  document.getElementById('cnt-deterministic').textContent = fData.counts.deterministic_static;
  document.getElementById('cnt-speculative').textContent = fData.counts.speculative_hypotheses;
  document.getElementById('merkle-state').textContent =
    (mData.latest && mData.latest.sth_verified) ? ('STH OK (' + (mData.latest.total_leaves || 0) + ' leaves)') : 'UNVERIFIED';

  const fb = document.getElementById('findings-body');
  fb.replaceChildren();
  (fData.items || []).slice(0, 100).forEach(it => {{
    const tr = document.createElement('tr');
    tdText(tr, it.evidence_lane || 'DETERMINISTIC_STATIC');
    tdText(tr, it.severity || 'INFO');
    tdText(tr, it.rule_id || '');
    tdText(tr, it.scanner || '');
    tdText(tr, (it.file_path || '') + ':' + (it.line_number || 1));
    tdText(tr, it.title || '');
    fb.appendChild(tr);
  }});

  const tb = document.getElementById('tasks-body');
  tb.replaceChildren();
  (tData.tasks || []).forEach(tk => {{
    const tr = document.createElement('tr');
    tdText(tr, tk.task_id);
    tdText(tr, tk.mode);
    tdText(tr, tk.target);
    tdText(tr, tk.status);
    const s = tk.summary || {{}};
    tdText(tr, ((s.verified_exploits_count || 0) + (s.deterministic_static_count || 0)) + ' / ' + (s.speculative_hypotheses_count || 0));
    const actTd = document.createElement('td');
    const rbtn = document.createElement('button');
    rbtn.textContent = 'Retest';
    rbtn.onclick = async () => {{
      await fetch('/api/tasks/' + encodeURIComponent(tk.task_id) + '/retest', {{
        method: 'POST',
        headers: {{ 'X-RFCHunt-Token': TOKEN }}
      }});
      refreshAll();
    }};
    actTd.appendChild(rbtn);
    tr.appendChild(actTd);
    tb.appendChild(tr);
  }});
}}

document.querySelectorAll('button.tab').forEach(btn => {{
  btn.addEventListener('click', () => {{
    document.querySelectorAll('button.tab').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    activeLane = btn.getAttribute('data-lane');
    refreshAll();
  }});
}});

document.getElementById('launch-btn').addEventListener('click', async () => {{
  const target = document.getElementById('target-input').value.trim();
  const mode = document.getElementById('mode-select').value;
  const authorized = document.getElementById('auth-check').checked;
  const msg = document.getElementById('launch-msg');
  const res = await fetch('/api/tasks', {{
    method: 'POST',
    headers: {{ 'Content-Type': 'application/json', 'X-RFCHunt-Token': TOKEN }},
    body: JSON.stringify({{ target, mode, authorized, strict_poe: true }})
  }});
  const body = await res.json();
  msg.textContent = res.ok ? ('Launched task ' + body.task.task_id) : ('Error: ' + (body.error || res.status));
  refreshAll();
}});

document.getElementById('h1-port-btn').addEventListener('click', async () => {{
  const program = document.getElementById('h1-program-input').value.trim();
  const min_severity = document.getElementById('h1-sev-select').value;
  const delivery_mode = document.getElementById('h1-delivery-select').value;
  const cool_off_mode = document.getElementById('h1-cooloff-check').checked;
  const msg = document.getElementById('h1-msg');
  const res = await fetch('/api/hackerone/preview', {{
    method: 'POST',
    headers: {{ 'Content-Type': 'application/json', 'X-RFCHunt-Token': TOKEN }},
    body: JSON.stringify({{ program_handle: program, min_severity, cool_off_mode }})
  }});
  const body = await res.json();
  if (!res.ok) {{
    msg.textContent = 'Error: ' + (body.error || res.status);
    return;
  }}
  const cleanCnt = Number(body.zero_violation_drafts_count || 0);
  msg.textContent = 'Built ' + body.eligible_drafts_count + ' HITL draft(s) for ' + body.campaign.handle + ' (' + cleanCnt + ' with 0 violations ready to submit; rejected ' + body.rejected_findings_count + ' items).';
  const hb = document.getElementById('h1-drafts-body');
  hb.replaceChildren();
  (body.drafts || []).forEach(d => {{
    const tr = document.createElement('tr');
    const gate = d.submission_gate || {{ can_submit: false, violation_count: Number(d.submission_violation_count || 1), violations: d.submission_violations || [] }};
    const canSubmit = Boolean(gate.can_submit) && Number(gate.violation_count || 0) === 0;
    const vCodes = (gate.violations || []).map(v => v.code || v.message || 'violation').join(', ');

    tdText(tr, d.draft_id);
    tdText(tr, (d.severity_rating || '').toUpperCase());
    tdText(tr, d.weakness_cwe);
    tdText(tr, d.scope_match_status);

    const gateTd = document.createElement('td');
    const badge = document.createElement('span');
    badge.className = canSubmit ? 'badge-clean' : 'badge-blocked';
    badge.textContent = canSubmit ? '0 Violations — Ready' : (String(gate.violation_count || 0) + ' Violation(s) — Blocked');
    if (vCodes) {{ badge.title = vCodes; }}
    gateTd.appendChild(badge);
    tr.appendChild(gateTd);

    tdText(tr, d.title);

    const actTd = document.createElement('td');
    const actRow = document.createElement('div');
    actRow.className = 'row';

    const sbtn = document.createElement('button');
    sbtn.setAttribute('data-draft-id', d.draft_id);
    if (canSubmit) {{
      sbtn.className = 'submit-clean';
      sbtn.textContent = 'Submit Report';
      sbtn.onclick = async () => {{
        const ok = window.confirm('Confirm submitting zero-violation draft ' + d.draft_id + ' to ' + d.program_handle + ' via ' + delivery_mode + '?');
        if (!ok) {{ return; }}
        sbtn.disabled = true;
        sbtn.textContent = 'Submitting...';
        const sRes = await fetch('/api/hackerone/submit', {{
          method: 'POST',
          headers: {{ 'Content-Type': 'application/json', 'X-RFCHunt-Token': TOKEN }},
          body: JSON.stringify({{
            draft_id: d.draft_id,
            hitl_approved: true,
            delivery_mode,
            cool_off_mode: false
          }})
        }});
        const sBody = await sRes.json();
        if (sRes.ok && sBody.submitted) {{
          sbtn.textContent = 'Submitted' + (sBody.remote_id ? (' #' + sBody.remote_id) : '');
          msg.textContent = 'Submitted ' + d.draft_id + ' to ' + d.program_handle + ' (0 violations).';
        }} else {{
          sbtn.disabled = false;
          sbtn.textContent = 'Submit Report';
          msg.textContent = 'Submission blocked/failed: ' + (sBody.error || (sBody.submission_gate && sBody.submission_gate.summary) || sBody.status || sRes.status);
        }}
      }};
    }} else {{
      sbtn.className = 'submit-blocked';
      sbtn.disabled = true;
      sbtn.textContent = 'Blocked (' + String(gate.violation_count || 0) + ')';
      sbtn.title = vCodes || 'Policy violations block submission';
    }}
    actRow.appendChild(sbtn);

    const a = document.createElement('a');
    a.href = d.submit_url;
    a.target = '_blank';
    a.rel = 'noopener noreferrer';
    a.style.color = '#38bdf8';
    a.textContent = 'Open HackerOne Form';
    actRow.appendChild(a);

    actTd.appendChild(actRow);
    tr.appendChild(actTd);
    hb.appendChild(tr);
  }});
}});

const es = new EventSource('/api/events');
es.onmessage = () => refreshAll();
es.onerror = () => {{ document.getElementById('sse-status').textContent = 'RECONNECTING...'; }};

async function refreshDaemonStatus() {{
  try {{
    const res = await fetch('/api/daemon/status');
    const st = await res.json();
    const mem = (st.memory && st.memory.snapshot) ? st.memory.snapshot : {{}};
    const cd = st.cooldown || {{}};
    const vb = st.violation_breaker || {{}};
    document.getElementById('d24-status-msg').textContent =
      'Daemon: ' + (st.running ? 'RUNNING' : (st.state || 'IDLE')) +
      ' | Cycles: ' + (st.cycles_completed || 0) +
      ' | Submitted: ' + ((st.totals && st.totals.submitted) || 0) +
      ' | Cooldown: ' + (cd.cooldown_active ? (Math.round(cd.cooldown_remaining_sec || 0) + 's') : 'CLEAR') +
      ' | Violations Breaker: ' + (vb.tripped ? ('TRIPPED: ' + vb.reason) : 'OK') +
      ' | Memory Tier: ' + (mem.memory_tier || 'auto') +
      ' (' + (mem.free_ram_gb ?? '?') + '/' + (mem.total_ram_gb ?? '?') + ' GB free, RSS ' + (mem.process_rss_mb ?? '?') + ' MB)';
  }} catch (e) {{}}
}}

document.getElementById('d24-start-btn').addEventListener('click', async () => {{
  const progs = document.getElementById('d24-programs').value.split(',').map(s => s.trim()).filter(Boolean);
  const submission_mode = document.getElementById('d24-sub-mode').value;
  const pre_authorized_submit = document.getElementById('d24-preauth').checked;
  const res = await fetch('/api/daemon/start', {{
    method: 'POST',
    headers: {{ 'Content-Type': 'application/json', 'X-RFCHunt-Token': TOKEN }},
    body: JSON.stringify({{ programs: progs, submission_mode, pre_authorized_submit }})
  }});
  const body = await res.json();
  document.getElementById('d24-status-msg').textContent = res.ok ? ('24/7 Started: ' + (body.status || 'ok')) : ('Error: ' + (body.error || res.status));
  refreshDaemonStatus();
}});

document.getElementById('d24-stop-btn').addEventListener('click', async () => {{
  await fetch('/api/daemon/stop', {{ method: 'POST', headers: {{ 'X-RFCHunt-Token': TOKEN }} }});
  refreshDaemonStatus();
}});

document.getElementById('mem-reclaim-btn').addEventListener('click', async () => {{
  const res = await fetch('/api/memory/reclaim', {{
    method: 'POST',
    headers: {{ 'Content-Type': 'application/json', 'X-RFCHunt-Token': TOKEN }},
    body: JSON.stringify({{ force_unload_ollama: true }})
  }});
  const body = await res.json();
  document.getElementById('d24-status-msg').textContent = res.ok
    ? ('Memory Reclaimed (' + body.memory_tier + '): RSS delta ' + body.reclaimed_rss_mb + ' MB, GC=' + body.gc_collected_objects + ', trim=' + body.os_trim_method)
    : ('Error: ' + (body.error || res.status));
}});

refreshAll();
refreshDaemonStatus();
</script>
</body>
</html>
"""


class MissionControlServer:
    """
    Self-hosted loopback-bound HTTP/SSE server exposing RFCHunt's interactive
    Mission Control SPA and full-lifecycle orchestration REST API.
    """

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 8789,
        allow_non_loopback: bool = False,
        orchestrator: Optional[MissionControlOrchestrator] = None,
        session_token: Optional[str] = None,
        hackerone_porter_factory: Optional[Callable[[str], Any]] = None,
        daemon_24x7_factory: Optional[Callable[[Any], Any]] = None,
    ) -> None:
        if not allow_non_loopback and not is_explicit_loopback_host(host):
            raise PermissionError(
                f"MissionControlServer refuses to bind non-loopback host {host!r} without allow_non_loopback=True."
            )
        self.host = host
        self.port = int(port)
        self.session_token = session_token or secrets.token_urlsafe(24)
        self.orchestrator = orchestrator or MissionControlOrchestrator()
        self._hackerone_porter_factory = hackerone_porter_factory
        self._daemon_24x7_factory = daemon_24x7_factory
        self._httpd: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None

    def _build_handler_cls(self):
        server_ref = self

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _is_valid_host_and_origin(self) -> bool:
                host_hdr = (self.headers.get("Host") or "").strip().lower()
                if host_hdr:
                    h_only = host_hdr.split(":")[0].strip("[]")
                    if server_ref.host in ("127.0.0.1", "localhost", "::1") and h_only not in ("127.0.0.1", "localhost", "::1"):
                        return False
                origin = (self.headers.get("Origin") or "").strip()
                if origin:
                    o_host = (urlparse(origin).hostname or "").lower()
                    if o_host and not is_explicit_loopback_host(o_host):
                        return False
                return True

            def _is_authenticated(self) -> bool:
                provided = (self.headers.get("X-RFCHunt-Token") or "").strip()
                if not provided:
                    auth = (self.headers.get("Authorization") or "").strip()
                    if auth.lower().startswith("bearer "):
                        provided = auth[7:].strip()
                if not provided:
                    return False
                return hmac.compare_digest(
                    provided.encode("utf-8"),
                    server_ref.session_token.encode("utf-8"),
                )

            def _send_json(self, code: int, payload: Dict[str, Any]) -> None:
                body = json.dumps(payload).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)

            def _read_json_body(self) -> Dict[str, Any]:
                length = int(self.headers.get("Content-Length") or "0")
                if length <= 0 or length > 1_048_576:
                    return {}
                raw = self.rfile.read(length)
                return json.loads(raw.decode("utf-8", errors="replace"))

            def do_GET(self) -> None:
                if not self._is_valid_host_and_origin():
                    self._send_json(HTTPStatus.FORBIDDEN, {"error": "Invalid Host/Origin header"})
                    return
                parsed = urlparse(self.path)
                path = parsed.path
                qs = parse_qs(parsed.query)

                if path in ("/", "/index.html"):
                    html_bytes = _render_mission_control_html(server_ref.session_token).encode("utf-8")
                    self.send_response(HTTPStatus.OK)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(html_bytes)))
                    self.send_header(
                        "Content-Security-Policy",
                        "default-src 'self' 'unsafe-inline'; object-src 'none'; frame-ancestors 'none'",
                    )
                    self.send_header("X-Content-Type-Options", "nosniff")
                    self.end_headers()
                    self.wfile.write(html_bytes)
                    return

                if path == "/api/health":
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "status": "ok",
                            "service": "rfchunt-mission-control",
                            "strict_evidence_separation": True,
                            "active_tasks": len(server_ref.orchestrator.list_tasks()),
                        },
                    )
                    return

                if path == "/api/tasks":
                    self._send_json(HTTPStatus.OK, {"tasks": server_ref.orchestrator.list_tasks()})
                    return

                if path.startswith("/api/tasks/"):
                    tid = path[len("/api/tasks/") :].strip("/")
                    t_data = server_ref.orchestrator.get_task(tid)
                    if t_data is None:
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Task not found"})
                        return
                    self._send_json(HTTPStatus.OK, {"task": t_data})
                    return

                if path == "/api/findings":
                    lane = (qs.get("lane") or ["primary"])[0]
                    self._send_json(HTTPStatus.OK, server_ref.orchestrator.get_findings(lane=lane))
                    return

                if path == "/api/assets":
                    self._send_json(HTTPStatus.OK, {"assets": server_ref.orchestrator.list_assets()})
                    return

                if path == "/api/merkle":
                    self._send_json(HTTPStatus.OK, server_ref.orchestrator.get_merkle_status())
                    return

                if path == "/api/approvals":
                    self._send_json(HTTPStatus.OK, {"approvals": server_ref.orchestrator.list_approvals()})
                    return

                if path == "/api/hackerone/tickets":
                    from engine.cash_bounty_tuner import rank_submission_queue
                    from engine.hackerone_porter import HackerOneTicketStore

                    store = HackerOneTicketStore(server_ref.orchestrator.reports_root / "hackerone" / "hackerone_tickets.db")
                    prog_q = (qs.get("program_handle") or [None])[0]
                    state_q = (qs.get("state") or [None])[0]
                    t_list = store.list_tickets(program_handle=prog_q, state=state_q, limit=200)
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "summary": store.get_state_summary(),
                            "tickets": t_list,
                            "submission_queue": rank_submission_queue(t_list),
                        },
                    )
                    return

                if path == "/api/hackerone/programs":
                    from engine.hackerone_porter import HackerOneTicketStore

                    store = HackerOneTicketStore(server_ref.orchestrator.reports_root / "hackerone" / "hackerone_tickets.db")
                    src_only = (qs.get("source_code_only") or ["0"])[0] in ("1", "true", "yes")
                    self._send_json(
                        HTTPStatus.OK,
                        {"programs": store.list_bounty_programs(bounties_only=True, source_code_only=src_only, limit=50)},
                    )
                    return

                if path == "/api/hackerone/drafts":
                    self._send_json(
                        HTTPStatus.OK,
                        {"drafts": server_ref.orchestrator.list_hackerone_drafts()},
                    )
                    return

                if path == "/api/daemon/status":
                    self._send_json(HTTPStatus.OK, server_ref.orchestrator.get_daemon_24x7_status())
                    return

                if path == "/api/memory/status":
                    self._send_json(HTTPStatus.OK, server_ref.orchestrator.memory_reclaimer.get_status())
                    return

                if path == "/api/events":
                    once = (qs.get("once") or ["0"])[0] == "1"
                    init_frame = f"data: {json.dumps({'event': 'connected', 'timestamp': _utc_now_iso()})}\n\n".encode("utf-8")
                    if once:
                        self.close_connection = True
                        self.send_response(HTTPStatus.OK)
                        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                        self.send_header("Cache-Control", "no-cache")
                        self.send_header("Content-Length", str(len(init_frame)))
                        self.send_header("Connection", "close")
                        self.end_headers()
                        self.wfile.write(init_frame)
                        self.wfile.flush()
                        return
                    self.send_response(HTTPStatus.OK)
                    self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                    self.send_header("Cache-Control", "no-cache")
                    self.send_header("Connection", "keep-alive")
                    self.end_headers()
                    q = server_ref.orchestrator.subscribe_events()
                    try:
                        self.wfile.write(init_frame)
                        self.wfile.flush()
                        for _ in range(120):
                            try:
                                evt = q.get(timeout=0.5)
                                self.wfile.write(f"data: {json.dumps(evt)}\n\n".encode("utf-8"))
                                self.wfile.flush()
                            except queue.Empty:
                                self.wfile.write(b": keepalive\n\n")
                                self.wfile.flush()
                    except (BrokenPipeError, ConnectionResetError, OSError):
                        pass
                    finally:
                        server_ref.orchestrator.unsubscribe_events(q)
                    return

                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

            def do_POST(self) -> None:
                if not self._is_valid_host_and_origin():
                    self._send_json(HTTPStatus.FORBIDDEN, {"error": "Invalid Host/Origin header"})
                    return
                if not self._is_authenticated():
                    self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Missing or invalid X-RFCHunt-Token"})
                    return

                parsed = urlparse(self.path)
                path = parsed.path

                if path == "/api/tasks":
                    try:
                        body = self._read_json_body()
                        task = server_ref.orchestrator.submit_task(
                            target=str(body.get("target") or ""),
                            mode=str(body.get("mode") or "repo_all"),
                            authorized=bool(body.get("authorized", False)),
                            strict_poe=bool(body.get("strict_poe", True)),
                            enable_external_scanners=bool(body.get("enable_external_scanners", False)),
                            scan_profile=str(body.get("scan_profile") or "general"),
                        )
                        self._send_json(HTTPStatus.ACCEPTED, {"task": task.to_dict()})
                    except PermissionError as exc:
                        self._send_json(HTTPStatus.FORBIDDEN, {"error": str(exc)})
                    except ValueError as exc:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return

                if path.startswith("/api/tasks/") and path.endswith("/cancel"):
                    tid = path[len("/api/tasks/") : -len("/cancel")].strip("/")
                    t = server_ref.orchestrator.cancel_task(tid)
                    if t is None:
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Task not found"})
                        return
                    self._send_json(HTTPStatus.OK, {"task": t.to_dict()})
                    return

                if path.startswith("/api/tasks/") and path.endswith("/retest"):
                    tid = path[len("/api/tasks/") : -len("/retest")].strip("/")
                    try:
                        t = server_ref.orchestrator.retest_task(tid)
                    except (PermissionError, ValueError) as exc:
                        self._send_json(HTTPStatus.FORBIDDEN, {"error": str(exc)})
                        return
                    if t is None:
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Task not found"})
                        return
                    self._send_json(HTTPStatus.ACCEPTED, {"task": t.to_dict()})
                    return

                if path == "/api/hackerone/preview":
                    try:
                        from engine.hackerone_porter import HackerOnePorter
                        body = self._read_json_body()
                        primary_items = server_ref.orchestrator.get_findings(lane="all").get("items") or []
                        h1_out = str(server_ref.orchestrator.reports_root / "hackerone")
                        porter = (
                            server_ref._hackerone_porter_factory(h1_out)
                            if server_ref._hackerone_porter_factory is not None
                            else HackerOnePorter(output_dir=h1_out)
                        )
                        req_cool_off = bool(body.get("cool_off_mode", True))
                        res = porter.port_findings(
                            primary_items,
                            program_handle=(str(body.get("program_handle") or "").strip() or None),
                            query=str(body.get("query") or ""),
                            min_severity=str(body.get("min_severity") or "high"),
                            max_reports=int(body.get("max_reports") or 5),
                            use_api=bool(body.get("use_api", False)),
                            use_browser=False,
                            cool_off_mode=req_cool_off,
                            draft_only=req_cool_off,
                            strict_epistemic=True,
                            enforce_signal_filter=bool(body.get("enforce_signal_filter", True)),
                            cash_tune=bool(body.get("cash_tune", True)),
                            submit_api=False,
                            researcher_username=str(body.get("researcher_username") or ""),
                            policy_text_override=str(body.get("policy_text") or ""),
                            include_ai_disclosure=bool(body.get("include_ai_disclosure", False)),
                            dry_run=bool(body.get("dry_run", False)),
                        )
                        server_ref.orchestrator.store_hackerone_drafts(res)
                        self._send_json(HTTPStatus.OK, res)
                    except PermissionError as exc:
                        self._send_json(HTTPStatus.FORBIDDEN, {"error": str(exc)})
                    except ValueError as exc:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return

                if path == "/api/hackerone/submit":
                    try:
                        from engine.hackerone_porter import (
                            HackerOneCampaign,
                            HackerOnePolicyRules,
                            HackerOnePorter,
                            HackerOneReportDraft,
                        )
                        body = self._read_json_body()
                        draft_id = str(body.get("draft_id") or "").strip()
                        if not draft_id:
                            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "draft_id is required"})
                            return
                        rec = server_ref.orchestrator.get_hackerone_draft(draft_id)
                        if rec is None:
                            self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Draft {draft_id!r} not found; build drafts via /api/hackerone/preview first."})
                            return
                        hitl_approved = bool(body.get("hitl_approved", False))
                        delivery_mode = str(body.get("delivery_mode") or "api").strip().lower()
                        cool_off_mode = bool(body.get("cool_off_mode", False))
                        dry_run = bool(body.get("dry_run", False))

                        raw_draft = dict(rec["draft"])
                        allowed_fields = set(HackerOneReportDraft.__dataclass_fields__.keys())
                        draft_obj = HackerOneReportDraft(**{k: v for k, v in raw_draft.items() if k in allowed_fields})
                        raw_camp = rec.get("campaign") or {}
                        camp_fields = set(HackerOneCampaign.__dataclass_fields__.keys())
                        camp_obj = (
                            HackerOneCampaign(**{k: v for k, v in raw_camp.items() if k in camp_fields})
                            if raw_camp
                            else None
                        )
                        raw_rules = rec.get("policy_rules") or {}
                        rules_fields = set(HackerOnePolicyRules.__dataclass_fields__.keys())
                        rules_obj = None
                        if raw_rules:
                            try:
                                rules_obj = HackerOnePolicyRules(**{k: v for k, v in raw_rules.items() if k in rules_fields})
                            except TypeError:
                                rules_obj = None

                        h1_out = str(server_ref.orchestrator.reports_root / "hackerone")
                        porter = (
                            server_ref._hackerone_porter_factory(h1_out)
                            if server_ref._hackerone_porter_factory is not None
                            else HackerOnePorter(output_dir=h1_out)
                        )
                        res = porter.submit_draft_if_clean(
                            draft_obj,
                            campaign=camp_obj,
                            delivery_mode=delivery_mode,
                            hitl_approved=hitl_approved,
                            cool_off_mode=cool_off_mode,
                            policy_rules=rules_obj,
                            rl_priors=rec.get("rl_priors"),
                            dry_run=dry_run,
                        )
                        if res.get("status") == "blocked_by_submission_violations":
                            self._send_json(
                                HTTPStatus.FORBIDDEN,
                                {
                                    "error": res["submission_gate"].get("summary") or "Blocked by submission violations",
                                    **res,
                                },
                            )
                            return
                        if res.get("submitted") and not dry_run:
                            server_ref.orchestrator.mark_hackerone_draft_submitted(draft_id, res)
                        self._send_json(HTTPStatus.OK, res)
                    except PermissionError as exc:
                        self._send_json(HTTPStatus.FORBIDDEN, {"error": str(exc)})
                    except ValueError as exc:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return

                if path == "/api/preflight/discover":
                    try:
                        from engine.preflight_discovery import run_preflight_discovery
                        body = self._read_json_body()
                        target_path = str(body.get("target_path") or "").strip() or None
                        prompt_text = str(body.get("prompt") or "")
                        policy_text = str(body.get("policy_text") or "")
                        target_host = str(body.get("target_host") or "").strip() or None
                        dry_run = bool(body.get("dry_run", False))
                        live_req = bool(body.get("live", False)) and not dry_run
                        enable_pqc = bool(body.get("pqc", True))
                        include_home = bool(body.get("include_home_skills", True))
                        raw_dirs = body.get("extra_skills_dirs")
                        extra_dirs = [str(d) for d in raw_dirs] if isinstance(raw_dirs, list) else None
                        res = run_preflight_discovery(
                            target_path=target_path,
                            prompt=prompt_text,
                            policy_text=policy_text,
                            target_host=target_host,
                            live=live_req,
                            enable_pqc=enable_pqc,
                            include_home_skills=include_home,
                            extra_skills_dirs=extra_dirs,
                            output_dir=(None if dry_run else str(server_ref.orchestrator.reports_root / "preflight")),
                            dry_run=dry_run,
                        )
                        self._send_json(HTTPStatus.OK, res)
                    except ValueError as exc:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return

                if path == "/api/phi/scan":
                    try:
                        from engine.phi_scanner import PhiScanner
                        body = self._read_json_body()
                        raw_text = body.get("text")
                        target_path = str(body.get("target_path") or "").strip()
                        dry_run = bool(body.get("dry_run", False))
                        scanner = PhiScanner(enable_ml=False, enable_presidio=False)
                        if isinstance(raw_text, str) and raw_text:
                            res = scanner.scan_http_response(
                                raw_text,
                                source_url=str(body.get("source_url") or "mission-control-input"),
                            )
                        elif target_path:
                            if dry_run:
                                root_p = Path(target_path).resolve(strict=False)
                                files = scanner._collect_files(root_p) if root_p.exists() else []
                                res = {
                                    "status": "dry_run_phi_plan_ready",
                                    "dry_run": True,
                                    "target_path": str(root_p),
                                    "candidate_files_count": len(files),
                                    "backends": scanner.guard.active_backends,
                                }
                            else:
                                res = scanner.scan_repository(
                                    target_path,
                                    output_dir=str(server_ref.orchestrator.reports_root / "phi"),
                                    write_redacted_copies=bool(body.get("redact", False)),
                                )
                        else:
                            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Provide 'text' or 'target_path'"})
                            return
                        self._send_json(HTTPStatus.OK, res)
                    except ValueError as exc:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return

                if path == "/api/daemon/start":
                    try:
                        body = self._read_json_body()
                        res = server_ref.orchestrator.start_daemon_24x7(
                            body,
                            daemon_factory=server_ref._daemon_24x7_factory,
                        )
                        self._send_json(HTTPStatus.ACCEPTED, res)
                    except PermissionError as exc:
                        self._send_json(HTTPStatus.FORBIDDEN, {"error": str(exc)})
                    except (ValueError, TypeError) as exc:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return

                if path == "/api/daemon/stop":
                    res = server_ref.orchestrator.stop_daemon_24x7()
                    self._send_json(HTTPStatus.OK, res)
                    return

                if path == "/api/memory/reclaim":
                    try:
                        body = self._read_json_body()
                        res = server_ref.orchestrator.reclaim_memory(
                            reason=str(body.get("reason") or "mission_control_api"),
                            entering_cooldown=_parse_bool_flag(body.get("entering_cooldown"), False, field_name="entering_cooldown"),
                            force_unload_ollama=_parse_bool_flag(body.get("force_unload_ollama"), False, field_name="force_unload_ollama"),
                            dry_run=_parse_bool_flag(body.get("dry_run"), False, field_name="dry_run"),
                        )
                        self._send_json(HTTPStatus.OK, res)
                    except (ValueError, TypeError) as exc:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return

                if path.startswith("/api/approvals/"):
                    aid = path[len("/api/approvals/") :].strip("/")
                    try:
                        body = self._read_json_body()
                        rec = server_ref.orchestrator.decide_approval(aid, str(body.get("decision") or ""))
                    except ValueError as exc:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                        return
                    if rec is None:
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Approval request not found"})
                        return
                    self._send_json(HTTPStatus.OK, {"approval": rec.to_dict()})
                    return

                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

        return _Handler

    def start_background(self) -> Tuple[str, int]:
        self._httpd = ThreadingHTTPServer((self.host, self.port), self._build_handler_cls())
        self.port = int(self._httpd.server_address[1])
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
        return self.host, self.port

    def serve_forever(self) -> None:
        self._httpd = ThreadingHTTPServer((self.host, self.port), self._build_handler_cls())
        self.port = int(self._httpd.server_address[1])
        print(f"[+] RFCHunt Mission Control Server listening on http://{self.host}:{self.port}/")
        print(f"[+] Session API Token (X-RFCHunt-Token): {self.session_token}")
        try:
            self._httpd.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            self.stop()

    def stop(self) -> None:
        if self._httpd is not None:
            try:
                self._httpd.shutdown()
                self._httpd.server_close()
            except Exception:
                pass
            self._httpd = None
        self.orchestrator.close()
