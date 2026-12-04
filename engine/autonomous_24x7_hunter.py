"""
24/7 Autonomous Hunt -> Verify -> Zero-Violation Check -> Submit -> Cooldown -> Auto-Free-Memory Engine
(`engine/autonomous_24x7_hunter.py`)
========================================================================================================

Connects RFCHunt's existing zero-cost local ModelFusion, Cloudflare Kitesurf CDP + HAR 1.2
capture, HAR Threat Hunter (Module 21 `morluto/rea` + redacted local LLM correlation),
HackerOne 3-Tier RoE autonomous auditor, Read-Only Pre-Hunt Gmail HackerOne RL feedback &
violation ingester, 14-Check Zero-Violation Submission Gate, SQLite cooldown state store,
and Adaptive Auto-Free-Memory Reclaimer into a single crash-resilient 24/7 state machine.

State Machine:
  IDLE
    -> PREFLIGHT_MEMORY       (adaptive hardware tier check + self-healing memory reclaim)
    -> RL_FEEDBACK_SYNC       (mandatory read-only pre-hunt Gmail HackerOne RL & violation sync)
    -> HUNTING                (round-robin repo/campaign audit + Kitesurf/HAR watch + REA + local ModelFusion)
    -> EVALUATING_VIOLATIONS  (strict 4-state epistemic gate, HIGH/CRITICAL floor, 14-check zero-violation gate)
    -> SUBMITTING             (fail-closed gated submission ONLY when pre-authorized, 0 violations, cooldown clear)
    -> COOLDOWN               (persisted 24h submission-slot cooldown + queued_cooldown tracking)
    -> MEMORY_RECLAIM         (GC + OS heap trim + SQLite shrink + HAR/temp prune + adaptive Ollama unload)
    -> (next cycle) | PAUSED_COOL_OFF | PAUSED_MEMORY_PRESSURE | ERROR_BACKOFF | STOPPED

Safety & Epistemic Invariants:
  - Fail-closed default: `submission_mode="draft_only"` unless operator explicitly passes BOTH
    `submission_mode="auto_submit_clean"` AND `pre_authorized_submit=True`.
  - Cool-off lock (`cool_off_mode=True` or `RFCHUNT_HACKERONE_COOL_OFF=1`) ALWAYS hard-blocks submission.
  - Violation Circuit Breaker automatically halts submissions if Gmail H1 RL or live HackerOne
    responses indicate cool-off/rate-limit/spam/N-A violation spikes.
  - Zero-cost local ModelFusion (`force_ollama=True` by default) scales dynamically to host RAM/VRAM
    (`constrained` <=12 GB, `standard` 12–28 GB, `high_memory` 28–64 GB, `workstation` >=64 GB).
  - Lossless accounting (`dropped_count == 0`): LLM-correlated HAR leads stay strictly capped at
    `LLM_HEURISTIC` / `UNRESOLVED` and never cross into HackerOne submissions.
  - Zero `shell=True`, zero Windows Registry / global PATH mutations, universal `dry_run=True`.
"""

from __future__ import annotations

from contextlib import contextmanager, nullcontext
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
import hashlib
import json
import logging
import os
from pathlib import Path
import re
import secrets
import sqlite3
import threading
import time
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Tuple, Union

from engine.gmail_h1_rl_ingester import run_pre_hunt_h1_email_rl_sync
from engine.hackerone_porter import (
    HackerOneAutonomousRunner,
    HackerOneCampaign,
    HackerOnePolicyRules,
    HackerOnePorter,
    HackerOneReportDraft,
    HackerOneTicketStore,
    detect_antibot_challenge,
    detect_cool_off_notice,
    evaluate_hackerone_submission_violations,
    is_cool_off_env_enabled,
    parse_hackerone_program_policy,
)
from engine.har_threat_hunter import HarThreatHunter
from engine.memory_reclaimer import MemoryReclaimer
from engine.paid_model_provider import force_ollama_context
from engine.safe_network_validator import validate_and_authorize_target
from ollama_manager import OllamaLifecycleManager

logger = logging.getLogger("rfchunt.autonomous_24x7")

VALID_SUBMISSION_MODES: Tuple[str, ...] = ("draft_only", "auto_submit_clean")
VALID_DELIVERY_MODES: Tuple[str, ...] = ("api", "browser")

_RL_VIOLATION_NOTICE_RX = re.compile(
    r"(?:cool[- ]?off|submission\s+limit|rate[- ]?limit|temporar(?:ily|y)\s+(?:suspended|restricted|blocked)|"
    r"signal\s+(?:requirement|restriction)|code\s+of\s+conduct\s+violation)",
    re.IGNORECASE,
)

_DURATION_RX = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*(s|sec|secs|m|min|mins|h|hr|hrs)?\s*$", re.IGNORECASE)
_HTTP_429_RX = re.compile(
    r"(?:\bhttp\s*/?\s*(?:\d(?:\.\d)?\s+)?429\b|\"(?:http_)?status(?:_code)?\"\s*:\s*\"?429\"?|\bstatus[_\s]*code\s*[:=]\s*429\b)",
    re.IGNORECASE,
)


def _parse_duration_sec(raw: Any) -> float:
    """Parses Ollama keep_alive / interval strings like '0', '5m', '15m', '30m', '1h', '90s' into seconds."""
    if raw is None:
        return 0.0
    if isinstance(raw, (int, float)):
        return max(0.0, float(raw))
    m = _DURATION_RX.match(str(raw))
    if not m:
        return 0.0
    val = float(m.group(1))
    unit = (m.group(2) or "s").lower()
    if unit.startswith("h"):
        return max(0.0, val * 3600.0)
    if unit.startswith("m"):
        return max(0.0, val * 60.0)
    return max(0.0, val)


def _has_http_429_status(obj: Any, _depth: int = 0) -> bool:
    if _depth > 4:
        return False
    if isinstance(obj, dict):
        for key in ("status_code", "http_status", "status"):
            val = obj.get(key)
            if val == 429 or str(val or "").strip() == "429":
                return True
        for nested_key in ("api_result", "response", "browser_session", "result", "error_detail"):
            nested = obj.get(nested_key)
            if isinstance(nested, dict) and _has_http_429_status(nested, _depth + 1):
                return True
    return False


def _is_rate_limit_dict_response(sub_res: Dict[str, Any], resp_low: str) -> bool:
    return bool(
        _has_http_429_status(sub_res)
        or "too many requests" in resp_low
        or "rate limit" in resp_low
        or "rate_limit" in resp_low
        or _HTTP_429_RX.search(resp_low)
    )


def _utc_now_dt(ts: Optional[float] = None) -> datetime:
    if ts is None:
        return datetime.now(timezone.utc)
    return datetime.fromtimestamp(float(ts), tz=timezone.utc)


def _utc_iso(ts: Optional[float] = None) -> str:
    return _utc_now_dt(ts).isoformat()


def _parse_iso_ts(raw: str) -> Optional[float]:
    txt = str(raw or "").strip()
    if not txt:
        return None
    try:
        if txt.endswith("Z"):
            txt = txt[:-1] + "+00:00"
        return datetime.fromisoformat(txt).timestamp()
    except ValueError:
        return None


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


@dataclass
class Autonomous24x7Config:
    """Configuration for the 24/7 Autonomous Hunt -> Check -> Submit -> Cooldown -> Memory Reclaim engine."""

    output_dir: str = "reports/autonomous_24x7"
    hackerone_output_dir: str = "reports/hackerone"
    state_db_path: Optional[str] = None

    # Hunt targets & surfaces
    programs: List[str] = field(default_factory=list)
    local_repos: List[str] = field(default_factory=list)
    har_watch_dir: Optional[str] = None
    har_files: List[str] = field(default_factory=list)
    kitesurf_cdp: Optional[str] = None
    kitesurf_token: Optional[str] = None
    proxy_target: Optional[str] = None
    target_urls: List[str] = field(default_factory=list)
    authorized: bool = False

    # Scanners & zero-cost local ModelFusion
    enable_rea: bool = True
    enable_har_llm: bool = True
    enable_phi_scan: bool = True
    enable_ensemble: bool = True
    force_ollama: bool = True
    ollama_endpoint: str = OllamaLifecycleManager.DEFAULT_ENDPOINT

    # HackerOne compliance & submission governance
    scan_profile: str = "hackerone"
    researcher_username: str = ""
    policy_text_override: str = ""
    min_severity: str = "high"
    max_reports_per_cycle: int = 3
    use_api: bool = False
    use_browser: bool = False
    include_ai_disclosure: bool = False
    cool_off_mode: bool = False
    save_draft_on_site: bool = False
    submission_mode: str = "draft_only"  # draft_only | auto_submit_clean
    pre_authorized_submit: bool = False
    delivery_mode: str = "api"  # api | browser
    require_runtime_poc: bool = True

    # 24/7 loop timing, cooldown & circuit breakers
    max_cycles: int = 0  # 0 = run continuously 24/7 until stop()
    cycle_interval_sec: float = 300.0
    submit_cooldown_sec: float = 86400.0  # 24h HackerOne submission slot cooldown
    max_submissions_per_24h: int = 1
    max_submissions_per_cycle: int = 1
    error_backoff_base_sec: float = 30.0
    error_backoff_max_sec: float = 1800.0
    max_consecutive_errors: int = 0  # 0 = never exit on transient errors (capped backoff)
    violation_breaker_threshold: int = 3

    # Adaptive memory reclamation (scales up for high-RAM workstations!)
    memory_tier: str = "auto"  # auto | constrained | standard | high_memory | workstation
    ollama_unload_policy: str = "auto"  # auto | always | on_pressure | never
    memory_pressure_backoff_sec: float = 60.0
    max_retained_har_files: Optional[int] = None
    max_retained_cycle_dirs: Optional[int] = None

    dry_run: bool = False

    def __post_init__(self) -> None:
        self.submission_mode = str(self.submission_mode or "draft_only").strip().lower()
        if self.submission_mode not in VALID_SUBMISSION_MODES:
            raise ValueError(
                f"Invalid submission_mode {self.submission_mode!r}; expected one of {VALID_SUBMISSION_MODES}."
            )
        self.delivery_mode = str(self.delivery_mode or "api").strip().lower()
        if self.delivery_mode not in VALID_DELIVERY_MODES:
            raise ValueError(
                f"Invalid delivery_mode {self.delivery_mode!r}; expected one of {VALID_DELIVERY_MODES}."
            )
        self.min_severity = "critical" if str(self.min_severity or "high").strip().lower() == "critical" else "high"
        self.max_cycles = max(0, int(self.max_cycles or 0))
        self.cycle_interval_sec = max(0.0, float(300.0 if self.cycle_interval_sec is None else self.cycle_interval_sec))
        self.submit_cooldown_sec = max(0.0, float(86400.0 if self.submit_cooldown_sec is None else self.submit_cooldown_sec))
        self.max_submissions_per_24h = max(1, int(self.max_submissions_per_24h or 1))
        self.max_submissions_per_cycle = max(1, int(self.max_submissions_per_cycle or 1))
        self.max_reports_per_cycle = max(1, int(self.max_reports_per_cycle or 1))
        self.error_backoff_base_sec = max(0.0, float(self.error_backoff_base_sec))
        self.error_backoff_max_sec = max(self.error_backoff_base_sec, float(self.error_backoff_max_sec))
        self.max_consecutive_errors = max(0, int(self.max_consecutive_errors or 0))
        self.violation_breaker_threshold = max(1, int(self.violation_breaker_threshold or 1))
        self.memory_pressure_backoff_sec = max(0.0, float(self.memory_pressure_backoff_sec))

    def to_safe_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        if d.get("kitesurf_token"):
            d["kitesurf_token"] = "[REDACTED]"
        return d


@dataclass
class CycleOutcome:
    cycle_number: int
    status: str
    state: str
    started_at: str
    completed_at: str
    program_handle: str = ""
    local_repo: str = ""
    findings_discovered: int = 0
    har_files_hunted: int = 0
    har_findings_count: int = 0
    kitesurf_urls_crawled: int = 0
    eligible_drafts_count: int = 0
    zero_violation_drafts_count: int = 0
    submitted_count: int = 0
    queued_cooldown_count: int = 0
    blocked_violations_count: int = 0
    cooldown_active: bool = False
    cooldown_remaining_sec: float = 0.0
    violation_breaker_tripped: bool = False
    violation_breaker_reason: str = ""
    rl_sync_status: str = ""
    submissions: List[Dict[str, Any]] = field(default_factory=list)
    blocked_drafts: List[Dict[str, Any]] = field(default_factory=list)
    memory_preflight: Dict[str, Any] = field(default_factory=dict)
    memory_reclaim: Dict[str, Any] = field(default_factory=dict)
    error: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class Autonomous24x7StateStore:
    """
    Crash-resilient SQLite state store for 24/7 operation:
      - Persists daemon state, cooldown unlock timestamp (`cooldown_until`), rolling 24h
        submission timestamps, violation circuit breaker state, bounded cycle history,
        and SHA-256 index of already-hunted HAR files.
      - Auto-prunes `cycle_history` to `max_cycle_history` rows so storage stays bounded
        across months of continuous 24/7 operation.
    """

    def __init__(self, db_path: Union[str, Path], *, max_cycle_history: int = 150) -> None:
        self.db_path = Path(db_path)
        self.max_cycle_history = max(10, int(max_cycle_history or 150))
        self._lock = threading.RLock()

    def _connect(self) -> sqlite3.Connection:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        self._init_schema(conn)
        return conn

    @contextmanager
    def _open_db(self) -> Iterator[sqlite3.Connection]:
        """Commits/rolls back AND deterministically closes the SQLite connection (prevents 24/7 FD/WAL locks)."""
        conn = self._connect()
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    @staticmethod
    def _init_schema(conn: sqlite3.Connection) -> None:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS daemon_state (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                state TEXT NOT NULL DEFAULT 'IDLE',
                started_at TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL DEFAULT '',
                cycles_completed INTEGER NOT NULL DEFAULT 0,
                total_findings INTEGER NOT NULL DEFAULT 0,
                total_drafts INTEGER NOT NULL DEFAULT 0,
                total_clean_drafts INTEGER NOT NULL DEFAULT 0,
                total_submitted INTEGER NOT NULL DEFAULT 0,
                total_blocked_violations INTEGER NOT NULL DEFAULT 0,
                consecutive_errors INTEGER NOT NULL DEFAULT 0,
                last_error TEXT NOT NULL DEFAULT '',
                last_submission_at TEXT NOT NULL DEFAULT '',
                cooldown_until TEXT NOT NULL DEFAULT '',
                violation_breaker_tripped INTEGER NOT NULL DEFAULT 0,
                violation_breaker_reason TEXT NOT NULL DEFAULT '',
                memory_tier TEXT NOT NULL DEFAULT 'standard',
                last_reclaim_json TEXT NOT NULL DEFAULT '{}',
                config_json TEXT NOT NULL DEFAULT '{}'
            );

            CREATE TABLE IF NOT EXISTS cycle_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                cycle_number INTEGER NOT NULL,
                status TEXT NOT NULL,
                state TEXT NOT NULL,
                program_handle TEXT NOT NULL DEFAULT '',
                findings_discovered INTEGER NOT NULL DEFAULT 0,
                zero_violation_drafts INTEGER NOT NULL DEFAULT 0,
                submitted_count INTEGER NOT NULL DEFAULT 0,
                blocked_violations_count INTEGER NOT NULL DEFAULT 0,
                started_at TEXT NOT NULL,
                completed_at TEXT NOT NULL,
                outcome_json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS submission_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                draft_id TEXT NOT NULL,
                program_handle TEXT NOT NULL,
                delivery_mode TEXT NOT NULL,
                remote_id TEXT NOT NULL DEFAULT '',
                submitted_at TEXT NOT NULL,
                submitted_epoch REAL NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_sub_events_epoch ON submission_events(submitted_epoch DESC);

            CREATE TABLE IF NOT EXISTS processed_hars (
                har_sha256 TEXT PRIMARY KEY,
                har_path TEXT NOT NULL,
                findings_count INTEGER NOT NULL DEFAULT 0,
                processed_at TEXT NOT NULL
            );
            """
        )
        row = conn.execute("SELECT id FROM daemon_state WHERE id = 1").fetchone()
        if row is None:
            now = _utc_iso()
            conn.execute(
                "INSERT INTO daemon_state (id, state, started_at, updated_at) VALUES (1, 'IDLE', ?, ?)",
                (now, now),
            )

    def get_state(self) -> Dict[str, Any]:
        if not self.db_path.is_file():
            return {
                "exists": False,
                "state": "IDLE",
                "started_at": "",
                "updated_at": "",
                "cycles_completed": 0,
                "total_findings": 0,
                "total_drafts": 0,
                "total_clean_drafts": 0,
                "total_submitted": 0,
                "total_blocked_violations": 0,
                "consecutive_errors": 0,
                "last_error": "",
                "last_submission_at": "",
                "cooldown_until": "",
                "violation_breaker_tripped": False,
                "violation_breaker_reason": "",
                "memory_tier": "auto",
                "last_reclaim": {},
                "config": {},
            }
        with self._lock:
            with self._open_db() as conn:
                row = conn.execute("SELECT * FROM daemon_state WHERE id = 1").fetchone()
                if row is None:
                    return {"exists": False, "state": "IDLE"}
                d = dict(row)
                d["exists"] = True
                d["violation_breaker_tripped"] = bool(d.get("violation_breaker_tripped"))
                try:
                    d["last_reclaim"] = json.loads(d.pop("last_reclaim_json", "{}") or "{}")
                except Exception:
                    d["last_reclaim"] = {}
                try:
                    d["config"] = json.loads(d.pop("config_json", "{}") or "{}")
                except Exception:
                    d["config"] = {}
                return d

    def update_state(self, **fields: Any) -> Dict[str, Any]:
        with self._lock:
            with self._open_db() as conn:
                allowed = {
                    "state",
                    "started_at",
                    "updated_at",
                    "cycles_completed",
                    "total_findings",
                    "total_drafts",
                    "total_clean_drafts",
                    "total_submitted",
                    "total_blocked_violations",
                    "consecutive_errors",
                    "last_error",
                    "last_submission_at",
                    "cooldown_until",
                    "violation_breaker_tripped",
                    "violation_breaker_reason",
                    "memory_tier",
                    "last_reclaim_json",
                    "config_json",
                }
                updates: Dict[str, Any] = {"updated_at": _utc_iso()}
                for k, v in fields.items():
                    if k == "last_reclaim":
                        updates["last_reclaim_json"] = json.dumps(v or {})
                    elif k == "config":
                        updates["config_json"] = json.dumps(v or {})
                    elif k == "violation_breaker_tripped":
                        updates[k] = 1 if v else 0
                    elif k in allowed:
                        updates[k] = v
                set_sql = ", ".join(f"{col} = ?" for col in updates.keys())
                conn.execute(f"UPDATE daemon_state SET {set_sql} WHERE id = 1", list(updates.values()))
        return self.get_state()

    def record_cycle(self, outcome: CycleOutcome, *, reclaim_dict: Optional[Dict[str, Any]] = None) -> None:
        with self._lock:
            with self._open_db() as conn:
                conn.execute(
                    """
                    INSERT INTO cycle_history (
                        cycle_number, status, state, program_handle,
                        findings_discovered, zero_violation_drafts,
                        submitted_count, blocked_violations_count,
                        started_at, completed_at, outcome_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        int(outcome.cycle_number),
                        str(outcome.status),
                        str(outcome.state),
                        str(outcome.program_handle),
                        int(outcome.findings_discovered),
                        int(outcome.zero_violation_drafts_count),
                        int(outcome.submitted_count),
                        int(outcome.blocked_violations_count),
                        str(outcome.started_at),
                        str(outcome.completed_at),
                        json.dumps(outcome.to_dict()),
                    ),
                )
                # Enforce bounded rolling history so SQLite never grows unbounded over 24/7 operation
                conn.execute(
                    """
                    DELETE FROM cycle_history
                    WHERE id NOT IN (
                        SELECT id FROM cycle_history ORDER BY id DESC LIMIT ?
                    )
                    """,
                    (self.max_cycle_history,),
                )
                reclaim_json = json.dumps(reclaim_dict if reclaim_dict is not None else outcome.memory_reclaim)
                err_txt = str(outcome.error or "")
                conn.execute(
                    """
                    UPDATE daemon_state
                    SET state = ?,
                        updated_at = ?,
                        cycles_completed = cycles_completed + 1,
                        total_findings = total_findings + ?,
                        total_drafts = total_drafts + ?,
                        total_clean_drafts = total_clean_drafts + ?,
                        total_submitted = total_submitted + ?,
                        total_blocked_violations = total_blocked_violations + ?,
                        consecutive_errors = CASE WHEN ? = '' THEN 0 ELSE consecutive_errors + 1 END,
                        last_error = ?,
                        last_reclaim_json = ?
                    WHERE id = 1
                    """,
                    (
                        str(outcome.state),
                        _utc_iso(),
                        int(outcome.findings_discovered),
                        int(outcome.eligible_drafts_count),
                        int(outcome.zero_violation_drafts_count),
                        int(outcome.submitted_count),
                        int(outcome.blocked_violations_count),
                        err_txt,
                        err_txt,
                        reclaim_json,
                    ),
                )

    def record_submission_event(
        self,
        *,
        draft_id: str,
        program_handle: str,
        delivery_mode: str,
        remote_id: str = "",
        submitted_epoch: Optional[float] = None,
        cooldown_sec: float = 86400.0,
    ) -> str:
        ts = float(time.time() if submitted_epoch is None else submitted_epoch)
        ts_iso = _utc_iso(ts)
        unlock_iso = _utc_iso(ts + max(0.0, float(cooldown_sec)))
        with self._lock:
            with self._open_db() as conn:
                conn.execute(
                    """
                    INSERT INTO submission_events (draft_id, program_handle, delivery_mode, remote_id, submitted_at, submitted_epoch)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (str(draft_id), str(program_handle), str(delivery_mode), str(remote_id), ts_iso, ts),
                )
                conn.execute(
                    """
                    UPDATE daemon_state
                    SET last_submission_at = ?, cooldown_until = ?, updated_at = ?
                    WHERE id = 1
                    """,
                    (ts_iso, unlock_iso, ts_iso),
                )
        return unlock_iso

    def get_recent_submission_epochs(self, since_epoch: float) -> List[float]:
        if not self.db_path.is_file():
            return []
        with self._lock:
            with self._open_db() as conn:
                rows = conn.execute(
                    "SELECT submitted_epoch FROM submission_events WHERE submitted_epoch >= ? ORDER BY submitted_epoch ASC",
                    (float(since_epoch),),
                ).fetchall()
                return [float(r["submitted_epoch"]) for r in rows]

    def list_recent_cycles(self, limit: int = 20) -> List[Dict[str, Any]]:
        if not self.db_path.is_file():
            return []
        with self._lock:
            with self._open_db() as conn:
                rows = conn.execute(
                    "SELECT outcome_json FROM cycle_history ORDER BY id DESC LIMIT ?",
                    (max(1, int(limit or 20)),),
                ).fetchall()
                out: List[Dict[str, Any]] = []
                for r in rows:
                    try:
                        out.append(json.loads(r["outcome_json"]))
                    except Exception:
                        continue
                return out

    def is_har_processed(self, har_sha256: str) -> bool:
        if not self.db_path.is_file():
            return False
        with self._lock:
            with self._open_db() as conn:
                row = conn.execute(
                    "SELECT 1 FROM processed_hars WHERE har_sha256 = ?",
                    (str(har_sha256),),
                ).fetchone()
                return row is not None

    def mark_har_processed(self, har_sha256: str, har_path: str, findings_count: int) -> None:
        max_hars = max(500, self.max_cycle_history * 10)
        with self._lock:
            with self._open_db() as conn:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO processed_hars (har_sha256, har_path, findings_count, processed_at)
                    VALUES (?, ?, ?, ?)
                    """,
                    (str(har_sha256), str(har_path), int(findings_count), _utc_iso()),
                )
                # Keep processed_hars bounded across multi-month 24/7 HAR capture runs
                conn.execute(
                    """
                    DELETE FROM processed_hars
                    WHERE rowid NOT IN (
                        SELECT rowid FROM processed_hars ORDER BY processed_at DESC, rowid DESC LIMIT ?
                    )
                    """,
                    (max_hars,),
                )


def inspect_rl_sync_for_violations(
    rl_result: Optional[Dict[str, Any]],
    *,
    na_spike_threshold: int = 3,
) -> Tuple[bool, str]:
    """
    Checks pre-hunt Gmail HackerOne RL feedback sync results for account-level
    violation, spam, cool-off, or N/A rejection-spike signals so the 24/7 daemon
    fails closed before attempting further submissions.
    """
    if not isinstance(rl_result, dict):
        return False, ""

    # Check direct status / notice markers
    text_blob = json.dumps(
        {
            "status": rl_result.get("status"),
            "notice": rl_result.get("notice") or rl_result.get("cool_off_notice"),
            "alerts": rl_result.get("alerts") or [],
        },
        default=str,
    )
    m_notice = _RL_VIOLATION_NOTICE_RX.search(text_blob)
    if m_notice:
        return True, f"gmail_rl_notice_detected:{m_notice.group(0)}"

    # Check newly ingested triage outcomes in this sync
    outcomes = rl_result.get("outcomes") or rl_result.get("new_outcomes") or []
    spam_hits = 0
    na_hits = 0
    if isinstance(outcomes, list):
        for item in outcomes:
            if not isinstance(item, dict):
                continue
            oc = str(item.get("outcome") or "").strip().lower()
            subj_body = f"{item.get('subject', '')} {item.get('snippet', '')} {item.get('body', '')}"
            if oc == "spam":
                spam_hits += 1
            elif oc == "not_applicable":
                na_hits += 1
            if _RL_VIOLATION_NOTICE_RX.search(subj_body):
                return True, f"gmail_h1_cool_off_or_violation_email:{item.get('report_id') or 'notice'}"
    if spam_hits > 0:
        return True, f"gmail_h1_spam_outcome_detected (count={spam_hits})"
    if na_hits >= max(1, int(na_spike_threshold)):
        return True, f"gmail_h1_not_applicable_spike (count={na_hits} >= {na_spike_threshold})"

    # Also check explicit counts dictionary if returned by sync_and_export
    counts = rl_result.get("outcome_counts") or rl_result.get("new_outcome_counts") or {}
    if isinstance(counts, dict):
        if int(counts.get("spam") or 0) > 0:
            return True, f"gmail_h1_spam_outcome_detected (count={counts.get('spam')})"
        if int(counts.get("not_applicable") or 0) >= max(1, int(na_spike_threshold)):
            return True, f"gmail_h1_not_applicable_spike (count={counts.get('not_applicable')})"

    return False, ""


class Autonomous24x7Hunter:
    """
    Production 24/7 Autonomous Hunt -> Verify -> Zero-Violation Check -> Submit -> Cooldown ->
    Auto-Free-Memory daemon orchestrator using zero-cost local ModelFusion + Module 21 REA +
    Kitesurf/HAR threat hunting + HackerOne 3-Tier RoE compliance.
    """

    def __init__(
        self,
        config: Optional[Autonomous24x7Config] = None,
        *,
        porter: Optional[HackerOnePorter] = None,
        autonomous_runner: Optional[HackerOneAutonomousRunner] = None,
        memory_reclaimer: Optional[MemoryReclaimer] = None,
        rl_sync_fn: Optional[Callable[..., Dict[str, Any]]] = None,
        repo_scan_fn: Optional[Callable[..., Dict[str, Any]]] = None,
        kitesurf_crawl_fn: Optional[Callable[..., Any]] = None,
        har_hunter_factory: Optional[Callable[..., Any]] = None,
        wait_for_human_fn: Optional[Callable[[str], str]] = None,
        clock_fn: Optional[Callable[[], float]] = None,
        sleep_fn: Optional[Callable[[float], None]] = None,
    ) -> None:
        self.config = config or Autonomous24x7Config()
        self.output_dir = Path(self.config.output_dir)
        self.h1_output_dir = Path(self.config.hackerone_output_dir)
        self.captured_har_dir = self.output_dir / "captured_hars"
        self.queued_drafts_dir = self.output_dir / "queued_drafts"
        self.status_json_path = self.output_dir / "autonomous_24x7_status.json"

        self.porter = porter or HackerOnePorter(output_dir=str(self.h1_output_dir))
        self.autonomous_runner = autonomous_runner or HackerOneAutonomousRunner(
            porter=self.porter,
            output_dir=str(self.h1_output_dir),
        )
        self.memory_reclaimer = memory_reclaimer or MemoryReclaimer(
            tier_override=self.config.memory_tier,
            ollama_unload_policy=self.config.ollama_unload_policy,
            ollama_endpoint=self.config.ollama_endpoint,
            har_dir=self.captured_har_dir,
            cycle_output_dir=self.output_dir,
        )
        if self.config.max_retained_har_files is not None:
            self.memory_reclaimer.policy.max_retained_har_files = max(0, int(self.config.max_retained_har_files))
        if self.config.max_retained_cycle_dirs is not None:
            self.memory_reclaimer.policy.max_retained_cycle_dirs = max(0, int(self.config.max_retained_cycle_dirs))

        state_db = (
            Path(self.config.state_db_path)
            if self.config.state_db_path
            else (self.output_dir / "autonomous_24x7.db")
        )
        self.state_store = Autonomous24x7StateStore(
            state_db,
            max_cycle_history=self.memory_reclaimer.policy.max_cycle_history,
        )
        self.memory_reclaimer.register_sqlite_db(self.state_store.db_path)
        self.memory_reclaimer.register_sqlite_db(self.porter.ticket_store.db_path)

        self._rl_sync_fn = rl_sync_fn or run_pre_hunt_h1_email_rl_sync
        self._repo_scan_fn = repo_scan_fn
        self._kitesurf_crawl_fn = kitesurf_crawl_fn
        self._har_hunter_factory = har_hunter_factory
        self._wait_for_human_fn = wait_for_human_fn
        self._clock = clock_fn or time.time
        self._sleep_fn = sleep_fn

        self._stop_event = threading.Event()
        self._lock = threading.RLock()
        self._bg_thread: Optional[threading.Thread] = None
        # Resume monotonic cycle numbering from persisted SQLite history without touching disk when DB does not exist
        self._cycle_counter: int = int(self.state_store.get_state().get("cycles_completed") or 0)
        self._ephemeral_cycle_cache: List[Any] = []
        self.memory_reclaimer.register_cache_clearer("autonomous_24x7_cycle_cache", self._clear_cycle_cache)
        if not self.config.dry_run:
            self._validate_unattended_delivery_mode()

    def _validate_unattended_delivery_mode(self) -> None:
        """
        Fail-closed deadlock guard: `delivery_mode='browser'` and `save_draft_on_site=True`
        invoke blocking `input()` inside `HackerOneComputerUsePorter` when no interactive
        `wait_for_human_fn` is supplied, which would hang unattended 24/7 daemon threads indefinitely.
        """
        if (
            self.config.submission_mode == "auto_submit_clean"
            and self.config.delivery_mode == "browser"
            and self._wait_for_human_fn is None
        ):
            raise ValueError(
                "Unattended 24/7 auto_submit_clean does not support delivery_mode='browser' "
                "without an interactive wait_for_human_fn (browser sessions call blocking input() "
                "and would deadlock the daemon); use delivery_mode='api' instead."
            )
        if self.config.save_draft_on_site and self._wait_for_human_fn is None:
            raise ValueError(
                "Unattended 24/7 mode does not support save_draft_on_site=True without an "
                "interactive wait_for_human_fn (Playwright site-draft sessions call blocking input() "
                "and would deadlock the daemon); disable save_draft_on_site or supply wait_for_human_fn."
            )

    def _clear_cycle_cache(self) -> None:
        self._ephemeral_cycle_cache.clear()

    def _interruptible_sleep(self, seconds: float) -> None:
        secs = max(0.0, float(seconds))
        if secs <= 0.0 or self._stop_event.is_set():
            return
        if self._sleep_fn is not None:
            self._sleep_fn(secs)
            return
        deadline = time.monotonic() + secs
        while not self._stop_event.is_set():
            rem = deadline - time.monotonic()
            if rem <= 0.0:
                break
            self._stop_event.wait(timeout=min(1.0, rem))

    def request_stop(self) -> None:
        self._stop_event.set()

    def stop(self, timeout: float = 5.0) -> None:
        self._stop_event.set()
        with self._lock:
            t = self._bg_thread
        if t is not None and t.is_alive():
            t.join(timeout=max(0.1, float(timeout)))
        with self._lock:
            # Only detach the handle once the thread has actually exited; keeping a live
            # thread attached prevents `is_running()` from falsely reporting False and
            # blocks `start_background()` from spawning an overlapping concurrent loop.
            if self._bg_thread is t and (t is None or not t.is_alive()):
                self._bg_thread = None

    def is_running(self) -> bool:
        with self._lock:
            t = self._bg_thread
        return bool(t is not None and t.is_alive())

    def reset_violation_breaker(self, reason: str = "operator_manual_reset") -> Dict[str, Any]:
        """Explicitly clears a tripped violation circuit breaker after human review."""
        if self.config.dry_run:
            return {"status": "dry_run_would_reset_violation_breaker", "reason": reason}
        return self.state_store.update_state(
            violation_breaker_tripped=False,
            violation_breaker_reason=f"cleared:{reason}",
            state="IDLE",
        )

    def _write_status_snapshot(self, extra: Optional[Dict[str, Any]] = None) -> None:
        if self.config.dry_run:
            return
        try:
            self.output_dir.mkdir(parents=True, exist_ok=True)
            payload = self.get_status()
            if extra:
                payload["last_cycle"] = extra
            tmp_p = self.status_json_path.with_suffix(".json.tmp")
            tmp_p.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
            tmp_p.replace(self.status_json_path)
        except Exception as exc:
            logger.debug("Failed writing 24/7 status snapshot: %s", exc)

    def check_cooldown_status(self, now_ts: Optional[float] = None) -> Dict[str, Any]:
        """
        Evaluates persisted inter-submission cooldown (`cooldown_until`) and rolling 24-hour
        submission slot usage (`max_submissions_per_24h`). Crash-resilient across restarts.
        """
        now = float(self._clock() if now_ts is None else now_ts)
        st = self.state_store.get_state()
        unlock_iso = str(st.get("cooldown_until") or "")
        unlock_ts = _parse_iso_ts(unlock_iso)

        recent_24h = self.state_store.get_recent_submission_epochs(now - 86400.0)
        slots_used = len(recent_24h)
        slots_limit = int(self.config.max_submissions_per_24h)

        effective_unlock = unlock_ts or 0.0
        if slots_used >= slots_limit and recent_24h:
            oldest_slot_unlock = recent_24h[0] + 86400.0
            if oldest_slot_unlock > effective_unlock:
                effective_unlock = oldest_slot_unlock

        remaining = max(0.0, effective_unlock - now)
        active = remaining > 0.0
        return {
            "cooldown_active": active,
            "cooldown_remaining_sec": round(remaining, 2),
            "cooldown_until": _utc_iso(effective_unlock) if effective_unlock > 0 else "",
            "submissions_last_24h": slots_used,
            "max_submissions_per_24h": slots_limit,
            "slots_available_24h": max(0, slots_limit - slots_used),
        }

    def _select_cycle_targets(self, cycle_number: int) -> Tuple[str, Optional[str], Optional[str]]:
        """Rotates round-robin across configured programs, local repos, and authorized target URLs."""
        programs = [p.strip() for p in self.config.programs if str(p or "").strip()]
        if not programs:
            try:
                tracked = self.porter.ticket_store.list_bounty_programs(bounties_only=True, limit=25)
                programs = [str(p["handle"]) for p in tracked if p.get("handle")]
            except Exception:
                programs = []
        selected_program = programs[(cycle_number - 1) % len(programs)] if programs else "autonomous-target"

        repos = [str(r).strip() for r in self.config.local_repos if str(r or "").strip()]
        selected_repo = repos[(cycle_number - 1) % len(repos)] if repos else None

        urls = [str(u).strip() for u in self.config.target_urls if str(u or "").strip()]
        selected_url = urls[(cycle_number - 1) % len(urls)] if urls else None
        return selected_program, selected_repo, selected_url

    def _collect_pending_har_files(self) -> List[Path]:
        candidates: List[Path] = []
        for raw in self.config.har_files:
            p = Path(str(raw))
            if p.is_file() and p.suffix.lower() == ".har":
                candidates.append(p)
        if self.config.har_watch_dir:
            wdir = Path(self.config.har_watch_dir)
            if wdir.is_dir():
                for child in sorted(wdir.iterdir(), key=lambda x: x.name):
                    if child.is_file() and not child.is_symlink() and child.suffix.lower() == ".har":
                        candidates.append(child)
        # Deduplicate while preserving order
        seen: set[str] = set()
        unique: List[Path] = []
        for p in candidates:
            key = str(p.resolve(strict=False))
            if key not in seen:
                seen.add(key)
                unique.append(p)
        return unique

    def _hunt_har_and_kitesurf(
        self,
        *,
        cycle_number: int,
        program_handle: str,
        target_url: Optional[str],
    ) -> Tuple[List[Dict[str, Any]], int, int]:
        """
        Captures live HAR via Cloudflare Kitesurf CDP (when configured & authorized) and
        threat-hunts new/watched HAR 1.2 files through deterministic HAR detectors,
        Module 21 `morluto/rea` JS/HTML/sourcemap analysis, and optional redacted local
        ModelFusion LLM correlation (strictly capped to `LLM_HEURISTIC` / `UNRESOLVED`).
        """
        har_findings: List[Dict[str, Any]] = []
        hars_hunted = 0
        kitesurf_crawled = 0

        har_paths_to_hunt = self._collect_pending_har_files()
        kitesurf_captured_har = False

        # 1. Optional live Kitesurf CDP capture -> HAR 1.2
        if self.config.kitesurf_cdp and target_url:
            if not self.config.authorized:
                logger.info("Skipping live Kitesurf capture for %s because authorized=False.", target_url)
            else:
                from urllib.parse import urlparse

                ks_target_url = target_url if "://" in target_url else f"https://{target_url}"
                parsed_u = urlparse(ks_target_url)
                host_only = parsed_u.hostname or target_url
                ok, reason = validate_and_authorize_target(host_only, authorized=True)
                if not ok:
                    logger.warning("Kitesurf target %s blocked by SSRF/auth guard: %s", target_url, reason)
                elif not self.config.dry_run:
                    self.captured_har_dir.mkdir(parents=True, exist_ok=True)
                    har_out = self.captured_har_dir / f"kitesurf_c{cycle_number}_{int(self._clock())}_{secrets.token_hex(3)}.har"
                    try:
                        if self._kitesurf_crawl_fn is not None:
                            crawl_res = self._kitesurf_crawl_fn(
                                ks_target_url,
                                cdp_url=self.config.kitesurf_cdp,
                                auth_token=self.config.kitesurf_token,
                                authorized=True,
                                har_output_path=str(har_out),
                            )
                        else:
                            from engine.kitesurf_cdp import KitesurfClient, KitesurfConfig

                            ks_cfg = KitesurfConfig(
                                cdp_url=self.config.kitesurf_cdp,
                                auth_token=self.config.kitesurf_token,
                                authorized=True,
                                capture_har=True,
                                har_output_path=str(har_out),
                            )
                            crawl_res = KitesurfClient(ks_cfg).crawl(ks_target_url)

                        kitesurf_crawled += 1
                        res_dict = crawl_res.to_dict() if hasattr(crawl_res, "to_dict") else (dict(crawl_res) if isinstance(crawl_res, dict) else {})
                        res_har_path = str(res_dict.get("har_path") or "")
                        if res_har_path and Path(res_har_path).is_file():
                            har_paths_to_hunt.append(Path(res_har_path))
                            kitesurf_captured_har = True
                        elif isinstance(res_dict.get("har_dict"), dict):
                            hunter = self._build_har_hunter(program_handle=program_handle)
                            h_res = hunter.analyze_har_dict(
                                res_dict["har_dict"],
                                source_label=ks_target_url,
                                write_reports=True,
                            )
                            hars_hunted += 1
                            har_findings.extend(list(h_res.get("findings") or []))
                            kitesurf_captured_har = True
                    except Exception as exc:
                        logger.warning("Kitesurf capture error on %s: %s", ks_target_url, exc)

        # 1b. Optional live Proxy HAR capture when `--proxy` + authorized target URL are configured
        #     (also acts as automatic fallback when Kitesurf CDP is not configured or failed/unavailable).
        if self.config.proxy_target and target_url and not kitesurf_captured_har:
            if not self.config.authorized:
                logger.info("Skipping live proxy HAR capture for %s because authorized=False.", target_url)
            else:
                from urllib.parse import urlparse

                norm_target_url = target_url if "://" in target_url else f"http://{target_url}"
                parsed_u = urlparse(norm_target_url)
                host_only = parsed_u.hostname or target_url
                ok, reason = validate_and_authorize_target(host_only, authorized=True)
                if not ok:
                    logger.warning("Proxy HAR target %s blocked by SSRF/auth guard: %s", target_url, reason)
                elif not self.config.dry_run:
                    self.captured_har_dir.mkdir(parents=True, exist_ok=True)
                    har_out = self.captured_har_dir / f"proxy_c{cycle_number}_{int(self._clock())}_{secrets.token_hex(3)}.har"
                    session: Optional[Any] = None
                    ephemeral_proxy: Optional[Any] = None
                    try:
                        from engine.artex_bridge import ArtexProxyConfig, TrafficCaptureSession

                        raw_proxy = str(self.config.proxy_target or "").strip()
                        if raw_proxy.lower() == "auto":
                            from engine.local_mitm_proxy import LocalRecordingMITMProxy

                            ephemeral_proxy = LocalRecordingMITMProxy(
                                host="127.0.0.1",
                                port=0,
                                keys_dir=self.output_dir / "proxy_ca",
                                authorized=True,
                            )
                            ephemeral_proxy.start()
                            eff_proxy_url = ephemeral_proxy.proxy_url
                        elif raw_proxy.isdigit():
                            eff_proxy_url = f"http://127.0.0.1:{int(raw_proxy)}"
                        else:
                            eff_proxy_url = raw_proxy

                        proxy_cfg = ArtexProxyConfig.from_env_or_args(
                            proxy_url=eff_proxy_url,
                            authorized=True,
                        )
                        session = TrafficCaptureSession(proxy_config=proxy_cfg)
                        session.send_and_capture("GET", norm_target_url, authorized=True, timeout=10.0)
                        session.export_har(str(har_out), page_url=norm_target_url, page_title="RFCHunt 24/7 Proxy HAR")
                        if har_out.is_file():
                            har_paths_to_hunt.append(har_out)
                    except Exception as exc:
                        logger.warning("Proxy HAR capture error on %s: %s", norm_target_url, exc)
                    finally:
                        if session is not None:
                            try:
                                session.exchanges.clear()
                            except Exception:
                                pass
                            close_fn = getattr(session, "close", None)
                            if callable(close_fn):
                                try:
                                    close_fn()
                                except Exception:
                                    pass
                            session = None
                        if ephemeral_proxy is not None:
                            try:
                                ephemeral_proxy.stop()
                            except Exception:
                                pass
                            ephemeral_proxy = None

        # 2. Threat-hunt unprocessed HAR files (deterministic + Module 21 REA + redacted local ModelFusion LLM)
        for hp in har_paths_to_hunt:
            try:
                digest = _sha256_file(hp)
            except OSError:
                continue
            if self.state_store.is_har_processed(digest):
                continue
            if self.config.dry_run:
                hars_hunted += 1
                continue
            try:
                hunter = self._build_har_hunter(program_handle=program_handle)
                h_res = hunter.analyze_har(hp, write_reports=True)
                f_list = list(h_res.get("findings") or [])
                har_findings.extend(f_list)
                hars_hunted += 1
                self.state_store.mark_har_processed(digest, str(hp), len(f_list))
            except Exception as exc:
                logger.warning("HarThreatHunter failed on %s: %s", hp, exc)

        return har_findings, hars_hunted, kitesurf_crawled

    def _build_har_hunter(self, *, program_handle: str) -> Any:
        har_reports = self.output_dir / "har_reports"
        if self._har_hunter_factory is not None:
            return self._har_hunter_factory(
                reports_dir=str(har_reports),
                scan_profile=self.config.scan_profile,
                enable_rea=self.config.enable_rea,
                enable_llm=self.config.enable_har_llm,
                program_meta={"handle": program_handle},
                policy_text=self.config.policy_text_override,
            )
        return HarThreatHunter(
            reports_dir=str(har_reports),
            scan_profile=self.config.scan_profile,
            program_meta={"handle": program_handle},
            policy_text=self.config.policy_text_override,
            enable_rea=self.config.enable_rea,
            enable_llm=self.config.enable_har_llm,
            force_ollama=self.config.force_ollama,
        )

    def _queued_snapshot_path(self, draft_id: str) -> Path:
        safe_id = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(draft_id or "").strip())[:96] or "draft"
        return self.queued_drafts_dir / f"{safe_id}.json"

    def _persist_queued_cooldown_draft(
        self,
        draft: HackerOneReportDraft,
        campaign: Optional[HackerOneCampaign],
        policy_rules: Optional[HackerOnePolicyRules],
        *,
        unlock_at: str,
        reason: str,
    ) -> None:
        snap_path = self._queued_snapshot_path(draft.draft_id)
        try:
            self.queued_drafts_dir.mkdir(parents=True, exist_ok=True)
            snap_payload = {
                "draft": draft.to_dict(),
                "campaign": campaign.to_dict() if campaign is not None else {},
                "policy_rules": policy_rules.to_dict() if policy_rules is not None else {},
                "cooldown_unlock_at": unlock_at,
                "saved_at": _utc_iso(),
            }
            snap_path.write_text(json.dumps(snap_payload, indent=2), encoding="utf-8")
        except Exception as exc:
            logger.debug("Failed writing queued draft snapshot for %s: %s", draft.draft_id, exc)

        existing_tk = self.porter.ticket_store.get_ticket(draft.draft_id)
        if existing_tk is not None:
            preserved_bundle = str(existing_tk.get("bundle_path") or "") or str(snap_path)
            self.porter.ticket_store.upsert_draft(
                draft,
                state="queued_cooldown",
                bundle_path=preserved_bundle,
                reason=reason,
                actor="autonomous_24x7",
                cooldown_unlock_at=unlock_at,
            )

    def _remove_queued_draft_snapshot(self, draft_id: str) -> None:
        try:
            snap_path = self._queued_snapshot_path(draft_id)
            if snap_path.is_file():
                snap_path.unlink()
        except OSError:
            pass

    def _load_queued_cooldown_drafts(
        self,
        program_handle: Optional[str] = None,
        *,
        program_handles: Optional[Sequence[str]] = None,
    ) -> List[Tuple[HackerOneReportDraft, Optional[HackerOneCampaign], Optional[HackerOnePolicyRules]]]:
        """
        Loads previously clean drafts waiting in `queued_cooldown` / `ready_to_submit` from
        immutable per-draft snapshots (with fallback to saved port bundles) so unlocked cooldown
        slots can submit queued clean findings reliably across restarts, multi-program rotations,
        and later scan cycles.
        """
        out: List[Tuple[HackerOneReportDraft, Optional[HackerOneCampaign], Optional[HackerOnePolicyRules]]] = []
        seen_ids: set[str] = set()
        allowed_d = set(HackerOneReportDraft.__dataclass_fields__.keys())
        allowed_c = set(HackerOneCampaign.__dataclass_fields__.keys())
        allowed_r = set(HackerOnePolicyRules.__dataclass_fields__.keys())

        def _parse_camp_rules(raw_camp: Any, raw_rules: Any) -> Tuple[Optional[HackerOneCampaign], Optional[HackerOnePolicyRules]]:
            camp_obj = (
                HackerOneCampaign(**{k: v for k, v in raw_camp.items() if k in allowed_c})
                if isinstance(raw_camp, dict) and raw_camp
                else None
            )
            rules_obj = None
            if isinstance(raw_rules, dict) and raw_rules:
                try:
                    rules_obj = HackerOnePolicyRules(**{k: v for k, v in raw_rules.items() if k in allowed_r})
                except TypeError:
                    rules_obj = None
            return camp_obj, rules_obj

        if program_handles is not None:
            clean_handles = list(dict.fromkeys(str(h).strip() for h in program_handles if str(h or "").strip()))
            handles_to_query: List[Optional[str]] = list(clean_handles) if clean_handles else [None]
        elif program_handle is not None and str(program_handle).strip():
            handles_to_query = [str(program_handle).strip()]
        else:
            handles_to_query = [None]

        for handle_filter in handles_to_query:
            for st_name in ("queued_cooldown", "ready_to_submit"):
                try:
                    rows = self.porter.ticket_store.list_tickets(
                        program_handle=handle_filter,
                        state=st_name,
                        limit=20,
                    )
                except Exception as exc:
                    logger.debug("Skipping queued ticket lookup for handle=%r state=%s: %s", handle_filter, st_name, exc)
                    continue
                for row in rows:
                    did = str(row.get("draft_id") or "").strip()
                    if not did or did in seen_ids:
                        continue
                    seen_ids.add(did)

                    # 1. Prefer immutable per-draft queued snapshot (immune to later bundle overwrites)
                    snap_p = self._queued_snapshot_path(did)
                    if snap_p.is_file():
                        try:
                            snap = json.loads(snap_p.read_text(encoding="utf-8"))
                            raw_d = snap.get("draft")
                            if isinstance(raw_d, dict):
                                camp_obj, rules_obj = _parse_camp_rules(snap.get("campaign"), snap.get("policy_rules"))
                                draft_obj = HackerOneReportDraft(**{k: v for k, v in raw_d.items() if k in allowed_d})
                                out.append((draft_obj, camp_obj, rules_obj))
                                continue
                        except Exception:
                            pass

                    # 2. Fallback to persisted bundle_path or program port bundle
                    cand_bundles = []
                    if str(row.get("bundle_path") or "").strip():
                        cand_bundles.append(Path(str(row["bundle_path"])))
                    prog_h = str(row.get("program_handle") or "").strip()
                    if prog_h:
                        cand_bundles.append(self.h1_output_dir / f"hackerone_port_bundle_{prog_h}.json")

                    for bundle_p in cand_bundles:
                        if not bundle_p.is_file():
                            continue
                        try:
                            bundle = json.loads(bundle_p.read_text(encoding="utf-8"))
                        except Exception:
                            continue
                        camp_obj, rules_obj = _parse_camp_rules(bundle.get("campaign"), bundle.get("policy_rules"))
                        found = False
                        for raw_d in bundle.get("drafts") or []:
                            if isinstance(raw_d, dict) and str(raw_d.get("draft_id") or "") == did:
                                draft_obj = HackerOneReportDraft(**{k: v for k, v in raw_d.items() if k in allowed_d})
                                out.append((draft_obj, camp_obj, rules_obj))
                                found = True
                                break
                        if found:
                            break
        return out

    def build_dry_run_plan(self) -> Dict[str, Any]:
        """Returns a complete zero-side-effect 24/7 execution, ModelFusion & auto-memory plan."""
        mem_status = self.memory_reclaimer.get_status()
        cooldown = self.check_cooldown_status()
        eff_cool_off = bool(self.config.cool_off_mode or is_cool_off_env_enabled())
        unattended_browser_blocked = bool(
            self.config.submission_mode == "auto_submit_clean"
            and self.config.delivery_mode == "browser"
            and self._wait_for_human_fn is None
        )
        unattended_site_draft_blocked = bool(
            self.config.save_draft_on_site and self._wait_for_human_fn is None
        )
        can_auto_submit = bool(
            self.config.submission_mode == "auto_submit_clean"
            and self.config.pre_authorized_submit
            and not eff_cool_off
            and not unattended_browser_blocked
        )
        return {
            "status": "dry_run_24x7_plan_ready",
            "mode": "autonomous_24x7_hunter",
            "dry_run": True,
            "zero_cost_local_modelfusion": bool(self.config.force_ollama),
            "adaptive_memory_profile": mem_status["policy"],
            "live_memory_snapshot": mem_status["snapshot"],
            "cooldown_status": cooldown,
            "cool_off_lock_active": eff_cool_off,
            "submission_mode": self.config.submission_mode,
            "pre_authorized_submit": bool(self.config.pre_authorized_submit),
            "auto_submit_armed": can_auto_submit,
            "unattended_browser_auto_submit_blocked": unattended_browser_blocked,
            "unattended_browser_site_draft_blocked": unattended_site_draft_blocked,
            "delivery_mode": self.config.delivery_mode,
            "surfaces": {
                "programs": list(self.config.programs),
                "local_repos": list(self.config.local_repos),
                "har_watch_dir": self.config.har_watch_dir,
                "har_files": list(self.config.har_files),
                "kitesurf_cdp_configured": bool(self.config.kitesurf_cdp),
                "proxy_target": self.config.proxy_target,
                "target_urls": list(self.config.target_urls),
                "authorized_live_targets": bool(self.config.authorized),
                "rea_enabled": bool(self.config.enable_rea),
                "har_llm_enabled": bool(self.config.enable_har_llm),
            },
            "cycle_phases": [
                "1. PREFLIGHT_MEMORY (adaptive hardware tier + self-healing auto-free-memory)",
                "2. RL_FEEDBACK_SYNC (mandatory read-only pre-hunt Gmail HackerOne RL & violation sync)",
                "3. HUNTING (round-robin HackerOne repo/campaign audit + Kitesurf/HAR watch + Module 21 REA + zero-cost ModelFusion)",
                "4. EVALUATING_VIOLATIONS (4-state epistemic gate + HIGH/CRITICAL floor + 14-check Zero-Violation Gate)",
                "5. SUBMITTING (fail-closed zero-violation submission ONLY if armed & cooldown clear, else queued_cooldown/draft_local)",
                "6. COOLDOWN (persisted 24h submission slot timer + rolling 24h cap)",
                "7. MEMORY_RECLAIM (GC + OS heap trim + SQLite shrink + HAR/temp prune + adaptive Ollama keep_alive=0 unload)",
            ],
            "config": self.config.to_safe_dict(),
            "generated_at": _utc_iso(),
        }

    def run_once(self) -> Dict[str, Any]:
        """Executes a single full 24/7 cycle with guaranteed post-cycle memory reclamation."""
        if self.config.dry_run:
            return self.build_dry_run_plan()
        self._validate_unattended_delivery_mode()

        self._cycle_counter += 1
        cycle_no = self._cycle_counter
        started_at = _utc_iso(self._clock())
        program_handle, local_repo, target_url = self._select_cycle_targets(cycle_no)
        eff_cool_off = bool(self.config.cool_off_mode or is_cool_off_env_enabled())
        # Respect the adaptive tier's keep-alive window: high-memory/workstation hosts
        # keep hot Ollama models warm across normal 5-minute cycles and only treat the
        # inter-cycle sleep as a cooldown unload when it meets/exceeds ollama_keep_alive
        # (or when an actual submission cooldown / cool-off / pressure / error occurs).
        keep_alive_sec = _parse_duration_sec(self.memory_reclaimer.policy.ollama_keep_alive)
        entering_cooldown_reclaim = bool(
            keep_alive_sec > 0.0 and self.config.cycle_interval_sec >= keep_alive_sec
        )
        sqlite_targets = (self.state_store.db_path, self.porter.ticket_store.db_path)

        self.state_store.update_state(
            state="PREFLIGHT_MEMORY",
            memory_tier=self.memory_reclaimer.policy.tier,
            config=self.config.to_safe_dict(),
        )

        outcome = CycleOutcome(
            cycle_number=cycle_no,
            status="running",
            state="PREFLIGHT_MEMORY",
            started_at=started_at,
            completed_at=started_at,
            program_handle=program_handle,
            local_repo=str(local_repo or ""),
        )

        raw_findings: List[Dict[str, Any]] = []
        preflight_reclaim_report: Optional[Dict[str, Any]] = None
        ollama_scope = force_ollama_context(True) if self.config.force_ollama else nullcontext()
        with ollama_scope:
            try:
                # ------------------------------------------------------------------
                # PHASE 1: Adaptive Memory Preflight (self-heals elevated/critical)
                # ------------------------------------------------------------------
                preflight = self.memory_reclaimer.preflight_check(
                    sqlite_paths=sqlite_targets,
                    har_dir=self.captured_har_dir,
                    cycle_output_dir=self.output_dir,
                    dry_run=False,
                )
                outcome.memory_preflight = preflight
                if not preflight.get("can_proceed", True):
                    outcome.status = "paused_memory_pressure"
                    outcome.state = "PAUSED_MEMORY_PRESSURE"
                    outcome.completed_at = _utc_iso(self._clock())
                    entering_cooldown_reclaim = True
                    if isinstance(preflight.get("reclaim_report"), dict):
                        preflight_reclaim_report = dict(preflight["reclaim_report"])
                else:
                    # ------------------------------------------------------------------
                    # PHASE 2: Mandatory Read-Only Pre-Hunt Gmail HackerOne RL & Violation Sync
                    # ------------------------------------------------------------------
                    self.state_store.update_state(state="RL_FEEDBACK_SYNC")
                    outcome.state = "RL_FEEDBACK_SYNC"
                    reports_root = (
                        self.h1_output_dir.parent
                        if self.h1_output_dir.name.lower() == "hackerone"
                        else self.h1_output_dir
                    )
                    rl_res = self._rl_sync_fn(reports_dir=reports_root, dry_run=False)
                    rl_priors = rl_res.get("priors") if isinstance(rl_res, dict) else None
                    outcome.rl_sync_status = str((rl_res or {}).get("status") or "unknown")

                    breaker_hit, breaker_reason = inspect_rl_sync_for_violations(
                        rl_res,
                        na_spike_threshold=self.config.violation_breaker_threshold,
                    )
                    persisted_state = self.state_store.get_state()
                    if breaker_hit:
                        self.state_store.update_state(
                            violation_breaker_tripped=True,
                            violation_breaker_reason=breaker_reason,
                            state="PAUSED_COOL_OFF",
                        )
                        outcome.violation_breaker_tripped = True
                        outcome.violation_breaker_reason = breaker_reason
                    elif persisted_state.get("violation_breaker_tripped"):
                        outcome.violation_breaker_tripped = True
                        outcome.violation_breaker_reason = str(
                            persisted_state.get("violation_breaker_reason") or "persisted_violation_breaker"
                        )

                    # ------------------------------------------------------------------
                    # PHASE 3: Multi-Surface Autonomous Hunting (Repo/Campaign + HAR/Kitesurf + REA + Local ModelFusion)
                    # ------------------------------------------------------------------
                    self.state_store.update_state(state="HUNTING")
                    outcome.state = "HUNTING"

                    if local_repo and Path(local_repo).exists():
                        if self._repo_scan_fn is not None:
                            scan_res = self._repo_scan_fn(
                                repo=str(Path(local_repo).resolve()),
                                program_handle=program_handle,
                                scan_profile=self.config.scan_profile,
                                force_ollama=self.config.force_ollama,
                            )
                        else:
                            from engine.mantis_integrator import run_unified_all_scans

                            safe_prog = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(program_handle or "target").strip())[:64] or "target"
                            scan_out = self.output_dir / f"cycle_{cycle_no}_{safe_prog}"
                            scan_res = run_unified_all_scans(
                                repo=str(Path(local_repo).resolve()),
                                depth=30,
                                reports_dir=str(scan_out),
                                enable_external_scanners=False,
                                enable_phi_scan=self.config.enable_phi_scan,
                                enable_ensemble=self.config.enable_ensemble,
                                auto_install_tools=False,
                                include_models=False,
                                scan_profile=self.config.scan_profile,
                                program_meta={"handle": program_handle, "policy_text": self.config.policy_text_override},
                                policy_text=self.config.policy_text_override,
                                _skip_pre_hunt_rl_sync=True,
                            )
                        if isinstance(scan_res, dict):
                            raw_findings.extend(list(scan_res.get("verified_exploits") or []))
                            raw_findings.extend(list(scan_res.get("deterministic_static_findings") or []))
                            if not raw_findings and isinstance(scan_res.get("findings"), list):
                                raw_findings.extend(list(scan_res.get("findings") or []))

                    har_findings, hars_hunted, kitesurf_crawled = self._hunt_har_and_kitesurf(
                        cycle_number=cycle_no,
                        program_handle=program_handle,
                        target_url=target_url,
                    )
                    outcome.har_files_hunted = hars_hunted
                    outcome.har_findings_count = len(har_findings)
                    outcome.kitesurf_urls_crawled = kitesurf_crawled
                    raw_findings.extend(har_findings)
                    outcome.findings_discovered = len(raw_findings)

                    # ------------------------------------------------------------------
                    # PHASE 4: Zero-Violation Check & Draft Creation (Lossless)
                    # ------------------------------------------------------------------
                    self.state_store.update_state(state="EVALUATING_VIOLATIONS")
                    outcome.state = "EVALUATING_VIOLATIONS"

                    candidate_drafts: List[Tuple[HackerOneReportDraft, Optional[HackerOneCampaign], Optional[HackerOnePolicyRules]]] = []
                    seen_draft_ids: set[str] = set()

                    if raw_findings:
                        eff_save_site_draft = bool(
                            self.config.save_draft_on_site and self._wait_for_human_fn is not None
                        )
                        port_res = self.porter.port_findings(
                            raw_findings,
                            program_handle=program_handle,
                            min_severity=self.config.min_severity,
                            max_reports=self.config.max_reports_per_cycle,
                            use_api=bool(self.config.use_api),
                            use_browser=bool(eff_save_site_draft and self.config.use_browser),
                            submit_api=False,
                            submit_if_no_violations=False,
                            hitl_approved=False,
                            researcher_username=self.config.researcher_username,
                            include_ai_disclosure=self.config.include_ai_disclosure,
                            policy_text_override=self.config.policy_text_override,
                            cool_off_mode=eff_cool_off,
                            draft_only=eff_cool_off,
                            save_draft_on_site=eff_save_site_draft,
                            strict_epistemic=True,
                            enforce_signal_filter=True,
                            cash_tune=True,
                            dry_run=False,
                            wait_for_human_fn=self._wait_for_human_fn,
                            rl_priors=rl_priors,
                            repo_path=local_repo,
                            _skip_pre_hunt_rl_sync=True,
                        )
                        allowed_d = set(HackerOneReportDraft.__dataclass_fields__.keys())
                        allowed_c = set(HackerOneCampaign.__dataclass_fields__.keys())
                        allowed_r = set(HackerOnePolicyRules.__dataclass_fields__.keys())
                        raw_camp = port_res.get("campaign") if isinstance(port_res.get("campaign"), dict) else {}
                        camp_obj = HackerOneCampaign(**{k: v for k, v in raw_camp.items() if k in allowed_c}) if raw_camp else None
                        raw_rules = port_res.get("policy_rules") if isinstance(port_res.get("policy_rules"), dict) else {}
                        rules_obj = None
                        if raw_rules:
                            try:
                                rules_obj = HackerOnePolicyRules(**{k: v for k, v in raw_rules.items() if k in allowed_r})
                            except TypeError:
                                rules_obj = None
                        for raw_d in port_res.get("drafts") or []:
                            if not isinstance(raw_d, dict):
                                continue
                            d_obj = HackerOneReportDraft(**{k: v for k, v in raw_d.items() if k in allowed_d})
                            seen_draft_ids.add(d_obj.draft_id)
                            candidate_drafts.append((d_obj, camp_obj, rules_obj))

                    # Also pull previously clean drafts waiting in `queued_cooldown` / `ready_to_submit`
                    # across ALL configured programs (or all programs when `config.programs` is empty)
                    # so multi-program rotation never strands unlocked cooldown drafts.
                    configured_programs = [p.strip() for p in self.config.programs if str(p or "").strip()]
                    queued_handles: Optional[List[str]] = (
                        list(dict.fromkeys([*configured_programs, program_handle]))
                        if configured_programs
                        else None
                    )
                    queued_draft_ids: set[str] = set()
                    for queued_tuple in self._load_queued_cooldown_drafts(program_handles=queued_handles):
                        if queued_tuple[0].draft_id not in seen_draft_ids:
                            seen_draft_ids.add(queued_tuple[0].draft_id)
                            queued_draft_ids.add(queued_tuple[0].draft_id)
                            candidate_drafts.append(queued_tuple)

                    outcome.eligible_drafts_count = len(candidate_drafts)

                    # Evaluate authoritative 14-check Zero-Violation Gate on every candidate draft
                    ledger = self.porter._load_ledger()
                    submitted_fps = sorted(ledger.get("submitted_fingerprints") or [])
                    clean_candidates: List[Tuple[HackerOneReportDraft, Optional[HackerOneCampaign], Optional[HackerOnePolicyRules]]] = []
                    cool_off_only_drafts: List[HackerOneReportDraft] = []
                    for d_obj, camp_obj, rules_obj in candidate_drafts:
                        gate = evaluate_hackerone_submission_violations(
                            d_obj,
                            cool_off_mode=eff_cool_off,
                            draft_only=eff_cool_off,
                            policy_rules=rules_obj,
                            submitted_fingerprints=submitted_fps,
                            rl_priors=rl_priors,
                            require_runtime_poc=self.config.require_runtime_poc,
                        )
                        d_obj.submission_eligible = gate.can_submit
                        d_obj.submission_violation_count = gate.violation_count
                        d_obj.submission_violations = list(gate.violations)
                        d_obj.submission_gate = gate.to_dict()
                        if gate.can_submit and gate.violation_count == 0:
                            clean_candidates.append((d_obj, camp_obj, rules_obj))
                        else:
                            outcome.blocked_violations_count += 1
                            outcome.blocked_drafts.append(
                                {
                                    "draft_id": d_obj.draft_id,
                                    "program_handle": d_obj.program_handle,
                                    "violation_count": gate.violation_count,
                                    "violations": list(gate.violations),
                                    "summary": gate.summary,
                                }
                            )
                            v_codes = {
                                str(v.get("code") or "")
                                for v in gate.violations
                                if isinstance(v, dict)
                            }
                            if eff_cool_off and v_codes == {"cool_off_active"}:
                                cool_off_only_drafts.append(d_obj)
                            elif (
                                d_obj.draft_id in queued_draft_ids
                                and "already_submitted_fingerprint" in v_codes
                            ):
                                self._remove_queued_draft_snapshot(d_obj.draft_id)
                                if self.porter.ticket_store.get_ticket(d_obj.draft_id) is not None:
                                    self.porter.ticket_store.transition_state(
                                        d_obj.draft_id,
                                        "duplicate_risk_hold",
                                        reason="queued_draft_fingerprint_already_submitted",
                                        actor="autonomous_24x7",
                                    )

                    clean_candidates.sort(key=lambda tup: -float(tup[0].cash_ev_usd or 0.0))
                    outcome.zero_violation_drafts_count = len(clean_candidates)

                    # ------------------------------------------------------------------
                    # PHASE 5 & 6: Policy-Gated Submission + Crash-Proof Cooldown Enforcement
                    # ------------------------------------------------------------------
                    now_ts = float(self._clock())
                    cooldown_info = self.check_cooldown_status(now_ts=now_ts)
                    outcome.cooldown_active = bool(cooldown_info["cooldown_active"])
                    outcome.cooldown_remaining_sec = float(cooldown_info["cooldown_remaining_sec"])

                    auto_submit_armed = bool(
                        self.config.submission_mode == "auto_submit_clean"
                        and self.config.pre_authorized_submit
                        and not eff_cool_off
                        and not outcome.violation_breaker_tripped
                    )

                    if eff_cool_off or outcome.violation_breaker_tripped:
                        outcome.state = "PAUSED_COOL_OFF"
                        hold_targets: List[HackerOneReportDraft] = [d_obj for d_obj, _, _ in clean_candidates]
                        seen_hold_ids = {d.draft_id for d in hold_targets}
                        for d_obj in cool_off_only_drafts:
                            if d_obj.draft_id not in seen_hold_ids:
                                hold_targets.append(d_obj)
                                seen_hold_ids.add(d_obj.draft_id)
                        for d_obj in hold_targets:
                            if self.porter.ticket_store.get_ticket(d_obj.draft_id) is not None:
                                self.porter.ticket_store.transition_state(
                                    d_obj.draft_id,
                                    "held_cool_off",
                                    reason=(
                                        f"violation_breaker:{outcome.violation_breaker_reason}"
                                        if outcome.violation_breaker_tripped
                                        else "cool_off_lock_active"
                                    ),
                                    actor="autonomous_24x7",
                                )
                        entering_cooldown_reclaim = True
                    elif auto_submit_armed and clean_candidates:
                        if cooldown_info["cooldown_active"]:
                            outcome.state = "COOLDOWN"
                            entering_cooldown_reclaim = True
                            unlock_at = str(cooldown_info["cooldown_until"] or "")
                            for d_obj, camp_obj, rules_obj in clean_candidates:
                                outcome.queued_cooldown_count += 1
                                self._persist_queued_cooldown_draft(
                                    d_obj,
                                    camp_obj,
                                    rules_obj,
                                    unlock_at=unlock_at,
                                    reason="queued_until_cooldown_unlock",
                                )
                        else:
                            self.state_store.update_state(state="SUBMITTING")
                            outcome.state = "SUBMITTING"
                            max_allowed_now = min(
                                int(self.config.max_submissions_per_cycle),
                                int(cooldown_info["slots_available_24h"]),
                            )
                            submitted_this_cycle = 0
                            for d_obj, camp_obj, rules_obj in clean_candidates:
                                live_cd = (
                                    self.check_cooldown_status(now_ts=float(self._clock()))
                                    if submitted_this_cycle > 0
                                    else cooldown_info
                                )
                                if submitted_this_cycle >= max_allowed_now or (
                                    submitted_this_cycle > 0 and live_cd["cooldown_active"]
                                ):
                                    outcome.queued_cooldown_count += 1
                                    unlock_at = str(live_cd.get("cooldown_until") or "")
                                    self._persist_queued_cooldown_draft(
                                        d_obj,
                                        camp_obj,
                                        rules_obj,
                                        unlock_at=unlock_at,
                                        reason="queued_after_cycle_submission_slot_filled",
                                    )
                                    continue
                                if self.config.delivery_mode == "browser" and self._wait_for_human_fn is None:
                                    outcome.submissions.append(
                                        {
                                            "draft_id": d_obj.draft_id,
                                            "program_handle": d_obj.program_handle,
                                            "submitted": False,
                                            "status": "blocked_unattended_browser_delivery",
                                            "error": (
                                                "Refused non-interactive delivery_mode='browser' auto-submission; "
                                                "use delivery_mode='api' for unattended 24/7 execution."
                                            ),
                                        }
                                    )
                                    break
                                try:
                                    sub_res = self.porter.submit_draft_if_clean(
                                        d_obj,
                                        campaign=camp_obj,
                                        delivery_mode=self.config.delivery_mode,
                                        hitl_approved=True,
                                        cool_off_mode=False,
                                        policy_rules=rules_obj,
                                        rl_priors=rl_priors,
                                        require_runtime_poc=self.config.require_runtime_poc,
                                        dry_run=False,
                                        wait_for_human_fn=self._wait_for_human_fn,
                                    )
                                    outcome.submissions.append(sub_res)
                                    if sub_res.get("submitted"):
                                        submitted_this_cycle += 1
                                        outcome.submitted_count += 1
                                        self._remove_queued_draft_snapshot(d_obj.draft_id)
                                        sub_ts = float(self._clock())
                                        unlock_iso = self.state_store.record_submission_event(
                                            draft_id=d_obj.draft_id,
                                            program_handle=d_obj.program_handle,
                                            delivery_mode=self.config.delivery_mode,
                                            remote_id=str(sub_res.get("remote_id") or ""),
                                            submitted_epoch=sub_ts,
                                            cooldown_sec=self.config.submit_cooldown_sec,
                                        )
                                        post_cd = self.check_cooldown_status(now_ts=sub_ts)
                                        outcome.cooldown_active = bool(post_cd["cooldown_active"])
                                        outcome.cooldown_remaining_sec = float(post_cd["cooldown_remaining_sec"])
                                        outcome.state = "COOLDOWN" if outcome.cooldown_active else "IDLE"
                                        entering_cooldown_reclaim = True
                                        logger.info(
                                            "24/7 submitted %s -> %s (cooldown until %s)",
                                            d_obj.draft_id,
                                            d_obj.program_handle,
                                            post_cd.get("cooldown_until") or unlock_iso,
                                        )
                                    else:
                                        # Inspect browser/API response for cool-off / antibot / rate-limit notices -> trip breaker
                                        resp_blob = json.dumps(sub_res, default=str)
                                        resp_low = resp_blob.lower()
                                        is_rate_limited = _is_rate_limit_dict_response(sub_res, resp_low)
                                        if detect_cool_off_notice(resp_blob) or detect_antibot_challenge(resp_blob) or is_rate_limited:
                                            reason_tag = "live_cool_off_or_antibot_detected_during_submit"
                                            self.state_store.update_state(
                                                violation_breaker_tripped=True,
                                                violation_breaker_reason=reason_tag,
                                                cooldown_until=_utc_iso(float(self._clock()) + self.config.submit_cooldown_sec),
                                                state="PAUSED_COOL_OFF",
                                            )
                                            outcome.violation_breaker_tripped = True
                                            outcome.violation_breaker_reason = reason_tag
                                            outcome.cooldown_active = self.config.submit_cooldown_sec > 0.0
                                            outcome.cooldown_remaining_sec = float(self.config.submit_cooldown_sec)
                                            outcome.state = "PAUSED_COOL_OFF"
                                            entering_cooldown_reclaim = True
                                            break
                                except Exception as sub_exc:
                                    err_txt = str(sub_exc)
                                    outcome.submissions.append(
                                        {
                                            "draft_id": d_obj.draft_id,
                                            "program_handle": d_obj.program_handle,
                                            "submitted": False,
                                            "status": "submission_error_cooldown_engaged",
                                            "error": err_txt,
                                        }
                                    )
                                    # Fail closed: engage cooldown on HTTP 429 / cool-off / permission errors
                                    self.state_store.update_state(
                                        cooldown_until=_utc_iso(float(self._clock()) + self.config.submit_cooldown_sec),
                                        last_error=err_txt[:500],
                                    )
                                    outcome.cooldown_active = self.config.submit_cooldown_sec > 0.0
                                    outcome.cooldown_remaining_sec = float(self.config.submit_cooldown_sec)
                                    if detect_cool_off_notice(err_txt) or "429" in err_txt or "rate limit" in err_txt.lower():
                                        self.state_store.update_state(
                                            violation_breaker_tripped=True,
                                            violation_breaker_reason=f"submit_rate_limit_or_cooloff:{err_txt[:160]}",
                                            state="PAUSED_COOL_OFF",
                                        )
                                        outcome.violation_breaker_tripped = True
                                        outcome.violation_breaker_reason = f"submit_rate_limit_or_cooloff:{err_txt[:160]}"
                                        outcome.state = "PAUSED_COOL_OFF"
                                    else:
                                        outcome.state = "COOLDOWN"
                                    entering_cooldown_reclaim = True
                                    break
                    else:
                        # Draft-only mode (safe default): preserve all clean drafts locally without submitting
                        outcome.state = "COOLDOWN" if cooldown_info["cooldown_active"] else "IDLE"

                    outcome.status = "completed"
                    outcome.completed_at = _utc_iso(self._clock())
            except Exception as exc:
                outcome.status = "error"
                outcome.state = "ERROR_BACKOFF"
                outcome.error = f"{type(exc).__name__}: {exc}"
                outcome.completed_at = _utc_iso(self._clock())
                entering_cooldown_reclaim = True
            finally:
                # ------------------------------------------------------------------
                # PHASE 7: Guaranteed Auto-Free-Memory Reclamation (Leak-Proof 24/7)
                # ------------------------------------------------------------------
                raw_findings.clear()
                del raw_findings
                self._clear_cycle_cache()
                if preflight_reclaim_report is not None:
                    # Avoid redundant back-to-back full reclaim when preflight just reclaimed
                    # and paused the cycle on persistent critical memory pressure.
                    outcome.memory_reclaim = preflight_reclaim_report
                else:
                    reclaim_rep = self.memory_reclaimer.reclaim(
                        reason=f"cycle_{cycle_no}_{outcome.status}",
                        entering_cooldown=entering_cooldown_reclaim,
                        sqlite_paths=sqlite_targets,
                        har_dir=self.captured_har_dir,
                        cycle_output_dir=self.output_dir,
                        dry_run=False,
                    )
                    outcome.memory_reclaim = reclaim_rep.to_dict()
                self.state_store.record_cycle(outcome, reclaim_dict=outcome.memory_reclaim)
                self._write_status_snapshot(extra=outcome.to_dict())

        return outcome.to_dict()

    def run_forever(self) -> Dict[str, Any]:
        """
        Executes the 24/7 autonomous hunting loop until `stop()` / `request_stop()` is called
        or `config.max_cycles` (> 0) cycles complete.
        """
        if self.config.dry_run:
            return self.build_dry_run_plan()
        self._validate_unattended_delivery_mode()

        self._stop_event.clear()
        self.state_store.update_state(
            state="RUNNING",
            started_at=_utc_iso(self._clock()),
            memory_tier=self.memory_reclaimer.policy.tier,
            config=self.config.to_safe_dict(),
        )
        cycle_results: List[Dict[str, Any]] = []
        cycles_this_run = 0
        consecutive_errors = 0
        stop_reason = "completed_max_cycles"

        try:
            while not self._stop_event.is_set():
                res = self.run_once()
                cycles_this_run += 1
                cycle_results.append(res)
                if len(cycle_results) > 50:
                    cycle_results = cycle_results[-50:]

                if res.get("status") == "error":
                    consecutive_errors += 1
                    if self.config.max_consecutive_errors > 0 and consecutive_errors >= self.config.max_consecutive_errors:
                        stop_reason = "stopped_max_consecutive_errors"
                        break
                    backoff = min(
                        self.config.error_backoff_max_sec,
                        self.config.error_backoff_base_sec * (2 ** max(0, consecutive_errors - 1)),
                    )
                    sleep_sec = backoff
                else:
                    consecutive_errors = 0
                    if res.get("status") == "paused_memory_pressure":
                        sleep_sec = self.config.memory_pressure_backoff_sec
                    else:
                        sleep_sec = self.config.cycle_interval_sec

                if self.config.max_cycles > 0 and cycles_this_run >= self.config.max_cycles:
                    stop_reason = "completed_max_cycles"
                    break
                if self._stop_event.is_set():
                    stop_reason = "stopped"
                    break
                self._interruptible_sleep(sleep_sec)
        except KeyboardInterrupt:
            self._stop_event.set()
            stop_reason = "stopped"
        finally:
            self.state_store.update_state(state="STOPPED")
            self._write_status_snapshot()

        if self._stop_event.is_set():
            stop_reason = "stopped"
        return {
            "status": stop_reason,
            "cycles_executed": cycles_this_run,
            "state": self.state_store.get_state(),
            "cooldown": self.check_cooldown_status(),
            "memory": self.memory_reclaimer.get_status(),
            "recent_cycles": cycle_results[-10:],
        }

    def start_background(self) -> Dict[str, Any]:
        """Starts the 24/7 loop in a managed background daemon thread (used by Mission Control UI)."""
        self._validate_unattended_delivery_mode()
        with self._lock:
            if self.is_running():
                return {"status": "already_running", **self.get_status()}
            self._stop_event.clear()
            self._bg_thread = threading.Thread(
                target=self.run_forever,
                name="rfchunt-24x7-hunter",
                daemon=True,
            )
            self._bg_thread.start()
        return {"status": "started", **self.get_status()}

    def get_status(self) -> Dict[str, Any]:
        """Returns complete live status: state machine, cooldown timer, violation breaker, and memory profile."""
        st = self.state_store.get_state()
        cooldown = self.check_cooldown_status()
        mem = self.memory_reclaimer.get_status()
        return {
            "running": self.is_running(),
            "state": st.get("state", "IDLE"),
            "cycles_completed": int(st.get("cycles_completed", 0)),
            "totals": {
                "findings": int(st.get("total_findings", 0)),
                "drafts": int(st.get("total_drafts", 0)),
                "clean_drafts": int(st.get("total_clean_drafts", 0)),
                "submitted": int(st.get("total_submitted", 0)),
                "blocked_violations": int(st.get("total_blocked_violations", 0)),
            },
            "consecutive_errors": int(st.get("consecutive_errors", 0)),
            "last_error": str(st.get("last_error", "")),
            "last_submission_at": str(st.get("last_submission_at", "")),
            "cooldown": cooldown,
            "violation_breaker": {
                "tripped": bool(st.get("violation_breaker_tripped", False)),
                "reason": str(st.get("violation_breaker_reason", "")),
            },
            "submission_mode": self.config.submission_mode,
            "pre_authorized_submit": bool(self.config.pre_authorized_submit),
            "cool_off_lock_active": bool(self.config.cool_off_mode or is_cool_off_env_enabled()),
            "zero_cost_local_modelfusion": bool(self.config.force_ollama),
            "memory": mem,
            "recent_cycles": self.state_store.list_recent_cycles(limit=10),
            "state_db_path": str(self.state_store.db_path),
            "updated_at": str(st.get("updated_at") or _utc_iso()),
        }


__all__ = [
    "Autonomous24x7Config",
    "Autonomous24x7Hunter",
    "Autonomous24x7StateStore",
    "CycleOutcome",
    "VALID_DELIVERY_MODES",
    "VALID_SUBMISSION_MODES",
    "inspect_rl_sync_for_violations",
]
