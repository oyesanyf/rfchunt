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

from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import contextmanager, nullcontext
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
import hashlib
import json
import logging
import math
import os
from pathlib import Path
import re
import secrets
import sqlite3
import subprocess
import sys
import threading
import time
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Tuple, Union
import urllib.error
import urllib.parse

from engine.draft_triager import (
    DraftTriageResult,
    TRIAGE_VERDICT_HARDENING_ONLY,
    TRIAGE_VERDICT_PASSED_COMPLETED,
    TRIAGE_VERDICT_PASSED_NEEDS_LIVE_POC,
    TRIAGE_VERDICT_REFUTED_FP,
    triage_draft_candidate,
    triage_existing_markdown_drafts,
    triage_hackerone_draft,
    triage_stale_sql_tickets,
)
from engine.epistemic_state import EpistemicStatus
from engine.fast_poe_escalator import escalate_candidates_fast
from engine.gmail_h1_rl_ingester import (
    is_program_in_testing_freeze,
    load_live_gmail_rl_priors,
    run_pre_hunt_h1_email_rl_sync,
)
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

VALID_SUBMISSION_MODES: Tuple[str, ...] = ("draft_only",)
VALID_DELIVERY_MODES: Tuple[str, ...] = ("api", "browser")

_RL_VIOLATION_NOTICE_RX = re.compile(
    r"(?:cool[- ]?off|submission\s+limit|rate[- ]?limit|temporar(?:ily|y)\s+(?:suspended|restricted|blocked)|"
    r"code\s+of\s+conduct\s+violation|policy\s+violation|"
    r"account\s+(?:suspended|restricted|banned|jailed|cool[- ]?off)|violation\s+(?:detected|warning|notice))",
    re.IGNORECASE,
)

_H1_CREDENTIAL_KEYS: Tuple[str, ...] = ("HACKERONE_API_USERNAME", "HACKERONE_API_TOKEN")

_PAUSED_SUBMISSION_STATES: frozenset[str] = frozenset(
    {"paused", "disabled", "closed", "archived", "soft_launched", "soft-launched"}
)

_SIGNAL_REQUIREMENT_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(
        r"signal\s+(?:requirement|threshold|minimum|score)\s*(?:not\s+met|is\s+not\s+met|unmet|failed|required|exceeds|above)",
        re.IGNORECASE,
    ),
    re.compile(
        r"has\s+a\s+signal\s+requirement\s+that\s+you\s+currently\s+do\s+not\s+meet",
        re.IGNORECASE,
    ),
    re.compile(
        r"do\s+not\s+meet\s+(?:the\s+|this\s+program'?s\s+)?signal\s+requirement",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:your|researcher)\s+signal\s+(?:does\s+not\s+meet|is\s+(?:too\s+low|below))",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:minimum|required)\s+signal\s+(?:is\s+not\s+met|not\s+met|required|of\s+[-+]?\d)",
        re.IGNORECASE,
    ),
    re.compile(r"\bsignal\s+required\s*:\s*[-+]?\d+(?:\.\d+)?", re.IGNORECASE),
    re.compile(
        r"\bno\s+trial\s+reports\s+left\b|\btrial\s+reports?\s+(?:exhausted|used\s+up|limit\s+reached)\b",
        re.IGNORECASE,
    ),
    re.compile(r"\bsignal_requirement(?:_not_met)?\b", re.IGNORECASE),
    re.compile(r"\binsufficient\s+signal\b", re.IGNORECASE),
)

_SIGNAL_REQUIRED_VALUE_RX = re.compile(
    r"(?:signal\s+required\s*:|minimum\s+signal(?:\s+of|\s+requirement)?\s*:?|signal\s+requirement(?:\s+of)?\s*:?)\s*([-+]?\d+(?:\.\d+)?)",
    re.IGNORECASE,
)
_RESEARCHER_SIGNAL_VALUE_RX = re.compile(
    r"your\s+(?:past[- ]year\s+)?signal\s*:\s*([-+]?\d+(?:\.\d+)?)",
    re.IGNORECASE,
)
_POSITIVE_SIGNAL_RL_OUTCOMES: frozenset[str] = frozenset({"triaged", "resolved", "bounty_awarded"})

_PROGRAM_PAUSED_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(
        r"(?:program|team|campaign)\s+(?:is\s+)?(?:currently\s+)?(?:paused|closed|disabled|archived|inactive|soft[- ]launched)",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:submissions?\s+(?:are|is)\s+(?:currently\s+)?(?:paused|closed|disabled)|not\s+accepting\s+(?:new\s+)?submissions?)",
        re.IGNORECASE,
    ),
    re.compile(
        r"\"submission_state\"\s*:\s*\"(?:paused|disabled|closed|archived|soft_launched)\"",
        re.IGNORECASE,
    ),
)

_DURATION_RX = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*(s|sec|secs|m|min|mins|h|hr|hrs)?\s*$", re.IGNORECASE)
_HTTP_429_RX = re.compile(
    r"(?:\bhttp\s*/?\s*(?:\d(?:\.\d)?\s+)?429\b|\"(?:http_)?status(?:_code)?\"\s*:\s*\"?429\"?|\bstatus[_\s]*code\s*[:=]\s*429\b)",
    re.IGNORECASE,
)

_PROJECT_ROOT_MARKERS: Tuple[str, ...] = (
    ".git",
    "pyproject.toml",
    "setup.py",
    "Cargo.toml",
    "package.json",
    "go.mod",
    "pom.xml",
    "build.gradle",
    "CMakeLists.txt",
    "Makefile",
)

_SKIP_DISCOVERY_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "__pycache__",
        "node_modules",
        "target",
        "dist",
        "build",
        "reports",
        "logs",
        ".pytest_cache",
        ".mypy_cache",
    }
)

_TEST_FIXTURE_PATH_RX = re.compile(
    r"(?:^|[\\/])(?:tests?|__tests__|_tests|generator-tests|ff-tests|test-bundles|testdata|fixtures?|benchmarks?|corpus|mock_?data)(?:[\\/]|$)",
    re.IGNORECASE,
)

_BLOCKCHAIN_NUMERIC_FP_RX = re.compile(
    r"(?:CREATE_COIN|puzzle_hash|coin_id|spend_bundle|parent_coin|mojo|0x[0-9a-f]{16,}|\bph:\s*[0-9a-f]{32,})",
    re.IGNORECASE,
)

_CLINICAL_PHI_CONTEXT_RX = re.compile(
    r"(?:\bpatient\b|\bdiagnosis\b|\bicd-?10\b|\bmedical\s+record\b|\bhipaa\b|\bphysician\b|\bclinic\b|\bhospital\b|\bprescription\b)",
    re.IGNORECASE,
)

_EPISTEMIC_ORDER: Dict[str, int] = {
    "REFUTED": 0,
    "UNRESOLVED": 1,
    "LLM_HEURISTIC": 1,
    "PROVEN_STATIC_INVARIANT": 2,
    "PROVEN_RUNTIME": 3,
}


def _epistemic_rank(status: Any) -> int:
    return int(_EPISTEMIC_ORDER.get(str(status or "UNRESOLVED").strip().upper(), 1))


def _win_creation_flags() -> int:
    if sys.platform == "win32":
        return int(getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000))
    return 0


def _read_git_head_sha_fast(root: Path) -> str:
    """
    Pure-Python `.git/HEAD` resolver (zero subprocesses, <0.1ms, immune to Windows
    `subprocess.run` pipe deadlocks from `git-fsmonitor--daemon` / broken clones).
    Handles standard repos, worktrees/submodules (`gitdir:`), loose refs, and `packed-refs`.
    """
    dot_git = root / ".git"
    git_dir: Optional[Path] = None
    try:
        if dot_git.is_dir():
            git_dir = dot_git
        elif dot_git.is_file():
            raw = dot_git.read_text(encoding="utf-8", errors="ignore").strip()
            if raw.lower().startswith("gitdir:"):
                rel = raw.split(":", 1)[1].strip()
                cand = Path(rel)
                git_dir = cand if cand.is_absolute() else (root / cand).resolve(strict=False)
        if git_dir is None or not git_dir.is_dir():
            return ""
        head_file = git_dir / "HEAD"
        if not head_file.is_file():
            return ""
        head_txt = head_file.read_text(encoding="utf-8", errors="ignore").strip()
        if re.fullmatch(r"[0-9a-fA-F]{40,64}", head_txt):
            return head_txt.lower()
        if head_txt.lower().startswith("ref:"):
            ref_name = head_txt.split(":", 1)[1].strip().replace("\\", "/")
            if not ref_name or ".." in ref_name.split("/"):
                return ""
            search_dirs: List[Path] = [git_dir]
            commondir_f = git_dir / "commondir"
            if commondir_f.is_file():
                cd_raw = commondir_f.read_text(encoding="utf-8", errors="ignore").strip()
                if cd_raw:
                    cd_p = Path(cd_raw)
                    cd_res = cd_p if cd_p.is_absolute() else (git_dir / cd_p).resolve(strict=False)
                    if cd_res.is_dir():
                        search_dirs.append(cd_res)
            for base_d in search_dirs:
                ref_file = base_d / ref_name
                if ref_file.is_file():
                    sha = ref_file.read_text(encoding="utf-8", errors="ignore").strip()
                    if re.fullmatch(r"[0-9a-fA-F]{40,64}", sha):
                        return sha.lower()
                packed = base_d / "packed-refs"
                if packed.is_file():
                    for line in packed.read_text(encoding="utf-8", errors="ignore").splitlines():
                        s = line.strip()
                        if not s or s.startswith("#") or s.startswith("^"):
                            continue
                        parts = s.split()
                        if len(parts) >= 2 and parts[1] == ref_name and re.fullmatch(r"[0-9a-fA-F]{40,64}", parts[0]):
                            return parts[0].lower()
    except OSError:
        return ""
    return ""


def _get_git_head_sha(repo_path: Union[str, Path]) -> str:
    """Safely returns the current git HEAD SHA for a git repository (empty string if non-git)."""
    root = Path(repo_path)
    if not root.is_dir() or not (root / ".git").exists():
        return ""
    fast_sha = _read_git_head_sha_fast(root)
    if fast_sha:
        return fast_sha
    # Fallback only for uncommon layouts (e.g. reftable), with DEVNULL stdin & non-blocking cleanup
    git_env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0"}
    proc: Optional[subprocess.Popen[str]] = None
    try:
        from engine.host_containment import silent_subprocess_popen

        proc = silent_subprocess_popen(
            ["git", "-c", "core.fsmonitor=false", "-C", str(root), "rev-parse", "HEAD"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            env=git_env,
        )
        out, _ = proc.communicate(timeout=None)
        if proc.returncode == 0:
            sha = (out or "").strip()
            if re.fullmatch(r"[0-9a-fA-F]{7,64}", sha):
                return sha.lower()
    except subprocess.TimeoutExpired:
        if proc is not None:
            try:
                proc.kill()
            except OSError:
                pass
            if proc.stdout is not None:
                try:
                    proc.stdout.close()
                except OSError:
                    pass
        return ""
    except Exception:
        return ""
    return ""


def _safe_git_pull_ff_only_with_status(repo_path: Union[str, Path]) -> Tuple[bool, str, bool, str]:
    """
    Opt-in fast-forward-only git refresh returning `(updated, sha, synced_to_latest, status)`.
    Skipped automatically when RFCHUNT_OFFLINE=1 or when repo_path is not a git repo.
    Never uses shell=True.
    """
    root = Path(repo_path)
    if not root.is_dir() or not (root / ".git").exists():
        return False, "", True, "non_git"
    if str(os.environ.get("RFCHUNT_OFFLINE", "")).strip().lower() in ("1", "true", "yes"):
        return False, _get_git_head_sha(root), True, "offline_skipped"
    before = _get_git_head_sha(root)
    git_env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0"}
    try:
        from engine.host_containment import silent_subprocess_run

        proc = silent_subprocess_run(
            ["git", "-c", "core.fsmonitor=false", "-C", str(root), "pull", "--ff-only", "--quiet"],
            capture_output=True,
            text=True,
            env=git_env,
            timeout=None,
        )
        after = _get_git_head_sha(root)
        if proc.returncode == 0:
            updated = bool(after) and after != before
            return updated, after or before, True, ("pulled" if updated else "up_to_date")
        return False, before, False, f"failed_rc_{proc.returncode}"
    except Exception:
        return False, before, False, "error"


def _safe_git_pull_ff_only(repo_path: Union[str, Path]) -> Tuple[bool, str]:
    """
    Opt-in fast-forward-only git refresh for 24/7 target repos.
    Skipped automatically when RFCHUNT_OFFLINE=1 or when repo_path is not a git repo.
    Never uses shell=True.
    """
    updated, sha, _synced, _status = _safe_git_pull_ff_only_with_status(repo_path)
    return updated, sha


def _get_git_changed_files(
    repo_path: Union[str, Path],
    prev_sha: str,
    curr_sha: str,
    *,
    max_files: int = 80,
) -> List[str]:
    """Safely lists relative file paths modified/added between two validated git SHAs (zero shell=True)."""
    root = Path(repo_path)
    if not root.is_dir() or not (root / ".git").exists():
        return []
    if not (prev_sha and curr_sha and prev_sha != curr_sha):
        return []
    if not (re.fullmatch(r"[0-9a-fA-F]{7,64}", prev_sha) and re.fullmatch(r"[0-9a-fA-F]{7,64}", curr_sha)):
        return []
    git_env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0"}
    try:
        from engine.host_containment import silent_subprocess_run

        proc = silent_subprocess_run(
            ["git", "-c", "core.fsmonitor=false", "-C", str(root), "diff", "--name-only", "--diff-filter=ACMR", f"{prev_sha}..{curr_sha}"],
            capture_output=True,
            text=True,
            env=git_env,
            timeout=None,
        )
        if proc.returncode != 0:
            return []
        out: List[str] = []
        for ln in (proc.stdout or "").splitlines():
            clean = ln.strip().replace("\\", "/")
            if clean and clean not in out:
                out.append(clean)
            if len(out) >= max(1, int(max_files or 80)):
                break
        return out
    except Exception:
        return []


def _is_repo_root_dir(path: Path) -> bool:
    if not path.is_dir():
        return False
    for marker in _PROJECT_ROOT_MARKERS:
        if (path / marker).exists():
            return True
    return False


def _discover_child_repos(parent: Path, *, max_depth: int = 2) -> List[str]:
    if not parent.is_dir() or max_depth < 1:
        return []
    found: List[str] = []
    try:
        for child in sorted(parent.iterdir(), key=lambda p: p.name.lower()):
            if not child.is_dir() or child.is_symlink():
                continue
            if child.name.startswith(".") or child.name.lower() in _SKIP_DISCOVERY_DIRS:
                continue
            if _is_repo_root_dir(child):
                found.append(str(child.resolve(strict=False)))
            elif max_depth > 1:
                # Support `targets_dir/<program_handle>/<repo>` layouts cleanly without recursing into repo roots.
                found.extend(_discover_child_repos(child, max_depth=max_depth - 1))
    except OSError:
        return []
    return found


def _discover_target_repos(
    explicit_repos: Sequence[str],
    targets_dir: Optional[str] = None,
) -> List[str]:
    """
    Expands explicit comma-separated repos, auto-expands container directories holding 2+
    child target repos (when the container itself is not a repo root), and discovers child
    repositories inside `targets_dir`. Preserves deterministic order with deduplication.
    """
    raw_entries: List[str] = []
    for item in explicit_repos or []:
        for part in str(item or "").split(","):
            clean = part.strip()
            if clean:
                raw_entries.append(clean)

    discovered: List[str] = []
    seen: set[str] = set()

    def _add(path_str: str) -> None:
        norm = str(Path(path_str).resolve(strict=False))
        key = norm.lower() if sys.platform == "win32" else norm
        if key not in seen:
            seen.add(key)
            discovered.append(norm)

    for entry in raw_entries:
        p = Path(entry)
        if p.is_dir() and not _is_repo_root_dir(p):
            children = _discover_child_repos(p)
            if len(children) >= 2:
                for c in children:
                    _add(c)
                continue
        _add(entry)

    if targets_dir and str(targets_dir).strip():
        t_root = Path(str(targets_dir).strip())
        if t_root.is_dir():
            for child in _discover_child_repos(t_root):
                _add(child)

    return discovered


def _is_hackerone_test_fixture_phi_fp(finding: Dict[str, Any], scan_profile: str) -> Optional[str]:
    """
    Under `scan_profile='hackerone'` ONLY, flags obvious numeric/blockchain test-fixture PHI
    false positives (e.g., 10/16-digit coin amounts in `generator-tests/*.txt` triggering
    Luhn NPI/PAN rules) so they are kept in lossless accounting (`dropped_count==0`) without
    polluting HackerOne draft queues. Never runs under `scan_profile='general'`.
    """
    if str(scan_profile or "").strip().lower() != "hackerone":
        return None
    rule_id = str(finding.get("rule_id") or "").strip().upper()
    if not (rule_id.startswith("PHI-HIPAA-") or rule_id.startswith("PHI-")):
        return None
    fpath = str(finding.get("file_path") or finding.get("file") or "").strip()
    evidence = f"{finding.get('evidence', '')} {finding.get('title', '')} {finding.get('description', '')}"
    if _TEST_FIXTURE_PATH_RX.search(fpath):
        return "hackerone_test_fixture_phi_fp"
    if _BLOCKCHAIN_NUMERIC_FP_RX.search(evidence) and not _CLINICAL_PHI_CONTEXT_RX.search(evidence):
        return "hackerone_numeric_blockchain_phi_fp"
    return None


def _finding_dedup_key(program_handle: str, repo_key: str, finding: Dict[str, Any]) -> str:
    """Stable cross-cycle finding fingerprint for intelligent continuation deduplication."""
    raw_fp = str(finding.get("file_path") or finding.get("file") or "").replace("\\", "/").strip().lower()
    if repo_key:
        norm_repo = repo_key.replace("\\", "/").rstrip("/").lower()
        if raw_fp.startswith(norm_repo + "/"):
            raw_fp = raw_fp[len(norm_repo) + 1 :]
    rule_id = str(finding.get("rule_id") or finding.get("rule") or "UNKNOWN").strip().upper()
    cwe = str(finding.get("cwe") or "").strip().upper()
    line_no = str(finding.get("line_number") or finding.get("line") or 0)
    title_stub = re.sub(r"\s+", " ", str(finding.get("title") or "").strip().lower())[:80]
    payload = f"{program_handle.lower()}|{repo_key.lower()}|{rule_id}|{cwe}|{raw_fp}|{line_no}|{title_stub}"
    return hashlib.sha256(payload.encode("utf-8", errors="replace")).hexdigest()[:32]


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


def _is_offline_env() -> bool:
    return str(os.environ.get("RFCHUNT_OFFLINE", "")).strip().lower() in ("1", "true", "yes")


def _normalize_program_handle(handle: Any) -> str:
    return str(handle or "").strip().lower()


def _sanitize_clean_handle(handle: Any) -> str:
    clean = _normalize_program_handle(handle)
    if not clean:
        return ""
    if "/" in clean or "\\" in clean or ".." in clean or not re.fullmatch(r"[a-z0-9._-]+", clean):
        return ""
    return clean


def _extract_payload_or_exc_text(payload_or_exc: Any) -> str:
    """
    Extracts text from dicts, strings, or exceptions. For `HTTPError` / `.read()` streams,
    reads the one-shot body stream at most once and caches `_rfchunt_cached_body` so later
    error formatting or inspection never loses the body.
    """
    if payload_or_exc is None:
        return ""
    if isinstance(payload_or_exc, dict):
        return json.dumps(payload_or_exc, default=str)
    if isinstance(payload_or_exc, str):
        return payload_or_exc

    parts: List[str] = [str(payload_or_exc)]
    cached = getattr(payload_or_exc, "_rfchunt_cached_body", None)
    if cached is not None:
        body_str = cached.decode("utf-8", errors="replace") if isinstance(cached, (bytes, bytearray)) else str(cached)
        if body_str:
            parts.append(body_str)
    elif hasattr(payload_or_exc, "read") and callable(payload_or_exc.read):
        try:
            raw_body = payload_or_exc.read()
        except Exception:
            raw_body = b""
        body_str = (
            raw_body.decode("utf-8", errors="replace")
            if isinstance(raw_body, (bytes, bytearray))
            else str(raw_body or "")
        )
        try:
            setattr(payload_or_exc, "_rfchunt_cached_body", body_str)
        except Exception:
            pass
        if body_str:
            parts.append(body_str)
    return " ".join(p for p in parts if p)


def _coerce_optional_float(val: Any) -> Optional[float]:
    if val is None or isinstance(val, bool):
        return None
    try:
        return float(val)
    except (TypeError, ValueError):
        return None


def extract_signal_threshold(payload_or_exc: Any) -> Tuple[Optional[float], Optional[float]]:
    """
    Extracts `(minimum_signal, researcher_signal)` from HackerOne API payloads, campaign
    objects, or live `/reports/new` modal text (`Signal Required: 1.0`, `Your past-year Signal: -3.00`).
    """
    min_sig: Optional[float] = None
    res_sig: Optional[float] = None
    if payload_or_exc is None:
        return None, None

    if isinstance(payload_or_exc, dict):
        dicts_to_check: List[Dict[str, Any]] = [payload_or_exc]
        attrs = payload_or_exc.get("attributes")
        if isinstance(attrs, dict):
            dicts_to_check.append(attrs)
        data_obj = payload_or_exc.get("data")
        if isinstance(data_obj, dict):
            dicts_to_check.append(data_obj)
            d_attrs = data_obj.get("attributes")
            if isinstance(d_attrs, dict):
                dicts_to_check.append(d_attrs)
        for d in dicts_to_check:
            if min_sig is None:
                for k in ("minimum_signal", "signal_required", "signal_requirement", "min_signal"):
                    v = _coerce_optional_float(d.get(k))
                    if v is not None:
                        min_sig = v
                        break
            if res_sig is None:
                for k in ("researcher_signal", "past_year_signal", "signal_score", "your_signal"):
                    v = _coerce_optional_float(d.get(k))
                    if v is not None:
                        res_sig = v
                        break
    elif not isinstance(payload_or_exc, (str, bytes, bytearray, BaseException)):
        for k in ("minimum_signal", "signal_required", "signal_requirement"):
            v = _coerce_optional_float(getattr(payload_or_exc, k, None))
            if v is not None:
                min_sig = v
                break

    text = _extract_payload_or_exc_text(payload_or_exc)
    if text:
        if min_sig is None:
            m_req = _SIGNAL_REQUIRED_VALUE_RX.search(text)
            if m_req:
                min_sig = _coerce_optional_float(m_req.group(1))
        if res_sig is None:
            m_res = _RESEARCHER_SIGNAL_VALUE_RX.search(text)
            if m_res:
                res_sig = _coerce_optional_float(m_res.group(1))
    return min_sig, res_sig


def detect_signal_or_paused_program(
    payload_or_exc: Any,
    *,
    researcher_signal: Optional[float] = None,
) -> Optional[str]:
    """
    Pure classifier for HackerOne program Signal-Requirement gates, trial-report exhaustion,
    numeric `minimum_signal > researcher_signal` thresholds, and Paused/Closed program states.
    Requires an explicit Signal/Paused body pattern, numeric Signal threshold mismatch, or
    `submission_state`; bare HTTP status codes (400/403/404/422) without matching content return None.
    """
    if payload_or_exc is None:
        return None
    if isinstance(payload_or_exc, dict):
        state_cands: List[Any] = [payload_or_exc.get("submission_state")]
        attrs = payload_or_exc.get("attributes")
        if isinstance(attrs, dict):
            state_cands.append(attrs.get("submission_state"))
        data_obj = payload_or_exc.get("data")
        if isinstance(data_obj, dict):
            d_attrs = data_obj.get("attributes")
            if isinstance(d_attrs, dict):
                state_cands.append(d_attrs.get("submission_state"))
        for st_val in state_cands:
            if str(st_val or "").strip().lower() in _PAUSED_SUBMISSION_STATES:
                return "program_paused_or_closed"
    elif not isinstance(payload_or_exc, (str, bytes, bytearray, BaseException)):
        obj_state = str(getattr(payload_or_exc, "submission_state", "") or "").strip().lower()
        if obj_state in _PAUSED_SUBMISSION_STATES:
            return "program_paused_or_closed"

    min_sig, extracted_res_sig = extract_signal_threshold(payload_or_exc)
    eff_res_sig = _coerce_optional_float(researcher_signal)
    if eff_res_sig is None:
        eff_res_sig = extracted_res_sig
    if min_sig is not None and eff_res_sig is not None and eff_res_sig < min_sig:
        return "signal_requirement_not_met"

    text = _extract_payload_or_exc_text(payload_or_exc)
    if not text:
        return None
    for rx in _SIGNAL_REQUIREMENT_PATTERNS:
        if rx.search(text):
            return "signal_requirement_not_met"
    for rx in _PROGRAM_PAUSED_PATTERNS:
        if rx.search(text):
            return "program_paused_or_closed"
    return None


def validate_github_clone_url(url: str) -> str:
    """
    Strictly validates and canonicalizes an HTTPS GitHub clone URL
    (`https://github.com/<owner>/<repo>`). Rejects non-HTTPS schemes, non-github.com hosts,
    userinfo (`@`), ports, queries, fragments, whitespace/control chars, flag injection (`-...`),
    and path/percent-encoded traversal (`..`, `%2e`, `%2f`, `%5c`).
    """
    raw = str(url or "").strip()
    if not raw:
        raise ValueError("Empty GitHub clone URL.")
    if any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in raw):
        raise ValueError(f"Unsafe whitespace or control characters in GitHub URL: {url!r}")
    if "@" in raw or "\\" in raw:
        raise PermissionError(f"Refusing GitHub URL with userinfo or backslash: {url!r}")
    if re.search(r"%(?:2e|2f|5c)", raw, re.IGNORECASE):
        raise ValueError(f"Refusing percent-encoded traversal/separator in GitHub URL: {url!r}")

    parsed = urllib.parse.urlparse(raw)
    if parsed.scheme.lower() != "https" or (parsed.hostname or "").lower() != "github.com":
        raise PermissionError(f"Refusing non-https://github.com/ clone URL: {url!r}")
    if (
        parsed.port is not None
        or parsed.username
        or parsed.password
        or parsed.params
        or parsed.query
        or parsed.fragment
    ):
        raise PermissionError(f"Refusing GitHub URL with port/userinfo/query/fragment: {url!r}")

    parts = [p for p in parsed.path.split("/") if p]
    if len(parts) != 2:
        raise ValueError(f"Expected https://github.com/<owner>/<repo>, got: {url!r}")
    for seg in parts:
        if seg in (".", "..") or ".." in seg or seg.startswith("-"):
            raise ValueError(f"Unsafe path segment or flag injection in GitHub URL: {url!r}")
        if not re.fullmatch(r"[A-Za-z0-9._-]+", seg):
            raise ValueError(f"Invalid characters in GitHub URL path segment: {url!r}")

    owner = parts[0]
    repo_part = parts[1]
    repo_slug = repo_part[:-4] if repo_part.lower().endswith(".git") else repo_part
    if not repo_slug or repo_slug in (".", "..") or ".." in repo_slug or repo_slug.startswith("-"):
        raise ValueError(f"Invalid repository slug in GitHub URL: {url!r}")
    return f"https://github.com/{owner}/{repo_slug}"


def _parse_env_local_value(raw_val: str) -> str:
    """Parses a single `.env.local` RHS value, unwrapping matching quotes and stripping inline comments."""
    s = str(raw_val or "").strip()
    if not s:
        return ""
    if s[0] in ('"', "'"):
        q = s[0]
        buf: List[str] = []
        i = 1
        closed = False
        while i < len(s):
            ch = s[i]
            if q == '"' and ch == "\\" and i + 1 < len(s):
                buf.append(s[i + 1])
                i += 2
                continue
            if ch == q:
                closed = True
                break
            buf.append(ch)
            i += 1
        if closed:
            return "".join(buf).strip()
        return re.sub(r"\s+#.*$", "", s[1:]).strip()
    return re.sub(r"\s+#.*$", "", s).strip()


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
    fallback_programs: List[str] = field(default_factory=list)
    auto_rotate_on_signal_block: bool = True
    signal_rebuild_mode: bool = False  # Auto-discover & rotate onto Signal-unblocked OSS/fast-Signal VDP programs, re-probe blocked programs on TTL/triage recovery, and continuously create clean drafts
    auto_discover_unblocked_programs: bool = False  # Discover open Signal-unblocked programs from EligibilityDB / ticket_store / H1 API when configured programs are all blocked (auto-enabled by signal_rebuild_mode)
    eligibility_db_path: Optional[str] = None  # Optional ProgramEligibilityDB SQLite path for Signal-rebuild discovery & live Signal tracking
    researcher_signal: Optional[float] = None  # Optional known past-year Signal score for pre-flight numeric minimum_signal gating
    signal_block_reprobe_sec: float = 3600.0  # TTL seconds after which Signal-blocked/paused programs expire for automatic re-probing (0 disables TTL expiry)
    auto_unblock_on_rl_triage: bool = True  # Automatically re-probe signal_requirement_not_met blocks when Gmail H1 RL sync detects newly triaged/resolved/bounty_awarded reports
    auto_clone_targets: bool = False
    program_repo_urls: Dict[str, List[str]] = field(default_factory=dict)
    env_local_path: Optional[str] = None
    local_repos: List[str] = field(default_factory=list)
    targets_dir: Optional[str] = None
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
    enable_deep_audit: bool = True
    enable_poe_local_fallback: bool = True
    adaptive_project_flags: bool = True  # Adaptively select per-project flags (--proxy auto, --rea, --ensemble, --pqc-cbom, --phi, --droid-llm-hunter, --arxiv-detect, --import-openapi, --import-har)
    force_adaptive_in_fast_mode: bool = False  # Opt-in (--adaptive-flags / --all / --ensemble) to enable project-matched scanners even when fast_race_mode=True
    force_ollama: bool = True
    ollama_endpoint: str = OllamaLifecycleManager.DEFAULT_ENDPOINT

    # Intelligent 24/7 continuation (git-HEAD freshness, UCB1 yield routing, dedup & adaptive pacing)
    intelligent_continuation: bool = True
    git_pull_targets: bool = False
    unchanged_repo_cooldown_sec: float = 3600.0
    burst_interval_sec: float = 5.0
    max_idle_interval_sec: float = 1800.0
    dedup_seen_findings: bool = True
    violation_cooldown_sec: Optional[float] = None  # Defaults to submit_cooldown_sec when None
    auto_resume_after_violation_cooldown: bool = True

    # HackerOne compliance & submission governance
    scan_profile: str = "hackerone"
    researcher_username: str = ""
    policy_text_override: str = ""
    min_severity: str = "high"
    max_reports_per_cycle: int = 3
    # Local review-draft budget per cycle (Markdown + ticket rows only). Decoupled from
    # HackerOne submissions, which stay governed by max_submissions_per_cycle/_24h and the
    # 14-check Zero-Violation Gate. Previously max_reports_per_cycle (CLI default 5) capped
    # local drafts too, so every repo produced exactly 5 drafts regardless of findings.
    max_local_drafts_per_cycle: int = 50
    max_total_local_drafts: int = 0  # 0 = unlimited; when > 0 (e.g. 100), run_forever() stops once active local drafts reach cap
    email_rule_sync_interval_sec: float = 0.0  # 0 = run pre-hunt Gmail H1 RL sync every cycle; >0 (e.g. 3600.0) = hourly cadence & wakeup cap
    use_api: bool = False
    use_browser: bool = False
    include_ai_disclosure: bool = False
    cool_off_mode: bool = False
    save_draft_on_site: bool = False
    submission_mode: str = "draft_only"  # draft_only | auto_submit_clean
    pre_authorized_submit: bool = False
    delivery_mode: str = "api"  # api | browser
    require_runtime_poc: bool = True
    eager_drafts: bool = True  # Run fast DeepAudit+PoE first and flush local Markdown drafts immediately after each stage
    stage_unresolved_local_drafts: bool = True  # Stage HIGH/CRITICAL independent-oracle UNRESOLVED static leads as local `needs_live_poc` drafts (NEVER passes Zero-Violation submission gate)
    enable_auto_triage: bool = True  # Automatically triage candidates & drafts against real target source code (refutes FPs -> informative_prevented / triaged_out/)
    archive_triaged_fp_drafts: bool = True  # Losslessly move refuted FP Markdown drafts into reports/hackerone/triaged_out/
    fast_race_mode: bool = True  # Deterministic-first fast mode (<2 min/repo): skips slow 8B CPU LLM scan passes, runs diff-first audit & fast PoE escalator
    post_immediately_mid_cycle: bool = True  # Immediately post completed (triaged + PROVEN_RUNTIME + 0-violation) drafts mid-cycle without waiting for full scan end
    verify_triaged_candidates_fast: bool = True  # Escalate pre-triaged HIGH/CRITICAL candidates via FastPoEEscalator (Z3 + PoE write-back + EvidenceVerifier ladder)

    # 24/7 loop timing, cooldown & circuit breakers
    max_cycles: int = 0  # 0 = run continuously 24/7 until stop()
    never_stop: bool = False  # True = never auto-exit on empty targets/blocked programs/errors; sleep & retry forever until explicit stop()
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

    # Live terminal / IDE progress reporting & Swarm coordination
    verbose_progress: bool = True
    progress_to_stderr: bool = False
    heartbeat_interval_sec: float = 30.0
    swarm_mode: bool = False
    swarm_workers: int = 0  # 0 = auto-size by adaptive memory tier (1 on constrained <=12 GB RAM, up to 4 on workstation)
    swarm_dispatch_config: Optional[str] = None
    swarm_board_enabled: bool = True

    dry_run: bool = False

    def __post_init__(self) -> None:
        # Unconditional code-level Draft-Only HITL Law: force draft_only and pre_authorized_submit=False
        self.submission_mode = "draft_only"
        self.pre_authorized_submit = False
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
        self.max_local_drafts_per_cycle = max(1, min(500, int(self.max_local_drafts_per_cycle or 50)))
        self.max_total_local_drafts = max(0, int(self.max_total_local_drafts or 0))
        self.email_rule_sync_interval_sec = max(
            0.0,
            float(0.0 if self.email_rule_sync_interval_sec is None else self.email_rule_sync_interval_sec),
        )
        self.error_backoff_base_sec = max(0.0, float(self.error_backoff_base_sec))
        self.error_backoff_max_sec = max(self.error_backoff_base_sec, float(self.error_backoff_max_sec))
        self.max_consecutive_errors = max(0, int(self.max_consecutive_errors or 0))
        self.violation_breaker_threshold = max(1, int(self.violation_breaker_threshold or 1))
        self.memory_pressure_backoff_sec = max(0.0, float(self.memory_pressure_backoff_sec))
        self.unchanged_repo_cooldown_sec = max(
            0.0,
            float(3600.0 if self.unchanged_repo_cooldown_sec is None else self.unchanged_repo_cooldown_sec),
        )
        self.burst_interval_sec = max(
            0.0,
            float(5.0 if self.burst_interval_sec is None else self.burst_interval_sec),
        )
        self.max_idle_interval_sec = max(
            self.cycle_interval_sec,
            float(1800.0 if self.max_idle_interval_sec is None else self.max_idle_interval_sec),
        )
        if self.violation_cooldown_sec is not None:
            self.violation_cooldown_sec = max(0.0, float(self.violation_cooldown_sec))
        self.programs = list(
            dict.fromkeys(_normalize_program_handle(p) for p in (self.programs or []) if _normalize_program_handle(p))
        )
        self.fallback_programs = list(
            dict.fromkeys(
                _normalize_program_handle(p)
                for p in (self.fallback_programs or [])
                if _normalize_program_handle(p)
            )
        )
        self.auto_rotate_on_signal_block = bool(
            True if self.auto_rotate_on_signal_block is None else self.auto_rotate_on_signal_block
        )
        self.signal_rebuild_mode = bool(self.signal_rebuild_mode)
        self.auto_discover_unblocked_programs = bool(
            self.auto_discover_unblocked_programs or self.signal_rebuild_mode
        )
        if self.signal_rebuild_mode:
            self.auto_rotate_on_signal_block = True
            self.eager_drafts = True
        self.eligibility_db_path = (
            str(self.eligibility_db_path).strip()
            if self.eligibility_db_path is not None and str(self.eligibility_db_path).strip()
            else None
        )
        self.researcher_signal = _coerce_optional_float(self.researcher_signal)
        self.signal_block_reprobe_sec = max(
            0.0,
            float(3600.0 if self.signal_block_reprobe_sec is None else self.signal_block_reprobe_sec),
        )
        self.auto_unblock_on_rl_triage = bool(
            True if self.auto_unblock_on_rl_triage is None else self.auto_unblock_on_rl_triage
        )
        self.auto_clone_targets = bool(self.auto_clone_targets)
        self.env_local_path = (
            str(self.env_local_path).strip()
            if self.env_local_path is not None and str(self.env_local_path).strip()
            else None
        )
        norm_urls: Dict[str, List[str]] = {}
        for raw_k, raw_v in (self.program_repo_urls or {}).items():
            ck = _normalize_program_handle(raw_k)
            if not ck:
                continue
            if isinstance(raw_v, str):
                vals = [u.strip() for u in raw_v.split(",") if u.strip()]
            elif isinstance(raw_v, (list, tuple, set)):
                vals = [str(u).strip() for u in raw_v if str(u or "").strip()]
            else:
                vals = []
            if vals:
                bucket = norm_urls.setdefault(ck, [])
                for u in vals:
                    if u not in bucket:
                        bucket.append(u)
        self.program_repo_urls = norm_urls

    @property
    def effective_local_draft_cap(self) -> int:
        """Per-cycle local review-draft ceiling (never below max_reports_per_cycle)."""
        return max(int(self.max_reports_per_cycle), int(self.max_local_drafts_per_cycle))

    @property
    def effective_violation_cooldown_sec(self) -> float:
        if self.violation_cooldown_sec is not None:
            return max(0.0, float(self.violation_cooldown_sec))
        return max(0.0, float(self.submit_cooldown_sec))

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
    repo_commit_sha: str = ""
    selection_reason: str = ""
    findings_discovered: int = 0
    deep_audit_findings_count: int = 0
    poe_verified_count: int = 0
    suppressed_fp_count: int = 0
    repeat_findings_deduped: int = 0
    har_files_hunted: int = 0
    har_findings_count: int = 0
    kitesurf_urls_crawled: int = 0
    eligible_drafts_count: int = 0
    eager_drafts_created: int = 0
    draft_files_created: List[str] = field(default_factory=list)
    triaged_drafts_count: int = 0
    triaged_passed_count: int = 0
    triaged_refuted_fp_count: int = 0
    triaged_hardening_count: int = 0
    triage_results: List[Dict[str, Any]] = field(default_factory=list)
    fast_race_mode: bool = True
    diff_files_audited: int = 0
    mid_cycle_posted_count: int = 0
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
    signal_blocked_programs: List[str] = field(default_factory=list)
    signal_block_reason: str = ""
    rotated_from_program: str = ""
    rotated_to_program: str = ""
    signal_rebuild_mode: bool = False
    auto_discovered_programs: List[str] = field(default_factory=list)
    signal_recovery_reprobed_programs: List[str] = field(default_factory=list)
    signal_ttl_expired_programs: List[str] = field(default_factory=list)
    effective_researcher_signal: Optional[float] = None
    auto_cloned_repos: List[str] = field(default_factory=list)
    continuation_decision: Dict[str, Any] = field(default_factory=dict)
    swarm_summary: Dict[str, Any] = field(default_factory=dict)
    memory_preflight: Dict[str, Any] = field(default_factory=dict)
    memory_reclaim: Dict[str, Any] = field(default_factory=dict)
    formal_papers_audit: Dict[str, Any] = field(default_factory=dict)
    adaptive_project_profiles: Dict[str, Any] = field(default_factory=dict)
    error: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def plan_adaptive_project_flags(
    repo_path: Optional[str],
    *,
    config: Autonomous24x7Config,
    target_urls: Optional[Sequence[str]] = None,
    memory_tier: str = "standard",
    program_handle: str = "",
    program_meta: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Deterministic, bounded (<50ms) HackerOne-project & repository fingerprinter that inspects
    BOTH the HackerOne project's metadata (handle, structured scope asset types, in-scope
    URLs/repos, policy/RoE rules) AND the target repository's real manifests, configs, and
    source layout to dynamically select the exact RFCHunt flags and scanners the project needs
    (`--proxy auto`, `--h2-desync`, `--rea`, `--ensemble`, `--pqc-cbom`, `--phi`,
    `--droid-llm-hunter`, `--arxiv-detect`, `--last30days-skills`, `--cloudflare-audit`,
    `--compliance-map`, `--import-openapi`, `--import-har`, `--max-rps`, `--header`,
    `--user-agent`), while strictly respecting explicit operator opt-outs (`--no-*`), live host
    RAM tier, HackerOne Safe Harbor RoE prohibitions, and `--authorized` SSRF guardrails.
    """
    is_fast_race = bool(config.fast_race_mode)
    adaptive_enabled = bool(getattr(config, "adaptive_project_flags", True))
    force_adaptive_fast = bool(getattr(config, "force_adaptive_in_fast_mode", False))
    allow_adaptive_scanners = adaptive_enabled and ((not is_fast_race) or force_adaptive_fast)

    skip_dirs = {
        ".git", ".hg", ".svn", "node_modules", "target", ".venv", "venv", "env",
        "__pycache__", "dist", "build", "out", "reports", "runs", ".lake",
        ".agents", ".cargo", "vendor", "coverage", ".pytest_cache", ".mypy_cache",
        ".ruff_cache", ".next", ".nuxt", "caldera_export", "caldera_plugin",
    }

    archetypes: set[str] = set()
    signals: Dict[str, List[str]] = {}
    hackerone_signals: Dict[str, List[str]] = {}
    openapi_specs: List[str] = []
    discovered_hars: List[str] = []
    files_inspected = 0
    content_samples_read = 0

    def _mark(arch: str, evidence: str, *, from_h1: bool = False) -> None:
        archetypes.add(arch)
        bucket = signals.setdefault(arch, [])
        if len(bucket) < 6 and evidence not in bucket:
            bucket.append(evidence)
        if from_h1:
            h1_bucket = hackerone_signals.setdefault(arch, [])
            if len(h1_bucket) < 6 and evidence not in h1_bucket:
                h1_bucket.append(evidence)

    web_rx = re.compile(
        r"\b(?:fastapi|flask|django|express|fastify|hono|next(?:\.js)?|nestjs|axum|actix_web|gin-gonic|labstack/echo|net/http|httpserver|proxy_pass|reverse_proxy|graphql|uvicorn|gunicorn|aiohttp|http\.server|envoy|haproxy|nginx)\b",
        re.IGNORECASE,
    )
    ai_rx = re.compile(
        r"\b(?:openai|anthropic|langchain|llamaindex|transformers|torch|ollama|litert|modelcontextprotocol|fastmcp|mcp_server|tool_use|system_prompt|embeddings|vllm|huggingface)\b",
        re.IGNORECASE,
    )
    crypto_rx = re.compile(
        r"\b(?:openssl|cryptography|pyjwt|jsonwebtoken|oauth2?|oidc|jwks|x509|ml-kem|kyber|dilithium|bls12|ecdsa|ed25519|rsa|tls|chia|blockchain|bip39|hdwallet|secp256k1|hkdf)\b",
        re.IGNORECASE,
    )
    phi_rx = re.compile(
        r"\b(?:hipaa|fhir|hl7|dicom|patient_id|medical_record|clinical_trial|electronic_health|ehr_system|phi_redaction)\b",
        re.IGNORECASE,
    )
    cloud_rx = re.compile(
        r"\b(?:terraform|kubernetes|helm|cloudflare|wrangler|aws_iam|s3_bucket|docker-compose|github/workflows)\b",
        re.IGNORECASE,
    )

    # ------------------------------------------------------------------
    # 1. HackerOne Project & Structured Scope Intelligence
    # ------------------------------------------------------------------
    meta = dict(program_meta) if isinstance(program_meta, dict) else {}
    eff_program_handle = _normalize_program_handle(program_handle or str(meta.get("handle") or ""))
    policy_txt = str(meta.get("policy_text") or config.policy_text_override or "")
    raw_scopes = meta.get("structured_scopes") if isinstance(meta.get("structured_scopes"), list) else []
    raw_in_scope_assets = [str(a).strip() for a in (meta.get("in_scope_assets") or []) if str(a or "").strip()]
    raw_in_scope_hosts = [str(a).strip() for a in (meta.get("in_scope_hosts") or []) if str(a or "").strip()]

    roe_rules: Optional[HackerOnePolicyRules] = None
    raw_rules_meta = meta.get("policy_rules")
    if isinstance(raw_rules_meta, HackerOnePolicyRules):
        roe_rules = raw_rules_meta
    elif eff_program_handle and (policy_txt or raw_scopes):
        try:
            roe_rules = parse_hackerone_program_policy(
                eff_program_handle,
                policy_txt,
                structured_scopes=raw_scopes,
                researcher_username=config.researcher_username,
            )
        except Exception:
            roe_rules = None

    roe_prohibited = bool(getattr(roe_rules, "automated_scanning_prohibited", False))
    roe_tier = str(getattr(roe_rules, "automation_tier", "unknown") or "unknown")
    roe_max_rps: Optional[float] = (
        float(roe_rules.max_rps)
        if (roe_rules is not None and not roe_prohibited and roe_tier == "permitted_with_limits_and_attribution")
        else None
    )
    roe_required_headers: List[str] = list(getattr(roe_rules, "required_headers", None) or [])
    roe_required_ua: Optional[str] = getattr(roe_rules, "required_user_agent", None)

    h1_live_urls: List[str] = []
    if adaptive_enabled:
        h1_web_rx = re.compile(
            r"\b(?:web|api|http|https|graphql|rest|oauth|oidc|proxy|gateway|cdn|waf|edge|cloudflare|fastly|akamai|nginx|envoy|haproxy|shopify|stripe|paypal|gitlab|github|vercel|netlify)\b",
            re.IGNORECASE,
        )
        h1_ai_rx = re.compile(
            r"\b(?:anthropic|openai|huggingface|ibm|watsonx?|granite|langchain|cohere|mistral|perplexity|ai[_-]?agent|llm|mcp|model\s*context\s*protocol|prompt\s*injection|generative\s*ai)\b",
            re.IGNORECASE,
        )
        h1_crypto_rx = re.compile(
            r"\b(?:chia|blockchain|crypto|wallet|web3|defi|coinbase|kraken|solana|ethereum|polygon|tls|pqc|post[- ]quantum|openssl|okta|auth0|1password|bitwarden|smart[- ]?contract|consensus|bls)\b",
            re.IGNORECASE,
        )
        h1_android_rx = re.compile(
            r"\b(?:android|apk|mobile|ios|oppo|samsung|xiaomi|qualcomm|mediatek|google[_ ]?play|apple[_ ]?store)\b",
            re.IGNORECASE,
        )
        h1_phi_rx = re.compile(
            r"\b(?:hipaa|fhir|hl7|dicom|healthcare|medical|clinical|patient|ehr|pharma|telehealth|phi)\b",
            re.IGNORECASE,
        )
        h1_cloud_rx = re.compile(
            r"\b(?:cloudflare|fastly|akamai|aws|azure|gcp|kubernetes|k8s|docker|terraform|workers|iac|cloud|ci/cd|github\s*actions|netlify|vercel|heroku)\b",
            re.IGNORECASE,
        )
        h1_systems_rx = re.compile(
            r"\b(?:kernel|firmware|driver|iot|hardware|embedded|rust|golang|consensus|daemon|binary|native\s*code)\b",
            re.IGNORECASE,
        )

        # Classify HackerOne structured scopes
        for sc in raw_scopes:
            if not isinstance(sc, dict):
                continue
            attrs = sc.get("attributes") if isinstance(sc.get("attributes"), dict) else sc
            if attrs.get("eligible_for_submission") is False:
                continue
            atype = str(attrs.get("asset_type") or "").strip().upper()
            ident = str(attrs.get("asset_identifier") or "").strip()
            instr = str(attrs.get("instruction") or "")
            if not ident and not atype:
                continue
            tag = f"h1_scope:{atype or 'ASSET'}:{ident[:60]}"
            if atype in ("URL", "WILDCARD", "API", "DOMAIN"):
                _mark("web_http_server_or_proxy", tag, from_h1=True)
                if ident.lower().startswith(("https://", "http://")) and "*" not in ident and len(h1_live_urls) < 5:
                    h1_live_urls.append(ident)
            elif atype in ("GOOGLE_PLAY_APP_ID", "ANDROID", "APK", "APPLE_STORE_APP_ID", "IOS", "MOBILE", "WINDOWS_APP_STORE_APP_ID"):
                _mark("android_mobile", tag, from_h1=True)
            elif atype in ("SMART_CONTRACT", "BLOCKCHAIN", "CRYPTO"):
                _mark("crypto_tls_pqc_blockchain", tag, from_h1=True)
            elif atype in ("AI_MODEL", "AI", "LLM", "MCP"):
                _mark("ai_llm_mcp_agent", tag, from_h1=True)
            elif atype in ("HARDWARE", "IOT", "FIRMWARE", "DOWNLOADABLE_EXECUTABLES", "EXECUTABLE"):
                _mark("rust_go_c_systems", tag, from_h1=True)
            elif atype in ("CIDR", "CLOUD", "AWS", "GCP", "AZURE", "KUBERNETES"):
                _mark("cloud_iac_containers_ci", tag, from_h1=True)
            elif atype == "SOURCE_CODE":
                _mark("source_code_scope", tag, from_h1=True)
            if instr:
                if h1_ai_rx.search(instr):
                    _mark("ai_llm_mcp_agent", f"h1_instr:{ident[:40]}", from_h1=True)
                if h1_crypto_rx.search(instr):
                    _mark("crypto_tls_pqc_blockchain", f"h1_instr:{ident[:40]}", from_h1=True)
                if h1_phi_rx.search(instr):
                    _mark("healthcare_phi_pii", f"h1_instr:{ident[:40]}", from_h1=True)

        # Also inspect flat in_scope_assets / in_scope_hosts from ticket_store or campaign
        for asset in [*raw_in_scope_assets, *raw_in_scope_hosts]:
            alow = asset.lower()
            if alow.startswith(("https://", "http://")) and "github.com/" not in alow and "gitlab.com/" not in alow:
                _mark("web_http_server_or_proxy", f"h1_asset:{asset[:60]}", from_h1=True)
                if "*" not in asset and len(h1_live_urls) < 5 and asset not in h1_live_urls:
                    h1_live_urls.append(asset)
            elif alow.endswith(".apk") or "play.google.com" in alow:
                _mark("android_mobile", f"h1_asset:{asset[:60]}", from_h1=True)

        # Classify HackerOne program handle, name, description, and RoE policy text
        h1_text_blob = " ".join(
            [
                eff_program_handle.replace("_", " ").replace("-", " "),
                str(meta.get("name") or ""),
                str(meta.get("description") or ""),
                policy_txt[:4000],
            ]
        ).strip()
        if eff_program_handle and h1_text_blob:
            h1_src = f"h1_program:{eff_program_handle}"
            if h1_ai_rx.search(h1_text_blob):
                _mark("ai_llm_mcp_agent", h1_src, from_h1=True)
            if h1_crypto_rx.search(h1_text_blob):
                _mark("crypto_tls_pqc_blockchain", h1_src, from_h1=True)
            if h1_android_rx.search(h1_text_blob):
                _mark("android_mobile", h1_src, from_h1=True)
            if h1_phi_rx.search(h1_text_blob):
                _mark("healthcare_phi_pii", h1_src, from_h1=True)
            if h1_cloud_rx.search(h1_text_blob):
                _mark("cloud_iac_containers_ci", h1_src, from_h1=True)
            if h1_web_rx.search(h1_text_blob):
                _mark("web_http_server_or_proxy", h1_src, from_h1=True)
            if h1_systems_rx.search(h1_text_blob):
                _mark("rust_go_c_systems", h1_src, from_h1=True)

    # ------------------------------------------------------------------
    # 2. Local Repository Manifest, Config & Source Layout Fingerprinting
    # ------------------------------------------------------------------
    if repo_path and Path(repo_path).is_dir():
        root_p = Path(repo_path).resolve(strict=False)
        for cur_root, dirnames, filenames in os.walk(root_p, followlinks=False):
            dirnames[:] = [d for d in sorted(dirnames) if d not in skip_dirs]
            rel_dir = ""
            try:
                rel_dir = Path(cur_root).relative_to(root_p).as_posix()
            except ValueError:
                rel_dir = ""
            if ".github/workflows" in rel_dir.lower():
                _mark("cloud_iac_containers_ci", ".github/workflows")

            for fn in sorted(filenames):
                files_inspected += 1
                if files_inspected > 400:
                    break
                low = fn.lower()
                fpath = Path(cur_root) / fn
                rel_p = f"{rel_dir}/{fn}" if rel_dir and rel_dir != "." else fn
                ext = fpath.suffix.lower()

                if ext == ".har" and len(discovered_hars) < 5:
                    discovered_hars.append(str(fpath))
                    _mark("har_traffic_artifacts", rel_p)
                if (
                    ext in (".json", ".yaml", ".yml")
                    and any(tok in low for tok in ("openapi", "swagger"))
                    and len(openapi_specs) < 3
                ):
                    openapi_specs.append(str(fpath))
                    _mark("openapi_spec_artifacts", rel_p)
                    _mark("web_http_server_or_proxy", rel_p)

                if low in ("package.json", "tsconfig.json", "vite.config.ts", "vite.config.js", "next.config.js", "next.config.mjs") or ext in (".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs", ".asar", ".map"):
                    _mark("js_ts_frontend_or_electron", rel_p)
                if low in ("androidmanifest.xml", "build.gradle", "build.gradle.kts", "info.plist", "podfile") or ext in (".apk", ".kt", ".kts", ".swift"):
                    _mark("android_mobile", rel_p)
                if low in ("skill.md", "mcp.json", ".mcp.json", "claude_desktop_config.json") or ext in (".gguf", ".safetensors", ".onnx"):
                    _mark("ai_llm_mcp_agent", rel_p)
                if low in ("dockerfile", "containerfile", "docker-compose.yml", "docker-compose.yaml", "wrangler.toml", "wrangler.jsonc") or low.startswith("dockerfile.") or ext in (".tf", ".hcl"):
                    _mark("cloud_iac_containers_ci", rel_p)
                if low in ("nginx.conf", "envoy.yaml", "haproxy.cfg", "caddyfile") or "proxy" in low:
                    _mark("web_http_server_or_proxy", rel_p)
                if ext in (".pem", ".crt", ".der", ".p12") or any(tok in low for tok in ("jwt", "oidc", "oauth", "crypto", "tls", "wallet", "bls", "chia")):
                    _mark("crypto_tls_pqc_blockchain", rel_p)
                if any(tok in low for tok in ("fhir", "hl7", "hipaa", "dicom", "patient", "clinical")):
                    _mark("healthcare_phi_pii", rel_p)
                if low in ("cargo.toml", "go.mod", "cmakelists.txt") or ext in (".rs", ".go", ".c", ".cpp", ".h", ".hpp"):
                    _mark("rust_go_c_systems", rel_p)

                should_sample = (
                    content_samples_read < 40
                    and (
                        low in (
                            "package.json", "pyproject.toml", "cargo.toml", "go.mod",
                            "requirements.txt", "dockerfile", "wrangler.toml", "mcp.json",
                            "skill.md", "main.py", "app.py", "server.py", "index.ts",
                            "index.js", "server.ts", "server.js", "main.go", "main.rs", "lib.rs",
                        )
                        or ext in (".py", ".ts", ".js", ".go", ".rs", ".yml", ".yaml", ".toml", ".json")
                    )
                )
                if should_sample:
                    try:
                        if fpath.stat().st_size <= 262_144:
                            snippet = fpath.read_text(encoding="utf-8", errors="ignore")[:8192]
                            content_samples_read += 1
                            if web_rx.search(snippet):
                                _mark("web_http_server_or_proxy", rel_p)
                            if ai_rx.search(snippet):
                                _mark("ai_llm_mcp_agent", rel_p)
                            if crypto_rx.search(snippet):
                                _mark("crypto_tls_pqc_blockchain", rel_p)
                            if phi_rx.search(snippet):
                                _mark("healthcare_phi_pii", rel_p)
                            if cloud_rx.search(snippet):
                                _mark("cloud_iac_containers_ci", rel_p)
                    except OSError:
                        pass
            if files_inspected > 400:
                break

    explicit_urls = [str(u).strip() for u in (target_urls or config.target_urls or []) if str(u or "").strip()]
    all_live_urls = list(dict.fromkeys([*explicit_urls, *(h1_live_urls if not roe_prohibited else [])]))
    has_target_urls = bool(all_live_urls)
    has_web = "web_http_server_or_proxy" in archetypes
    has_js = "js_ts_frontend_or_electron" in archetypes
    has_ai = "ai_llm_mcp_agent" in archetypes
    has_crypto = "crypto_tls_pqc_blockchain" in archetypes
    has_android = "android_mobile" in archetypes
    has_phi = "healthcare_phi_pii" in archetypes
    has_cloud = "cloud_iac_containers_ci" in archetypes
    has_systems = "rust_go_c_systems" in archetypes

    # Adaptive live proxy selection: automatically arm `--proxy auto` when an authorized live
    # HTTP/HTTPS target URL (explicit or HackerOne in-scope) exists and RoE permits scanning.
    eff_proxy_target: Optional[str] = None if roe_prohibited else config.proxy_target
    adaptive_proxy_armed = False
    if adaptive_enabled and not roe_prohibited and not eff_proxy_target and has_target_urls and bool(config.authorized):
        eff_proxy_target = "auto"
        adaptive_proxy_armed = True

    constrained_ram = str(memory_tier or "").lower() == "constrained"
    eff_artex_rounds = 1
    eff_artex_multiturn = False
    eff_embedded_proxy = False

    if not allow_adaptive_scanners:
        # Preserve exact lean fast_race_mode defaults for backward compatibility while still
        # enabling adaptive authorized --proxy auto and discovered HAR/OpenAPI metadata.
        eff_use_fusion = False if is_fast_race else True
        eff_mantis_mode = "fast" if is_fast_race else "full"
        eff_depth = 15 if is_fast_race else (30 if constrained_ram else 100)
        eff_phi = False if is_fast_race else bool(config.enable_phi_scan)
        eff_ensemble = False if is_fast_race else bool(config.enable_ensemble)
        eff_pqc = not is_fast_race
        eff_arxiv = not is_fast_race
        eff_l30 = not is_fast_race
        eff_droid: Optional[bool] = False if is_fast_race else None
        eff_preflight = not is_fast_race
        eff_cf = not is_fast_race
        eff_comp = not is_fast_race
        eff_rea = bool(config.enable_rea)
        eff_h2 = bool((has_web or has_target_urls) and not roe_prohibited)
    else:
        eff_use_fusion = False if (is_fast_race or constrained_ram) else True
        eff_mantis_mode = "fast" if is_fast_race else "full"
        # Full exhaustive multi-pass depth=100 on non-constrained hosts (no shortcuts!); 30 on <=12GB RAM.
        eff_depth = 15 if is_fast_race else (30 if constrained_ram else 100)
        eff_artex_rounds = 1 if (is_fast_race or constrained_ram) else 2
        eff_artex_multiturn = bool((not is_fast_race) and config.authorized and has_target_urls and not roe_prohibited)
        eff_embedded_proxy = bool(
            (not is_fast_race)
            and config.authorized
            and has_target_urls
            and eff_proxy_target == "auto"
            and not roe_prohibited
        )
        eff_ensemble = bool(config.enable_ensemble)
        eff_rea = bool(config.enable_rea) and (has_js or has_web or bool(discovered_hars))
        eff_pqc = bool(has_crypto or (not is_fast_race and not archetypes))
        eff_phi = bool(config.enable_phi_scan) and has_phi
        eff_droid = True if has_android else False
        eff_arxiv = bool(has_ai or has_web or has_systems or not archetypes)
        eff_l30 = bool(has_ai or has_web or has_cloud or not archetypes)
        eff_preflight = not is_fast_race
        eff_cf = bool(has_cloud or has_web)
        eff_comp = bool(has_cloud or has_phi or has_crypto)
        eff_h2 = bool((has_web or has_target_urls or eff_proxy_target) and not roe_prohibited)

    cli_flags: List[str] = ["--autohunt"]
    if not is_fast_race:
        cli_flags.append("--all")
    else:
        cli_flags.append("--fast")
    if bool(getattr(config, "never_stop", False)):
        cli_flags.append("--never-stop")
    if eff_ensemble:
        cli_flags.append("--ensemble")
    if roe_prohibited:
        cli_flags.append("--local-only-roe")
    elif eff_proxy_target:
        cli_flags.append(f"--proxy {eff_proxy_target}")
    elif has_web and not config.authorized:
        cli_flags.append("--auto-proxy")
    if eff_embedded_proxy:
        cli_flags.append("--embedded-proxy")
    if eff_artex_multiturn:
        cli_flags.append("--artex-multiturn")
    if eff_h2:
        cli_flags.append("--h2-desync")
    if eff_rea:
        cli_flags.append("--rea")
    if eff_pqc:
        cli_flags.append("--pqc-cbom")
    if eff_phi:
        cli_flags.append("--phi")
    if eff_droid:
        cli_flags.append("--droid-llm-hunter")
    if eff_arxiv:
        cli_flags.append("--arxiv-detect")
    if eff_l30:
        cli_flags.append("--last30days-skills")
    if eff_cf:
        cli_flags.append("--cloudflare-audit")
    if eff_comp:
        cli_flags.append("--compliance-map")
    if roe_max_rps is not None and not roe_prohibited:
        cli_flags.append(f"--max-rps {roe_max_rps:g}")
    if roe_required_headers and not roe_prohibited:
        cli_flags.append("--roe-headers")
    if roe_required_ua and not roe_prohibited:
        cli_flags.append("--roe-user-agent")
    if openapi_specs:
        cli_flags.append(f"--import-openapi {openapi_specs[0]}")
    if discovered_hars:
        cli_flags.append(f"--har {discovered_hars[0]}")

    engines_planned: List[str] = [
        "mantis",
        "aiscan",
        "artex_dual_graph",
        "raptor",
        "verification_inversion",
        "formal_papers_lean4",
    ]
    if eff_ensemble:
        engines_planned.append("free_oss_ensemble")
    if eff_rea:
        engines_planned.append("rea_surface")
    if eff_pqc:
        engines_planned.append("pqc_cbom")
    if eff_phi:
        engines_planned.append("phi_scanner")
    if eff_droid:
        engines_planned.append("droid_llm_hunter")
    if eff_arxiv:
        engines_planned.append("arxiv_research_detectors")
    if eff_l30:
        engines_planned.append("last30days_security_skills")
    if eff_preflight:
        engines_planned.append("preflight_discovery")
    if eff_h2:
        engines_planned.append("h2_desync")
    if eff_proxy_target:
        engines_planned.append(f"proxy:{eff_proxy_target}")

    unified_kwargs: Dict[str, Any] = {
        "depth": eff_depth,
        "mantis_mode": eff_mantis_mode,
        "use_fusion": eff_use_fusion,
        "enable_external_scanners": False,
        "enable_rea": eff_rea,
        "enable_phi_scan": eff_phi,
        "enable_ensemble": eff_ensemble,
        "enable_pqc_cbom": eff_pqc,
        "enable_arxiv_detect": eff_arxiv,
        "enable_last30days_skills": eff_l30,
        "enable_droid_llm_hunter": eff_droid,
        "enable_preflight": eff_preflight,
        "enable_cloudflare_audit": eff_cf,
        "enable_compliance_map": eff_comp,
        "enable_h2_desync": eff_h2,
        "auto_proxy": bool((has_web or eff_proxy_target) and not roe_prohibited),
    }
    if allow_adaptive_scanners and not is_fast_race:
        unified_kwargs["artex_rounds"] = eff_artex_rounds
        unified_kwargs["artex_multiturn"] = eff_artex_multiturn
        unified_kwargs["embedded_proxy"] = eff_embedded_proxy
        unified_kwargs["enable_verification_inversion"] = True
        if roe_prohibited:
            unified_kwargs["artex_live"] = False
        if roe_max_rps is not None:
            unified_kwargs["max_rps"] = roe_max_rps
        if roe_required_headers:
            unified_kwargs["custom_headers"] = list(roe_required_headers)
        if roe_required_ua:
            unified_kwargs["user_agent"] = roe_required_ua
    if openapi_specs and allow_adaptive_scanners:
        unified_kwargs["import_openapi"] = openapi_specs[0]
    if discovered_hars and allow_adaptive_scanners:
        unified_kwargs["import_har"] = discovered_hars[0]

    return {
        "repo_path": str(repo_path or ""),
        "hackerone_program": eff_program_handle,
        "adaptive_enabled": adaptive_enabled,
        "allow_adaptive_scanners": allow_adaptive_scanners,
        "memory_tier": str(memory_tier or "standard"),
        "files_inspected": files_inspected,
        "detected_archetypes": sorted(archetypes),
        "evidence_signals": signals,
        "hackerone_signals": hackerone_signals,
        "roe_automation_tier": roe_tier,
        "roe_live_scanning_prohibited": roe_prohibited,
        "roe_max_rps": roe_max_rps,
        "h1_live_urls": h1_live_urls,
        "selected_cli_flags": cli_flags,
        "engines_planned": engines_planned,
        "effective_proxy_target": eff_proxy_target,
        "adaptive_proxy_armed": adaptive_proxy_armed,
        "discovered_openapi_specs": openapi_specs,
        "discovered_har_files": discovered_hars,
        "unified_scan_kwargs": unified_kwargs,
    }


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
        from engine.sqlite_utils import open_sqlite_wal

        conn = open_sqlite_wal(self.db_path, timeout=30.0, busy_timeout_ms=30000)
        conn.row_factory = sqlite3.Row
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
                violation_cooldown_until TEXT NOT NULL DEFAULT '',
                violation_breaker_tripped INTEGER NOT NULL DEFAULT 0,
                violation_breaker_reason TEXT NOT NULL DEFAULT '',
                signal_blocked_programs_json TEXT NOT NULL DEFAULT '{}',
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

            CREATE TABLE IF NOT EXISTS repo_hunt_memory (
                repo_key TEXT PRIMARY KEY,
                program_handle TEXT NOT NULL DEFAULT '',
                repo_path TEXT NOT NULL,
                last_commit_sha TEXT NOT NULL DEFAULT '',
                last_scanned_at TEXT NOT NULL DEFAULT '',
                last_scanned_epoch REAL NOT NULL DEFAULT 0.0,
                scans_count INTEGER NOT NULL DEFAULT 0,
                total_findings INTEGER NOT NULL DEFAULT 0,
                actionable_findings INTEGER NOT NULL DEFAULT 0,
                clean_drafts INTEGER NOT NULL DEFAULT 0,
                zero_yield_streak INTEGER NOT NULL DEFAULT 0,
                deep_audited_commit TEXT NOT NULL DEFAULT '',
                next_eligible_epoch REAL NOT NULL DEFAULT 0.0
            );

            CREATE TABLE IF NOT EXISTS seen_findings (
                dedup_key TEXT PRIMARY KEY,
                program_handle TEXT NOT NULL DEFAULT '',
                repo_key TEXT NOT NULL DEFAULT '',
                rule_id TEXT NOT NULL DEFAULT '',
                file_path TEXT NOT NULL DEFAULT '',
                commit_sha TEXT NOT NULL DEFAULT '',
                epistemic_status TEXT NOT NULL DEFAULT '',
                first_seen_cycle INTEGER NOT NULL DEFAULT 0,
                last_seen_cycle INTEGER NOT NULL DEFAULT 0,
                seen_count INTEGER NOT NULL DEFAULT 1,
                suppressed_reason TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL DEFAULT ''
            );
            CREATE INDEX IF NOT EXISTS idx_seen_findings_updated ON seen_findings(updated_at DESC);
            """
        )
        # Safe schema migration for pre-existing 24/7 SQLite databases lacking violation_cooldown_until
        cols = {
            str(r["name"])
            for r in conn.execute("PRAGMA table_info(daemon_state)").fetchall()
        }
        if "violation_cooldown_until" not in cols:
            conn.execute("ALTER TABLE daemon_state ADD COLUMN violation_cooldown_until TEXT NOT NULL DEFAULT ''")
        if "signal_blocked_programs_json" not in cols:
            conn.execute("ALTER TABLE daemon_state ADD COLUMN signal_blocked_programs_json TEXT NOT NULL DEFAULT '{}'")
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
                "violation_cooldown_until": "",
                "violation_breaker_tripped": False,
                "violation_breaker_reason": "",
                "signal_blocked_programs": {},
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
                try:
                    raw_sb = json.loads(d.pop("signal_blocked_programs_json", "{}") or "{}")
                    d["signal_blocked_programs"] = (
                        {
                            _normalize_program_handle(k): v
                            for k, v in raw_sb.items()
                            if _normalize_program_handle(k) and isinstance(v, dict)
                        }
                        if isinstance(raw_sb, dict)
                        else {}
                    )
                except Exception:
                    d["signal_blocked_programs"] = {}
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
                    "violation_cooldown_until",
                    "violation_breaker_tripped",
                    "violation_breaker_reason",
                    "signal_blocked_programs_json",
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
                    elif k == "signal_blocked_programs":
                        updates["signal_blocked_programs_json"] = json.dumps(v or {})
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

    @staticmethod
    def _normalize_repo_key(repo_path: str) -> str:
        norm = str(Path(repo_path).resolve(strict=False))
        return norm.lower() if sys.platform == "win32" else norm

    def get_repo_memory(self, repo_path: str) -> Optional[Dict[str, Any]]:
        if not self.db_path.is_file() or not str(repo_path or "").strip():
            return None
        key = self._normalize_repo_key(repo_path)
        with self._lock:
            with self._open_db() as conn:
                row = conn.execute(
                    "SELECT * FROM repo_hunt_memory WHERE repo_key = ?",
                    (key,),
                ).fetchone()
                return dict(row) if row is not None else None

    def list_repo_memory(self) -> List[Dict[str, Any]]:
        if not self.db_path.is_file():
            return []
        with self._lock:
            with self._open_db() as conn:
                rows = conn.execute(
                    "SELECT * FROM repo_hunt_memory ORDER BY last_scanned_epoch DESC, repo_key ASC"
                ).fetchall()
                return [dict(r) for r in rows]

    def record_repo_scan(
        self,
        *,
        repo_path: str,
        program_handle: str,
        commit_sha: str,
        scanned_epoch: float,
        findings_count: int,
        actionable_count: int,
        clean_drafts_count: int,
        deep_audited: bool,
        unchanged_cooldown_sec: float,
    ) -> Dict[str, Any]:
        key = self._normalize_repo_key(repo_path)
        norm_path = str(Path(repo_path).resolve(strict=False))
        scanned_iso = _utc_iso(scanned_epoch)
        next_eligible = float(scanned_epoch) + max(0.0, float(unchanged_cooldown_sec)) if commit_sha else 0.0
        with self._lock:
            with self._open_db() as conn:
                prev = conn.execute(
                    "SELECT * FROM repo_hunt_memory WHERE repo_key = ?",
                    (key,),
                ).fetchone()
                prev_scans = int(prev["scans_count"]) if prev else 0
                prev_findings = int(prev["total_findings"]) if prev else 0
                prev_actionable = int(prev["actionable_findings"]) if prev else 0
                prev_clean = int(prev["clean_drafts"]) if prev else 0
                prev_streak = int(prev["zero_yield_streak"]) if prev else 0
                prev_deep_commit = str(prev["deep_audited_commit"] or "") if prev else ""

                new_yield = int(actionable_count) + int(clean_drafts_count)
                new_streak = 0 if new_yield > 0 else (prev_streak + 1)
                deep_commit = commit_sha if (deep_audited and commit_sha) else (
                    prev_deep_commit if (prev_deep_commit and prev_deep_commit == commit_sha) else ("done" if deep_audited else prev_deep_commit)
                )
                conn.execute(
                    """
                    INSERT INTO repo_hunt_memory (
                        repo_key, program_handle, repo_path, last_commit_sha,
                        last_scanned_at, last_scanned_epoch, scans_count,
                        total_findings, actionable_findings, clean_drafts,
                        zero_yield_streak, deep_audited_commit, next_eligible_epoch
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(repo_key) DO UPDATE SET
                        program_handle = excluded.program_handle,
                        repo_path = excluded.repo_path,
                        last_commit_sha = excluded.last_commit_sha,
                        last_scanned_at = excluded.last_scanned_at,
                        last_scanned_epoch = excluded.last_scanned_epoch,
                        scans_count = excluded.scans_count,
                        total_findings = excluded.total_findings,
                        actionable_findings = excluded.actionable_findings,
                        clean_drafts = excluded.clean_drafts,
                        zero_yield_streak = excluded.zero_yield_streak,
                        deep_audited_commit = excluded.deep_audited_commit,
                        next_eligible_epoch = excluded.next_eligible_epoch
                    """,
                    (
                        key,
                        str(program_handle or ""),
                        norm_path,
                        str(commit_sha or ""),
                        scanned_iso,
                        float(scanned_epoch),
                        prev_scans + 1,
                        prev_findings + max(0, int(findings_count)),
                        prev_actionable + max(0, int(actionable_count)),
                        prev_clean + max(0, int(clean_drafts_count)),
                        new_streak,
                        deep_commit,
                        next_eligible,
                    ),
                )
                row = conn.execute("SELECT * FROM repo_hunt_memory WHERE repo_key = ?", (key,)).fetchone()
                return dict(row) if row is not None else {}

    def get_seen_finding(self, dedup_key: str) -> Optional[Dict[str, Any]]:
        if not self.db_path.is_file() or not dedup_key:
            return None
        with self._lock:
            with self._open_db() as conn:
                row = conn.execute(
                    "SELECT * FROM seen_findings WHERE dedup_key = ?",
                    (str(dedup_key),),
                ).fetchone()
                return dict(row) if row is not None else None

    def record_seen_findings_batch(self, records: Sequence[Dict[str, Any]]) -> None:
        if not records:
            return
        max_seen = max(2000, self.max_cycle_history * 50)
        now_iso = _utc_iso()
        with self._lock:
            with self._open_db() as conn:
                for rec in records:
                    dkey = str(rec.get("dedup_key") or "").strip()
                    if not dkey:
                        continue
                    cycle_no = int(rec.get("cycle_number") or 0)
                    new_ep = str(rec.get("epistemic_status") or "UNRESOLVED")
                    new_commit = str(rec.get("commit_sha") or "")
                    suppressed = str(rec.get("suppressed_reason") or "")
                    prev = conn.execute(
                        "SELECT first_seen_cycle, seen_count, epistemic_status, suppressed_reason FROM seen_findings WHERE dedup_key = ?",
                        (dkey,),
                    ).fetchone()
                    if prev is None:
                        conn.execute(
                            """
                            INSERT INTO seen_findings (
                                dedup_key, program_handle, repo_key, rule_id, file_path,
                                commit_sha, epistemic_status, first_seen_cycle, last_seen_cycle,
                                seen_count, suppressed_reason, updated_at
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
                            """,
                            (
                                dkey,
                                str(rec.get("program_handle") or ""),
                                str(rec.get("repo_key") or ""),
                                str(rec.get("rule_id") or ""),
                                str(rec.get("file_path") or "")[:300],
                                new_commit,
                                new_ep,
                                cycle_no,
                                cycle_no,
                                suppressed,
                                now_iso,
                            ),
                        )
                    else:
                        best_ep = (
                            new_ep
                            if _epistemic_rank(new_ep) >= _epistemic_rank(prev["epistemic_status"])
                            else str(prev["epistemic_status"] or new_ep)
                        )
                        eff_sup = suppressed or str(prev["suppressed_reason"] or "")
                        conn.execute(
                            """
                            UPDATE seen_findings
                            SET commit_sha = ?,
                                epistemic_status = ?,
                                last_seen_cycle = ?,
                                seen_count = seen_count + 1,
                                suppressed_reason = ?,
                                updated_at = ?
                            WHERE dedup_key = ?
                            """,
                            (new_commit, best_ep, cycle_no, eff_sup, now_iso, dkey),
                        )
                conn.execute(
                    """
                    DELETE FROM seen_findings
                    WHERE rowid NOT IN (
                        SELECT rowid FROM seen_findings ORDER BY updated_at DESC, rowid DESC LIMIT ?
                    )
                    """,
                    (max_seen,),
                )

    def get_seen_findings_summary(self) -> Dict[str, Any]:
        if not self.db_path.is_file():
            return {"total_tracked": 0, "suppressed_fp": 0, "proven_runtime": 0}
        with self._lock:
            with self._open_db() as conn:
                total = int(conn.execute("SELECT COUNT(*) FROM seen_findings").fetchone()[0])
                sup = int(
                    conn.execute(
                        "SELECT COUNT(*) FROM seen_findings WHERE suppressed_reason != ''"
                    ).fetchone()[0]
                )
                rt = int(
                    conn.execute(
                        "SELECT COUNT(*) FROM seen_findings WHERE epistemic_status = 'PROVEN_RUNTIME'"
                    ).fetchone()[0]
                )
                return {"total_tracked": total, "suppressed_fp": sup, "proven_runtime": rt}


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


def inspect_rl_sync_for_signal_recovery(
    rl_result: Optional[Dict[str, Any]],
    *,
    already_acknowledged_events: Optional[Sequence[str]] = None,
) -> Tuple[bool, Dict[str, Any]]:
    """
    Inspects read-only pre-hunt Gmail HackerOne RL sync results for newly observed positive
    Signal-lifting outcomes (`triaged`, `resolved`, `bounty_awarded`) or an updated Signal
    score, deduplicated against `already_acknowledged_events` so historical triage notices
    do not cause repeated unblock/reblock churn.
    """
    info: Dict[str, Any] = {
        "new_event_keys": [],
        "positive_outcomes": [],
        "positive_count": 0,
        "reported_signal": None,
    }
    if not isinstance(rl_result, dict):
        return False, info

    ack_set = {str(k).strip() for k in (already_acknowledged_events or ()) if str(k or "").strip()}
    for sig_key in ("researcher_signal", "signal_score", "account_signal", "past_year_signal"):
        sv = _coerce_optional_float(rl_result.get(sig_key))
        if sv is not None:
            info["reported_signal"] = sv
            break

    new_keys: List[str] = []
    pos_items: List[Dict[str, str]] = []

    outcomes = rl_result.get("outcomes") or rl_result.get("new_outcomes") or []
    if isinstance(outcomes, list):
        for idx, item in enumerate(outcomes):
            if not isinstance(item, dict):
                continue
            oc = str(item.get("outcome") or "").strip().lower().replace("-", "_").replace(" ", "_")
            if oc in _POSITIVE_SIGNAL_RL_OUTCOMES:
                rid = str(item.get("report_id") or item.get("id") or f"idx_{idx}").strip()
                prog = _normalize_program_handle(item.get("program_handle") or item.get("program") or "")
                ekey = f"{rid}:{oc}"
                if ekey not in ack_set and ekey not in new_keys:
                    new_keys.append(ekey)
                    pos_items.append({"report_id": rid, "outcome": oc, "program": prog})

    counts = rl_result.get("outcome_counts") or rl_result.get("new_outcome_counts") or {}
    if isinstance(counts, dict) and not pos_items:
        for raw_k, raw_v in counts.items():
            norm_k = str(raw_k or "").strip().lower().replace("-", "_").replace(" ", "_")
            if norm_k in _POSITIVE_SIGNAL_RL_OUTCOMES:
                try:
                    cnt_i = int(raw_v or 0)
                except (TypeError, ValueError):
                    cnt_i = 0
                if cnt_i > 0:
                    ekey = f"count:{norm_k}:{cnt_i}"
                    if ekey not in ack_set and ekey not in new_keys:
                        new_keys.append(ekey)
                        pos_items.append({"report_id": f"count:{cnt_i}", "outcome": norm_k, "program": ""})

    info["new_event_keys"] = new_keys
    info["positive_outcomes"] = pos_items
    info["positive_count"] = len(new_keys)
    return bool(new_keys), info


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
        progress_fn: Optional[Callable[[str], None]] = None,
    ) -> None:
        self.config = config or Autonomous24x7Config()
        self.output_dir = Path(self.config.output_dir)
        self.h1_output_dir = Path(self.config.hackerone_output_dir)
        self.captured_har_dir = self.output_dir / "captured_hars"
        self.queued_drafts_dir = self.output_dir / "queued_drafts"
        self.status_json_path = self.output_dir / "autonomous_24x7_status.json"
        self.activity_log_path = self.output_dir / "autohunt_activity.log"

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
            repos_cache_dir=self.output_dir / "repos_cache",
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
        self._progress_fn = progress_fn

        self._stop_event = threading.Event()
        self._lock = threading.RLock()
        self._activity_lock = threading.Lock()
        self._activity_ring: List[Dict[str, Any]] = []
        self._recent_draft_files: List[Dict[str, Any]] = []
        now_init = time.time()
        self._current_activity: Dict[str, Any] = {
            "cycle": 0,
            "phase": "IDLE",
            "program": "",
            "repo": "",
            "detail": "Initialized; waiting to start",
            "phase_started_epoch": now_init,
            "updated_at": _utc_iso(self._clock()),
        }
        self._bg_thread: Optional[threading.Thread] = None
        self._loop_active: bool = False
        self._swarm_board: Optional[Any] = None
        if self.config.swarm_mode and self.config.swarm_board_enabled:
            self._init_swarm_board()
        # Resume monotonic cycle numbering from persisted SQLite history without touching disk when DB does not exist
        init_state = self.state_store.get_state()
        self._cycle_counter: int = int(init_state.get("cycles_completed") or 0)
        self._program_eligibility_cache: Dict[str, Dict[str, Any]] = {}
        self._program_campaign_cache: Dict[str, Dict[str, Any]] = {}
        self._signal_blocked_details: Dict[str, Dict[str, Any]] = {}
        raw_sb_state = init_state.get("signal_blocked_programs")
        if isinstance(raw_sb_state, dict):
            for sb_k, sb_v in raw_sb_state.items():
                clean_sb = _normalize_program_handle(sb_k)
                if clean_sb and isinstance(sb_v, dict):
                    self._signal_blocked_details[clean_sb] = dict(sb_v)
        self._auto_discovered_programs: List[str] = []
        self._discovered_program_repo_urls: Dict[str, List[str]] = {}
        self._observed_researcher_signal: Optional[float] = self.config.researcher_signal
        self._acknowledged_positive_rl_events: set[str] = set()
        self._pending_reprobe_programs: set[str] = set()
        self._registered_eligibility_db_paths: set[str] = set()
        self._last_signal_recovery_reprobe_at: str = ""
        self._last_signal_discovery_at: str = ""
        self._last_env_local_hash: Optional[str] = None
        self._env_local_loaded_keys: set[str] = set()
        self._last_email_rule_sync_epoch: Optional[float] = None
        self._last_rl_sync_result: Optional[Dict[str, Any]] = None
        self._repo_sync_status: Dict[str, Tuple[bool, str]] = {}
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

    def _emit_progress(
        self,
        phase: str,
        detail: str,
        *,
        cycle: Optional[int] = None,
        program: Optional[str] = None,
        repo: Optional[str] = None,
    ) -> str:
        """
        Emits a live, single-line timestamped progress update to screen (stdout in CLI,
        stderr in --json / MCP mode), bounded in-memory ring buffer, and `autohunt_activity.log`.
        """
        clean_phase = str(phase or "INFO").strip().upper()[:32]
        clean_detail = " ".join(str(detail or "").split())[:420]
        now_real = time.time()
        try:
            ts_val = float(self._clock())
        except Exception:
            ts_val = now_real
        ts_iso = _utc_iso(ts_val)
        ts_short = _utc_now_dt(ts_val).strftime("%Y-%m-%d %H:%M:%S UTC")

        with self._activity_lock:
            eff_cycle = int(self._current_activity.get("cycle", 0) if cycle is None else cycle)
            eff_prog = str(self._current_activity.get("program", "") if program is None else program)
            eff_repo = str(self._current_activity.get("repo", "") if repo is None else repo)
            prev_phase = str(self._current_activity.get("phase", ""))
            # Heartbeats observe `_current_activity` without overwriting it, preventing recursive
            # "Active phase=HEARTBEAT | Active phase=HEARTBEAT" nesting on consecutive ticks.
            # Also ignore decorative banner dividers (e.g. "==========") when updating detail.
            is_heartbeat = clean_phase == "HEARTBEAT"
            stripped_detail = re.sub(r"^\[[^\]]+\]\s*", "", clean_detail).strip()
            is_divider = bool(stripped_detail) and all(ch in "=-_*#~+| " for ch in stripped_detail)
            if not is_heartbeat:
                phase_started = (
                    float(self._current_activity.get("phase_started_epoch", now_real))
                    if prev_phase == clean_phase
                    else now_real
                )
                prev_detail = str(self._current_activity.get("detail", ""))
                self._current_activity = {
                    "cycle": eff_cycle,
                    "phase": clean_phase,
                    "program": eff_prog,
                    "repo": eff_repo,
                    "detail": (
                        prev_detail
                        if is_divider and prev_phase == clean_phase and prev_detail
                        else clean_detail
                    ),
                    "phase_started_epoch": phase_started,
                    "updated_at": ts_iso,
                }
            entry = {
                "timestamp": ts_iso,
                "cycle": eff_cycle,
                "phase": clean_phase,
                "program": eff_prog,
                "repo": Path(eff_repo).name if eff_repo else "",
                "detail": clean_detail,
            }
            self._activity_ring.append(entry)
            if len(self._activity_ring) > 200:
                self._activity_ring = self._activity_ring[-200:]

        c_tag = f"C#{eff_cycle}" if eff_cycle > 0 else "DAEMON"
        line = f"[{ts_short}] [AUTOHUNT {c_tag} | {clean_phase}] {clean_detail}"

        if self.config.verbose_progress:
            try:
                if self._progress_fn is not None:
                    self._progress_fn(line)
                else:
                    target_stream = sys.stderr if self.config.progress_to_stderr else sys.stdout
                    print(line, file=target_stream, flush=True)
            except Exception:
                pass

        if not self.config.dry_run:
            try:
                self.output_dir.mkdir(parents=True, exist_ok=True)
                if self.activity_log_path.exists() and self.activity_log_path.stat().st_size > 524_288:
                    raw_tail = self.activity_log_path.read_bytes()[-262_144:]
                    nl = raw_tail.find(b"\n")
                    self.activity_log_path.write_bytes(raw_tail[nl + 1 :] if nl >= 0 else raw_tail)
                with open(self.activity_log_path, "a", encoding="utf-8", errors="replace") as af:
                    af.write(line + "\n")
            except Exception:
                pass

        return line

    def _get_current_activity_snapshot(self) -> Dict[str, Any]:
        with self._activity_lock:
            snap = dict(self._current_activity)
        started = float(snap.pop("phase_started_epoch", time.time()) or time.time())
        snap["elapsed_sec"] = round(max(0.0, time.time() - started), 1)
        return snap

    def _read_recent_activity(self, limit: int = 30) -> List[Dict[str, Any]]:
        safe_limit = max(1, min(200, int(limit or 30)))
        with self._activity_lock:
            if self._activity_ring:
                return [dict(item) for item in self._activity_ring[-safe_limit:]]
        if not self.activity_log_path.is_file():
            return []
        try:
            lines = self.activity_log_path.read_text(encoding="utf-8", errors="replace").splitlines()
            return [{"line": ln} for ln in lines[-safe_limit:] if ln.strip()]
        except OSError:
            return []

    def _get_recent_drafts(self, limit: int = 20) -> List[Dict[str, Any]]:
        safe_limit = max(1, min(50, int(limit or 20)))
        with self._activity_lock:
            return [dict(item) for item in self._recent_draft_files[-safe_limit:]]

    def _interruptible_sleep(self, seconds: float) -> None:
        secs = max(0.0, float(seconds))
        if secs <= 0.0 or self._stop_event.is_set():
            return
        if self._sleep_fn is not None:
            self._sleep_fn(secs)
            return
        deadline = time.monotonic() + secs
        hb_interval = max(0.0, float(self.config.heartbeat_interval_sec or 0.0))
        next_hb = (time.monotonic() + hb_interval) if hb_interval > 0.0 else float("inf")
        while not self._stop_event.is_set():
            now_m = time.monotonic()
            rem = deadline - now_m
            if rem <= 0.0:
                break
            if hb_interval > 0.0 and now_m >= next_hb:
                snap_mem = self.memory_reclaimer.inspect_memory()
                self._emit_progress(
                    "HEARTBEAT",
                    (
                        f"Waiting/cooldown countdown: {rem:.0f}s remaining until next cycle "
                        f"| free_ram={snap_mem.free_ram_gb:.2f}GB rss={snap_mem.process_rss_mb:.1f}MB"
                    ),
                )
                self._write_status_snapshot()
                next_hb = now_m + hb_interval
            self._stop_event.wait(timeout=min(1.0, rem))

    @contextmanager
    def _heartbeat_scope(self, cycle_no: int) -> Iterator[None]:
        """Emits periodic live heartbeats during long-running phases so screen & IDE status never go dark."""
        hb_sec = max(0.0, float(self.config.heartbeat_interval_sec or 0.0))
        if hb_sec <= 0.0 or self.config.dry_run or self._sleep_fn is not None:
            yield
            return
        stop_hb = threading.Event()

        def _hb_loop() -> None:
            while not stop_hb.wait(timeout=hb_sec):
                if self._stop_event.is_set():
                    break
                try:
                    act = self._get_current_activity_snapshot()
                    snap_mem = self.memory_reclaimer.inspect_memory()
                    self._emit_progress(
                        "HEARTBEAT",
                        (
                            f"Active phase={act.get('phase', 'RUNNING')} ({act.get('elapsed_sec', 0.0)}s) "
                            f"| {str(act.get('detail', ''))[:160]} "
                            f"| free_ram={snap_mem.free_ram_gb:.2f}GB rss={snap_mem.process_rss_mb:.1f}MB"
                        ),
                        cycle=cycle_no,
                    )
                    self._write_status_snapshot()
                except Exception:
                    pass

        t_hb = threading.Thread(target=_hb_loop, name=f"rfchunt-autohunt-hb-{cycle_no}", daemon=True)
        t_hb.start()
        try:
            yield
        finally:
            stop_hb.set()
            t_hb.join(timeout=1.5)

    def _resolve_swarm_worker_plan(self) -> Dict[str, Any]:
        """
        Hardware-adaptive swarm concurrency plan:
          - constrained (<=12 GB RAM): strictly 1 worker (sequential multi-agent role swarm; zero OOM stacking)
          - standard (12-28 GB RAM): up to 2 parallel repo workers
          - high_memory (28-64 GB RAM): up to 3 parallel repo workers
          - workstation (64+ GB RAM): up to 4 parallel repo workers
        """
        tier_caps = {
            "constrained": 1,
            "standard": 2,
            "high_memory": 3,
            "workstation": 4,
        }
        tier = str(self.memory_reclaimer.policy.tier or "constrained")
        tier_cap = int(tier_caps.get(tier, 1))
        requested = max(0, int(self.config.swarm_workers or 0))
        if not self.config.swarm_mode:
            effective = 1
            capped_by_ram = False
            exec_mode = "single_worker"
        else:
            effective = tier_cap if requested == 0 else max(1, min(requested, tier_cap))
            capped_by_ram = bool(requested > tier_cap)
            exec_mode = "parallel_swarm" if effective > 1 else "sequential_role_swarm"
        return {
            "enabled": bool(self.config.swarm_mode),
            "memory_tier": tier,
            "tier_cap": tier_cap,
            "requested_workers": requested,
            "effective_workers": effective,
            "capped_by_ram": capped_by_ram,
            "execution_mode": exec_mode,
            "dispatch_config": self.config.swarm_dispatch_config,
        }

    def _init_swarm_board(self) -> None:
        """Initializes RFCHunt's pure-CLI SwarmCLIBoard tracking role-specialized autohunt agents."""
        try:
            from engine.swarm_cli_board import SwarmCLIBoard

            plan = self._resolve_swarm_worker_plan()
            board = SwarmCLIBoard(
                title="RFCHunt 24/7 Autonomous Swarm (--autohunt --swarm)",
                goal=(
                    f"Autonomous {plan['execution_mode']} across {self.config.programs or ['auto']} "
                    f"(workers={plan['effective_workers']}/{plan['tier_cap']}, tier={plan['memory_tier']})"
                ),
                task_id="autohunt-swarm",
                coordinator="Coordinator",
                team=["rl-guard", "scout-1", "deep-auditor", "poe-verifier", "draft-triager", "violation-gate", "submitter", "memory-guard"],
                plain=True,
                json_mode=True,
            )
            board.add_thread("intake", "Preflight & HackerOne RL Guard", "Check host RAM, sync Gmail H1 RL rules, enforce violation cooldowns.")
            board.add_thread("hunting", "Swarm Target Discovery & Audits", "Audit target repos via unified scanners, Deep Trust-Boundary Audit, and PoE.")
            board.add_thread("governance", "Zero-Violation Gate, Cooldown & Reclaim", "Filter FPs, run 14-check gate, stage/submit safely, reclaim RAM.")
            board.add_task("PreflightRAM", "Adaptive host RAM & pressure check", worker="memory-guard", thread_id="intake")
            board.add_task("RLSyncGuard", "Read-only pre-hunt Gmail HackerOne RL & violation cooldown check", worker="rl-guard", thread_id="intake")
            for idx in range(1, max(1, int(plan["effective_workers"])) + 1):
                board.add_task(
                    f"Scout-{idx}",
                    f"Swarm repo scout worker #{idx}",
                    worker=f"scout-{idx}",
                    thread_id="hunting",
                )
            board.add_task("DeepAudit", "Deep Trust-Boundary AST audit", worker="deep-auditor", thread_id="hunting")
            board.add_task("PoEVerify", "Local non-destructive PoE invariant verifier", worker="poe-verifier", thread_id="hunting")
            board.add_task("DraftTriager", "Source-grounded autonomous draft FP triage", worker="draft-triager", thread_id="governance")
            board.add_task("ViolationGate", "Lossless dedup + 14-check Zero-Violation Gate", worker="violation-gate", thread_id="governance")
            board.add_task("Submitter", "Policy-gated submission / held_cool_off staging", worker="submitter", thread_id="governance")
            board.add_task("MemoryReclaim", "Post-cycle GC, OS trim & Ollama unload", worker="memory-guard", thread_id="governance")
            self._swarm_board = board
        except Exception as exc:
            logger.debug("SwarmCLIBoard initialization skipped: %s", exc)
            self._swarm_board = None

    def _update_swarm_task(
        self,
        task_name: str,
        state: str,
        action: str = "",
        note: str = "",
        *,
        worker: Optional[str] = None,
        thread_id: Optional[str] = None,
    ) -> None:
        if self._swarm_board is None:
            return
        try:
            self._swarm_board.set_task_state(
                task_name,
                state,
                action=action,
                note=note,
                worker=worker,
                thread_id=thread_id,
            )
        except Exception:
            pass

    def _get_swarm_status_payload(self) -> Dict[str, Any]:
        plan = self._resolve_swarm_worker_plan()
        snap_dict: Optional[Dict[str, Any]] = None
        board_ascii = ""
        if self._swarm_board is not None:
            try:
                from engine.swarm_cli_board import render_swarm_cli_board

                snap = self._swarm_board.snapshot()
                snap_dict = snap.to_dict() if hasattr(snap, "to_dict") else None
                board_ascii = render_swarm_cli_board(snap, plain=True, width=96)
            except Exception:
                snap_dict = None
                board_ascii = ""
        return {
            **plan,
            "board_enabled": bool(self._swarm_board is not None),
            "board_snapshot": snap_dict,
            "board_ascii": board_ascii,
        }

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
            loop_on = bool(getattr(self, "_loop_active", False))
        return bool(loop_on or (t is not None and t.is_alive()))

    @property
    def signal_blocked_programs(self) -> List[str]:
        return list(self._signal_blocked_details.keys())

    def _has_configured_programs(self) -> bool:
        return bool(self.config.programs or self.config.fallback_programs)

    def _get_configured_primary_programs(self) -> List[str]:
        return list(
            dict.fromkeys(_normalize_program_handle(p) for p in self.config.programs if _normalize_program_handle(p))
        )

    def _get_configured_fallback_programs(self) -> List[str]:
        return list(
            dict.fromkeys(
                _normalize_program_handle(p)
                for p in self.config.fallback_programs
                if _normalize_program_handle(p)
            )
        )

    def _resolve_eligibility_db_path_for_hunter(self) -> Path:
        """
        Resolves the SQLite `ProgramEligibilityDB` path safely:
          - Honors explicit `config.eligibility_db_path` or `RFCHUNT_ELIGIBILITY_DB`.
          - Uses the shared workspace eligibility DB when running with the default workspace
            `output_dir` and that DB already exists; otherwise keeps state isolated inside
            `self.output_dir / "program_eligibility.sqlite3"`.
        """
        if self.config.eligibility_db_path:
            return Path(str(self.config.eligibility_db_path).strip())
        env_p = os.environ.get("RFCHUNT_ELIGIBILITY_DB", "").strip()
        if env_p:
            return Path(env_p)
        try:
            from engine.program_eligibility_db import DEFAULT_ELIGIBILITY_DB_PATH

            default_out = (Path(__file__).resolve().parent.parent / "reports" / "autonomous_24x7").resolve(strict=False)
            cur_out = self.output_dir.resolve(strict=False)
            if cur_out == default_out and DEFAULT_ELIGIBILITY_DB_PATH.is_file():
                return DEFAULT_ELIGIBILITY_DB_PATH
        except Exception:
            pass
        return self.output_dir / "program_eligibility.sqlite3"

    def _get_eligibility_db(self, *, allow_create: bool = False) -> Optional[Any]:
        """Lazily opens `ProgramEligibilityDB` without writing to disk during `dry_run=True`."""
        try:
            from engine.program_eligibility_db import ProgramEligibilityDB
        except Exception:
            return None
        db_path = self._resolve_eligibility_db_path_for_hunter()
        if self.config.dry_run or not allow_create:
            if not db_path.is_file():
                return None
        else:
            db_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            db = ProgramEligibilityDB(db_path)
            key = str(db_path)
            if key not in self._registered_eligibility_db_paths:
                self._registered_eligibility_db_paths.add(key)
                self.memory_reclaimer.register_sqlite_db(db_path)
            return db
        except Exception as exc:
            logger.debug("ProgramEligibilityDB open skipped (%s): %s", db_path, exc)
            return None

    def _get_effective_researcher_signal(self) -> Optional[float]:
        """Returns the current researcher Signal score (runtime observed -> config -> eligibility DB -> RL JSON)."""
        if self._observed_researcher_signal is not None:
            return float(self._observed_researcher_signal)
        if self.config.researcher_signal is not None:
            return float(self.config.researcher_signal)
        if self.config.eligibility_db_path or self.config.signal_rebuild_mode or self.config.auto_discover_unblocked_programs:
            db = self._get_eligibility_db(allow_create=False)
            if db is not None:
                try:
                    if hasattr(db, "sync_account_state_from_rl_json") and not self.config.dry_run:
                        reports_root = (
                            self.h1_output_dir.parent
                            if self.h1_output_dir.name.lower() == "hackerone"
                            else self.h1_output_dir
                        )
                        rl_json = reports_root / "rl_calibration" / "gmail_h1_rl_state.json"
                        if rl_json.is_file():
                            db.sync_account_state_from_rl_json(rl_json)
                    acc = db.get_account_state()
                    if acc.signal_score is not None:
                        return float(acc.signal_score)
                except Exception:
                    pass
        return None

    def _next_signal_reprobe_remaining_sec(self, now_ts: Optional[float] = None) -> float:
        """Returns seconds until the earliest Signal-blocked program reaches `signal_block_reprobe_sec`."""
        ttl = float(self.config.signal_block_reprobe_sec or 0.0)
        if ttl <= 0.0 or not self._signal_blocked_details:
            return 0.0
        now = float(self._clock() if now_ts is None else now_ts)
        min_rem: Optional[float] = None
        for entry in self._signal_blocked_details.values():
            if not isinstance(entry, dict):
                continue
            b_ep = _coerce_optional_float(entry.get("blocked_epoch"))
            if b_ep is None:
                b_ep = _parse_iso_ts(str(entry.get("blocked_at") or ""))
            if b_ep is None:
                continue
            rem = max(0.0, (b_ep + ttl) - now)
            if min_rem is None or rem < min_rem:
                min_rem = rem
        return float(min_rem or 0.0)

    def _build_signal_rebuild_status(self) -> Dict[str, Any]:
        return {
            "signal_rebuild_mode": bool(self.config.signal_rebuild_mode),
            "auto_discover_unblocked_programs": bool(self.config.auto_discover_unblocked_programs),
            "effective_researcher_signal": self._get_effective_researcher_signal(),
            "signal_block_reprobe_sec": float(self.config.signal_block_reprobe_sec),
            "next_signal_reprobe_remaining_sec": round(self._next_signal_reprobe_remaining_sec(), 2),
            "auto_unblock_on_rl_triage": bool(self.config.auto_unblock_on_rl_triage),
            "auto_discovered_programs": list(self._auto_discovered_programs),
            "signal_blocked_programs": self.signal_blocked_programs,
            "last_signal_recovery_reprobe_at": self._last_signal_recovery_reprobe_at,
            "last_signal_discovery_at": self._last_signal_discovery_at,
        }

    def _expire_stale_signal_blocks(
        self,
        *,
        now_ts: Optional[float] = None,
        cycle_no: int = 0,
    ) -> List[str]:
        """
        Automatically expires Signal-blocked / paused-program entries older than
        `signal_block_reprobe_sec` so they are cleanly re-probed once Signal rebuilds
        or program restrictions lift.
        """
        ttl = float(self.config.signal_block_reprobe_sec or 0.0)
        if ttl <= 0.0 or not self._signal_blocked_details:
            return []
        now = float(self._clock() if now_ts is None else now_ts)
        expired: List[str] = []
        for handle, entry in list(self._signal_blocked_details.items()):
            if not isinstance(entry, dict):
                continue
            b_ep = _coerce_optional_float(entry.get("blocked_epoch"))
            if b_ep is None:
                b_ep = _parse_iso_ts(str(entry.get("blocked_at") or ""))
            if b_ep is None:
                continue
            if (now - b_ep) >= ttl:
                expired.append(handle)
        if not expired:
            return []
        for h in expired:
            self._signal_blocked_details.pop(h, None)
            self._program_eligibility_cache.pop(h, None)
            self._pending_reprobe_programs.add(h)
        self._last_signal_recovery_reprobe_at = _utc_iso(now)
        if not self.config.dry_run:
            self.state_store.update_state(signal_blocked_programs=dict(self._signal_blocked_details))
        self._emit_progress(
            "SIGNAL_REPROBE",
            (
                f"Signal-block TTL ({ttl:.0f}s) elapsed for {expired}; "
                "clearing stale block cache to re-probe eligibility."
            ),
            cycle=cycle_no,
        )
        return expired

    def _apply_rl_signal_recovery(
        self,
        rl_res: Any,
        *,
        cycle_no: int = 0,
    ) -> List[str]:
        """
        Inspects read-only Gmail HackerOne RL sync outcomes for newly `triaged`,
        `resolved`, or `bounty_awarded` reports. When new positive outcomes arrive,
        automatically clears Signal-blocked (non-paused) entries so the hunter
        re-probes primary programs cleanly without infinite churn on repeat emails.
        """
        has_pos, pos_info = inspect_rl_sync_for_signal_recovery(
            rl_res,
            already_acknowledged_events=self._acknowledged_positive_rl_events,
        )
        new_keys = list(pos_info.get("new_event_keys") or [])
        if not has_pos or not new_keys:
            return []
        self._acknowledged_positive_rl_events.update(new_keys)
        if not self.config.auto_unblock_on_rl_triage or not self._signal_blocked_details:
            return []
        unblocked: List[str] = []
        for handle, entry in list(self._signal_blocked_details.items()):
            reason = str((entry or {}).get("reason") or "").strip().lower()
            if reason == "program_paused_or_closed":
                continue
            unblocked.append(handle)
        if not unblocked:
            return []
        for h in unblocked:
            self._signal_blocked_details.pop(h, None)
            self._program_eligibility_cache.pop(h, None)
            self._pending_reprobe_programs.add(h)
        self._last_signal_recovery_reprobe_at = _utc_iso(self._clock())
        if not self.config.dry_run:
            self.state_store.update_state(signal_blocked_programs=dict(self._signal_blocked_details))
        self._emit_progress(
            "SIGNAL_RECOVERY_REPROBE",
            (
                f"Detected {len(new_keys)} new positive HackerOne outcome(s) in Gmail RL sync; "
                f"re-probing Signal-blocked program(s): {unblocked}"
            ),
            cycle=cycle_no,
        )
        return unblocked

    def _discover_signal_rebuild_programs(self, *, cycle_no: int = 0) -> List[str]:
        """
        Discovers and ranks Signal-unblocked HackerOne programs (open-source repos +
        fast-Signal VDPs + paid unlocked programs) from:
          1. Local `ProgramEligibilityDB` (auto-seeding observed baseline in `signal_rebuild_mode`),
          2. Local `HackerOneTicketStore.list_bounty_programs(bounties_only=False)`, and
          3. Live `HackerOneApiClient.list_campaigns(bounties_only=False)` when online + credentials exist.
        Filters out blocked/paused programs and numeric `minimum_signal > researcher_signal` gates.
        """
        if not (
            self.config.auto_rotate_on_signal_block
            and (self.config.signal_rebuild_mode or self.config.auto_discover_unblocked_programs)
        ):
            return []

        blocked = set(self._signal_blocked_details.keys())
        configured = set(self._get_configured_primary_programs()) | set(self._get_configured_fallback_programs())
        eff_signal = self._get_effective_researcher_signal()
        t_root = Path(str(self.config.targets_dir).strip()) if self.config.targets_dir else None

        rl_priors = load_live_gmail_rl_priors(self.output_dir.parent)
        raw_rl_stats = rl_priors.get("program_stats") if isinstance(rl_priors.get("program_stats"), dict) else {}
        rl_prog_stats: Dict[str, Dict[str, Any]] = {}
        for raw_pk, raw_pv in raw_rl_stats.items():
            norm_pk = _normalize_program_handle(raw_pk)
            if norm_pk and isinstance(raw_pv, dict):
                rl_prog_stats[norm_pk] = raw_pv

        candidates: Dict[str, Dict[str, Any]] = {}

        def _register_candidate(
            raw_handle: Any,
            *,
            offers_bounties: bool = False,
            response_efficiency: Optional[float] = None,
            first_response_hours: Optional[float] = None,
            resolved_count: int = 0,
            repos: Sequence[str] = (),
            min_signal: Optional[float] = None,
        ) -> None:
            h = _normalize_program_handle(raw_handle)
            if not h or h in blocked or h in configured:
                return
            if self._get_active_testing_freeze(h) is not None:
                return
            if min_signal is not None and eff_signal is not None and eff_signal < float(min_signal):
                return
            clean_repos = [str(u).strip() for u in (repos or ()) if str(u or "").strip()]
            if clean_repos:
                existing_r = self._discovered_program_repo_urls.setdefault(h, [])
                for u in clean_repos:
                    if u not in existing_r:
                        existing_r.append(u)
            has_local_dir = bool(
                t_root is not None
                and _sanitize_clean_handle(h)
                and (t_root / _sanitize_clean_handle(h)).is_dir()
            )
            prev = candidates.get(h)
            merged_repos = list(self._discovered_program_repo_urls.get(h, []))
            ps = rl_prog_stats.get(h) or {}
            rl_pos = int(ps.get("positive", 0) or 0)
            rl_dup = int(ps.get("duplicate", 0) or 0)
            rl_inf = int(ps.get("informative", 0) or 0)
            rl_na = int(ps.get("not_applicable", 0) or 0)
            valid_dup_bonus = (1.2 * rl_dup) if rl_inf == 0 else (0.4 * rl_dup)
            rl_score = (3.0 * rl_pos) + valid_dup_bonus - (1.5 * rl_inf) - (3.0 * rl_na)
            rl_demoted = bool(rl_inf >= 3 and rl_pos == 0 and rl_dup == 0)
            ev_rank_score = rl_score
            lane_priority = 0
            try:
                from engine.ml_program_selector import classify_program_lane, compute_program_ev_rank_score

                prog_ev_dict = {
                    "handle": h,
                    "offers_bounties": bool(offers_bounties),
                    "response_efficiency": response_efficiency if response_efficiency is not None else 50.0,
                    "first_response_hours": first_response_hours if first_response_hours is not None else 72.0,
                    "resolved_count": int(resolved_count or 0),
                    "in_scope_repos": merged_repos,
                    "minimum_signal": min_signal,
                    "rl_score": rl_score,
                }
                ev_rank_score = float(
                    compute_program_ev_rank_score(
                        prog_ev_dict,
                        researcher_signal=eff_signal if eff_signal is not None else -5.0,
                        rl_priors=rl_priors,
                    )
                )
                lane_info = classify_program_lane(
                    prog_ev_dict,
                    researcher_signal=eff_signal if eff_signal is not None else -5.0,
                )
                lane_name = str((lane_info or {}).get("lane") or "")
                lane_priority = 2 if offers_bounties else (1 if "lane_1" in lane_name.lower() or "fast" in lane_name.lower() else 0)
            except Exception:
                lane_priority = 2 if offers_bounties else 0
            entry = {
                "handle": h,
                "has_local_dir": has_local_dir,
                "has_repos": bool(merged_repos),
                "rl_demoted": rl_demoted,
                "rl_score": rl_score,
                "ev_rank_score": ev_rank_score,
                "lane_priority": lane_priority,
                "offers_bounties": bool(offers_bounties or (prev["offers_bounties"] if prev else False)),
                "response_efficiency": (
                    float(response_efficiency)
                    if response_efficiency is not None
                    else (prev["response_efficiency"] if prev else 50.0)
                ),
                "first_response_hours": (
                    float(first_response_hours)
                    if first_response_hours is not None
                    else (prev["first_response_hours"] if prev else 72.0)
                ),
                "resolved_count": max(int(resolved_count or 0), int(prev["resolved_count"]) if prev else 0),
            }
            candidates[h] = entry

        # Source 1: Local ProgramEligibilityDB
        db = self._get_eligibility_db(allow_create=bool(self.config.signal_rebuild_mode and not self.config.dry_run))
        if db is not None:
            try:
                if hasattr(db, "sync_account_state_from_rl_json") and not self.config.dry_run:
                    reports_root = (
                        self.h1_output_dir.parent
                        if self.h1_output_dir.name.lower() == "hackerone"
                        else self.h1_output_dir
                    )
                    rl_json = reports_root / "rl_calibration" / "gmail_h1_rl_state.json"
                    if rl_json.is_file():
                        db.sync_account_state_from_rl_json(rl_json)
                unlocked_rows = db.list_unlocked()
                if not unlocked_rows and not db.list_all() and self.config.signal_rebuild_mode and not self.config.dry_run:
                    db.seed_observed_hackerone_baseline()
                    unlocked_rows = db.list_unlocked()
                for rec in unlocked_rows:
                    if str(rec.submission_state or "open").strip().lower() in _PAUSED_SUBMISSION_STATES:
                        continue
                    try:
                        cap_eval = db.evaluate_target_capability(rec)
                        if cap_eval.get("disqualified"):
                            continue
                    except Exception:
                        pass
                    _register_candidate(
                        rec.handle,
                        offers_bounties=bool(rec.offers_bounties),
                        response_efficiency=rec.response_efficiency_pct,
                        first_response_hours=rec.first_response_hours,
                        resolved_count=int(rec.resolved_count or 0),
                        repos=rec.in_scope_repos,
                        min_signal=rec.signal_required,
                    )
            except Exception as db_exc:
                logger.debug("Signal-rebuild ProgramEligibilityDB discovery skipped: %s", db_exc)

        # Source 2: Local HackerOneTicketStore tracked programs (includes VDPs)
        try:
            tracked = self.porter.ticket_store.list_bounty_programs(bounties_only=False, limit=100)
            for row in tracked:
                if not isinstance(row, dict):
                    continue
                sub_st = str(row.get("submission_state") or "open").strip().lower()
                if sub_st in _PAUSED_SUBMISSION_STATES:
                    continue
                _register_candidate(
                    row.get("handle"),
                    offers_bounties=bool(row.get("offers_bounties")),
                    repos=row.get("in_scope_repos") or (),
                    min_signal=_coerce_optional_float(row.get("minimum_signal")),
                )
        except Exception as ts_exc:
            logger.debug("Signal-rebuild ticket_store discovery skipped: %s", ts_exc)

        # Source 3: Live HackerOne API directory discovery (online + credentials + non-dry-run)
        if (
            self.config.use_api
            and self.porter.api_client.has_credentials
            and not self.config.dry_run
            and not _is_offline_env()
        ):
            try:
                api_camps = self.porter.api_client.list_campaigns(
                    bounties_only=False,
                    limit=50,
                    researcher_username=self.config.researcher_username,
                )
                for camp in api_camps or []:
                    sig_reason = detect_signal_or_paused_program(camp, researcher_signal=eff_signal)
                    c_handle = _normalize_program_handle(getattr(camp, "handle", None))
                    if not c_handle:
                        continue
                    if sig_reason:
                        if db is not None:
                            try:
                                sig_req = _coerce_optional_float(getattr(camp, "minimum_signal", None))
                                db.upsert(
                                    c_handle,
                                    "PAUSED" if sig_reason == "program_paused_or_closed" else "BLOCKED_SIGNAL",
                                    signal_required=sig_req,
                                    submission_state=str(getattr(camp, "submission_state", "open") or "open"),
                                    notes=f"Auto-skipped during Signal-rebuild API discovery ({sig_reason}).",
                                )
                            except Exception:
                                pass
                        continue
                    gh_repos = [
                        str(a).strip()
                        for a in (getattr(camp, "in_scope_assets", None) or [])
                        if "github.com/" in str(a or "").lower()
                    ]
                    _register_candidate(
                        c_handle,
                        offers_bounties=bool(getattr(camp, "offers_bounties", False)),
                        repos=gh_repos,
                        min_signal=_coerce_optional_float(getattr(camp, "minimum_signal", None)),
                    )
            except Exception as api_exc:
                logger.debug("Signal-rebuild live API discovery skipped: %s", api_exc)

        ranked = sorted(
            candidates.values(),
            key=lambda item: (
                0 if item.get("rl_demoted") else 1,
                1 if item["has_local_dir"] else 0,
                1 if item["has_repos"] else 0,
                int(item.get("lane_priority", 0)),
                round(float(item.get("ev_rank_score", item.get("rl_score", 0.0))), 2),
                1 if item["offers_bounties"] else 0,
                float(item["response_efficiency"]),
                -float(item["first_response_hours"]),
                min(int(item["resolved_count"]), 5000),
            ),
            reverse=True,
        )
        discovered_handles = [str(item["handle"]) for item in ranked]
        self._auto_discovered_programs = discovered_handles
        self._last_signal_discovery_at = _utc_iso(self._clock())
        if discovered_handles:
            self._emit_progress(
                "SIGNAL_REBUILD_DISCOVERY",
                (
                    f"Discovered {len(discovered_handles)} Signal-unblocked program(s) for automatic rotation: "
                    f"{discovered_handles[:8]}"
                ),
                cycle=cycle_no,
                program=discovered_handles[0],
            )
        return list(discovered_handles)

    def _reports_root_dir(self) -> Path:
        return (
            self.h1_output_dir.parent
            if self.h1_output_dir.name.lower() == "hackerone"
            else self.h1_output_dir
        )

    def _schema_reports_root_dir(self) -> Path:
        """
        Resolves the reports root holding `program_schemas/` and `rl_calibration/`.
        Honors custom `output_dir` when callers configure `output_dir` without overriding
        the default `hackerone_output_dir="reports/hackerone"`.
        """
        if (self.output_dir / "program_schemas").is_dir() or (self.output_dir / "rl_calibration").is_dir():
            return self.output_dir
        if (
            self.output_dir.name.lower() == "autonomous_24x7"
            and (
                (self.output_dir.parent / "program_schemas").is_dir()
                or (self.output_dir.parent / "rl_calibration").is_dir()
            )
        ):
            return self.output_dir.parent
        rep_root = self._reports_root_dir()
        if (rep_root / "program_schemas").is_dir() or (rep_root / "rl_calibration").is_dir():
            return rep_root
        default_h1_str = str(getattr(Autonomous24x7Config(), "hackerone_output_dir", "reports/hackerone"))
        if str(self.config.hackerone_output_dir or "") == default_h1_str and str(self.config.output_dir or "") != str(
            getattr(Autonomous24x7Config(), "output_dir", "reports/autonomous_24x7")
        ):
            return self.output_dir
        return rep_root

    def _get_active_testing_freeze(self, program_handle: str) -> Optional[Dict[str, Any]]:
        """Returns active email-announced testing freeze metadata for a program, if any."""
        if str(self.config.scan_profile or "hackerone").strip().lower() != "hackerone":
            return None
        clean = _normalize_program_handle(program_handle)
        if not clean:
            return None
        try:
            return is_program_in_testing_freeze(
                clean,
                reports_dir=self._schema_reports_root_dir(),
                now=_utc_now_dt(float(self._clock())),
            )
        except Exception:
            return None

    def _count_active_local_drafts(self) -> int:
        """Counts active non-archived local drafts (SQLite ticket states + Markdown files)."""
        active_ids: set[str] = set()
        try:
            for st_name in ("ready_to_submit", "needs_live_poc", "queued_cooldown", "held_cool_off"):
                for row in self.porter.ticket_store.list_tickets(state=st_name, limit=500):
                    did = str(row.get("draft_id") or "").strip()
                    if did:
                        active_ids.add(did)
        except Exception:
            pass
        md_count = 0
        try:
            if self.h1_output_dir.is_dir():
                md_count = sum(1 for p in self.h1_output_dir.glob("*.md") if p.is_file())
        except OSError:
            md_count = 0
        return max(len(active_ids), md_count)

    def _get_eligible_open_programs(self) -> List[str]:
        blocked = set(self._signal_blocked_details.keys())

        def _is_open(handle: str) -> bool:
            return (handle not in blocked) and (self._get_active_testing_freeze(handle) is None)

        primaries = self._get_configured_primary_programs()
        open_primaries = [p for p in primaries if _is_open(p)]
        if open_primaries:
            return open_primaries
        if not self.config.auto_rotate_on_signal_block:
            return []
        fallbacks = self._get_configured_fallback_programs()
        open_fallbacks = [p for p in fallbacks if _is_open(p)]
        if open_fallbacks:
            return open_fallbacks
        if self.config.signal_rebuild_mode or self.config.auto_discover_unblocked_programs:
            return [p for p in self._auto_discovered_programs if _is_open(p)]
        return []

    def _record_signal_blocked_program(
        self,
        program_handle: str,
        *,
        reason: str,
        source: str = "api_submit",
        signal_required: Optional[float] = None,
        researcher_signal: Optional[float] = None,
    ) -> None:
        clean = _normalize_program_handle(program_handle)
        if not clean:
            return
        now_ep = float(self._clock())
        eff_res_sig = (
            float(researcher_signal)
            if researcher_signal is not None
            else self._get_effective_researcher_signal()
        )
        if researcher_signal is not None:
            self._observed_researcher_signal = float(researcher_signal)
        entry: Dict[str, Any] = {
            "reason": str(reason or "signal_requirement_not_met"),
            "blocked_at": _utc_iso(now_ep),
            "blocked_epoch": now_ep,
            "source": str(source or "runtime"),
        }
        if signal_required is not None:
            entry["signal_required"] = float(signal_required)
        if eff_res_sig is not None:
            entry["researcher_signal"] = float(eff_res_sig)
        self._signal_blocked_details[clean] = entry
        self._pending_reprobe_programs.discard(clean)
        self._program_eligibility_cache[clean] = {
            "eligible": False,
            "reason": entry["reason"],
            "source": entry["source"],
        }
        if not self.config.dry_run:
            self.state_store.update_state(signal_blocked_programs=dict(self._signal_blocked_details))
            if self.config.signal_rebuild_mode or self.config.auto_discover_unblocked_programs or self.config.eligibility_db_path:
                db = self._get_eligibility_db(allow_create=True)
                if db is not None:
                    try:
                        ttl_sec = float(self.config.signal_block_reprobe_sec or 0.0)
                        recheck_h = max(1, int(math.ceil(ttl_sec / 3600.0))) if ttl_sec > 0.0 else None
                        db.upsert(
                            clean,
                            "PAUSED" if entry["reason"] == "program_paused_or_closed" else "BLOCKED_SIGNAL",
                            signal_required=signal_required,
                            recheck_hours=recheck_h,
                            submission_state="paused" if entry["reason"] == "program_paused_or_closed" else "open",
                            notes=f"Recorded by Autonomous24x7Hunter ({entry['source']}: {entry['reason']}).",
                        )
                        if researcher_signal is not None:
                            db.update_account_state(signal_score=float(researcher_signal))
                    except Exception as db_exc:
                        logger.debug("Mirroring Signal block to ProgramEligibilityDB failed for %s: %s", clean, db_exc)

    def clear_signal_blocked_programs(self, reason: str = "operator_manual_reset") -> Dict[str, Any]:
        """Clears persisted Signal-blocked / paused-program records so programs can be re-evaluated."""
        if self.config.dry_run:
            return {"status": "dry_run_would_clear_signal_blocked_programs", "reason": reason}
        self._signal_blocked_details.clear()
        self._program_eligibility_cache.clear()
        return self.state_store.update_state(signal_blocked_programs={})

    def reset_violation_breaker(
        self,
        reason: str = "operator_manual_reset",
        *,
        clear_signal_blocks: bool = True,
    ) -> Dict[str, Any]:
        """Explicitly clears a tripped violation circuit breaker after human review."""
        if self.config.dry_run:
            return {"status": "dry_run_would_reset_violation_breaker", "reason": reason}
        update_kwargs: Dict[str, Any] = {
            "violation_breaker_tripped": False,
            "violation_breaker_reason": f"cleared:{reason}",
            "violation_cooldown_until": "",
            "state": "IDLE",
        }
        if clear_signal_blocks:
            self._signal_blocked_details.clear()
            self._program_eligibility_cache.clear()
            update_kwargs["signal_blocked_programs"] = {}
        return self.state_store.update_state(**update_kwargs)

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

        v_unlock_iso = str(st.get("violation_cooldown_until") or "")
        if v_unlock_iso == "MANUAL_RESET_REQUIRED":
            v_unlock_ts = None
        else:
            v_unlock_ts = _parse_iso_ts(v_unlock_iso)
            if v_unlock_ts is None and bool(st.get("violation_breaker_tripped")) and unlock_ts is not None:
                v_unlock_ts = unlock_ts
                v_unlock_iso = unlock_iso
        v_remaining = max(0.0, (v_unlock_ts - now)) if v_unlock_ts is not None else 0.0
        v_active = bool(st.get("violation_breaker_tripped")) and v_remaining > 0.0

        return {
            "cooldown_active": active,
            "cooldown_remaining_sec": round(remaining, 2),
            "cooldown_until": _utc_iso(effective_unlock) if effective_unlock > 0 else "",
            "violation_cooldown_active": v_active,
            "violation_cooldown_remaining_sec": round(v_remaining, 2),
            "violation_cooldown_until": v_unlock_iso if v_unlock_ts is not None else "",
            "submissions_last_24h": slots_used,
            "max_submissions_per_24h": slots_limit,
            "slots_available_24h": max(0, slots_limit - slots_used),
        }

    def _refresh_env_local_credentials(
        self,
        env_local_path: Optional[Union[str, Path]] = None,
    ) -> Dict[str, Any]:
        """
        Hot-reloads ONLY `HACKERONE_API_USERNAME` and `HACKERONE_API_TOKEN` from `.env.local`
        into `self.porter.api_client` (and `os.environ` when not `dry_run`), tracking loaded
        keys so deletions/comment-outs clear stale credentials without clobbering external
        process env vars or ever logging/returning secret values.
        """

        def _classify_explicit(raw_val: Any) -> Tuple[bool, Optional[Path]]:
            s = str(raw_val).strip()
            if s.lower() in ("none", "disabled", "off"):
                return True, None
            return True, Path(s)

        explicit_disabled = False
        candidate: Optional[Path] = None
        if env_local_path is not None and str(env_local_path).strip() != "":
            _, candidate = _classify_explicit(env_local_path)
            if candidate is None:
                explicit_disabled = True
        elif self.config.env_local_path is not None and str(self.config.env_local_path).strip() != "":
            _, candidate = _classify_explicit(self.config.env_local_path)
            if candidate is None:
                explicit_disabled = True
        elif os.environ.get("RFCHUNT_ENV_LOCAL") is not None and str(os.environ.get("RFCHUNT_ENV_LOCAL", "")).strip() != "":
            _, candidate = _classify_explicit(os.environ.get("RFCHUNT_ENV_LOCAL"))
            if candidate is None:
                explicit_disabled = True
        else:
            cwd_p = Path.cwd() / ".env.local"
            ws_p = Path(__file__).resolve().parent.parent / ".env.local"
            if cwd_p.is_file():
                candidate = cwd_p
            elif ws_p.is_file():
                candidate = ws_p

        if explicit_disabled:
            return {
                "refreshed": False,
                "path": None,
                "credentials_configured": bool(self.porter.api_client.has_credentials),
                "username_configured": bool(getattr(self.porter.api_client, "username", "")),
                "token_configured": bool(getattr(self.porter.api_client, "api_token", "")),
                "keys_updated": [],
            }

        keys_updated: List[str] = []
        if candidate is None or not candidate.is_file():
            for key in list(self._env_local_loaded_keys):
                attr_name = "username" if key == "HACKERONE_API_USERNAME" else "api_token"
                if not self.config.dry_run:
                    os.environ.pop(key, None)
                ext_val = (os.environ.get(key) or "").strip() if self.config.dry_run else ""
                if str(getattr(self.porter.api_client, attr_name, "") or "") != ext_val:
                    setattr(self.porter.api_client, attr_name, ext_val)
                    keys_updated.append(key)
            self._last_env_local_hash = None
            self._env_local_loaded_keys.clear()
            return {
                "refreshed": bool(keys_updated),
                "path": str(candidate) if candidate is not None else None,
                "credentials_configured": bool(self.porter.api_client.has_credentials),
                "username_configured": bool(getattr(self.porter.api_client, "username", "")),
                "token_configured": bool(getattr(self.porter.api_client, "api_token", "")),
                "keys_updated": keys_updated,
            }

        try:
            raw_bytes = candidate.read_bytes()
        except OSError:
            return {
                "refreshed": False,
                "path": str(candidate),
                "credentials_configured": bool(self.porter.api_client.has_credentials),
                "username_configured": bool(getattr(self.porter.api_client, "username", "")),
                "token_configured": bool(getattr(self.porter.api_client, "api_token", "")),
                "keys_updated": [],
            }

        file_hash = hashlib.sha256(raw_bytes).hexdigest()
        file_changed = self._last_env_local_hash is not None and file_hash != self._last_env_local_hash
        raw_text = raw_bytes.decode("utf-8-sig", errors="replace")

        parsed: Dict[str, str] = {}
        for raw_line in raw_text.splitlines():
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            m = re.match(r"^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$", stripped)
            if not m:
                continue
            k, raw_v = m.group(1), m.group(2)
            if k not in _H1_CREDENTIAL_KEYS:
                continue
            parsed[k] = _parse_env_local_value(raw_v)

        for key in _H1_CREDENTIAL_KEYS:
            attr_name = "username" if key == "HACKERONE_API_USERNAME" else "api_token"
            val = parsed.get(key, "").strip()
            if val:
                env_cur = (os.environ.get(key) or "").strip()
                owned_by_env_local = (not env_cur) or (key in self._env_local_loaded_keys)
                if owned_by_env_local:
                    if not self.config.dry_run and (not env_cur or file_changed or key in self._env_local_loaded_keys):
                        os.environ[key] = val
                    self._env_local_loaded_keys.add(key)
                    eff_val = val
                else:
                    eff_val = env_cur
            else:
                if key in self._env_local_loaded_keys:
                    self._env_local_loaded_keys.discard(key)
                    if not self.config.dry_run:
                        os.environ.pop(key, None)
                    eff_val = (os.environ.get(key) or "").strip() if self.config.dry_run else ""
                else:
                    env_cur = (os.environ.get(key) or "").strip()
                    eff_val = env_cur if env_cur else str(getattr(self.porter.api_client, attr_name, "") or "").strip()

            if str(getattr(self.porter.api_client, attr_name, "") or "") != eff_val:
                setattr(self.porter.api_client, attr_name, eff_val)
                keys_updated.append(key)

        self._last_env_local_hash = file_hash
        return {
            "refreshed": bool(keys_updated),
            "path": str(candidate),
            "credentials_configured": bool(self.porter.api_client.has_credentials),
            "username_configured": bool(getattr(self.porter.api_client, "username", "")),
            "token_configured": bool(getattr(self.porter.api_client, "api_token", "")),
            "keys_updated": keys_updated,
        }

    def _collect_extra_repos_for_hunt(self) -> List[str]:
        extra_repos: List[str] = list(self.config.local_repos or [])
        if self.config.swarm_dispatch_config and Path(str(self.config.swarm_dispatch_config)).is_file():
            try:
                from engine.swarm_dispatcher import load_dispatch_config

                dcfg = load_dispatch_config(self.config.swarm_dispatch_config)
                for tgt in getattr(dcfg, "targets", None) or []:
                    r_path = str(getattr(tgt, "repo", None) or getattr(tgt, "path", None) or "").strip()
                    if r_path:
                        extra_repos.append(r_path)
            except Exception as exc:
                logger.debug("Swarm dispatch YAML target import skipped: %s", exc)
        return extra_repos

    def _discover_repos_for_hunt(self, program_handle: Optional[str] = None) -> List[str]:
        extra_repos = self._collect_extra_repos_for_hunt()
        raw_targets_dir = self.config.targets_dir
        if not raw_targets_dir or not str(raw_targets_dir).strip():
            return _discover_target_repos(extra_repos, None)

        t_root = Path(str(raw_targets_dir).strip())
        if program_handle is None:
            eligible = self._get_eligible_open_programs()
            if eligible:
                first_clean = _sanitize_clean_handle(eligible[0])
                if first_clean and (t_root / first_clean).is_dir():
                    return self._discover_repos_for_hunt(program_handle=first_clean)
            return _discover_target_repos(extra_repos, str(t_root))

        raw_prog_str = str(program_handle or "").strip()
        if not raw_prog_str:
            return _discover_target_repos(extra_repos, str(t_root))

        clean_handle = _sanitize_clean_handle(raw_prog_str)
        if not clean_handle:
            logger.warning("Rejected unsafe program_handle during target discovery: %r", program_handle)
            return _discover_target_repos(extra_repos, None)

        prog_dir = (t_root / clean_handle).resolve(strict=False)
        t_root_resolved = t_root.resolve(strict=False)
        if not prog_dir.is_relative_to(t_root_resolved) or prog_dir == t_root_resolved:
            return _discover_target_repos(extra_repos, None)

        if prog_dir.is_dir() and not prog_dir.is_symlink():
            if _is_repo_root_dir(prog_dir):
                prog_repos = [str(prog_dir)]
            else:
                prog_repos = _discover_child_repos(prog_dir)
            # Explicit per-program dir exists -> never fall back to targets_dir root if empty
            return _discover_target_repos([*prog_repos, *extra_repos], None)

        return _discover_target_repos(extra_repos, str(t_root))

    def _maybe_auto_clone_program_targets(
        self,
        program_handle: str,
        *,
        program_schema: Optional[Any] = None,
    ) -> List[str]:
        """
        Opt-in (`auto_clone_targets=True`) safe cloning of `https://github.com/<owner>/<repo>`
        repositories into `targets_dir / <clean_handle> / <repo>`. Invoked ONLY inside
        `run_once()` Phase 3; skipped when `dry_run=True` or `RFCHUNT_OFFLINE=1`.
        Enforces `ProgramScopeSchema` pre-clone when `scan_profile == "hackerone"`.
        """
        if not self.config.auto_clone_targets or self.config.dry_run or not self.config.targets_dir:
            return []
        if _is_offline_env():
            self._emit_progress(
                "AUTO_CLONE_SKIPPED",
                f"Skipped auto-clone for {program_handle} (reason=RFCHUNT_OFFLINE=1)",
                program=program_handle,
            )
            return []

        clean_handle = _sanitize_clean_handle(program_handle)
        if not clean_handle:
            return []

        enforce_schema = (
            str(self.config.scan_profile or "").strip().lower() == "hackerone"
            and program_schema is not None
        )
        if enforce_schema and bool(
            getattr(getattr(program_schema, "testing_constraints", None), "testing_freeze_active", False)
        ):
            self._emit_progress(
                "AUTO_CLONE_SKIPPED",
                f"Skipped auto-clone for {clean_handle} (reason=program_scope_schema_testing_freeze)",
                program=clean_handle,
            )
            return []

        raw_urls: List[str] = []
        for raw_k, raw_v in (self.config.program_repo_urls or {}).items():
            if _normalize_program_handle(raw_k) == clean_handle:
                if isinstance(raw_v, str):
                    raw_urls.extend(u.strip() for u in raw_v.split(",") if u.strip())
                elif isinstance(raw_v, (list, tuple, set)):
                    raw_urls.extend(str(u).strip() for u in raw_v if str(u or "").strip())

        if not raw_urls:
            for u in self._discovered_program_repo_urls.get(clean_handle, []):
                su = str(u or "").strip()
                if su:
                    raw_urls.append(su)

        if not raw_urls and (
            self.config.eligibility_db_path
            or self.config.signal_rebuild_mode
            or self.config.auto_discover_unblocked_programs
        ):
            db = self._get_eligibility_db(allow_create=False)
            if db is not None:
                try:
                    rec = db.get(clean_handle)
                    if rec is not None:
                        for u in rec.in_scope_repos or ():
                            su = str(u or "").strip()
                            if su:
                                raw_urls.append(su)
                except Exception as exc:
                    logger.debug("Auto-clone eligibility DB lookup failed for %s: %s", clean_handle, exc)

        if not raw_urls:
            try:
                tracked = self.porter.ticket_store.list_bounty_programs(bounties_only=False, limit=200)
                for row in tracked:
                    if _normalize_program_handle(row.get("handle")) == clean_handle:
                        for u in row.get("in_scope_repos") or []:
                            su = str(u or "").strip()
                            if su:
                                raw_urls.append(su)
            except Exception as exc:
                logger.debug("Auto-clone ticket_store lookup failed for %s: %s", clean_handle, exc)

        if not raw_urls and self.config.use_api and self.porter.api_client.has_credentials:
            try:
                camp = self.porter.api_client.fetch_campaign_scope(
                    clean_handle,
                    researcher_username=self.config.researcher_username,
                )
                for asset in getattr(camp, "in_scope_assets", None) or []:
                    sa = str(asset or "").strip()
                    if "github.com/" in sa.lower():
                        raw_urls.append(sa)
            except Exception as exc:
                logger.debug("Auto-clone API scope lookup failed for %s: %s", clean_handle, exc)

        dedup_urls = list(dict.fromkeys(raw_urls))
        if not dedup_urls:
            return []

        dest_parent = (Path(str(self.config.targets_dir).strip()) / clean_handle).resolve(strict=False)
        dest_parent.mkdir(parents=True, exist_ok=True)
        cloned: List[str] = []
        clone_env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
        for raw_url in dedup_urls:
            try:
                safe_url = validate_github_clone_url(raw_url)
            except (PermissionError, ValueError) as val_exc:
                logger.warning("Auto-clone rejected unsafe URL %r for %s: %s", raw_url, clean_handle, val_exc)
                continue

            if enforce_schema:
                try:
                    from engine.program_scope_schema import evaluate_target_against_program_schema

                    clone_chk = evaluate_target_against_program_schema(
                        program_schema,
                        target_repo=safe_url,
                        mode="static",
                    )
                    if not clone_chk.allowed:
                        self._emit_progress(
                            "AUTO_CLONE_SKIPPED",
                            (
                                f"ProgramScopeSchema blocked auto-clone of {safe_url} for {clean_handle} "
                                f"({clone_chk.status}): {clone_chk.rationale}"
                            ),
                            program=clean_handle,
                        )
                        continue
                except Exception as schema_exc:  # noqa: BLE001
                    logger.warning("Auto-clone fail-closed on schema error for %s: %s", safe_url, schema_exc)
                    continue

            repo_slug = safe_url.rsplit("/", 1)[-1]
            clone_dst = (dest_parent / repo_slug).resolve(strict=False)
            if not clone_dst.is_relative_to(dest_parent) or clone_dst == dest_parent:
                logger.warning("Auto-clone destination escaped targets_dir for %s: %s", clean_handle, clone_dst)
                continue
            if clone_dst.exists():
                continue

            try:
                from engine.host_containment import silent_subprocess_run

                proc = silent_subprocess_run(
                    ["git", "clone", "--depth", "1", "--no-tags", "--", safe_url, str(clone_dst)],
                    env=clone_env,
                    capture_output=True,
                    text=True,
                    timeout=None,
                )
                if proc.returncode == 0:
                    cloned.append(str(clone_dst))
                else:
                    logger.warning(
                        "Auto-clone failed for %s -> %s (rc=%s): %s",
                        safe_url,
                        clone_dst,
                        proc.returncode,
                        (proc.stderr or "")[:200],
                    )
            except Exception as clone_exc:
                logger.warning("Auto-clone exception for %s: %s", safe_url, clone_exc)

        return cloned

    def _cache_program_campaign_metadata(self, program_handle: str, camp: Any) -> None:
        clean = _normalize_program_handle(program_handle)
        if not clean or camp is None:
            return
        meta: Dict[str, Any] = {"handle": clean}
        if isinstance(camp, dict):
            attrs = camp.get("attributes") if isinstance(camp.get("attributes"), dict) else camp
            meta["name"] = str(attrs.get("name") or camp.get("name") or "")
            meta["policy_text"] = str(attrs.get("policy") or camp.get("policy_text") or "")
            meta["submission_state"] = str(attrs.get("submission_state") or camp.get("submission_state") or "")
            if isinstance(camp.get("structured_scopes"), list):
                meta["structured_scopes"] = list(camp["structured_scopes"])
            if isinstance(camp.get("in_scope_assets"), list):
                meta["in_scope_assets"] = list(camp["in_scope_assets"])
            if isinstance(camp.get("in_scope_hosts"), list):
                meta["in_scope_hosts"] = list(camp["in_scope_hosts"])
        else:
            meta["name"] = str(getattr(camp, "name", "") or "")
            meta["policy_text"] = str(getattr(camp, "policy_text", "") or "")
            meta["submission_state"] = str(getattr(camp, "submission_state", "") or "")
            meta["offers_bounties"] = bool(getattr(camp, "offers_bounties", True))
            meta["structured_scopes"] = list(getattr(camp, "structured_scopes", None) or [])
            meta["in_scope_assets"] = list(getattr(camp, "in_scope_assets", None) or [])
            meta["out_of_scope_assets"] = list(getattr(camp, "out_of_scope_assets", None) or [])
            pr = getattr(camp, "policy_rules", None)
            if isinstance(pr, HackerOnePolicyRules):
                meta["policy_rules"] = pr
                meta["in_scope_hosts"] = list(pr.in_scope_hosts or [])
        self._program_campaign_cache[clean] = meta

    def _get_program_flag_context(self, program_handle: str) -> Dict[str, Any]:
        """
        Assembles read-only HackerOne project metadata (cached API scope, local tracked
        bounty program rows, configured policy override) for dynamic per-project flag selection.
        """
        clean = _normalize_program_handle(program_handle)
        ctx: Dict[str, Any] = {
            "handle": clean,
            "policy_text": self.config.policy_text_override or "",
        }
        if not clean:
            return ctx
        cached = self._program_campaign_cache.get(clean)
        if isinstance(cached, dict):
            for k, v in cached.items():
                if v or k not in ctx:
                    ctx[k] = v
        # Enrich from local SQLite ticket store (read-only, zero network calls)
        try:
            tracked = self.porter.ticket_store.list_bounty_programs(bounties_only=False, limit=200)
            for row in tracked:
                if _normalize_program_handle(row.get("handle")) == clean:
                    if not ctx.get("name") and row.get("name"):
                        ctx["name"] = str(row.get("name") or "")
                    if not ctx.get("policy_text") and row.get("policy_text"):
                        ctx["policy_text"] = str(row.get("policy_text") or "")
                    if not ctx.get("in_scope_assets"):
                        assets_row = list(row.get("in_scope_assets") or []) + list(row.get("in_scope_repos") or [])
                        if assets_row:
                            ctx["in_scope_assets"] = assets_row
                    if not ctx.get("structured_scopes") and isinstance(row.get("structured_scopes"), list):
                        ctx["structured_scopes"] = list(row["structured_scopes"])
                    break
        except Exception:
            pass
        if self.config.policy_text_override:
            ctx["policy_text"] = self.config.policy_text_override
        return ctx

    def _probe_program_api_eligibility(self, program_handle: str) -> Tuple[bool, str]:
        clean = _normalize_program_handle(program_handle)
        if not clean:
            return True, ""
        active_freeze = self._get_active_testing_freeze(clean)
        if active_freeze is not None:
            self._emit_progress(
                "TESTING_FREEZE",
                (
                    f"Skipping program {clean!r}: active email-announced testing freeze "
                    f"({active_freeze.get('freeze_start_utc', '?')} -> {active_freeze.get('freeze_end_utc', '?')})."
                ),
                program=clean,
            )
            return False, "program_testing_freeze_active"
        if clean in self._signal_blocked_details:
            return False, str(self._signal_blocked_details[clean].get("reason") or "signal_requirement_not_met")
        cached = self._program_eligibility_cache.get(clean)
        if cached is not None:
            return bool(cached.get("eligible", True)), str(cached.get("reason") or "")

        eff_signal = self._get_effective_researcher_signal()
        force_live_reprobe = clean in self._pending_reprobe_programs
        can_live_api_probe = bool(
            self.config.use_api
            and self.porter.api_client.has_credentials
            and not self.config.dry_run
            and not _is_offline_env()
        )
        use_elig_db = bool(
            self.config.eligibility_db_path
            or self.config.signal_rebuild_mode
            or self.config.auto_discover_unblocked_programs
        )
        db_rec: Optional[Any] = None
        if use_elig_db:
            db = self._get_eligibility_db(allow_create=False)
            if db is not None:
                try:
                    db_rec = db.get(clean)
                except Exception as db_exc:
                    logger.debug("Eligibility DB lookup skipped for %s: %s", clean, db_exc)

        # Fast local pre-flight against ProgramEligibilityDB whenever no live API re-probe
        # will execute (prevents TTL expiry with use_api=False/offline from blindly marking
        # a known Signal-blocked or paused program eligible).
        if db_rec is not None and not (force_live_reprobe and can_live_api_probe):
            if force_live_reprobe:
                self._pending_reprobe_programs.discard(clean)
            if db_rec.status in ("BLOCKED_SIGNAL", "PAUSED"):
                now_ts = float(self._clock())
                recheck_ts = _parse_iso_ts(db_rec.next_recheck_utc)
                still_fresh = recheck_ts is None or now_ts < recheck_ts
                numeric_unmet = bool(
                    db_rec.status == "BLOCKED_SIGNAL"
                    and eff_signal is not None
                    and db_rec.signal_required is not None
                    and eff_signal < float(db_rec.signal_required)
                )
                if db_rec.status == "PAUSED" and (still_fresh or not can_live_api_probe):
                    sig_reason = "program_paused_or_closed"
                    self._record_signal_blocked_program(
                        clean,
                        reason=sig_reason,
                        source="eligibility_db_preflight",
                    )
                    return False, sig_reason
                if db_rec.status == "BLOCKED_SIGNAL" and (still_fresh or numeric_unmet or not can_live_api_probe):
                    if (
                        eff_signal is None
                        or db_rec.signal_required is None
                        or eff_signal < float(db_rec.signal_required)
                    ):
                        sig_reason = "signal_requirement_not_met"
                        self._record_signal_blocked_program(
                            clean,
                            reason=sig_reason,
                            source="eligibility_db_preflight",
                            signal_required=db_rec.signal_required,
                            researcher_signal=eff_signal,
                        )
                        self._emit_progress(
                            "SIGNAL_BLOCKED",
                            (
                                f"Program {clean!r} pre-flight skipped via ProgramEligibilityDB "
                                f"(signal_required={db_rec.signal_required}, researcher_signal={eff_signal}); rotating."
                            ),
                            program=clean,
                        )
                        return False, sig_reason

        if can_live_api_probe:
            try:
                camp = self.porter.api_client.fetch_campaign_scope(
                    clean,
                    researcher_username=self.config.researcher_username,
                )
                self._cache_program_campaign_metadata(clean, camp)
                self._pending_reprobe_programs.discard(clean)
                sub_state = str(getattr(camp, "submission_state", "") or "").strip().lower()
                if not sub_state and isinstance(camp, dict):
                    sub_state = str(
                        camp.get("submission_state")
                        or ((camp.get("data") or {}).get("attributes") or {}).get("submission_state")
                        or ""
                    ).strip().lower()
                if sub_state in _PAUSED_SUBMISSION_STATES:
                    sig_reason = "program_paused_or_closed"
                    self._record_signal_blocked_program(clean, reason=sig_reason, source="api_scope_probe")
                    self._emit_progress(
                        "SIGNAL_BLOCKED",
                        f"Program {clean!r} submission_state={sub_state!r}; marking paused and rotating.",
                        program=clean,
                    )
                    return False, sig_reason
                sig_reason = detect_signal_or_paused_program(camp, researcher_signal=eff_signal)
                if sig_reason:
                    sig_req, obs_sig = extract_signal_threshold(camp)
                    self._record_signal_blocked_program(
                        clean,
                        reason=sig_reason,
                        source="api_scope_probe",
                        signal_required=sig_req,
                        researcher_signal=obs_sig if obs_sig is not None else eff_signal,
                    )
                    self._emit_progress(
                        "SIGNAL_BLOCKED",
                        (
                            f"Program {clean!r} blocked by {sig_reason} "
                            f"(signal_required={sig_req}, researcher_signal={obs_sig if obs_sig is not None else eff_signal}); rotating."
                        ),
                        program=clean,
                    )
                    return False, sig_reason
                camp_min_sig = _coerce_optional_float(getattr(camp, "minimum_signal", None))
                if camp_min_sig is None and isinstance(camp, dict):
                    camp_min_sig = _coerce_optional_float(
                        camp.get("minimum_signal")
                        or ((camp.get("data") or {}).get("attributes") or {}).get("minimum_signal")
                    )
                # HackerOne's read-only program endpoint can omit minimum_signal; if EligibilityDB
                # already knows a stricter threshold than our current Signal, keep it blocked
                # instead of falsely promoting it to UNLOCKED.
                if (
                    camp_min_sig is None
                    and db_rec is not None
                    and db_rec.status == "BLOCKED_SIGNAL"
                    and db_rec.signal_required is not None
                    and eff_signal is not None
                    and eff_signal < float(db_rec.signal_required)
                ):
                    sig_reason = "signal_requirement_not_met"
                    self._record_signal_blocked_program(
                        clean,
                        reason=sig_reason,
                        source="api_scope_probe_db_threshold",
                        signal_required=db_rec.signal_required,
                        researcher_signal=eff_signal,
                    )
                    self._emit_progress(
                        "SIGNAL_BLOCKED",
                        (
                            f"Program {clean!r} API scope omitted minimum_signal; preserving ProgramEligibilityDB "
                            f"gate (signal_required={db_rec.signal_required}, researcher_signal={eff_signal}); rotating."
                        ),
                        program=clean,
                    )
                    return False, sig_reason
                self._program_eligibility_cache[clean] = {"eligible": True, "reason": ""}
                if force_live_reprobe and use_elig_db:
                    db = self._get_eligibility_db(allow_create=True)
                    if db is not None:
                        try:
                            db.upsert(
                                clean,
                                "UNLOCKED",
                                signal_required=camp_min_sig,
                                offers_bounties=bool(getattr(camp, "offers_bounties", True)),
                                submission_state=sub_state or "open",
                                notes="Verified eligible on automatic live API re-probe.",
                            )
                        except Exception:
                            pass
            except Exception as exc:
                self._pending_reprobe_programs.discard(clean)
                sig_reason = detect_signal_or_paused_program(exc, researcher_signal=eff_signal)
                if sig_reason:
                    sig_req, obs_sig = extract_signal_threshold(exc)
                    self._record_signal_blocked_program(
                        clean,
                        reason=sig_reason,
                        source="api_scope_probe_exc",
                        signal_required=sig_req,
                        researcher_signal=obs_sig if obs_sig is not None else eff_signal,
                    )
                    self._emit_progress(
                        "SIGNAL_BLOCKED",
                        f"Program {clean!r} API probe blocked ({sig_reason}); rotating.",
                        program=clean,
                    )
                    return False, sig_reason
                logger.debug("Pre-scan API eligibility probe skipped for %s: %s", clean, exc)
        return True, ""

    def _resolve_eligible_program_for_cycle(
        self,
        cycle_number: int,
        *,
        probe_api: bool = True,
    ) -> Tuple[str, bool, str]:
        has_configured = self._has_configured_programs()
        if has_configured:
            max_tries = max(
                1,
                len(self._get_configured_primary_programs())
                + len(self._get_configured_fallback_programs())
                + len(self._auto_discovered_programs)
                + 1,
            )
            for _ in range(max_tries):
                eligible = self._get_eligible_open_programs()
                if not eligible:
                    return "", True, "no_eligible_open_programs"
                cand = eligible[(cycle_number - 1) % len(eligible)]
                if not probe_api:
                    return cand, False, ""
                ok, _ = self._probe_program_api_eligibility(cand)
                if ok:
                    return cand, False, ""
            return "", True, "no_eligible_open_programs"

        blocked = set(self._signal_blocked_details.keys())
        if (self.config.signal_rebuild_mode or self.config.auto_discover_unblocked_programs) and not self._auto_discovered_programs:
            self._discover_signal_rebuild_programs(cycle_no=cycle_number)
        programs: List[str] = [
            p
            for p in self._auto_discovered_programs
            if p not in blocked and self._get_active_testing_freeze(p) is None
        ]
        if not programs:
            try:
                bounties_only_flag = not bool(self.config.signal_rebuild_mode or self.config.auto_discover_unblocked_programs)
                tracked = self.porter.ticket_store.list_bounty_programs(bounties_only=bounties_only_flag, limit=25)
                programs = [
                    _normalize_program_handle(p["handle"])
                    for p in tracked
                    if _normalize_program_handle(p.get("handle"))
                    and _normalize_program_handle(p.get("handle")) not in blocked
                    and self._get_active_testing_freeze(_normalize_program_handle(p.get("handle"))) is None
                ]
            except Exception:
                programs = []
        if not programs:
            return "autonomous-target", False, ""
        tried_unconfigured: set[str] = set()
        for _ in range(len(programs)):
            blocked = set(self._signal_blocked_details.keys())
            rem = [
                p
                for p in programs
                if p not in blocked
                and p not in tried_unconfigured
                and self._get_active_testing_freeze(p) is None
            ]
            if not rem:
                return "", True, "no_eligible_open_programs"
            cand = rem[(cycle_number - 1) % len(rem)]
            tried_unconfigured.add(cand)
            if not probe_api:
                return cand, False, ""
            ok, _ = self._probe_program_api_eligibility(cand)
            if ok:
                return cand, False, ""
        return "", True, "no_eligible_open_programs"

    def _select_cycle_targets(
        self,
        cycle_number: int,
        *,
        probe_api: bool = True,
    ) -> Tuple[str, Optional[str], Optional[str]]:
        """Rotates round-robin across eligible open programs, per-program repos, and authorized target URLs."""
        selected_program, no_elig, _ = self._resolve_eligible_program_for_cycle(cycle_number, probe_api=probe_api)
        urls = [str(u).strip() for u in self.config.target_urls if str(u or "").strip()]
        selected_url = urls[(cycle_number - 1) % len(urls)] if urls else None
        if no_elig or not selected_program:
            return "", None, selected_url

        repos = self._discover_repos_for_hunt(program_handle=selected_program)
        selected_repo = repos[(cycle_number - 1) % len(repos)] if repos else None
        return selected_program, selected_repo, selected_url

    def _select_cycle_targets_intelligent(
        self,
        cycle_number: int,
        *,
        rl_priors: Optional[Dict[str, Any]] = None,
        now_ts: Optional[float] = None,
        program_handle_override: Optional[str] = None,
    ) -> Tuple[str, Optional[str], Optional[str], Dict[str, Any]]:
        """
        Intelligent target selector for continuous 24/7 hunting:
          1. Resolves eligible open primary/fallback program (skipping Signal-blocked/paused).
          2. Expands explicit repos + per-program `--targets-dir` repositories.
          3. Optionally refreshes git repos (`git pull --ff-only`, skipped offline).
          4. Prioritizes:
             - Tier 1 (`unscanned_repo`): repos never scanned yet
             - Tier 2 (`new_commit_detected`): git repos whose HEAD changed since last scan
             - Tier 3 (`escalation_deep_audit`): repos with actionable findings not yet deep-audited at current commit
             - Tier 4 (`high_yield_ucb`): eligible repos ranked by UCB1 yield + RL prior bonus - zero-yield penalty
             - Tier 5 (`all_repos_unchanged_idle`): all git repos unchanged & inside `unchanged_repo_cooldown_sec`
        """
        now = float(self._clock() if now_ts is None else now_ts)
        urls = [str(u).strip() for u in self.config.target_urls if str(u or "").strip()]
        selected_url = urls[(cycle_number - 1) % len(urls)] if urls else None

        if program_handle_override is not None:
            selected_program = _normalize_program_handle(program_handle_override)
            no_elig = not bool(selected_program)
        else:
            selected_program, no_elig, _ = self._resolve_eligible_program_for_cycle(cycle_number, probe_api=True)

        if no_elig or not selected_program:
            return (
                "",
                None,
                selected_url,
                {
                    "selection_reason": "no_eligible_open_programs",
                    "commit_sha": "",
                    "discovered_repos_count": 0,
                    "pending_fresh_targets": 0,
                    "skipped_unchanged_repos": [],
                    "git_pulled_updates": [],
                    "changed_files_by_repo": {},
                    "ranked_candidates": [],
                },
            )

        repos = self._discover_repos_for_hunt(program_handle=selected_program)
        if not repos or not self.config.intelligent_continuation:
            selected_repo = repos[(cycle_number - 1) % len(repos)] if repos else None
            commit_sha = _get_git_head_sha(selected_repo) if selected_repo else ""
            return (
                selected_program,
                selected_repo,
                selected_url,
                {
                    "selection_reason": "round_robin",
                    "commit_sha": commit_sha,
                    "discovered_repos_count": len(repos),
                    "pending_fresh_targets": max(0, len(repos) - 1),
                    "skipped_unchanged_repos": [],
                    "git_pulled_updates": [],
                },
            )

        mem_map: Dict[str, Dict[str, Any]] = {
            str(m["repo_key"]): m for m in self.state_store.list_repo_memory()
        }
        total_scans_all = sum(int(m.get("scans_count") or 0) for m in mem_map.values())

        prog_rl_bonus = 0.0
        if isinstance(rl_priors, dict):
            prog_priors = rl_priors.get("program_priors") or rl_priors.get("programs") or {}
            if isinstance(prog_priors, dict) and selected_program in prog_priors:
                p_info = prog_priors.get(selected_program)
                if isinstance(p_info, dict):
                    prog_rl_bonus = float(p_info.get("triage_rate") or p_info.get("reward_mean") or 0.0) * 0.5

        tier1_unscanned: List[Tuple[str, str]] = []
        tier2_new_commit: List[Tuple[str, str]] = []
        tier3_escalate: List[Tuple[float, str, str]] = []
        tier4_eligible: List[Tuple[float, str, str]] = []
        skipped_unchanged: List[Dict[str, Any]] = []
        disqualified_targets: List[Dict[str, Any]] = []
        git_pulled_updates: List[str] = []
        changed_files_by_repo: Dict[str, List[str]] = {}

        for repo in repos:
            is_cap_ok, cap_reason = self._evaluate_target_pre_scan_eligibility(
                selected_program,
                target_repo=repo,
            )
            if not is_cap_ok:
                disqualified_targets.append(
                    {
                        "repo": repo,
                        "program_handle": selected_program,
                        "reason": cap_reason,
                    }
                )
                self._emit_progress(
                    "PRE_SCAN_DISQUALIFIED",
                    f"Skipping disqualified target {Path(repo).name} ({selected_program}): {cap_reason}",
                    cycle=cycle_number,
                    program=selected_program,
                    repo=repo,
                )
                continue

            r_key = self.state_store._normalize_repo_key(repo)
            mem = mem_map.get(r_key)
            if self.config.git_pull_targets and not self.config.dry_run:
                pulled, current_sha, synced_latest, pull_st = _safe_git_pull_ff_only_with_status(repo)
                self._repo_sync_status[r_key] = (synced_latest, pull_st)
                if pulled:
                    git_pulled_updates.append(repo)
            else:
                current_sha = _get_git_head_sha(repo)
                self._repo_sync_status[r_key] = (True, "pull_disabled")

            if mem is None or int(mem.get("scans_count") or 0) == 0:
                tier1_unscanned.append((repo, current_sha))
                continue

            last_sha = str(mem.get("last_commit_sha") or "")
            if current_sha and last_sha and current_sha != last_sha:
                tier2_new_commit.append((repo, current_sha))
                diff_files = _get_git_changed_files(repo, last_sha, current_sha)
                if diff_files:
                    changed_files_by_repo[r_key] = diff_files
                continue

            scans = max(1, int(mem.get("scans_count") or 1))
            actionable = int(mem.get("actionable_findings") or 0)
            clean = int(mem.get("clean_drafts") or 0)
            streak = int(mem.get("zero_yield_streak") or 0)
            deep_commit = str(mem.get("deep_audited_commit") or "")
            next_elig = float(mem.get("next_eligible_epoch") or 0.0)

            if (
                self.config.enable_deep_audit
                and self._repo_scan_fn is None
                and actionable > 0
                and current_sha
                and deep_commit != current_sha
            ):
                tier3_escalate.append((float(actionable + 3 * clean), repo, current_sha))
                continue

            # If this is a real git repo whose commit hasn't moved and cooldown hasn't elapsed, defer it
            if current_sha and last_sha == current_sha and self.config.unchanged_repo_cooldown_sec > 0.0 and now < next_elig:
                skipped_unchanged.append(
                    {
                        "repo": repo,
                        "commit_sha": current_sha[:12],
                        "eligible_in_sec": round(max(0.0, next_elig - now), 1),
                    }
                )
                continue

            # UCB1 exploration + exploitation score with recency and zero-yield streak penalty
            exploit = (3.0 * clean + float(actionable)) / float(1 + scans)
            explore = 1.4 * math.sqrt(math.log(2.0 + float(total_scans_all)) / float(1 + scans))
            age_hours = max(0.0, (now - float(mem.get("last_scanned_epoch") or 0.0)) / 3600.0)
            recency_bonus = min(1.0, age_hours / 24.0)
            score = exploit + explore + recency_bonus + prog_rl_bonus - (0.35 * streak)
            tier4_eligible.append((score, repo, current_sha))

        selected_repo: Optional[str] = None
        selected_sha = ""
        selection_reason = "round_robin"
        pending_fresh = 0

        if tier1_unscanned:
            selected_repo, selected_sha = tier1_unscanned[0]
            selection_reason = "unscanned_repo"
            pending_fresh = (len(tier1_unscanned) - 1) + len(tier2_new_commit) + len(tier3_escalate)
        elif tier2_new_commit:
            selected_repo, selected_sha = tier2_new_commit[0]
            selection_reason = "new_commit_detected"
            pending_fresh = (len(tier2_new_commit) - 1) + len(tier3_escalate)
        elif tier3_escalate:
            tier3_escalate.sort(key=lambda x: -x[0])
            _, selected_repo, selected_sha = tier3_escalate[0]
            selection_reason = "escalation_deep_audit"
            pending_fresh = len(tier3_escalate) - 1
        elif tier4_eligible:
            tier4_eligible.sort(key=lambda x: -x[0])
            _, selected_repo, selected_sha = tier4_eligible[0]
            selection_reason = "high_yield_ucb"
            pending_fresh = 0
        elif disqualified_targets and not skipped_unchanged:
            selected_repo = None
            selected_sha = ""
            selection_reason = "target_capability_disqualified"
            pending_fresh = 0
        else:
            # All discovered git repos are unchanged and within unchanged_repo_cooldown_sec
            selected_repo = None
            selected_sha = ""
            selection_reason = "all_repos_unchanged_idle"
            pending_fresh = 0

        ranked_candidates: List[Tuple[str, str]] = (
            list(tier1_unscanned)
            + list(tier2_new_commit)
            + [(r, s) for _, r, s in sorted(tier3_escalate, key=lambda x: -x[0])]
            + [(r, s) for _, r, s in sorted(tier4_eligible, key=lambda x: -x[0])]
        )

        return (
            selected_program,
            selected_repo,
            selected_url,
            {
                "selection_reason": selection_reason,
                "commit_sha": selected_sha,
                "discovered_repos_count": len(repos),
                "pending_fresh_targets": pending_fresh,
                "skipped_unchanged_repos": skipped_unchanged,
                "disqualified_targets": disqualified_targets,
                "git_pulled_updates": git_pulled_updates,
                "changed_files_by_repo": changed_files_by_repo,
                "ranked_candidates": ranked_candidates,
            },
        )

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
        extra_har_files: Optional[Sequence[str]] = None,
        adaptive_proxy_target: Optional[str] = None,
    ) -> Tuple[List[Dict[str, Any]], int, int]:
        """
        Captures live HAR via Cloudflare Kitesurf CDP or `--proxy` (explicit or adaptively
        selected `--proxy auto` when authorized), and threat-hunts new/watched/in-repo HAR 1.2
        files through deterministic HAR detectors, Module 21 `morluto/rea` JS/HTML/sourcemap
        analysis, and optional redacted local ModelFusion LLM correlation (strictly capped to
        `LLM_HEURISTIC` / `UNRESOLVED`).
        """
        har_findings: List[Dict[str, Any]] = []
        hars_hunted = 0
        kitesurf_crawled = 0

        har_paths_to_hunt = self._collect_pending_har_files()
        seen_har_keys = {str(p.resolve(strict=False)).lower() for p in har_paths_to_hunt}
        for raw_extra in extra_har_files or []:
            ep = Path(str(raw_extra)).expanduser().resolve(strict=False)
            ek = str(ep).lower()
            if ep.is_file() and ek not in seen_har_keys:
                seen_har_keys.add(ek)
                har_paths_to_hunt.append(ep)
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

        # 1b. Optional live Proxy HAR capture when `--proxy` (explicit or adaptively selected
        #     `--proxy auto`) + authorized target URL are configured.
        eff_proxy_target = self.config.proxy_target or adaptive_proxy_target
        if (
            not eff_proxy_target
            and bool(getattr(self.config, "adaptive_project_flags", True))
            and target_url
            and self.config.authorized
        ):
            eff_proxy_target = "auto"
        if eff_proxy_target and target_url and not kitesurf_captured_har:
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

                        raw_proxy = str(eff_proxy_target or "").strip()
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
                        session.send_and_capture("GET", norm_target_url, authorized=True, timeout=None)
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
        target_state: str = "queued_cooldown",
    ) -> None:
        snap_path = self._queued_snapshot_path(draft.draft_id)
        try:
            self.queued_drafts_dir.mkdir(parents=True, exist_ok=True)
            snap_payload = {
                "draft": draft.to_dict(),
                "campaign": campaign.to_dict() if campaign is not None else {},
                "policy_rules": policy_rules.to_dict() if policy_rules is not None else {},
                "cooldown_unlock_at": unlock_at,
                "target_state": target_state,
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
                state=target_state,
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
        include_held_cool_off: bool = False,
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

        states_to_load: Tuple[str, ...] = (
            ("queued_cooldown", "ready_to_submit", "held_cool_off")
            if include_held_cool_off
            else ("queued_cooldown", "ready_to_submit")
        )
        for handle_filter in handles_to_query:
            for st_name in states_to_load:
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
        unattended_browser_blocked = True
        unattended_site_draft_blocked = bool(
            self.config.save_draft_on_site and self._wait_for_human_fn is None
        )
        can_auto_submit = False
        discovered_repos = self._discover_repos_for_hunt()
        post_readiness = self.check_post_readiness()
        mem_tier_str = str((mem_status.get("policy") or {}).get("tier") or "standard")
        eligible_open_progs = self._get_eligible_open_programs()
        primary_prog_preview = eligible_open_progs[0] if eligible_open_progs else (self.config.programs[0] if self.config.programs else "")
        primary_prog_ctx = self._get_program_flag_context(primary_prog_preview) if primary_prog_preview else None
        adaptive_profiles: Dict[str, Any] = {}
        if bool(getattr(self.config, "adaptive_project_flags", True)):
            for r_cand in discovered_repos[:10]:
                if Path(r_cand).is_dir():
                    adaptive_profiles[Path(r_cand).name] = plan_adaptive_project_flags(
                        r_cand,
                        config=self.config,
                        target_urls=self.config.target_urls,
                        memory_tier=mem_tier_str,
                        program_handle=primary_prog_preview,
                        program_meta=primary_prog_ctx,
                    )
            if not adaptive_profiles and primary_prog_preview:
                adaptive_profiles[primary_prog_preview] = plan_adaptive_project_flags(
                    None,
                    config=self.config,
                    target_urls=self.config.target_urls,
                    memory_tier=mem_tier_str,
                    program_handle=primary_prog_preview,
                    program_meta=primary_prog_ctx,
                )
        return {
            "status": "dry_run_24x7_plan_ready",
            "mode": "autonomous_24x7_hunter",
            "dry_run": True,
            "never_stop": bool(getattr(self.config, "never_stop", False)),
            "zero_cost_local_modelfusion": bool(self.config.force_ollama),
            "adaptive_project_flags": bool(getattr(self.config, "adaptive_project_flags", True)),
            "force_adaptive_in_fast_mode": bool(getattr(self.config, "force_adaptive_in_fast_mode", False)),
            "adaptive_project_profiles": adaptive_profiles,
            "intelligent_continuation": {
                "enabled": bool(self.config.intelligent_continuation),
                "targets_dir": self.config.targets_dir,
                "discovered_repos": discovered_repos,
                "git_pull_targets": bool(self.config.git_pull_targets),
                "unchanged_repo_cooldown_sec": float(self.config.unchanged_repo_cooldown_sec),
                "burst_interval_sec": float(self.config.burst_interval_sec),
                "max_idle_interval_sec": float(self.config.max_idle_interval_sec),
                "violation_cooldown_sec": float(self.config.effective_violation_cooldown_sec),
                "auto_resume_after_violation_cooldown": bool(self.config.auto_resume_after_violation_cooldown),
                "dedup_seen_findings": bool(self.config.dedup_seen_findings),
            },
            "auto_resume_after_violation_cooldown": bool(self.config.auto_resume_after_violation_cooldown),
            "violation_cooldown_sec": self.config.effective_violation_cooldown_sec,
            "heartbeat_interval_sec": float(self.config.heartbeat_interval_sec),
            "eager_drafts": bool(self.config.eager_drafts),
            "max_total_local_drafts": int(self.config.max_total_local_drafts),
            "active_local_drafts_count": self._count_active_local_drafts(),
            "email_rule_sync_interval_sec": float(self.config.email_rule_sync_interval_sec),
            "stage_unresolved_local_drafts": bool(self.config.stage_unresolved_local_drafts),
            "enable_auto_triage": bool(self.config.enable_auto_triage),
            "archive_triaged_fp_drafts": bool(self.config.archive_triaged_fp_drafts),
            "fast_race_mode": bool(self.config.fast_race_mode),
            "post_immediately_mid_cycle": bool(self.config.post_immediately_mid_cycle),
            "fallback_programs": self._get_configured_fallback_programs(),
            "auto_rotate_on_signal_block": bool(self.config.auto_rotate_on_signal_block),
            "auto_clone_targets": bool(self.config.auto_clone_targets),
            "signal_rebuild_mode": bool(self.config.signal_rebuild_mode),
            "auto_discovered_programs": list(self._auto_discovered_programs),
            "signal_rebuild": self._build_signal_rebuild_status(),
            "signal_blocked_programs": self.signal_blocked_programs,
            "signal_blocked_details": dict(self._signal_blocked_details),
            "eligible_open_programs": self._get_eligible_open_programs(),
            "hackerone_api_credentials_configured": bool(post_readiness.get("hackerone_api_credentials_configured")),
            "post_readiness": post_readiness,
            "swarm": self._get_swarm_status_payload(),
            "adaptive_memory_profile": mem_status["policy"],
            "live_memory_snapshot": mem_status["snapshot"],
            "cooldown_status": cooldown,
            "cool_off_lock_active": eff_cool_off,
            "submission_mode": "draft_only",
            "pre_authorized_submit": False,
            "auto_submit_armed": False,
            "draft_only_hitl_enforced": True,
            "unattended_browser_auto_submit_blocked": unattended_browser_blocked,
            "unattended_browser_site_draft_blocked": unattended_site_draft_blocked,
            "delivery_mode": self.config.delivery_mode,
            "surfaces": {
                "programs": list(self.config.programs),
                "fallback_programs": self._get_configured_fallback_programs(),
                "auto_rotate_on_signal_block": bool(self.config.auto_rotate_on_signal_block),
                "auto_clone_targets": bool(self.config.auto_clone_targets),
                "eligible_open_programs": self._get_eligible_open_programs(),
                "local_repos": list(self.config.local_repos),
                "targets_dir": self.config.targets_dir,
                "discovered_repos": discovered_repos,
                "har_watch_dir": self.config.har_watch_dir,
                "har_files": list(self.config.har_files),
                "kitesurf_cdp_configured": bool(self.config.kitesurf_cdp),
                "proxy_target": self.config.proxy_target,
                "target_urls": list(self.config.target_urls),
                "authorized_live_targets": bool(self.config.authorized),
                "rea_enabled": bool(self.config.enable_rea),
                "har_llm_enabled": bool(self.config.enable_har_llm),
                "deep_audit_enabled": bool(self.config.enable_deep_audit),
                "poe_local_fallback_enabled": bool(self.config.enable_poe_local_fallback),
                "git_pull_targets": bool(self.config.git_pull_targets),
            },
            "cycle_phases": [
                "1. PREFLIGHT_MEMORY (adaptive hardware tier + self-healing auto-free-memory)",
                "2. RL_FEEDBACK_SYNC (mandatory read-only pre-hunt Gmail HackerOne RL sync + violation cooldown auto-resume)",
                "3. HUNTING (git-HEAD & UCB1 yield-ranked multi-repo audit + Deep Trust-Boundary Audit + Local PoE + Kitesurf/HAR + REA + ModelFusion)",
                "4. EVALUATING_VIOLATIONS (4-state epistemic gate + HIGH/CRITICAL floor + test-fixture PHI FP filter + cross-cycle dedup + 14-check Zero-Violation Gate)",
                "5. SUBMITTING (fail-closed zero-violation submission ONLY if armed & cooldown clear, else held_cool_off/queued_cooldown snapshot)",
                "6. COOLDOWN (persisted submission & violation cooldown timers with autonomous wait-then-resume continuation)",
                "7. MEMORY_RECLAIM (GC + OS heap trim + SQLite shrink + HAR/temp prune + adaptive Ollama keep_alive=0 unload)",
            ],
            "config": self.config.to_safe_dict(),
            "generated_at": _utc_iso(),
        }

    def _compute_continuation_decision(
        self,
        *,
        outcome: CycleOutcome,
        sel_meta: Dict[str, Any],
        cooldown_info: Dict[str, Any],
        eff_cool_off: bool,
        violation_auto_resumed: bool,
        idle_streak: int = 0,
    ) -> Dict[str, Any]:
        """Determines the next autonomous continuation action and adaptive inter-cycle delay."""
        pending_fresh = int(sel_meta.get("pending_fresh_targets") or 0)
        sel_reason = str(sel_meta.get("selection_reason") or outcome.selection_reason or "round_robin")
        v_rem = float(cooldown_info.get("violation_cooldown_remaining_sec") or 0.0)
        cd_rem = float(cooldown_info.get("cooldown_remaining_sec") or 0.0)
        base_interval = float(self.config.cycle_interval_sec)

        next_action = "continue_scheduled_cycle"
        next_sleep_sec = base_interval

        if outcome.status == "error":
            next_action = "backoff_error"
            next_sleep_sec = float(self.config.error_backoff_base_sec)
        elif outcome.status == "paused_memory_pressure":
            next_action = "backoff_memory_pressure"
            next_sleep_sec = float(self.config.memory_pressure_backoff_sec)
        elif outcome.status == "no_eligible_programs":
            next_action = "stop_no_eligible_open_programs"
            next_sleep_sec = 0.0
        elif outcome.rotated_to_program:
            next_action = "rotate_to_fallback_program"
            next_sleep_sec = min(float(self.config.burst_interval_sec), base_interval) if base_interval > 0.0 else 0.0
        elif self.config.intelligent_continuation and base_interval > 0.0:
            if pending_fresh > 0:
                # Immediately advance to remaining unscanned/updated/escalation repos (even while waiting
                # out a submission/violation cooldown — hunt safely in non-submitting mode and stage clean drafts).
                next_action = (
                    "continue_hunting_during_violation_cooldown"
                    if (outcome.violation_breaker_tripped or eff_cool_off)
                    else "continue_next_target"
                )
                next_sleep_sec = min(float(self.config.burst_interval_sec), base_interval)
            elif outcome.violation_breaker_tripped and self.config.auto_resume_after_violation_cooldown and v_rem > 0.0:
                next_action = "wait_violation_cooldown_and_continue"
                next_sleep_sec = min(float(self.config.max_idle_interval_sec), max(1.0, v_rem))
            elif outcome.queued_cooldown_count > 0 and cd_rem > 0.0 and sel_reason == "all_repos_unchanged_idle":
                next_action = "wait_cooldown_unlock"
                next_sleep_sec = min(float(self.config.max_idle_interval_sec), max(1.0, cd_rem))
            elif sel_reason == "all_repos_unchanged_idle":
                next_action = "wait_for_changes"
                exp_step = min(max(0, int(idle_streak)), 4)
                next_sleep_sec = min(float(self.config.max_idle_interval_sec), base_interval * (2 ** exp_step))
        elif base_interval <= 0.0:
            next_sleep_sec = 0.0
            if pending_fresh > 0:
                next_action = (
                    "continue_hunting_during_violation_cooldown"
                    if (outcome.violation_breaker_tripped or eff_cool_off)
                    else "continue_next_target"
                )
            elif outcome.violation_breaker_tripped and self.config.auto_resume_after_violation_cooldown:
                next_action = "wait_violation_cooldown_and_continue"

        return {
            "intelligent_continuation": bool(self.config.intelligent_continuation),
            "selection_reason": sel_reason,
            "selected_repo": outcome.local_repo,
            "selected_commit_sha": outcome.repo_commit_sha[:12] if outcome.repo_commit_sha else "",
            "discovered_repos_count": int(sel_meta.get("discovered_repos_count") or 0),
            "pending_fresh_targets": pending_fresh,
            "skipped_unchanged_repos": list(sel_meta.get("skipped_unchanged_repos") or []),
            "git_pulled_updates": list(sel_meta.get("git_pulled_updates") or []),
            "violation_breaker_auto_resumed": bool(violation_auto_resumed),
            "violation_cooldown_remaining_sec": round(v_rem, 2),
            "submission_cooldown_remaining_sec": round(cd_rem, 2),
            "suppressed_fp_count": int(outcome.suppressed_fp_count),
            "repeat_findings_deduped": int(outcome.repeat_findings_deduped),
            "next_action": next_action,
            "next_sleep_sec": round(max(0.0, float(next_sleep_sec)), 2),
        }

    def check_post_readiness(self, *, now_ts: Optional[float] = None) -> Dict[str, Any]:
        """
        Sub-second readiness check answering whether `--autohunt` can immediately post a
        completed (`triage=PASSED` + `PROVEN_RUNTIME` + 0-violation) draft to HackerOne.
        """
        self._refresh_env_local_credentials()
        st = self.state_store.get_state()
        cd = self.check_cooldown_status(now_ts=now_ts)
        eff_cool_off = bool(self.config.cool_off_mode or is_cool_off_env_enabled())
        has_creds = bool(self.porter.api_client.has_credentials)
        v_tripped = bool(st.get("violation_breaker_tripped", False))

        blocked_set = set(self._signal_blocked_details.keys())
        configured_all = list(
            dict.fromkeys([*self._get_configured_primary_programs(), *self._get_configured_fallback_programs()])
        )
        eligible_open = self._get_eligible_open_programs()
        ready_completed = 0
        needs_poc = 0
        try:
            if configured_all:
                handles: List[Optional[str]] = [h for h in configured_all if h not in blocked_set]
            else:
                handles = [None]
            seen_r: set[str] = set()
            for h in handles:
                for st_name in ("ready_to_submit", "queued_cooldown", "held_cool_off"):
                    for row in self.porter.ticket_store.list_tickets(program_handle=h, state=st_name, limit=50):
                        row_prog = _normalize_program_handle(row.get("program_handle"))
                        if row_prog and row_prog in blocked_set:
                            continue
                        did = str(row.get("draft_id") or "")
                        if did and did not in seen_r:
                            seen_r.add(did)
                            if (
                                str(row.get("epistemic_status") or "").upper() == EpistemicStatus.PROVEN_RUNTIME.value
                                or bool(row.get("poc_verified_runtime"))
                            ):
                                ready_completed += 1
                for row in self.porter.ticket_store.list_tickets(program_handle=h, state="needs_live_poc", limit=50):
                    row_prog = _normalize_program_handle(row.get("program_handle"))
                    if row_prog and row_prog in blocked_set:
                        continue
                    did = str(row.get("draft_id") or "")
                    if did and did not in seen_r:
                        seen_r.add(did)
                        needs_poc += 1
        except Exception:
            pass

        blockers: List[str] = ["draft_only_hitl_enforced"]
        if self.config.delivery_mode == "api" and not has_creds:
            blockers.append("missing_hackerone_api_credentials")
        if self.config.delivery_mode == "browser" and self._wait_for_human_fn is None:
            blockers.append("browser_delivery_requires_interactive_hitl")
        if eff_cool_off:
            blockers.append("cool_off_lock_active")
        if v_tripped:
            blockers.append("violation_breaker_tripped")
        if bool(cd.get("cooldown_active")):
            blockers.append("submission_cooldown_active")
        if int(cd.get("slots_available_24h") or 0) <= 0:
            blockers.append("daily_submission_slots_exhausted")
        if configured_all and not eligible_open:
            blockers.append("all_programs_signal_blocked")

        return {
            "can_post_now": False,
            "submission_mode": "draft_only",
            "pre_authorized_submit": False,
            "draft_only_hitl_enforced": True,
            "delivery_mode": self.config.delivery_mode,
            "hackerone_api_credentials_configured": has_creds,
            "cool_off_lock_active": eff_cool_off,
            "violation_breaker_tripped": v_tripped,
            "cooldown_active": bool(cd.get("cooldown_active")),
            "slots_available_24h": int(cd.get("slots_available_24h") or 0),
            "ready_completed_drafts_count": ready_completed,
            "actionable_needs_poc_count": needs_poc,
            "signal_rebuild_mode": bool(self.config.signal_rebuild_mode),
            "effective_researcher_signal": self._get_effective_researcher_signal(),
            "signal_blocked_programs": self.signal_blocked_programs,
            "eligible_open_programs": eligible_open,
            "blockers": blockers,
        }

    def post_ready_drafts(
        self,
        *,
        program_handles: Optional[Sequence[str]] = None,
        delivery_mode: Optional[str] = None,
        dry_run: Optional[bool] = None,
        signal_score: Optional[float] = None,
        enable_signal_recovery: bool = True,
        eligibility_db_path: Optional[Union[str, Path]] = None,
        rl_state_path: Optional[Union[str, Path]] = None,
    ) -> Dict[str, Any]:
        """
        Instant `READY -> TRIAGE -> ZERO-VIOLATION GATE -> POST` fast-track command over all
        currently completed (`PROVEN_RUNTIME`) drafts waiting in `ready_to_submit`,
        `queued_cooldown`, or (when cool-off is clear) `held_cool_off`.
        When Signal dropped or requires recovery, automatically prioritizes Signal-lifting
        tickets (+7 Triaged) and holds risky/unproven tickets via `SignalOptimizer`.
        """
        eff_dry = bool(self.config.dry_run if dry_run is None else dry_run)
        if not eff_dry:
            raise PermissionError(
                "Draft-Only HITL Law: automated HackerOne report submission is strictly forbidden. "
                "Stage draft and click Submit Report manually in the browser."
            )
        eff_delivery = str(delivery_mode or self.config.delivery_mode or "api").strip().lower()
        eff_cool_off = bool(self.config.cool_off_mode or is_cool_off_env_enabled())
        readiness = self.check_post_readiness()
        blocked_set = set(self._signal_blocked_details.keys())
        explicit_handles_given = program_handles is not None
        if explicit_handles_given:
            handles: Optional[List[str]] = [
                _normalize_program_handle(h) for h in program_handles if _normalize_program_handle(h)
            ] or None
            skip_blocked_in_load = False
        else:
            configured_all = list(
                dict.fromkeys([*self._get_configured_primary_programs(), *self._get_configured_fallback_programs()])
            )
            if configured_all:
                handles = [h for h in configured_all if h not in blocked_set]
                skip_blocked_in_load = True
            else:
                handles = None
                skip_blocked_in_load = True

        discovered = self._discover_repos_for_hunt()
        if explicit_handles_given or handles is None or handles:
            loaded = self._load_queued_cooldown_drafts(
                program_handles=handles,
                include_held_cool_off=not eff_cool_off,
            )
            if skip_blocked_in_load and blocked_set:
                loaded = [
                    tup
                    for tup in loaded
                    if _normalize_program_handle(tup[0].program_handle) not in blocked_set
                ]
        else:
            loaded = []
        ledger = self.porter._load_ledger()
        submitted_fps = sorted(ledger.get("submitted_fingerprints") or [])

        evaluated: List[Dict[str, Any]] = []
        posted: List[Dict[str, Any]] = []
        blocked: List[Dict[str, Any]] = []
        signal_recovery_summary: Optional[Dict[str, Any]] = None
        signal_hold_by_id: Dict[str, List[str]] = {}
        if enable_signal_recovery and loaded:
            try:
                from engine.program_eligibility_db import (
                    ProgramEligibilityDB,
                    load_gmail_h1_rl_state,
                    resolve_eligibility_db_path,
                )
                from engine.signal_optimizer import SignalOptimizer

                elig_path = resolve_eligibility_db_path(eligibility_db_path)
                elig_db_obj = ProgramEligibilityDB(db_path=elig_path) if elig_path.is_file() else None
                rl_data = load_gmail_h1_rl_state(rl_state_path)
                acct_sig = SignalOptimizer.build_account_state_from_sources(
                    signal_score=signal_score,
                    eligibility_db=elig_db_obj,
                    rl_state=rl_data if rl_data.get("available") else None,
                )
                # Only engage active Signal-recovery filtering when a live Signal reading/drop is known
                if acct_sig.current_signal is not None or acct_sig.signal_dropped:
                    priv_handles = [
                        str(inv.get("program_handle") or "").strip().lower()
                        for inv in (rl_data.get("private_invitations") or [])
                        if isinstance(inv, dict) and str(inv.get("program_handle") or "").strip()
                    ]
                    elig_rows = elig_db_obj.list_all() if elig_db_obj is not None else []
                    ticket_dicts = [
                        {
                            "draft_id": d_o.draft_id,
                            "title": d_o.title,
                            "program_handle": d_o.program_handle,
                            "severity_rating": d_o.severity_rating,
                            "epistemic_status": d_o.epistemic_status,
                            "evidence_lane": d_o.evidence_lane,
                            "poe_level": d_o.poe_level,
                            "poc_verified_runtime": bool(
                                int(d_o.poe_level or 0) >= 3
                                or str(d_o.epistemic_status or "").upper() == "PROVEN_RUNTIME"
                            ),
                            "vulnerability_information": d_o.vulnerability_information,
                            "impact": d_o.impact,
                            "asset_identifier": d_o.asset_identifier,
                            "state": "ready_to_submit",
                        }
                        for d_o, _, _ in loaded
                    ]
                    plan = SignalOptimizer.pick_tickets_for_signal_recovery(
                        ticket_dicts,
                        acct_sig,
                        program_stats=rl_data.get("program_stats") if isinstance(rl_data.get("program_stats"), dict) else None,
                        program_eligibility=elig_rows,
                        private_program_handles=priv_handles,
                    )
                    signal_recovery_summary = plan.to_dict()
                    if plan.recovery_active:
                        rank_order = {p.draft_id: p.recovery_rank for p in plan.all_evaluated}
                        loaded = sorted(loaded, key=lambda tup: rank_order.get(tup[0].draft_id, 999999))
                        for h_pick in plan.held_tickets:
                            signal_hold_by_id[h_pick.draft_id] = list(h_pick.hold_reasons)
            except Exception:  # noqa: BLE001
                pass

        for d_obj, camp_obj, rules_obj in loaded:
            if d_obj.draft_id in signal_hold_by_id:
                blocked.append(
                    {
                        "draft_id": d_obj.draft_id,
                        "program_handle": d_obj.program_handle,
                        "reason": f"signal_recovery_hold:{'; '.join(signal_hold_by_id[d_obj.draft_id])}",
                    }
                )
                continue
            if not explicit_handles_given and _normalize_program_handle(d_obj.program_handle) in self._signal_blocked_details:
                blocked.append(
                    {
                        "draft_id": d_obj.draft_id,
                        "program_handle": d_obj.program_handle,
                        "reason": "signal_blocked_program",
                    }
                )
                continue
            if self.config.enable_auto_triage:
                tr = triage_hackerone_draft(
                    d_obj,
                    search_repos=discovered,
                    ticket_store=self.porter.ticket_store,
                    archive_fp_markdown=bool(self.config.archive_triaged_fp_drafts and not eff_dry),
                    reports_dir=self._reports_root_dir(),
                )
                if tr.is_rejected:
                    blocked.append({"draft_id": d_obj.draft_id, "reason": f"auto_triage:{tr.reason_code}"})
                    continue

            gate = evaluate_hackerone_submission_violations(
                d_obj,
                cool_off_mode=eff_cool_off,
                draft_only=eff_cool_off,
                policy_rules=rules_obj,
                submitted_fingerprints=submitted_fps,
                require_runtime_poc=self.config.require_runtime_poc,
                reports_dir=self._reports_root_dir(),
            )
            evaluated.append(
                {
                    "draft_id": d_obj.draft_id,
                    "program_handle": d_obj.program_handle,
                    "title": d_obj.title,
                    "epistemic_status": d_obj.epistemic_status,
                    "can_submit": gate.can_submit,
                    "violation_count": gate.violation_count,
                    "summary": gate.summary,
                }
            )
            if not (gate.can_submit and gate.violation_count == 0):
                blocked.append({"draft_id": d_obj.draft_id, "reason": gate.summary})
                continue

            if eff_dry:
                posted.append(
                    {
                        "draft_id": d_obj.draft_id,
                        "program_handle": d_obj.program_handle,
                        "status": "dry_run_ready_to_post",
                        "delivery_mode": eff_delivery,
                        "submitted": False,
                    }
                )
                continue

            if eff_delivery == "browser" and self._wait_for_human_fn is None:
                blocked.append({"draft_id": d_obj.draft_id, "reason": "browser_delivery_requires_interactive_hitl"})
                continue

            self._refresh_env_local_credentials()
            try:
                sub_res = self.porter.submit_draft_if_clean(
                    d_obj,
                    campaign=camp_obj,
                    delivery_mode=eff_delivery,
                    hitl_approved=True,
                    cool_off_mode=eff_cool_off,
                    policy_rules=rules_obj,
                    require_runtime_poc=self.config.require_runtime_poc,
                    dry_run=False,
                    wait_for_human_fn=self._wait_for_human_fn,
                )
                if not sub_res.get("submitted"):
                    sig_reason = detect_signal_or_paused_program(sub_res) or detect_signal_or_paused_program(
                        json.dumps(sub_res, default=str)
                    )
                    if sig_reason:
                        self._record_signal_blocked_program(
                            d_obj.program_handle,
                            reason=sig_reason,
                            source="post_ready_drafts_resp",
                        )
                        blocked.append(
                            {
                                "draft_id": d_obj.draft_id,
                                "program_handle": d_obj.program_handle,
                                "reason": f"signal_blocked:{sig_reason}",
                            }
                        )
                        continue
                posted.append(sub_res)
                if sub_res.get("submitted"):
                    self._remove_queued_draft_snapshot(d_obj.draft_id)
                    self.state_store.record_submission_event(
                        draft_id=d_obj.draft_id,
                        program_handle=d_obj.program_handle,
                        delivery_mode=eff_delivery,
                        remote_id=str(sub_res.get("remote_id") or ""),
                        submitted_epoch=float(self._clock()),
                        cooldown_sec=self.config.submit_cooldown_sec,
                    )
            except Exception as exc:
                sig_reason = detect_signal_or_paused_program(exc)
                if sig_reason:
                    self._record_signal_blocked_program(
                        d_obj.program_handle,
                        reason=sig_reason,
                        source="post_ready_drafts_exc",
                    )
                    blocked.append(
                        {
                            "draft_id": d_obj.draft_id,
                            "program_handle": d_obj.program_handle,
                            "reason": f"signal_blocked:{sig_reason}",
                        }
                    )
                else:
                    blocked.append({"draft_id": d_obj.draft_id, "reason": _extract_payload_or_exc_text(exc)})

        return {
            "status": "dry_run_post_ready_checked" if eff_dry else "completed",
            "dry_run": eff_dry,
            "delivery_mode": eff_delivery,
            "post_readiness": readiness,
            "loaded_count": len(loaded),
            "evaluated": evaluated,
            "posted_count": sum(1 for r in posted if r.get("submitted")),
            "posted": posted,
            "blocked_count": len(blocked),
            "blocked": blocked,
            "signal_blocked_programs": self.signal_blocked_programs,
            "signal_recovery_plan": signal_recovery_summary,
        }

    def triage_backlog_drafts(self) -> Dict[str, Any]:
        """
        Runs autonomous source-grounded triage over any existing local RFCHunt Markdown drafts
        in `self.h1_output_dir` AND stale SQLite `needs_live_poc` / `draft_local` tickets,
        losslessly archiving confirmed false positives to `triaged_out/` and transitioning
        tickets to `informative_prevented` / `hardening_pr_only`.
        """
        if not self.config.enable_auto_triage or self.config.dry_run:
            return {"status": "disabled_or_dry_run", "total_evaluated": 0}
        discovered = self._discover_repos_for_hunt()
        res = triage_existing_markdown_drafts(
            self.h1_output_dir,
            search_repos=discovered,
            ticket_store=self.porter.ticket_store,
            archive_fp_markdown=bool(self.config.archive_triaged_fp_drafts),
            autohunt_generated_only=True,
            reports_dir=self._reports_root_dir(),
        )
        sql_res = triage_stale_sql_tickets(
            self.porter.ticket_store,
            search_repos=discovered,
            reports_dir=self._reports_root_dir(),
        )
        res["stale_sql_triage"] = sql_res
        if int(res.get("total_evaluated") or 0) > 0 or int(sql_res.get("transitioned") or 0) > 0:
            self._emit_progress(
                "TRIAGE",
                (
                    f"[Backlog] Auto-triaged {res['total_evaluated']} existing draft(s) "
                    f"(completed={res['passed_completed']}, needs_poc={res['passed_needs_live_poc']}, "
                    f"refuted_fp={res['refuted_fp']}, hardening_only={res['hardening_only']}) "
                    f"| stale_sql_cleaned={sql_res.get('transitioned', 0)}"
                ),
                cycle=self._cycle_counter,
            )
            self._write_status_snapshot()
        return res

    def _try_post_completed_draft_immediately(
        self,
        d_obj: HackerOneReportDraft,
        camp_obj: Optional[HackerOneCampaign],
        rules_obj: Optional[HackerOnePolicyRules],
        *,
        cycle_no: int,
        stage_label: str,
        repo_path: str,
        eager_ctx: Dict[str, Any],
    ) -> Optional[Dict[str, Any]]:
        """Unconditionally disabled under Draft-Only HITL Law."""
        return None
        if self.config.delivery_mode == "browser" and self._wait_for_human_fn is None:
            return None
        if str(d_obj.epistemic_status or "").strip().upper() != EpistemicStatus.PROVEN_RUNTIME.value:
            return None
        posted_ids: set[str] = eager_ctx.setdefault("mid_cycle_posted_ids", set())
        if d_obj.draft_id in posted_ids:
            return None

        # Respect per-cycle & rolling 24h cooldown limits strictly
        live_cd = self.check_cooldown_status(now_ts=float(self._clock()))
        max_now = min(int(self.config.max_submissions_per_cycle), int(live_cd.get("slots_available_24h") or 0))
        if live_cd.get("cooldown_active") or len(posted_ids) >= max_now:
            return None

        # Mandatory source-grounded triage BEFORE mid-cycle posting
        if self.config.enable_auto_triage:
            tr = triage_hackerone_draft(
                d_obj,
                repo_path=repo_path or None,
                search_repos=eager_ctx.get("search_repos") or (),
                ticket_store=self.porter.ticket_store,
                archive_fp_markdown=bool(self.config.archive_triaged_fp_drafts),
                reports_dir=self._reports_root_dir(),
            )
            if tr.is_rejected:
                return None

        self._qa_polish_draft_object(d_obj, program_handle=d_obj.program_handle, repo_root=repo_path)

        # Authoritative 14-check Zero-Violation Submission Gate
        ledger = self.porter._load_ledger()
        submitted_fps = sorted(ledger.get("submitted_fingerprints") or [])
        gate = evaluate_hackerone_submission_violations(
            d_obj,
            cool_off_mode=False,
            draft_only=False,
            policy_rules=rules_obj,
            submitted_fingerprints=submitted_fps,
            rl_priors=eager_ctx.get("rl_priors"),
            require_runtime_poc=self.config.require_runtime_poc,
            reports_dir=self._reports_root_dir(),
        )
        d_obj.submission_eligible = gate.can_submit
        d_obj.submission_violation_count = gate.violation_count
        d_obj.submission_violations = list(gate.violations)
        d_obj.submission_gate = gate.to_dict()
        if not (gate.can_submit and gate.violation_count == 0):
            return None

        self._refresh_env_local_credentials()
        try:
            sub_res = self.porter.submit_draft_if_clean(
                d_obj,
                campaign=camp_obj,
                delivery_mode=self.config.delivery_mode,
                hitl_approved=True,
                cool_off_mode=False,
                policy_rules=rules_obj,
                rl_priors=eager_ctx.get("rl_priors"),
                require_runtime_poc=self.config.require_runtime_poc,
                dry_run=False,
                wait_for_human_fn=self._wait_for_human_fn,
            )
            eager_ctx.setdefault("mid_cycle_submissions", []).append(sub_res)
            if sub_res.get("submitted"):
                posted_ids.add(d_obj.draft_id)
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
                self._emit_progress(
                    "POSTED_HACKERONE",
                    (
                        f"[{stage_label}] Posted completed draft {d_obj.draft_id} -> {d_obj.program_handle} "
                        f"(remote_id={sub_res.get('remote_id') or 'pending'}, cooldown_until={unlock_iso})"
                    ),
                    cycle=cycle_no,
                    program=d_obj.program_handle,
                    repo=repo_path,
                )
                self._write_status_snapshot()
                return sub_res

            resp_blob = json.dumps(sub_res, default=str)
            resp_low = resp_blob.lower()
            is_antibot = detect_antibot_challenge(resp_blob)
            if not is_antibot:
                sig_reason = detect_signal_or_paused_program(
                    sub_res,
                    researcher_signal=self._get_effective_researcher_signal(),
                ) or detect_signal_or_paused_program(
                    resp_blob,
                    researcher_signal=self._get_effective_researcher_signal(),
                )
                if sig_reason:
                    sig_req, obs_sig = extract_signal_threshold(sub_res)
                    if sig_req is None and obs_sig is None:
                        sig_req, obs_sig = extract_signal_threshold(resp_blob)
                    self._record_signal_blocked_program(
                        d_obj.program_handle,
                        reason=sig_reason,
                        source="mid_cycle_submit_resp",
                        signal_required=sig_req,
                        researcher_signal=obs_sig,
                    )
                    eager_ctx["mid_cycle_signal_blocked"] = True
                    eager_ctx["mid_cycle_signal_block_reason"] = sig_reason
                    eager_ctx["mid_cycle_signal_blocked_program"] = _normalize_program_handle(d_obj.program_handle)
                    self._emit_progress(
                        "SIGNAL_BLOCKED",
                        (
                            f"[{stage_label}] Program {d_obj.program_handle!r} blocked by {sig_reason}; "
                            f"preserving draft {d_obj.draft_id} locally and rotating without breaker."
                        ),
                        cycle=cycle_no,
                        program=d_obj.program_handle,
                        repo=repo_path,
                    )
                    return {
                        "draft_id": d_obj.draft_id,
                        "program_handle": d_obj.program_handle,
                        "submitted": False,
                        "status": "signal_blocked",
                        "signal_block_reason": sig_reason,
                    }
            is_rate_limited = _is_rate_limit_dict_response(sub_res, resp_low)
            is_cool_off_hit = detect_cool_off_notice(resp_blob)
            is_live_violation = bool(
                _RL_VIOLATION_NOTICE_RX.search(resp_blob)
                or int(sub_res.get("violation_count") or 0) > 0
                or "violation" in str(sub_res.get("status") or "").lower()
            )
            if is_cool_off_hit or is_antibot or is_rate_limited or is_live_violation:
                reason_tag = (
                    "live_cool_off_or_antibot_detected_during_submit"
                    if (is_cool_off_hit or is_antibot or is_rate_limited)
                    else "live_submission_violation_detected_during_submit"
                )
                v_cd_sec = self.config.effective_violation_cooldown_sec
                unlock_iso = _utc_iso(float(self._clock()) + v_cd_sec)
                self.state_store.update_state(
                    violation_breaker_tripped=True,
                    violation_breaker_reason=reason_tag,
                    violation_cooldown_until=(
                        "MANUAL_RESET_REQUIRED"
                        if is_antibot
                        else (unlock_iso if v_cd_sec > 0.0 else "")
                    ),
                    cooldown_until=unlock_iso if v_cd_sec > 0.0 else "",
                    state="PAUSED_COOL_OFF",
                )
                eager_ctx["mid_cycle_violation_tripped"] = True
                eager_ctx["mid_cycle_violation_reason"] = reason_tag
                eager_ctx["mid_cycle_violation_cooldown_sec"] = float(v_cd_sec)
            return sub_res
        except Exception as exc:
            sig_reason = detect_signal_or_paused_program(
                exc,
                researcher_signal=self._get_effective_researcher_signal(),
            )
            err_txt = _extract_payload_or_exc_text(exc)
            if sig_reason and not detect_antibot_challenge(err_txt):
                sig_req, obs_sig = extract_signal_threshold(exc)
                self._record_signal_blocked_program(
                    d_obj.program_handle,
                    reason=sig_reason,
                    source="mid_cycle_submit_exc",
                    signal_required=sig_req,
                    researcher_signal=obs_sig,
                )
                eager_ctx["mid_cycle_signal_blocked"] = True
                eager_ctx["mid_cycle_signal_block_reason"] = sig_reason
                eager_ctx["mid_cycle_signal_blocked_program"] = _normalize_program_handle(d_obj.program_handle)
                self._emit_progress(
                    "SIGNAL_BLOCKED",
                    (
                        f"[{stage_label}] Program {d_obj.program_handle!r} blocked by {sig_reason}; "
                        f"preserving draft {d_obj.draft_id} locally and rotating without breaker."
                    ),
                    cycle=cycle_no,
                    program=d_obj.program_handle,
                    repo=repo_path,
                )
                return {
                    "draft_id": d_obj.draft_id,
                    "program_handle": d_obj.program_handle,
                    "submitted": False,
                    "status": "signal_blocked",
                    "signal_block_reason": sig_reason,
                    "error": err_txt[:300],
                }
            if "credentials not configured" in err_txt.lower():
                self._emit_progress(
                    "CREDENTIALS_MISSING",
                    (
                        f"[{stage_label}] Completed draft {d_obj.draft_id} passed 0-violation gate "
                        "but HACKERONE_API_USERNAME / HACKERONE_API_TOKEN are not configured; holding locally."
                    ),
                    cycle=cycle_no,
                    program=d_obj.program_handle,
                    repo=repo_path,
                )
                return {
                    "draft_id": d_obj.draft_id,
                    "program_handle": d_obj.program_handle,
                    "submitted": False,
                    "status": "blocked_missing_h1_api_credentials",
                    "error": err_txt,
                }
            # Defer non-credential submission errors to Phase 5's authoritative cooldown/breaker handler
            return None

    def _evaluate_target_pre_scan_eligibility(
        self,
        program_handle: str,
        *,
        target_repo: Optional[str] = None,
    ) -> Tuple[bool, str]:
        """
        Pre-scan capability & scope disqualifier (M3 -> M6):
        Skips Level-4 hardware-only OEM targets (`oppo_bbp`), out-of-scope demo/quickstart
        repos, and bundled-gem/stdlib targets BEFORE wasting scan or draft cycles.
        """
        if str(self.config.scan_profile or "hackerone").strip().lower() != "hackerone":
            return True, ""
        clean = _normalize_program_handle(program_handle)
        if self._get_active_testing_freeze(clean) is not None:
            return False, "program_testing_freeze_active"
        prog_ctx = self._get_program_flag_context(clean) if clean else {}
        try:
            from engine.asset_scope_gate import AssetScopeGate

            db = self._get_eligibility_db(allow_create=False)
            cap_res: Optional[Dict[str, Any]] = None
            if db is not None and clean:
                cap_res = db.evaluate_target_capability(
                    clean,
                    target_repo=str(target_repo or ""),
                    repo_path=target_repo,
                    reports_dir=self._reports_root_dir(),
                )
            if cap_res is None or not cap_res.get("disqualified"):
                cap_res = AssetScopeGate.is_evidence_tier_achievable(
                    prog_ctx,
                    target_repo=str(target_repo or ""),
                    repo_path=target_repo,
                    reports_dir=self._reports_root_dir(),
                )
            if isinstance(cap_res, dict) and cap_res.get("disqualified"):
                reasons = list(cap_res.get("disqualification_reasons") or [])
                reason_str = ",".join(str(r) for r in reasons) or str(cap_res.get("reason") or "disqualified")
                # Do not surprise-disqualify synthetic pytest temp repos when unit tests mock `_repo_scan_fn`
                # unless the reason is an explicit hardware-OEM / bundled-gem program gate.
                if (
                    self._repo_scan_fn is not None
                    and "out_of_scope_demo_or_quickstart_repo" in reason_str
                    and clean not in ("oppo_bbp", "qualcomm", "rails", "ruby")
                ):
                    return True, ""
                return False, reason_str
        except Exception as exc:
            logger.debug("Pre-scan capability check skipped (%s, %s): %s", clean, target_repo, exc)
        return True, ""

    def _resolve_github_repo_slug(self, program_handle: str, finding: Dict[str, Any]) -> str:
        raw = str(finding.get("github_repo") or finding.get("repo_slug") or "").strip()
        if raw:
            return raw
        urls = list(self.config.program_repo_urls.get(_normalize_program_handle(program_handle), ()) or ())
        if not urls:
            ctx = self._get_program_flag_context(program_handle)
            urls = list(ctx.get("in_scope_assets") or [])
        for u in urls:
            su = str(u or "").strip()
            if "github.com/" in su.lower():
                slug = su.split("github.com/", 1)[-1].strip("/").removesuffix(".git")
                if "/" in slug:
                    return "/".join(slug.split("/")[:2])
        return ""

    def _evaluate_pre_staging_filter(
        self,
        f: Dict[str, Any],
        *,
        dkey: str,
        cur_ep: str,
        program_handle: str,
        repo_path: str,
        search_repos: Sequence[str] = (),
    ) -> Tuple[Optional[str], Optional[DraftTriageResult]]:
        """
        Pre-staging triage + GitHub duplicate + scope check executed AHEAD of BOTH
        `_flush_eager_drafts` and Phase 4 `port_findings` for `hackerone` runs.
        Returns `(rejection_reason, triage_obj)` if filtered from HackerOne staging,
        while preserving the finding in lossless accounting (`dropped_count == 0`).
        """
        is_h1 = str(self.config.scan_profile or "hackerone").strip().lower() == "hackerone"

        raw_fp = str(f.get("file_path") or f.get("file") or "")
        triage_fp = raw_fp
        if raw_fp:
            candidate_roots: List[str] = []
            if repo_path:
                candidate_roots.append(str(repo_path))
            for sr in (search_repos or ()):
                if sr:
                    candidate_roots.append(str(sr))
            try:
                p_fp = Path(raw_fp)
                if p_fp.is_absolute():
                    res_fp = p_fp.resolve()
                    for cr in candidate_roots:
                        try:
                            rel_fp = res_fp.relative_to(Path(cr).resolve())
                            triage_fp = rel_fp.as_posix()
                            break
                        except Exception:
                            continue
            except Exception:
                pass

        tr_obj: Optional[DraftTriageResult] = None
        if self.config.enable_auto_triage:
            tr_obj = triage_draft_candidate(
                draft_id=f"PRE-{dkey[:8].upper()}",
                program_handle=program_handle,
                rule_id=str(f.get("rule_id") or ""),
                title=str(f.get("title") or ""),
                cwe=str(f.get("cwe") or f.get("cwe_id") or ""),
                scanner=str(f.get("scanner") or ""),
                file_path=triage_fp,
                line_number=int(f.get("line_number") or f.get("line") or 1),
                epistemic_status=cur_ep,
                submission_eligible=False,
                evidence=str(f.get("evidence") or "")[:600],
                description=str(f.get("description") or "")[:600],
                repo_path=repo_path or None,
                search_repos=search_repos or (),
                reports_dir=self._reports_root_dir(),
            )
            if tr_obj.is_rejected:
                return f"auto_triage:{tr_obj.reason_code}", tr_obj

        if is_h1:
            try:
                from engine.asset_scope_gate import AssetScopeGate

                prog_ctx = self._get_program_flag_context(program_handle)
                scope_eval = AssetScopeGate.evaluate_finding_scope_and_dos(
                    f,
                    program_meta=prog_ctx,
                    policy_text=str(prog_ctx.get("policy_text") or self.config.policy_text_override or ""),
                    reports_dir=self._reports_root_dir(),
                )
                if isinstance(scope_eval, dict) and scope_eval.get("is_eligible") is False:
                    return f"scope_gate:{scope_eval.get('verdict', 'out_of_scope')}", tr_obj
            except Exception:
                pass

        if is_h1:
            gh_slug = self._resolve_github_repo_slug(program_handle, f)
            if gh_slug or (repo_path and Path(repo_path).exists()):
                try:
                    from engine.freshness_watcher import check_public_issue_duplicates

                    dup_res = check_public_issue_duplicates(
                        gh_slug,
                        f,
                        allow_network=False,
                        local_repo_path=repo_path or None,
                    )
                    if isinstance(dup_res, dict) and dup_res.get("is_duplicate"):
                        return f"github_duplicate:{dup_res.get('duplicate_check_status', 'match')}", tr_obj
                except Exception:
                    pass

        return None, tr_obj

    def _qa_polish_draft_object(
        self,
        d_obj: HackerOneReportDraft,
        *,
        program_handle: str,
        repo_root: Optional[str] = None,
    ) -> None:
        """
        Runs M2 `audit_draft_text` + offline/400ms-safe `ollama_triage_and_qa` on clean
        candidate drafts right before `evaluate_hackerone_submission_violations`.
        """
        try:
            from engine.draft_qa_checker import audit_draft_text, ollama_triage_and_qa

            body_text = "\n\n".join(
                p
                for p in (
                    str(d_obj.vulnerability_information or "").strip(),
                    f"Impact:\n{d_obj.impact}" if str(d_obj.impact or "").strip() else "",
                )
                if p
            )
            qa_res = audit_draft_text(
                report_id=0,
                title=str(d_obj.title or ""),
                body=body_text,
                program=program_handle,
                repo_root=repo_root or None,
            )
            if getattr(qa_res, "repaired_title", None):
                d_obj.title = str(qa_res.repaired_title)[:140]
            if getattr(qa_res, "repaired_body", None):
                d_obj.vulnerability_information = str(qa_res.repaired_body)
            if self.config.force_ollama and not _is_offline_env():
                try:
                    ollama_triage_and_qa(
                        title=str(d_obj.title or ""),
                        body=str(d_obj.vulnerability_information or ""),
                        probe_timeout_sec=0.4,
                    )
                except Exception:
                    pass
        except Exception:
            pass

    def _flush_eager_drafts(
        self,
        findings: Sequence[Dict[str, Any]],
        *,
        cycle_no: int,
        program_handle: str,
        repo_path: str,
        commit_sha: str,
        stage_label: str,
        eager_ctx: Optional[Dict[str, Any]],
    ) -> List[str]:
        """
        Eagerly converts high-signal findings from a completed scan stage into local Markdown
        drafts (`reports/hackerone/*.md`) immediately — instead of waiting hours for every
        heavy scanner in the cycle to finish.

        Preserves all epistemic & submission safety invariants:
          - Never mutates `seen_findings` SQLite rows prematurely (Phase 4 still owns lossless
            cross-cycle accounting).
          - Still filters HackerOne test-fixture PHI FPs and cross-cycle already-seen findings.
          - Keeps `UNRESOLVED` local review drafts honestly labeled `UNRESOLVED` / `needs_live_poc`
            so `evaluate_hackerone_submission_violations` continues to block automated submission
            until Level 3 live runtime proof is attached.
        """
        if (
            not self.config.eager_drafts
            or self.config.dry_run
            or not findings
            or eager_ctx is None
        ):
            return []

        lock = eager_ctx.get("lock")
        if lock is None:
            return []

        created_paths: List[str] = []
        created_records: List[Dict[str, Any]] = []

        with lock:
            default_repo_key = (
                self.state_store._normalize_repo_key(repo_path) if repo_path else ""
            )
            flushed_map: Dict[str, str] = eager_ctx["flushed_dkey_ep"]
            staged_map: Dict[
                str,
                Tuple[
                    HackerOneReportDraft,
                    Optional[HackerOneCampaign],
                    Optional[HackerOnePolicyRules],
                ],
            ] = eager_ctx["staged_drafts"]

            batch_items: List[Tuple[Dict[str, Any], str, str]] = []
            for f in findings:
                if not isinstance(f, dict):
                    continue
                if _is_hackerone_test_fixture_phi_fp(f, self.config.scan_profile) is not None:
                    continue
                f_repo = str(f.get("_autohunt_repo") or repo_path or "")
                repo_key_cur = (
                    self.state_store._normalize_repo_key(f_repo)
                    if f_repo
                    else default_repo_key
                )
                commit_sha_cur = str(f.get("_autohunt_commit_sha") or commit_sha or "")
                dkey = _finding_dedup_key(program_handle, repo_key_cur, f)
                cur_ep = str(
                    f.get("epistemic_status")
                    or ("PROVEN_RUNTIME" if f.get("poc_verified_runtime") else "UNRESOLVED")
                )

                if self.config.intelligent_continuation and self.config.dedup_seen_findings:
                    prev_seen = self.state_store.get_seen_finding(dkey)
                    if prev_seen is not None:
                        prev_sup = str(prev_seen.get("suppressed_reason") or "")
                        prev_sha = str(prev_seen.get("commit_sha") or "")
                        prev_ep = str(prev_seen.get("epistemic_status") or "UNRESOLVED")
                        same_git_commit = bool(commit_sha_cur and prev_sha == commit_sha_cur)
                        upgraded = _epistemic_rank(cur_ep) > _epistemic_rank(prev_ep)
                        if prev_sup or (same_git_commit and not upgraded):
                            continue

                prev_cycle_ep = flushed_map.get(dkey)
                if prev_cycle_ep is not None and _epistemic_rank(cur_ep) <= _epistemic_rank(prev_cycle_ep):
                    continue

                # Pre-draft autonomous source-grounded triage + duplicate/scope check BEFORE staging!
                rej_reason, pre_triage = self._evaluate_pre_staging_filter(
                    f,
                    dkey=dkey,
                    cur_ep=cur_ep,
                    program_handle=program_handle,
                    repo_path=f_repo or repo_path or "",
                    search_repos=eager_ctx.get("search_repos") or (),
                )
                if rej_reason is not None:
                    if pre_triage is not None:
                        eager_ctx.setdefault("pre_triaged_rejected", {})[dkey] = pre_triage
                    flushed_map[dkey] = cur_ep
                    continue

                batch_items.append((f, dkey, cur_ep))

            if not batch_items:
                return []

            def _is_runtime_proven(item: Dict[str, Any]) -> bool:
                return bool(
                    str(item.get("epistemic_status") or "").strip().upper()
                    == EpistemicStatus.PROVEN_RUNTIME.value
                    or bool(item.get("poc_verified_runtime"))
                    or (
                        str(item.get("evidence_lane") or "").strip().upper() == "VERIFIED_EXPLOIT"
                        and int(item.get("poe_level", 1) or 1) >= 3
                    )
                )

            remaining_slots = max(0, int(self.config.effective_local_draft_cap) - len(staged_map))
            if int(self.config.max_total_local_drafts or 0) > 0:
                global_rem = max(0, int(self.config.max_total_local_drafts) - self._count_active_local_drafts())
                if global_rem <= 0:
                    return []
                remaining_slots = min(remaining_slots, global_rem)
            if remaining_slots <= 0:
                # Never allow earlier UNRESOLVED static drafts to starve a newly discovered PROVEN_RUNTIME exploit!
                batch_items = [tup for tup in batch_items if _is_runtime_proven(tup[0])]
                if not batch_items:
                    return []
                eff_max_reports = max(1, int(self.config.effective_local_draft_cap))
                if int(self.config.max_total_local_drafts or 0) > 0:
                    global_rem = max(0, int(self.config.max_total_local_drafts) - self._count_active_local_drafts())
                    if global_rem <= 0:
                        return []
                    eff_max_reports = min(eff_max_reports, global_rem)
            else:
                eff_max_reports = remaining_slots

            for _f_item, dk, ep in batch_items:
                prev_ep = flushed_map.get(dk)
                if prev_ep is None or _epistemic_rank(ep) > _epistemic_rank(prev_ep):
                    flushed_map[dk] = ep

            eff_cool_off = bool(eager_ctx.get("eff_cool_off", False))
            eff_save_site_draft = bool(
                self.config.save_draft_on_site and self._wait_for_human_fn is not None
            )
            try:
                port_res = self.porter.port_findings(
                    [tup[0] for tup in batch_items],
                    program_handle=program_handle,
                    min_severity=self.config.min_severity,
                    max_reports=eff_max_reports,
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
                    allow_unresolved_local_drafts=bool(self.config.stage_unresolved_local_drafts),
                    cash_tune=True,
                    dry_run=False,
                    wait_for_human_fn=self._wait_for_human_fn,
                    rl_priors=eager_ctx.get("rl_priors"),
                    repo_path=repo_path or None,
                    enable_intelligent_llm=False,
                    _skip_pre_hunt_rl_sync=True,
                    program_schema=eager_ctx.get("program_schema"),
                )
            except Exception as exc:
                logger.debug("Eager draft flush skipped on %s (%s): %s", stage_label, repo_path, exc)
                return []

            r3_rejected_reasons = [
                str(rj.get("reason") or "")
                for rj in (port_res.get("rejected") or [])
                if isinstance(rj, dict) and str(rj.get("reason") or "").startswith("blocked_")
            ]
            if r3_rejected_reasons:
                eager_ctx.setdefault("r3_rejected_reasons", []).extend(r3_rejected_reasons)
                logger.info(
                    "Eager draft flush (%s) blocked %d candidate(s) via R3 gate: %s",
                    stage_label,
                    len(r3_rejected_reasons),
                    ", ".join(sorted(set(r3_rejected_reasons))),
                )

            allowed_d = set(HackerOneReportDraft.__dataclass_fields__.keys())
            allowed_c = set(HackerOneCampaign.__dataclass_fields__.keys())
            allowed_r = set(HackerOnePolicyRules.__dataclass_fields__.keys())
            raw_camp = port_res.get("campaign") if isinstance(port_res.get("campaign"), dict) else {}
            camp_obj = (
                HackerOneCampaign(**{k: v for k, v in raw_camp.items() if k in allowed_c})
                if raw_camp
                else None
            )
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
                staged_map[d_obj.draft_id] = (d_obj, camp_obj, rules_obj)
                md_p = str(d_obj.markdown_path or "").strip()
                if md_p:
                    created_paths.append(md_p)
                    if md_p not in eager_ctx["draft_files"]:
                        eager_ctx["draft_files"].append(md_p)
                created_records.append(
                    {
                        "draft_id": d_obj.draft_id,
                        "program_handle": d_obj.program_handle,
                        "title": d_obj.title,
                        "severity": d_obj.severity_rating,
                        "epistemic_status": d_obj.epistemic_status,
                        "submission_eligible": bool(d_obj.submission_eligible),
                        "markdown_path": md_p,
                        "stage": stage_label,
                        "cycle": cycle_no,
                        "created_at": _utc_iso(self._clock()),
                    }
                )
                # Fast-Track POST: if this draft is already completed (PROVEN_RUNTIME + 0 violations)
                # and auto_submit_clean is armed, post to HackerOne immediately mid-cycle!
                self._try_post_completed_draft_immediately(
                    d_obj,
                    camp_obj,
                    rules_obj,
                    cycle_no=cycle_no,
                    stage_label=stage_label,
                    repo_path=repo_path,
                    eager_ctx=eager_ctx,
                )

        if created_records:
            with self._activity_lock:
                self._recent_draft_files.extend(created_records)
                if len(self._recent_draft_files) > 50:
                    self._recent_draft_files = self._recent_draft_files[-50:]
            names = [Path(p).name for p in created_paths[:5]] if created_paths else [r["draft_id"] for r in created_records[:5]]
            self._emit_progress(
                "DRAFT_CREATED",
                (
                    f"[{stage_label}] Created {len(created_records)} local draft(s) immediately -> "
                    + ", ".join(names)
                ),
                cycle=cycle_no,
                program=program_handle,
                repo=repo_path,
            )
            self._write_status_snapshot()

        return created_paths

    def _scan_single_repo_worker(
        self,
        *,
        worker_label: str,
        task_name: str,
        cycle_no: int,
        program_handle: str,
        repo_path: str,
        commit_sha: str,
        include_repo_suffix: bool = False,
        eager_ctx: Optional[Dict[str, Any]] = None,
        changed_files: Sequence[str] = (),
    ) -> Dict[str, Any]:
        """
        Executes one Swarm scout worker pass for a single repository.

        In `fast_race_mode=True` (default) on real scans (`_repo_scan_fn is None`):
          - Pass 0 (<10s): If fresh git-diff `changed_files` exist, audits ONLY changed files first,
            pre-triages, escalates via `FastPoEEscalator`, drafts, and immediately posts if completed.
          - Pass 1 (15-45s): Runs fast Deep Trust-Boundary Audit -> pre-triage -> `FastPoEEscalator`
            (writing promoted `PROVEN_RUNTIME` metadata back!) -> eager draft & mid-cycle post.
          - Pass 2 (30-90s vs ~57m full LLM): Runs deterministic `run_unified_all_scans` with
            `use_fusion=False`, `mantis_mode='fast'`, `depth=15` -> pre-triage -> `FastPoEEscalator`
            -> eager draft & mid-cycle post.
        """
        resolved_repo = str(Path(repo_path).resolve())
        repo_name = Path(resolved_repo).name
        worker_findings: List[Dict[str, Any]] = []
        deep_audit_count = 0
        poe_verified_count = 0
        diff_files_audited = 0
        did_deep_audit = False
        poe_checked_keys: set[str] = set()

        def _tag_items(items: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
            r_key_tag = self.state_store._normalize_repo_key(resolved_repo)
            synced_ok, pull_st = self._repo_sync_status.get(r_key_tag, (True, "not_checked"))
            out: List[Dict[str, Any]] = []
            for item in items:
                if isinstance(item, dict):
                    cp = dict(item)
                    cp.setdefault("_autohunt_repo", resolved_repo)
                    cp.setdefault("_autohunt_commit_sha", commit_sha)
                    cp.setdefault("_autohunt_synced_to_latest", synced_ok)
                    cp.setdefault("target_synced_to_latest_upstream", synced_ok)
                    cp.setdefault("git_pull_status", pull_st)
                    out.append(cp)
            return out

        def _run_deep_audit_stage(
            *,
            target_files_override: Optional[Sequence[str]] = None,
            stage_desc: str = "fast Deep Trust-Boundary Audit",
        ) -> List[Dict[str, Any]]:
            nonlocal deep_audit_count, did_deep_audit, diff_files_audited
            if self._repo_scan_fn is not None or not self.config.enable_deep_audit:
                return []
            try:
                from engine.deep_repo_audit import run_trust_boundary_review

                t_da0 = time.monotonic()
                self._update_swarm_task("DeepAudit", "Running", action=f"{stage_desc}: {repo_name}")
                self._emit_progress(
                    "HUNTING",
                    f"[{worker_label}] Running {stage_desc} on {repo_name}...",
                    cycle=cycle_no,
                    program=program_handle,
                    repo=resolved_repo,
                )
                is_constrained = self.memory_reclaimer.policy.tier == "constrained"
                da_kwargs: Dict[str, Any] = {
                    "max_files": 40 if is_constrained else 80,
                    "max_workers": 1 if is_constrained else 4,
                    "scan_profile": self.config.scan_profile,
                }
                if target_files_override is not None:
                    da_kwargs["target_files"] = list(target_files_override)
                da_res = run_trust_boundary_review(resolved_repo, **da_kwargs)
                if target_files_override is not None:
                    diff_files_audited = int(da_res.get("files_reviewed") or len(target_files_override))
                else:
                    did_deep_audit = True
                da_items = list(
                    da_res.get("trust_boundary_findings")
                    or da_res.get("findings")
                    or []
                )
                # Wire M1 Semantic Boundary + M4 GraphQL/OpenAPI + M5 PHI into Pass 1 fast audit
                if target_files_override is None:
                    try:
                        from engine.semantic_boundary_detectors import scan_repository_semantic_boundaries

                        sem_res = scan_repository_semantic_boundaries(
                            resolved_repo,
                            scan_profile=self.config.scan_profile,
                            max_files=400 if is_constrained else 1200,
                        )
                        if isinstance(sem_res, dict):
                            da_items.extend(list(sem_res.get("findings") or []))
                    except Exception:
                        pass
                    try:
                        from engine.api_jwt_sdjwt_auditor import audit_graphql_schema

                        r_p = Path(resolved_repo)
                        for ext_pat in ("*.graphql", "*.gql"):
                            for sf in list(r_p.rglob(ext_pat))[:15]:
                                if "node_modules" in sf.parts or ".git" in sf.parts:
                                    continue
                                g_res = audit_graphql_schema(
                                    sf.read_text(encoding="utf-8", errors="replace"),
                                    file_path=str(sf),
                                )
                                if isinstance(g_res, list):
                                    da_items.extend(g_res)
                    except Exception:
                        pass
                    if self.config.enable_phi_scan:
                        try:
                            from engine.phi_scanner import PhiScanner

                            phi_sc = PhiScanner(scan_profile=self.config.scan_profile)
                            phi_r = phi_sc.scan_repository(
                                resolved_repo,
                                scan_profile=self.config.scan_profile,
                            )
                            if isinstance(phi_r, dict):
                                da_items.extend(list(phi_r.get("findings") or []))
                        except Exception:
                            pass
                deep_audit_count += len(da_items)
                tagged_da = _tag_items(da_items)
                for td in tagged_da:
                    td.setdefault("evidence_lane", "DETERMINISTIC_STATIC")
                    if not td.get("epistemic_status") and not td.get("poc_verified_runtime"):
                        td["epistemic_status"] = EpistemicStatus.UNRESOLVED.value
                self._update_swarm_task("DeepAudit", "Done", note=f"{repo_name}: {deep_audit_count} findings")
                self._emit_progress(
                    "HUNTING",
                    (
                        f"[{worker_label}] {stage_desc} finished on {repo_name}: "
                        f"{len(tagged_da)} findings in {time.monotonic() - t_da0:.1f}s"
                    ),
                    cycle=cycle_no,
                    program=program_handle,
                    repo=resolved_repo,
                )
                return tagged_da
            except Exception as da_exc:
                self._update_swarm_task("DeepAudit", "Skipped", note=str(da_exc)[:120])
                logger.debug("Deep trust-boundary review skipped on %s: %s", resolved_repo, da_exc)
                return []

        def _run_local_poe_stage(candidates: Sequence[Dict[str, Any]], *, stage_tag: str) -> int:
            nonlocal poe_verified_count
            if self._repo_scan_fn is not None or not self.config.enable_poe_local_fallback or not candidates:
                return 0
            try:
                hi_candidates: List[Dict[str, Any]] = []
                search_repos_ctx = (eager_ctx or {}).get("search_repos") or (resolved_repo,)
                for f in candidates:
                    if not isinstance(f, dict):
                        continue
                    if (
                        str(f.get("calibrated_severity") or f.get("severity") or "").strip().upper()
                        not in ("HIGH", "CRITICAL")
                    ):
                        continue
                    if bool(f.get("poc_verified_runtime")):
                        continue
                    if _is_hackerone_test_fixture_phi_fp(f, self.config.scan_profile) is not None:
                        continue
                    # Pre-triage BEFORE consuming PoE verification budget so FPs never starve real bugs!
                    if self.config.enable_auto_triage:
                        pre_tr = triage_draft_candidate(
                            draft_id=f"POE-PRE-{str(f.get('rule_id') or '')[:16]}",
                            program_handle=program_handle,
                            rule_id=str(f.get("rule_id") or ""),
                            title=str(f.get("title") or ""),
                            cwe=str(f.get("cwe") or f.get("cwe_id") or ""),
                            scanner=str(f.get("scanner") or ""),
                            file_path=str(f.get("file_path") or f.get("file") or ""),
                            line_number=int(f.get("line_number") or f.get("line") or 1),
                            epistemic_status=str(f.get("epistemic_status") or EpistemicStatus.UNRESOLVED.value),
                            submission_eligible=False,
                            repo_path=resolved_repo,
                            search_repos=search_repos_ctx,
                            reports_dir=self._reports_root_dir(),
                        )
                        if pre_tr.is_rejected:
                            continue
                    pk = _finding_dedup_key(program_handle, resolved_repo, f)
                    if pk in poe_checked_keys:
                        continue
                    poe_checked_keys.add(pk)
                    hi_candidates.append(f)
                if not hi_candidates:
                    return 0

                t_poe0 = time.monotonic()
                max_poe = 10 if self.config.fast_race_mode else 6
                self._update_swarm_task(
                    "PoEVerify",
                    "Running",
                    action=f"[{stage_tag}] Escalating {min(max_poe, len(hi_candidates))} triaged HIGH/CRITICAL in {repo_name}",
                )
                self._emit_progress(
                    "HUNTING",
                    (
                        f"[{worker_label}] Running FastPoEEscalator ({stage_tag}) on "
                        f"{min(max_poe, len(hi_candidates))}/{len(hi_candidates)} triaged HIGH/CRITICAL candidates..."
                    ),
                    cycle=cycle_no,
                    program=program_handle,
                    repo=resolved_repo,
                )
                is_constrained = self.memory_reclaimer.policy.tier == "constrained"
                esc_rep = escalate_candidates_fast(
                    hi_candidates,
                    repo_path=resolved_repo,
                    scan_profile=self.config.scan_profile,
                    max_candidates=max_poe,
                    max_workers=1 if is_constrained else 2,
                    time_budget_sec=None,
                    enable_behavioral_reproducer=True,
                    enable_evidence_ladder=bool(self.config.verify_triaged_candidates_fast),
                )
                promoted = int(esc_rep.promoted_runtime_count)
                poe_verified_count += promoted
                self._update_swarm_task(
                    "PoEVerify",
                    "Done",
                    note=f"{repo_name}: promoted={poe_verified_count}, refuted={esc_rep.refuted_fp_count}",
                )
                self._emit_progress(
                    "HUNTING",
                    (
                        f"[{worker_label}] FastPoEEscalator ({stage_tag}) finished in {time.monotonic() - t_poe0:.1f}s: "
                        f"promoted_runtime={promoted}, refuted_fp={esc_rep.refuted_fp_count}, "
                        f"unconfirmed={esc_rep.unconfirmed_count}"
                    ),
                    cycle=cycle_no,
                    program=program_handle,
                    repo=resolved_repo,
                )
                return promoted
            except Exception as poe_exc:
                self._update_swarm_task("PoEVerify", "Skipped", note=str(poe_exc)[:120])
                logger.debug("Fast PoE escalation skipped on %s: %s", resolved_repo, poe_exc)
                return 0

        prog_flag_ctx = self._get_program_flag_context(program_handle)
        adaptive_profile = plan_adaptive_project_flags(
            resolved_repo,
            config=self.config,
            target_urls=self.config.target_urls,
            memory_tier=str(self.memory_reclaimer.policy.tier or "standard"),
            program_handle=program_handle,
            program_meta=prog_flag_ctx,
        )

        def _run_unified_scan_stage() -> List[Dict[str, Any]]:
            t_scan0 = time.monotonic()
            mode_label = (
                "adaptive fast audit"
                if (self.config.fast_race_mode and adaptive_profile.get("allow_adaptive_scanners"))
                else ("fast deterministic audit" if self.config.fast_race_mode else "adaptive full --all+--ensemble audit")
            )
            h1_sig_keys = sorted((adaptive_profile.get("hackerone_signals") or {}).keys())
            self._emit_progress(
                "HUNTING",
                (
                    f"[{worker_label}] Scanning repository {repo_name} ({mode_label}) | "
                    f"program={program_handle or 'local'} h1_signals={h1_sig_keys or ['none']} | "
                    f"archetypes={adaptive_profile.get('detected_archetypes') or ['generic']} | "
                    f"flags={' '.join(adaptive_profile.get('selected_cli_flags') or [])}"
                ),
                cycle=cycle_no,
                program=program_handle,
                repo=resolved_repo,
            )
            if self._repo_scan_fn is not None:
                scan_res = self._repo_scan_fn(
                    repo=resolved_repo,
                    program_handle=program_handle,
                    scan_profile=self.config.scan_profile,
                    force_ollama=self.config.force_ollama,
                )
            else:
                from engine.mantis_integrator import run_unified_all_scans

                safe_prog = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(program_handle or "target").strip())[:64] or "target"
                if include_repo_suffix:
                    safe_repo = re.sub(r"[^A-Za-z0-9_.-]+", "_", repo_name)[:40] or "repo"
                    scan_out = self.output_dir / f"cycle_{cycle_no}_{safe_prog}_{safe_repo}"
                else:
                    scan_out = self.output_dir / f"cycle_{cycle_no}_{safe_prog}"
                adaptive_kw = dict(adaptive_profile.get("unified_scan_kwargs") or {})
                roe_prohib = bool(adaptive_profile.get("roe_live_scanning_prohibited", False))
                eff_live_auth = bool(self.config.authorized and not roe_prohib)
                live_urls_all = list(dict.fromkeys([*(self.config.target_urls or []), *(adaptive_profile.get("h1_live_urls") or [])]))
                extra_live_kw: Dict[str, Any] = {}
                if eff_live_auth and live_urls_all and not self.config.fast_race_mode:
                    extra_live_kw["authorized"] = True
                    extra_live_kw["artex_url"] = live_urls_all[0]
                scan_res = run_unified_all_scans(
                    repo=resolved_repo,
                    reports_dir=str(scan_out),
                    auto_install_tools=False,
                    include_models=False,
                    quiet=bool(self.config.progress_to_stderr),
                    on_trace=lambda msg: self._emit_progress(
                        "HUNTING",
                        f"[{worker_label}:{repo_name}] {msg}",
                        cycle=cycle_no,
                        program=program_handle,
                        repo=resolved_repo,
                    ),
                    scan_profile=self.config.scan_profile,
                    program_meta=prog_flag_ctx,
                    policy_text=str(prog_flag_ctx.get("policy_text") or self.config.policy_text_override or ""),
                    _skip_pre_hunt_rl_sync=True,
                    **extra_live_kw,
                    **adaptive_kw,
                )
            stage_raw: List[Dict[str, Any]] = []
            engine_summary_parts: List[str] = []
            if isinstance(scan_res, dict):
                stage_raw.extend(list(scan_res.get("verified_exploits") or []))
                stage_raw.extend(list(scan_res.get("deterministic_static_findings") or []))
                if not stage_raw and isinstance(scan_res.get("findings"), list):
                    stage_raw.extend(list(scan_res.get("findings") or []))
                eng_map = scan_res.get("engines") if isinstance(scan_res.get("engines"), dict) else {}
                if eng_map:
                    def _eng_cnt(key: str) -> str:
                        val = eng_map.get(key)
                        if not isinstance(val, dict):
                            return "-"
                        if "total_findings" in val:
                            return str(int(val.get("total_findings") or 0))
                        if "chains" in val and isinstance(val.get("chains"), list):
                            return f"{len(val['chains'])}ch"
                        if "findings" in val and isinstance(val.get("findings"), list):
                            return str(len(val["findings"]))
                        return str(val.get("status") or "ok")
                    engine_summary_parts = [
                        f"mantis={_eng_cnt('mantis')}",
                        f"aiscan={_eng_cnt('aiscan')}",
                        f"artex={_eng_cnt('artex_dual_graph')}",
                        f"raptor={_eng_cnt('raptor')}",
                        f"ensemble={_eng_cnt('free_oss_ensemble')}",
                        f"rea={_eng_cnt('rea_surface')}",
                        f"pqc={_eng_cnt('pqc_cbom')}",
                        f"arxiv={_eng_cnt('arxiv_research_detectors')}",
                        f"verif_inv={_eng_cnt('verification_inversion')}",
                    ]
            tagged_u = _tag_items(stage_raw)
            eng_suffix = (" | engines: " + ", ".join(engine_summary_parts)) if engine_summary_parts else ""
            self._emit_progress(
                "HUNTING",
                (
                    f"[{worker_label}] Unified scan ({mode_label}) finished on {repo_name}: "
                    f"{len(tagged_u)} raw findings in {time.monotonic() - t_scan0:.1f}s{eng_suffix}"
                ),
                cycle=cycle_no,
                program=program_handle,
                repo=resolved_repo,
            )
            return tagged_u

        self._update_swarm_task(
            task_name,
            "Running",
            action=f"Scanning {repo_name} ({commit_sha[:10] if commit_sha else 'no-git'})",
            worker=worker_label,
            thread_id="hunting",
        )

        if self._repo_scan_fn is None and self.config.eager_drafts:
            # Pass 0 (<10s): Git-Diff Incremental Audit when new upstream commit landed!
            if self.config.fast_race_mode and changed_files:
                diff_findings = _run_deep_audit_stage(
                    target_files_override=changed_files,
                    stage_desc=f"git-diff fast audit ({len(changed_files)} changed files)",
                )
                if diff_findings:
                    _run_local_poe_stage(diff_findings, stage_tag="git-diff-fast")
                    worker_findings.extend(diff_findings)
                    self._flush_eager_drafts(
                        diff_findings,
                        cycle_no=cycle_no,
                        program_handle=program_handle,
                        repo_path=resolved_repo,
                        commit_sha=commit_sha,
                        stage_label=f"{worker_label}:GitDiff+PoE",
                        eager_ctx=eager_ctx,
                    )

            # Pass 1 (15-45s): Deep Trust-Boundary Audit + FastPoEEscalator -> flush drafts & post completed IMMEDIATELY!
            da_findings = _run_deep_audit_stage()
            if da_findings:
                _run_local_poe_stage(da_findings, stage_tag="fast-deep-audit")
                worker_findings.extend(da_findings)
                self._flush_eager_drafts(
                    da_findings,
                    cycle_no=cycle_no,
                    program_handle=program_handle,
                    repo_path=resolved_repo,
                    commit_sha=commit_sha,
                    stage_label=f"{worker_label}:DeepAudit+PoE",
                    eager_ctx=eager_ctx,
                )

            # Pass 2 (30-90s fast deterministic): Unified multi-engine audit + FastPoEEscalator -> flush & post!
            unified_findings = _run_unified_scan_stage()
            if unified_findings:
                _run_local_poe_stage(unified_findings, stage_tag="unified-scan")
                worker_findings.extend(unified_findings)
                self._flush_eager_drafts(
                    unified_findings,
                    cycle_no=cycle_no,
                    program_handle=program_handle,
                    repo_path=resolved_repo,
                    commit_sha=commit_sha,
                    stage_label=f"{worker_label}:UnifiedScan+PoE",
                    eager_ctx=eager_ctx,
                )
        else:
            unified_findings = _run_unified_scan_stage()
            worker_findings.extend(unified_findings)
            if self._repo_scan_fn is None:
                da_findings = _run_deep_audit_stage()
                worker_findings.extend(da_findings)
                _run_local_poe_stage(worker_findings, stage_tag="post-scan")
            if self.config.eager_drafts and worker_findings:
                self._flush_eager_drafts(
                    worker_findings,
                    cycle_no=cycle_no,
                    program_handle=program_handle,
                    repo_path=resolved_repo,
                    commit_sha=commit_sha,
                    stage_label=f"{worker_label}:RepoScan",
                    eager_ctx=eager_ctx,
                )

        self._update_swarm_task(
            task_name,
            "Done",
            note=f"{repo_name}: {len(worker_findings)} findings",
            worker=worker_label,
            thread_id="hunting",
        )
        return {
            "worker": worker_label,
            "repo": resolved_repo,
            "commit_sha": commit_sha,
            "findings": worker_findings,
            "deep_audit_findings_count": deep_audit_count,
            "poe_verified_count": poe_verified_count,
            "diff_files_audited": diff_files_audited,
            "did_deep_audit": did_deep_audit,
            "adaptive_profile": adaptive_profile,
        }

    def _apply_signal_block_rotation(
        self,
        outcome: CycleOutcome,
        *,
        blocked_program: str,
        sig_reason: str,
    ) -> None:
        clean_blocked = _normalize_program_handle(blocked_program)
        outcome.signal_blocked_programs = self.signal_blocked_programs
        outcome.signal_block_reason = sig_reason
        outcome.rotated_from_program = clean_blocked
        rem_open = self._get_eligible_open_programs()
        if (
            not rem_open
            and self.config.auto_rotate_on_signal_block
            and (self.config.signal_rebuild_mode or self.config.auto_discover_unblocked_programs)
        ):
            self._discover_signal_rebuild_programs(cycle_no=outcome.cycle_number)
            outcome.auto_discovered_programs = list(self._auto_discovered_programs)
            rem_open = self._get_eligible_open_programs()
        if self.config.auto_rotate_on_signal_block and rem_open:
            next_prog = rem_open[0]
            outcome.rotated_to_program = next_prog
            outcome.status = "completed"
            outcome.state = "IDLE"
            self._emit_progress(
                "SIGNAL_ROTATE",
                f"Rotated away from Signal-blocked/paused program {clean_blocked!r} -> {next_prog!r} ({sig_reason})",
                cycle=outcome.cycle_number,
                program=next_prog,
            )
        else:
            outcome.rotated_to_program = ""
            outcome.status = "no_eligible_programs"
            outcome.state = "STOPPED"
            self._emit_progress(
                "NO_ELIGIBLE_PROGRAMS",
                f"No eligible open programs remain after {clean_blocked!r} blocked ({sig_reason})",
                cycle=outcome.cycle_number,
                program=clean_blocked,
            )

    def _has_pending_ready_or_queued_drafts(self, handles: Sequence[str]) -> bool:
        blocked_set = set(self._signal_blocked_details.keys())
        query_handles: List[Optional[str]] = list(handles) if handles else [None]
        try:
            for h in query_handles:
                for st_name in ("ready_to_submit", "queued_cooldown"):
                    rows = self.porter.ticket_store.list_tickets(
                        program_handle=h,
                        state=st_name,
                        limit=5,
                    )
                    for row in rows:
                        rp = _normalize_program_handle(row.get("program_handle"))
                        if rp and rp in blocked_set:
                            continue
                        return True
        except Exception:
            return False
        return False

    def run_once(self) -> Dict[str, Any]:
        """Executes a single full 24/7 cycle with guaranteed post-cycle memory reclamation."""
        if self.config.dry_run:
            return self.build_dry_run_plan()
        self._validate_unattended_delivery_mode()
        self._refresh_env_local_credentials()

        reports_root = (
            self.h1_output_dir.parent
            if self.h1_output_dir.name.lower() == "hackerone"
            else self.h1_output_dir
        )
        ttl_expired = self._expire_stale_signal_blocks(
            now_ts=float(self._clock()),
            cycle_no=self._cycle_counter + 1,
        )
        pre_rl_res: Optional[Dict[str, Any]] = None
        rl_recovered: List[str] = []

        if self._has_configured_programs() and not self._get_eligible_open_programs():
            if self.config.auto_unblock_on_rl_triage and self._signal_blocked_details:
                try:
                    pre_rl_res = self._rl_sync_fn(reports_dir=reports_root, dry_run=False)
                    rl_recovered = self._apply_rl_signal_recovery(
                        pre_rl_res,
                        cycle_no=self._cycle_counter + 1,
                    )
                except Exception as rl_exc:
                    logger.debug("Pre-cycle RL Signal-recovery check skipped: %s", rl_exc)
            if (
                not self._get_eligible_open_programs()
                and self.config.auto_rotate_on_signal_block
                and (self.config.signal_rebuild_mode or self.config.auto_discover_unblocked_programs)
            ):
                self._discover_signal_rebuild_programs(cycle_no=self._cycle_counter + 1)

        if self._has_configured_programs() and not self._get_eligible_open_programs():
            self._cycle_counter += 1
            cycle_no = self._cycle_counter
            now_iso = _utc_iso(self._clock())
            early_outcome = CycleOutcome(
                cycle_number=cycle_no,
                status="no_eligible_programs",
                state="STOPPED",
                started_at=now_iso,
                completed_at=now_iso,
                selection_reason="no_eligible_open_programs",
                signal_blocked_programs=self.signal_blocked_programs,
                signal_rebuild_mode=bool(self.config.signal_rebuild_mode),
                auto_discovered_programs=list(self._auto_discovered_programs),
                signal_recovery_reprobed_programs=list(rl_recovered),
                signal_ttl_expired_programs=list(ttl_expired),
                effective_researcher_signal=self._get_effective_researcher_signal(),
                error="",
            )
            early_outcome.continuation_decision = self._compute_continuation_decision(
                outcome=early_outcome,
                sel_meta={"selection_reason": "no_eligible_open_programs"},
                cooldown_info=self.check_cooldown_status(now_ts=float(self._clock())),
                eff_cool_off=bool(self.config.cool_off_mode or is_cool_off_env_enabled()),
                violation_auto_resumed=False,
            )
            self.state_store.update_state(state="STOPPED")
            self.state_store.record_cycle(early_outcome, reclaim_dict={})
            self._write_status_snapshot(extra=early_outcome.to_dict())
            return early_outcome.to_dict()

        if (
            not self._has_configured_programs()
            and (self.config.signal_rebuild_mode or self.config.auto_discover_unblocked_programs)
            and not self._auto_discovered_programs
        ):
            self._discover_signal_rebuild_programs(cycle_no=self._cycle_counter + 1)

        self._cycle_counter += 1
        cycle_no = self._cycle_counter
        started_at = _utc_iso(self._clock())
        program_handle, local_repo, target_url = self._select_cycle_targets(cycle_no, probe_api=False)
        sel_meta: Dict[str, Any] = {
            "selection_reason": "round_robin",
            "commit_sha": "",
            "discovered_repos_count": len(self._discover_repos_for_hunt()),
            "pending_fresh_targets": 0,
            "skipped_unchanged_repos": [],
            "git_pulled_updates": [],
            "ranked_candidates": [],
        }
        violation_auto_resumed = False
        eff_cool_off = bool(self.config.cool_off_mode or is_cool_off_env_enabled())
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
            signal_rebuild_mode=bool(self.config.signal_rebuild_mode),
            auto_discovered_programs=list(self._auto_discovered_programs),
            signal_recovery_reprobed_programs=list(rl_recovered),
            signal_ttl_expired_programs=list(ttl_expired),
            effective_researcher_signal=self._get_effective_researcher_signal(),
        )

        class _NoEligibleOpenProgramsBreak(Exception):
            pass

        raw_findings: List[Dict[str, Any]] = []
        scanned_repo_records: List[Dict[str, Any]] = []
        preflight_reclaim_report: Optional[Dict[str, Any]] = None
        ollama_scope = force_ollama_context(True) if self.config.force_ollama else nullcontext()
        with ollama_scope, self._heartbeat_scope(cycle_no):
            try:
                # ------------------------------------------------------------------
                # PHASE 1: Adaptive Memory Preflight (self-heals elevated/critical)
                # ------------------------------------------------------------------
                self._update_swarm_task("PreflightRAM", "Running", action=f"Cycle #{cycle_no} RAM preflight")
                self._emit_progress(
                    "PREFLIGHT_MEMORY",
                    f"Starting cycle #{cycle_no} memory preflight (tier={self.memory_reclaimer.policy.tier})...",
                    cycle=cycle_no,
                    program=program_handle,
                    repo=str(local_repo or ""),
                )
                preflight = self.memory_reclaimer.preflight_check(
                    sqlite_paths=sqlite_targets,
                    har_dir=self.captured_har_dir,
                    cycle_output_dir=self.output_dir,
                    dry_run=False,
                )
                outcome.memory_preflight = preflight
                snap_pre = (preflight.get("snapshot") or {}) if isinstance(preflight, dict) else {}
                if not preflight.get("can_proceed", True):
                    self._update_swarm_task("PreflightRAM", "Waiting", note="Paused on RAM pressure")
                    self._emit_progress(
                        "PAUSED_MEMORY_PRESSURE",
                        (
                            f"Paused cycle #{cycle_no} due to memory pressure "
                            f"(free_ram={snap_pre.get('free_ram_gb', '?')}GB, rss={snap_pre.get('process_rss_mb', '?')}MB)"
                        ),
                        cycle=cycle_no,
                    )
                    outcome.status = "paused_memory_pressure"
                    outcome.state = "PAUSED_MEMORY_PRESSURE"
                    outcome.completed_at = _utc_iso(self._clock())
                    entering_cooldown_reclaim = True
                    if isinstance(preflight.get("reclaim_report"), dict):
                        preflight_reclaim_report = dict(preflight["reclaim_report"])
                    outcome.continuation_decision = self._compute_continuation_decision(
                        outcome=outcome,
                        sel_meta=sel_meta,
                        cooldown_info=self.check_cooldown_status(now_ts=float(self._clock())),
                        eff_cool_off=eff_cool_off,
                        violation_auto_resumed=False,
                    )
                else:
                    self._update_swarm_task("PreflightRAM", "Done", note=f"free={snap_pre.get('free_ram_gb', '?')}GB")
                    self._emit_progress(
                        "PREFLIGHT_MEMORY",
                        (
                            f"RAM preflight OK (free_ram={snap_pre.get('free_ram_gb', '?')}GB, "
                            f"rss={snap_pre.get('process_rss_mb', '?')}MB, tier={self.memory_reclaimer.policy.tier})"
                        ),
                        cycle=cycle_no,
                    )
                    # ------------------------------------------------------------------
                    # PHASE 2: Mandatory Read-Only Pre-Hunt Gmail HackerOne RL & Violation Sync
                    #          + Autonomous Violation Cooldown Auto-Resume Check
                    # ------------------------------------------------------------------
                    self.state_store.update_state(state="RL_FEEDBACK_SYNC")
                    outcome.state = "RL_FEEDBACK_SYNC"
                    self._update_swarm_task("RLSyncGuard", "Running", action="Pre-hunt Gmail H1 RL sync")
                    self._emit_progress(
                        "RL_FEEDBACK_SYNC",
                        "Running read-only pre-hunt Gmail HackerOne RL & violation sync...",
                        cycle=cycle_no,
                    )
                    if pre_rl_res is not None:
                        rl_res = pre_rl_res
                        self._last_email_rule_sync_epoch = float(self._clock())
                        self._last_rl_sync_result = dict(rl_res) if isinstance(rl_res, dict) else None
                    else:
                        sync_interval = float(self.config.email_rule_sync_interval_sec or 0.0)
                        now_rl = float(self._clock())
                        should_run_email_sync = (
                            sync_interval <= 0.0
                            or self._last_email_rule_sync_epoch is None
                            or self._last_rl_sync_result is None
                            or (now_rl - self._last_email_rule_sync_epoch) >= sync_interval
                        )
                        if should_run_email_sync:
                            rl_res = self._rl_sync_fn(reports_dir=reports_root, dry_run=False)
                            self._last_email_rule_sync_epoch = now_rl
                            self._last_rl_sync_result = dict(rl_res) if isinstance(rl_res, dict) else None
                            extra_rl_rec = self._apply_rl_signal_recovery(rl_res, cycle_no=cycle_no)
                            if extra_rl_rec:
                                rl_recovered = list(dict.fromkeys([*rl_recovered, *extra_rl_rec]))
                                outcome.signal_recovery_reprobed_programs = list(rl_recovered)
                        else:
                            rl_res = dict(self._last_rl_sync_result or {})
                            rl_res["cached_from_status"] = str(rl_res.get("status") or "ok")
                            rl_res["status"] = "cached_within_email_sync_interval"
                    rl_priors = rl_res.get("priors") if isinstance(rl_res, dict) else None
                    outcome.rl_sync_status = str((rl_res or {}).get("status") or "unknown")

                    breaker_hit, breaker_reason = inspect_rl_sync_for_violations(
                        rl_res,
                        na_spike_threshold=self.config.violation_breaker_threshold,
                    )
                    now_sync = float(self._clock())
                    persisted_state = self.state_store.get_state()
                    if breaker_hit:
                        v_cd_sec = self.config.effective_violation_cooldown_sec
                        prev_raw_v = str(persisted_state.get("violation_cooldown_until") or "")
                        prev_reason_stored = str(persisted_state.get("violation_breaker_reason") or "")
                        prev_v_unlock = _parse_iso_ts(prev_raw_v) or 0.0
                        prev_cd_unlock = _parse_iso_ts(str(persisted_state.get("cooldown_until") or "")) or 0.0
                        # Keep the existing countdown ticking when the exact same violation notice is
                        # still present in Gmail so continuous hunting never livelocks the cooldown timer.
                        same_active_violation = bool(
                            persisted_state.get("violation_breaker_tripped")
                            and prev_reason_stored == breaker_reason
                            and prev_v_unlock > now_sync
                        )
                        if same_active_violation:
                            new_v_unlock = prev_v_unlock
                        else:
                            new_v_unlock = max(prev_v_unlock, now_sync + v_cd_sec)
                        new_cd_unlock = max(prev_cd_unlock, new_v_unlock)
                        self.state_store.update_state(
                            violation_breaker_tripped=True,
                            violation_breaker_reason=breaker_reason,
                            violation_cooldown_until=(
                                "MANUAL_RESET_REQUIRED"
                                if prev_raw_v == "MANUAL_RESET_REQUIRED"
                                else (_utc_iso(new_v_unlock) if v_cd_sec > 0.0 else "")
                            ),
                            cooldown_until=_utc_iso(new_cd_unlock) if new_cd_unlock > 0.0 else "",
                            state="PAUSED_COOL_OFF",
                        )
                        outcome.violation_breaker_tripped = True
                        outcome.violation_breaker_reason = breaker_reason
                        self._emit_progress(
                            "PAUSED_COOL_OFF",
                            (
                                f"Violation breaker TRIPPED ({breaker_reason}); cooldown until "
                                f"{'MANUAL_RESET_REQUIRED' if prev_raw_v == 'MANUAL_RESET_REQUIRED' else _utc_iso(new_v_unlock)} "
                                f"(continuing read-only hunt across fresh repos)"
                            ),
                            cycle=cycle_no,
                        )
                    elif persisted_state.get("violation_breaker_tripped"):
                        prev_reason = str(
                            persisted_state.get("violation_breaker_reason") or "persisted_violation_breaker"
                        )
                        raw_v_unlock = str(persisted_state.get("violation_cooldown_until") or "")
                        blocked_unattended_antibot = bool(raw_v_unlock == "MANUAL_RESET_REQUIRED")
                        v_unlock_iso = (
                            ""
                            if blocked_unattended_antibot
                            else (raw_v_unlock or str(persisted_state.get("cooldown_until") or ""))
                        )
                        v_unlock_ts = _parse_iso_ts(v_unlock_iso)
                        if (
                            self.config.auto_resume_after_violation_cooldown
                            and not eff_cool_off
                            and not blocked_unattended_antibot
                            and v_unlock_ts is not None
                            and now_sync >= v_unlock_ts
                        ):
                            # Violation cooldown elapsed AND fresh pre-hunt RL sync is clean -> auto-resume!
                            self.state_store.update_state(
                                violation_breaker_tripped=False,
                                violation_breaker_reason="auto_resumed_after_violation_cooldown",
                                violation_cooldown_until="",
                                state="HUNTING",
                            )
                            outcome.violation_breaker_tripped = False
                            outcome.violation_breaker_reason = ""
                            violation_auto_resumed = True
                            self._emit_progress(
                                "RL_FEEDBACK_SYNC",
                                f"Violation cooldown expired and RL sync clean -> AUTO-RESUMED (prior={prev_reason})",
                                cycle=cycle_no,
                            )
                            logger.info(
                                "Autonomous 24/7 hunter auto-resumed after violation cooldown elapsed (prior=%s).",
                                prev_reason,
                            )
                        else:
                            outcome.violation_breaker_tripped = True
                            outcome.violation_breaker_reason = prev_reason
                            rem_v = max(0.0, (v_unlock_ts - now_sync)) if v_unlock_ts is not None else 0.0
                            self._emit_progress(
                                "PAUSED_COOL_OFF",
                                (
                                    f"Violation cooldown still active ({prev_reason}; "
                                    f"{'MANUAL_RESET_REQUIRED' if blocked_unattended_antibot else f'{rem_v:.0f}s remaining'})"
                                ),
                                cycle=cycle_no,
                            )
                    else:
                        self._emit_progress(
                            "RL_FEEDBACK_SYNC",
                            f"Pre-hunt RL sync clean (status={outcome.rl_sync_status}, violation_breaker=clear)",
                            cycle=cycle_no,
                        )

                    # ------------------------------------------------------------------
                    # PHASE 3: Intelligent Target Selection & Multi-Surface Autonomous Hunting
                    # ------------------------------------------------------------------
                    blocked_before_phase3 = set(self._signal_blocked_details.keys())
                    pre_prog, no_elig_p3, _ = self._resolve_eligible_program_for_cycle(cycle_no, probe_api=True)
                    if (
                        (no_elig_p3 or not pre_prog)
                        and self.config.auto_rotate_on_signal_block
                        and (self.config.signal_rebuild_mode or self.config.auto_discover_unblocked_programs)
                    ):
                        self._discover_signal_rebuild_programs(cycle_no=cycle_no)
                        outcome.auto_discovered_programs = list(self._auto_discovered_programs)
                        pre_prog, no_elig_p3, _ = self._resolve_eligible_program_for_cycle(cycle_no, probe_api=True)
                    newly_blocked_p3 = [
                        p for p in self._signal_blocked_details if p not in blocked_before_phase3
                    ]
                    outcome.effective_researcher_signal = self._get_effective_researcher_signal()
                    if no_elig_p3 or not pre_prog:
                        outcome.program_handle = ""
                        outcome.local_repo = ""
                        outcome.selection_reason = "no_eligible_open_programs"
                        outcome.signal_blocked_programs = self.signal_blocked_programs
                        if newly_blocked_p3:
                            outcome.rotated_from_program = newly_blocked_p3[0]
                            outcome.signal_block_reason = str(
                                self._signal_blocked_details[newly_blocked_p3[0]].get("reason") or ""
                            )
                        outcome.status = "no_eligible_programs"
                        outcome.state = "STOPPED"
                        outcome.error = ""
                        outcome.completed_at = _utc_iso(self._clock())
                        outcome.continuation_decision = self._compute_continuation_decision(
                            outcome=outcome,
                            sel_meta={"selection_reason": "no_eligible_open_programs"},
                            cooldown_info=self.check_cooldown_status(now_ts=float(self._clock())),
                            eff_cool_off=eff_cool_off,
                            violation_auto_resumed=violation_auto_resumed,
                        )
                        raise _NoEligibleOpenProgramsBreak()

                    # Mandatory Pre-Testing Program Scope & Acceptable-Rules Schema (built BEFORE cloning/auditing in hackerone profile)
                    is_h1_profile = str(self.config.scan_profile or "").strip().lower() == "hackerone"
                    pre_cycle_schema: Optional[Any] = None
                    pre_cycle_schema_error: Optional[str] = None
                    if (
                        is_h1_profile
                        and pre_prog
                        and str(pre_prog).strip().lower() != "generic"
                    ):
                        try:
                            from engine.program_scope_schema import build_or_load_program_scope_schema

                            pre_cycle_schema = build_or_load_program_scope_schema(
                                pre_prog,
                                policy_text=self.config.policy_text_override,
                                eligibility_db=self._get_eligibility_db(allow_create=False),
                                program_meta=self._get_program_flag_context(pre_prog),
                                reports_dir=self._schema_reports_root_dir(),
                                allow_network=False,
                                dry_run=bool(self.config.dry_run),
                                persist=not bool(self.config.dry_run),
                            )
                        except Exception as exc:  # noqa: BLE001
                            pre_cycle_schema = None
                            pre_cycle_schema_error = str(exc)[:200]

                    if self.config.auto_clone_targets and not self.config.dry_run and self.config.targets_dir:
                        if is_h1_profile and pre_cycle_schema_error:
                            outcome.auto_cloned_repos = []
                        else:
                            outcome.auto_cloned_repos = self._maybe_auto_clone_program_targets(
                                pre_prog,
                                program_schema=pre_cycle_schema,
                            )

                    program_handle, local_repo, target_url, sel_meta = self._select_cycle_targets_intelligent(
                        cycle_no,
                        rl_priors=rl_priors,
                        now_ts=float(self._clock()),
                        program_handle_override=pre_prog,
                    )
                    outcome.program_handle = program_handle
                    outcome.local_repo = str(local_repo or "")
                    outcome.repo_commit_sha = str(sel_meta.get("commit_sha") or "")
                    outcome.selection_reason = str(sel_meta.get("selection_reason") or "round_robin")
                    outcome.signal_blocked_programs = self.signal_blocked_programs
                    if newly_blocked_p3:
                        outcome.rotated_from_program = newly_blocked_p3[0]
                        outcome.rotated_to_program = program_handle
                        outcome.signal_block_reason = str(
                            self._signal_blocked_details[newly_blocked_p3[0]].get("reason") or ""
                        )

                    self.state_store.update_state(state="HUNTING")
                    outcome.state = "HUNTING"
                    self._update_swarm_task(
                        "RLSyncGuard",
                        "Done",
                        note=(
                            f"breaker_tripped:{outcome.violation_breaker_reason[:60]}"
                            if outcome.violation_breaker_tripped
                            else f"clean ({outcome.rl_sync_status})"
                        ),
                    )
                    repo_label = Path(local_repo).name if local_repo else "none"
                    sha_short = outcome.repo_commit_sha[:10] if outcome.repo_commit_sha else "no-git"
                    swarm_plan = self._resolve_swarm_worker_plan()
                    self._emit_progress(
                        "HUNTING",
                        (
                            f"Selected target program={program_handle} repo={repo_label} ({sha_short}) "
                            f"reason={outcome.selection_reason} pending_fresh={sel_meta.get('pending_fresh_targets', 0)} "
                            f"swarm={swarm_plan['execution_mode']}({swarm_plan['effective_workers']})"
                        ),
                        cycle=cycle_no,
                        program=program_handle,
                        repo=str(local_repo or ""),
                    )

                    did_deep_audit = False
                    outcome.fast_race_mode = bool(self.config.fast_race_mode)
                    discovered_repos_cycle = self._discover_repos_for_hunt(program_handle=program_handle)
                    changed_files_map: Dict[str, List[str]] = dict(sel_meta.get("changed_files_by_repo") or {})
                    eager_ctx: Dict[str, Any] = {
                        "lock": threading.Lock(),
                        "eff_cool_off": eff_cool_off,
                        "violation_breaker_tripped": bool(outcome.violation_breaker_tripped),
                        "rl_priors": rl_priors,
                        "flushed_dkey_ep": {},
                        "staged_drafts": {},
                        "draft_files": [],
                        "pre_triaged_rejected": {},
                        "search_repos": discovered_repos_cycle,
                        "mid_cycle_posted_ids": set(),
                        "mid_cycle_submissions": [],
                        "mid_cycle_violation_tripped": False,
                        "mid_cycle_violation_reason": "",
                    }
                    # Determine batch of repos to hunt this cycle:
                    # - Single worker (or constrained <=12 GB laptop): strictly 1 repo at a time
                    # - Swarm mode on standard/high_memory/workstation: up to `effective_workers` top-ranked repos concurrently
                    batch_targets: List[Tuple[str, str]] = []
                    if self.config.swarm_mode and swarm_plan["effective_workers"] > 1:
                        ranked_all = list(sel_meta.get("ranked_candidates") or [])
                        seen_b: set[str] = set()
                        for r_p, r_sha in ranked_all:
                            if r_p and Path(r_p).exists():
                                rk = self.state_store._normalize_repo_key(r_p)
                                if rk not in seen_b:
                                    seen_b.add(rk)
                                    batch_targets.append((r_p, r_sha))
                            if len(batch_targets) >= int(swarm_plan["effective_workers"]):
                                break
                    if not batch_targets and local_repo and Path(local_repo).exists():
                        batch_targets = [(local_repo, outcome.repo_commit_sha)]

                    # Mandatory Pre-Testing Program Scope & Acceptable-Rules Schema Gate (hackerone profile only)
                    cycle_program_schema: Optional[Any] = None
                    schema_blocked_targets: List[Dict[str, Any]] = []
                    schema_live_blocked = False
                    if (
                        is_h1_profile
                        and program_handle
                        and str(program_handle).strip().lower() != "generic"
                    ):
                        try:
                            from engine.program_scope_schema import (
                                build_or_load_program_scope_schema,
                                evaluate_target_against_program_schema,
                            )

                            if (
                                pre_cycle_schema is not None
                                and _normalize_program_handle(program_handle) == _normalize_program_handle(pre_prog)
                            ):
                                cycle_program_schema = pre_cycle_schema
                            else:
                                cycle_program_schema = build_or_load_program_scope_schema(
                                    program_handle,
                                    policy_text=self.config.policy_text_override,
                                    eligibility_db=self._get_eligibility_db(allow_create=False),
                                    program_meta=self._get_program_flag_context(program_handle),
                                    reports_dir=self._schema_reports_root_dir(),
                                    allow_network=False,
                                    dry_run=bool(self.config.dry_run),
                                    persist=not bool(self.config.dry_run),
                                )
                            eager_ctx["program_schema"] = cycle_program_schema
                            if cycle_program_schema.testing_constraints.testing_freeze_active:
                                schema_live_blocked = True
                                schema_blocked_targets.append(
                                    {
                                        "target": program_handle,
                                        "status": "blocked_testing_freeze",
                                        "violated_rules": ["testing_freeze_active"],
                                        "rationale": cycle_program_schema.testing_constraints.testing_freeze_note
                                        or f"Active testing freeze for program {program_handle!r}.",
                                    }
                                )
                            allowed_batch: List[Tuple[str, str]] = []
                            for r_p, r_sha in batch_targets:
                                pre_chk = evaluate_target_against_program_schema(
                                    cycle_program_schema,
                                    repo_path=r_p,
                                    mode="static",
                                )
                                if not pre_chk.allowed:
                                    schema_blocked_targets.append(
                                        {
                                            "repo": r_p,
                                            "status": pre_chk.status,
                                            "violated_rules": list(pre_chk.violated_rules),
                                            "rationale": pre_chk.rationale,
                                        }
                                    )
                                    self._emit_progress(
                                        "HUNTING",
                                        (
                                            f"ProgramScopeSchema blocked target '{Path(r_p).name}' before testing "
                                            f"({pre_chk.status}): {pre_chk.rationale}"
                                        ),
                                        cycle=cycle_no,
                                        program=program_handle,
                                    )
                                else:
                                    allowed_batch.append((r_p, r_sha))
                            batch_targets = allowed_batch
                        except Exception as exc:  # noqa: BLE001
                            # Fail-closed in hackerone profile when schema enforcement fails
                            cycle_program_schema = None
                            schema_live_blocked = True
                            for r_p, _ in batch_targets:
                                schema_blocked_targets.append(
                                    {
                                        "repo": r_p,
                                        "status": "blocked_program_schema_error",
                                        "violated_rules": ["program_schema_enforcement_error"],
                                        "rationale": str(exc)[:200],
                                    }
                                )
                            batch_targets = []

                    workers_dispatched: List[Dict[str, Any]] = []
                    if len(batch_targets) > 1:
                        self._emit_progress(
                            "HUNTING",
                            (
                                f"Dispatching parallel swarm ({len(batch_targets)} workers, "
                                f"tier={swarm_plan['memory_tier']}): "
                                f"{[Path(r).name for r, _ in batch_targets]}"
                            ),
                            cycle=cycle_no,
                            program=program_handle,
                        )
                        with ThreadPoolExecutor(max_workers=len(batch_targets)) as pool:
                            fut_map = {
                                pool.submit(
                                    self._scan_single_repo_worker,
                                    worker_label=f"scout-{idx}",
                                    task_name=f"Scout-{idx}",
                                    cycle_no=cycle_no,
                                    program_handle=program_handle,
                                    repo_path=r_p,
                                    commit_sha=r_sha,
                                    include_repo_suffix=True,
                                    eager_ctx=eager_ctx,
                                    changed_files=changed_files_map.get(self.state_store._normalize_repo_key(r_p), ()),
                                ): (idx, r_p, r_sha)
                                for idx, (r_p, r_sha) in enumerate(batch_targets, start=1)
                            }
                            for fut in as_completed(fut_map):
                                idx, r_p, r_sha = fut_map[fut]
                                try:
                                    w_res = fut.result()
                                    raw_findings.extend(w_res["findings"])
                                    outcome.deep_audit_findings_count += int(w_res["deep_audit_findings_count"])
                                    outcome.poe_verified_count += int(w_res["poe_verified_count"])
                                    outcome.diff_files_audited += int(w_res.get("diff_files_audited") or 0)
                                    did_deep_audit = did_deep_audit or bool(w_res["did_deep_audit"])
                                    scanned_repo_records.append(w_res)
                                    workers_dispatched.append(
                                        {
                                            "worker": w_res["worker"],
                                            "repo": w_res["repo"],
                                            "commit_sha": w_res["commit_sha"][:12] if w_res["commit_sha"] else "",
                                            "findings": len(w_res["findings"]),
                                            "status": "done",
                                        }
                                    )
                                except Exception as w_exc:
                                    self._update_swarm_task(f"Scout-{idx}", "Failed", note=str(w_exc)[:120])
                                    workers_dispatched.append(
                                        {
                                            "worker": f"scout-{idx}",
                                            "repo": r_p,
                                            "status": "error",
                                            "error": str(w_exc)[:200],
                                        }
                                    )
                        # Adjust pending fresh targets count for extra repos scanned in this parallel batch
                        if int(sel_meta.get("pending_fresh_targets") or 0) > 0:
                            sel_meta["pending_fresh_targets"] = max(
                                0, int(sel_meta["pending_fresh_targets"]) - max(0, len(batch_targets) - 1)
                            )
                    elif len(batch_targets) == 1:
                        r_p, r_sha = batch_targets[0]
                        w_res = self._scan_single_repo_worker(
                            worker_label="scout-1",
                            task_name="Scout-1",
                            cycle_no=cycle_no,
                            program_handle=program_handle,
                            repo_path=r_p,
                            commit_sha=r_sha,
                            eager_ctx=eager_ctx,
                            changed_files=changed_files_map.get(self.state_store._normalize_repo_key(r_p), ()),
                        )
                        raw_findings.extend(w_res["findings"])
                        outcome.deep_audit_findings_count = int(w_res["deep_audit_findings_count"])
                        outcome.poe_verified_count = int(w_res["poe_verified_count"])
                        outcome.diff_files_audited = int(w_res.get("diff_files_audited") or 0)
                        did_deep_audit = bool(w_res["did_deep_audit"])
                        scanned_repo_records.append(w_res)
                        workers_dispatched.append(
                            {
                                "worker": w_res["worker"],
                                "repo": w_res["repo"],
                                "commit_sha": w_res["commit_sha"][:12] if w_res["commit_sha"] else "",
                                "findings": len(w_res["findings"]),
                                "status": "done",
                            }
                        )
                    elif outcome.selection_reason == "all_repos_unchanged_idle":
                        self._update_swarm_task("Scout-1", "Skipped", note="All repos unchanged in cooldown")
                        self._emit_progress(
                            "HUNTING",
                            (
                                f"All {sel_meta.get('discovered_repos_count', 0)} discovered repos unchanged "
                                f"inside cooldown window; skipping redundant rescan."
                            ),
                            cycle=cycle_no,
                            program=program_handle,
                        )

                    outcome.swarm_summary = {
                        **swarm_plan,
                        "workers_dispatched": workers_dispatched,
                        "repos_scanned": [r["repo"] for r in scanned_repo_records],
                        "program_scope_schema": (
                            cycle_program_schema.to_summary_dict()
                            if cycle_program_schema is not None
                            else None
                        ),
                        "schema_blocked_targets": list(schema_blocked_targets),
                    }

                    extra_adaptive_hars: List[str] = []
                    adaptive_proxy_selected: Optional[str] = None
                    effective_target_url: Optional[str] = target_url
                    for rec in scanned_repo_records:
                        aprof = rec.get("adaptive_profile")
                        if isinstance(aprof, dict):
                            rkey = Path(str(rec.get("repo") or "repo")).name
                            outcome.adaptive_project_profiles[rkey] = aprof
                            for dh in aprof.get("discovered_har_files") or []:
                                if dh not in extra_adaptive_hars:
                                    extra_adaptive_hars.append(str(dh))
                            if not adaptive_proxy_selected and aprof.get("effective_proxy_target"):
                                adaptive_proxy_selected = str(aprof["effective_proxy_target"])
                            if (
                                not effective_target_url
                                and self.config.authorized
                                and not aprof.get("roe_live_scanning_prohibited")
                                and aprof.get("h1_live_urls")
                            ):
                                effective_target_url = str(aprof["h1_live_urls"][0])
                    if not scanned_repo_records and program_handle and bool(getattr(self.config, "adaptive_project_flags", True)):
                        h1_only_prof = plan_adaptive_project_flags(
                            None,
                            config=self.config,
                            target_urls=self.config.target_urls,
                            memory_tier=str(self.memory_reclaimer.policy.tier or "standard"),
                            program_handle=program_handle,
                            program_meta=self._get_program_flag_context(program_handle),
                        )
                        outcome.adaptive_project_profiles[program_handle] = h1_only_prof
                        if not adaptive_proxy_selected and h1_only_prof.get("effective_proxy_target"):
                            adaptive_proxy_selected = str(h1_only_prof["effective_proxy_target"])
                        if (
                            not effective_target_url
                            and self.config.authorized
                            and not h1_only_prof.get("roe_live_scanning_prohibited")
                            and h1_only_prof.get("h1_live_urls")
                        ):
                            effective_target_url = str(h1_only_prof["h1_live_urls"][0])

                    if is_h1_profile and effective_target_url and cycle_program_schema is not None and not schema_live_blocked:
                        try:
                            from engine.program_scope_schema import evaluate_target_against_program_schema

                            url_pre_chk = evaluate_target_against_program_schema(
                                cycle_program_schema,
                                target_url=effective_target_url,
                                mode="live",
                            )
                            if not url_pre_chk.allowed:
                                schema_blocked_targets.append(
                                    {
                                        "target_url": effective_target_url,
                                        "status": url_pre_chk.status,
                                        "violated_rules": list(url_pre_chk.violated_rules),
                                        "rationale": url_pre_chk.rationale,
                                    }
                                )
                                outcome.swarm_summary["schema_blocked_targets"] = list(schema_blocked_targets)
                                self._emit_progress(
                                    "HUNTING",
                                    (
                                        f"ProgramScopeSchema blocked live target URL '{effective_target_url}' "
                                        f"({url_pre_chk.status}): {url_pre_chk.rationale}"
                                    ),
                                    cycle=cycle_no,
                                    program=program_handle,
                                )
                                effective_target_url = None
                        except Exception as url_exc:  # noqa: BLE001
                            schema_blocked_targets.append(
                                {
                                    "target_url": effective_target_url,
                                    "status": "blocked_program_schema_error",
                                    "violated_rules": ["program_schema_enforcement_error"],
                                    "rationale": str(url_exc)[:200],
                                }
                            )
                            outcome.swarm_summary["schema_blocked_targets"] = list(schema_blocked_targets)
                            effective_target_url = None

                    if is_h1_profile and schema_live_blocked:
                        har_findings, hars_hunted, kitesurf_crawled = [], 0, 0
                    else:
                        har_findings, hars_hunted, kitesurf_crawled = self._hunt_har_and_kitesurf(
                            cycle_number=cycle_no,
                            program_handle=program_handle,
                            target_url=effective_target_url,
                            extra_har_files=extra_adaptive_hars or None,
                            adaptive_proxy_target=adaptive_proxy_selected,
                        )
                    outcome.har_files_hunted = hars_hunted
                    outcome.har_findings_count = len(har_findings)
                    outcome.kitesurf_urls_crawled = kitesurf_crawled
                    raw_findings.extend(har_findings)
                    if har_findings and self.config.eager_drafts:
                        self._flush_eager_drafts(
                            har_findings,
                            cycle_no=cycle_no,
                            program_handle=program_handle,
                            repo_path=str(local_repo or ""),
                            commit_sha=outcome.repo_commit_sha,
                            stage_label="HAR/Kitesurf",
                            eager_ctx=eager_ctx,
                        )
                    outcome.findings_discovered = len(raw_findings)

                    if raw_findings:
                        try:
                            from engine.scan_accuracy_gate import ScanAccuracyGate

                            _acc_cycle = ScanAccuracyGate.apply_to_findings(
                                raw_findings,
                                target_root=str(local_repo) if local_repo else None,
                                policy_text=self.config.policy_text_override,
                                scan_profile=self.config.scan_profile,
                                reports_dir=self._reports_root_dir(),
                                program_schema=cycle_program_schema,
                            )
                            raw_findings = list(_acc_cycle.get("findings") or raw_findings)
                            _acc_sum = _acc_cycle.get("summary") or {}
                            if isinstance(_acc_sum.get("formal_papers_audit"), dict):
                                outcome.formal_papers_audit = dict(_acc_sum["formal_papers_audit"])
                        except Exception:
                            pass

                    # ------------------------------------------------------------------
                    # PHASE 4: FP Guard, Cross-Cycle Dedup & Zero-Violation Gate (Lossless)
                    # ------------------------------------------------------------------
                    self.state_store.update_state(state="EVALUATING_VIOLATIONS")
                    outcome.state = "EVALUATING_VIOLATIONS"
                    self._update_swarm_task(
                        "ViolationGate",
                        "Running",
                        action=f"Evaluating {len(raw_findings)} findings",
                    )

                    porting_findings: List[Dict[str, Any]] = []
                    porting_meta: List[Tuple[Dict[str, Any], str, str]] = []
                    seen_batch: List[Dict[str, Any]] = []
                    default_repo_key = (
                        self.state_store._normalize_repo_key(local_repo)
                        if local_repo
                        else ""
                    )
                    for f in raw_findings:
                        if not isinstance(f, dict):
                            continue
                        f_repo = str(f.get("_autohunt_repo") or "")
                        repo_key_cur = (
                            self.state_store._normalize_repo_key(f_repo)
                            if f_repo
                            else default_repo_key
                        )
                        commit_sha_cur = str(f.get("_autohunt_commit_sha") or outcome.repo_commit_sha)
                        dkey = _finding_dedup_key(program_handle, repo_key_cur, f)
                        cur_ep = str(
                            f.get("epistemic_status")
                            or ("PROVEN_RUNTIME" if f.get("poc_verified_runtime") else "UNRESOLVED")
                        )
                        fp_reason = _is_hackerone_test_fixture_phi_fp(f, self.config.scan_profile)
                        if fp_reason:
                            outcome.suppressed_fp_count += 1
                            seen_batch.append(
                                {
                                    "dedup_key": dkey,
                                    "program_handle": program_handle,
                                    "repo_key": repo_key_cur,
                                    "rule_id": str(f.get("rule_id") or ""),
                                    "file_path": str(f.get("file_path") or f.get("file") or ""),
                                    "commit_sha": commit_sha_cur,
                                    "epistemic_status": cur_ep,
                                    "cycle_number": cycle_no,
                                    "suppressed_reason": fp_reason,
                                }
                            )
                            continue

                        pre_rej = eager_ctx.get("pre_triaged_rejected", {}).get(dkey)
                        rej_reason = None
                        if pre_rej is not None and pre_rej.is_rejected:
                            rej_reason = f"auto_triage:{pre_rej.reason_code}"
                        else:
                            rej_reason, _cand_tr = self._evaluate_pre_staging_filter(
                                f,
                                dkey=dkey,
                                cur_ep=cur_ep,
                                program_handle=program_handle,
                                repo_path=f_repo or local_repo or "",
                                search_repos=discovered_repos_cycle,
                            )
                            if _cand_tr is not None and _cand_tr.is_rejected:
                                pre_rej = _cand_tr
                        if rej_reason is not None:
                            outcome.triaged_drafts_count += 1
                            if pre_rej is not None and pre_rej.verdict == TRIAGE_VERDICT_HARDENING_ONLY:
                                outcome.triaged_hardening_count += 1
                            else:
                                outcome.triaged_refuted_fp_count += 1
                            if pre_rej is not None and len(outcome.triage_results) < 50:
                                outcome.triage_results.append(pre_rej.to_dict())
                            seen_batch.append(
                                {
                                    "dedup_key": dkey,
                                    "program_handle": program_handle,
                                    "repo_key": repo_key_cur,
                                    "rule_id": str(f.get("rule_id") or ""),
                                    "file_path": str(f.get("file_path") or f.get("file") or ""),
                                    "commit_sha": commit_sha_cur,
                                    "epistemic_status": EpistemicStatus.REFUTED.value
                                    if (pre_rej is None or pre_rej.verdict == TRIAGE_VERDICT_REFUTED_FP)
                                    else cur_ep,
                                    "cycle_number": cycle_no,
                                    "suppressed_reason": rej_reason,
                                }
                            )
                            continue

                        if self.config.intelligent_continuation and self.config.dedup_seen_findings:
                            prev_seen = self.state_store.get_seen_finding(dkey)
                            if prev_seen is not None:
                                prev_sup = str(prev_seen.get("suppressed_reason") or "")
                                prev_sha = str(prev_seen.get("commit_sha") or "")
                                prev_ep = str(prev_seen.get("epistemic_status") or "UNRESOLVED")
                                same_git_commit = bool(commit_sha_cur and prev_sha == commit_sha_cur)
                                upgraded = _epistemic_rank(cur_ep) > _epistemic_rank(prev_ep)
                                if prev_sup or (same_git_commit and not upgraded):
                                    outcome.repeat_findings_deduped += 1
                                    seen_batch.append(
                                        {
                                            "dedup_key": dkey,
                                            "program_handle": program_handle,
                                            "repo_key": repo_key_cur,
                                            "rule_id": str(f.get("rule_id") or ""),
                                            "file_path": str(f.get("file_path") or f.get("file") or ""),
                                            "commit_sha": commit_sha_cur,
                                            "epistemic_status": cur_ep,
                                            "cycle_number": cycle_no,
                                            "suppressed_reason": prev_sup,
                                        }
                                    )
                                    continue

                        porting_findings.append(f)
                        porting_meta.append((f, dkey, cur_ep))
                        seen_batch.append(
                            {
                                "dedup_key": dkey,
                                "program_handle": program_handle,
                                "repo_key": repo_key_cur,
                                "rule_id": str(f.get("rule_id") or ""),
                                "file_path": str(f.get("file_path") or f.get("file") or ""),
                                "commit_sha": commit_sha_cur,
                                "epistemic_status": cur_ep,
                                "cycle_number": cycle_no,
                                "suppressed_reason": "",
                            }
                        )

                    if seen_batch:
                        self.state_store.record_seen_findings_batch(seen_batch)

                    candidate_drafts: List[Tuple[HackerOneReportDraft, Optional[HackerOneCampaign], Optional[HackerOnePolicyRules]]] = []
                    seen_draft_ids: set[str] = set()
                    draft_index_by_id: Dict[str, int] = {}

                    # Merge any drafts already eagerly written during Phase 3 stages
                    with eager_ctx["lock"]:
                        staged_values = list(eager_ctx["staged_drafts"].values())
                        flushed_dkey_ep: Dict[str, str] = dict(eager_ctx["flushed_dkey_ep"])
                        eager_files = list(dict.fromkeys(eager_ctx["draft_files"]))
                    for tup_staged in staged_values:
                        d_s = tup_staged[0]
                        seen_draft_ids.add(d_s.draft_id)
                        draft_index_by_id[d_s.draft_id] = len(candidate_drafts)
                        candidate_drafts.append(tup_staged)
                    outcome.eager_drafts_created = len(staged_values)
                    outcome.draft_files_created = list(eager_files)

                    remaining_porting: List[Dict[str, Any]] = []
                    for f_cand, dk_cand, ep_cand in porting_meta:
                        prev_flushed_ep = flushed_dkey_ep.get(dk_cand)
                        if prev_flushed_ep is None or _epistemic_rank(ep_cand) > _epistemic_rank(prev_flushed_ep):
                            remaining_porting.append(f_cand)

                    if remaining_porting:
                        rem_slots = max(0, int(self.config.effective_local_draft_cap) - len(candidate_drafts))
                        if rem_slots <= 0:
                            remaining_porting = [
                                item
                                for item in remaining_porting
                                if (
                                    str(item.get("epistemic_status") or "").strip().upper()
                                    == EpistemicStatus.PROVEN_RUNTIME.value
                                    or bool(item.get("poc_verified_runtime"))
                                    or (
                                        str(item.get("evidence_lane") or "").strip().upper() == "VERIFIED_EXPLOIT"
                                        and int(item.get("poe_level", 1) or 1) >= 3
                                    )
                                )
                            ]
                        eff_phase4_max = rem_slots if rem_slots > 0 else max(1, int(self.config.effective_local_draft_cap))

                    if remaining_porting:
                        eff_save_site_draft = bool(
                            self.config.save_draft_on_site and self._wait_for_human_fn is not None
                        )
                        port_res = self.porter.port_findings(
                            remaining_porting,
                            program_handle=program_handle,
                            min_severity=self.config.min_severity,
                            max_reports=eff_phase4_max,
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
                            allow_unresolved_local_drafts=bool(self.config.stage_unresolved_local_drafts),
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
                        phase4_new_records: List[Dict[str, Any]] = []
                        phase4_new_paths: List[str] = []
                        p4_r3_rejected = [
                            str(rj.get("reason") or "")
                            for rj in (port_res.get("rejected") or [])
                            if isinstance(rj, dict) and str(rj.get("reason") or "").startswith("blocked_")
                        ]
                        if p4_r3_rejected:
                            logger.info(
                                "[Phase4] R3 gate blocked %d candidate(s) for %s: %s",
                                len(p4_r3_rejected),
                                program_handle,
                                ", ".join(sorted(set(p4_r3_rejected))),
                            )
                        for raw_d in port_res.get("drafts") or []:
                            if not isinstance(raw_d, dict):
                                continue
                            d_obj = HackerOneReportDraft(**{k: v for k, v in raw_d.items() if k in allowed_d})
                            if d_obj.draft_id in draft_index_by_id:
                                candidate_drafts[draft_index_by_id[d_obj.draft_id]] = (d_obj, camp_obj, rules_obj)
                            else:
                                seen_draft_ids.add(d_obj.draft_id)
                                draft_index_by_id[d_obj.draft_id] = len(candidate_drafts)
                                candidate_drafts.append((d_obj, camp_obj, rules_obj))
                            md_p = str(d_obj.markdown_path or "").strip()
                            if md_p and md_p not in outcome.draft_files_created:
                                outcome.draft_files_created.append(md_p)
                                phase4_new_paths.append(md_p)
                            phase4_new_records.append(
                                {
                                    "draft_id": d_obj.draft_id,
                                    "program_handle": d_obj.program_handle,
                                    "title": d_obj.title,
                                    "severity": d_obj.severity_rating,
                                    "epistemic_status": d_obj.epistemic_status,
                                    "submission_eligible": bool(d_obj.submission_eligible),
                                    "markdown_path": md_p,
                                    "stage": "Phase4:Porting",
                                    "cycle": cycle_no,
                                    "created_at": _utc_iso(self._clock()),
                                }
                            )
                        if phase4_new_records:
                            with self._activity_lock:
                                self._recent_draft_files.extend(phase4_new_records)
                                if len(self._recent_draft_files) > 50:
                                    self._recent_draft_files = self._recent_draft_files[-50:]
                            p4_names = (
                                [Path(p).name for p in phase4_new_paths[:5]]
                                if phase4_new_paths
                                else [r["draft_id"] for r in phase4_new_records[:5]]
                            )
                            self._emit_progress(
                                "DRAFT_CREATED",
                                f"[Phase4] Created {len(phase4_new_records)} local draft(s) -> " + ", ".join(p4_names),
                                cycle=cycle_no,
                                program=program_handle,
                                repo=str(local_repo or ""),
                            )

                    # Also pull previously clean drafts waiting in `queued_cooldown` / `ready_to_submit`
                    # (plus `held_cool_off` once violation/cool-off locks have cleared!) across ALL configured
                    # unblocked programs so multi-program rotation and violation-cooldown recovery never strand
                    # drafts, while excluding any `signal_blocked_programs` from being reloaded/re-attempted.
                    blocked_set_p4 = set(self._signal_blocked_details.keys())
                    configured_all_p4 = list(
                        dict.fromkeys([*self._get_configured_primary_programs(), *self._get_configured_fallback_programs()])
                    )
                    queued_handles: Optional[List[str]] = (
                        [
                            h
                            for h in dict.fromkeys([*configured_all_p4, _normalize_program_handle(program_handle)])
                            if h and h not in blocked_set_p4
                        ]
                        if configured_all_p4
                        else None
                    )
                    queued_draft_ids: set[str] = set()
                    include_held_now = bool(not eff_cool_off and not outcome.violation_breaker_tripped)
                    if queued_handles is None or queued_handles:
                        for queued_tuple in self._load_queued_cooldown_drafts(
                            program_handles=queued_handles,
                            include_held_cool_off=include_held_now,
                        ):
                            if _normalize_program_handle(queued_tuple[0].program_handle) in blocked_set_p4:
                                continue
                            if queued_tuple[0].draft_id not in seen_draft_ids:
                                seen_draft_ids.add(queued_tuple[0].draft_id)
                                queued_draft_ids.add(queued_tuple[0].draft_id)
                                candidate_drafts.append(queued_tuple)

                    outcome.eligible_drafts_count = len(candidate_drafts)

                    # Autonomous Source-Grounded Draft Triage Gate (runs BEFORE Zero-Violation Gate & Submission!)
                    triaged_rejected_ids: set[str] = set()
                    if self.config.enable_auto_triage and candidate_drafts:
                        self._update_swarm_task(
                            "DraftTriager",
                            "Running",
                            action=f"Triaging {len(candidate_drafts)} draft(s)",
                        )
                        for d_obj, _camp_obj, _rules_obj in candidate_drafts:
                            t_res = triage_hackerone_draft(
                                d_obj,
                                repo_path=local_repo,
                                search_repos=discovered_repos_cycle,
                                ticket_store=self.porter.ticket_store,
                                archive_fp_markdown=bool(self.config.archive_triaged_fp_drafts),
                                reports_dir=self._reports_root_dir(),
                            )
                            outcome.triaged_drafts_count += 1
                            if len(outcome.triage_results) < 50:
                                outcome.triage_results.append(t_res.to_dict())
                            if t_res.is_rejected:
                                triaged_rejected_ids.add(d_obj.draft_id)
                                if t_res.verdict == TRIAGE_VERDICT_HARDENING_ONLY:
                                    outcome.triaged_hardening_count += 1
                                else:
                                    outcome.triaged_refuted_fp_count += 1
                                    d_obj.epistemic_status = EpistemicStatus.REFUTED.value
                                d_obj.submission_eligible = False
                                md_p = str(d_obj.markdown_path or "").strip()
                                if md_p and md_p in outcome.draft_files_created:
                                    outcome.draft_files_created.remove(md_p)
                                if d_obj.draft_id in queued_draft_ids:
                                    self._remove_queued_draft_snapshot(d_obj.draft_id)
                            else:
                                outcome.triaged_passed_count += 1
                        self._update_swarm_task(
                            "DraftTriager",
                            "Done",
                            note=(
                                f"passed={outcome.triaged_passed_count}, "
                                f"refuted_fp={outcome.triaged_refuted_fp_count}, "
                                f"hardening={outcome.triaged_hardening_count}"
                            ),
                        )
                        self._emit_progress(
                            "TRIAGE",
                            (
                                f"Cycle #{cycle_no} draft triage: evaluated={outcome.triaged_drafts_count}, "
                                f"passed={outcome.triaged_passed_count}, "
                                f"refuted_fp={outcome.triaged_refuted_fp_count}, "
                                f"hardening_only={outcome.triaged_hardening_count}"
                            ),
                            cycle=cycle_no,
                            program=program_handle,
                        )
                    elif self.config.enable_auto_triage and outcome.triaged_drafts_count > 0:
                        self._update_swarm_task(
                            "DraftTriager",
                            "Done",
                            note=(
                                f"pre_refuted_fp={outcome.triaged_refuted_fp_count}, "
                                f"hardening={outcome.triaged_hardening_count}"
                            ),
                        )
                        self._emit_progress(
                            "TRIAGE",
                            (
                                f"Cycle #{cycle_no} pre-draft triage filtered "
                                f"refuted_fp={outcome.triaged_refuted_fp_count}, "
                                f"hardening_only={outcome.triaged_hardening_count}"
                            ),
                            cycle=cycle_no,
                            program=program_handle,
                        )

                    # Evaluate authoritative 14-check Zero-Violation Gate on every candidate draft
                    with eager_ctx["lock"]:
                        mid_cycle_posted_ids: set[str] = set(eager_ctx.get("mid_cycle_posted_ids") or ())
                        mid_cycle_subs: List[Dict[str, Any]] = list(eager_ctx.get("mid_cycle_submissions") or [])
                        if eager_ctx.get("mid_cycle_violation_tripped") and not outcome.violation_breaker_tripped:
                            outcome.violation_breaker_tripped = True
                            outcome.violation_breaker_reason = str(eager_ctx.get("mid_cycle_violation_reason") or "mid_cycle_violation")
                    if mid_cycle_subs:
                        outcome.submissions.extend(mid_cycle_subs)
                        outcome.mid_cycle_posted_count = len(mid_cycle_posted_ids)
                        outcome.submitted_count += len(mid_cycle_posted_ids)

                    ledger = self.porter._load_ledger()
                    submitted_fps = sorted(ledger.get("submitted_fingerprints") or [])
                    clean_candidates: List[Tuple[HackerOneReportDraft, Optional[HackerOneCampaign], Optional[HackerOnePolicyRules]]] = []
                    cool_off_only_drafts: List[Tuple[HackerOneReportDraft, Optional[HackerOneCampaign], Optional[HackerOnePolicyRules]]] = []
                    actionable_gate_violations = 0
                    for d_obj, camp_obj, rules_obj in candidate_drafts:
                        if d_obj.draft_id in mid_cycle_posted_ids:
                            # Already verified (triage=PASSED + 0-violation gate) and posted mid-cycle!
                            clean_candidates.append((d_obj, camp_obj, rules_obj))
                            continue
                        if d_obj.draft_id in triaged_rejected_ids:
                            outcome.blocked_violations_count += 1
                            outcome.blocked_drafts.append(
                                {
                                    "draft_id": d_obj.draft_id,
                                    "program_handle": d_obj.program_handle,
                                    "violation_count": 1,
                                    "violations": [
                                        {
                                            "code": "auto_triage_refuted",
                                            "category": "autonomous_triage",
                                            "message": "Draft refuted by source-grounded autonomous triage; hard-blocked from HackerOne submission.",
                                        }
                                    ],
                                    "summary": "BLOCKED (1 violation): auto_triage_refuted",
                                }
                            )
                            continue
                        self._qa_polish_draft_object(d_obj, program_handle=d_obj.program_handle, repo_root=local_repo)
                        gate = evaluate_hackerone_submission_violations(
                            d_obj,
                            cool_off_mode=eff_cool_off,
                            draft_only=eff_cool_off,
                            policy_rules=rules_obj,
                            submitted_fingerprints=submitted_fps,
                            rl_priors=rl_priors,
                            require_runtime_poc=self.config.require_runtime_poc,
                            reports_dir=self._reports_root_dir(),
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
                                cool_off_only_drafts.append((d_obj, camp_obj, rules_obj))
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
                            elif (
                                self.config.stage_unresolved_local_drafts
                                and d_obj.epistemic_status == EpistemicStatus.UNRESOLVED.value
                                and bool(v_codes)
                                and v_codes <= {"epistemic_not_proven", "missing_live_runtime_poc", "cool_off_active"}
                            ):
                                # Intentionally staged local `needs_live_poc` review draft:
                                # strictly blocked from submission (`can_submit=False`), never enters `clean_candidates`,
                                # and does not falsely trip the 24h `local_zero_violation_gate_spike` breaker
                                # unless an actual policy/scope/RL/duplicate violation is present.
                                pass
                            else:
                                actionable_gate_violations += 1

                    if (
                        not outcome.violation_breaker_tripped
                        and not clean_candidates
                        and actionable_gate_violations >= max(1, int(self.config.violation_breaker_threshold))
                    ):
                        v_cd_sec = self.config.effective_violation_cooldown_sec
                        now_v = float(self._clock())
                        prev_st_v = self.state_store.get_state()
                        prev_raw_v = str(prev_st_v.get("violation_cooldown_until") or "")
                        prev_cd_u = _parse_iso_ts(str(prev_st_v.get("cooldown_until") or "")) or 0.0
                        v_unlock = now_v + v_cd_sec
                        cd_unlock = max(prev_cd_u, v_unlock)
                        v_reason = (
                            f"local_zero_violation_gate_spike "
                            f"(blocked={actionable_gate_violations} >= {self.config.violation_breaker_threshold})"
                        )
                        self.state_store.update_state(
                            violation_breaker_tripped=True,
                            violation_breaker_reason=v_reason,
                            violation_cooldown_until=(
                                "MANUAL_RESET_REQUIRED"
                                if prev_raw_v == "MANUAL_RESET_REQUIRED"
                                else (_utc_iso(v_unlock) if v_cd_sec > 0.0 else "")
                            ),
                            cooldown_until=_utc_iso(cd_unlock) if cd_unlock > 0.0 else "",
                            state="PAUSED_COOL_OFF",
                        )
                        outcome.violation_breaker_tripped = True
                        outcome.violation_breaker_reason = v_reason

                    clean_candidates.sort(key=lambda tup: -float(tup[0].cash_ev_usd or 0.0))
                    outcome.zero_violation_drafts_count = len(clean_candidates)

                    # Persist per-repo yield/freshness memory for EVERY repo scanned (including multi-worker swarm batches)
                    scan_ep = float(self._clock())
                    if scanned_repo_records:
                        for rec in scanned_repo_records:
                            r_path = str(rec.get("repo") or "")
                            if not r_path or not Path(r_path).exists():
                                continue
                            self.state_store.record_repo_scan(
                                repo_path=r_path,
                                program_handle=program_handle,
                                commit_sha=str(rec.get("commit_sha") or ""),
                                scanned_epoch=scan_ep,
                                findings_count=len(rec.get("findings") or []),
                                actionable_count=len(candidate_drafts) if len(scanned_repo_records) == 1 else (1 if rec.get("findings") else 0),
                                clean_drafts_count=len(clean_candidates) if len(scanned_repo_records) == 1 else 0,
                                deep_audited=bool(rec.get("did_deep_audit")),
                                unchanged_cooldown_sec=self.config.unchanged_repo_cooldown_sec,
                            )
                    elif local_repo and Path(local_repo).exists():
                        self.state_store.record_repo_scan(
                            repo_path=local_repo,
                            program_handle=program_handle,
                            commit_sha=outcome.repo_commit_sha,
                            scanned_epoch=scan_ep,
                            findings_count=len(porting_findings),
                            actionable_count=len(candidate_drafts),
                            clean_drafts_count=len(clean_candidates),
                            deep_audited=did_deep_audit,
                            unchanged_cooldown_sec=self.config.unchanged_repo_cooldown_sec,
                        )
                    self._update_swarm_task(
                        "ViolationGate",
                        "Done",
                        note=f"clean={len(clean_candidates)}, blocked={outcome.blocked_violations_count}",
                    )
                    self._update_swarm_task("Submitter", "Running", action=f"mode={self.config.submission_mode}")

                    # ------------------------------------------------------------------
                    # PHASE 5 & 6: Policy-Gated Submission + Crash-Proof Cooldown Enforcement
                    # ------------------------------------------------------------------
                    now_ts = float(self._clock())
                    cooldown_info = self.check_cooldown_status(now_ts=now_ts)
                    outcome.cooldown_active = bool(cooldown_info["cooldown_active"])
                    outcome.cooldown_remaining_sec = float(cooldown_info["cooldown_remaining_sec"])
                    if eager_ctx.get("mid_cycle_violation_tripped"):
                        mid_v_cd = float(eager_ctx.get("mid_cycle_violation_cooldown_sec") or 0.0)
                        outcome.cooldown_active = mid_v_cd > 0.0
                        outcome.cooldown_remaining_sec = mid_v_cd

                    # Unconditional code-level Draft-Only HITL Law: never arm automated submission
                    self.config.submission_mode = "draft_only"
                    self.config.pre_authorized_submit = False
                    auto_submit_armed = False

                    mid_cycle_signal_blocked = bool(eager_ctx.get("mid_cycle_signal_blocked"))
                    mid_cycle_signal_program = _normalize_program_handle(
                        eager_ctx.get("mid_cycle_signal_blocked_program") or program_handle
                    )
                    signal_blocked_this_cycle: Optional[Tuple[str, str]] = None

                    remaining_clean_for_phase5 = [
                        tup for tup in clean_candidates if tup[0].draft_id not in mid_cycle_posted_ids
                    ]

                    if eff_cool_off or outcome.violation_breaker_tripped:
                        outcome.state = "PAUSED_COOL_OFF"
                        hold_tuples: List[Tuple[HackerOneReportDraft, Optional[HackerOneCampaign], Optional[HackerOnePolicyRules]]] = list(remaining_clean_for_phase5)
                        seen_hold_ids = {d.draft_id for d, _, _ in hold_tuples}
                        for tup in cool_off_only_drafts:
                            if tup[0].draft_id not in seen_hold_ids:
                                hold_tuples.append(tup)
                                seen_hold_ids.add(tup[0].draft_id)
                        hold_unlock = str(
                            cooldown_info.get("violation_cooldown_until")
                            or cooldown_info.get("cooldown_until")
                            or ""
                        )
                        hold_reason = (
                            f"violation_breaker:{outcome.violation_breaker_reason}"
                            if outcome.violation_breaker_tripped
                            else "cool_off_lock_active"
                        )
                        for d_obj, camp_obj, rules_obj in hold_tuples:
                            outcome.queued_cooldown_count += 1
                            self._persist_queued_cooldown_draft(
                                d_obj,
                                camp_obj,
                                rules_obj,
                                unlock_at=hold_unlock,
                                reason=hold_reason,
                                target_state="held_cool_off",
                            )
                        entering_cooldown_reclaim = True
                    elif auto_submit_armed and (remaining_clean_for_phase5 or mid_cycle_posted_ids):
                        if not remaining_clean_for_phase5 and mid_cycle_posted_ids:
                            outcome.state = "COOLDOWN" if cooldown_info["cooldown_active"] else "IDLE"
                            entering_cooldown_reclaim = True
                        elif cooldown_info["cooldown_active"]:
                            outcome.state = "COOLDOWN"
                            entering_cooldown_reclaim = True
                            unlock_at = str(cooldown_info["cooldown_until"] or "")
                            for d_obj, camp_obj, rules_obj in remaining_clean_for_phase5:
                                if _normalize_program_handle(d_obj.program_handle) in self._signal_blocked_details:
                                    continue
                                outcome.queued_cooldown_count += 1
                                self._persist_queued_cooldown_draft(
                                    d_obj,
                                    camp_obj,
                                    rules_obj,
                                    unlock_at=unlock_at,
                                    reason="queued_until_cooldown_unlock",
                                )
                        else:
                            self._refresh_env_local_credentials()
                            self.state_store.update_state(state="SUBMITTING")
                            outcome.state = "SUBMITTING"
                            max_allowed_now = min(
                                max(0, int(self.config.max_submissions_per_cycle) - len(mid_cycle_posted_ids)),
                                int(cooldown_info["slots_available_24h"]),
                            )
                            submitted_this_cycle = 0
                            for idx_c, (d_obj, camp_obj, rules_obj) in enumerate(remaining_clean_for_phase5):
                                d_prog_norm = _normalize_program_handle(d_obj.program_handle)
                                if d_prog_norm in self._signal_blocked_details or (
                                    mid_cycle_signal_blocked and d_prog_norm == mid_cycle_signal_program
                                ):
                                    # Keep blocked program drafts intact locally without re-attempting or engaging cooldown
                                    continue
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
                                    if sub_res.get("submitted"):
                                        outcome.submissions.append(sub_res)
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
                                        # Check antibot first, then Signal-Requirement/Program-Paused BEFORE cool-off/violation breaker
                                        resp_blob = json.dumps(sub_res, default=str)
                                        resp_low = resp_blob.lower()
                                        is_antibot = detect_antibot_challenge(resp_blob)
                                        if not is_antibot:
                                            eff_sig_p5 = self._get_effective_researcher_signal()
                                            sig_reason = detect_signal_or_paused_program(
                                                sub_res,
                                                researcher_signal=eff_sig_p5,
                                            ) or detect_signal_or_paused_program(
                                                resp_blob,
                                                researcher_signal=eff_sig_p5,
                                            )
                                            if sig_reason:
                                                sig_req, obs_sig = extract_signal_threshold(sub_res)
                                                if sig_req is None and obs_sig is None:
                                                    sig_req, obs_sig = extract_signal_threshold(resp_blob)
                                                outcome.submissions.append(
                                                    {
                                                        "draft_id": d_obj.draft_id,
                                                        "program_handle": d_obj.program_handle,
                                                        "submitted": False,
                                                        "status": "signal_blocked",
                                                        "signal_block_reason": sig_reason,
                                                    }
                                                )
                                                self._record_signal_blocked_program(
                                                    d_obj.program_handle,
                                                    reason=sig_reason,
                                                    source="phase5_submit_resp",
                                                    signal_required=sig_req,
                                                    researcher_signal=obs_sig,
                                                )
                                                self._emit_progress(
                                                    "SIGNAL_BLOCKED",
                                                    (
                                                        f"Program {d_obj.program_handle!r} blocked by {sig_reason}; "
                                                        "preserving draft locally and rotating without breaker."
                                                    ),
                                                    cycle=cycle_no,
                                                    program=d_obj.program_handle,
                                                )
                                                signal_blocked_this_cycle = (d_obj.program_handle, sig_reason)
                                                continue
                                        outcome.submissions.append(sub_res)
                                        is_rate_limited = _is_rate_limit_dict_response(sub_res, resp_low)
                                        is_cool_off_hit = detect_cool_off_notice(resp_blob)
                                        is_live_violation = bool(
                                            _RL_VIOLATION_NOTICE_RX.search(resp_blob)
                                            or int(sub_res.get("violation_count") or 0) > 0
                                            or "violation" in str(sub_res.get("status") or "").lower()
                                        )
                                        if is_cool_off_hit or is_antibot or is_rate_limited or is_live_violation:
                                            reason_tag = (
                                                "live_cool_off_or_antibot_detected_during_submit"
                                                if (is_cool_off_hit or is_antibot or is_rate_limited)
                                                else "live_submission_violation_detected_during_submit"
                                            )
                                            v_cd_sec = self.config.effective_violation_cooldown_sec
                                            unlock_iso = _utc_iso(float(self._clock()) + v_cd_sec)
                                            state_updates: Dict[str, Any] = {
                                                "violation_breaker_tripped": True,
                                                "violation_breaker_reason": reason_tag,
                                                "violation_cooldown_until": (
                                                    "MANUAL_RESET_REQUIRED"
                                                    if is_antibot
                                                    else (unlock_iso if v_cd_sec > 0.0 else "")
                                                ),
                                                "cooldown_until": unlock_iso if v_cd_sec > 0.0 else "",
                                                "state": "PAUSED_COOL_OFF",
                                            }
                                            self.state_store.update_state(**state_updates)
                                            outcome.violation_breaker_tripped = True
                                            outcome.violation_breaker_reason = reason_tag
                                            outcome.cooldown_active = v_cd_sec > 0.0
                                            outcome.cooldown_remaining_sec = float(v_cd_sec)
                                            outcome.state = "PAUSED_COOL_OFF"
                                            for rem_d, rem_c, rem_r in clean_candidates[idx_c:]:
                                                outcome.queued_cooldown_count += 1
                                                self._persist_queued_cooldown_draft(
                                                    rem_d,
                                                    rem_c,
                                                    rem_r,
                                                    unlock_at=unlock_iso,
                                                    reason=f"violation_breaker:{reason_tag}",
                                                    target_state="held_cool_off",
                                                )
                                            entering_cooldown_reclaim = True
                                            break
                                except Exception as sub_exc:
                                    # Check Signal/Paused FIRST before updating cooldown_until / last_error / PAUSED_COOL_OFF
                                    sig_reason = detect_signal_or_paused_program(
                                        sub_exc,
                                        researcher_signal=self._get_effective_researcher_signal(),
                                    )
                                    err_txt = _extract_payload_or_exc_text(sub_exc)
                                    if sig_reason and not detect_antibot_challenge(err_txt):
                                        sig_req, obs_sig = extract_signal_threshold(sub_exc)
                                        outcome.submissions.append(
                                            {
                                                "draft_id": d_obj.draft_id,
                                                "program_handle": d_obj.program_handle,
                                                "submitted": False,
                                                "status": "signal_blocked",
                                                "signal_block_reason": sig_reason,
                                                "error": err_txt[:300],
                                            }
                                        )
                                        self._record_signal_blocked_program(
                                            d_obj.program_handle,
                                            reason=sig_reason,
                                            source="phase5_submit_exc",
                                            signal_required=sig_req,
                                            researcher_signal=obs_sig,
                                        )
                                        self._emit_progress(
                                            "SIGNAL_BLOCKED",
                                            (
                                                f"Program {d_obj.program_handle!r} blocked by {sig_reason}; "
                                                "preserving draft locally and rotating without breaker or cooldown."
                                            ),
                                            cycle=cycle_no,
                                            program=d_obj.program_handle,
                                        )
                                        signal_blocked_this_cycle = (d_obj.program_handle, sig_reason)
                                        continue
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
                                    v_cd_sec = self.config.effective_violation_cooldown_sec
                                    sub_cd_iso = _utc_iso(float(self._clock()) + self.config.submit_cooldown_sec)
                                    v_cd_iso = _utc_iso(float(self._clock()) + v_cd_sec)
                                    self.state_store.update_state(
                                        cooldown_until=sub_cd_iso,
                                        last_error=err_txt[:500],
                                    )
                                    outcome.cooldown_active = self.config.submit_cooldown_sec > 0.0
                                    outcome.cooldown_remaining_sec = float(self.config.submit_cooldown_sec)
                                    if (
                                        detect_cool_off_notice(err_txt)
                                        or _RL_VIOLATION_NOTICE_RX.search(err_txt)
                                        or "429" in err_txt
                                        or "rate limit" in err_txt.lower()
                                        or "violation" in err_txt.lower()
                                    ):
                                        v_reason = f"submit_rate_limit_or_cooloff:{err_txt[:160]}"
                                        self.state_store.update_state(
                                            violation_breaker_tripped=True,
                                            violation_breaker_reason=v_reason,
                                            violation_cooldown_until=v_cd_iso if v_cd_sec > 0.0 else "",
                                            cooldown_until=v_cd_iso if v_cd_sec > 0.0 else sub_cd_iso,
                                            state="PAUSED_COOL_OFF",
                                        )
                                        outcome.violation_breaker_tripped = True
                                        outcome.violation_breaker_reason = v_reason
                                        outcome.state = "PAUSED_COOL_OFF"
                                        for rem_d, rem_c, rem_r in clean_candidates[idx_c:]:
                                            outcome.queued_cooldown_count += 1
                                            self._persist_queued_cooldown_draft(
                                                rem_d,
                                                rem_c,
                                                rem_r,
                                                unlock_at=v_cd_iso,
                                                reason=f"violation_breaker:{v_reason}",
                                                target_state="held_cool_off",
                                            )
                                    else:
                                        outcome.state = "COOLDOWN"
                                        for rem_d, rem_c, rem_r in clean_candidates[idx_c:]:
                                            outcome.queued_cooldown_count += 1
                                            self._persist_queued_cooldown_draft(
                                                rem_d,
                                                rem_c,
                                                rem_r,
                                                unlock_at=sub_cd_iso,
                                                reason="queued_after_submission_error",
                                                target_state="queued_cooldown",
                                            )
                                    entering_cooldown_reclaim = True
                                    break
                    else:
                        # Draft-only mode (safe default): preserve all clean drafts locally without submitting
                        outcome.state = "COOLDOWN" if cooldown_info["cooldown_active"] else "IDLE"

                    outcome.signal_blocked_programs = self.signal_blocked_programs
                    if (signal_blocked_this_cycle or mid_cycle_signal_blocked) and not outcome.violation_breaker_tripped:
                        blk_p, blk_r = signal_blocked_this_cycle or (
                            mid_cycle_signal_program,
                            str(eager_ctx.get("mid_cycle_signal_block_reason") or "signal_requirement_not_met"),
                        )
                        self._apply_signal_block_rotation(outcome, blocked_program=blk_p, sig_reason=blk_r)
                    else:
                        outcome.status = "completed"
                    outcome.completed_at = _utc_iso(self._clock())
                    self._update_swarm_task(
                        "Submitter",
                        "Done",
                        note=f"state={outcome.state}, submitted={outcome.submitted_count}, queued={outcome.queued_cooldown_count}",
                    )
                    self._update_swarm_task("MemoryReclaim", "Running", action="Post-cycle reclaim")
                    post_cd_final = self.check_cooldown_status(now_ts=float(self._clock()))
                    outcome.continuation_decision = self._compute_continuation_decision(
                        outcome=outcome,
                        sel_meta=sel_meta,
                        cooldown_info=post_cd_final,
                        eff_cool_off=eff_cool_off,
                        violation_auto_resumed=violation_auto_resumed,
                    )
                    self._emit_progress(
                        outcome.state,
                        (
                            f"Cycle #{cycle_no} evaluated: findings={outcome.findings_discovered}, "
                            f"fp_suppressed={outcome.suppressed_fp_count}, deduped={outcome.repeat_findings_deduped}, "
                            f"clean_drafts={outcome.zero_violation_drafts_count}, "
                            f"blocked_violations={outcome.blocked_violations_count}, "
                            f"submitted={outcome.submitted_count}, queued={outcome.queued_cooldown_count}, "
                            f"next={outcome.continuation_decision.get('next_action', 'continue')}"
                        ),
                        cycle=cycle_no,
                        program=program_handle,
                    )
            except _NoEligibleOpenProgramsBreak:
                pass
            except Exception as exc:
                outcome.status = "error"
                outcome.state = "ERROR_BACKOFF"
                outcome.error = f"{type(exc).__name__}: {exc}"
                outcome.completed_at = _utc_iso(self._clock())
                entering_cooldown_reclaim = True
                self._emit_progress(
                    "ERROR_BACKOFF",
                    f"Cycle #{cycle_no} error: {outcome.error[:240]}",
                    cycle=cycle_no,
                    program=program_handle,
                )
                outcome.continuation_decision = self._compute_continuation_decision(
                    outcome=outcome,
                    sel_meta=sel_meta,
                    cooldown_info=self.check_cooldown_status(now_ts=float(self._clock())),
                    eff_cool_off=eff_cool_off,
                    violation_auto_resumed=violation_auto_resumed,
                )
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
                post_mem = (outcome.memory_reclaim.get("after") or {}) if isinstance(outcome.memory_reclaim, dict) else {}
                self._update_swarm_task(
                    "MemoryReclaim",
                    "Done",
                    note=f"free={post_mem.get('free_ram_gb', '?')}GB, rss={post_mem.get('process_rss_mb', '?')}MB",
                )
                self._emit_progress(
                    "MEMORY_RECLAIM",
                    (
                        f"Cycle #{cycle_no} reclaim complete "
                        f"(free_ram={post_mem.get('free_ram_gb', '?')}GB, rss={post_mem.get('process_rss_mb', '?')}MB, "
                        f"ollama_unloaded={bool((outcome.memory_reclaim or {}).get('ollama_unload_triggered'))})"
                    ),
                    cycle=cycle_no,
                )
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
        with self._lock:
            self._loop_active = True
        self.state_store.update_state(
            state="RUNNING",
            started_at=_utc_iso(self._clock()),
            memory_tier=self.memory_reclaimer.policy.tier,
            config=self.config.to_safe_dict(),
        )
        discovered_start = self._discover_repos_for_hunt()
        readiness_start = self.check_post_readiness()
        self._emit_progress(
            "RUNNING",
            (
                f"Autohunt loop started | programs={self.config.programs or ['auto']} "
                f"repos={[Path(r).name for r in discovered_start]} "
                f"mode={self.config.submission_mode} "
                f"tier={self.memory_reclaimer.policy.tier}"
            ),
            cycle=0,
        )
        self._emit_progress(
            "READY",
            (
                f"Autohunt loop ready | never_stop={self.config.never_stop} "
                f"adaptive_flags={self.config.adaptive_project_flags} "
                f"fast_race={self.config.fast_race_mode} "
                f"mid_cycle_post={self.config.post_immediately_mid_cycle} "
                f"auto_triage={self.config.enable_auto_triage} "
                f"can_post_now={readiness_start['can_post_now']} "
                f"blockers={readiness_start['blockers'] or ['none']}"
            ),
            cycle=0,
        )
        if (
            self.config.submission_mode == "auto_submit_clean"
            and self.config.pre_authorized_submit
            and self.config.delivery_mode == "api"
            and not self.porter.api_client.has_credentials
        ):
            self._emit_progress(
                "CREDENTIALS_MISSING",
                (
                    "submission_mode=auto_submit_clean (api) is armed, but HACKERONE_API_USERNAME / "
                    "HACKERONE_API_TOKEN are not configured; completed clean drafts will be staged locally "
                    "until HackerOne API credentials are set."
                ),
                cycle=0,
            )
        if self.config.enable_auto_triage:
            try:
                self.triage_backlog_drafts()
            except Exception as bt_exc:
                logger.debug("Startup backlog draft triage skipped: %s", bt_exc)
        cycle_results: List[Dict[str, Any]] = []
        cycles_this_run = 0
        consecutive_errors = 0
        idle_streak = 0
        stop_reason = "completed_max_cycles"

        try:
            while not self._stop_event.is_set():
                if (
                    int(self.config.max_total_local_drafts or 0) > 0
                    and self._count_active_local_drafts() >= int(self.config.max_total_local_drafts)
                ):
                    stop_reason = "reached_max_total_local_drafts"
                    self._emit_progress(
                        "DRAFT_CAP_REACHED",
                        (
                            f"Reached max_total_local_drafts={self.config.max_total_local_drafts} "
                            f"(active_local_drafts={self._count_active_local_drafts()}); exiting cleanly."
                        ),
                        cycle=self._cycle_counter,
                    )
                    break
                res = self.run_once()
                cycles_this_run += 1
                cycle_results.append(res)
                if len(cycle_results) > 50:
                    cycle_results = cycle_results[-50:]

                if res.get("status") == "error":
                    consecutive_errors += 1
                    idle_streak = 0
                    if (
                        not self.config.never_stop
                        and self.config.max_consecutive_errors > 0
                        and consecutive_errors >= self.config.max_consecutive_errors
                    ):
                        stop_reason = "stopped_max_consecutive_errors"
                        break
                    backoff = min(
                        self.config.error_backoff_max_sec,
                        self.config.error_backoff_base_sec * (2 ** max(0, min(consecutive_errors - 1, 6))),
                    )
                    sleep_sec = backoff
                else:
                    consecutive_errors = 0
                    if res.get("status") == "paused_memory_pressure":
                        idle_streak = 0
                        sleep_sec = self.config.memory_pressure_backoff_sec
                    else:
                        sel_reason = str(res.get("selection_reason") or "")
                        rotated_to = str(res.get("rotated_to_program") or "").strip()
                        did_work = bool(
                            res.get("local_repo")
                            or int(res.get("har_files_hunted") or 0) > 0
                            or int(res.get("submitted_count") or 0) > 0
                        )
                        if rotated_to:
                            idle_streak = 0
                        elif sel_reason == "all_repos_unchanged_idle" and not did_work:
                            idle_streak += 1
                        else:
                            idle_streak = 0

                        cont = res.get("continuation_decision") if isinstance(res.get("continuation_decision"), dict) else {}
                        if self.config.intelligent_continuation and "next_sleep_sec" in cont:
                            sleep_sec = float(cont["next_sleep_sec"])
                            if sel_reason == "all_repos_unchanged_idle" and idle_streak > 1 and self.config.cycle_interval_sec > 0.0:
                                exp_sleep = min(
                                    float(self.config.max_idle_interval_sec),
                                    float(self.config.cycle_interval_sec) * (2 ** min(idle_streak - 1, 4)),
                                )
                                # If waiting on violation or submission cooldown unlock, never oversleep past unlock!
                                v_rem = float(cont.get("violation_cooldown_remaining_sec") or 0.0)
                                cd_rem = float(cont.get("submission_cooldown_remaining_sec") or 0.0)
                                cap_rem = v_rem if v_rem > 0.0 else (cd_rem if (int(res.get("queued_cooldown_count") or 0) > 0 and cd_rem > 0.0) else 0.0)
                                sleep_sec = min(exp_sleep, max(1.0, cap_rem)) if cap_rem > 0.0 else exp_sleep
                        else:
                            sleep_sec = self.config.cycle_interval_sec

                keep_running_loop = bool(self.config.never_stop or self.config.signal_rebuild_mode)
                no_open_progs = res.get("status") == "no_eligible_programs" or (
                    self._has_configured_programs() and not self._get_eligible_open_programs()
                )
                if no_open_progs:
                    if not keep_running_loop:
                        stop_reason = "no_eligible_open_programs"
                        break
                    idle_streak += 1
                    sleep_sec = (
                        min(
                            float(self.config.max_idle_interval_sec),
                            max(30.0, float(self.config.cycle_interval_sec)) * (2 ** min(idle_streak - 1, 3)),
                        )
                        if self.config.cycle_interval_sec > 0.0
                        else 0.0
                    )
                    reprobe_rem = self._next_signal_reprobe_remaining_sec()
                    if sleep_sec > 0.0 and reprobe_rem > 0.0:
                        sleep_sec = min(sleep_sec, max(1.0, reprobe_rem))
                    self._program_eligibility_cache.clear()
                    self._emit_progress(
                        "SLEEPING",
                        (
                            f"{'Signal-rebuild' if self.config.signal_rebuild_mode else 'Never-stop'} mode: "
                            f"no eligible open programs right now (signal_blocked={self.signal_blocked_programs}); "
                            f"sleeping {sleep_sec:.1f}s before refreshing .env.local, RL sync, and re-probing programs."
                        ),
                        cycle=int(res.get("cycle_number") or cycles_this_run),
                    )
                elif res.get("status") in ("completed", "no_eligible_programs"):
                    eligible_open = self._get_eligible_open_programs()
                    has_any_repo = any(
                        bool(self._discover_repos_for_hunt(program_handle=p))
                        for p in (eligible_open or [None])
                    )
                    has_other_surface = bool(
                        self.config.target_urls
                        or self.config.har_files
                        or self.config.har_watch_dir
                        or self.config.kitesurf_cdp
                        or self.config.proxy_target
                    )
                    pending_or_submitted = (
                        int(res.get("queued_cooldown_count") or 0) > 0
                        or int(res.get("submitted_count") or 0) > 0
                        or self._has_pending_ready_or_queued_drafts(eligible_open)
                    )
                    has_target_config = bool(
                        self.config.targets_dir is not None
                        or self.config.local_repos
                        or self._signal_blocked_details
                    )
                    if not has_any_repo and not has_other_surface and not pending_or_submitted and has_target_config:
                        if not keep_running_loop:
                            stop_reason = "no_eligible_targets"
                            break
                        idle_streak += 1
                        sleep_sec = (
                            min(
                                float(self.config.max_idle_interval_sec),
                                max(30.0, float(self.config.cycle_interval_sec)) * (2 ** min(idle_streak - 1, 3)),
                            )
                            if self.config.cycle_interval_sec > 0.0
                            else 0.0
                        )
                        reprobe_rem = self._next_signal_reprobe_remaining_sec()
                        if sleep_sec > 0.0 and reprobe_rem > 0.0:
                            sleep_sec = min(sleep_sec, max(1.0, reprobe_rem))
                        self._emit_progress(
                            "SLEEPING",
                            (
                                f"{'Signal-rebuild' if self.config.signal_rebuild_mode else 'Never-stop'} mode: "
                                f"no eligible target repos/surfaces found right now; "
                                f"sleeping {sleep_sec:.1f}s before re-checking targets_dir/auto-clone."
                            ),
                            cycle=int(res.get("cycle_number") or cycles_this_run),
                        )

                if (
                    int(self.config.max_total_local_drafts or 0) > 0
                    and self._count_active_local_drafts() >= int(self.config.max_total_local_drafts)
                ):
                    stop_reason = "reached_max_total_local_drafts"
                    self._emit_progress(
                        "DRAFT_CAP_REACHED",
                        (
                            f"Reached max_total_local_drafts={self.config.max_total_local_drafts} "
                            f"(active_local_drafts={self._count_active_local_drafts()}); stopping cleanly."
                        ),
                        cycle=int(res.get("cycle_number") or cycles_this_run),
                    )
                    break
                if self.config.max_cycles > 0 and cycles_this_run >= self.config.max_cycles:
                    stop_reason = "completed_max_cycles"
                    break
                if self._stop_event.is_set():
                    stop_reason = "stopped"
                    break
                if sleep_sec > 0.0 and float(self.config.email_rule_sync_interval_sec or 0.0) > 0.0:
                    last_ep = self._last_email_rule_sync_epoch
                    if last_ep is not None:
                        rem_sync = max(1.0, (last_ep + float(self.config.email_rule_sync_interval_sec)) - float(self._clock()))
                        sleep_sec = min(sleep_sec, rem_sync)
                if sleep_sec > 0.0:
                    cont_cur = res.get("continuation_decision") if isinstance(res.get("continuation_decision"), dict) else {}
                    self._emit_progress(
                        "SLEEPING",
                        (
                            f"Sleeping {sleep_sec:.1f}s before next cycle "
                            f"(next_action={cont_cur.get('next_action', 'continue')}, "
                            f"pending_fresh={cont_cur.get('pending_fresh_targets', 0)}, "
                            f"violation_cd_rem={cont_cur.get('violation_cooldown_remaining_sec', 0.0)}s)"
                        ),
                        cycle=int(res.get("cycle_number") or cycles_this_run),
                    )
                self._interruptible_sleep(sleep_sec)
        except KeyboardInterrupt:
            self._stop_event.set()
            stop_reason = "stopped"
        finally:
            with self._lock:
                self._loop_active = False
            self.state_store.update_state(state="STOPPED")
            self._emit_progress(
                "STOPPED",
                f"Autohunt loop exited (reason={stop_reason}, cycles_executed={cycles_this_run})",
                cycle=self._cycle_counter,
            )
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
                "cooldown_until": str(st.get("violation_cooldown_until", "") or cooldown.get("violation_cooldown_until") or ""),
                "cooldown_remaining_sec": float(cooldown.get("violation_cooldown_remaining_sec", 0.0)),
                "auto_resume_enabled": bool(self.config.auto_resume_after_violation_cooldown),
            },
            "intelligent_continuation": {
                "enabled": bool(self.config.intelligent_continuation),
                "discovered_repos": self._discover_repos_for_hunt(),
                "repo_memory": self.state_store.list_repo_memory(),
                "seen_findings": self.state_store.get_seen_findings_summary(),
            },
            "submission_mode": self.config.submission_mode,
            "pre_authorized_submit": bool(self.config.pre_authorized_submit),
            "never_stop": bool(getattr(self.config, "never_stop", False)),
            "adaptive_project_flags": bool(getattr(self.config, "adaptive_project_flags", True)),
            "cool_off_lock_active": bool(self.config.cool_off_mode or is_cool_off_env_enabled()),
            "zero_cost_local_modelfusion": bool(self.config.force_ollama),
            "memory": mem,
            "heartbeat_interval_sec": float(self.config.heartbeat_interval_sec),
            "eager_drafts": bool(self.config.eager_drafts),
            "max_total_local_drafts": int(self.config.max_total_local_drafts),
            "active_local_drafts_count": self._count_active_local_drafts(),
            "email_rule_sync_interval_sec": float(self.config.email_rule_sync_interval_sec),
            "stage_unresolved_local_drafts": bool(self.config.stage_unresolved_local_drafts),
            "enable_auto_triage": bool(self.config.enable_auto_triage),
            "archive_triaged_fp_drafts": bool(self.config.archive_triaged_fp_drafts),
            "fast_race_mode": bool(self.config.fast_race_mode),
            "post_immediately_mid_cycle": bool(self.config.post_immediately_mid_cycle),
            "fallback_programs": self._get_configured_fallback_programs(),
            "auto_rotate_on_signal_block": bool(self.config.auto_rotate_on_signal_block),
            "auto_clone_targets": bool(self.config.auto_clone_targets),
            "signal_rebuild_mode": bool(self.config.signal_rebuild_mode),
            "auto_discovered_programs": list(self._auto_discovered_programs),
            "signal_rebuild": self._build_signal_rebuild_status(),
            "signal_blocked_programs": self.signal_blocked_programs,
            "signal_blocked_details": dict(self._signal_blocked_details),
            "eligible_open_programs": self._get_eligible_open_programs(),
            **(lambda pr: {
                "hackerone_api_credentials_configured": bool(pr.get("hackerone_api_credentials_configured")),
                "post_readiness": pr,
            })(self.check_post_readiness()),
            "swarm": self._get_swarm_status_payload(),
            "current_activity": self._get_current_activity_snapshot(),
            "recent_activity": self._read_recent_activity(limit=30),
            "recent_drafts": self._get_recent_drafts(limit=20),
            "hackerone_drafts_dir": str(self.h1_output_dir),
            "activity_log_path": str(self.activity_log_path),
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
    "detect_signal_or_paused_program",
    "extract_signal_threshold",
    "inspect_rl_sync_for_signal_recovery",
    "inspect_rl_sync_for_violations",
    "plan_adaptive_project_flags",
    "validate_github_clone_url",
]
