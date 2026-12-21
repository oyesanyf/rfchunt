"""
Freshness Watcher & Diff-First Bug Bounty Queue Engine (Revenue Track 1 — Blocker 1).
=====================================================================================
Monitors configured in-scope GitHub repositories for brand-new releases, newly merged PRs,
and commits landed within a configurable freshness window (default 72 hours), scores each
change by high-bounty attack surface, and outputs a prioritized Daily Fresh Hunt Queue.

Design Invariants:
- ETag-cached GitHub REST API requests (`If-None-Match`) backed by SQLite so unchanged
  endpoints return `304 Not Modified` at zero API rate-limit cost.
- Bounded multithreaded fan-out (`ThreadPoolExecutor`, capped at 8 workers).
- Process-scoped token loading (`GITHUB_TOKEN` / `.env.local`) — zero system env/registry edits.
- Zero `shell=True`, explicit UTF-8 file I/O, deterministic duplicate-SHA suppression.
"""

from __future__ import annotations

import asyncio
import inspect
import json
import logging
import os
import re
import shutil
import sqlite3
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import TracebackType
from typing import Any, Self

logger = logging.getLogger(__name__)

DEFAULT_API_BASE = "https://api.github.com"
DEFAULT_FRESHNESS_HOURS = 72
DEFAULT_TIMEOUT_SEC: Optional[float] = None
MAX_WORKERS = 8


SURFACE_RULES: tuple[tuple[str, int, tuple[str, ...]], ...] = (
    (
        "wasm_sandbox_ffi",
        35,
        (
            "wasm",
            "wasi",
            "sandbox",
            "seccomp",
            "seatbelt",
            "appcontainer",
            "acl",
            "reparse",
            "junction",
            "o_nofollow",
            "symlink",
            "unsafe",
            "ffi",
            "ptr::",
            "memory",
            "limiter",
        ),
    ),
    (
        "auth_session_crypto",
        30,
        (
            "auth",
            "authz",
            "allowfrom",
            "oauth",
            "jwt",
            "session",
            "hmac",
            "verify",
            "token",
            "crypto",
            "tls",
            "x509",
            "signer",
            "consensus",
            "permission",
            "rbac",
            "csrf",
        ),
    ),
    (
        "http_proxy_parser",
        25,
        (
            "proxy",
            "router",
            "routing",
            "http",
            "header",
            "sanitize",
            "sanitizer",
            "csp",
            "ssrf",
            "parser",
            "framing",
            "chunk",
            "desync",
            "redirect",
            "url",
            "cookie",
            "webview",
        ),
    ),
    (
        "ai_agent_mcp",
        25,
        (
            "mcp",
            "tool",
            "agent",
            "llm",
            "prompt",
            "escalation",
            "hook",
            "exec",
            "eval",
            "plugin",
            "rag",
        ),
    ),
)

_HIGH_VALUE_EXTENSIONS = {
    ".rs",
    ".go",
    ".ts",
    ".tsx",
    ".js",
    ".mjs",
    ".py",
    ".rb",
    ".kt",
    ".java",
    ".c",
    ".cc",
    ".cpp",
    ".h",
    ".swift",
    ".sol",
}


_REPO_SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


def _validate_repo_slug(raw_repo: Any) -> str:
    repo = str(raw_repo or "").strip().strip("/")
    if not _REPO_SLUG_RE.fullmatch(repo):
        raise ValueError(f"Invalid repo slug (expected 'owner/name'): {repo!r}")
    owner, name = repo.split("/", 1)
    if owner in (".", "..") or name in (".", ".."):
        raise ValueError(f"Invalid repo slug segment: {repo!r}")
    return repo


@dataclass
class WatchTarget:
    """Single in-scope GitHub repository tracked for fresh releases/PRs/commits."""

    program: str
    repo: str  # "owner/name"
    bounty_tier: str = "Medium-High"
    scope_asset: str = ""
    notes: str = ""
    enabled: bool = True

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> WatchTarget:
        repo = _validate_repo_slug(raw.get("repo", ""))
        return cls(
            program=str(raw.get("program", "unknown")).strip(),
            repo=repo,
            bounty_tier=str(raw.get("bounty_tier", "Medium-High")).strip(),
            scope_asset=str(raw.get("scope_asset", f"https://github.com/{repo}")).strip(),
            notes=str(raw.get("notes", "")).strip(),
            enabled=bool(raw.get("enabled", True)),
        )


@dataclass
class FreshCandidate:
    """A newly landed release, merged PR, or commit ranked for immediate RFCHunt triage."""

    program: str
    repo: str
    event_type: str  # "release" | "merged_pr" | "commit"
    ref_id: str  # tag, PR number, or short SHA
    sha: str
    title: str
    url: str
    landed_at: str  # ISO-8601 UTC
    age_hours: float
    surface_score: int
    matched_surfaces: list[str] = field(default_factory=list)
    changed_files: list[str] = field(default_factory=list)
    bounty_tier: str = "Medium-High"
    scope_asset: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "program": self.program,
            "repo": self.repo,
            "event_type": self.event_type,
            "ref_id": self.ref_id,
            "sha": self.sha,
            "title": self.title,
            "url": self.url,
            "landed_at": self.landed_at,
            "age_hours": round(self.age_hours, 2),
            "surface_score": self.surface_score,
            "matched_surfaces": list(self.matched_surfaces),
            "changed_files": list(self.changed_files),
            "bounty_tier": self.bounty_tier,
            "scope_asset": self.scope_asset,
        }


@dataclass
class FreshnessRunReport:
    """Aggregated result of a Freshness Watcher poll cycle."""

    generated_at: str
    freshness_hours: int
    targets_checked: int
    etag_cache_hits: int
    candidates: list[FreshCandidate] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "generated_at": self.generated_at,
            "freshness_hours": self.freshness_hours,
            "targets_checked": self.targets_checked,
            "etag_cache_hits": self.etag_cache_hits,
            "total_candidates": len(self.candidates),
            "candidates": [c.to_dict() for c in self.candidates],
            "errors": list(self.errors),
        }


def _parse_iso_utc(raw: str | None) -> datetime | None:
    if not raw:
        return None
    s = str(raw).strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return dt.astimezone(UTC)
    except ValueError:
        return None


def load_github_token(workspace_root: Path | None = None) -> str | None:
    """Reads GITHUB_TOKEN from process env or local .env.local without mutating system env."""
    for key in ("GITHUB_TOKEN", "GH_TOKEN"):
        val = os.environ.get(key, "").strip()
        if val:
            return val
    root = workspace_root or Path.cwd()
    env_local = root / ".env.local"
    if env_local.is_file():
        try:
            for line in env_local.read_text(encoding="utf-8", errors="replace").splitlines():
                stripped = line.strip()
                if not stripped or stripped.startswith("#") or "=" not in stripped:
                    continue
                k, v = stripped.split("=", 1)
                if k.strip() in ("GITHUB_TOKEN", "GH_TOKEN"):
                    cleaned = v.strip().strip('"').strip("'")
                    if cleaned and cleaned != "REPLACE_ME":
                        return cleaned
        except OSError:
            pass
    return None


def score_diff_surface(
    changed_files: Sequence[str],
    title: str = "",
    body: str = "",
    event_type: str = "commit",
) -> tuple[int, list[str]]:
    """
    Scores a newly landed release/PR/commit from 0 to 100 based on high-bounty attack surface.
    """
    haystack_parts = [title or "", body[:2000] if body else ""]
    code_files = 0
    for fpath in changed_files:
        haystack_parts.append(fpath)
        ext = Path(fpath).suffix.lower()
        if ext in _HIGH_VALUE_EXTENSIONS:
            code_files += 1
    haystack = " ".join(haystack_parts).lower()

    score = 0
    matched: list[str] = []
    for surface_name, weight, keywords in SURFACE_RULES:
        if any(kw in haystack for kw in keywords):
            score += weight
            matched.append(surface_name)

    if event_type == "release":
        score += 15
    elif event_type == "merged_pr":
        score += 10

    if code_files >= 1:
        score += min(15, code_files * 3)

    # Penalize pure docs/lockfile-only changes
    if changed_files and code_files == 0 and all(
        f.lower().endswith((".md", ".txt", ".rst", ".lock", ".png", ".svg"))
        or f.lower().startswith("docs/")
        for f in changed_files
    ):
        score = max(0, score - 25)

    return min(100, score), matched


class FreshnessStateStore:
    """Thread-safe SQLite WAL store for GitHub ETag caching and already-triaged SHAs."""

    def __init__(self, db_path: str | Path):
        self.raw_db_path = str(db_path)
        self.is_memory = self.raw_db_path == ":memory:"
        if not self.is_memory:
            self.db_path = Path(db_path)
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            connect_target = str(self.db_path)
        else:
            self.db_path = Path(":memory:")
            connect_target = ":memory:"

        from engine.sqlite_utils import open_sqlite_wal

        self._lock = threading.RLock()
        self._closed = False
        self._conn = open_sqlite_wal(
            connect_target,
            timeout=30.0,
            busy_timeout_ms=30000,
            check_same_thread=False,
        )
        self._configure_pragmas()
        self._init_schema()

    def _configure_pragmas(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA busy_timeout=30000;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            if not self.is_memory:
                self._conn.execute("PRAGMA journal_mode=WAL;")

    def _run_with_retry(self, fn: Callable[[], Any]) -> Any:
        last_exc: Exception | None = None
        for attempt in range(6):
            try:
                with self._lock:
                    if self._closed:
                        raise RuntimeError("FreshnessStateStore is closed.")
                    return fn()
            except sqlite3.OperationalError as exc:
                msg = str(exc).lower()
                if "locked" in msg or "busy" in msg:
                    last_exc = exc
                    time.sleep(0.01 * (2 ** attempt))
                    continue
                raise
        if last_exc is not None:
            raise last_exc
        raise RuntimeError("SQLite retry loop exited unexpectedly.")

    def _init_schema(self) -> None:
        def _create() -> None:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS etag_cache (
                    url TEXT PRIMARY KEY,
                    etag TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS seen_refs (
                    repo TEXT NOT NULL,
                    sha TEXT NOT NULL,
                    first_seen_at TEXT NOT NULL,
                    PRIMARY KEY (repo, sha)
                );
                CREATE TABLE IF NOT EXISTS response_cache (
                    url TEXT PRIMARY KEY,
                    etag TEXT NOT NULL DEFAULT '',
                    payload_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS repo_check_state (
                    repo TEXT PRIMARY KEY,
                    last_checked_epoch REAL NOT NULL DEFAULT 0.0,
                    last_checked_utc TEXT NOT NULL DEFAULT ''
                );
                """
            )
            self._conn.commit()

        self._run_with_retry(_create)

    def get_etag(self, url: str) -> str | None:
        def _get() -> str | None:
            row = self._conn.execute(
                "SELECT etag FROM etag_cache WHERE url = ?", (url,)
            ).fetchone()
            return str(row[0]) if row else None

        return self._run_with_retry(_get)

    def set_etag(self, url: str, etag: str) -> None:
        now = datetime.now(UTC).isoformat()

        def _set() -> None:
            self._conn.execute(
                "INSERT OR REPLACE INTO etag_cache (url, etag, updated_at) VALUES (?, ?, ?)",
                (url, etag, now),
            )
            self._conn.commit()

        self._run_with_retry(_set)

    def get_cached_response(self, url: str) -> tuple[str | None, Any | None]:
        def _get() -> tuple[str | None, Any | None]:
            row = self._conn.execute(
                "SELECT etag, payload_json FROM response_cache WHERE url = ?", (url,)
            ).fetchone()
            if not row:
                return None, None
            etag_val = str(row[0]) if row[0] else None
            try:
                payload = json.loads(str(row[1]))
            except (json.JSONDecodeError, TypeError, ValueError):
                payload = None
            return etag_val, payload

        return self._run_with_retry(_get)

    def set_cached_response(self, url: str, etag: str | None, payload: Any) -> None:
        now = datetime.now(UTC).isoformat()
        etag_str = str(etag or "")
        payload_str = json.dumps(payload, ensure_ascii=False)

        def _set() -> None:
            if etag_str:
                self._conn.execute(
                    "INSERT OR REPLACE INTO etag_cache (url, etag, updated_at) VALUES (?, ?, ?)",
                    (url, etag_str, now),
                )
            self._conn.execute(
                "INSERT OR REPLACE INTO response_cache (url, etag, payload_json, updated_at) VALUES (?, ?, ?, ?)",
                (url, etag_str, payload_str, now),
            )
            self._conn.commit()

        self._run_with_retry(_set)

    def is_seen(self, repo: str, sha: str) -> bool:
        def _seen() -> bool:
            row = self._conn.execute(
                "SELECT 1 FROM seen_refs WHERE repo = ? AND sha = ?", (repo, sha)
            ).fetchone()
            return row is not None

        return bool(self._run_with_retry(_seen))

    def mark_seen(self, repo: str, sha: str) -> None:
        now = datetime.now(UTC).isoformat()

        def _mark() -> None:
            self._conn.execute(
                "INSERT OR IGNORE INTO seen_refs (repo, sha, first_seen_at) VALUES (?, ?, ?)",
                (repo, sha, now),
            )
            self._conn.commit()

        self._run_with_retry(_mark)

    def get_repo_last_checked_map(self) -> dict[str, float]:
        def _get_map() -> dict[str, float]:
            rows = self._conn.execute(
                "SELECT repo, last_checked_epoch FROM repo_check_state"
            ).fetchall()
            out: dict[str, float] = {}
            for repo_raw, ep_raw in rows:
                r_low = str(repo_raw or "").strip().lower()
                if r_low:
                    try:
                        out[r_low] = float(ep_raw or 0.0)
                    except (TypeError, ValueError):
                        out[r_low] = 0.0
            return out

        return self._run_with_retry(_get_map)

    def mark_repo_checked(
        self,
        repo: str,
        *,
        checked_epoch: float | None = None,
        checked_utc: str | None = None,
    ) -> None:
        r_low = str(repo or "").strip().lower()
        if not r_low:
            return
        ep = float(time.time() if checked_epoch is None else checked_epoch)
        utc_str = str(checked_utc or datetime.now(UTC).isoformat())

        def _mark_chk() -> None:
            self._conn.execute(
                "INSERT OR REPLACE INTO repo_check_state (repo, last_checked_epoch, last_checked_utc) VALUES (?, ?, ?)",
                (r_low, ep, utc_str),
            )
            self._conn.commit()

        self._run_with_retry(_mark_chk)

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._closed = True
                if not self.is_memory:
                    try:
                        self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
                    except Exception:  # noqa: BLE001, S110
                        pass
                try:
                    self._conn.close()
                except Exception:  # noqa: BLE001, S110
                    pass

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:  # noqa: BLE001, S110
            pass


def _is_sha_seen(store: FreshnessStateStore, repo: str, sha: str) -> bool:
    s = str(sha or "").strip()
    if not s:
        return False
    if store.is_seen(repo, s):
        return True
    return bool(len(s) > 12 and store.is_seen(repo, s[:12]))


def _mark_sha_seen(store: FreshnessStateStore, repo: str, sha: str, full_sha: str = "") -> None:
    s = str(sha or "").strip()
    if s:
        store.mark_seen(repo, s)
    fs = str(full_sha or "").strip()
    if fs and fs != s:
        store.mark_seen(repo, fs)
    if len(fs) > 12 and fs[:12] != s:
        store.mark_seen(repo, fs[:12])


def _order_targets_least_recently_checked(
    targets: Sequence[WatchTarget],
    last_checked_map: Mapping[str, float],
) -> list[WatchTarget]:
    """
    Orders active WatchTargets least-recently-checked first while interleaving
    round-robin across distinct programs so unauthenticated 60 req/hr rate
    limits never starve the tail of the watchlist.
    """
    if len(targets) <= 1:
        return list(targets)
    prog_buckets: dict[str, list[tuple[float, int, WatchTarget]]] = {}
    for idx, t in enumerate(targets):
        prog_key = str(t.program or "").strip().lower() or f"__prog_{idx}"
        ep = float(last_checked_map.get(str(t.repo or "").strip().lower(), 0.0) or 0.0)
        prog_buckets.setdefault(prog_key, []).append((ep, idx, t))

    sorted_progs: list[tuple[float, int, list[WatchTarget]]] = []
    for _prog, entries in prog_buckets.items():
        entries.sort(key=lambda row: (row[0], row[1]))
        sorted_progs.append((entries[0][0], entries[0][1], [row[2] for row in entries]))
    sorted_progs.sort(key=lambda p: (p[0], p[1]))

    ordered: list[WatchTarget] = []
    queues = [list(p[2]) for p in sorted_progs]
    while queues:
        next_queues: list[list[WatchTarget]] = []
        for q in queues:
            ordered.append(q.pop(0))
            if q:
                next_queues.append(q)
        queues = next_queues
    return ordered


class FreshnessWatcher:
    """
    Polls in-scope GitHub repositories for fresh releases, merged PRs, and commits
    landed within `freshness_hours` (default 72h), ranking candidates by attack surface.
    """

    def __init__(
        self,
        api_base: str = DEFAULT_API_BASE,
        token: str | None = None,
        state_db: str | Path | None = None,
        timeout_sec: Optional[float] = DEFAULT_TIMEOUT_SEC,
        now_utc: datetime | None = None,
    ):
        self.api_base = api_base.rstrip("/")
        self.token = token if token is not None else load_github_token()
        self.timeout_sec = timeout_sec
        self._now_override = now_utc
        self.store = FreshnessStateStore(state_db or Path("out/freshness_state.db"))
        self._sha_lock = threading.Lock()
        self._full_shas: dict[tuple[str, str], str] = {}
        self._rate_limit_lock = threading.Lock()
        self._rate_limited_until: float = 0.0

    def _now(self) -> datetime:
        return self._now_override or datetime.now(UTC)

    def _get_json(
        self,
        path: str,
        *,
        max_retries: int = 2,
        max_retry_wait_sec: float = 5.0,
    ) -> tuple[Any | None, bool, str | None]:
        """
        Fetches JSON from `api_base + path` with ETag caching and HTTP 429 `Retry-After` backoff.
        Returns `(payload, was_304_cache_hit, error_message)`.
        """
        url = f"{self.api_base}{path}"
        with self._rate_limit_lock:
            rl_until = self._rate_limited_until
        if rl_until > 0.0 and time.monotonic() < rl_until:
            _, cached_payload = self.store.get_cached_response(url)
            if cached_payload is not None:
                return cached_payload, True, None
            return None, False, f"skipped:rate_limited on {path}"
        headers = {
            "Accept": "application/vnd.github+json",
            "User-Agent": "RFCHunt-FreshnessWatcher/1.0",
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        cached_etag = self.store.get_etag(url)
        if cached_etag:
            headers["If-None-Match"] = cached_etag

        attempts = max(1, int(max_retries) + 1)
        for attempt in range(attempts):
            req = urllib.request.Request(url, headers=headers, method="GET")
            try:
                with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
                    etag = resp.headers.get("ETag")
                    raw = resp.read().decode("utf-8", errors="replace")
                    parsed = json.loads(raw)
                    self.store.set_cached_response(url, etag, parsed)
                    return parsed, False, None
            except urllib.error.HTTPError as exc:
                if exc.code == 304:
                    _, cached_payload = self.store.get_cached_response(url)
                    return cached_payload, True, None
                exc_hdrs = exc.headers or {}
                is_rate_limit = exc.code == 429 or (
                    exc.code == 403
                    and (
                        exc_hdrs.get("Retry-After") is not None
                        or str(exc_hdrs.get("X-RateLimit-Remaining") or "").strip() == "0"
                    )
                )
                if is_rate_limit and attempt + 1 < attempts:
                    ra_raw = exc.headers.get("Retry-After") if exc.headers else None
                    try:
                        wait_s = float(ra_raw) if ra_raw is not None else (0.25 * (2**attempt))
                    except (TypeError, ValueError):
                        wait_s = 0.25 * (2**attempt)
                    wait_s = max(0.01, min(float(max_retry_wait_sec), wait_s))
                    time.sleep(wait_s)
                    continue
                if is_rate_limit:
                    cooldown_s = 60.0
                    reset_raw = exc.headers.get("X-RateLimit-Reset") if exc.headers else None
                    ra_raw = exc.headers.get("Retry-After") if exc.headers else None
                    if ra_raw is not None:
                        try:
                            cooldown_s = max(15.0, min(300.0, float(ra_raw)))
                        except (TypeError, ValueError):
                            pass
                    elif reset_raw is not None:
                        try:
                            cooldown_s = max(15.0, min(300.0, float(reset_raw) - time.time()))
                        except (TypeError, ValueError):
                            pass
                    with self._rate_limit_lock:
                        self._rate_limited_until = max(self._rate_limited_until, time.monotonic() + cooldown_s)
                    _, cached_payload = self.store.get_cached_response(url)
                    if cached_payload is not None:
                        return cached_payload, True, None
                return None, False, f"HTTP {exc.code} on {path}"
            except Exception as exc:  # noqa: BLE001
                return None, False, f"Request failed on {path}: {exc}"
        return None, False, f"Exhausted retries on {path}"

    def _scan_target(
        self,
        target: WatchTarget,
        freshness_hours: int,
        min_score: int,
        skip_seen: bool,
    ) -> tuple[list[FreshCandidate], int, list[str]]:
        repo_slug = _validate_repo_slug(target.repo)
        now = self._now()
        cutoff = now - timedelta(hours=freshness_hours)
        candidates: list[FreshCandidate] = []
        cache_hits = 0
        errors: list[str] = []
        seen_local_shas: set[str] = set()

        # 1. Fresh Releases
        releases, hit, err = self._get_json(f"/repos/{repo_slug}/releases?per_page=5")
        if hit:
            cache_hits += 1
        elif err:
            errors.append(f"{repo_slug} releases: {err}")
        elif isinstance(releases, list):
            for idx, rel in enumerate(releases):
                ts = _parse_iso_utc(rel.get("published_at") or rel.get("created_at"))
                if not ts or ts < cutoff:
                    continue
                tag = str(rel.get("tag_name") or rel.get("name") or "release")
                sha = str(rel.get("target_commitish") or tag)
                if skip_seen and _is_sha_seen(self.store, repo_slug, sha):
                    continue
                seen_local_shas.add(sha)
                if len(sha) > 12:
                    seen_local_shas.add(sha[:12])
                rel_changed: list[str] = [
                    str(f.get("filename", f) if isinstance(f, dict) else f)
                    for f in (rel.get("changed_files") or rel.get("files") or [])
                    if f
                ]
                if not rel_changed and idx + 1 < len(releases):
                    prev_tag = str(releases[idx + 1].get("tag_name") or "").strip()
                    if prev_tag and prev_tag != tag:
                        cmp_json, chit, _ = self._get_json(
                            f"/repos/{repo_slug}/compare/{urllib.parse.quote(prev_tag)}...{urllib.parse.quote(tag)}"
                        )
                        if chit:
                            cache_hits += 1
                        elif isinstance(cmp_json, dict):
                            rel_changed = [
                                str(item.get("filename", ""))
                                for item in (cmp_json.get("files") or [])
                                if isinstance(item, dict) and item.get("filename")
                            ]
                title = f"[Release {tag}] {rel.get('name') or tag}"
                body = str(rel.get("body") or "")
                score, surfaces = score_diff_surface(rel_changed, title=title, body=body, event_type="release")
                if score >= min_score:
                    with self._sha_lock:
                        self._full_shas[(repo_slug, sha)] = sha
                    candidates.append(
                        FreshCandidate(
                            program=target.program,
                            repo=repo_slug,
                            event_type="release",
                            ref_id=tag,
                            sha=sha,
                            title=title,
                            url=str(rel.get("html_url") or f"https://github.com/{repo_slug}/releases"),
                            landed_at=ts.isoformat(),
                            age_hours=max(0.0, (now - ts).total_seconds() / 3600.0),
                            surface_score=score,
                            matched_surfaces=surfaces,
                            changed_files=rel_changed[:15],
                            bounty_tier=target.bounty_tier,
                            scope_asset=target.scope_asset,
                        )
                    )

        # 2. Fresh Merged Pull Requests
        pulls, hit, err = self._get_json(
            f"/repos/{repo_slug}/pulls?state=closed&sort=updated&direction=desc&per_page=10"
        )
        if hit:
            cache_hits += 1
        elif err:
            errors.append(f"{repo_slug} pulls: {err}")
        elif isinstance(pulls, list):
            for pr in pulls:
                merged_at = _parse_iso_utc(pr.get("merged_at"))
                if not merged_at or merged_at < cutoff:
                    continue
                sha = str(pr.get("merge_commit_sha") or (pr.get("head") or {}).get("sha") or "")
                if not sha or sha in seen_local_shas or sha[:12] in seen_local_shas:
                    continue
                if skip_seen and _is_sha_seen(self.store, repo_slug, sha):
                    continue
                seen_local_shas.add(sha)
                if len(sha) > 12:
                    seen_local_shas.add(sha[:12])
                pr_num = pr.get("number")
                changed_files: list[str] = []
                if pr_num is not None:
                    files_json, fhit, _ = self._get_json(
                        f"/repos/{repo_slug}/pulls/{pr_num}/files?per_page=30"
                    )
                    if fhit:
                        cache_hits += 1
                    elif isinstance(files_json, list):
                        changed_files = [
                            str(item.get("filename", ""))
                            for item in files_json
                            if item.get("filename")
                        ]
                title = f"[PR #{pr_num}] {pr.get('title') or ''}".strip()
                body = str(pr.get("body") or "")
                score, surfaces = score_diff_surface(
                    changed_files, title=title, body=body, event_type="merged_pr"
                )
                if score >= min_score:
                    short_sha = sha[:12]
                    with self._sha_lock:
                        self._full_shas[(repo_slug, short_sha)] = sha
                    candidates.append(
                        FreshCandidate(
                            program=target.program,
                            repo=repo_slug,
                            event_type="merged_pr",
                            ref_id=f"#{pr_num}",
                            sha=short_sha,
                            title=title,
                            url=str(pr.get("html_url") or f"https://github.com/{repo_slug}/pull/{pr_num}"),
                            landed_at=merged_at.isoformat(),
                            age_hours=max(0.0, (now - merged_at).total_seconds() / 3600.0),
                            surface_score=score,
                            matched_surfaces=surfaces,
                            changed_files=changed_files[:15],
                            bounty_tier=target.bounty_tier,
                            scope_asset=target.scope_asset,
                        )
                    )

        # 3. Fresh Direct Commits (invariant URL so GitHub ETag 304 cache hits across polls)
        commits, hit, err = self._get_json(
            f"/repos/{repo_slug}/commits?per_page=10"
        )
        if hit:
            cache_hits += 1
        elif err:
            errors.append(f"{repo_slug} commits: {err}")
        elif isinstance(commits, list):
            for c in commits:
                sha = str(c.get("sha") or "")
                if not sha or sha in seen_local_shas or sha[:12] in seen_local_shas:
                    continue
                if skip_seen and _is_sha_seen(self.store, repo_slug, sha):
                    continue
                commit_obj = c.get("commit") or {}
                committer = commit_obj.get("committer") or commit_obj.get("author") or {}
                ts = _parse_iso_utc(committer.get("date"))
                if not ts or ts < cutoff:
                    continue
                msg = str(commit_obj.get("message") or "").splitlines()[0].strip()
                changed_files: list[str] = []
                diff_chunks: list[str] = []
                for f in (c.get("files") or []):
                    if isinstance(f, dict) and f.get("filename"):
                        changed_files.append(str(f["filename"]))
                        if f.get("patch"):
                            diff_chunks.append(str(f["patch"])[:500])
                if not changed_files:
                    detail_json, dhit, _ = self._get_json(
                        f"/repos/{repo_slug}/commits/{urllib.parse.quote(sha)}"
                    )
                    if dhit:
                        cache_hits += 1
                    elif isinstance(detail_json, dict):
                        for f in (detail_json.get("files") or []):
                            if isinstance(f, dict) and f.get("filename"):
                                changed_files.append(str(f["filename"]))
                                if f.get("patch"):
                                    diff_chunks.append(str(f["patch"])[:500])
                score, surfaces = score_diff_surface(
                    changed_files, title=msg, body="\n".join(diff_chunks), event_type="commit"
                )
                if score >= min_score:
                    short_sha = sha[:12]
                    with self._sha_lock:
                        self._full_shas[(repo_slug, short_sha)] = sha
                    candidates.append(
                        FreshCandidate(
                            program=target.program,
                            repo=repo_slug,
                            event_type="commit",
                            ref_id=sha[:10],
                            sha=short_sha,
                            title=msg,
                            url=str(c.get("html_url") or f"https://github.com/{repo_slug}/commit/{sha}"),
                            landed_at=ts.isoformat(),
                            age_hours=max(0.0, (now - ts).total_seconds() / 3600.0),
                            surface_score=score,
                            matched_surfaces=surfaces,
                            changed_files=changed_files[:15],
                            bounty_tier=target.bounty_tier,
                            scope_asset=target.scope_asset,
                        )
                    )

        return candidates, cache_hits, errors

    def poll_watchlist(
        self,
        targets: Sequence[WatchTarget],
        freshness_hours: int = DEFAULT_FRESHNESS_HOURS,
        min_score: int = 20,
        skip_seen: bool = True,
        mark_returned_seen: bool = False,
        eligibility_db: Any = None,
        ml_rank: bool = True,
    ) -> FreshnessRunReport:
        active_unsorted: list[WatchTarget] = []
        for t in targets:
            if not t.enabled:
                continue
            if eligibility_db is not None and not eligibility_db.is_eligible(t.program):
                continue
            active_unsorted.append(t)
        last_checked_map = self.store.get_repo_last_checked_map()
        active = _order_targets_least_recently_checked(active_unsorted, last_checked_map)
        all_candidates: list[FreshCandidate] = []
        all_errors: list[str] = []
        total_cache_hits = 0

        worker_count = min(MAX_WORKERS, max(1, len(active)))
        with ThreadPoolExecutor(max_workers=worker_count) as pool:
            futures = {
                pool.submit(self._scan_target, t, freshness_hours, min_score, skip_seen): t
                for t in active
            }
            for fut in as_completed(futures):
                t = futures[fut]
                try:
                    cands, hits, errs = fut.result()
                    all_candidates.extend(cands)
                    total_cache_hits += hits
                    all_errors.extend(errs)
                    was_rate_limited = any(
                        "rate_limited" in e
                        or "HTTP 429" in e
                        or ("HTTP 403" in e and self._rate_limited_until > 0.0)
                        for e in errs
                    )
                    if not was_rate_limited:
                        now_dt = self._now()
                        self.store.mark_repo_checked(
                            t.repo,
                            checked_epoch=now_dt.timestamp(),
                            checked_utc=now_dt.isoformat(),
                        )
                except Exception as exc:  # noqa: BLE001
                    all_errors.append(f"{t.repo}: unhandled error: {exc}")

        from engine.program_eligibility_db import get_program_policy_weight

        elig_meta_by_handle: dict[str, Any] = {}
        if eligibility_db is not None:
            try:
                for rec in eligibility_db.list_all():
                    elig_meta_by_handle[str(getattr(rec, "handle", "") or "").strip().lower()] = rec
            except Exception:  # noqa: BLE001
                elig_meta_by_handle = {}

        def _cand_tier_prefix(cand: FreshCandidate, policy_w: float) -> tuple[int, int, int, int]:
            rec = elig_meta_by_handle.get(str(cand.program or "").strip().lower())
            offers_b = getattr(rec, "offers_bounties", None) if rec is not None else None
            is_vdp_flag = getattr(rec, "is_vdp", None) if rec is not None else None
            fast_pay = bool(getattr(rec, "fast_payments", False)) if rec is not None else False
            bounty_tier_low = str(cand.bounty_tier or "").strip().lower()
            if is_vdp_flag is None and ("vdp" in bounty_tier_low or "disclosure" in bounty_tier_low):
                is_vdp_flag = True
            return compute_target_priority_tiers(
                cand.program,
                repo_slug=cand.repo,
                policy_weight=policy_w,
                offers_bounties=offers_b,
                is_vdp=is_vdp_flag,
                fast_payments=fast_pay,
            )

        if ml_rank and all_candidates:
            try:
                from engine.ml_diff_and_recon_ranker import CommitDiffRanker

                ranker = CommitDiffRanker()
                scored_pairs = []
                for cand in all_candidates:
                    s_res = ranker.score_candidate(cand.to_dict())
                    policy_w = get_program_policy_weight(cand.program)
                    scored_pairs.append((float(s_res.get("ml_priority_score", 0.0)), policy_w, cand))
                scored_pairs.sort(
                    key=lambda pair: (
                        *_cand_tier_prefix(pair[2], pair[1]),
                        -(pair[0] * pair[1]),
                        -(pair[2].surface_score * pair[1]),
                        pair[2].age_hours,
                    )
                )
                all_candidates = [pair[2] for pair in scored_pairs]
            except Exception:  # noqa: BLE001
                all_candidates.sort(
                    key=lambda c: (
                        *_cand_tier_prefix(c, get_program_policy_weight(c.program)),
                        -(c.surface_score * get_program_policy_weight(c.program)),
                        c.age_hours,
                    )
                )
        else:
            all_candidates.sort(
                key=lambda c: (
                    *_cand_tier_prefix(c, get_program_policy_weight(c.program)),
                    -(c.surface_score * get_program_policy_weight(c.program)),
                    c.age_hours,
                )
            )

        if mark_returned_seen:
            for cand in all_candidates:
                with self._sha_lock:
                    full_sha = self._full_shas.get((cand.repo, cand.sha), cand.sha)
                _mark_sha_seen(self.store, cand.repo, cand.sha, full_sha)

        return FreshnessRunReport(
            generated_at=self._now().isoformat(),
            freshness_hours=freshness_hours,
            targets_checked=len(active),
            etag_cache_hits=total_cache_hits,
            candidates=all_candidates,
            errors=all_errors,
        )

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        self.store.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:  # noqa: BLE001, S110
            pass


def load_watchlist(path: str | Path) -> list[WatchTarget]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    raw_targets = data.get("targets", data) if isinstance(data, dict) else data
    return [WatchTarget.from_dict(item) for item in raw_targets]


def render_fresh_hunt_queue_markdown(report: FreshnessRunReport) -> str:
    """Renders a prioritized Markdown Daily Fresh Hunt Queue with shallow-clone commands."""
    lines = [
        "# RFCHunt Daily Fresh Hunt Queue",
        "",
        f"- **Generated (UTC):** `{report.generated_at}`",
        f"- **Freshness Window:** Last `{report.freshness_hours}` hours",
        f"- **Repositories Polled:** `{report.targets_checked}` (ETag 304 cache hits: `{report.etag_cache_hits}`)",
        f"- **Prioritized Candidates:** `{len(report.candidates)}`",
        "",
        "| Score | Age (h) | Program | Repository | Event | Surfaces | Title |",
        "|---:|---:|---|---|---|---|---|",
    ]
    for c in report.candidates:
        surfaces = ", ".join(c.matched_surfaces) or "general"
        safe_title = c.title.replace("|", "\\|")[:90]
        lines.append(
            f"| **{c.surface_score}** | {c.age_hours:.1f} | `{c.program}` | `{c.repo}` | "
            f"`{c.event_type}` `{c.ref_id}` | `{surfaces}` | [{safe_title}]({c.url}) |"
        )
    if report.candidates:
        lines.extend(["", "## Quick Triage Commands", ""])
        for c in report.candidates[:5]:
            repo_dir = re.sub(r"[^A-Za-z0-9_.-]+", "_", c.repo)
            lines.append(
                f"- **{c.repo} ({c.ref_id}, score {c.surface_score}):** "
                f"`git clone --depth 1 https://github.com/{c.repo}.git targets/{repo_dir}`"
            )
    if report.errors:
        lines.extend(["", "## Poll Warnings", ""])
        for e in report.errors:
            lines.append(f"- {e}")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Loop 1: 60-Second Async ETag Poller & Sibling Path Resolution
# ---------------------------------------------------------------------------


_MONOREPO_CONTAINERS: tuple[str, ...] = (
    "packages",
    "apps",
    "crates",
    "plugins",
    "external_plugins",
    "services",
    "sdks",
    "sdk",
)


def _sanitize_safe_rel_path(
    raw_path: Any,
    *,
    repo_root: Path | None = None,
) -> str | None:
    """
    Validate and normalize a repository-relative path, rejecting traversal (`..`),
    absolute paths, drive letters (`:`), UNC paths (`\\\\`), null bytes, and
    percent-encoded traversal/separator sequences.
    """
    s = str(raw_path or "").strip()
    if not s:
        return None
    if "\x00" in s or "\\\\" in s or ":" in s:
        return None
    if s.startswith(("/", "\\")):
        return None
    low = s.lower()
    if any(tok in low for tok in ("%2e", "%2f", "%5c", "%00")):
        return None

    norm = s.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    if not norm or norm.startswith("/"):
        return None

    raw_parts = norm.split("/")
    if any(seg == ".." for seg in raw_parts):
        return None
    clean_parts = [seg for seg in raw_parts if seg and seg != "."]
    if not clean_parts:
        return None
    clean_rel = "/".join(clean_parts)

    if repo_root is not None and repo_root.is_dir():
        try:
            resolved_root = repo_root.resolve()
            cand = (repo_root / clean_rel).resolve()
            if not cand.is_relative_to(resolved_root):
                return None
            if not (repo_root / clean_rel).parent.resolve().is_relative_to(resolved_root):
                return None
        except (OSError, ValueError):
            return None
    return clean_rel


def resolve_changed_sibling_paths(
    changed_files: Sequence[str],
    *,
    repo_path: str | Path | None = None,
    max_siblings: int = 32,
) -> list[str]:
    """
    Resolve sibling package/handler paths related to `changed_files`.

    When `repo_path` exists on disk, discovers concrete sibling files in
    monorepo sibling packages (`packages/*`, `apps/*`, `crates/*`, `sdks/*`)
    and sibling handlers in the same directory; otherwise returns normalized
    sibling directory prefixes for downstream scanning.
    """
    root_for_check = Path(repo_path) if repo_path is not None else None
    norm_changed: list[str] = []
    for f in changed_files:
        clean = _sanitize_safe_rel_path(f, repo_root=root_for_check)
        if clean is not None:
            norm_changed.append(clean)
    if not norm_changed:
        return []

    changed_set = set(norm_changed)
    siblings: list[str] = []
    seen: set[str] = set()

    def _add(item: str) -> None:
        if item and item not in changed_set and item not in seen and len(siblings) < max_siblings:
            seen.add(item)
            siblings.append(item)

    # Optional M1 parity auditor enrichment when present
    if repo_path is not None:
        root = Path(repo_path)
        if root.is_dir():
            resolved_root = root.resolve()
            try:
                from engine.parity_invariant_auditor import discover_sibling_files  # type: ignore

                for s in discover_sibling_files(root, norm_changed) or ():
                    clean_s = _sanitize_safe_rel_path(s, repo_root=root)
                    if clean_s is not None:
                        _add(clean_s)
            except Exception:  # noqa: BLE001, S110
                pass

            # Monorepo sibling package discovery
            changed_pkg_roots: set[str] = set()
            for cf in norm_changed:
                parts = cf.split("/")
                if len(parts) >= 2 and parts[0].lower() in _MONOREPO_CONTAINERS:
                    changed_pkg_roots.add(f"{parts[0]}/{parts[1]}")

            for container in _MONOREPO_CONTAINERS:
                cdir = root / container
                if not cdir.is_dir():
                    continue
                for child in sorted(cdir.iterdir()):
                    if not child.is_dir():
                        continue
                    rel_pkg = f"{container}/{child.name}"
                    if rel_pkg in changed_pkg_roots:
                        continue
                    for p in sorted(child.rglob("*")):
                        if p.is_file():
                            try:
                                if not p.resolve().is_relative_to(resolved_root):
                                    continue
                                rel_p = p.relative_to(root).as_posix()
                            except (OSError, ValueError):
                                continue
                            low_p = rel_p.lower()
                            if "/tests/" in f"/{low_p}" or low_p.endswith((".md", ".txt", ".lock")):
                                continue
                            _add(rel_p)
                            break

            # Same-directory sibling files / handlers
            for cf in norm_changed:
                cf_abs = root / cf
                try:
                    if not cf_abs.resolve().is_relative_to(resolved_root):
                        continue
                    parent_abs = cf_abs.parent
                    if not parent_abs.resolve().is_relative_to(resolved_root):
                        continue
                except (OSError, ValueError):
                    continue
                if parent_abs.is_dir():
                    for p in sorted(parent_abs.iterdir()):
                        if p.is_file():
                            try:
                                if not p.resolve().is_relative_to(resolved_root):
                                    continue
                                rel_p = p.relative_to(root).as_posix()
                            except (OSError, ValueError):
                                continue
                            low_p = rel_p.lower()
                            if not low_p.endswith((".md", ".txt", ".lock")):
                                _add(rel_p)

    # Pure-path fallback prefixes when no local repo checkout is mounted yet
    if not siblings:
        for cf in norm_changed:
            parts = cf.split("/")
            if len(parts) >= 2 and parts[0].lower() in _MONOREPO_CONTAINERS:
                _add(f"{parts[0]}/*/{'/'.join(parts[2:])}" if len(parts) > 2 else f"{parts[0]}/*")
            parent = "/".join(parts[:-1])
            if parent:
                _add(f"{parent}/*")

    return siblings


PRIORITY_CASH_BBP_PROGRAMS: frozenset[str] = frozenset(
    {
        "common_codes",
        "anthropic",
        "crypto",
        "vercel",
        "coinbase",
        "shopify",
    }
)

SATURATED_MONOREPO_SLUGS: frozenset[str] = frozenset(
    {
        "spotify/backstage",
        "vercel/vercel",
        "vercel/next.js",
        "cloudflare/workerd",
        "chromium/chromium",
        "llvm/llvm-project",
        "kubernetes/kubernetes",
    }
)

_MONOREPO_SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        "vendor",
        "_vendor",
        "dist",
        "build",
        "target",
        "__pycache__",
        ".venv",
        "venv",
        ".tox",
        ".pytest_cache",
        ".mypy_cache",
        ".next",
        ".turbo",
    }
)

_WORKSPACE_MANIFEST_FILES: tuple[str, ...] = (
    "pnpm-workspace.yaml",
    "lerna.json",
    "nx.json",
    "turbo.json",
    "rush.json",
    "yarn.lock",
)

_ROOT_CONTEXT_MANIFESTS: tuple[str, ...] = (
    "package.json",
    "tsconfig.json",
    "pyproject.toml",
    "setup.py",
    "setup.cfg",
    "Cargo.toml",
    "go.mod",
    "pom.xml",
    "build.gradle",
    "Makefile",
)

_CODE_EXTS: frozenset[str] = frozenset(
    {
        ".py",
        ".ts",
        ".tsx",
        ".js",
        ".jsx",
        ".mjs",
        ".cjs",
        ".go",
        ".rs",
        ".c",
        ".h",
        ".cc",
        ".cpp",
        ".cxx",
        ".hpp",
        ".java",
        ".kt",
        ".swift",
        ".rb",
        ".php",
        ".cs",
        ".sol",
        ".yaml",
        ".yml",
    }
)

_JS_IMPORT_RX = re.compile(
    r"""(?:import\s+(?:[^'"]+?\s+from\s+)?|export\s+[^'"]+?\s+from\s+|require\s*\(\s*)['"]([^'"]+)['"]""",
    re.MULTILINE,
)
_PY_FROM_IMPORT_RX = re.compile(r"^\s*from\s+(\.+[A-Za-z0-9_.]*|[A-Za-z0-9_.]+)\s+import\s+([A-Za-z0-9_,\s*]+)", re.MULTILINE)
_PY_IMPORT_RX = re.compile(r"^\s*import\s+([A-Za-z0-9_.]+)", re.MULTILINE)
_RS_MOD_RX = re.compile(r"^\s*(?:pub\s+)?mod\s+([A-Za-z0-9_]+)\s*;", re.MULTILINE)
_RS_USE_CRATE_RX = re.compile(r"\buse\s+(?:crate|super|self)::([A-Za-z0-9_:]+)", re.MULTILINE)
_C_INCLUDE_RX = re.compile(r'^\s*#include\s+"([^"]+)"', re.MULTILINE)


def is_priority_cash_bbp_program(program: str) -> bool:
    """Returns True for open fast-paying cash BBP anchors prioritized ahead of VDP/saturated monorepos."""
    return str(program or "").strip().lower() in PRIORITY_CASH_BBP_PROGRAMS


def is_saturated_monorepo_slug(repo_slug: str) -> bool:
    """Returns True for known saturated giant monorepos that should use diff-scoped scans & lower queue tier."""
    norm = str(repo_slug or "").strip().lower().replace("__", "/")
    if norm.startswith("https://github.com/"):
        norm = norm[len("https://github.com/") :]
    norm = norm.strip("/")
    return norm in SATURATED_MONOREPO_SLUGS


def compute_target_priority_tiers(
    program: str,
    *,
    repo_slug: str = "",
    policy_weight: float = 1.0,
    offers_bounties: bool | None = None,
    is_vdp: bool | None = None,
    fast_payments: bool = False,
    is_saturated_monorepo: bool | None = None,
) -> tuple[int, int, int, int]:
    """
    Returns `(saturated_rank, vdp_rank, is_deprioritized, cash_bbp_tier)` where lower sorts first:
      - Open fast-paying cash BBPs (`common_codes`, `anthropic`, `crypto`, `vercel`, `coinbase`, `shopify`)
        and paid cash BBPs rank ahead of VDPs (`vdp_rank=1`) and saturated giant monorepos (`saturated_rank=1`).
      - Preserves policy weight ordering (`is_deprioritized`) within the same tier.
    """
    prog_low = str(program or "").strip().lower()
    in_priority_cash = prog_low in PRIORITY_CASH_BBP_PROGRAMS
    sat_rank = 1 if (is_saturated_monorepo is True or is_saturated_monorepo_slug(repo_slug)) else 0

    if is_vdp is True:
        vdp_rank = 0 if in_priority_cash else 1
    elif offers_bounties is False and not in_priority_cash:
        vdp_rank = 1
    elif is_vdp is None and offers_bounties is None and not in_priority_cash:
        vdp_rank = 1 if (prog_low == "vdp" or prog_low.endswith(("_vdp", "-vdp", "-disclosure", "_disclosure"))) else 0
    else:
        vdp_rank = 0

    is_dep = 1 if float(policy_weight) < 1.0 else 0
    if in_priority_cash or (offers_bounties is True and vdp_rank == 0 and fast_payments):
        cash_tier = 0
    elif offers_bounties is True and vdp_rank == 0:
        cash_tier = 1
    else:
        cash_tier = 2
    return (sat_rank, vdp_rank, is_dep, cash_tier)


def detect_giant_monorepo(
    repo_path: str | Path,
    *,
    repo_slug: str = "",
    file_count_threshold: int = 3000,
) -> dict[str, Any]:
    """
    Fast, deterministic detector for giant monorepos (`spotify/backstage`, `vercel/vercel`,
    `cloudflare/workerd`, or repos exceeding `file_count_threshold` files / multi-container workspaces).
    Stops counting once `file_count_threshold` is reached for O(threshold) latency.
    """
    root = Path(repo_path)
    threshold = max(50, int(file_count_threshold))
    saturated_slug = is_saturated_monorepo_slug(repo_slug or root.name.replace("__", "/"))
    if not root.is_dir():
        return {
            "is_giant_monorepo": bool(saturated_slug),
            "is_saturated_slug": bool(saturated_slug),
            "file_count_sampled": 0,
            "file_count_threshold": threshold,
            "exceeds_file_threshold": False,
            "container_dirs": [],
            "has_workspace_manifest": False,
        }

    container_dirs = [
        d for d in _MONOREPO_CONTAINERS if (root / d).is_dir()
    ]
    has_workspace_manifest = any((root / mf).is_file() for mf in _WORKSPACE_MANIFEST_FILES)
    if not has_workspace_manifest:
        pkg_json = root / "package.json"
        if pkg_json.is_file():
            try:
                raw_pkg = pkg_json.read_text(encoding="utf-8", errors="ignore")[:16384]
                if '"workspaces"' in raw_pkg:
                    has_workspace_manifest = True
            except OSError:
                pass
        cargo_toml = root / "Cargo.toml"
        if not has_workspace_manifest and cargo_toml.is_file():
            try:
                raw_cargo = cargo_toml.read_text(encoding="utf-8", errors="ignore")[:16384]
                if "[workspace]" in raw_cargo:
                    has_workspace_manifest = True
            except OSError:
                pass

    file_count = 0
    exceeds_threshold = False
    for _r, dirs, filenames in os.walk(root):
        dirs[:] = [d for d in dirs if d.lower() not in _MONOREPO_SKIP_DIRS]
        file_count += len(filenames)
        if file_count >= threshold:
            exceeds_threshold = True
            break

    is_giant = bool(
        exceeds_threshold
        or saturated_slug
        or (len(container_dirs) >= 2 and has_workspace_manifest and file_count >= max(200, threshold // 4))
    )
    return {
        "is_giant_monorepo": is_giant,
        "is_saturated_slug": bool(saturated_slug),
        "file_count_sampled": file_count,
        "file_count_threshold": threshold,
        "exceeds_file_threshold": exceeds_threshold,
        "container_dirs": container_dirs,
        "has_workspace_manifest": has_workspace_manifest,
    }


def collect_fresh_commit_changed_files(
    repo_path: str | Path,
    *,
    max_commits: int = 10,
    lookback_days: int = 14,
) -> list[str]:
    """
    Extracts sanitized repo-relative changed files from recent local git commits using
    silent `CREATE_NO_WINDOW` / `shell=False` execution with zero fixed timeout.
    Handles both full clones (`git log --since=...`) and `--depth 1` shallow clones
    (`git diff-tree --no-commit-id --name-only -r HEAD`).
    """
    root = Path(repo_path)
    if not root.is_dir() or not (root / ".git").exists():
        return []

    from engine.host_containment import silent_subprocess_run

    n_commits = max(1, int(max_commits))
    days = max(1, int(lookback_days))
    lp_args = ["-c", "core.longpaths=true"] if os.name == "nt" else []
    git_env = dict(os.environ)
    git_env["GIT_TERMINAL_PROMPT"] = "0"
    git_env["GIT_ASKPASS"] = ""

    candidate_cmds = [
        ["git", *lp_args, "-C", str(root), "log", "--name-only", "--pretty=format:", "-n", str(n_commits), f"--since={days}.days"],
        ["git", *lp_args, "-C", str(root), "diff-tree", "--no-commit-id", "--name-only", "-r", "HEAD"],
        ["git", *lp_args, "-C", str(root), "log", "--name-only", "--pretty=format:", "-n", str(n_commits)],
    ]

    raw_paths: list[str] = []
    for cmd in candidate_cmds:
        try:
            proc = silent_subprocess_run(
                cmd,
                env=git_env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=None,
            )
        except OSError:
            return []
        if proc.returncode != 0:
            continue
        lines = [ln.strip() for ln in (proc.stdout or "").splitlines() if ln.strip()]
        if lines:
            raw_paths = lines
            break

    code_files: list[str] = []
    other_files: list[str] = []
    seen: set[str] = set()
    for raw in raw_paths:
        clean = _sanitize_safe_rel_path(raw, repo_root=root)
        if clean is None or clean in seen:
            continue
        cand_p = root / clean
        if not cand_p.is_file():
            continue
        seen.add(clean)
        if cand_p.suffix.lower() in _CODE_EXTS:
            code_files.append(clean)
        else:
            other_files.append(clean)

    return code_files if code_files else other_files


def _resolve_import_candidate(root: Path, source_file: Path, raw_spec: str) -> list[str]:
    """Resolves a local relative/module import spec from `source_file` to existing repo-relative files."""
    spec = str(raw_spec or "").strip()
    if not spec:
        return []
    resolved_root = root.resolve()
    candidates: list[Path] = []
    src_dir = source_file.parent
    ext_low = source_file.suffix.lower()

    if ext_low in (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"):
        if spec.startswith((".", "/")):
            base = (root / spec.lstrip("/")) if spec.startswith("/") else (src_dir / spec)
            for sfx in ("", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"):
                candidates.append(Path(str(base) + sfx))
            for idx_name in ("index.ts", "index.tsx", "index.js", "index.jsx", "index.mjs"):
                candidates.append(base / idx_name)
    elif ext_low == ".py":
        if spec.startswith("."):
            dots = len(spec) - len(spec.lstrip("."))
            mod_tail = spec[dots:]
            base_dir = src_dir
            for _ in range(max(0, dots - 1)):
                base_dir = base_dir.parent
            if mod_tail:
                rel_parts = Path(*mod_tail.split("."))
                candidates.append(base_dir / f"{rel_parts}.py")
                candidates.append(base_dir / rel_parts / "__init__.py")
            else:
                candidates.append(base_dir / "__init__.py")
        else:
            rel_parts = Path(*spec.split("."))
            candidates.append(root / f"{rel_parts}.py")
            candidates.append(root / rel_parts / "__init__.py")
            candidates.append(root / "src" / f"{rel_parts}.py")
            candidates.append(root / "src" / rel_parts / "__init__.py")
    elif ext_low == ".rs":
        rel_parts = Path(*[p for p in spec.split("::") if p])
        if str(rel_parts):
            for base_dir in (src_dir, root / "src"):
                candidates.append(base_dir / f"{rel_parts}.rs")
                candidates.append(base_dir / rel_parts / "mod.rs")
    elif ext_low in (".c", ".h", ".cc", ".cpp", ".cxx", ".hpp"):
        candidates.append(src_dir / spec)
        candidates.append(root / spec)
        candidates.append(root / "include" / spec)

    found: list[str] = []
    seen: set[str] = set()
    for cand in candidates:
        try:
            res = cand.resolve()
            if not res.is_file() or not res.is_relative_to(resolved_root):
                continue
            rel = res.relative_to(resolved_root).as_posix()
            if rel not in seen:
                seen.add(rel)
                found.append(rel)
        except (OSError, ValueError):
            continue
    return found


def extract_local_dependency_files(
    repo_path: str | Path,
    changed_files: Sequence[str],
    *,
    max_hops: int = 1,
) -> list[str]:
    """
    Statically extracts the local dependency slice (direct imports/includes + same-directory
    local callers) for `changed_files` within `repo_path`.
    """
    root = Path(repo_path)
    if not root.is_dir():
        return []
    resolved_root = root.resolve()

    seed_files: list[str] = []
    seed_set: set[str] = set()
    for raw in changed_files or ():
        clean = _sanitize_safe_rel_path(raw, repo_root=root)
        if clean and (root / clean).is_file() and clean not in seed_set:
            seed_set.add(clean)
            seed_files.append(clean)
    if not seed_files:
        return []

    deps: list[str] = []
    seen_all: set[str] = set(seed_set)
    frontier = list(seed_files)

    for _hop in range(max(1, int(max_hops))):
        next_frontier: list[str] = []
        for rel_fp in frontier:
            src_p = root / rel_fp
            try:
                text = src_p.read_text(encoding="utf-8", errors="ignore")[:131072]
            except OSError:
                continue
            ext_low = src_p.suffix.lower()
            raw_specs: list[str] = []
            if ext_low in (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"):
                raw_specs.extend(_JS_IMPORT_RX.findall(text))
            elif ext_low == ".py":
                for mod, names in _PY_FROM_IMPORT_RX.findall(text):
                    raw_specs.append(mod)
                    for nm in names.split(","):
                        nm_clean = nm.strip().split(" as ")[0].strip()
                        if nm_clean and nm_clean != "*":
                            raw_specs.append(f"{mod}.{nm_clean}" if not mod.endswith(".") else f"{mod}{nm_clean}")
                raw_specs.extend(_PY_IMPORT_RX.findall(text))
            elif ext_low == ".rs":
                raw_specs.extend(_RS_MOD_RX.findall(text))
                raw_specs.extend(_RS_USE_CRATE_RX.findall(text))
            elif ext_low in (".c", ".h", ".cc", ".cpp", ".cxx", ".hpp"):
                raw_specs.extend(_C_INCLUDE_RX.findall(text))

            for spec in raw_specs:
                for target_rel in _resolve_import_candidate(root, src_p, spec):
                    if target_rel not in seen_all:
                        seen_all.add(target_rel)
                        deps.append(target_rel)
                        next_frontier.append(target_rel)

            # Lightweight reverse-caller discovery within the same directory (imports changed module stem)
            stem = src_p.stem
            if stem and len(stem) >= 3 and src_p.parent.is_dir():
                for sib in sorted(src_p.parent.iterdir()):
                    if not sib.is_file() or sib.suffix.lower() not in _CODE_EXTS:
                        continue
                    try:
                        sib_res = sib.resolve()
                        if not sib_res.is_relative_to(resolved_root):
                            continue
                        sib_rel = sib_res.relative_to(resolved_root).as_posix()
                    except (OSError, ValueError):
                        continue
                    if sib_rel in seen_all:
                        continue
                    try:
                        sib_txt = sib.read_text(encoding="utf-8", errors="ignore")[:32768]
                    except OSError:
                        continue
                    if stem in sib_txt and any(
                        tok in sib_txt for tok in ("import ", "require(", "from ", "#include", "mod ", "use ")
                    ):
                        seen_all.add(sib_rel)
                        deps.append(sib_rel)
                        next_frontier.append(sib_rel)

        frontier = next_frontier
        if not frontier:
            break

    return deps


def build_diff_dependency_slice(
    repo_path: str | Path,
    changed_files: Sequence[str] = (),
    *,
    repo_slug: str = "",
    max_hops: int = 1,
    file_count_threshold: int = 3000,
    collect_git_if_empty: bool = True,
) -> dict[str, Any]:
    """
    Builds a deterministic fresh-commit diff + dependency slice for a repository.
    For giant monorepos with recent commits, sets `diff_scope_recommended=True` so
    all tools/provers scan recently changed files + their dependency slice FIRST
    before full-tree fallback (zero tool skips, zero timeouts).
    """
    root = Path(repo_path)
    monorepo_info = detect_giant_monorepo(
        root,
        repo_slug=repo_slug,
        file_count_threshold=file_count_threshold,
    )

    norm_changed: list[str] = []
    seen: set[str] = set()
    for raw in changed_files or ():
        clean = _sanitize_safe_rel_path(raw, repo_root=root if root.is_dir() else None)
        if clean and clean not in seen and (not root.is_dir() or (root / clean).is_file()):
            seen.add(clean)
            norm_changed.append(clean)

    git_discovered: list[str] = []
    if collect_git_if_empty and not norm_changed and root.is_dir():
        git_discovered = collect_fresh_commit_changed_files(root)
        for cf in git_discovered:
            if cf not in seen:
                seen.add(cf)
                norm_changed.append(cf)

    dep_files = extract_local_dependency_files(root, norm_changed, max_hops=max_hops) if (root.is_dir() and norm_changed) else []
    raw_siblings = resolve_changed_sibling_paths(norm_changed, repo_path=root if root.is_dir() else None, max_siblings=64) if norm_changed else []
    sibling_files: list[str] = []
    dep_set = set(dep_files)
    for sib in raw_siblings:
        if sib not in seen and sib not in dep_set and (not root.is_dir() or (root / sib).is_file()):
            sibling_files.append(sib)

    priority_files: list[str] = []
    seen_prio: set[str] = set()
    for bucket in (norm_changed, dep_files, sibling_files):
        for rel in bucket:
            if rel not in seen_prio:
                seen_prio.add(rel)
                priority_files.append(rel)

    return {
        "changed_files": norm_changed,
        "git_discovered_files": git_discovered,
        "dependency_files": dep_files,
        "sibling_files": sibling_files,
        "priority_files": priority_files,
        "monorepo_info": monorepo_info,
        "is_giant_monorepo": bool(monorepo_info["is_giant_monorepo"]),
        "diff_scope_recommended": bool(monorepo_info["is_giant_monorepo"] and priority_files),
    }


def materialize_diff_slice_workspace(
    repo_path: str | Path,
    priority_files: Sequence[str],
    dest_dir: str | Path,
) -> dict[str, Any]:
    """
    Materializes `priority_files` (plus root & enclosing package manifests for analyzer context)
    into `dest_dir`, preserving exact repo-relative paths while blocking path traversal and
    symlinks escaping `repo_path`.
    """
    root = Path(repo_path).resolve()
    dest = Path(dest_dir).resolve()
    dest.mkdir(parents=True, exist_ok=True)

    copied: list[str] = []
    manifests_copied: list[str] = []
    seen: set[str] = set()

    def _copy_rel(rel_path: str, *, is_manifest: bool = False) -> None:
        clean = _sanitize_safe_rel_path(rel_path, repo_root=root)
        if clean is None or clean in seen:
            return
        src_p = (root / clean).resolve()
        if not src_p.is_file() or not src_p.is_relative_to(root):
            return
        dst_p = (dest / clean).resolve()
        if not dst_p.is_relative_to(dest):
            return
        dst_p.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src_p, dst_p)
        seen.add(clean)
        if is_manifest:
            manifests_copied.append(clean)
        else:
            copied.append(clean)

    pkg_dirs: set[Path] = set()
    for rel in priority_files or ():
        clean = _sanitize_safe_rel_path(rel, repo_root=root)
        if clean is None:
            continue
        _copy_rel(clean, is_manifest=False)
        cur_parent = (root / clean).parent
        while cur_parent != root and cur_parent.is_relative_to(root):
            pkg_dirs.add(cur_parent)
            cur_parent = cur_parent.parent

    for mf in _ROOT_CONTEXT_MANIFESTS:
        if (root / mf).is_file():
            _copy_rel(mf, is_manifest=True)
    for pdir in sorted(pkg_dirs):
        for mf in _ROOT_CONTEXT_MANIFESTS:
            cand = pdir / mf
            if cand.is_file():
                try:
                    rel_mf = cand.relative_to(root).as_posix()
                    _copy_rel(rel_mf, is_manifest=True)
                except ValueError:
                    continue

    return {
        "workspace_dir": str(dest),
        "files_copied": len(copied),
        "manifest_files_copied": len(manifests_copied),
        "relative_files": copied,
        "manifest_files": manifests_copied,
    }


class AsyncFreshnessPoller:
    """
    Loop 1: Lightweight 60-second async ETag (`If-None-Match`) poller over
    `UNLOCKED` programs (`ProgramEligibilityDB`), skipping `304 Not Modified`
    at zero API/scan cost and enqueuing diff + sibling `Intents` onto
    `SqliteBlackboard`.
    """

    def __init__(
        self,
        *,
        api_base: str = DEFAULT_API_BASE,
        token: str | None = None,
        state_db: str | Path = Path("out/freshness_state.db"),
        timeout_sec: Optional[float] = DEFAULT_TIMEOUT_SEC,
        max_concurrency: int = MAX_WORKERS,
        allow_loopback: bool = True,
        now_utc: datetime | None = None,
    ) -> None:
        from engine.safe_network_validator import (
            is_explicit_loopback_host,
            validate_target_host,
        )

        self.api_base = str(api_base or DEFAULT_API_BASE).rstrip("/")
        parsed = urllib.parse.urlparse(self.api_base)
        if parsed.scheme.lower() not in ("http", "https"):
            raise ValueError(f"Unsupported api_base scheme (expected http/https): {self.api_base!r}")
        host = parsed.hostname or ""
        if not host:
            raise ValueError(f"Invalid api_base URL (missing hostname): {self.api_base!r}")
        allow_priv = bool(allow_loopback and is_explicit_loopback_host(host))
        is_safe, reason = validate_target_host(host, allow_private=allow_priv)
        if not is_safe:
            raise ValueError(f"Unsafe api_base rejected by SSRF validator: {reason}")

        self.token = token if token is not None else load_github_token()
        self.timeout_sec: Optional[float] = float(timeout_sec) if timeout_sec is not None else None
        self.max_concurrency = max(1, int(max_concurrency))
        self._now_override = now_utc
        self.store = FreshnessStateStore(state_db)
        self._rate_limit_lock = threading.Lock()
        self._rate_limited_until: float = 0.0

    def _now(self) -> datetime:
        return self._now_override or datetime.now(UTC)

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        self.store.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:  # noqa: BLE001, S110
            pass

    def _record_async_rate_limit(self, status_code: int, resp_headers: Any) -> bool:
        code = int(status_code)
        hdrs = resp_headers if hasattr(resp_headers, "get") else {}
        is_rl = code == 429 or (
            code == 403
            and (
                hdrs.get("Retry-After") is not None
                or hdrs.get("retry-after") is not None
                or str(hdrs.get("X-RateLimit-Remaining") or hdrs.get("x-ratelimit-remaining") or "").strip() == "0"
            )
        )
        if not is_rl:
            return False
        cooldown_s = 60.0
        ra_raw = hdrs.get("Retry-After") if hdrs.get("Retry-After") is not None else hdrs.get("retry-after")
        reset_raw = hdrs.get("X-RateLimit-Reset") if hdrs.get("X-RateLimit-Reset") is not None else hdrs.get("x-ratelimit-reset")
        if ra_raw is not None:
            try:
                cooldown_s = max(15.0, min(300.0, float(ra_raw)))
            except (TypeError, ValueError):
                pass
        elif reset_raw is not None:
            try:
                cooldown_s = max(15.0, min(300.0, float(reset_raw) - time.time()))
            except (TypeError, ValueError):
                pass
        with self._rate_limit_lock:
            self._rate_limited_until = max(self._rate_limited_until, time.monotonic() + cooldown_s)
        return True

    async def _get_json_async(
        self,
        path: str,
        *,
        client: Any = None,
        http_get: Callable[..., Any] | None = None,
    ) -> tuple[Any | None, bool, str | None]:
        url = f"{self.api_base}{path}"
        with self._rate_limit_lock:
            rl_until = self._rate_limited_until
        if rl_until > 0.0 and time.monotonic() < rl_until:
            _, cached_payload = await asyncio.to_thread(self.store.get_cached_response, url)
            if cached_payload is not None:
                return cached_payload, True, None
            return None, False, f"skipped:rate_limited on {path}"
        headers = {
            "Accept": "application/vnd.github+json",
            "User-Agent": "RFCHunt-AsyncFreshnessPoller/1.0",
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        cached_etag = await asyncio.to_thread(self.store.get_etag, url)
        if cached_etag:
            headers["If-None-Match"] = cached_etag

        try:
            if http_get is not None:
                if inspect.iscoroutinefunction(http_get):
                    resp = await http_get(url, headers)
                else:
                    resp = await asyncio.to_thread(http_get, url, headers)
                    if inspect.isawaitable(resp):
                        resp = await resp
                status_code, resp_headers, raw_body = resp
                if int(status_code) == 304:
                    return None, True, None
                if int(status_code) >= 400:
                    if self._record_async_rate_limit(status_code, resp_headers):
                        _, cached_payload = await asyncio.to_thread(self.store.get_cached_response, url)
                        if cached_payload is not None:
                            return cached_payload, True, None
                    return None, False, f"HTTP {status_code} on {path}"
                resp_etag = None
                if isinstance(resp_headers, dict):
                    resp_etag = resp_headers.get("ETag") or resp_headers.get("etag")
                if resp_etag:
                    await asyncio.to_thread(self.store.set_etag, url, str(resp_etag))
                if isinstance(raw_body, (dict, list)):
                    return raw_body, False, None
                if isinstance(raw_body, bytes):
                    raw_body = raw_body.decode("utf-8", errors="replace")
                return json.loads(str(raw_body)), False, None

            if client is None:
                raise RuntimeError("No httpx.AsyncClient or http_get provided.")
            resp = await client.get(url, headers=headers)
            if resp.status_code == 304:
                return None, True, None
            if resp.status_code >= 400:
                if self._record_async_rate_limit(resp.status_code, resp.headers):
                    _, cached_payload = await asyncio.to_thread(self.store.get_cached_response, url)
                    if cached_payload is not None:
                        return cached_payload, True, None
                return None, False, f"HTTP {resp.status_code} on {path}"
            etag = resp.headers.get("ETag")
            if etag:
                await asyncio.to_thread(self.store.set_etag, url, etag)
            return resp.json(), False, None
        except Exception as exc:  # noqa: BLE001
            return None, False, f"Request failed on {path}: {exc}"

    async def _scan_target_async(
        self,
        target: WatchTarget,
        *,
        client: Any,
        http_get: Callable[..., Any] | None,
        freshness_hours: int,
        min_score: int,
        skip_seen: bool,
        repo_path: str | Path | None = None,
    ) -> tuple[list[dict[str, Any]], int, list[str]]:
        repo_slug = _validate_repo_slug(target.repo)
        now = self._now()
        cutoff = now - timedelta(hours=freshness_hours)
        records: list[dict[str, Any]] = []
        cache_hits = 0
        errors: list[str] = []
        seen_local_shas: set[str] = set()

        # 1. Fresh Releases (with tag compare/commit diff file extraction)
        releases, hit, err = await self._get_json_async(
            f"/repos/{repo_slug}/releases?per_page=5",
            client=client,
            http_get=http_get,
        )
        if hit:
            cache_hits += 1
        elif err:
            errors.append(f"{repo_slug} releases: {err}")
        elif isinstance(releases, list):
            for idx, rel in enumerate(releases):
                ts = _parse_iso_utc(rel.get("published_at") or rel.get("created_at"))
                if not ts or ts < cutoff:
                    continue
                tag = str(rel.get("tag_name") or rel.get("name") or "release")
                sha = str(rel.get("target_commitish") or tag)
                if skip_seen and await asyncio.to_thread(_is_sha_seen, self.store, repo_slug, sha):
                    continue
                seen_local_shas.add(sha)
                if len(sha) > 12:
                    seen_local_shas.add(sha[:12])

                rel_files: list[str] = [
                    str(f.get("filename", f) if isinstance(f, dict) else f)
                    for f in (rel.get("changed_files") or rel.get("files") or [])
                    if f
                ]
                if not rel_files and idx + 1 < len(releases):
                    prev_tag = str(releases[idx + 1].get("tag_name") or "").strip()
                    if prev_tag and prev_tag != tag:
                        cmp_json, chit, _ = await self._get_json_async(
                            f"/repos/{repo_slug}/compare/{urllib.parse.quote(prev_tag)}...{urllib.parse.quote(tag)}",
                            client=client,
                            http_get=http_get,
                        )
                        if chit:
                            cache_hits += 1
                        elif isinstance(cmp_json, dict):
                            rel_files = [
                                str(item.get("filename", ""))
                                for item in (cmp_json.get("files") or [])
                                if isinstance(item, dict) and item.get("filename")
                            ]
                if not rel_files and sha:
                    c_json, chit2, _ = await self._get_json_async(
                        f"/repos/{repo_slug}/commits/{urllib.parse.quote(sha)}",
                        client=client,
                        http_get=http_get,
                    )
                    if chit2:
                        cache_hits += 1
                    elif isinstance(c_json, dict):
                        rel_files = [
                            str(item.get("filename", ""))
                            for item in (c_json.get("files") or [])
                            if isinstance(item, dict) and item.get("filename")
                        ]

                title = f"[Release {tag}] {rel.get('name') or tag}"
                body = str(rel.get("body") or "")
                score, surfaces = score_diff_surface(rel_files, title=title, body=body, event_type="release")
                if score >= min_score:
                    cand = FreshCandidate(
                        program=target.program,
                        repo=repo_slug,
                        event_type="release",
                        ref_id=tag,
                        sha=sha,
                        title=title,
                        url=str(rel.get("html_url") or f"https://github.com/{repo_slug}/releases"),
                        landed_at=ts.isoformat(),
                        age_hours=max(0.0, (now - ts).total_seconds() / 3600.0),
                        surface_score=score,
                        matched_surfaces=surfaces,
                        changed_files=rel_files[:15],
                        bounty_tier=target.bounty_tier,
                        scope_asset=target.scope_asset,
                    )
                    sib_files = await asyncio.to_thread(
                        resolve_changed_sibling_paths, cand.changed_files, repo_path=repo_path
                    )
                    records.append(
                        {
                            "candidate": cand,
                            "full_sha": sha,
                            "body": body,
                            "sibling_files": sib_files,
                            "repo_path": str(repo_path) if repo_path else "",
                        }
                    )

        # 2. Fresh Merged PRs
        pulls, hit, err = await self._get_json_async(
            f"/repos/{repo_slug}/pulls?state=closed&sort=updated&direction=desc&per_page=10",
            client=client,
            http_get=http_get,
        )
        if hit:
            cache_hits += 1
        elif err:
            errors.append(f"{repo_slug} pulls: {err}")
        elif isinstance(pulls, list):
            for pr in pulls:
                merged_at = _parse_iso_utc(pr.get("merged_at"))
                if not merged_at or merged_at < cutoff:
                    continue
                sha = str(pr.get("merge_commit_sha") or (pr.get("head") or {}).get("sha") or "")
                if not sha or sha in seen_local_shas or sha[:12] in seen_local_shas:
                    continue
                if skip_seen and await asyncio.to_thread(_is_sha_seen, self.store, repo_slug, sha):
                    continue
                seen_local_shas.add(sha)
                if len(sha) > 12:
                    seen_local_shas.add(sha[:12])
                pr_num = pr.get("number")
                changed_files: list[str] = []
                diff_chunks: list[str] = []
                if pr_num is not None:
                    files_json, fhit, _ = await self._get_json_async(
                        f"/repos/{repo_slug}/pulls/{pr_num}/files?per_page=30",
                        client=client,
                        http_get=http_get,
                    )
                    if fhit:
                        cache_hits += 1
                    elif isinstance(files_json, list):
                        for item in files_json:
                            if isinstance(item, dict) and item.get("filename"):
                                changed_files.append(str(item["filename"]))
                                if item.get("patch"):
                                    diff_chunks.append(str(item["patch"])[:500])

                title = f"[PR #{pr_num}] {pr.get('title') or ''}".strip()
                body = str(pr.get("body") or "")
                score, surfaces = score_diff_surface(
                    changed_files, title=title, body=body, event_type="merged_pr"
                )
                if score >= min_score:
                    cand = FreshCandidate(
                        program=target.program,
                        repo=repo_slug,
                        event_type="merged_pr",
                        ref_id=f"#{pr_num}",
                        sha=sha[:12],
                        title=title,
                        url=str(pr.get("html_url") or f"https://github.com/{repo_slug}/pull/{pr_num}"),
                        landed_at=merged_at.isoformat(),
                        age_hours=max(0.0, (now - merged_at).total_seconds() / 3600.0),
                        surface_score=score,
                        matched_surfaces=surfaces,
                        changed_files=changed_files[:15],
                        bounty_tier=target.bounty_tier,
                        scope_asset=target.scope_asset,
                    )
                    sib_files = await asyncio.to_thread(
                        resolve_changed_sibling_paths, cand.changed_files, repo_path=repo_path
                    )
                    records.append(
                        {
                            "candidate": cand,
                            "full_sha": sha,
                            "body": f"{body}\n" + "\n".join(diff_chunks),
                            "sibling_files": sib_files,
                            "repo_path": str(repo_path) if repo_path else "",
                        }
                    )

        # 3. Fresh Direct Commits (invariant URL so GitHub ETag 304 cache hits across polls)
        commits, hit, err = await self._get_json_async(
            f"/repos/{repo_slug}/commits?per_page=10",
            client=client,
            http_get=http_get,
        )
        if hit:
            cache_hits += 1
        elif err:
            errors.append(f"{repo_slug} commits: {err}")
        elif isinstance(commits, list):
            for c in commits:
                sha = str(c.get("sha") or "")
                if not sha or sha in seen_local_shas or sha[:12] in seen_local_shas:
                    continue
                if skip_seen and await asyncio.to_thread(_is_sha_seen, self.store, repo_slug, sha):
                    continue
                commit_obj = c.get("commit") or {}
                committer = commit_obj.get("committer") or commit_obj.get("author") or {}
                ts = _parse_iso_utc(committer.get("date"))
                if not ts or ts < cutoff:
                    continue
                msg = str(commit_obj.get("message") or "").splitlines()[0].strip()
                changed_files: list[str] = []
                diff_chunks: list[str] = []
                for f in (c.get("files") or []):
                    if isinstance(f, dict) and f.get("filename"):
                        changed_files.append(str(f["filename"]))
                        if f.get("patch"):
                            diff_chunks.append(str(f["patch"])[:500])
                if not changed_files:
                    detail_json, dhit, _ = await self._get_json_async(
                        f"/repos/{repo_slug}/commits/{urllib.parse.quote(sha)}",
                        client=client,
                        http_get=http_get,
                    )
                    if dhit:
                        cache_hits += 1
                    elif isinstance(detail_json, dict):
                        for f in (detail_json.get("files") or []):
                            if isinstance(f, dict) and f.get("filename"):
                                changed_files.append(str(f["filename"]))
                                if f.get("patch"):
                                    diff_chunks.append(str(f["patch"])[:500])

                diff_body = "\n".join(diff_chunks)
                score, surfaces = score_diff_surface(
                    changed_files, title=msg, body=diff_body, event_type="commit"
                )
                if score >= min_score:
                    cand = FreshCandidate(
                        program=target.program,
                        repo=repo_slug,
                        event_type="commit",
                        ref_id=sha[:10],
                        sha=sha[:12],
                        title=msg,
                        url=str(c.get("html_url") or f"https://github.com/{repo_slug}/commit/{sha}"),
                        landed_at=ts.isoformat(),
                        age_hours=max(0.0, (now - ts).total_seconds() / 3600.0),
                        surface_score=score,
                        matched_surfaces=surfaces,
                        changed_files=changed_files[:15],
                        bounty_tier=target.bounty_tier,
                        scope_asset=target.scope_asset,
                    )
                    sib_files = await asyncio.to_thread(
                        resolve_changed_sibling_paths, cand.changed_files, repo_path=repo_path
                    )
                    records.append(
                        {
                            "candidate": cand,
                            "full_sha": sha,
                            "body": diff_body,
                            "sibling_files": sib_files,
                            "repo_path": str(repo_path) if repo_path else "",
                        }
                    )

        return records, cache_hits, errors

    async def poll_once(
        self,
        targets: Sequence[WatchTarget],
        *,
        eligibility_db: Any = None,
        blackboard: Any = None,
        http_get: Callable[..., Any] | None = None,
        freshness_hours: int = DEFAULT_FRESHNESS_HOURS,
        min_score: int = 20,
        skip_seen: bool = True,
        mark_returned_seen: bool = True,
        repo_paths: dict[str, str | Path] | None = None,
        lane: int = 2,
    ) -> dict[str, Any]:
        """
        Execute one async ETag-cached poll cycle across `UNLOCKED` targets.
        Returns `304 Not Modified` immediately with zero re-scans/intents.
        """
        eligible_targets_unsorted: list[WatchTarget] = []
        skipped_ineligible: list[str] = []
        for t in targets:
            if not t.enabled:
                continue
            if eligibility_db is not None and not eligibility_db.is_eligible(t.program):
                skipped_ineligible.append(t.program)
                continue
            eligible_targets_unsorted.append(t)
        last_checked_map = await asyncio.to_thread(self.store.get_repo_last_checked_map)
        eligible_targets = _order_targets_least_recently_checked(eligible_targets_unsorted, last_checked_map)

        sem = asyncio.Semaphore(self.max_concurrency)
        all_records: list[dict[str, Any]] = []
        total_cache_hits = 0
        all_errors: list[str] = []
        paths_map = repo_paths or {}

        async def _run_target(target: WatchTarget, client: Any) -> tuple[list[dict[str, Any]], int, list[str]]:
            async with sem:
                rpath = paths_map.get(target.repo) or paths_map.get(target.program)
                return await self._scan_target_async(
                    target,
                    client=client,
                    http_get=http_get,
                    freshness_hours=freshness_hours,
                    min_score=min_score,
                    skip_seen=skip_seen,
                    repo_path=rpath,
                )

        if http_get is not None:
            results = await asyncio.gather(
                *[_run_target(t, None) for t in eligible_targets]
            )
        else:
            import httpx

            async with httpx.AsyncClient(timeout=self.timeout_sec) as client:
                results = await asyncio.gather(
                    *[_run_target(t, client) for t in eligible_targets]
                )

        now_dt = self._now()
        for target, (recs, hits, errs) in zip(eligible_targets, results):
            all_records.extend(recs)
            total_cache_hits += hits
            all_errors.extend(errs)
            was_rate_limited = any(
                "rate_limited" in e
                or "HTTP 429" in e
                or ("HTTP 403" in e and self._rate_limited_until > 0.0)
                for e in errs
            )
            if not was_rate_limited:
                await asyncio.to_thread(
                    self.store.mark_repo_checked,
                    target.repo,
                    checked_epoch=now_dt.timestamp(),
                    checked_utc=now_dt.isoformat(),
                )

        all_records.sort(
            key=lambda r: (-r["candidate"].surface_score, r["candidate"].age_hours)
        )

        enqueued_intent_ids: list[str] = []
        candidates_out: list[FreshCandidate] = []
        for rec in all_records:
            cand: FreshCandidate = rec["candidate"]
            sibling_files: list[str] = list(rec["sibling_files"])
            body_text = str(rec.get("body") or "")
            rpath_str = str(rec.get("repo_path") or "")
            candidates_out.append(cand)

            if mark_returned_seen:
                await asyncio.to_thread(
                    _mark_sha_seen,
                    self.store,
                    cand.repo,
                    cand.sha,
                    str(rec.get("full_sha") or cand.sha),
                )

            if blackboard is not None:
                try:
                    from engine.async_blackboard_runtime import (
                        detect_security_fix_signal,
                        emit_sibling_parity_intents,
                    )

                    sec_signals = detect_security_fix_signal(cand.title, body_text)
                except Exception:  # noqa: BLE001
                    sec_signals = []
                    emit_sibling_parity_intents = None  # type: ignore[assignment]

                target_files = list(dict.fromkeys(list(cand.changed_files) + sibling_files))
                payload = {
                    "program": cand.program,
                    "repo": cand.repo,
                    "repo_path": rpath_str,
                    "event_type": cand.event_type,
                    "ref_id": cand.ref_id,
                    "sha": cand.sha,
                    "commit_message": cand.title,
                    "diff_text": body_text[:4000],
                    "changed_files": list(cand.changed_files),
                    "sibling_files": sibling_files,
                    "target_files": target_files,
                    "security_fix_signals": sec_signals,
                    "surface_score": cand.surface_score,
                }
                dedup = f"loop1:{cand.repo}:{cand.sha}:{cand.event_type}"
                if hasattr(blackboard, "aenqueue_intent"):
                    iid = await blackboard.aenqueue_intent(
                        "diff_scan",
                        payload,
                        program=cand.program,
                        repo=cand.repo,
                        lane=lane,
                        priority=float(cand.surface_score) / 100.0,
                        dedup_key=dedup,
                    )
                else:
                    iid = await asyncio.to_thread(
                        blackboard.enqueue_intent,
                        "diff_scan",
                        payload,
                        program=cand.program,
                        repo=cand.repo,
                        lane=lane,
                        priority=float(cand.surface_score) / 100.0,
                        dedup_key=dedup,
                    )
                enqueued_intent_ids.append(iid)

                if sec_signals and rpath_str and Path(rpath_str).is_dir() and emit_sibling_parity_intents is not None:
                    sibling_ids = await asyncio.to_thread(
                        emit_sibling_parity_intents,
                        blackboard,
                        repo_path=rpath_str,
                        changed_files=cand.changed_files,
                        trigger_reason=f"loop1_security_fix:{','.join(sec_signals)}",
                        parent_intent_id=iid,
                        program=cand.program,
                        repo=cand.repo,
                        lane=lane,
                    )
                    enqueued_intent_ids.extend(sibling_ids)

        return {
            "generated_at": self._now().isoformat(),
            "freshness_hours": freshness_hours,
            "targets_checked": len(eligible_targets),
            "skipped_ineligible": skipped_ineligible,
            "etag_cache_hits": total_cache_hits,
            "total_candidates": len(candidates_out),
            "candidates": [c.to_dict() for c in candidates_out],
            "enqueued_intent_ids": enqueued_intent_ids,
            "errors": all_errors,
        }

    async def run_loop(
        self,
        targets: Sequence[WatchTarget],
        *,
        interval_sec: float = 60.0,
        max_cycles: int | None = None,
        stop_event: asyncio.Event | None = None,
        **poll_kwargs: Any,
    ) -> list[dict[str, Any]]:
        """Run periodic 60-second async ETag poll cycles until stopped or `max_cycles` reached."""
        reports: list[dict[str, Any]] = []
        cycles = 0
        eff_interval = max(0.01, float(interval_sec))
        while True:
            if stop_event is not None and stop_event.is_set():
                break
            reports.append(await self.poll_once(targets, **poll_kwargs))
            cycles += 1
            if max_cycles is not None and cycles >= int(max_cycles):
                break
            if stop_event is not None:
                try:
                    await asyncio.wait_for(stop_event.wait(), timeout=eff_interval)
                    break
                except TimeoutError:
                    continue
            else:
                await asyncio.sleep(eff_interval)
        return reports


# ---------------------------------------------------------------------------
# Fresh-Delta Prioritization & Pre-Draft Public GitHub Issue/PR/GHSA Dedup
# ---------------------------------------------------------------------------

_DEDUP_STOP_WORDS = frozenset(
    {
        "the",
        "and",
        "for",
        "with",
        "from",
        "into",
        "that",
        "this",
        "via",
        "when",
        "without",
        "allows",
        "allow",
        "enables",
        "enable",
        "missing",
        "issue",
        "bug",
        "flaw",
        "defect",
        "vulnerability",
        "security",
        "report",
        "finding",
        "code",
        "file",
        "line",
        "function",
        "check",
        "bypass",
        "error",
        "handler",
        "request",
        "response",
        "server",
        "client",
        "user",
        "users",
        "data",
        "direct",
        "unpinned",
        "token",
        "tokens",
        "access",
        "endpoint",
        "endpoints",
        "configuration",
        "config",
        "enforcement",
        "container",
        "service",
        "services",
        "cloud",
        "public",
        "private",
        "local",
        "remote",
        "default",
        "invalid",
        "unsafe",
        "unvalidated",
        "unauthenticated",
        "arbitrary",
        "potential",
        "exposed",
        "exposure",
        "header",
        "headers",
        "query",
        "route",
        "routes",
        "input",
        "output",
        "value",
        "values",
        "field",
        "fields",
        "param",
        "params",
        "admin",
        "omits",
        "omit",
        "omitted",
    }
)

_FIX_COMMIT_OR_PR_RX = re.compile(
    r"\b(?:fix(?:ed|es|ing)?|patch(?:ed)?|prevent(?:ed|s)?|guard|validat(?:e|ion|ing)|"
    r"sanitiz(?:e|ation)|harden(?:ing|ed)?|resolve[ds]?|cve-\d{4}-\d+|ghsa-[a-z0-9-]+)\b",
    re.IGNORECASE,
)
_CVE_GHSA_ID_RX = re.compile(r"\b(?:CVE-\d{4}-\d{4,7}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})\b", re.IGNORECASE)


def _normalize_github_repo_slug(github_repo: str) -> str:
    raw = str(github_repo or "").strip()
    if not raw:
        return ""
    if "://" in raw:
        parsed = urllib.parse.urlparse(raw)
        host = (parsed.hostname or "").lower()
        if host != "github.com":
            return ""
        parts = [p for p in parsed.path.split("/") if p]
        if len(parts) < 2:
            return ""
        raw = f"{parts[0]}/{parts[1].removesuffix('.git')}"
    else:
        raw = raw.strip("/").removesuffix(".git")
    return _validate_repo_slug(raw)


def _extract_dedup_anchors(finding: dict[str, Any]) -> dict[str, Any]:
    fp = str(finding.get("file_path") or finding.get("file") or finding.get("asset_identifier") or "").replace("\\", "/").strip()
    clean_fp = fp.split("(", 1)[0].split("@", 1)[0].strip()
    basename = Path(clean_fp).name.lower() if clean_fp and not clean_fp.startswith(("http://", "https://")) else ""
    symbol = str(finding.get("function_name") or finding.get("symbol") or "").strip().lower()
    cwe = str(finding.get("cwe") or finding.get("cwe_id") or finding.get("weakness_cwe") or "").strip().upper()
    title = str(finding.get("title") or "")
    desc = str(finding.get("description") or "")[:1200]
    ev = str(finding.get("evidence") or "")[:800]
    rule_id = str(finding.get("rule_id") or "")
    blob = f"{title} {desc} {ev} {rule_id}"
    advisory_ids = {m.group(0).upper() for m in _CVE_GHSA_ID_RX.finditer(blob)}
    raw_toks = re.findall(r"[a-z0-9_.:-]{4,}", f"{title} {desc[:400]}".lower())
    sig_tokens = [
        t
        for t in dict.fromkeys(raw_toks)
        if t not in _DEDUP_STOP_WORDS and not t.isdigit() and t != basename
    ]
    return {
        "file_path": clean_fp,
        "file_basename": basename,
        "symbol": symbol,
        "cwe": cwe,
        "advisory_ids": advisory_ids,
        "tokens": sig_tokens[:25],
    }


def _match_text_against_anchors(
    text: str,
    anchors: dict[str, Any],
) -> tuple[bool, int, list[str]]:
    low = str(text or "").lower()
    if not low:
        return False, 0, []
    reasons: list[str] = []
    # 1. Exact advisory ID match (CVE / GHSA)
    text_advs = {m.group(0).upper() for m in _CVE_GHSA_ID_RX.finditer(text)}
    adv_overlap = anchors["advisory_ids"] & text_advs
    if adv_overlap:
        reasons.append(f"advisory:{','.join(sorted(adv_overlap))}")
        return True, 10, reasons

    file_base = anchors["file_basename"]
    sym = anchors["symbol"]
    cwe = anchors["cwe"].lower()
    text_tok_set = set(re.findall(r"[a-z0-9_.:-]{4,}", low))
    base_hit = bool(file_base and len(file_base) >= 4 and file_base in low)
    sym_hit = bool(sym and len(sym) >= 4 and (sym in text_tok_set or re.search(rf"\b{re.escape(sym)}\b", low)))
    cwe_hit = bool(cwe and cwe in low)

    matched_toks = [t for t in anchors["tokens"] if t in text_tok_set]
    if base_hit:
        reasons.append(f"file:{file_base}")
    if sym_hit:
        reasons.append(f"symbol:{sym}")
    if cwe_hit:
        reasons.append(f"cwe:{cwe}")
    if matched_toks:
        reasons.append(f"tokens:{','.join(matched_toks[:4])}")

    if (base_hit or sym_hit) and (len(matched_toks) >= 1 or cwe_hit or (base_hit and sym_hit)):
        return True, 3 + len(matched_toks), reasons
    if len(matched_toks) >= 2:
        return True, len(matched_toks), reasons
    return False, 0, []


def prioritize_fresh_deltas(
    candidates: Sequence[FreshCandidate | dict[str, Any]],
    *,
    max_age_hours: float = 72.0,
    program_scores: dict[str, float] | None = None,
    repo_stars_map: dict[str, int] | None = None,
    include_stale: bool = False,
) -> list[dict[str, Any]]:
    """
    Prioritizes `<24h-72h` commits, merged PRs, and releases via `CommitDiffRanker`.
    Fresh `<24h` and `<=72h` code deltas rank ahead of older targets; items older than
    `max_age_hours` are excluded by default (unless `include_stale=True`, in which case
    they are ranked below fresh deltas).
    """
    from engine.ml_diff_and_recon_ranker import CommitDiffRanker

    dict_cands: list[dict[str, Any]] = []
    for c in candidates:
        d = c.to_dict() if isinstance(c, FreshCandidate) else dict(c)
        age_h = float(d.get("age_hours", 24.0) or 0.0)
        if not include_stale and age_h > float(max_age_hours):
            continue
        d["freshness_bucket"] = (
            "FRESH_24H"
            if age_h <= 24.0
            else ("FRESH_72H" if age_h <= float(max_age_hours) else "STALE_GT_72H")
        )
        dict_cands.append(d)

    if not dict_cands:
        return []

    ranker = CommitDiffRanker()
    ranked = ranker.rank_candidates(
        dict_cands,
        program_scores=program_scores,
        repo_stars_map=repo_stars_map,
    )
    ranked.sort(
        key=lambda x: (
            0 if float(x.get("age_hours", 999.0)) <= float(max_age_hours) else 1,
            0 if float(x.get("age_hours", 999.0)) <= 24.0 else 1,
            -float(x.get("ml_priority_score", 0.0)),
            float(x.get("age_hours", 999.0)),
        )
    )
    for idx, row in enumerate(ranked, start=1):
        row["delta_rank"] = idx
    return ranked


def check_public_issue_duplicates(
    github_repo: str,
    finding: dict[str, Any],
    *,
    allow_network: bool = False,
    cache_db_path: str | Path | None = None,
    local_repo_path: str | Path | None = None,
    api_base: str = DEFAULT_API_BASE,
    token: str | None = None,
    timeout_sec: Optional[float] = DEFAULT_TIMEOUT_SEC,
    max_retries: int = 2,
    max_retry_wait_sec: float = 5.0,
) -> dict[str, Any]:
    """
    Pre-draft duplicate & upstream-patch detector checking:
      1. Offline local `git log` history (when `local_repo_path` is provided),
      2. Cached SQLite ETag / GitHub API payload index (`cache_db_path`, works offline),
      3. Authorized GitHub REST API lookups (`https://api.github.com` or validated loopback
         test server) with `If-None-Match` ETag caching and HTTP 429 `Retry-After` backoff.

    Strictly skips ALL network calls when `allow_network=False` or `RFCHUNT_OFFLINE=1`.
    Returns:
      {
          "duplicate_check_status": "CLEAR" | "UPSTREAM_MATCH_FOUND" | "HOLD_CROSS_REPORT_DUPLICATE" | "HOLD_LIKELY_PATCHED_UPSTREAM",
          "matched_refs": [...],
          "is_duplicate": bool,
          ...
      }
    """
    anchors = _extract_dedup_anchors(finding)
    repo_slug = _normalize_github_repo_slug(github_repo) if github_repo else ""
    offline_env = str(os.environ.get("RFCHUNT_OFFLINE") or "").strip().lower() in ("1", "true", "yes")
    net_enabled = bool(allow_network and not offline_env and repo_slug)

    cross_dup_refs: list[str] = []
    patched_refs: list[str] = []
    upstream_issue_refs: list[str] = []
    checked_sources: list[str] = []
    etag_cache_hits = 0
    network_calls = 0

    def _add_ref(bucket: list[str], ref: str) -> None:
        if ref and ref not in bucket:
            bucket.append(ref)

    # 1. Offline local `git log` inspection (shallow-clone & bulk-root-commit safe)
    if local_repo_path is not None and str(local_repo_path).strip():
        root = Path(local_repo_path).resolve(strict=False)
        if (root / ".git").exists():
            checked_sources.append("local_git_log")
            from engine.host_containment import silent_subprocess_run

            is_shallow_repo = (root / ".git" / "shallow").is_file()
            head_commit_count: int | None = None
            try:
                cnt_proc = silent_subprocess_run(
                    ["git", "-C", str(root), "rev-list", "--count", "HEAD"],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=None,
                    check=False,
                )
                if cnt_proc.returncode == 0 and cnt_proc.stdout.strip().isdigit():
                    head_commit_count = int(cnt_proc.stdout.strip())
            except (OSError, subprocess.SubprocessError, ValueError):
                head_commit_count = None

            if not is_shallow_repo:
                try:
                    sh_proc = silent_subprocess_run(
                        ["git", "-C", str(root), "rev-parse", "--is-shallow-repository"],
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        timeout=None,
                        check=False,
                    )
                    if sh_proc.returncode == 0 and sh_proc.stdout.strip().lower() == "true":
                        is_shallow_repo = True
                except (OSError, subprocess.SubprocessError, ValueError) as exc:
                    logger.debug("shallow repository check skipped: %s", exc)

            parsed_commits: list[tuple[str, str, str, int]] = []
            eligible_sha10: set[str] = set()
            try:
                proc = silent_subprocess_run(
                    ["git", "-C", str(root), "log", "-n", "30", "--shortstat", "--format=RFCHUNT_LOG|%H|%P|%ct|%s"],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=None,
                    check=False,
                )
                if proc.returncode == 0 and proc.stdout:
                    cur_entry: list[Any] | None = None
                    for raw_ln in proc.stdout.splitlines():
                        if raw_ln.startswith("RFCHUNT_LOG|"):
                            if cur_entry is not None:
                                parsed_commits.append(
                                    (cur_entry[0], cur_entry[1], cur_entry[2], cur_entry[3])
                                )
                            parts = raw_ln.split("|", 4)
                            if len(parts) >= 5:
                                cur_entry = [parts[1].strip(), parts[2].strip(), parts[4].strip(), 0]
                            else:
                                cur_entry = None
                        elif cur_entry is not None:
                            m_files = re.search(r"\b(\d+)\s+files?\s+changed\b", raw_ln)
                            if m_files:
                                cur_entry[3] = int(m_files.group(1))
                    if cur_entry is not None:
                        parsed_commits.append(
                            (cur_entry[0], cur_entry[1], cur_entry[2], cur_entry[3])
                        )
            except (OSError, subprocess.SubprocessError, ValueError):
                parsed_commits = []

            def _is_shallow_or_bulk_root(parents_str: str, files_changed: int) -> bool:
                if files_changed > 100:
                    return True
                has_parent = bool(parents_str.strip())
                if not has_parent:
                    if is_shallow_repo:
                        return True
                    if head_commit_count is not None and head_commit_count <= 1 and files_changed > 1:
                        return True
                return False

            for full_sha, parents_str, subj, files_changed in parsed_commits:
                if _is_shallow_or_bulk_root(parents_str, files_changed):
                    continue
                sha10 = full_sha[:10]
                eligible_sha10.add(sha10)
                matched, _, _ = _match_text_against_anchors(subj, anchors)
                if matched and _FIX_COMMIT_OR_PR_RX.search(subj):
                    _add_ref(patched_refs, f"git:{sha10}:{subj[:90]}")

            try:
                from engine.dedup_gate import inspect_local_git_history

                git_hist = inspect_local_git_history(
                    str(root),
                    anchors["file_path"],
                    line_number=int(finding.get("line_number") or finding.get("line") or 0),
                )
                for hit in git_hist.recent_security_commits:
                    hit_sha10, _, hit_subj = hit.partition(":")
                    hit_sha10 = hit_sha10.strip()
                    hit_subj = hit_subj.strip()
                    if parsed_commits and hit_sha10 not in eligible_sha10:
                        continue
                    matched_hit, _, _ = _match_text_against_anchors(hit_subj or hit, anchors)
                    if matched_hit:
                        _add_ref(patched_refs, f"git:{hit}")
            except (ImportError, OSError, RuntimeError, TypeError, ValueError) as exc:
                logger.debug("local git history inspection skipped: %s", exc)

    # 2. Cached ETag index + optional authorized GitHub REST API lookup
    store: FreshnessStateStore | None = None
    if cache_db_path is not None and str(cache_db_path).strip():
        store = FreshnessStateStore(cache_db_path)

    try:
        if repo_slug:
            endpoints: list[tuple[str, str]] = [
                ("issues", f"/repos/{repo_slug}/issues?state=all&sort=updated&direction=desc&per_page=30"),
                ("advisories", f"/repos/{repo_slug}/security-advisories?per_page=20"),
            ]
            rel_fp = anchors["file_path"].lstrip("/")
            if rel_fp and "/" in rel_fp and not rel_fp.lower().startswith(("c:/", "d:/")):
                endpoints.append(
                    ("commits", f"/repos/{repo_slug}/commits?path={urllib.parse.quote(rel_fp)}&per_page=10")
                )

            eff_base = str(api_base or DEFAULT_API_BASE).rstrip("/")
            eff_token = token if token is not None else load_github_token()

            if net_enabled:
                from engine.safe_network_validator import (
                    is_explicit_loopback_host,
                    validate_target_host,
                )

                parsed_base = urllib.parse.urlparse(eff_base)
                host = (parsed_base.hostname or "").lower()
                if parsed_base.scheme.lower() not in ("http", "https") or not host:
                    raise ValueError(f"Invalid api_base URL: {eff_base!r}")
                is_loopback = is_explicit_loopback_host(host)
                if not is_loopback and eff_base != DEFAULT_API_BASE:
                    raise PermissionError(f"Refusing non-GitHub API base for duplicate pre-check: {eff_base!r}")
                ok_host, reason = validate_target_host(host, allow_private=is_loopback)
                if not ok_host:
                    raise PermissionError(f"Unsafe api_base rejected: {reason}")

            def _fetch_or_cache(path: str) -> Any | None:
                nonlocal etag_cache_hits, network_calls
                url = f"{eff_base}{path}"
                if not net_enabled:
                    if store is not None:
                        _, cached_payload = store.get_cached_response(url)
                        if cached_payload is not None:
                            checked_sources.append("sqlite_etag_cache_offline")
                            etag_cache_hits += 1
                            return cached_payload
                    return None

                headers = {
                    "Accept": "application/vnd.github+json",
                    "User-Agent": "RFCHunt-PublicIssueDedup/1.0",
                }
                if eff_token:
                    headers["Authorization"] = f"Bearer {eff_token}"
                cached_etag = store.get_etag(url) if store is not None else None
                if cached_etag:
                    headers["If-None-Match"] = cached_etag

                checked_sources.append("github_rest_api")
                attempts = max(1, int(max_retries) + 1)
                for attempt in range(attempts):
                    network_calls += 1
                    req = urllib.request.Request(url, headers=headers, method="GET")
                    try:
                        with urllib.request.urlopen(
                            req,
                            timeout=(float(timeout_sec) if timeout_sec is not None else None),
                        ) as resp:
                            resp_etag = resp.headers.get("ETag") or ""
                            payload = json.loads(resp.read().decode("utf-8", errors="replace"))
                            if store is not None:
                                store.set_cached_response(url, resp_etag, payload)
                            return payload
                    except urllib.error.HTTPError as exc:
                        if exc.code == 304:
                            etag_cache_hits += 1
                            if store is not None:
                                _, cached_payload = store.get_cached_response(url)
                                return cached_payload
                            return None
                        is_rl = exc.code == 429 or (
                            exc.code == 403
                            and (
                                (exc.headers and exc.headers.get("Retry-After") is not None)
                                or (exc.headers and str(exc.headers.get("X-RateLimit-Remaining") or "").strip() == "0")
                            )
                        )
                        if is_rl and attempt + 1 < attempts:
                            ra_raw = exc.headers.get("Retry-After") if exc.headers else None
                            try:
                                wait_s = float(ra_raw) if ra_raw is not None else (0.25 * (2**attempt))
                            except (TypeError, ValueError):
                                wait_s = 0.25 * (2**attempt)
                            time.sleep(max(0.01, min(float(max_retry_wait_sec), wait_s)))
                            continue
                        return None
                    except (urllib.error.URLError, json.JSONDecodeError, OSError, TimeoutError, ValueError):
                        return None
                return None

            for kind, path in endpoints:
                data = _fetch_or_cache(path)
                if not data:
                    continue
                items = data.get("items", data) if isinstance(data, dict) else data
                if not isinstance(items, list):
                    continue
                if kind == "issues":
                    for item in items:
                        if not isinstance(item, dict):
                            continue
                        num = item.get("number")
                        st = str(item.get("state") or "open").lower()
                        title = str(item.get("title") or "")
                        body = str(item.get("body") or "")[:600]
                        labels = " ".join(
                            str(lb.get("name") if isinstance(lb, dict) else lb)
                            for lb in (item.get("labels") or [])
                        )
                        matched, _, _ = _match_text_against_anchors(f"{title}\n{body}\n{labels}", anchors)
                        if not matched:
                            continue
                        is_pr = isinstance(item.get("pull_request"), dict) or "/pull/" in str(item.get("html_url") or "")
                        if is_pr:
                            merged_at = (item.get("pull_request") or {}).get("merged_at") if isinstance(item.get("pull_request"), dict) else None
                            if merged_at or st == "closed" or _FIX_COMMIT_OR_PR_RX.search(title):
                                _add_ref(patched_refs, f"pr#{num} ({st}): {title[:90]}")
                            else:
                                _add_ref(upstream_issue_refs, f"pr#{num} ({st}): {title[:90]}")
                        elif "duplicate" in labels.lower() or "duplicate" in title.lower():
                            _add_ref(cross_dup_refs, f"issue#{num} ({st}): {title[:90]}")
                        elif st == "closed" and _FIX_COMMIT_OR_PR_RX.search(f"{title} {body}"):
                            _add_ref(patched_refs, f"issue#{num} ({st}): {title[:90]}")
                        else:
                            _add_ref(upstream_issue_refs, f"issue#{num} ({st}): {title[:90]}")
                elif kind == "advisories":
                    for adv in items:
                        if not isinstance(adv, dict):
                            continue
                        ghsa_id = str(adv.get("ghsa_id") or "")
                        cve_id = str(adv.get("cve_id") or "")
                        summary = str(adv.get("summary") or "")
                        desc = str(adv.get("description") or "")[:600]
                        matched, _, _ = _match_text_against_anchors(
                            f"{ghsa_id} {cve_id} {summary}\n{desc}",
                            anchors,
                        )
                        if not matched:
                            continue
                        label = f"{ghsa_id or cve_id}: {summary[:90]}".strip(": ")
                        if str(adv.get("state") or "").lower() == "published":
                            _add_ref(patched_refs, label)
                        else:
                            _add_ref(upstream_issue_refs, label)
                elif kind == "commits":
                    for cm in items:
                        if not isinstance(cm, dict):
                            continue
                        sha_s = str(cm.get("sha") or "")[:10]
                        msg = str(((cm.get("commit") or {}).get("message")) or "").splitlines()[0].strip()
                        matched, _, _ = _match_text_against_anchors(msg, anchors)
                        if matched and _FIX_COMMIT_OR_PR_RX.search(msg) and sha_s:
                            _add_ref(patched_refs, f"commit:{sha_s}: {msg[:90]}")
    finally:
        if store is not None:
            store.close()

    if cross_dup_refs:
        status = "HOLD_CROSS_REPORT_DUPLICATE"
    elif patched_refs:
        status = "HOLD_LIKELY_PATCHED_UPSTREAM"
    elif upstream_issue_refs:
        status = "UPSTREAM_MATCH_FOUND"
    else:
        status = "CLEAR"

    matched_refs = cross_dup_refs + patched_refs + upstream_issue_refs
    return {
        "duplicate_check_status": status,
        "matched_refs": matched_refs,
        "is_duplicate": status != "CLEAR",
        "github_repo": repo_slug,
        "etag_cache_hits": etag_cache_hits,
        "network_calls": network_calls,
        "network_allowed": net_enabled,
        "checked_sources": sorted(set(checked_sources)),
    }

